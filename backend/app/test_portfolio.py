import os
import secrets
from io import StringIO
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from .accounts import set_role
from .investigations import snapshot
from .models import (
    DemoDataset,
    DetectionFinding,
    Investigation,
    InvestigationEvidence,
    LoginEvent,
)
from .permissions import role_for


class PortfolioProvisionTests(TestCase):
    def provision(self, *, restore=False, **changes):
        env = {'PORTFOLIO_ADMIN_PASSWORD': secrets.token_urlsafe(32), 'PORTFOLIO_VIEWER_PASSWORD': secrets.token_urlsafe(32)} | changes
        with patch.dict(os.environ, env):
            call_command('provision_portfolio', restore_saved_demo=restore, stdout=StringIO())
        return env

    def test_demo_has_complete_workflow_and_read_only_visitor(self):
        env = self.provision()
        self.assertEqual(LoginEvent.objects.count(), 659)
        self.assertEqual(DetectionFinding.objects.count(), 7)
        self.assertEqual(set(Investigation.objects.values_list('status', flat=True)), {'new', 'investigating', 'resolved'})
        User = get_user_model()
        viewer = User.objects.get(username='portfolio-viewer')
        self.assertEqual(role_for(viewer), 'viewer')
        self.assertTrue(viewer.check_password(env['PORTFOLIO_VIEWER_PASSWORD']))
        analysts = User.objects.filter(groups__name='Analysts')
        self.assertEqual(analysts.count(), 4)
        self.assertFalse(any(analyst.has_usable_password() for analyst in analysts))
        self.assertFalse(User.objects.get(username='portfolio-admin').check_password(env['PORTFOLIO_VIEWER_PASSWORD']))
        self.assertFalse(Investigation.objects.exclude(status='new').filter(owner_user__isnull=True).exists())
        self.assertIsNone(Investigation.objects.get(status='new').owner_user)
        case = Investigation.objects.get(status='resolved', disposition='true_positive')
        self.assertTrue(case.notes.exists())
        self.assertTrue(case.history.filter(action='resolved').exists())
        client = APIClient()
        client.force_authenticate(viewer)
        self.assertEqual(client.get('/investigations').status_code, 200)
        self.assertEqual(client.post('/investigations', {'finding_id': case.finding_id}, format='json').status_code, 403)
        self.assertEqual(client.get('/users').status_code, 403)

    def test_ecorp_findings_match_the_replayed_events_and_case_history(self):
        self.provision()
        events = LoginEvent.objects.in_bulk()
        self.assertEqual(len({event.username for event in events.values()}), 22)
        self.assertEqual(len({event.service for event in events.values()}), 9)
        self.assertEqual(len({event.timestamp.date() for event in events.values()}), 5)
        for case in Investigation.objects.select_related('finding'):
            finding = case.finding
            self.assertEqual(finding.observed_count, finding.threshold + 1)
            self.assertEqual(len(finding.evidence), finding.observed_count)
            for item in finding.evidence:
                event = events[item['id']]
                self.assertEqual(item['service'], event.service)
                self.assertEqual(item['username'], event.username)
                self.assertEqual(item['success'], event.success)
                self.assertEqual(item['timestamp'], event.timestamp.isoformat())
                self.assertEqual(event.ip_address, finding.ip_address)
                self.assertTrue(event.is_suspicious)
                self.assertTrue(finding.window_start <= event.timestamp <= finding.window_end)
            self.assertLessEqual(finding.detected_at, case.created_at)
            changes = list(case.history.exclude(action='note_added'))
            self.assertEqual(changes[0].action, 'created')
            for previous, change in zip(changes, changes[1:]):
                self.assertEqual(previous.after, change.before)
            self.assertEqual(changes[-1].after, snapshot(case))
            self.assertEqual(changes[-1].created_at, case.updated_at)
            for note in case.notes.all():
                entry = case.history.get(action='note_added', created_at=note.created_at)
                self.assertEqual(entry.after['note_id'], note.pk)
                self.assertEqual(entry.actor_user_id, note.author_user_id)
                self.assertGreaterEqual(note.created_at, case.created_at)
                if case.resolved_at:
                    self.assertLess(note.created_at, case.resolved_at)

    @override_settings(PORTFOLIO_MODE=True)
    def test_finance_follow_up_and_inventory_evidence_access(self):
        self.provision()
        client = APIClient()
        self.assertEqual(client.get('/auth/session').json()['demo']['organization'], 'E Corp')
        client.force_authenticate(get_user_model().objects.get(username='portfolio-viewer'))
        case = Investigation.objects.get(title__contains='Entra ID')
        detail = client.get(f'/investigations/{case.pk}').json()
        captured = detail['finding']['evidence']
        self.assertEqual(len({row['username'] for row in captured}), 6)
        self.assertTrue(all(not row['success'] for row in captured))
        follow_up = LoginEvent.objects.get(ip_address=case.finding.ip_address, success=True)
        self.assertGreater(follow_up.timestamp, case.finding.detected_at)
        self.assertEqual(follow_up.username, 'elena.rossi')
        self.assertTrue(follow_up.is_suspicious)
        self.assertEqual(follow_up.service, 'Microsoft Entra ID')
        inventory = Investigation.objects.get(title__startswith='Inventory')
        path = f'/investigations/{inventory.pk}/evidence'
        self.assertEqual(client.get(path).status_code, 403)
        client.force_authenticate(inventory.owner_user)
        sources = [entry['source'] for entry in client.get(path).json()]
        self.assertEqual({row['type'] for row in sources}, {'scanner_finding', 'firewall_comparison'})
        for link in inventory.linked_evidence.all():
            self.assertGreater(link.attached_at, inventory.created_at)
            if link.scanner_report_id:
                self.assertEqual(link.scanner_report.target, 'https://inventory.ecorp.example')
                self.assertGreater(link.attached_at, link.scanner_report.imported_at)
            else:
                self.assertLess(link.policy_before.exported_at, link.policy_after.exported_at)
                self.assertGreater(link.attached_at, link.policy_after.imported_at)

    def test_original_archive_is_still_restorable(self):
        self.provision(restore=True)
        self.assertEqual(DemoDataset.objects.get().organization, '')
        self.assertEqual(LoginEvent.objects.count(), 71)
        self.assertEqual(Investigation.objects.count(), 3)
        self.assertEqual(InvestigationEvidence.objects.count(), 2)
        self.assertFalse(LoginEvent.objects.exclude(service='').exists())
        self.provision()
        self.assertEqual(LoginEvent.objects.count(), 71)

    def test_restart_keeps_counts_notes_and_passwords(self):
        env = self.provision()
        case = Investigation.objects.filter(status='investigating').first()
        case.notes.create(author=case.owner, author_user=case.owner_user, text='Retain this analyst note.')
        counts = (LoginEvent.objects.count(), DetectionFinding.objects.count(), Investigation.objects.count())
        self.provision()
        self.assertEqual(counts, (LoginEvent.objects.count(), DetectionFinding.objects.count(), Investigation.objects.count()))
        self.assertTrue(case.notes.filter(text='Retain this analyst note.').exists())
        self.assertTrue(get_user_model().objects.get(username='portfolio-viewer').check_password(env['PORTFOLIO_VIEWER_PASSWORD']))
        self.assertEqual(DemoDataset.objects.count(), 1)

    def test_existing_database_is_not_modified(self):
        event = LoginEvent.objects.create(ip_address='198.51.100.8', success=True)
        with self.assertRaises(CommandError):
            self.provision()
        self.assertEqual(list(LoginEvent.objects.values_list('id', flat=True)), [event.id])
        self.assertFalse(DemoDataset.objects.exists())
        self.assertFalse(get_user_model().objects.exists())

    def test_missing_or_shared_passwords_roll_back_provisioning(self):
        shared = secrets.token_urlsafe(32)
        for changes in [{'PORTFOLIO_VIEWER_PASSWORD': ''}, {'PORTFOLIO_ADMIN_PASSWORD': shared, 'PORTFOLIO_VIEWER_PASSWORD': shared}]:
            with self.subTest(changes=list(changes)), self.assertRaises(CommandError):
                self.provision(**changes)
            self.assertFalse(DemoDataset.objects.exists())
            self.assertFalse(get_user_model().objects.exists())
            self.assertFalse(LoginEvent.objects.exists())




@override_settings(PORTFOLIO_MODE=True)
class PortfolioGuestTests(TestCase):
    def setUp(self):
        cache.clear()
        DemoDataset.objects.create(key='portfolio-v1')
        self.viewer = get_user_model().objects.create_user(username='portfolio-viewer')
        set_role(self.viewer, 'viewer')
        self.client = APIClient(enforce_csrf_checks=True)

    def explore(self, client=None):
        client = client or self.client
        token = client.get('/auth/session').json()['csrf_token']
        return client.post('/auth/demo-login', {}, format='json', HTTP_X_CSRFTOKEN=token)

    def test_public_entry_is_csrf_protected_and_read_only(self):
        self.assertEqual(self.client.post('/auth/demo-login').status_code, 403)
        response = self.explore()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['user']['role'], 'viewer')
        self.assertTrue(response.json()['demo']['available'])
        self.assertTrue(self.client.session['portfolio_guest'])
        self.assertIn('no-store', response['Cache-Control'])
        self.assertEqual(self.client.get('/events').status_code, 200)
        self.assertEqual(self.client.get('/users').status_code, 403)
        token = response.json()['csrf_token']
        for path in ['/investigations', '/login-attempt', '/users']:
            self.assertEqual(self.client.post(path, {}, format='json', HTTP_X_CSRFTOKEN=token).status_code, 403)
        logout = self.client.post('/auth/logout', {}, format='json', HTTP_X_CSRFTOKEN=token)
        self.assertIsNone(logout.json()['user'])
        self.assertEqual(self.client.get('/events').status_code, 403)

    def test_mode_is_opt_in_and_requires_initialized_viewer(self):
        with override_settings(PORTFOLIO_MODE=False):
            self.assertIsNone(self.client.get('/auth/session').json()['demo'])
            self.assertEqual(self.explore().status_code, 404)
        DemoDataset.objects.all().delete()
        self.assertFalse(self.client.get('/auth/session').json()['demo']['available'])
        self.assertEqual(self.explore().status_code, 404)

    def test_disabled_or_promoted_account_cannot_enter(self):
        self.viewer.is_active = False
        self.viewer.save()
        self.assertEqual(self.explore().status_code, 404)
        self.viewer.is_active = True
        set_role(self.viewer, 'analyst')
        self.assertEqual(self.explore().status_code, 404)

    def test_existing_guest_session_is_revoked_on_promotion(self):
        self.explore()
        set_role(self.viewer, 'admin')
        self.assertIsNone(self.client.get('/auth/session').json()['user'])
        self.assertEqual(self.client.get('/events').status_code, 403)

    def test_existing_guest_session_is_revoked_when_mode_disabled(self):
        self.explore()
        with override_settings(PORTFOLIO_MODE=False):
            self.assertEqual(self.client.get('/events').status_code, 403)
            self.assertIsNone(self.client.get('/auth/session').json()['user'])

    def test_public_entry_preserves_staff_session_and_blocks_promotion(self):
        admin = get_user_model().objects.create_user(username='private-admin', is_staff=True)
        self.client.force_login(admin)
        self.assertEqual(self.explore().status_code, 409)
        self.assertEqual(self.client.get('/auth/session').json()['user']['username'], 'private-admin')
        token = self.client.get('/auth/session').json()['csrf_token']
        response = self.client.patch(f'/users/{self.viewer.pk}', {'role': 'admin'}, format='json', HTTP_X_CSRFTOKEN=token)
        self.assertEqual(response.status_code, 400)
        self.viewer.refresh_from_db()
        self.assertEqual(role_for(self.viewer), 'viewer')

    def test_public_entry_is_rate_limited(self):
        for _ in range(10):
            self.assertEqual(self.explore(APIClient(enforce_csrf_checks=True)).status_code, 200)
        response = self.explore(APIClient(enforce_csrf_checks=True))
        self.assertEqual(response.status_code, 429)
        self.assertIn('Retry-After', response)
