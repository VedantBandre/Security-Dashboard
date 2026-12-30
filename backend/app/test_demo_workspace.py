"""The hosted guest may write only to their own disposable database."""
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import skipUnless
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.db import connection, connections
from django.test import TransactionTestCase, override_settings
from rest_framework.test import APIClient

from . import demo_workspace
from .accounts import set_role
from .models import DemoDataset, FirewallPolicySnapshot, Investigation, LoginEvent

User = get_user_model()


@skipUnless(connection.vendor == 'sqlite', 'Interactive copies are only enabled in the SQLite portfolio.')
@override_settings(PORTFOLIO_MODE=True, PORTFOLIO_SQLITE_DEMO=True)
class InteractiveDemoTests(TransactionTestCase):
    def setUp(self):
        cache.clear()
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        template = Path(tmp.name) / 'template.sqlite3'
        self.enterContext(override_settings(PORTFOLIO_DEMO_TEMPLATE=str(template)))
        # Bootstrap from an empty test schema, as the deployment script does.
        shared = connections['default']
        shared.ensure_connection()
        seed = shared.copy()
        seed.settings_dict['NAME'] = template
        seed.ensure_connection()
        try:
            shared.connection.backup(seed.connection)
            connections['default'] = seed
            call_command('provision_portfolio', interactive_template=True, stdout=StringIO())
        finally:
            connections['default'] = shared
            seed.close()
        DemoDataset.objects.create(key='portfolio-v1', organization='E Corp')
        self.viewer = User.objects.create_user(username='portfolio-viewer')
        set_role(self.viewer, 'viewer')
        self.shared_admin = User.objects.create_user(username='shared-only', is_staff=True)

    def visit(self):
        client = APIClient(enforce_csrf_checks=True)
        session = client.get('/auth/session').json()
        response = client.post('/auth/demo-login', {}, format='json', HTTP_X_CSRFTOKEN=session['csrf_token'])
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data['user']['username'], demo_workspace.OPERATOR)
        self.assertEqual(int(client.session['_auth_user_id']), self.viewer.pk)
        key = data['demo']['workspace']
        self.addCleanup(demo_workspace.discard, key)
        client.credentials(HTTP_X_DEMO_WORKSPACE=key, HTTP_X_CSRFTOKEN=data['csrf_token'])
        return client, key

    def test_isolated_writes_csrf_and_reset(self):
        first, key = self.visit()
        second, other = self.visit()
        self.assertNotEqual(key, other)
        self.assertEqual(len(first.get('/events').json()), 676)
        findings = [row for row in first.get('/findings').json() if not row['investigation_id']]
        self.assertEqual(len(findings), 2)
        payload = {'finding_id': findings[0]['id'], 'title': 'First visitor only'}
        bare = APIClient(enforce_csrf_checks=True)
        bare.cookies = first.cookies.copy()
        self.assertEqual(bare.get('/events').status_code, 403)
        self.assertEqual(bare.get('/events', HTTP_X_DEMO_WORKSPACE=other).status_code, 403)
        self.assertEqual(bare.post('/investigations', payload, format='json', HTTP_X_DEMO_WORKSPACE=key).status_code, 403)
        created = first.post('/investigations', payload, format='json')
        self.assertEqual(created.status_code, 201)
        case = f"/investigations/{created.json()['id']}"
        changed = first.patch(case, {'revision': 1, 'status': 'investigating'}, format='json')
        self.assertEqual(changed.json()['status'], 'investigating')
        note = first.post(case + '/notes', {'text': 'A private note.'}, format='json')
        self.assertEqual(note.json()['author'], demo_workspace.OPERATOR)
        self.assertEqual(len(first.get(case).json()['notes']), 1)
        self.assertEqual(second.get(case).status_code, 404)
        self.assertFalse(Investigation.objects.exists())
        self.assertFalse(LoginEvent.objects.exists())
        self.assertEqual(first.get('/auth/session').json()['demo']['workspace'], key)
        reset = first.post('/auth/demo-login', {}, format='json').json()
        fresh = reset['demo']['workspace']
        self.addCleanup(demo_workspace.discard, fresh)
        self.assertNotEqual(key, fresh)
        self.assertFalse(demo_workspace.available(key))
        self.assertEqual(first.get('/events').status_code, 403)
        first.credentials(HTTP_X_DEMO_WORKSPACE=fresh, HTTP_X_CSRFTOKEN=reset['csrf_token'])
        self.assertEqual(first.get(case).status_code, 404)
        self.assertEqual(first.post('/auth/logout', {}, format='json').status_code, 200)
        self.assertFalse(demo_workspace.available(fresh))
        self.assertEqual(second.get('/events').status_code, 200)

    def test_firewall_detail_uses_only_the_current_private_copy(self):
        first, _ = self.visit()
        second, other = self.visit()
        endpoint = '/firewall-snapshots'
        seed = first.get(endpoint).json()[0]
        self.assertTrue(first.get(f"{endpoint}/{seed['id']}").json()['rules'])
        snapshot = {
            'schema_version': 1, 'policy': 'private-proxy', 'version': 'v1',
            'exported_at': '2026-12-01T10:00:00Z',
            'rules': [{'id': 'block', 'action': 'deny', 'conditions': ['restricted']}],
            'acls': [{'name': 'restricted', 'type': 'src', 'entries': ['192.0.2.1']}],
        }
        created = first.post(endpoint, snapshot, format='json')
        self.assertEqual(created.status_code, 201)
        path = f"{endpoint}/{created.json()['id']}"
        self.assertEqual(second.get(path).status_code, 404)
        second_acl = [{'name': 'restricted', 'type': 'src', 'entries': ['192.0.2.2']}]
        second_copy = second.post(endpoint, {**snapshot, 'acls': second_acl}, format='json')
        self.assertEqual(second_copy.status_code, 201)
        self.assertEqual(second_copy.json()['id'], created.json()['id'])
        self.assertEqual(second.get(path).json()['acls'], second_acl)
        response = first.get(path)
        self.assertEqual(response.json()['acls'], snapshot['acls'])
        self.assertEqual(response.json()['imported_by'], demo_workspace.OPERATOR)
        self.assertIn('no-store', response['Cache-Control'])
        bare = APIClient()
        bare.cookies = first.cookies.copy()
        self.assertEqual(bare.get(path).status_code, 403)
        self.assertEqual(bare.get(path, HTTP_X_DEMO_WORKSPACE=other).status_code, 403)
        self.assertFalse(FirewallPolicySnapshot.objects.exists())

    def test_practice_roles_are_local_and_never_accept_credentials(self):
        client, key = self.visit()
        users = client.get('/users').json()
        self.assertNotIn('shared-only', {row['username'] for row in users})
        actor = next(row for row in users if row['username'] == demo_workspace.OPERATOR)
        self.assertEqual(client.patch(f"/users/{actor['id']}", {'role': 'viewer'}, format='json').status_code, 400)
        payload = {'username': 'case.helper', 'role': 'analyst'}
        self.assertEqual(client.post('/users', {**payload, 'password': 'ignored'}, format='json').status_code, 400)
        created = client.post('/users', payload, format='json')
        self.assertEqual(created.status_code, 201)
        with demo_workspace.activate(key):
            self.assertFalse(User.objects.get(username='case.helper').has_usable_password())
        self.assertFalse(User.objects.filter(username='case.helper').exists())
        self.assertEqual(client.post('/auth/login', {}, format='json').status_code, 409)
        self.assertEqual(client.patch(f"/users/{created.json()['id']}", {'role': 'viewer'}, format='json').status_code, 200)
        self.assertEqual(len(client.get('/users/access-history').json()), 2)
        self.assertEqual(client.get('/scanner-reports').status_code, 200)
        self.assertEqual(len(client.get('/firewall-snapshots').json()), 2)
        self.assertFalse(self.viewer.is_staff)

    def test_expiry_resource_limits_and_revocation_fail_closed(self):
        client, key = self.visit()
        with patch.object(demo_workspace, 'MAX_WRITES', 0):
            self.assertEqual(client.post('/users', {}, format='json').status_code, 429)
        with patch.object(demo_workspace, 'IDLE_SECONDS', 0):
            self.assertEqual(client.get('/events').status_code, 403)
        self.assertFalse(demo_workspace.available(key))
        with patch.object(demo_workspace, 'MAX_WORKSPACES', 1):
            oldest, _ = self.visit()
            current, current_key = self.visit()
            self.assertEqual(oldest.get('/events').status_code, 403)
            self.assertEqual(current.get('/events').status_code, 200)
        self.viewer.is_active = False
        self.viewer.save()
        self.assertEqual(current.get('/users').status_code, 403)
        self.assertFalse(demo_workspace.available(current_key))

    def test_database_restored_on_exception_and_outside_demo(self):
        client, key = self.visit()
        shared = connections['default']
        with self.assertRaises(ValueError), demo_workspace.activate(key):
            self.assertIsNot(connections['default'], shared)
            raise ValueError('Example failure')
        self.assertIs(connections['default'], shared)
        with override_settings(PORTFOLIO_SQLITE_DEMO=False):
            self.assertEqual(client.get('/users').status_code, 403)
            self.assertFalse(demo_workspace.enabled())
        self.assertEqual(User.objects.count(), 2)
