from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from .accounts import set_role
from .models import (
    DetectionFinding,
    FirewallPolicySnapshot,
    Investigation,
    InvestigationEvidence,
    ScannerReport,
)


class InvestigationEvidenceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.analyst = User.objects.create_user(username='evidence-analyst')
        set_role(cls.analyst, 'analyst')
        cls.admin = User.objects.create_user(username='evidence-admin')
        set_role(cls.admin, 'admin')
        cls.viewer = User.objects.create_user(username='evidence-viewer')
        set_role(cls.viewer, 'viewer')
        now = timezone.now()
        finding = DetectionFinding.objects.create(
            ip_address='198.51.100.10', rule_id='demo', title='Synthetic login pattern', severity='medium', threshold=5,
            observed_count=6, window_seconds=60, window_start=now, window_end=now, detected_at=now,
        )
        cls.case = Investigation.objects.create(finding=finding, title='Demo investigation', severity='medium')
        cls.report = ScannerReport.objects.create(
            target='https://private-evidence.example.test', reported_at='2026-12-01 10:00:00',
            imported_by=cls.admin, fingerprint='a' * 64, finding_count=1,
            findings=[{'tag': 'WARN', 'message': 'Synthetic finding for review.', 'severity': 'medium'}],
        )
        cls.before = FirewallPolicySnapshot.objects.create(policy='demo-proxy', version='baseline', exported_at=now,
                                                           imported_by=cls.admin, rules=[], acls=[])
        cls.after = FirewallPolicySnapshot.objects.create(policy='demo-proxy', version='reviewed', exported_at=now,
                                                          imported_by=cls.admin, rules=[], acls=[])
        cls.other = FirewallPolicySnapshot.objects.create(policy='other-proxy', version='reviewed', exported_at=now,
                                                          imported_by=cls.admin, rules=[], acls=[])

    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(self.analyst)
        self.path = f'/investigations/{self.case.pk}/evidence'
        self.scanner = {'type': 'scanner_finding', 'report_id': self.report.pk, 'finding_index': 0,
                        'note': 'This synthetic report is relevant to the case.'}
        self.firewall = {'type': 'firewall_comparison', 'before_id': self.before.pk, 'after_id': self.after.pk}

    def test_staff_can_link_and_read_both_evidence_types(self):
        scanner = self.client.post(self.path, self.scanner, format='json')
        self.assertEqual(scanner.status_code, 201)
        self.assertEqual(scanner.data['attached_by'], self.analyst.username)
        self.assertEqual(scanner.data['source']['finding'], self.report.findings[0])
        self.client.force_authenticate(self.admin)
        firewall = self.client.post(self.path, self.firewall, format='json')
        self.assertEqual(firewall.status_code, 201)
        self.assertEqual(firewall.data['source']['before_version'], 'baseline')
        self.assertEqual(firewall.data['source']['after_version'], 'reviewed')
        listed = self.client.get(self.path)
        self.assertEqual([item['id'] for item in listed.data], [firewall.data['id'], scanner.data['id']])
        self.assertIn('no-store', listed['Cache-Control'])
        self.case.refresh_from_db()
        self.assertEqual(self.case.revision, 1)

    def test_retry_preserves_original_author_and_note(self):
        created = self.client.post(self.path, self.scanner, format='json')
        self.client.force_authenticate(self.admin)
        retry = self.client.post(self.path, self.scanner, format='json')
        self.assertEqual(retry.status_code, 200)
        self.assertEqual(retry.data, created.data)
        different = self.client.post(self.path, {**self.scanner, 'note': 'A different note.'}, format='json')
        self.assertEqual(different.status_code, 409)
        self.assertEqual(InvestigationEvidence.objects.count(), 1)

    def test_invalid_sources_do_not_create_links(self):
        for data in (
            {**self.scanner, 'finding_index': 1}, {**self.scanner, 'before_id': self.before.pk},
            {**self.firewall, 'after_id': self.other.pk}, {**self.firewall, 'after_id': self.before.pk},
            {**self.scanner, 'attached_by': self.admin.pk},
        ):
            with self.subTest(data=data):
                self.assertEqual(self.client.post(self.path, data, format='json').status_code, 400)
        missing = self.client.post(self.path, {**self.scanner, 'report_id': 999999}, format='json')
        self.assertEqual(missing.status_code, 404)
        self.assertFalse(InvestigationEvidence.objects.exists())

    def test_viewer_case_access_never_includes_private_evidence(self):
        self.client.post(self.path, self.scanner, format='json')
        for user in [self.viewer, None]:
            self.client.force_authenticate(user)
            self.assertEqual(self.client.get(self.path).status_code, 403)
            self.assertEqual(self.client.post(self.path, self.firewall, format='json').status_code, 403)
        self.client.force_authenticate(self.viewer)
        case = self.client.get(f'/investigations/{self.case.pk}')
        self.assertEqual(case.status_code, 200)
        self.assertNotContains(case, self.report.target)
        self.assertNotContains(case, self.scanner['note'])

    def test_linking_with_a_session_requires_csrf(self):
        self.client = APIClient(enforce_csrf_checks=True)
        self.client.force_login(self.analyst)
        self.assertEqual(self.client.post(self.path, self.scanner, format='json').status_code, 403)
        csrf = self.client.get('/auth/session').json()['csrf_token']
        self.assertEqual(self.client.post(self.path, self.scanner, format='json', HTTP_X_CSRFTOKEN=csrf).status_code, 201)
