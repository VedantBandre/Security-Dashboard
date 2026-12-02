from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from .accounts import set_role
from .models import ScannerReport
from .scanner_reports import MAX_REPORT_BYTES

REPORT = f'''Scanner preamble
{'=' * 55}
  SCAN REPORT  —  https://example.test:8443/path?discard=this
  2026-12-02 12:00:00
{'=' * 55}
 [!] WARN: Review the synthetic security configuration. (Medium)
 [+] INFO: Sample policy recorded. (None)

{'-' * 55}
  Summary - High: 0  Medium: 1  Low: 0
{'=' * 55}
'''
ENDPOINT = '/scanner-reports'


class ScannerReportTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.analyst = User.objects.create_user(username='report-analyst')
        set_role(cls.analyst, 'analyst')
        cls.viewer = User.objects.create_user(username='report-viewer')
        set_role(cls.viewer, 'viewer')
        cls.admin = User.objects.create_user(username='report-admin')
        set_role(cls.admin, 'admin')

    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(self.analyst)

    def import_report(self, report=REPORT, **headers):
        return self.client.post(ENDPOINT, report, content_type='text/plain; charset=utf-8', **headers)

    def test_import_persists_normalized_findings_and_deduplicates_retries(self):
        response = self.import_report()
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.data['target'], 'https://example.test:8443')
        self.assertEqual(response.data['reported_at'], '2026-12-02 12:00:00')
        self.assertEqual(response.data['imported_by'], self.analyst.username)
        self.assertEqual([finding['severity'] for finding in response.data['findings']], ['medium', 'none'])
        pk = response.data['id']

        self.client.force_authenticate(self.admin)
        duplicate = self.import_report(REPORT.replace('\n', '\r\n'))
        self.assertEqual(duplicate.status_code, 200)
        self.assertEqual(duplicate.data['id'], pk)
        details = self.client.get(f'{ENDPOINT}/{pk}')
        self.assertEqual(details.data, response.data)
        self.assertIn('no-store', details['Cache-Control'])
        listing = self.client.get(ENDPOINT)
        self.assertEqual(listing.data[0]['finding_count'], 2)
        self.assertNotIn('findings', listing.data[0])
        self.assertEqual(ScannerReport.objects.count(), 1)

    def test_viewers_and_anonymous_users_cannot_read_or_import_reports(self):
        pk = self.import_report().data['id']
        for user in [self.viewer, None]:
            with self.subTest(user=user):
                self.client.force_authenticate(user)
                self.assertEqual(self.import_report().status_code, 403)
                self.assertEqual(self.client.get(ENDPOINT).status_code, 403)
                self.assertEqual(self.client.get(f'{ENDPOINT}/{pk}').status_code, 403)

    def test_import_rejects_bad_formats_and_oversized_input_without_saving(self):
        bad_reports = [b'\xff', 'Incomplete report', REPORT + REPORT,
                       REPORT.replace('Medium: 1', 'Medium: 2'),
                       REPORT.replace('https://example.test:8443', 'file:///example.test'),
                       REPORT.replace('12:00:00', '25:00:00')]
        for index, report in enumerate(bad_reports):
            with self.subTest(index=index):
                self.assertEqual(self.import_report(report).status_code, 400)
        self.assertEqual(self.import_report('a' * (MAX_REPORT_BYTES + 1)).status_code, 413)
        self.assertEqual(self.client.post(ENDPOINT, {'report': REPORT}, format='json').status_code, 415)
        self.assertFalse(ScannerReport.objects.exists())

    def test_session_import_requires_csrf_even_for_an_analyst(self):
        self.client = APIClient(enforce_csrf_checks=True)
        self.client.force_login(self.analyst)
        self.assertEqual(self.import_report().status_code, 403)
        csrf = self.client.get('/auth/session').json()['csrf_token']
        report = REPORT.replace(' [!] WARN: Review the synthetic security configuration. (Medium)\n'
                                ' [+] INFO: Sample policy recorded. (None)', ' No issues found')
        response = self.import_report(report.replace('Medium: 1', 'Medium: 0'), HTTP_X_CSRFTOKEN=csrf)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.data['findings'], [])
