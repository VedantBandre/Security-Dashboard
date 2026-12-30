import json
from copy import deepcopy
from pathlib import Path

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from .accounts import set_role
from .firewall_policies import MAX_SNAPSHOT_BYTES
from .models import FirewallPolicySnapshot

ENDPOINT = '/firewall-snapshots'
SAMPLES = Path(__file__).resolve().parents[2] / 'docs' / 'examples'


class FirewallPolicyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.analyst = User.objects.create_user(username='policy-analyst')
        set_role(cls.analyst, 'analyst')
        cls.viewer = User.objects.create_user(username='policy-viewer')
        set_role(cls.viewer, 'viewer')
        cls.admin = User.objects.create_user(username='policy-admin')
        set_role(cls.admin, 'admin')
        cls.baseline = json.loads((SAMPLES / 'firewall-policy-before.json').read_text(encoding='utf-8'))
        cls.reviewed = json.loads((SAMPLES / 'firewall-policy-after.json').read_text(encoding='utf-8'))

    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(self.analyst)

    def import_snapshot(self, snapshot, **headers):
        response = self.client.post(ENDPOINT, snapshot, format='json', **headers)
        self.assertEqual(response.status_code, 201, response.data)
        return response.data

    def compare(self, before, after):
        return self.client.get(f'{ENDPOINT}/compare', {'before': before, 'after': after})

    def test_detail_returns_one_normalized_snapshot_for_analysts_and_admins(self):
        before = self.import_snapshot(self.baseline)
        self.import_snapshot(self.reviewed)
        self.assertNotIn('rules', before)
        self.assertNotIn('acls', before)
        expected = {
            **before, 'schema_version': 1, 'rules': self.baseline['rules'],
            'acls': sorted(self.baseline['acls'], key=lambda acl: acl['name']),
        }
        path = f"{ENDPOINT}/{before['id']}"
        for user in [self.analyst, self.admin]:
            self.client.force_authenticate(user)
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), expected)
            self.assertIn('no-store', response['Cache-Control'])
            self.assertIn('private', response['Cache-Control'])
        self.assertEqual(self.client.get(f'{ENDPOINT}/9999').status_code, 404)
        for method in ['post', 'patch', 'put', 'delete']:
            self.assertEqual(getattr(self.client, method)(path).status_code, 405)
        for user in [self.viewer, None]:
            self.client.force_authenticate(user)
            self.assertEqual(self.client.get(path).status_code, 403)
            self.assertEqual(self.client.get(f'{ENDPOINT}/9999').status_code, 403)

    def test_comparison_reports_rules_acl_membership_and_order(self):
        before = self.import_snapshot(self.baseline)
        after = self.import_snapshot(self.reviewed)
        response = self.compare(before['id'], after['id'])
        self.assertEqual(response.status_code, 200)
        self.assertIn('no-store', response['Cache-Control'])
        self.assertEqual(response.data['after']['imported_by'], self.analyst.username)
        rules = response.data['rules']
        self.assertTrue(rules['order_changed'])
        self.assertEqual(rules['before_order'][:2], ['check-safe-ports', 'block-domains'])
        self.assertEqual(rules['after_order'][:2], ['block-domains', 'check-safe-ports'])
        self.assertEqual([rule['id'] for rule in rules['added']], ['block-maintenance'])
        self.assertEqual([rule['id'] for rule in rules['removed']], ['allow-legacy'])
        self.assertEqual(rules['modified'][0]['after']['conditions'][-1], 'inventory_clients')
        acls = response.data['acls']
        self.assertEqual(acls['removed'][0]['name'], 'legacy_macs')
        self.assertEqual(acls['modified'][0]['added_entries'], ['.retired-service.example.test'])
        self.assertEqual(acls['modified'][0]['removed_entries'], ['.old-demo.example.test'])
        listing = self.client.get(ENDPOINT).data
        self.assertEqual([item['version'] for item in listing], ['reviewed', 'baseline'])
        self.assertNotIn('rules', listing[0])

    def test_addition_and_acl_entry_order_do_not_create_false_diffs(self):
        baseline = deepcopy(self.baseline)
        baseline['acls'][0]['entries'].append('.another-example.test')
        before = self.import_snapshot(baseline)
        revised = deepcopy(baseline)
        revised['version'] = 'one-insertion'
        revised['rules'].insert(2, {'id': 'log-review', 'action': 'deny', 'conditions': ['maintenance_clients']})
        revised['acls'][0]['entries'].reverse()
        revised['acls'].reverse()
        after = self.import_snapshot(revised)
        result = self.compare(before['id'], after['id']).data
        self.assertFalse(result['rules']['order_changed'])
        self.assertEqual(result['acls'], {'added': [], 'removed': [], 'modified': []})

    def test_retry_keeps_attribution_and_rejects_reuse_of_version(self):
        before = self.import_snapshot(self.baseline)
        self.client.force_authenticate(self.admin)
        retry = self.client.post(ENDPOINT, self.baseline, format='json')
        self.assertEqual(retry.status_code, 200)
        self.assertEqual(retry.data, before)
        changed = deepcopy(self.baseline)
        changed['rules'].reverse()
        result = self.client.post(ENDPOINT, changed, format='json')
        self.assertEqual(result.status_code, 409)
        self.assertEqual(FirewallPolicySnapshot.objects.count(), 1)

    def test_access_csrf_and_comparison_scope(self):
        before = self.import_snapshot(self.baseline)['id']
        other = self.import_snapshot({**self.reviewed, 'policy': 'other-proxy'})['id']
        self.assertEqual(self.compare(before, before).status_code, 400)
        self.assertEqual(self.compare(before, other).status_code, 400)
        self.assertEqual(self.compare(before, -1).status_code, 400)
        self.assertEqual(self.compare(before, 9999).status_code, 404)
        for user in [self.viewer, None]:
            self.client.force_authenticate(user)
            self.assertEqual(self.client.get(ENDPOINT).status_code, 403)
            self.assertEqual(self.client.post(ENDPOINT, self.reviewed, format='json').status_code, 403)
            self.assertEqual(self.compare(before, other).status_code, 403)
        self.client = APIClient(enforce_csrf_checks=True)
        self.client.force_login(self.analyst)
        self.assertEqual(self.client.post(ENDPOINT, self.reviewed, format='json').status_code, 403)
        csrf = self.client.get('/auth/session').json()['csrf_token']
        self.import_snapshot(self.reviewed, HTTP_X_CSRFTOKEN=csrf)

    def test_rejects_invalid_input_without_writing(self):
        for changes in [
            {'schema_version': 2}, {'exported_at': '2026-12-01T10:00:00'},
            {'rules': [self.baseline['rules'][0]] * 2}, {'acls': [self.baseline['acls'][0]] * 2},
            {'rules': [{**self.baseline['rules'][0], 'action': 'unknown'}]}, {'unexpected': 'extra'},
        ]:
            with self.subTest(changes=list(changes)):
                result = self.client.post(ENDPOINT, {**self.baseline, **changes}, format='json')
                self.assertEqual(result.status_code, 400)
        for raw in ('{"rules":', '[' * 2000 + '0' + ']' * 2000):
            self.assertEqual(self.client.post(ENDPOINT, raw, content_type='application/json').status_code, 400)
        oversized = ' ' * (MAX_SNAPSHOT_BYTES + 1)
        self.assertEqual(self.client.post(ENDPOINT, oversized, content_type='application/json').status_code, 413)
        self.assertFalse(FirewallPolicySnapshot.objects.exists())
