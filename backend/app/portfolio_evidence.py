"""Fictional, offline source records for the warehouse investigation."""
import hashlib
import json
from datetime import UTC, datetime, timedelta

from .firewall_policies import SNAPSHOT_FIELDS, SnapshotInput
from .models import FirewallPolicySnapshot, InvestigationEvidence, ScannerReport
from .scanner_reports import DIVIDER, SUMMARY_DIVIDER, read_report

INVENTORY_REPORT = f"""SCAN REPORT — https://inventory.ecorp.example
2026-12-10 11:24:00
{DIVIDER}
[!] WARN: Session responses use a different cache policy from the inventory application baseline. (Low)
[+] INFO: The application redirects visitors to the corporate sign-in page. (None)
{SUMMARY_DIVIDER}
Summary - High: 0  Medium: 0  Low: 1
{DIVIDER}
"""


def proxy_snapshot(analyst, version, exported_at, clients):
    data = SnapshotInput(data={
        'schema_version': 1, 'policy': 'warehouse-proxy', 'version': version,
        'exported_at': exported_at.isoformat(),
        'rules': [
            {'id': 'inventory', 'action': 'allow', 'conditions': ['warehouse', 'inventory']},
            {'id': 'default-deny', 'action': 'deny', 'conditions': ['all']},
        ],
        'acls': [
            {'name': 'inventory', 'type': 'dstdomain', 'entries': ['inventory.ecorp.example']},
            {'name': 'warehouse', 'type': 'src', 'entries': clients},
        ],
    })
    data.is_valid(raise_exception=True)
    return FirewallPolicySnapshot.objects.create(
        imported_by=analyst, **{key: data.validated_data[key] for key in SNAPSHOT_FIELDS},
    )


def attach_inventory_evidence(case, analyst):
    rollout = datetime(2026, 12, 10, 11, tzinfo=UTC)
    original = ['192.0.2.64/28']
    before = proxy_snapshot(analyst, 'v17', rollout - timedelta(days=1), original)
    after = proxy_snapshot(analyst, 'v18', rollout, [*original, '192.0.2.80/28'])
    FirewallPolicySnapshot.objects.filter(pk__in=[before.pk, after.pk]).update(imported_at=rollout + timedelta(minutes=21))
    comparison = InvestigationEvidence.objects.create(
        investigation=case, attached_by=analyst, policy_before=before, policy_after=after,
        note='v18 added the warehouse client subnet containing 192.0.2.88. The inventory destination stayed the same.',
    )
    InvestigationEvidence.objects.filter(pk=comparison.pk).update(attached_at=rollout + timedelta(minutes=22))

    parsed = read_report(INVENTORY_REPORT)
    report = ScannerReport.objects.create(
        **parsed, fingerprint=hashlib.sha256(json.dumps(parsed, sort_keys=True).encode()).hexdigest(),
        imported_by=analyst, finding_count=len(parsed['findings']),
    )
    ScannerReport.objects.filter(pk=report.pk).update(imported_at=rollout + timedelta(minutes=25))
    link = InvestigationEvidence.objects.create(
        investigation=case, attached_by=analyst, scanner_report=report, scanner_finding_index=0,
        note='Compare the session policy with the previous release. The report alone cannot establish why the client retried.',
    )
    InvestigationEvidence.objects.filter(pk=link.pk).update(attached_at=rollout + timedelta(minutes=26))
