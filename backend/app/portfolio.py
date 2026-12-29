"""A fictional shift handover. All event times and case notes refer to UTC."""
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from django.contrib.auth import get_user_model

from .accounts import set_role
from .investigations import snapshot
from .models import (
    AuditEntry,
    DetectionFinding,
    Investigation,
    InvestigationNote,
    LoginEvent,
)
from .portfolio_evidence import attach_inventory_evidence
from .services import ingest_login

ENTRA = 'Microsoft Entra ID'
SAMBA = 'Samba · fs-fin-02'
VPN = 'GlobalProtect VPN'
INVENTORY = 'E Corp Inventory'
FINANCE = ('elena.rossi', 'jonas.kern', 'leila.haddad', 'nina.shah', 'felix.wu', 'maja.lind')
ENGINEERING = ('theo.kim', 'alina.reed', 'noah.klein', 'ines.costa', 'joel.ng', 'sara.holm')
OPERATIONS = ('omar.ali', 'kai.berg', 'leon.patel', 'zoe.martin', 'nia.okafor', 'ida.weiss')


def when(day, hour, minute):
    return datetime(2026, 12, day, hour, minute, tzinfo=UTC)


@dataclass(frozen=True)
class Scenario:
    start: datetime
    ip: str
    service: str
    accounts: tuple[str, ...]
    results: str  # F = failure, S = success, in arrival order
    spacing: int
    title: str
    analyst: str = ''
    notes: tuple[str, ...] = ()
    disposition: str = ''
    resolution: str = ''


SCENARIOS = (
    Scenario(
        when(7, 7, 15), '192.0.2.61', SAMBA, ('svc-fs-backup',), 'S' * 11, 4,
        'Samba backup opened eleven sessions', 'nora.chen',
        ('All eleven connections used the backup account on fs-fin-02. They completed in 40 seconds without a failure.',
         'Storage matched 192.0.2.61 to the recovery worker in CHG-4812. The restore drill opened one session per share.'),
        'benign', 'The approved restore drill accounts for all eleven sessions. Keep the rate rule in place for other clients.',
    ),
    Scenario(
        when(8, 9, 12), '192.0.2.72', SAMBA, ('svc-ledger-sync',), 'FFFFFF', 30,
        'Samba rejected the ledger sync after rotation', 'emil.kovac',
        ('Six failures came from the ledger worker at 30-second intervals. No employee accounts appear in this window.',
         'Finance IT confirmed the worker still had the previous credential after CHG-4820. It reloaded the current value at 09:23 UTC. The 09:24 sync succeeded.'),
        'benign', 'A stale service credential caused the retries. Finance verified the ledger export and added a post-rotation sync check.',
    ),
    Scenario(
        when(9, 13, 6), '203.0.113.43', VPN, ENGINEERING, 'FFFFFF', 25,
        'VPN failures across six engineering accounts', 'samira.bell',
        ('A single source tried six different staff accounts. None of the six attempts succeeded. Desktop support found no planned remote-access test.',
         'The identity team confirmed the employees did not initiate these requests. Network operations blocked the source under INC-2408. No later sign-in from it appears in the sample.'),
        'true_positive', 'Confirmed unauthorized sign-in attempts. No successful VPN session was observed from this source. The team kept the affected accounts under review.',
    ),
    Scenario(
        when(10, 11, 15), '192.0.2.88', INVENTORY, ('svc-stock-client',), 'FSSSFSSSFSS', 5,
        'Inventory client repeatedly renewed its session', 'nora.chen',
        ('The warehouse client retried three times among eight successful sign-ins. The first burst followed the warehouse proxy rollout by 15 minutes.',
         'The proxy now accepts the new client subnet. That timing alone cannot explain the retries. Ask the application team for the session expiry logs from 11:15 UTC.'),
    ),
    Scenario(
        when(11, 9, 4), '198.51.100.96', 'Microsoft Teams', OPERATIONS + ENGINEERING[:5], 'S' * 11, 4,
        'Teams sign-ins surged after office reconnect', 'emil.kovac',
        ('Eleven people signed in through the same office gateway in 40 seconds. No account repeated and no authentication failed.',
         'Workplace IT confirmed the conference floor reconnected at 09:04 UTC after switch maintenance under CHG-4838.'),
        'benign', 'The shared gateway combined independent Teams sign-ins into one burst. Check the number of distinct users before escalating a similar rate alert.',
    ),
    Scenario(
        when(11, 13, 18), '203.0.113.57', ENTRA, FINANCE, 'FFFFFF', 24,
        'Microsoft Entra ID failures across Finance', 'samira.bell',
        ('Six Finance accounts failed once each between 13:18 and 13:20 UTC. The rule groups attempts by source IP. The pattern is consistent with a password spray, but these logs do not show which password was used.',
         'Source history shows a successful sign-in for elena.rossi at 13:22 UTC from the same IP. It arrived after the alert. Her earlier activity used different sources.',
         'Identity Operations is checking the device and MFA record for the 13:22 session under INC-2416. Contact Elena through the staff directory before deciding whether the session was authorized.'),
    ),
    Scenario(
        when(11, 14, 45), '192.0.2.94', 'GitLab', ('svc-ci-runner',), 'S' * 11, 5,
        'GitLab runner exceeded the sign-in rate',
    ),
)


def ordinary_activity():
    """Five workdays with staggered shifts, shared gateways and occasional corrected mistakes."""
    for day in range(7, 12):
        for team, (people, tools) in enumerate((
            (FINANCE, (SAMBA, 'SharePoint Online')),
            (ENGINEERING, ('GitLab', 'Grafana')),
            (OPERATIONS, (INVENTORY, 'SharePoint Online')),
        )):
            for position, account in enumerate(people):
                index = team * 6 + position
                ip = f'198.51.100.{10 + team * 10 + position % 3}'
                start = when(day, 7, 0) + timedelta(minutes=(index * 17 + day * 11) % 85)
                if (day + index) % 4 == 0:
                    ip = f'192.0.2.{110 + index}'
                    yield LoginEvent(timestamp=start - timedelta(minutes=3), ip_address=ip,
                                     username=account, service=VPN, success=True)
                for step, (minutes, service) in enumerate((
                    (0, ENTRA), (7, 'Exchange Online'), (53, tools[0]),
                    (146, 'Microsoft Teams'), (257, tools[1]), (382, tools[0]),
                )):
                    at = start + timedelta(minutes=minutes + (step * index * day) % 23, seconds=index * 3)
                    if step == 0 and (day + index) % 7 == 0:
                        yield LoginEvent(timestamp=at - timedelta(seconds=18), ip_address=ip,
                                         username=account, service=service, success=False)
                    yield LoginEvent(timestamp=at, ip_address=ip, username=account, service=service, success=True)
        for minute, user, service, ip in (
            (12, 'svc-fs-backup', SAMBA, '192.0.2.61'),
            (38, 'svc-stock-client', INVENTORY, '192.0.2.88'),
            (46, 'svc-ledger-sync', SAMBA, '192.0.2.72'),
            (54, 'svc-ci-runner', 'GitLab', '192.0.2.94'),
        ):
            yield LoginEvent(timestamp=when(day, 6, minute), ip_address=ip, username=user, service=service, success=True)


def replay_sign_ins():
    # Batch ordinary sources for quick startup. All activity on incident IPs uses the
    # ingestion path, including the subsequent logins outside the frozen evidence.
    attempts = list(ordinary_activity())
    for item in SCENARIOS:
        for index, result in enumerate(item.results):
            attempts.append(LoginEvent(
                timestamp=item.start + timedelta(seconds=index * item.spacing), ip_address=item.ip,
                username=item.accounts[index % len(item.accounts)], service=item.service, success=result == 'S',
            ))
    attempts.extend([
        LoginEvent(timestamp=when(8, 9, 24), ip_address='192.0.2.72', username='svc-ledger-sync', service=SAMBA, success=True),
        LoginEvent(timestamp=when(11, 13, 22), ip_address='203.0.113.57', username='elena.rossi', service=ENTRA, success=True),
    ])
    sources = {item.ip for item in SCENARIOS}
    pending = []
    for event in sorted(attempts, key=lambda row: row.timestamp):
        if event.ip_address not in sources:
            pending.append(event)
            continue
        if pending:
            LoginEvent.objects.bulk_create(pending)
            pending.clear()
        ingest_login({'ip': event.ip_address, 'username': event.username, 'service': event.service,
                      'success': event.success}, occurred_at=event.timestamp)

    if pending:
        LoginEvent.objects.bulk_create(pending)


def dated(model, at, **fields):
    """Backdate only synthetic records whose creation time Django normally assigns."""
    obj = model.objects.create(**fields)
    obj.created_at = at
    obj.save(update_fields=['created_at'])
    return obj


def record_case(item, dispatcher, owner):
    finding = DetectionFinding.objects.get(ip_address=item.ip)
    opened = finding.detected_at + timedelta(minutes=1)
    case = dated(Investigation, opened, finding=finding, title=item.title, severity=finding.severity)
    dated(AuditEntry, opened, investigation=case, actor=dispatcher.username,
          actor_user=dispatcher, action='created', after=snapshot(case))
    changed = opened
    if owner:
        before = snapshot(case)
        case.owner_user, case.owner = owner, owner.username
        case.status = 'investigating'
        case.revision += 1
        changed += timedelta(minutes=2)
        dated(AuditEntry, changed, investigation=case, actor=owner.username, actor_user=owner,
              action='updated', before=before, after=snapshot(case))
        for index, text in enumerate(item.notes):
            at = changed + timedelta(minutes=4 + index * 10)
            author = owner if index != 1 else dispatcher
            note = dated(InvestigationNote, at, investigation=case, author=author.username, author_user=author, text=text)
            dated(AuditEntry, at, investigation=case, actor=author.username, actor_user=author,
                  action='note_added', after={'note_id': note.pk})
        if item.service == INVENTORY:
            attach_inventory_evidence(case, owner)
        if item.disposition:
            before = snapshot(case)
            changed += timedelta(minutes=35)
            case.status, case.resolved_at = 'resolved', changed
            case.disposition, case.closure_reason = item.disposition, item.resolution
            case.revision += 1
            dated(AuditEntry, changed, investigation=case, actor=owner.username, actor_user=owner,
                  action='resolved', before=before, after=snapshot(case))
    case.save()
    Investigation.objects.filter(pk=case.pk).update(updated_at=changed)


def seed_ecorp(*, interactive=False):
    analysts = {}
    for username in ('maya.park', 'nora.chen', 'emil.kovac', 'samira.bell'):
        first, last = username.split('.')
        user = get_user_model().objects.create_user(username=username, first_name=first.title(), last_name=last.title())
        set_role(user, 'analyst')
        analysts[username] = user
    replay_sign_ins()
    for item in SCENARIOS:
        record_case(item, analysts['maya.park'], analysts[item.analyst] if item.analyst else None)
    if interactive:
        # Leave these findings unclaimed so visitors can start their own cases.
        for service, account, ip, minute, success, count in (
            ('Grafana', 'svc-metrics', '192.0.2.145', 5, True, 11),
            ('SharePoint Online', 'svc-records-index', '192.0.2.146', 12, False, 6),
        ):
            for index in range(count):
                ingest_login({'service': service, 'username': account, 'ip': ip, 'success': success},
                             occurred_at=when(11, 15, minute) + timedelta(seconds=index * 4))
