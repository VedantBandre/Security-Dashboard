from django.db import transaction

from .detection import record_findings
from .models import LoginEvent


@transaction.atomic
def ingest_login(data, *, occurred_at=None):
    """Only trusted internal replay can supply a historical clock."""
    event = LoginEvent.objects.create(
        service=data.get('service', ''), timestamp=occurred_at,
        ip_address=data['ip'], username=data.get('username', ''), success=data['success'],
    )
    if record_findings(data['ip'], now=occurred_at):
        LoginEvent.objects.filter(ip_address=data['ip']).update(is_suspicious=True)
        event.refresh_from_db()
    return event
