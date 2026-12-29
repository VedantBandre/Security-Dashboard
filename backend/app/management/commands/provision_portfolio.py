"""Initialize a disposable portfolio database once, without resetting records."""
import os

from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from app.accounts import set_role
from app.models import (
    AuditEntry,
    DemoDataset,
    DetectionCursor,
    DetectionFinding,
    FirewallPolicySnapshot,
    LoginEvent,
    ScannerReport,
)
from app.portfolio import seed_ecorp


class Command(BaseCommand):
    help = 'Provision synthetic portfolio accounts, events, and cases once, only in an empty database.'

    def add_arguments(self, parser):
        parser.add_argument('--restore-saved-demo', action='store_true',
                            help='Restore the saved synthetic portfolio including investigation evidence.')

    @transaction.atomic
    def handle(self, *args, **options):
        restore_saved_demo = options['restore_saved_demo']
        _, created = DemoDataset.objects.get_or_create(
            key='portfolio-v1', defaults={'organization': '' if restore_saved_demo else 'E Corp'},
        )
        if not created:
            self.stdout.write('Portfolio dataset already initialized; existing records and passwords retained.')
            return
        User = get_user_model()
        if User.objects.exists() or LoginEvent.objects.exists() or DetectionFinding.objects.exists():
            raise CommandError('Portfolio provisioning requires an empty database; existing data was not changed.')
        if any(model.objects.exists() for model in (DetectionCursor, ScannerReport, FirewallPolicySnapshot)):
            raise CommandError('Demo restoration requires an empty database; existing data was not changed.')
        passwords = {}
        for name in ['PORTFOLIO_ADMIN_PASSWORD', 'PORTFOLIO_VIEWER_PASSWORD']:
            password = os.environ.get(name, '')
            try:
                validate_password(password)
            except ValidationError as error:
                raise CommandError(f'{name}: {" ".join(error.messages)}') from error
            passwords[name] = password
        if passwords['PORTFOLIO_ADMIN_PASSWORD'] == passwords['PORTFOLIO_VIEWER_PASSWORD']:
            raise CommandError('Administrator and public Viewer passwords must be different.')
        admin = User.objects.create_user(username='portfolio-admin', password=passwords['PORTFOLIO_ADMIN_PASSWORD'])
        set_role(admin, 'admin')
        viewer = User.objects.create_user(username='portfolio-viewer', password=passwords['PORTFOLIO_VIEWER_PASSWORD'])
        set_role(viewer, 'viewer')
        if restore_saved_demo:
            # The original archive uses this natural key for attribution.
            analyst = User.objects.create_user(username='demo-analyst', first_name='Demo', last_name='Analyst')
            set_role(analyst, 'analyst')
            call_command('loaddata', 'saved_portfolio_demo', verbosity=0)
            history = list(AuditEntry.objects.all())
            # The audit JSON stores numeric owner IDs alongside the account name.
            for entry in history:
                for state in (entry.before, entry.after):
                    if state.get('owner') == analyst.username:
                        state['owner_user_id'] = analyst.pk
            AuditEntry.objects.bulk_update(history, ['before', 'after'])
            self.stdout.write(self.style.SUCCESS('Saved synthetic portfolio restored, including investigation evidence.'))
            return
        seed_ecorp()
        self.stdout.write(self.style.SUCCESS(
            f'E Corp ready with {LoginEvent.objects.count()} synthetic events and {DetectionFinding.objects.count()} findings.'
        ))
