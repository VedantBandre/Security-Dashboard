from django.urls import path

from .accounts import (
    AccessHistoryView,
    AssignableUsersView,
    UsersView,
    UserView,
    demo_login_view,
    login_view,
    logout_view,
    session_view,
)
from .firewall_policies import (
    FirewallComparisonView,
    FirewallSnapshotsView,
    FirewallSnapshotView,
)
from .investigation_evidence import InvestigationEvidenceView
from .investigations import (
    FindingsView,
    FindingView,
    InvestigationsView,
    InvestigationView,
    NotesView,
)
from .scanner_reports import ScannerReportsView, ScannerReportView
from .views import EventListView, LoginAttemptView, StatsView, SuspiciousEventsView

urlpatterns = [
    path('login-attempt', LoginAttemptView.as_view(), name='login-attempt'),
    path('events', EventListView.as_view(), name='events'),
    path('suspicious', SuspiciousEventsView.as_view(), name='suspicious'),
    path('stats', StatsView.as_view(), name='stats'),
]

urlpatterns += [
    path('findings', FindingsView.as_view(), name='findings'),
    path('findings/<int:pk>', FindingView.as_view(), name='finding'),
    path('investigations', InvestigationsView.as_view(), name='investigations'),
    path('investigations/<int:pk>', InvestigationView.as_view(), name='investigation'),
    path('investigations/<int:pk>/notes', NotesView.as_view(), name='investigation-notes'),
    path('investigations/<int:pk>/evidence', InvestigationEvidenceView.as_view(), name='investigation-evidence'),
    path('scanner-reports', ScannerReportsView.as_view(), name='scanner-reports'),
    path('scanner-reports/<int:pk>', ScannerReportView.as_view(), name='scanner-report'),
    path('firewall-snapshots', FirewallSnapshotsView.as_view(), name='firewall-snapshots'),
    path('firewall-snapshots/<int:pk>', FirewallSnapshotView.as_view(), name='firewall-snapshot'),
    path('firewall-snapshots/compare', FirewallComparisonView.as_view(), name='firewall-comparison'),
]

urlpatterns += [
    path('auth/session', session_view, name='auth-session'),
    path('auth/demo-login', demo_login_view, name='auth-demo-login'),
    path('auth/login', login_view, name='auth-login'),
    path('auth/logout', logout_view, name='auth-logout'),
    path('users/assignable', AssignableUsersView.as_view(), name='assignable-users'),
    path('users/access-history', AccessHistoryView.as_view(), name='access-history'),
    path('users', UsersView.as_view(), name='users'),
    path('users/<int:pk>', UserView.as_view(), name='user'),
]
