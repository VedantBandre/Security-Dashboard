"""Short-lived private SQLite copies for the single-worker portfolio service."""
import secrets
import sqlite3
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from time import monotonic

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import connections
from django.db.backends.base.base import BaseDatabaseWrapper
from django.http import JsonResponse

OPERATOR = 'alex.morgan'
HEADER = 'X-Demo-Workspace'
MAX_WORKSPACES = 24
MAX_WRITES = 100
IDLE_SECONDS = 30 * 60


@dataclass
class Workspace:
    db: BaseDatabaseWrapper
    last_used: float
    writes: int = 0


# Render runs one synchronous worker. Keep the memory bound explicit, including
# under a local threaded test server. A worker restart invalidates all copies.
_pool = OrderedDict()
_lock = RLock()


def enabled():
    return bool(settings.PORTFOLIO_MODE and settings.PORTFOLIO_SQLITE_DEMO
                and settings.PORTFOLIO_DEMO_TEMPLATE and connections['default'].vendor == 'sqlite')


def discard(key):
    with _lock:
        item = _pool.pop(key, None)
        if item:
            # Django deliberately ignores close() on an in-memory SQLite wrapper.
            item.db.connection.close()


def sweep():
    while _pool:
        key, oldest = next(iter(_pool.items()))
        if oldest.last_used + IDLE_SECONDS > monotonic():
            break
        discard(key)


def available(key):
    with _lock:
        sweep()
        return enabled() and key in _pool


def start(previous=None):
    """The input is a separate, credential-free seed built before serving traffic."""
    if not enabled():
        raise RuntimeError('Interactive demo unavailable.')
    template = Path(settings.PORTFOLIO_DEMO_TEMPLATE).resolve()
    if template == Path(connections['default'].settings_dict['NAME']).resolve():
        raise RuntimeError('The shared database cannot be a demo template.')
    with _lock:
        sweep()
        db = connections['default'].copy()
        db.settings_dict['NAME'] = ':memory:'
        db.inc_thread_sharing()
        db.ensure_connection()
        try:
            source = sqlite3.connect(template.as_uri() + '?mode=ro', uri=True)
            try:
                source.backup(db.connection)
            finally:
                source.close()
            # Fail closed if pointed at a regular workspace or an incomplete seed.
            with db.cursor() as cursor:
                cursor.execute('SELECT COUNT(*) FROM auth_user WHERE password NOT LIKE %s', ['!%'])
                if cursor.fetchone()[0]:
                    raise RuntimeError('Credential-bearing demo template.')
                cursor.execute('SELECT COUNT(*) FROM auth_user WHERE username = %s AND is_staff AND is_active', [OPERATOR])
                if cursor.fetchone()[0] != 1:
                    raise RuntimeError('Invalid demo operator.')
                cursor.execute('SELECT COUNT(*) FROM django_session')
                if cursor.fetchone()[0]:
                    raise RuntimeError('Demo templates cannot contain sessions.')
                cursor.execute('PRAGMA max_page_count=2048')
        except Exception:
            db.connection.close()
            raise
        discard(previous)
        if len(_pool) >= MAX_WORKSPACES:
            discard(next(iter(_pool)))
        key = secrets.token_urlsafe(24)
        _pool[key] = Workspace(db, monotonic())
        return key


@contextmanager
def activate(key):
    """Route ORM operations and atomic blocks through the same request-local connection."""
    with _lock:
        if not available(key):
            raise RuntimeError('Demo workspace expired.')
        item = _pool[key]
        _pool.move_to_end(key)
        item.last_used = monotonic()
        shared = connections['default']
        connections['default'] = item.db
        try:
            yield item
        finally:
            connections['default'] = shared


def operator():
    return get_user_model().objects.get(username=OPERATOR, is_active=True, is_staff=True)


def expired():
    return JsonResponse({'detail': 'Demo session ended. Reload to start again.', 'code': 'demo_expired'}, status=403)


def dispatch(request, key, get_response):
    # The session selects the copy. A matching page identifier also prevents a
    # stale tab from making changes after reset or after a real account signs in.
    if request.headers.get(HEADER) != key or not available(key):
        return expired()
    with activate(key) as item:
        if request.method not in ('GET', 'HEAD', 'OPTIONS'):
            if item.writes >= MAX_WRITES:
                return JsonResponse({'detail': 'Demo edit limit reached. Reset the demo to continue.'}, status=429)
            item.writes += 1
        viewer = request.user
        request.user = operator()
        request.demo_workspace = True
        try:
            response = get_response(request)
            response['Cache-Control'] = 'private, no-store'
            return response
        finally:
            request.user = viewer
