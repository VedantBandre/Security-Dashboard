from ipaddress import ip_address

from app import demo_workspace
from app.permissions import role_for
from django.conf import settings
from django.contrib.auth import logout
from django.http.request import split_domain_port

from .views import health


def matches_probe_address(request):
    # Gunicorn supplies the accepted socket in WSGI. Its listener can be bound
    # to 0.0.0.0, so SERVER_NAME may be a wildcard instead of the task address.
    connection = request.META.get('gunicorn.socket')
    if connection is None:
        return False
    host, port = split_domain_port(request.META.get('HTTP_HOST', ''))
    try:
        local_address = connection.getsockname()
        if not isinstance(local_address, tuple):
            return False
        address, local_port = local_address[:2]
        if ip_address(host.strip('[]')) != ip_address(address):
            return False
        return port == str(local_port) if port else local_port in {80, 443}
    except (OSError, ValueError):
        return False


class ValidateHostMiddleware:
    """Validate even public/static requests before a middleware can short-circuit."""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if (settings.DJANGO_ALLOW_ALB_HEALTH_PROBE and request.method == 'GET'
                and request.path_info == '/health/' and matches_probe_address(request)):
            return health(request)
        request.get_host()
        return self.get_response(request)


class PortfolioGuestMiddleware:
    """Revoke public sessions if demo access is disabled or the account gains privileges."""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        key = request.session.get('demo_workspace')
        supplied = request.headers.get(demo_workspace.HEADER)
        if supplied is not None and (not key or supplied != key):
            return demo_workspace.expired()
        if request.session.get('portfolio_guest'):
            if (not settings.PORTFOLIO_MODE or request.user.get_username() != 'portfolio-viewer'
                    or role_for(request.user) != 'viewer' or (key and not demo_workspace.available(key))):
                demo_workspace.discard(key)
                logout(request)
                if supplied:
                    return demo_workspace.expired()
            elif key and request.path_info not in ('/', '/health/') and not request.path_info.startswith('/auth/'):
                return demo_workspace.dispatch(request, key, self.get_response)
        elif key:
            return demo_workspace.expired()
        return self.get_response(request)
