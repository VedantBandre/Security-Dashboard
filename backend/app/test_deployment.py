import importlib.util
import os
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from django.core.exceptions import ImproperlyConfigured
from django.db import OperationalError
from django.test import SimpleTestCase, TestCase, override_settings


class ProductionConfigurationTests(SimpleTestCase):
    def environment(self):
        return {
            'DJANGO_ENV': 'production', 'DJANGO_SECRET_KEY': secrets.token_urlsafe(64),
            'DJANGO_ALLOWED_HOSTS': 'demo.example.com', 'DB_NAME': 'test', 'DB_USER': 'test',
            'DB_PASSWORD': secrets.token_urlsafe(32), 'DB_HOST': 'db.internal',
        }

    def load(self, env):
        with patch.dict(os.environ, env, clear=True):
            spec = importlib.util.spec_from_file_location('config._deployment_test_settings', Path(__file__).resolve().parent.parent / 'config' / 'settings.py')
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return vars(module)

    def test_production_requires_private_secret_explicit_hosts_and_postgres(self):
        for changes in [
            {'DJANGO_SECRET_KEY': ''}, {'DJANGO_SECRET_KEY': 'django-insecure-example'},
            {'DJANGO_ALLOWED_HOSTS': ''}, {'DJANGO_ALLOWED_HOSTS': '*'},
            {'DJANGO_ALLOWED_HOSTS': '.example.com'}, {'DB_ENGINE': 'sqlite'},
            {'DB_PASSWORD': ''}, {'DB_HOST': ''}, {'DJANGO_ENV': 'prod'},
        ]:
            with self.subTest(changes=changes), self.assertRaises(ImproperlyConfigured):
                self.load(self.environment() | changes)

    def test_production_security_and_shared_cache_defaults(self):
        settings = self.load(self.environment())
        self.assertFalse(settings['DEBUG'])
        for name in ['SECURE_SSL_REDIRECT', 'SESSION_COOKIE_SECURE', 'CSRF_COOKIE_SECURE']:
            self.assertTrue(settings[name], name)
        self.assertEqual(settings['DATABASES']['default']['OPTIONS']['sslmode'], 'require')
        self.assertEqual(settings['CACHES']['default']['BACKEND'], 'django.core.cache.backends.db.DatabaseCache')
        self.assertNotIn('SECURE_PROXY_SSL_HEADER', settings)
        self.assertFalse(settings['DJANGO_ALLOW_ALB_HEALTH_PROBE'])

    def test_alb_probe_flag_is_opt_in(self):
        self.assertTrue(self.load(self.environment() | {'DJANGO_ALLOW_ALB_HEALTH_PROBE': 'true'})[
            'DJANGO_ALLOW_ALB_HEALTH_PROBE'])
        with self.assertRaises(ImproperlyConfigured):
            self.load(self.environment() | {'DJANGO_ALLOW_ALB_HEALTH_PROBE': 'maybe'})

    def test_proxy_identity_requires_explicit_trust(self):
        with self.assertRaises(ImproperlyConfigured):
            self.load(self.environment() | {'DJANGO_PROXY_COUNT': '1'})
        settings = self.load(self.environment() | {'DJANGO_TRUST_PROXY': 'true', 'DJANGO_PROXY_COUNT': '1'})
        self.assertEqual(settings['SECURE_PROXY_SSL_HEADER'], ('HTTP_X_FORWARDED_PROTO', 'https'))
        self.assertEqual(settings['REST_FRAMEWORK']['NUM_PROXIES'], 1)

    def test_hosted_demo_uses_secure_settings_and_explicit_sqlite_file(self):
        filepath = str(Path(__file__).resolve().with_name('synthetic.sqlite3'))
        env = self.environment() | {
            'DJANGO_ENV': 'portfolio-demo', 'PORTFOLIO_MODE': 'true', 'PORTFOLIO_SQLITE_PATH': filepath,
        }
        settings = self.load(env)
        self.assertEqual(settings['DATABASES']['default']['NAME'], Path(filepath))
        self.assertEqual(settings['DATABASES']['default']['ENGINE'], 'django.db.backends.sqlite3')
        self.assertFalse(settings['DEBUG'])
        self.assertTrue(settings['SECURE_SSL_REDIRECT'])
        self.assertTrue(settings['SESSION_COOKIE_SECURE'])
        for changes in [
            {'PORTFOLIO_SQLITE_PATH': ''}, {'PORTFOLIO_SQLITE_PATH': 'relative.sqlite3'},
            {'DB_ENGINE': 'postgresql'}, {'PORTFOLIO_MODE': 'false'},
        ]:
            with self.subTest(changes=changes), self.assertRaises(ImproperlyConfigured):
                self.load(env | changes)

    def test_development_remains_local_sqlite(self):
        settings = self.load({})
        self.assertTrue(settings['DEBUG'])
        self.assertEqual(settings['DATABASES']['default']['ENGINE'], 'django.db.backends.sqlite3')
        self.assertFalse(settings['SESSION_COOKIE_SECURE'])


class DeploymentEndpointTests(TestCase):
    def test_health_checks_database_without_exposing_details(self):
        self.assertEqual(self.client.get('/health/').json(), {'status': 'ok'})
        with patch('config.views.connection.cursor', side_effect=OperationalError('private database details')):
            response = self.client.get('/health/')
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {'status': 'unavailable'})
        self.assertIn('no-store', response['Cache-Control'])

    @override_settings(DEBUG=False, ALLOWED_HOSTS=['demo.example.com'], SECURE_SSL_REDIRECT=True,
                       SECURE_PROXY_SSL_HEADER=('HTTP_X_FORWARDED_PROTO', 'https'),
                       SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
    def test_https_redirect_host_validation_and_secure_session_bootstrap(self):
        response = self.client.get('/auth/session', HTTP_HOST='demo.example.com')
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response['Location'], 'https://demo.example.com/auth/session')
        self.assertEqual(self.client.get('/health/', HTTP_HOST='demo.example.com').status_code, 200)
        response = self.client.get('/auth/session', HTTP_HOST='demo.example.com', HTTP_X_FORWARDED_PROTO='https')
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.cookies['security_dashboard_csrf']['secure'])
        response = self.client.get('/health/', HTTP_HOST='untrusted.example.com', HTTP_X_FORWARDED_PROTO='https')
        self.assertEqual(response.status_code, 400)

    def test_frontend_entry_is_uncached_and_does_not_swallow_api_routes(self):
        with TemporaryDirectory() as directory, override_settings(FRONTEND_DIST=Path(directory)):
            self.assertEqual(self.client.get('/').status_code, 503)
            Path(directory, 'index.html').write_text('<html>Built workspace</html>')
            response = self.client.get('/')
            self.assertEqual(response.status_code, 200)
            self.assertIn('no-store', response['Cache-Control'])
            self.assertEqual(b''.join(response.streaming_content), b'<html>Built workspace</html>')
            self.assertEqual(self.client.get('/events').status_code, 403)
            self.assertEqual(self.client.get('/unknown-api').status_code, 404)


@override_settings(DEBUG=False, ALLOWED_HOSTS=['demo.example.com'], SECURE_SSL_REDIRECT=True,
                   DJANGO_ALLOW_ALB_HEALTH_PROBE=True)
class AlbProbeTests(TestCase):
    def socket_environ(self, address=('10.0.0.10', 8000)):
        return {'gunicorn.socket': Mock(getsockname=Mock(return_value=address))}

    def test_matching_local_address_returns_uncached_database_readiness(self):
        for request_host, address in (
            ('10.0.0.10:8000', ('10.0.0.10', 8000)),
            ('10.0.0.10', ('10.0.0.10', 80)),
            ('[fd00::10]:8000', ('fd00::10', 8000, 0, 0)),
        ):
            with self.subTest(request_host=request_host):
                response = self.client.get('/health/', HTTP_HOST=request_host, SERVER_NAME='listener.invalid',
                                           **self.socket_environ(address))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json(), {'status': 'ok'})
                self.assertIn('no-store', response['Cache-Control'])

    def test_database_failure_returns_generic_503_to_the_probe(self):
        with patch('config.views.connection.cursor', side_effect=OperationalError('private database details')):
            response = self.client.get('/health/', HTTP_HOST='10.0.0.10:8000', **self.socket_environ())
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {'status': 'unavailable'})
        self.assertIn('no-store', response['Cache-Control'])

    def test_host_exception_is_limited_to_a_matching_get_probe(self):
        for request_host in ('untrusted.example.com', '10.0.0.11:8000', '10.0.0.10:8080', '10.0.0.10'):
            with self.subTest(request_host=request_host):
                self.assertEqual(self.client.get('/health/', HTTP_HOST=request_host, **self.socket_environ()).status_code, 400)
        for path in ('/', '/events', '/assets/test.css', '/health/extra'):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path, HTTP_HOST='10.0.0.10:8000', **self.socket_environ()).status_code, 400)
        self.assertEqual(self.client.post('/health/', HTTP_HOST='10.0.0.10:8000', **self.socket_environ()).status_code, 400)

    def test_forwarded_headers_and_wsgi_server_name_do_not_establish_the_local_address(self):
        response = self.client.get('/health/', HTTP_HOST='10.0.0.10:8000', SERVER_NAME='10.0.0.10',
                                   SERVER_PORT='8000', HTTP_X_FORWARDED_HOST='demo.example.com',
                                   HTTP_USER_AGENT='ELB-HealthChecker/2.0')
        self.assertEqual(response.status_code, 400)

    @override_settings(DJANGO_ALLOW_ALB_HEALTH_PROBE=False)
    def test_other_hosts_still_fail_when_the_option_is_disabled(self):
        response = self.client.get('/health/', HTTP_HOST='10.0.0.10:8000', **self.socket_environ())
        self.assertEqual(response.status_code, 400)
