#!/bin/sh
set -eu

# The public demo always starts with its bundled synthetic records in a new database.
umask 077
demo_directory=$(mktemp -d)
export DJANGO_ENV=portfolio-demo DB_ENGINE=sqlite PORTFOLIO_MODE=true WEB_CONCURRENCY=1
export PORTFOLIO_SQLITE_PATH="$demo_directory/dashboard.sqlite3"

if [ -z "${DJANGO_ALLOWED_HOSTS:-}" ]; then
    export DJANGO_ALLOWED_HOSTS="${RENDER_EXTERNAL_HOSTNAME:?Set an explicit hostname for the hosted demo}"
fi
if [ -z "${DJANGO_SECRET_KEY:-}" ]; then
    # Render generates a base64-encoded secret. Hex keeps its entropy and meets the settings length requirement.
    DJANGO_SECRET_KEY=$(python -c 'import base64, os; print(base64.b64decode(os.environ["PORTFOLIO_SECRET_SEED"], validate=True).hex())')
    export DJANGO_SECRET_KEY
fi

python manage.py migrate --noinput
python manage.py createcachetable
# Both files start from the newly migrated empty schema. No real account,
# login session or visitor data ever enters the interactive template.
export PORTFOLIO_DEMO_TEMPLATE="$demo_directory/template.sqlite3"
cp "$PORTFOLIO_SQLITE_PATH" "$PORTFOLIO_DEMO_TEMPLATE"
PORTFOLIO_SQLITE_PATH="$PORTFOLIO_DEMO_TEMPLATE" python manage.py provision_portfolio --interactive-template
python manage.py provision_portfolio
exec gunicorn --config gunicorn.conf.py config.wsgi:application
