"""Generate the desktop practice fixture from synthetic data, never a site database."""

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
os.environ.update(DJANGO_SETTINGS_MODULE="config.settings", DJANGO_ENV="development",
                  DB_ENGINE="sqlite", DJANGO_ALLOWED_HOSTS="testserver", PORTFOLIO_MODE="false")


def generate():
    import django
    from django.conf import settings

    settings.DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
    django.setup()

    from django.contrib.auth import get_user_model
    from django.core.management import call_command
    from django.db import connection
    from rest_framework.test import APIClient

    from app.accounts import set_role
    from app.demo_workspace import OPERATOR
    from app.portfolio import seed_ecorp

    if connection.settings_dict["NAME"] != ":memory:":
        raise RuntimeError("The fixture generator requires a fresh in-memory database.")
    call_command("migrate", interactive=False, verbosity=0)
    actor = get_user_model().objects.create_user(username=OPERATOR, first_name="Alex", last_name="Morgan")
    set_role(actor, "admin")
    seed_ecorp(interactive=True)

    # In-process requests exercise the same serializers used by the hosted demo.
    client = APIClient()
    client.force_authenticate(actor)

    def read(path):
        result = client.get("/" + path)
        if result.status_code != 200:
            raise RuntimeError(f"Unexpected status for {path}: {result.status_code}")
        return result.json()

    def details(path):
        return [read(f"{path}/{row['id']}") for row in read(path)]

    cases = details("investigations")
    findings = details("findings")
    events = read("events")
    snapshots = details("firewall-snapshots")
    comparisons = [read(f"firewall-snapshots/compare?before={a['id']}&after={b['id']}")
                   for a in snapshots for b in snapshots if a["id"] != b["id"]]
    if (len(events), len(cases), len(findings), len(comparisons)) != (676, 7, 9, 2):
        raise RuntimeError("Review the interactive scenario before changing the training bundle.")
    analysts = [{k: row[k] for k in ("id", "username", "display_name")} for row in read("users/assignable")]
    return {
        "events": events, "findings": findings, "cases": cases, "analysts": analysts,
        "links": {row["id"]: read(f"investigations/{row['id']}/evidence") for row in cases},
        "reports": details("scanner-reports"), "snapshots": snapshots, "comparisons": comparisons,
    }


if __name__ == "__main__":
    target = ROOT / "desktop/fixtures/ecorp.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(generate(), ensure_ascii=False, sort_keys=True, indent=2) + "\n")
