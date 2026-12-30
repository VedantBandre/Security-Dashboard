# <img src="frontend/src/assets/shield-check.png" alt="" width="32" height="32"> Security Dashboard

**[Open the live demo](https://ecorp-dashboard.vercel.app/)** · [Run locally](#quick-start) · [API reference](#architecture-and-api) · [Screenshots](docs/screenshots/README.md) · [![CI](https://github.com/VedantBandre/Security-Dashboard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/VedantBandre/Security-Dashboard/actions/workflows/ci.yml)

Security Dashboard is a React and Django app for investigating unusual sign-ins. It preserves the events that triggered each alert so analysts can compare them with later activity, attach evidence and explain their decisions.

Choose **Explore demo** to join the fictional E Corp security team without an account. You get a temporary workspace with **676 sign-ins across nine services**, seven cases and two findings waiting for review.

[![Finance case in the dark case inbox. Six failed sign-ins from one IP triggered an alert on the sixth attempt.](docs/screenshots/cases.png)](https://ecorp-dashboard.vercel.app/)

## Try the live demo

**Why does the Finance case show six events when the source has seven?**

1. Open **Cases → #006**. The **Evidence** tab shows six failed sign-ins from `203.0.113.57`, one for each Finance account. The sixth failure triggered the alert at 13:20 UTC.
2. Select **Source history**. The newest row shows `elena.rossi` signing in successfully at 13:22 UTC. It happened after the alert, so the case still shows the original six failures.
3. Return to the case and open **Notes**. The analyst still needs device and multifactor authentication records to determine who signed in.

**Try a case of your own.** Choose **New case**, then **Review finding** for `192.0.2.146`. Give the SharePoint investigation a title, then select **Open investigation → Start investigation**. Assign an analyst in **Manage** and add a note. [Follow the full E Corp walkthrough](docs/ECORP.md).

> Use fictional data only. In-app **Refresh** keeps your work. Reloading the page, signing out or choosing **Interactive demo → Reset demo** discards your changes across tabs in the same browser session. Downloaded files remain on your device.

## Workspace guide

Use the header search to find cases and events by ID, IP address or text. Try [searching for `Inventory`](docs/screenshots/search.png), `#4` or `elena.rossi`. The theme button switches between light and dark mode. Your browser remembers the setting.

| Page | What to try |
| --- | --- |
| [Cases](docs/screenshots/investigation.png) | Search by title, IP, ID or owner. Filter by status and severity. Compare the original evidence with notes, linked records and the decision history. |
| [Events](docs/screenshots/events.png) | Filter by result, detection flag and time range. Open **Details** for the raw record or follow the source IP. |
| [Alerts](docs/screenshots/findings.png) | Compare **Flagged events** with **Findings**. Review the matching events, rule version, threshold and time window. |
| [Monitoring](docs/screenshots/monitoring-demo.png) | Replay 11 synthetic sign-ins, inspect a saved packet header and link a connection to the Inventory case. Available in the interactive demo. |
| [Scanner reports](docs/screenshots/scanner-reports.png) | Choose **Load sample report → Import report** in the demo. Attach a specific finding from the case’s **Evidence** tab. |
| [Firewall policies](docs/screenshots/firewall-review.png) | Test a request, compare two policy versions or try **New Squid draft**. Save a snapshot to compare it later. |
| [Accounts](docs/screenshots/accounts.png) | Assign roles, deactivate or reactivate an account, and review access changes. Practice accounts cannot sign in. |

Select a username in case evidence to see [its sign-ins grouped by source IP](docs/screenshots/account-view.png). A related case can involve other accounts that used the same address. On phones, **Case inbox** returns to the list.

### Investigate the Inventory client

The Inventory client made 11 sign-in attempts in 50 seconds. Eight succeeded. The rate rule counts every attempt, so the burst still triggered a finding.

1. In **Monitoring**, press **Play**. Compare **CStockSync** with **CSharedNAT**. They share a source IP but have different destinations. Expand **Packet #1** in the TCP capture to check which connection matches.
2. Select **CStockSync**, enter a fictional reason and choose **Link connection**. Follow **Open Inventory case #4** and select **Review firewall diff**. Monitoring links stay in the current tab.
3. In **Firewall policies → Saved policies**, test **Inventory** against warehouse-proxy v17 and v18. Version 17 denies the request. Version 18 allows it because the added subnet `192.0.2.80/28` includes the client at `192.0.2.88`. That explains the policy decision. The cause of the retries still needs investigation.

The replay uses synthetic records. Scanner imports read saved text, and the [Squid simulator](docs/FIREWALL_POLICIES.md) evaluates rules locally. These tools never capture visitor traffic, contact a scan target or apply changes to a proxy.

<details>
<summary><strong>See the monitoring replay and the Squid draft editor</strong></summary>

![Inventory replay with eight successful sign-ins, three failures, connection timing and a saved packet header](docs/screenshots/monitoring-demo.png)

![Squid draft showing the first rule that denies a sample request to a blocked site](docs/screenshots/firewall-draft.png)

</details>

### Export results

- **Events** and **Alerts → Flagged events** export every filtered row as CSV, including rows beyond the current 25-row page. The file includes usernames and IP addresses. The exporter escapes fields that could be interpreted as spreadsheet formulas.
- In the interactive demo, **Cases → Evidence → Export redacted case summary** previews the JSON before download. It includes status, rule, times, counts and the opening, resolution and reopening timeline. It omits names, IPs, free text and raw evidence.

## Quick start

Use Git, Python 3.12 or 3.14 and Node.js 22.22.2+ in the 22.x series or 24.15+ in the 24.x series. The commands below use Bash and two terminals.

### 1. Start Django

```bash
git clone https://github.com/VedantBandre/Security-Dashboard.git
cd Security-Dashboard
python3.12 -m venv backend/venv
source backend/venv/bin/activate
python -m pip install -r backend/requirements.txt
python backend/manage.py migrate
python backend/manage.py createsuperuser
python backend/manage.py seed_demo --scenario brute-force --ip 203.0.113.50
python backend/manage.py runserver 127.0.0.1:8000
```

Substitute `python3.14` if needed. On Windows, activate the environment with `backend\venv\Scripts\Activate.ps1` in PowerShell. Migrations create `backend/db.sqlite3`, which persists across restarts. The seed command adds six fictional sign-ins and one finding to a fresh database.

### 2. Start React

Open the second terminal **at the repository root** and leave Django running.

```bash
npm --prefix frontend ci
npm --prefix frontend run dev
```

Open the URL Vite prints, usually [localhost:5173](http://localhost:5173). Sign in with the administrator account you created. Vite forwards API requests to Django on port 8000. **Explore demo** requires separate [portfolio setup](#portfolio-hosting).

### 3. Investigate the seeded activity

In **Alerts → Findings**, review the finding for `203.0.113.50`. Choose **Open investigation** and then **Start investigation**. Use **Manage** to [assign an owner and set severity](docs/screenshots/case-management.png). Add a note explaining how the sample was generated.

To close the case, select a disposition and enter a closure reason under **Manage → Resolve investigation**. **Reopen investigation** returns the case to Investigating and preserves the earlier decision in **History**.

<details>
<summary><strong>Generate more sample activity</strong></summary>

From the repository root with the backend environment active, run either command.

```bash
python backend/manage.py seed_demo --scenario normal --ip 198.51.100.10
python backend/manage.py seed_demo --scenario rate-abuse --ip 203.0.113.77
```

On fresh sources, `normal` adds three successes with no finding. `rate-abuse` adds eleven successes and a medium-severity finding. Every run appends records. Reusing an IP can combine events from different runs and trigger the cooldowns below.

</details>

## Detection behavior

The [ingestion service](backend/app/services.py) stores each reported login, then evaluates two [rules](backend/app/detection.py) for its source IP.

| Rule | Trigger | Severity | Cooldown per IP and rule |
| --- | --- | --- | --- |
| Brute force | 6 failures within 5 minutes | High | 5 minutes |
| Rate abuse | 11 attempts of any outcome within 60 seconds | Medium | 60 seconds |

When a rule fires, the dashboard flags **all stored events for that IP**, including earlier events. A finding preserves only the matching events in its detection window. Later activity leaves that snapshot intact. The cooldown limits duplicate findings, and resolving a case leaves the flags in place.

The dashboard records the IP address and login outcome supplied by the reporting client. It cannot verify the reported source or block a sign-in.

## Roles and access

Django checks permissions on each request. Regular accounts share one workspace. Administrators create accounts with an initial password and can review the latest 100 access changes. Deactivating an account preserves case attribution. The last active administrator must retain access.

| Capability | Viewer | Analyst | Administrator |
| --- | :---: | :---: | :---: |
| Read events, findings, cases, notes and history | ✓ | ✓ | ✓ |
| Filter events and export CSV | ✓ | ✓ | ✓ |
| Open, assign, annotate, resolve and reopen cases | — | ✓ | ✓ |
| Read and import scanner reports and firewall snapshots | — | ✓ | ✓ |
| Read and attach scanner findings and policy comparisons | — | ✓ | ✓ |
| Manage accounts and review access history | — | — | ✓ |
| Report login events through the API | — | — | ✓ |

The interactive demo gives you administrator controls inside a temporary copy. In **Accounts**, your own access controls are disabled. [See the Accounts screen](docs/screenshots/accounts.png).

## Architecture and API

Vite builds the [React workspace](frontend/src). The [Django REST Framework API](backend/app) handles authentication, detection, role checks and case history. Local development uses **SQLite**. The production configuration uses **PostgreSQL**.

```mermaid
flowchart LR
    A[Stored sign-ins] --> B[Rule match]
    B --> C[Flag source events]
    B -->|Outside cooldown| D[Finding]
    D --> E[Case]
    F[Scanner finding] --> E
    G[Policy comparison] --> E
    E --> H[Decision history]
```

Outside the saved demo, event lists and the case inbox refresh every five seconds. Use **Reload case** to refresh an open case. Event filtering, charts, pagination and CSV export run in the browser over the full event list. Demo time filters use the latest sample event as their clock.

<details>
<summary><strong>API routes, authentication and request formats</strong></summary>

These are the [Django application routes](backend/app/urls.py). Start with `GET /auth/session`, retain cookies and send the returned token as `X-CSRFToken` on writes. Use the replacement token returned after sign-in. Requests to an interactive guest copy also carry its `X-Demo-Workspace` identifier.

Sessions use HttpOnly cookies and last 12 hours. The login routes share a limit of 10 attempts per minute per client identity. The backend derives authorship from the session. Older, self-reported names are marked **Legacy label**.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/auth/session` | Read the current user, demo availability and CSRF token before or after sign-in |
| POST | `/auth/login`, `/auth/logout` | Start or end a session |
| POST | `/auth/demo-login` | Enter the sample workspace when enabled |
| POST | `/login-attempt` | Report `ip` and `success`, optionally `username` and `service` |
| GET | `/events`, `/suspicious`, `/stats` | List events, flagged events or totals |
| GET | `/findings`, `/findings/<id>` | List findings or retrieve captured evidence |
| GET, POST | `/investigations` | List cases or open one using `finding_id` |
| GET, PATCH | `/investigations/<id>` | Read or update a case |
| POST | `/investigations/<id>/notes` | Append a note using `text` |
| GET, POST | `/investigations/<id>/evidence` | List or attach restricted evidence |
| GET, POST | `/scanner-reports` | List the latest 25 reports or import UTF-8 `text/plain` up to 32 KiB |
| GET | `/scanner-reports/<id>` | Read the report and its findings |
| GET, POST | `/firewall-snapshots` | List the latest 25 versions or import [version 1 JSON](docs/FIREWALL_POLICIES.md) up to 64 KiB |
| GET | `/firewall-snapshots/<id>` | Read a saved policy version |
| GET | `/firewall-snapshots/compare` | Compare two versions of one policy using `before` and `after` IDs |
| GET | `/users/assignable` | List active analysts and administrators |
| GET, POST | `/users` | List or create accounts |
| PATCH | `/users/<id>` | Change `role` or `is_active` |
| GET | `/users/access-history` | Read account changes |
| GET | `/health/` | Check database readiness on the Django service |

**Cases.** The list accepts `status`, `severity`, `source` and exact `owner` filters. Opening the same finding twice returns its existing case. Use `owner_user` for an eligible account ID or `null`. Include the current `revision` on every PATCH. A stale revision returns HTTP 409. To resolve an investigating case, send `status` set to `resolved`, a `closure_reason` and a `disposition` of `true_positive`, `false_positive` or `benign`.

**Linked evidence.** Set `type` to `scanner_finding` with `report_id` and a zero-based `finding_index`, or to `firewall_comparison` with `before_id` and `after_id`. Each link accepts an optional `note` of up to 1,000 characters. Each case can hold up to 50 links.

**Separate origins.** To use a different backend, set `VITE_API_BASE` before starting or building the frontend. Configure exact origins in Django’s `CORS_ALLOWED_ORIGINS` and `CSRF_TRUSTED_ORIGINS`. Keep credentials enabled and review cookie and HTTPS settings before deploying.

</details>

## Portfolio hosting

The [public demo](https://ecorp-dashboard.vercel.app/) serves the React build on Vercel. Its [same-origin API relay](frontend/api/demo.js) forwards supported requests to the Django service on Render. Render can also serve the built frontend directly.

| Deployment | Data and access | Guide |
| --- | --- | --- |
| Interactive portfolio | A single Gunicorn worker creates a private, in-memory SQLite copy of the E Corp template for each guest session. | [Render SQLite setup](docs/RENDER-SQLITE.md) |
| Persistent workspace | Gunicorn serves the frontend and API with PostgreSQL storage. Optional portfolio visitors have read-only Viewer access. | [Container deployment](docs/DEPLOYMENT.md) · [Render with PostgreSQL](docs/RENDER.md) |

The interactive service keeps up to 24 copies per worker and accepts 100 write requests per copy. Copies can expire after 30 minutes idle, on eviction or when the worker restarts. [Monitoring](frontend/src/pages/MonitoringDemo.jsx) and [redacted JSON export](frontend/src/utils/caseExport.js) are specific to the interactive web demo.

Guest access is off by default. To provision a read-only portfolio, use an **empty, separate database** with the private password settings in the [hosting guide](docs/RENDER.md). Run `python backend/manage.py provision_portfolio` from the repository root and start Django with `PORTFOLIO_MODE=true`. Guest entry requires the `portfolio-v1` marker and an active `portfolio-viewer` with the Viewer role. Only enable guest access for synthetic data.

## Development and CI

From the repository root with the backend environment active, run the local checks below.

```bash
python -m pip install -r backend/requirements-dev.txt
ruff check backend
python backend/manage.py check
python backend/manage.py makemigrations --check --dry-run
python backend/manage.py test app --verbosity=2
pip-audit -r backend/requirements-dev.txt

npm --prefix frontend ci
npm --prefix frontend run lint
npm --prefix frontend test
npm --prefix frontend audit --audit-level=low
```

The frontend tests run Node tests, build the production bundle and exercise the built application with JSDOM. To inspect the build, keep Django running and use `npm --prefix frontend run preview`. Both Vite servers use the [local API proxy](frontend/vite.config.js).

[GitHub Actions](.github/workflows/ci.yml) runs on pushes, pull requests, manual dispatch and a weekly schedule.

| Check | Coverage |
| --- | --- |
| Python 3.12 and 3.14 | Ruff, Django configuration, fresh migrations, migration drift and backend tests |
| Node 22 and 24 | ESLint, production build and frontend tests |
| PostgreSQL 17 | Migrations and backend tests against PostgreSQL |
| Portfolio container | Docker image build and smoke tests for the PostgreSQL and SQLite configurations |
| Dependency security | `pip-audit` and `npm audit`, including development dependencies |

[Dependabot](.github/dependabot.yml) checks Python, npm and GitHub Actions dependencies weekly.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| **Explore demo** takes time to appear | The public backend may take a minute to start. Local development uses the administrator you created. |
| No events or findings | Run a seed command, clear filters and use **Refresh**. A recent finding for the same IP and rule may still be in its cooldown. |
| Missing tools or actions | Check [role permissions](#roles-and-access). Monitoring and case JSON export require the interactive demo. |
| Sign-in fails locally | Check the account is active. To reset its password, run `python backend/manage.py changepassword <username>`. |
| Connection or CSRF errors | Sign-in refreshes a stale CSRF token automatically once. If verification still fails, allow site cookies, keep Django on port 8000 and use the same Vite hostname throughout. |
| Missing tables after an update | Activate the backend environment and run `python backend/manage.py migrate`. |
| Conflicting case edits | Choose **Reload case**, review the latest revision and retry the edit. |

## Scope and next steps

The dashboard uses synchronous detection and a single shared workspace for regular accounts. Development defaults include debug mode, a public development key and local HTTP. Public deployments require private secrets, explicit hosts, HTTPS, trusted proxy settings and a backup plan for persistent data.

The [next scaling milestone](docs/ROADMAP.md#next-milestone-larger-datasets) moves event search, filtering, ordering and pagination to the server.

[GNU General Public License v3.0](LICENSE)
