# Security Dashboard

**An authentication monitoring and investigation workspace.**

[![CI](https://github.com/VedantBandre/Security-Dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/VedantBandre/Security-Dashboard/actions/workflows/ci.yml)

Security Dashboard is a SOC demo built with **React, Vite, Django REST Framework, and SQLite**. It turns reported login activity into searchable events, captures evidence when detection rules trigger, and lets analysts track investigations through to a recorded resolution.

[Open the live demo](https://ecorp-dashboard.vercel.app/) and select **Explore demo** to join E Corp’s fictional security team. Your private practice copy has 676 synthetic sign-ins across nine services, seven investigations, 13 analyst notes and two findings ready for you to investigate.

**Create a case** with **New case → Review finding → Open investigation**. Name it, assign an analyst, attach evidence and record a decision. Use fictional data only. Reload the page or choose **Interactive demo → Reset demo** to start over.

**Try Monitoring.** Replay 11 sign-ins, inspect a saved packet header and link a connection to the Inventory case. In **Firewall policies**, compare two versions of the warehouse proxy rules or try a draft with the sample requests.

**Try the Finance case.** Six Microsoft Entra ID sign-ins failed from the same IP. Open **Source history** to find a later success, then read **Notes** to see what the analyst still needs to confirm. [Follow the two-minute walkthrough](docs/ECORP.md).

![Interactive case inbox with the six events behind an alert](docs/screenshots/cases.png)

> Screenshots show the real application with synthetic accounts and documentation-range IP addresses.

## Contents

- [Feature map](#feature-map)
- [Quick start](#quick-start)
- [Generate demo activity](#generate-demo-activity)
- [Workspace guide](#workspace-guide)
- [Your first investigation](#your-first-investigation)
- [Roles and access](#roles-and-access)
- [Detection behavior](#detection-behavior)
- [Architecture and API](#architecture-and-api)
- [Portfolio hosting](#portfolio-hosting)
- [Development and CI](#development-and-ci)
- [Troubleshooting](#troubleshooting)
- [Scope and next steps](#scope-and-next-steps)

## Feature map

| Area | What you can do | Where to start |
| --- | --- | --- |
| Sign-in activity | See event counts, hourly activity and the busiest source IPs | **Events** |
| Monitoring | Replay synthetic events, inspect connections and packets, and link them to the Inventory case | **Explore demo → Monitoring** |
| Case summary | Preview and download redacted JSON with counts and a decision timeline | **Explore demo → Cases → Evidence** |
| Event exploration | Search, filter, page through results, inspect raw records, and export CSV | **Events → Details** |
| Suspicious activity | Review events flagged by the detection rules | **Alerts → Flagged events** |
| Detection evidence | Read the rule, threshold, observed count, time window, and captured events | **Alerts → Findings** |
| Case management | Open a case, assign an analyst, set severity, and track status | **Cases** |
| Decisions and history | Add attributed notes, resolve with a reason, and reopen cases | **Cases → Notes / Manage** |
| Portfolio walkthrough | Enter the synthetic demo without credentials and follow events, evidence, and case decisions | **Explore demo**, when enabled |
| Account administration | Provision accounts, change roles, deactivate access, and review access history | **Accounts**, administrator only |
| Appearance | Switch between light and dark mode; remember your choice locally | Top-right theme button |
| Quality checks | Run lint, tests, builds, migration checks, and dependency audits | Local checks and GitHub Actions |

```mermaid
flowchart LR
    A[Reported login attempts] --> B[Stored events]
    B --> C[Detection rules]
    C --> D[Flagged activity]
    C --> E[Finding with captured evidence]
    E --> F[Assigned investigation]
    F --> G[Analyst notes and decision history]
    G --> H[Resolution and closure reason]
    H -->|Reopen| F
```

## Quick start

### Requirements

- Python **3.12 or 3.14**, with virtual environment support.
- Node.js **22.22.2+ within 22.x**, or **24.15+ within 24.x**, with npm.
- Git and two terminal windows.

Clone the repository:

```bash
git clone https://github.com/VedantBandre/Security-Dashboard.git
cd Security-Dashboard
```

### 1. Start the backend

From the repository root:

```bash
python3.12 -m venv backend/venv
source backend/venv/bin/activate
python -m pip install -r backend/requirements.txt
python backend/manage.py migrate
python backend/manage.py createsuperuser
python backend/manage.py runserver 127.0.0.1:8000
```

Use `python3.14` instead if that is your installed supported Python. On Windows, activate with `backend\venv\Scripts\Activate.ps1` in PowerShell.

Keep this terminal running. Migrations create `backend/db.sqlite3`; it persists across restarts and is ignored by Git. The administrator username and password are the ones you choose during `createsuperuser`.

### 2. Start the frontend

In the second terminal:

```bash
cd Security-Dashboard/frontend
npm ci
npm run dev
```

If this terminal is already at the repository root, use `cd frontend` instead. Open the URL printed by Vite, normally **http://localhost:5173**. Its proxy forwards API requests to the backend on port 8000.

### 3. Sign in

Sign in with your administrator account. Use **Accounts** to create individual Analyst and Viewer accounts. There are no shared default login credentials.

![Sign-in screen with username and password fields](docs/screenshots/sign-in.png)

## Generate demo activity

In another terminal at the repository root, activate the backend environment and run:

```bash
source backend/venv/bin/activate
python backend/manage.py seed_demo --scenario normal --ip 198.51.100.10
python backend/manage.py seed_demo --scenario brute-force --ip 203.0.113.50
python backend/manage.py seed_demo --scenario rate-abuse --ip 203.0.113.77
```

| Scenario | Appended activity | Expected result on a fresh source |
| --- | --- | --- |
| `normal` | 3 successful attempts | Ordinary events |
| `brute-force` | 6 failed attempts | High-severity brute-force finding |
| `rate-abuse` | 11 successful attempts | Medium-severity rate-abuse finding |

The command **appends** data and never resets existing records. Reusing an IP can combine activity with earlier events and is subject to the finding cooldowns below. This command is a trusted local operator tool; network ingestion requires administrator authentication.

The Events view refreshes every five seconds outside the portfolio demo. Use **Refresh** to update it immediately; refresh the investigation queue when looking for a newly generated finding.

## Workspace guide

### Events: monitor and explore

The overview counts total, successful, failed and suspicious **events** and lists the busiest source IPs. The chart shows 24 hourly intervals. The portfolio demo shows 24 ten-minute intervals ending with the latest sample event. Its time filters also use the sample clock.

![Events overview with activity charts, source IPs, and searchable login events](docs/screenshots/events.png)

Use the event explorer to:

1. Search by IP address, username, service or event ID.
2. Combine result, detection flag, and time-range filters.
3. Browse 25-row pages.
4. Choose **Details** to view a record, including its raw JSON.
5. Drill into that source's events from the detail dialog.
6. Export the complete filtered result as CSV, including rows beyond the current page.

![Event inspection dialog showing the selected record and raw JSON](docs/screenshots/event-details.png)

Filtering, charts, and paging currently run in the browser over the API's full event list. CSV export escapes values that could be interpreted as spreadsheet formulas. If a refresh fails, the UI reports the error; previously displayed data may be stale.

### Suspicious: triage flagged activity

Open **Alerts** to see **Flagged events** first. Switch to **Findings** to review the rules behind them. The timeline shows up to eight sources from the latest 200 flagged events with timestamps. Select a lane to filter the table by source IP. The table and CSV export cover the full filtered result.

![Suspicious activity workspace with flagged login events](docs/screenshots/suspicious.png)

A flag indicates that a rule triggered for the source. It is a prompt for review, rather than proof that an individual event was malicious. Flags persist even after an investigation is resolved.

### Findings: understand why a rule fired

Open **Alerts → Findings**. Search the queue and filter by severity, then choose **Review finding**.

![Findings queue showing source IPs, severity, and evidence counts](docs/screenshots/findings.png)

The detail view records the rule version, threshold, observed count, detection window, and matching event snapshots. Evidence is captured at detection time; later logins do not extend that snapshot.

![Finding detail with the detection threshold and captured event evidence](docs/screenshots/finding-evidence.png)

Use **View source login history** to compare the evidence with broader activity. Analysts and administrators can choose **Open investigation**. If a case already exists, **View investigation** opens it; each finding has at most one case.

### Cases: coordinate the investigation

Switch to **Cases** to see case status and assigned owners. Search by title, source IP, or owner, and narrow the queue by severity and status.

Choose a case to open its evidence next to the inbox. On a phone, use **Case inbox** to return to the list. The header search opens case and event results on demand.

Select an account name in the evidence table to view its sign-ins by source IP. For a single account, **View account** opens the same view. Select a source to see cases for that IP. Those cases can also involve other accounts.

![Samba service account history with the ledger sync resolution](docs/screenshots/account-view.png)

Choose **Start investigation** and use **Manage** to assign an active analyst or administrator and adjust severity. Add notes describing the evidence you reviewed and your next steps. Notes and changes retain the authenticated author's identity and time.

![Inventory case with linked firewall and scanner evidence](docs/screenshots/investigation.png)

In [Firewall policies](docs/FIREWALL_POLICIES.md), test a request against a saved Squid policy, see which rule decides it and try a new version. The offline converter turns the companion firewall project's domain, port and device lists into a proposal. Saving or comparing versions leaves the live proxy unchanged.

To resolve an investigating case, open **Manage**, select **True positive**, **False positive**, or **Benign activity**, and supply a closure reason. The saved decision appears alongside the evidence and history.

![Resolved investigation with its recorded disposition and closure reason](docs/screenshots/resolution.png)

**Reopen investigation** returns a resolved case to Investigating. Its previous decision stays in history. Case links use `#investigations/<id>` and can be bookmarked; authentication is still required. If another analyst has saved a change first, reload the case before editing again.

### Accounts: manage workspace access

Administrators can create accounts with an initial password, change roles, deactivate accounts, and review the latest 100 access-history entries. Deactivation preserves case attribution. The backend prevents removal of the last active administrator.

![Accounts workspace with account provisioning, roles, and access history](docs/screenshots/accounts.png)

For password recovery, a local operator can run:

```bash
python backend/manage.py changepassword <username>
```

### Light and dark mode

The dashboard opens in dark mode on your first visit. Use the theme button at the top right of any screen, including sign-in, to switch modes. Your browser remembers your choice.

![Events workspace in dark mode](docs/screenshots/events-dark.png)

## Your first investigation

1. Generate the `brute-force` sample activity above.
2. In **Events**, search for `203.0.113.50` and inspect a failed attempt.
3. Open **Alerts → Findings**, refresh, and review the brute-force finding for that source.
4. Check the six captured failures and the five-minute detection window.
5. Choose **Open investigation**, assign an analyst account, and start investigating.
6. Add a note explaining what you observed and what you checked.
7. Resolve the case with a disposition and a reason supported by your review. For this synthetic exercise, explain that the attempts were generated by the demo command.
8. Return to **Cases** to confirm the saved status, or reopen it to continue the exercise.

## Roles and access

| Capability | Viewer | Analyst | Administrator |
| --- | :---: | :---: | :---: |
| Read events, findings, cases, notes, and case history | ✓ | ✓ | ✓ |
| Use event filters and CSV export | ✓ | ✓ | ✓ |
| Create and update cases, add notes, resolve and reopen | — | ✓ | ✓ |
| Manage accounts and review access history | — | — | ✓ |
| Ingest reported events through the API | — | — | ✓ |

Permissions are enforced by the backend, including after account changes affect an existing session. All accounts share one workspace; organization and tenant isolation are not implemented. Older self-reported attribution is marked **Legacy label** rather than being treated as a verified account identity.

Authentication uses Django sessions, HttpOnly session cookies, and CSRF protection. Sessions last 12 hours. Passwords and session tokens are not saved in browser local storage. Sign-in is limited to 10 attempts per minute per client identity. Development uses a process-local cache; production uses shared database-cache storage and requires deliberate proxy configuration.

## Detection behavior

| Rule | Trigger for one reported source IP | Severity | Finding cooldown |
| --- | --- | --- | --- |
| Brute force | More than 5 failed attempts within 5 minutes | High | 5 minutes |
| Rate abuse | More than 10 total attempts within 60 seconds | Medium | 60 seconds |

Ingestion validates and stores an event, then evaluates both rules. If either fires, **all stored events for that IP are flagged, including older events**. Flags do not automatically clear. Finding creation is limited per IP and rule during its cooldown; later matching activity can create another finding once that cooldown expires.

Findings preserve their original evidence independently of event flags. Historical flags alone are not converted into findings. The IP address is supplied by the reporting client; the application does not establish that it is the actual network source.

## Architecture and API

```text
Security-Dashboard/
├── backend/
│   ├── app/              # Events, detection, investigations, accounts, tests
│   ├── config/           # Django settings and root routes
│   ├── manage.py
│   └── requirements*.txt
├── frontend/
│   ├── src/              # React workspace, session handling, themes
│   ├── tests/            # Built-application tests
│   └── vite.config.js    # Local API proxy
├── docs/                 # Roadmap and README screenshots
└── .github/              # CI and Dependabot configuration
```

The browser talks to the Django API through Vite's same-origin local proxy. Django stores events, finding snapshots, accounts, cases, notes, and histories in SQLite. Event monitoring uses five-second polling; investigation pages offer manual refresh.

<details>
<summary><strong>API reference and integration notes</strong></summary>

Paths below have no trailing slash. Workspace reads require a signed-in account with a workspace role; writes require the role indicated and a valid CSRF token.

| Method | Path | Purpose / access |
| --- | --- | --- |
| GET | `/auth/session` | Current user or null, plus a CSRF token; available before sign-in |
| POST | `/auth/login`, `/auth/logout` | Sign in / out with CSRF protection |
| POST | `/login-attempt` | Administrators report `ip` and `success` with optional `username` and `service` (up to 80 characters for the service) |
| GET | `/events`, `/suspicious`, `/stats` | Event lists and event counts; workspace roles |
| GET | `/findings`, `/findings/<id>` | Finding summaries and captured evidence; workspace roles |
| GET/POST | `/investigations` | Read queue / create from `finding_id`; creation requires analyst/admin |
| GET/PATCH | `/investigations/<id>` | Read / update case; updates require analyst/admin |
| POST | `/investigations/<id>/notes` | Append `text`; analyst/admin |
| GET | `/users/assignable` | Active analyst/admin accounts eligible for assignment; workspace roles |
| GET/POST | `/users` | List / provision accounts; administrator |
| PATCH | `/users/<id>` | Change `role` or `is_active`; administrator |
| GET | `/users/access-history` | Latest 100 account access changes; administrator |

Fetch `/auth/session` first, retain cookies, and send the returned token as `X-CSRFToken` for writes. Sign-in rotates the CSRF token and returns its replacement. Never commit credentials or cookie jars.

Case updates require the current `revision`; stale edits return **409**. Assignment uses `owner_user`, an eligible account ID or null. Resolving requires `status: "resolved"`, a `disposition` of `true_positive`, `false_positive`, or `benign`, and `closure_reason`. Duplicate case creation returns the existing case. Actor and author identities come from the session; supplied identity fields are rejected.

The investigation queue API supports `status`, `severity`, `source`, and exact `owner` filters. Lists remain unpaginated. There are no case deletion or history-editing endpoints. Invalid login-event input returns **400**; successful ingestion returns **201**.

For a separate API origin, set `VITE_API_BASE` before starting/building the frontend and configure exact comma-separated `CORS_ALLOWED_ORIGINS` and `CSRF_TRUSTED_ORIGINS` in Django. Include credentials and use consistent local hostnames. Cross-site hosting requires deliberate HTTPS and cookie configuration; restart services after configuration changes.

</details>

## Portfolio hosting

For a shareable synthetic demo on one free Render service, use the
[SQLite demo walkthrough](docs/RENDER-SQLITE.md). It rebuilds the E Corp dataset
on startup and needs no external database.

With `PORTFOLIO_MODE=true` and the sample workspace initialized, visitors can choose
**Explore demo** without credentials. The hosted SQLite startup script creates a separate, credential-free template. Each visitor session works in a temporary in-memory copy, including practice account administration, scanner reports and firewall policies. On ordinary development and PostgreSQL deployments the same guest entry remains read-only.

![Interactive portfolio workspace with its guided walkthrough](docs/screenshots/portfolio-walkthrough.jpg)

Demo access is disabled by default. It requires the `portfolio-v1` initialization
marker and an active `portfolio-viewer` account with the Viewer role. Disabling the
mode or deactivating/promoting the account revokes public guest access. This mode
makes the initialized workspace publicly readable, so enable it only for synthetic
portfolio data. For a local read-only preview, initialize a fresh development database with
`provision_portfolio` and the two private password environment values described in
[the hosting walkthrough](docs/RENDER.md), then start Django with `PORTFOLIO_MODE=true`.


The repository includes a single-origin production container: Gunicorn serves the
Django API and built React workspace behind an HTTPS ingress, with PostgreSQL
persistence. Production settings require a private secret and explicit hosts,
enforce secure cookies and HTTPS, and share login throttle state through a database
cache. `/health/` reports database readiness without exposing connection details.

For a Render free web service, use [the Render walkthrough](docs/RENDER.md) and
[root Blueprint](render.yaml). The Blueprint creates no database; supply a
dedicated PostgreSQL connection before deploying. Database setup is deferred.

See [the deployment guide](docs/DEPLOYMENT.md) for environment settings, container
build and release commands, proxy requirements, backup guidance, and a read-only
Viewer account for portfolio visitors. Local development still defaults to SQLite
and HTTP. Hosting infrastructure and TLS must be configured before public sharing.

## Development and CI

With the backend environment active, run from the repository root:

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

`npm test` builds the production bundle and runs the frontend tests. To build or inspect it separately:

```bash
npm --prefix frontend run build
npm --prefix frontend run preview
```

Output goes to `frontend/dist`. Preview also uses the local API proxy, so keep Django running. A hosted build needs a configured API origin or a reverse proxy for the API routes.

[CI](.github/workflows/ci.yml) runs on pushes, pull requests, manual dispatch, and weekly on Mondays at 07:17 UTC:

| Check | Coverage |
| --- | --- |
| Backend / Python 3.12 and 3.14 | Ruff including security rules, configuration, fresh migrations, migration drift, backend tests |
| Frontend / Node 22 and 24 | ESLint, production build, built-application tests |
| Backend / PostgreSQL | Fresh migrations and backend tests against PostgreSQL 17 |
| Portfolio container | Build the production image, apply PostgreSQL migrations, and smoke-test the assembled app |
| Dependency security | `pip-audit` and `npm audit`, including development dependencies |

[Dependabot](.github/dependabot.yml) proposes weekly Python, npm, and GitHub Actions updates. Actions are pinned to commit hashes; workflow permissions are read-only and checkout credentials are not persisted. Dependency findings and audit-service failures fail the security job.

To make passing CI a merge requirement, create or edit a GitHub ruleset targeting `main` under **Settings → Rules → Rulesets**, enable **Require status checks to pass**, and select these checks after a workflow run:

- **Backend / Python 3.12**
- **Backend / Python 3.14**
- **Frontend / Node 22**
- **Frontend / Node 24**
- **Dependency security**
- **Backend / PostgreSQL**
- **Portfolio container**

Requiring checks is a repository setting, separate from the workflow file. Backend tests use isolated test databases. Frontend tests use JSDOM with controlled API responses; they complement real-browser review.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Empty events or findings | Generate demo activity, refresh, and clear restrictive filters. Findings require a threshold crossing. |
| UI cannot connect or shows stale data | Keep Django running on port 8000; check both terminal logs and the Vite proxy configuration. |
| Port already in use | Stop the old local server or choose another port and update the proxy target to match. |
| Sign-in fails | Use the account created by `createsuperuser`; check that it is active. Reset its password with `changepassword`. |
| Actions unavailable | Check your role. Viewers cannot modify cases. The interactive portfolio operator can manage fictional accounts inside the temporary copy. |
| CSRF or cookie errors | Use the Vite frontend URL consistently; avoid mixing `localhost` and `127.0.0.1` across separate origins. Check trusted origins if customized. |
| Database/table errors after pulling changes | Activate the backend environment and run `python backend/manage.py migrate`. |
| Case update conflict | Choose **Reload case**, review the latest record, then retry your edit. |
| No new finding after repeated demo runs | Check the IP/rule cooldown. Try a different documentation-range IP for an independent example. |

## Scope and next steps

The default settings enable DEBUG, use a publicly known development secret, configure cookies for local HTTP, and use SQLite. Detection is synchronous, API lists are unpaginated, and monitoring polls. A production Dockerfile is included; Compose, nginx configuration, an external attack simulator, real authentication enforcement, and automatic containment are not included.

The production configuration and container are implemented. Public hosting still needs private runtime secrets, a correctly configured HTTPS ingress, infrastructure, backups, monitoring, and ingress abuse controls. Email recovery/verification and MFA are also future work. Automated checks reduce risk but do not certify production readiness.

The public demo runs on Render with a reproducible synthetic dataset. **Server-side event search and pagination** remains the next application scaling milestone. See the [development roadmap](docs/ROADMAP.md) for the proposed delivery order.
