# Azure staging for Security Dashboard

**Decision · 30 December 2026**

The application is ready for an isolated Azure trial. Persistent staging still needs an Azure subscription check, infrastructure, a database release job and a verified HTTPS route. No Azure service has been provisioned or tested by this review.

**Start with one short session.** Keep [Render](https://security-dashboard-sqlite-demo-7jo3.onrender.com/) as the public portfolio link. Run the existing image on Azure Container Apps (ACA) in the Consumption plan. Verify ingress with disposable data first. Add PostgreSQL only for a session in which persistence, migrations and rollback will actually be tested. Tear the environment down afterwards.

| Milestone | What it proves | When to spend |
| --- | --- | --- |
| Local build and GitHub CI | Both database paths, container startup and app behavior | Already available, no Azure resources |
| A · Azure smoke test | Image pull, HTTPS, health probes, cold start and an isolated interactive demo | Target €0 within remaining grants |
| B · PostgreSQL staging | Real database permissions, TLS, a release job and changes surviving a new revision | Use a verified free offer or a time-boxed paid lab |
| C · Repeatable releases | Terraform, GitHub Actions with federated authentication and recovery | Only after A and B have passed |

**Jump to** [readiness](#evidence-and-remaining-work) · [budget](#spending-plan) · [smoke test](#a-rehearse-azure-ingress-with-the-existing-image) · [PostgreSQL](#b-prove-persistent-staging-with-postgresql) · [automation](#c-make-deployments-repeatable) · [checks and teardown](#verify-and-close-each-session)

## Keep Render separate

- The [Render blueprint](../render.sqlite-demo.yaml) tracks `main` and runs [the SQLite launcher](../backend/bin/start_sqlite_demo.sh). Leave its branch, credentials, data, build command, health path, domain and public links alone. No Render deploy hook belongs in the Azure workflow.
- Develop under `docs/azure-staging-plan` and subsequent short-lived branches. Review an exact application commit and deploy its image digest to a separate Azure URL. An Azure deployment does not require merging a branch into `main`.
- Treat a later merge to `main` as a potential [Render redeploy](https://render.com/docs/deploys). Even documentation changes can trigger it. A restart discards active practice sessions. Schedule that merge separately and recheck Render afterwards.
- Use only the bundled fictional E Corp records. Generate fresh Azure-only values. Never copy a Render database, a local SQLite file, account credentials or the GitHub CLI login into Azure.

## Evidence and remaining work

Baseline [`7232673`](https://github.com/VedantBandre/Security-Dashboard/commit/72326731630fcf6eb1d2979fb6cbbe680ce3dd91) on `main`. All seven [CI checks](https://github.com/VedantBandre/Security-Dashboard/actions/runs/52724639387) passed.

| Area | Verified | Still to prove |
| --- | --- | --- |
| Image | [Dockerfile](../Dockerfile) builds React with Node 24, collects static files and runs Django and WhiteNoise as a non-root user on Python 3.12. [Gunicorn](../backend/gunicorn.conf.py) listens on port 8000. | Publish an approved Linux amd64 image and pull the same digest in ACA. |
| Tests | An isolated rerun passed frontend lint, 24 built-app tests, 79 Django tests on SQLite and migration drift checks. The loopback Gunicorn smoke test passed case creation, reset and both evidence links. | Run a browser check over real Azure TLS from an allowed IP. |
| PostgreSQL | [CI](../.github/workflows/ci.yml) tests PostgreSQL 17 and runs the release twice against a disposable database. The CI database connection uses `DB_SSLMODE=disable`. | Verify Azure firewall rules, server identity, role grants and backup recovery. |
| Configuration | [Django settings](../backend/config/settings.py) accepted production settings with a sample hostname. `check --deploy --fail-level ERROR` passed with HSTS warnings `W005` and `W021`. | Retain host-only HSTS. Review subdomain coverage and preload only for domains under our control. |
| Health | With a stub database cursor, a named Host returned 200, a numeric Host returned 400 and a simulated database failure returned 503. | Confirm ACA actually sends the configured Host to the replica. |
| Delivery | The repo has CI and Render blueprints. The Render home page and health endpoint both returned 200 during review. | Add Azure infrastructure, identity, release automation, monitoring and a recovery drill in separate changes. |

The browser and API share one HTTPS origin. No Vercel site, second API domain or cross-origin cookies are needed.

## Spending plan

Use Germany West Central (`germanywestcentral`) as a starting estimate. Confirm the subscription allows the region and SKUs before creating anything. Prices below are planning estimates, before tax, discounts, credits and ancillary services.

| Component | Recommended settings | Cost check |
| --- | --- | --- |
| [ACA Consumption](https://learn.microsoft.com/en-us/azure/container-apps/billing) | One app, 0.25 vCPU, 0.5 GiB, 0–1 replicas, single revision mode. Use the same size for a short manual job. | The monthly subscription allowance is 180,000 vCPU-seconds, 360,000 GiB-seconds and 2 million requests. At this size 30 running replica-hours use 27,000 vCPU-seconds and 54,000 GiB-seconds. Both compute allowances cover about 200 such hours if unused elsewhere. Count jobs and overlapping revisions too. |
| [GitHub Container Registry](https://docs.github.com/en/billing/concepts/product-billing/github-packages) | Use GHCR for the reviewed image. | GitHub currently waives container storage and bandwidth charges. Recheck before publishing. Use an existing image reference to avoid creating an Azure registry during deployment. |
| [PostgreSQL Flexible Server](https://azure.microsoft.com/en-us/pricing/details/postgresql/flexible-server/) | PostgreSQL 17, Burstable B1ms, 32 GiB Premium SSD storage, no HA, local backups, minimum retention. | Approx. €0.0181/hour × 730 hours + €0.1249/GB-month × 32 ≈ **€17.21/month** without a free offer. Eight compute hours are about €0.14 **plus** provisioned storage, backup overages and any other meters. |
| [Logs](https://learn.microsoft.com/en-us/azure/container-apps/log-options) and networking | Standard ingress, default Azure networking, live logs and platform metrics for the first session. | Choose **Don't save logs** (`--logs-destination none`) to avoid a default Log Analytics workspace. No retained logs for postmortems. Price any retention, data transfer, NAT, private networking, dedicated profiles and state storage separately. |

The PostgreSQL estimate uses the [Microsoft Retail Prices API](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices) in EUR on the review date. To refresh it, filter for `germanywestcentral`, service `Azure Database for PostgreSQL`, price type `Consumption`, and meters `B1MS` and `Storage Data Stored` under Flex Server. Check the [calculator](https://azure.microsoft.com/en-us/pricing/calculator/) and the signed-in quote before committing. EUR retail rates are estimates.

### Before creating a resource

1. Check [Azure for Students](https://azure.microsoft.com/en-us/free/students/) first. The offer lists US$100 credit for eligible students over 12 months and a 12-month PostgreSQL allowance of 750 B1ms hours, 32 GB storage and 32 GB backup each month. Verify the actual offer, remaining months, balance and meters under the selected subscription. Do not assume annual renewal resets introductory benefits or that offers stack.
2. Keep any existing spending limit. Set a small [budget](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets) such as €5 in the billing currency, with alerts at 50%, 80% and 100%. Alerts can lag by a day or more and do not stop services. If zero spend is mandatory and coverage is unclear, stop at local CI.
3. For the first run, reserve two hours including teardown. Pick an end time and tag the dedicated resource group with `project=security-dashboard`, `environment=staging` and `expiresAt` in UTC. A tag is only a reminder. Plan teardown in the same session. Avoid periodic external pings that wake a scaled-down app.

### Read-only preflight

Use an authenticated Azure CLI with the Container Apps extension. Check the account and resource provider registrations before provisioning. The Azure CLI commands and probe settings below still need to be exercised in the selected subscription. Keep account identifiers out of public logs.

```bash
az account show --query '{subscription:name,state:state}' -o table
az extension show --name containerapp --query version -o tsv
az provider show --namespace Microsoft.App --query registrationState -o tsv
az provider show --namespace Microsoft.DBforPostgreSQL --query registrationState -o tsv
az postgres flexible-server list-skus --location germanywestcentral -o table
```

Check quota, remaining grants and B1ms availability in the portal too. Record the chosen region, SKU, monthly estimate and deletion time before continuing. If the region is restricted, price another EU region before switching. Never accept a larger paid SKU as a silent fallback.

## A. Rehearse Azure ingress with the existing image

Use a separate, IP-restricted HTTPS URL for one test session. This step needs no managed database. At the proposed size, a full two hours on one replica would use 1,800 vCPU-seconds and 3,600 GiB-seconds, each 1% of the monthly grant.

```text
Allowed browser → ACA HTTPS ingress → port 8000 → Gunicorn + Django + built React
                                                  A   disposable SQLite
                                                  B   staging PostgreSQL over TLS
Release job (B only) ────────────────────────────→ staging PostgreSQL over TLS
```

1. From a clean checkout of the reviewed commit, build the root [Dockerfile](../Dockerfile) for [`linux/amd64`](https://learn.microsoft.com/en-us/azure/container-apps/containers). Test the image before publishing. Publish from a trusted checkout using a separate package credential. For automation, limit package write access to the publishing job’s short-lived GitHub token. Record the commit and registry digest. Deploy by digest, never by `latest`. Keep the prior image available for rollback.
2. [GHCR](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) starts private. For anonymous pulls, explicitly approve public visibility after inspecting the image contents and layers for secrets, local databases and private files. Otherwise use a private package with a pull-only credential stored as an ACA secret. A public source repo does not make the package public automatically.
3. Create a dedicated group such as `rg-sd-stg-<suffix>` and a [Container Apps environment](https://learn.microsoft.com/en-us/cli/azure/containerapp/env?view=azure-cli-latest) such as `cae-sd-stg`. Use the default Azure network, the Consumption profile only and no log storage. Keep the environment disposable. [Network type cannot be changed in place](https://learn.microsoft.com/en-us/azure/container-apps/networking).
4. Choose `sd-stg-smoke` for the app. Read the environment's default domain and build the expected external hostname. Give Django the exact hostname before startup. Verify it against the deployed FQDN. Configure [IPv4 allow rules](https://learn.microsoft.com/en-us/azure/container-apps/ip-restrictions) for the tester's public IP (`/32`) in the initial deployment. An empty rule list exposes the app to everyone.
5. Configure [HTTP ingress](https://learn.microsoft.com/en-us/azure/container-apps/ingress-overview), external, target port 8000, HTTPS required, no extra TCP ports. Use [single revision mode](https://learn.microsoft.com/en-us/azure/container-apps/revisions) and [scale from zero to one replica](https://learn.microsoft.com/en-us/azure/container-apps/scale-app). Wait for readiness before opening the URL.

```bash
# After the environment exists, in the intended subscription
RG=rg-sd-stg-example
ENVIRONMENT=cae-sd-stg
APP=sd-stg-smoke
DOMAIN=$(az containerapp env show -g "$RG" -n "$ENVIRONMENT" --query properties.defaultDomain -o tsv)
printf 'Expected host: %s.%s\n' "$APP" "$DOMAIN"
# After deploying, compare this with the expected host
az containerapp show -g "$RG" -n "$APP" --query properties.configuration.ingress.fqdn -o tsv
```

For a local build, run from a clean checkout after selecting the reviewed commit. This command builds locally and does not publish an image.

```bash
git status --short
SHA=$(git rev-parse HEAD)
IMAGE="ghcr.io/vedantbandre/security-dashboard:$SHA"
docker build --platform linux/amd64 --tag "$IMAGE" .
```

### Runtime configuration

Use [ACA secret references](https://learn.microsoft.com/en-us/azure/container-apps/manage-secrets) for credentials. Store values in a private password manager. Never put them into a tracked file, image build argument, shell history, screenshot or CI log. App and job secrets are separate. A changed secret can require a new revision or restart.

| Input | A · Disposable smoke app | B · PostgreSQL web app |
| --- | --- | --- |
| Startup | Override command with `sh` and argument `bin/start_sqlite_demo.sh` | Leave command and arguments unset to use the Dockerfile CMD |
| `DJANGO_ENV`, `DB_ENGINE` | Launcher sets `portfolio-demo` and `sqlite` | `production` and `postgresql` |
| `PORTFOLIO_MODE`, `PORTFOLIO_PROVISION` | Launcher enables demo mode and seeds fresh files | Both `false` on web. Only the initial release job provisions data. |
| `DJANGO_ALLOWED_HOSTS` | Exact smoke FQDN, no scheme or port | Exact staging FQDN, no wildcard or Render domain |
| `DJANGO_SECRET_KEY` | New random secret of at least 50 characters | Different stable secret shared across staging revisions |
| `PORTFOLIO_ADMIN_PASSWORD`, `PORTFOLIO_VIEWER_PASSWORD` | Two distinct strong secrets | Initial release job only, with new values |
| `PORT`, `WEB_CONCURRENCY` | 8000, 1 | Start at 8000, 1. Measure memory before increasing. |
| `DJANGO_TRUST_PROXY`, `DJANGO_PROXY_COUNT` | `true`, `1` for direct ACA HTTP ingress only | Same, provided the ingress contract below passes |
| `DJANGO_ALLOW_ALB_HEALTH_PROBE` | `false` | `false` |

ACA replaces `X-Forwarded-Proto` and appends the client address to `X-Forwarded-For`. Only the rightmost address is trusted here. Verify this path before relying on the login throttle. Re-evaluate the count if adding a proxy. Keep CORS and CSRF trusted-origin lists empty for this single origin. `DJANGO_ENV=staging` is invalid.

### Readiness is the main integration risk

[Host validation](../backend/config/middleware.py) runs before the [database check](../backend/config/views.py). Configure TCP startup and liveness on 8000. Give startup time for migrations and seeding. Use an HTTP readiness probe with the exact app hostname. Replace the placeholder in this [probe configuration](https://learn.microsoft.com/en-us/azure/container-apps/health-probes) with the app FQDN at deployment.

```yaml
probes:
  - type: Startup
    tcpSocket:
      port: 8000
    periodSeconds: 2
    failureThreshold: 60
  - type: Liveness
    tcpSocket:
      port: 8000
    periodSeconds: 30
  - type: Readiness
    httpGet:
      path: /health/
      port: 8000
      httpHeaders:
        - name: Host
          value: REPLACE_WITH_EXACT_APP_FQDN
    timeoutSeconds: 8
    periodSeconds: 15
```

Azure accepts redirects as probe successes. Require a direct **200** and `{"status":"ok"}` in the external check as well. If the replica gets 400, check its actual Host and probe configuration first. If the custom Host is not honored, stop and design a narrowly scoped readiness solution with regression tests. Never enable wildcard hosts or assume the AWS-specific bypass applies. For a 503, check DNS, firewall, credentials and the CA chain. A healthy `SELECT 1` alone cannot certify migrations, cache tables or login.

**Pass A** when the allowed network gets a valid HTTPS page, a second network is blocked, and the [interactive demo](RENDER-SQLITE.md) loads 676 events, seven cases and two unclaimed findings. Open an eighth case, add a note, reload and verify the original seven return. Confirm a second browser profile never sees the note. Record the first response time after scale-to-zero. This launcher needs one synchronous worker and a single replica. A restart can erase practice sessions. If this is the only milestone funded today, skip to [teardown](#verify-and-close-each-session).

## B. Prove persistent staging with PostgreSQL

Use a separate app named `sd-stg-web` and an empty database. Retire the smoke app after A. If its environment was deleted, repeat A’s environment setup first. Keep the approved image digest and the same hosting constraints. Recompute the hostname for this app.

### Database and release order

1. **Network first.** For a short synthetic lab, allow only verified [outbound addresses](https://learn.microsoft.com/en-us/azure/container-apps/networking) of the staging app and manual job in the [database firewall](https://learn.microsoft.com/en-us/azure/postgresql/security/security-firewall-rules). These can change and may be shared. Use a temporary job or restricted test revision to verify egress before granting database access. The app’s inbound address and the tester’s IP are different. If the egress set cannot be established reliably, stop and price a new VNet-integrated environment, delegated database subnet and private DNS. Avoid the broad “Allow Azure services” rule and internet-wide ranges.
2. **Provision the smallest eligible server.** Check the quote, region, backup retention and storage growth settings. Create an empty `sd_staging` database, a release role that owns its schema and a separate runtime login. Use a direct PostgreSQL connection for migrations because [the release command](../backend/app/management/commands/release_portfolio.py) takes a session advisory lock. Keep the server administrator out of both workloads.
3. **Configure database TLS.** Set `DB_HOST` to the server's DNS name, `DB_PORT=5432`, `DB_NAME=sd_staging`, role-specific `DB_USER` and secret `DB_PASSWORD`. Set `DB_SSLMODE=verify-full` and `PGSSLROOTCERT` to a readable CA bundle **inside the image**. Check the [current Azure trust chain](https://learn.microsoft.com/en-us/azure/postgresql/security/security-tls-how-to-connect) for both job and web. Verify the bundle before relying on a system path. Fix missing roots in a tested image.
4. **Run one [manual Container Apps Job](https://learn.microsoft.com/en-us/azure/container-apps/jobs)** with the release identity, same image, no ingress, one completion, parallelism one and no automatic retry during setup. Start from the B environment above. For the first empty database only, set `PORTFOLIO_PROVISION=true` and supply the two bootstrap passwords. Keep `PORTFOLIO_MODE=false`. Run the following in the image working directory, `/app/backend`, and wait for a successful job exit. Set the job command to `/bin/sh` with `-c` and the following block as its two arguments.

```sh
set -eu
python manage.py check --deploy --fail-level ERROR
python manage.py release_portfolio
python manage.py migrate --check
```

5. **Lock down the web role.** `release_portfolio` applies migrations and creates `workspace_cache` for throttling. Grant the runtime role database connect, schema usage, required table reads/writes and sequence usage, including session and cache tables. Set corresponding default privileges for objects created by the release role. Verify the web role cannot create or drop tables. Remove bootstrap secrets from the job and set `PORTFOLIO_PROVISION=false` for later releases. Repeat the job to confirm no records or passwords reset.
6. **Start Gunicorn only after release succeeds.** Check the hostname, HTTPS, cookies and login below. Keep the web process free of schema migrations and seed passwords. Schedule `python manage.py clearsessions` if staging is retained.

### Test the investigation workflow

- The PostgreSQL seed has **659 events, seven findings and seven cases**. With guest mode disabled, `/auth/session` returns `demo: null` and the sign-in screen has no **Explore demo** button. Enabling guest mode on PostgreSQL would give a shared read-only Viewer. Writable per-visitor copies are [specific to the SQLite path](../backend/app/demo_workspace.py).
- Use `portfolio-admin` privately to create a test Analyst in Accounts. The named E Corp analysts have unusable passwords. Sign in as the new Analyst and add a fictional note to an open case. Check the scanner and firewall links on the Inventory case. Confirm a Viewer can read the queue but cannot write notes or access account administration.
- For a new-case test, run `python manage.py seed_demo --scenario brute-force --ip 203.0.113.250` once against this synthetic staging database after checking the address is unused. This [seed command](../backend/app/management/commands/seed_demo.py) appends records. Review the new finding, open a case and verify its history.
- Reload and deploy a replacement revision. Confirm the note, assignment and history survive. Verify a backup can be restored to an isolated temporary server before trusting recovery. Price the restore server first and remove it after the test.

## C. Make deployments repeatable

Suggested follow-up changes, in order. These paths are proposed work.

| Change | Acceptance criteria |
| --- | --- |
| 1. `infra/azure/staging/` | Terraform defines only the dedicated environment, allowlisted app, probes, scale limits and optional PostgreSQL and job resources. Database creation defaults off. Review the plan before applying. Keep [state](https://developer.hashicorp.com/terraform/language/backend/azurerm) private, locked and separate from the disposable group. Budget for Blob storage. Keep state, plans and credentials out of Git and public artifacts. |
| 2. `scripts/check_azure_staging.py` and one browser test | Check the actual HTTPS origin with certificate validation, no forged proxy headers and no redirects masking failures. Use a synthetic signed-in Analyst for B. Keep [the existing smoke script](../scripts/check_portfolio.py) for loopback CI. It simulates ingress and expects guest login. |
| 3. `.github/workflows/azure-staging.yml` | Manual dispatch, protected `azure-staging` GitHub environment, trusted refs, serialized runs, SHA-pinned actions. Use [GitHub OIDC](https://learn.microsoft.com/en-us/azure/developer/github/connect-from-azure-openid-connect) bound to this repo and environment. Grant the deploy job `contents: read`, `id-token: write` and an Azure role scoped to the staging group. Keep registry publishing and role assignment separate. Authenticate the state backend independently with minimal container-scoped Blob access. No subscription-wide Owner or permanent Azure password. |
| 4. Failure drill | Record the last working digest, introduce a deliberately failing readiness check on an isolated candidate, observe traffic staying on the healthy revision, then redeploy the working configuration and rerun checks. Save sanitized evidence of the failure, fix and elapsed recovery time. |

Run external smoke tests from an allowed operator network or a trusted runner with fixed egress. Keep the staging allowlist narrow even if a hosted runner cannot reach the URL.

A [manually dispatched workflow](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch) must exist on the default branch. For the first lab, use a reviewed local build and manual deployment. Add the workflow in a later reviewed merge, accounting for Render's deploy behavior. Require successful CI for the selected commit before promotion. The deploy order is image digest → release job for B → web revision → smoke checks → record results.

## Verify and close each session

From an allowed network, set `STAGING_HOST` to the verified Azure hostname without a scheme. These read-only requests show status codes without logging session tokens. Expect 200 for the entry document, health and session, 403 for anonymous events, and an HTTPS redirect for HTTP on the entry route.

```bash
: "${STAGING_HOST:?Set the Azure staging hostname first}"
for route in / /health/ /auth/session /events
do
  curl -sS -o /dev/null -w "$route %{http_code}\n" "https://$STAGING_HOST$route"
done
curl -fsS "https://$STAGING_HOST/health/"
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' "http://$STAGING_HOST/"
```

- **In the browser**, check built JS/CSS, dark and light mode, Alerts → Flagged events → Findings, and the Cases evidence table on desktop and phone. Confirm secure HttpOnly cookies, CSRF rejection on a tokenless write, successful authorized edits in the intended mode and denied access after logout.
- **During the session**, watch revision state, replica count, restarts, CPU, memory, HTTP 5xx and DB connections. Record the UTC window, digest, commit, job result, cold-start time, peak resources and actual spend. Exclude credentials, cookies and raw records.
- **If the job or readiness check fails**, halt promotion. Preserve logs, redeploy the last known-good digest with its compatible settings and verify the same checks. A code rollback cannot undo a migration. Use backward-compatible changes or restore a tested backup before switching the database target.
- **Before teardown**, review `az resource list -g "$RG" -o table` and confirm the subscription, tags and group contain only this lab. Destroy the reviewed Terraform stack or delete only the dedicated lab group in the portal. Verify the group is gone with `az group exists -n "$RG"`. Check for separate registries, log workspaces, storage, restore servers and unused identity grants. Retain any shared state backend. [Stopping PostgreSQL](https://learn.microsoft.com/en-us/azure/postgresql/configure-maintain/how-to-stop-server) leaves storage costs and the server automatically restarts after seven days.
- **After teardown**, revisit Cost Analysis after metering catches up. Verify the original [Render health endpoint](https://security-dashboard-sqlite-demo-7jo3.onrender.com/health/) and **Explore demo** in a fresh browser session. Keep the portfolio URL unchanged.
