# Share the SQLite portfolio demo on Render

The public demo runs on Render’s Free plan. [Open the live SQLite demo](https://security-dashboard-sqlite-demo-7jo3.onrender.com/)

One Docker web service serves the React frontend and Django API on the same HTTPS
URL. No database service or frontend project is required.

1. In the [Render Dashboard](https://dashboard.render.com/), select **New → Blueprint**
   and connect the Security Dashboard repository.
2. Select branch `main`, and enter `render.sqlite-demo.yaml`
   as the **Blueprint Path**. Review the plan before applying. It should contain
   one **Free** web service in Frankfurt.
3. Apply the Blueprint. When the service is live, open the assigned
   `onrender.com` URL. Check that `/health/` returns `{"status":"ok"}`, then choose
   **Explore demo** and inspect the Events and Cases screens. Share the service URL.

Render generates the secret and demo passwords. Keep them private. Visitors can
explore [E Corp’s five-day sample](ECORP.md) with 659 synthetic sign-ins and seven investigations as a read-only Viewer.
The Inventory case links a simulated report and a comparison of two warehouse proxy snapshots.
Review both privately as `portfolio-admin` using
`PORTFOLIO_ADMIN_PASSWORD` from the service's **Environment** page.

Startup creates a fresh temporary SQLite database, applies migrations and runs
`provision_portfolio` before Gunicorn starts. Edits and sessions reset on restarts and
redeploys. The archived dates stay the same, so use **All time** in Events to
see the full dataset. Render's Free plan sleeps after 15 minutes without traffic
and the first visit may take about a minute. See
[Render's Free plan limits](https://render.com/docs/free).

For local container verification, build the existing Dockerfile, then run
`sh bin/start_sqlite_demo.sh` as its command. Set `DJANGO_ALLOWED_HOSTS`,
`DJANGO_SECRET_KEY` and two private, distinct demo passwords
(`PORTFOLIO_ADMIN_PASSWORD` and `PORTFOLIO_VIEWER_PASSWORD`).
