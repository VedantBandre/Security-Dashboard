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
explore [E Corp’s sample week](ECORP.md), open cases from two additional findings,
edit notes, change assignments, review evidence and manage fictional accounts.

## What resets and when

The startup script migrates a fresh SQLite database and copies the empty schema
before adding accounts. It seeds the shared database separately from the interactive
template. The template has no working passwords or sessions. The signed-in guest
remains a Viewer on the shared database. The operator `alex.morgan` exists only in
the practice template and its copies.

Each guest session gets a new in-memory SQLite copy. Django selects it using the
server-side session and checks a matching workspace identifier on API requests.
CSRF checks still apply to edits. Stale tabs cannot write after a reset. Practice
accounts have unusable passwords and disappear with the copy. Use synthetic data only.

- Navigation, tab focus and in-app refresh keep changes. Reloading the app resets
  the browser session's copy. Signing out or resetting discards it immediately.
- The demo uses one synchronous Gunicorn worker. It keeps at most 24 copies,
  evicts the least recently used copy at capacity and reclaims idle copies after
  30 minutes on the next access. Each copy accepts up to 100 write requests.
- A restart or deployment clears all copies. A PostgreSQL deployment keeps the
  shared Viewer experience and does not enable these writable copies.
- To verify isolation, open a second browser profile and confirm the first visitor's
  new case is absent. Check that reloading restores seven cases and two unclaimed
  findings. The dataset has 676 events. Its time filters use the sample clock.

Render's Free plan sleeps after 15 minutes without traffic
and the first visit may take about a minute. See
[Render's Free plan limits](https://render.com/docs/free).

For local container verification, build the existing Dockerfile, then run
`sh bin/start_sqlite_demo.sh` as its command. Set `DJANGO_ALLOWED_HOSTS`,
`DJANGO_SECRET_KEY` and two private, distinct demo passwords
(`PORTFOLIO_ADMIN_PASSWORD` and `PORTFOLIO_VIEWER_PASSWORD`).
