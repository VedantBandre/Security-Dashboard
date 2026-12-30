# Security Dashboard · Fedora practice prototype

This Linux desktop build opens directly into the fictional E Corp inbox. The application uses Tauri 2, the system WebKitGTK engine and a Rust in-memory workspace. No account, Django process, localhost server, SQLite file or internet connection is required to practice.

## Try a case

1. Open **Offline practice** in the top bar for a walkthrough. Start with **New case**, review the SharePoint finding and enter a title.
2. Open the investigation, start investigating and add a note. **Manage** lets you assign an analyst, adjust severity and record a resolution. Review the decision in **History**.
3. In **Evidence**, attach a finding from the bundled scanner report or a comparison of the warehouse proxy policies. The existing Inventory case shows both.
4. Use the reset arrow and confirm **Restore demo**. Reloading or closing also discards edits. A fresh copy has 676 events, nine findings, seven cases and two unclaimed findings.

The prototype only works with synthetic examples. It contains no collection agent, system journal access, password sign-in, user administration, external imports, CSV export, live capture or persistent personal workspace. Do not enter real information. See the [Fedora roadmap](../docs/DESKTOP-ROADMAP.md) for subsequent milestones.

## Building the Fedora x86_64 RPM

Use a Fedora 44 development environment with Rust, Cargo, GCC, Node 24, npm, GTK 3, WebKitGTK 4.1 and the [Fedora Tauri development packages](https://v2.tauri.app/start/prerequisites/). Prepare dependencies before disconnecting. Run these commands from this directory.

```sh
npm ci
cargo fetch --locked --manifest-path src-tauri/Cargo.toml
npm run build
cargo test --release --frozen --manifest-path src-tauri/Cargo.toml
cargo clippy --release --frozen --manifest-path src-tauri/Cargo.toml --all-targets --no-deps -- -D warnings
CARGO_NET_OFFLINE=true npm run tauri build -- --ci --no-sign --bundles rpm -- --frozen
```

By default the executable is in `src-tauri/target/release/` and the unsigned **local test package** is under `bundle/rpm/` in that directory. A custom `CARGO_TARGET_DIR` relocates both. The RPM uses the distribution's GTK 3 and WebKitGTK 4.1 packages. Installing an RPM can need an internet connection to resolve dependencies. Only the running practice application is intended to work fully offline.

## Local validation

Use a disposable Fedora test desktop with networking turned off. Start the packaged binary and check the walkthrough above, including both themes and the reset. Close the app and reopen to confirm a new practice session. No system policy or compositor changes are needed. Do not grant a policy exception to run GUI test tools.

A local `preview/` directory, when prepared separately, is ignored by Git. It can contain the extracted executable, unsigned RPM, checksum, a matching Fedora runtime and a Wayland-only launcher. The optional [launcher](scripts/run-offline) belongs next to the executable and a `runtime/usr` tree of matching libraries. It uses unprivileged Bubblewrap to isolate networking and expose a single Wayland socket. Keep it together with its runtime and rebuild the preview when updating WebKit. It is intended for local development.

## Code boundaries

- [Desktop entry](src/main.jsx) shares the web application's case reader, search, events and alerts. [Vite](vite.config.js) resolves the shared API imports to the [local adapter](src/api.js). Builds fail if the web HTTP client or session provider enters the module graph.
- [Rust](src-tauri/src/practice.rs) reads the embedded fixture. It validates changes, tracks revisions, rejects stale sessions and limits each copy to 500 changes. The [main window](src-tauri/capabilities/practice.json) can only invoke the three practice commands. The app requests no general filesystem, shell or networking plugin permissions.
- [Fixture generation](scripts/export_ecorp.py) uses the Django project's existing seed and serializers. For a deliberate refresh, activate an environment with the backend requirements and run `python scripts/export_ecorp.py` from this directory. The script creates an empty in-memory database each time. Review the JSON change and rerun the Rust tests. Python is only needed for regeneration.
- Run the existing frontend suite from `../frontend` with `npm ci && npm run lint && npm test`. Run the backend suite from the repository root with `python backend/manage.py test app`. Web builds and hosted deployments stay separate from the desktop artifacts.
