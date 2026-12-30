# Security Dashboard for Fedora

Security Dashboard is an offline desktop app for investigating sign-in events. It uses Tauri 2 and the system WebKitGTK engine. Both workspaces run without an account, a Django server, or an internet connection.

## Choose a workspace

- **Try E Corp offline** opens a fictional investigation inbox. Use **Offline practice** in the top bar for a walkthrough. Start with **New case**, review the SharePoint finding, and enter a title. In the case, add a note or use **Manage** to assign an analyst and record a resolution. In **Monitoring**, replay the Inventory sign-ins, inspect network records and link them to case #4. **Firewall policies** lets you try a Squid rule change against a sample request. Practice uses bundled examples and leaves the system firewall untouched.
- **This computer** opens your personal workspace for analyzing sign-ins you import from a file. Imported events, findings, cases and notes persist on this computer when you leave or restart.

Use **Switch workspace** in the top bar to return to the chooser. The practice copy resets when you switch away or close the app. You can also use its reset arrow and select **Restore demo**. A fresh copy has 676 events, nine findings, seven cases and two unclaimed findings. Use fictional notes in practice.

## Import and investigate sign-ins

1. In **This computer**, select **Choose a file**. Use the native chooser to select one regular `.jsonl` or `.ndjson` file you’re authorized to use.
2. Review accepted, duplicate, skipped and rejected counts and the accepted events’ date range. **Import events** saves the accepted rows and evaluates the detection rules. **Cancel** discards the preview. Opening the workspace prepares the local database, and no records from the preview are saved before confirmation.
3. In **Events**, search by account, service, source IP, host or source label. Use **Older events** and **Newer events** to move between pages of up to 100 rows.
4. Open **Findings**, choose **Create case** on a finding and save the title. Review the frozen evidence timeline and add a note. **Cases** opens saved investigations. Existing evidence snapshots keep their original events when later imports add more data.

The rules group events by source label, host and source IP. **Repeated failed logins** appears when more than five failures occur in five minutes. **High login attempt rate** appears when more than ten attempts, successful or failed, occur in one minute.

The app keeps normalized event fields and import counts in the per-user `local/workspace.sqlite3` database under its application data directory. On Fedora the default is `~/.local/share/com.vedantbandre.securitydashboard/local/workspace.sqlite3`. The original file stays in place. The app does not collect system logs, retain raw input lines, upload data, or capture live traffic.

### JSON Lines format

Write one UTF-8 JSON object per line. Use `v: 1` and `type: "auth"`. Each row needs a stable source `id`, a `source` label, `host` alias, `actor` account label, `service`, IPv4 or IPv6 `src_ip`, RFC 3339 `observed_at` with a time zone, and `outcome` set to `"success"` or `"failure"`. The [six-row synthetic example](fixtures/local-auth-example.jsonl) uses reserved test addresses and shows every field.

`source` and `service` accept up to 64 bytes. `id`, `host` and `actor` accept up to 128 bytes. Identifiers start with an ASCII letter or digit and accept letters, digits, `-`, `_`, `.`, `:` and `@`. Account labels may contain spaces and Unicode, with no surrounding whitespace or control characters.

The importer accepts up to 32 MiB and 100,000 lines per file and rejects individual lines over 16 KiB. It skips blank lines and otherwise schema-shaped rows with an unsupported version or type. Invalid JSON, missing or extra fields, and invalid field values are rejected. A repeat of the same source, host and record ID is counted as a duplicate. The isolated parser has a 12-second worker deadline and requires Landlock and seccomp support.

## Build the Fedora x86_64 RPM

Use a Fedora 44 development environment with Rust, Cargo, GCC, Node 24, npm, GTK 3, WebKitGTK 4.1 and the [Fedora Tauri development packages](https://v2.tauri.app/start/prerequisites/). Prepare dependencies before disconnecting. Run these commands from `desktop/`.

```sh
npm ci
cargo fetch --locked --manifest-path src-tauri/Cargo.toml
npm run build
cargo test --release --frozen --manifest-path src-tauri/Cargo.toml
cargo clippy --release --frozen --manifest-path src-tauri/Cargo.toml --all-targets --no-deps -- -D warnings
CARGO_NET_OFFLINE=true npm run tauri build -- --ci --no-sign --bundles rpm -- --frozen
```

The default executable path is `src-tauri/target/release/security-dashboard`. The unsigned local test RPM is in `src-tauri/target/release/bundle/rpm/`. A custom `CARGO_TARGET_DIR` relocates both. Installing the RPM can require an internet connection to resolve system dependencies.

## Manual test with a fresh workspace

Run from `desktop/` in a Fedora graphical session. Use the same `desktop_test_data` shell variable each time you restart the app during this test.

```sh
desktop_test_data=$(mktemp -d)
XDG_DATA_HOME="$desktop_test_data" ./src-tauri/target/release/security-dashboard
```

1. Open practice, add a fictional note, then switch away and reopen practice to check that the note has disappeared.
2. Open **This computer**, choose `fixtures/local-auth-example.jsonl`, check six accepted rows and cancel. Check that **Events** is still empty. Choose the file again and import it. Search for `192.0.2.44` and check for six failed sign-ins. Search for an unrelated value to check the empty result.
3. In **Findings**, select **Create case** on **Repeated failed logins**, name it `Example sign-in review`, and add a fictional note. Its frozen evidence should show all six failures. Close the app, rerun the `XDG_DATA_HOME` command, and reopen the saved case in **This computer**. Check the note and evidence, then select the same sample again. The preview should show six duplicates and zero accepted rows. Cancel the preview.
4. To check input errors, create a few disposable files with the commands below. Preview the empty file for zero counts and the malformed file for one rejected row. Both previews should have **Import events** disabled. The oversized file should return a preview error. The importer refuses a symbolic link path if the chooser passes it through. If the chooser resolves it to the target, cancel the preview. The worker deadline applies after launch and can be verified separately with a controlled slow-file test.

```sh
: > "$desktop_test_data/empty.jsonl"
printf '%s\n' '{malformed' > "$desktop_test_data/malformed.jsonl"
truncate -s 33M "$desktop_test_data/oversized.jsonl"
ln -s -- "$PWD/fixtures/local-auth-example.jsonl" "$desktop_test_data/link.jsonl"
```

The optional [Wayland preview launcher](scripts/run-offline) uses Bubblewrap and binds only the display socket, with an isolated home and no network. Use a normal Fedora desktop session for the native chooser and persistence tests. The ignored `preview/` directory can hold an extracted executable, local runtime and test RPM.

## Code boundaries

- The [desktop entry](src/main.jsx) can call the commands listed in its [Tauri capabilities](src-tauri/capabilities/workspaces.json). [Vite](vite.config.js) routes shared practice components to the [local practice adapter](src/api.js). Builds reject the web HTTP client and session provider.
- [Practice](src-tauri/src/practice.rs) reads the embedded synthetic fixture. [Personal imports](src-tauri/src/local_import.rs) parse the selected file in a restricted subprocess. The [local store](src-tauri/src/local_store.rs) validates and persists the normalized data and attached evidence.
- To regenerate the E Corp fixture, activate an environment with the backend requirements, run `python scripts/export_ecorp.py` from `desktop/` and rerun the Rust tests. The script starts from a fresh in-memory database each time.
- Run the web frontend checks from `../frontend` with `npm ci && npm run lint && npm test`. Run the backend suite from the repository root with `python backend/manage.py test app`.
