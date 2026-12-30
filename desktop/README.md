# Security Dashboard for Fedora

Security Dashboard is an offline desktop app for investigating sign-in events. It uses Tauri 2 and the system WebKitGTK engine. Both workspaces run without an account, a Django server, or an internet connection.

## Choose a workspace

- **Try E Corp offline** opens a fictional investigation inbox. Use **Offline practice** in the top bar for a walkthrough. Start with **New case**, review the SharePoint finding, and enter a title. In the case, add a note or use **Manage** to assign an analyst and record a resolution. In **Monitoring**, replay the Inventory sign-ins, inspect network records and link them to case #4. **Firewall policies** lets you try a Squid rule change against a sample request. Practice uses bundled examples and leaves the system firewall untouched.
- **This computer** opens your personal workspace. Saved sign-ins, connections, findings, reports, policy versions and cases persist on this computer. **Monitoring** starts with journal access off, including after a restart.

Use **Switch workspace** in the top bar to return to the chooser. The practice copy resets when you switch away or close the app. You can also use its reset arrow and select **Restore demo**. A fresh copy has 676 events, nine findings, seven cases and two unclaimed findings. Use fictional notes in practice.

## Import and investigate sign-ins

1. In **This computer**, select **Choose a file**. Use the native chooser to select one regular `.jsonl` or `.ndjson` file you’re authorized to use.
2. Review accepted, duplicate, skipped and rejected counts and the accepted events’ date range. **Import events** saves the accepted rows and evaluates the detection rules. **Cancel** discards the preview. Opening the workspace prepares the local database, and no records from the preview are saved before confirmation.
3. In **Events**, search by account, service, source IP, host or source label. Use **Older events** and **Newer events** to move between pages of up to 100 rows.
4. Open **Findings**, choose **Create case** on a finding and save the title. Review the frozen evidence timeline and add a note under **Notes**. **Cases** opens saved investigations. Existing evidence snapshots keep their original events when later imports add more data.

The rules group events by source label, host and source IP. **Repeated failed logins** appears when more than five failures occur in five minutes. **High login attempt rate** appears when more than ten attempts, successful or failed, occur in one minute.

The app keeps normalized event fields and import counts in the per-user `local/workspace.sqlite3` database under its application data directory. On Fedora the default is `~/.local/share/com.vedantbandre.securitydashboard/local/workspace.sqlite3`. The original file stays in place. Only the opt-in user journal adapter reads local logs beyond files you select. The app discards raw input lines and has no live network capture or uploads.

### JSON Lines format

Write one UTF-8 JSON object per line. Use `v: 1` and `type: "auth"`. Each row needs a stable source `id`, a `source` label, `host` alias, `actor` account label, `service`, IPv4 or IPv6 `src_ip`, RFC 3339 `observed_at` with a time zone, and `outcome` set to `"success"` or `"failure"`. The [six-row synthetic example](fixtures/local-auth-example.jsonl) uses reserved test addresses and shows every field.

`source` and `service` accept up to 64 bytes. `id`, `host` and `actor` accept up to 128 bytes. Identifiers start with an ASCII letter or digit and accept letters, digits, `-`, `_`, `.`, `:` and `@`. Account labels may contain spaces and Unicode, with no surrounding whitespace or control characters.

The importer accepts up to 32 MiB and 100,000 lines per file and rejects individual lines over 16 KiB. It skips blank lines and otherwise schema-shaped rows with an unsupported version or type. Invalid JSON, missing or extra fields, and invalid field values are rejected. A repeat of the same source, host and record ID is counted as a duplicate. The isolated parser has a 12-second worker deadline and requires Landlock and seccomp support.

## Try a Squid policy

Open **Firewall policies**. In practice, switch between warehouse-proxy v17 and v18 to see why the Inventory request changes from denied to allowed. Select **New Squid draft**, then **Blocked site**. Move the domain rule below the device rule to see the effect of order. Practice edits are temporary.

In **This computer**, change the example lists or edit a saved policy as a new version. **Save snapshot** records the rules and lists locally. The test request stays in the UI. **Compare versions** shows the differences. To use copies of the original project's domain, port and MAC lists, follow the [offline conversion guide](../docs/FIREWALL_POLICIES.md#convert-the-companion-projects-lists), then choose **Import snapshot**. The app does not contact the proxy or change its configuration.

## Reproduce the Inventory investigation

Use [the synthetic inputs](fixtures/inventory/) in a fresh **This computer** workspace. Each import is optional and shows a preview. The app reads saved observations offline. It never contacts a report target or changes a firewall.

1. In **Events**, choose [sign-ins.jsonl](fixtures/inventory/sign-ins.jsonl) and import the 11 sign-ins. Open **Findings** and create a case from the high attempt rate for `192.0.2.88`. Name it `Inventory retries`.
2. In **Scanner reports**, import [report.txt](fixtures/inventory/report.txt). The saved report keeps the target origin, reported time and findings. The time zone is unknown. The importer accepts a UTF-8 console report up to 32 KiB with at most 100 findings and checks its severity totals.
3. In **Firewall policies**, import [v17.json](fixtures/inventory/v17.json) and [v18.json](fixtures/inventory/v18.json). Compare the warehouse group. The added subnet `192.0.2.80/28` contains the client. This overlap is a lead. It cannot establish why the client retried. The [snapshot format](../docs/FIREWALL_POLICIES.md) supports 64 KiB, 100 rules and 50 groups. A changed snapshot requires a new version.
4. Open **Cases** and select the case. In **Linked evidence**, attach the low-severity scanner finding and the v17 to v18 comparison, recording why each is relevant. Repeating an attachment preserves its original author, note and time.
5. In **Monitoring**, enter sensor name `warehouse-proxy`. Check **Match a known host and service account** and enter responder `192.0.2.10`, sign-in source `inventory`, host `warehouse` and account `svc-stock-client`. Choose [connections.jsonl](fixtures/inventory/connections.jsonl). Check the three accepted connections, two mapped to the responder, then save them.
6. Expand **Related activity**. Only `CStockSync` matches. The same originator contacted another responder in `CSharedNAT`, and `CLateSync` started one microsecond after the five-minute cutoff. Open the related case and use **Connections** to review the matching fields. Add a note explaining what remains unknown, link the connection and check **Linked evidence**. The original 11 events stay unchanged.
7. Under **Manage**, record a resolution reason and select **Resolve case**. To add more evidence, enter a reopening reason and select **Reopen case**. Review the decisions in **History** after restarting.

[View the Inventory timeline](../docs/screenshots/desktop-monitoring.png) · [Review the matching connection](../docs/screenshots/desktop-related-connection.png)

## Monitor one user service

**This computer → Monitoring** can follow one exact `.service` unit in your [local user journal](https://www.freedesktop.org/software/systemd/man/latest/sd_journal_open.html). Enter its name and a stable host alias. Only choose **Include account names for matching** if needed. Select **Follow from now**. No earlier records are imported.

The supported source is a user service that emits the structured `auth-v1` contract below. The reader checks the [journal-owned user ID and unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) and uses the journal timestamp. The service supplies the other fields. It must be a service you trust. Ordinary message text, system sshd records and other users’ entries are outside this source.

| Field | Example | Meaning |
| --- | --- | --- |
| `SD_EVENT` | `auth-v1` | Required adapter name |
| `SD_ID` | `attempt-001` | Stable event ID, unique within this unit and host |
| `SD_SERVICE` | `inventory` | Service label |
| `SD_SRC_IP` | `192.0.2.88` | IPv4 or IPv6 origin |
| `SD_OUTCOME` | `failure` | Either `success` or `failure` |
| `SD_ACTOR` | `svc-stock-client` | Only read and required when account names are enabled |

The event source is `journal/<unit>`. Account names default to `[withheld]`, which cannot produce an account match. A readable journal with no matching entries is different from denied access or an unavailable per-user journal. For unavailable sources, use an authorized, sanitized sign-in export. No extra permissions are requested.

The reader checks up to 100 matching records at a time while the personal workspace is open. Busy imports can delay checks. Each check closes its handle. A connection-local memory checkpoint advances in the same transaction as the events. If rotation removes the checkpoint, the reader reports a gap and rechecks available records since authorization or resume, deduplicating on source, host and ID. Counts describe the current session. A gap can mean records are unavailable.

- **Pause** stops reads. **Resume from now** skips the paused interval and reports a coverage gap.
- **Revoke access** invalidates queued polls, clears the checkpoint and keeps previously saved evidence. Leaving the workspace or restarting ends access too.
- **Delete journal history** previews the journal events and dependent findings, cases, notes and links to remove. Independently imported connections and analyst-entered mappings remain. The original journal stays untouched.

## Review a saved connection log

Use **Monitoring → Choose connection log** for one authorized [Zeek conn.log](https://docs.zeek.org/en/current/logs/conn.html) JSON Lines export. Use a consistent sensor name. A preview shows the new start-time range and counts before saving. The same isolated worker and size limits apply as for sign-ins. Connection IDs are unique per sensor. Replaying a row is safe. A conflicting row or mapping for an existing ID rejects the batch.

The importer keeps TCP and UDP `uid`, decimal Unix start time `ts` (up to nine fractional digits), originator and responder IPs and ports, `proto`, optional `duration` in seconds, and optional `orig_bytes` and `resp_bytes` payload counts. Missing counters remain unknown. IP-layer counters and other fields are discarded. The timeline shows the first and last observed starts, protocol totals and the five most frequent responders for the selected records. Coverage can be incomplete.

An optional mapping binds a responder IP to a known sign-in source, host and service account. Lead rule v1 requires all events in a frozen high-rate finding to share that account, an exact source and host match, the sign-in IP as originator, and a connection start from the detection instant through five minutes later, inclusive. The timeline shows the most recent matching finding. **Connections** in a case filters to its own finding. A lead cannot establish the client's identity or a successful sign-in. Only an explicit link saves a case snapshot and note.

## Review an offline capture

Open **This computer → Monitoring → Review capture** or **Linked evidence → Review capture** on an open case. Select one authorized, uncompressed PCAP or PCAPNG file. A capture may contain private or confidential data. The app reads an existing file offline. It has no live capture, packet reassembly, name lookup or decryption.

- Review supported and skipped packet counts and the UTC time range. **Review** opens the packets in one bidirectional conversation. Endpoint A sent its first observed packet. Matching IP addresses, ports and protocol group the two directions across the file. Reused endpoints can span multiple sessions and interfaces.
- Compare original wire lengths with bytes recorded in the file. A shorter recorded length can indicate capture truncation. Times and counters cover supported packets only. A capture alone cannot establish identity or sign-in outcome.
- **Cancel reading** interrupts parsing. **Discard preview** drops the in-memory results. Either action leaves cases unchanged.
- **Link to case** shows the exact conversation, coverage, file fingerprint and parser version. Choose an open case if necessary and add an explanation. The app stores the selected summary, counters, provenance, note and local attribution. It discards the packet list, file path, payload, comments, name records and embedded secrets. Linking the same conversation twice preserves the original note and time. Deleting its case removes the saved link.

[Conversation list](../docs/screenshots/desktop-capture.png) · [Packet details](../docs/screenshots/desktop-capture-packets.png)

### Coverage and limits

The broker passes only the selected regular file descriptor to a restricted worker. The worker streams through a bounded buffer. The broker validates typed results and calculates totals. At most 100 conversations or packets are returned to the window at once. A failed parse or exhausted limit discards the whole preview.

| Input | Supported scope |
| --- | --- |
| File | 64 MiB, 250,000 packet records including skipped packets, 4,096 conversations, 12-second worker deadline |
| PCAP | Version 2.4 in either byte order with microsecond or nanosecond timestamps |
| PCAPNG | Version 1.0, multiple sections and interfaces, Enhanced Packet Blocks and legacy Packet Blocks. Section byte order, signed seconds offsets and decimal or binary timestamp resolution are applied. Sub-nanosecond values round down. Times must fit nonnegative signed Unix nanoseconds. |
| Frame | Up to 256 KiB. Ethernet with up to two VLAN tags, direct TCP or UDP over IPv4 or IPv6 |
| Limits | 1 MiB per PCAPNG block and 256 interfaces per section |
| Skipped | Unsupported links, IP fragments, IPv6 extension headers, unusable frame headers, other transports and Simple Packet Blocks without timestamps |

The [reader](src-tauri/src/capture/reader.rs) implements this subset. A synthetic evaluation of `pcap-parser` 0.17.0 found discrepancies for a big-endian timestamp offset, binary resolution and mismatched section lengths. The [regression corpus](src-tauri/src/capture/reader/tests.rs) covers these inputs.

### Reproduce the capture check

From `desktop/`, use Python 3.10+ and a new directory. The script generates only synthetic records with documentation addresses. With a built app and `tcpdump` available, the optional second command compares the isolated worker with the independent offline reader, including counts, lengths, timestamps and absence of payload and comment markers in worker output.

```sh
python3 scripts/check_capture.py --write-samples /tmp/dashboard-capture-samples
python3 scripts/check_capture.py --worker ./src-tauri/target/release/security-dashboard
cargo test --release --frozen --manifest-path src-tauri/Cargo.toml -- --ignored --exact local_import::tests::isolated_worker_denies_unrelated_access
```

Open either generated file. Expect four packets across two conversations and 320 wire bytes. In the Inventory case, review the TCP pair `192.0.2.88:50124` and `192.0.2.10:443`. Check two packets with 152 wire bytes total. Link the summary, restart and verify the saved note. The redacted export should contain only the count of linked capture summaries for this evidence type.

## Export and delete

Under **Manage**, select **Export redacted JSON**. Review the exact output, then choose a new filename in a local folder that supports hard links. The summary includes the rule, counts including linked connections, time window, status and decision times. It excludes titles, identities, IP addresses, free text, policy contents and scanner messages. The export is private to the current user and existing files are protected from replacement.

**Delete case** previews the case, notes, decisions and links that will be removed. The original finding and imported records remain available. **Events → Clear workspace data** previews all local records before removing them. Source files and separately saved exports stay on disk. Version 1, 2 and 3 workspaces upgrade to schema 4 transactionally with a private temporary backup that expires after successful verification. Records remain until you delete them. The workspace limits sign-ins and connections to 250,000 each. Monitoring shows the allocated database size. Deletion does not guarantee physical erasure.

## Build the Fedora x86_64 RPM

Use a Fedora 44 development environment with Rust, Cargo, GCC, Node 24, npm, GTK 3, WebKitGTK 4.1, `systemd-devel` and the [Fedora Tauri development packages](https://v2.tauri.app/start/prerequisites/). Prepare dependencies before disconnecting. Run these commands from `desktop/`.

```sh
npm ci
cargo fetch --locked --manifest-path src-tauri/Cargo.toml
npm run build
cargo test --release --frozen --manifest-path src-tauri/Cargo.toml
cargo clippy --release --frozen --manifest-path src-tauri/Cargo.toml --all-targets --no-deps -- -D warnings
CARGO_NET_OFFLINE=true npm run tauri build -- --ci --no-sign --bundles rpm -- --frozen
```

The default executable path is `src-tauri/target/release/security-dashboard`. The unsigned local test RPM is in `src-tauri/target/release/bundle/rpm/`. A custom `CARGO_TARGET_DIR` relocates both. Installing the RPM can require an internet connection to resolve system dependencies.

### Isolated journal test

The regular Rust suite skips two host-specific tests. Run the separate worker denial check above and the native journal fixture test below. With `bubblewrap` and `systemd-journal-remote` installed, run this separately from `desktop/src-tauri` as a regular user. It runs only the native test in four isolated environments, without mounting the host journal. It covers denial, unavailable and empty sources, batching, cursor replay and rotation.

```sh
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="bash $PWD/src/journal/smoke.sh" cargo test --release --frozen
```

## Manual test with a fresh workspace

Run from `desktop/` in a Fedora graphical session. Use the same `desktop_test_data` shell variable each time you restart the app during this test.

```sh
desktop_test_data=$(mktemp -d)
XDG_DATA_HOME="$desktop_test_data" ./src-tauri/target/release/security-dashboard
```

1. Open practice, add a fictional note, then switch away and reopen practice to check that the note has disappeared.
2. Open **This computer**, choose `fixtures/local-auth-example.jsonl`, check six accepted rows and cancel. Check that **Events** is still empty. Choose the file again and import it. Search for `192.0.2.44` and check for six failed sign-ins. Search for an unrelated value to check the empty result.
3. In **Findings**, select **Create case** on **Repeated failed logins**, name it `Example sign-in review`, and add a fictional note in **Notes**. Its frozen evidence should show all six failures. Close the app, rerun the `XDG_DATA_HOME` command, and reopen the saved case in **This computer**. Check the note and evidence, then select the same sample again. The preview should show six duplicates and zero accepted rows. Cancel the preview.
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
