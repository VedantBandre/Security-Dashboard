# Security Dashboard for Fedora

**Desktop roadmap · 30 December 2026 · Fedora 44 KDE Plasma, x86_64**

Steps 1–6 are implemented on the desktop branch. [Try the synthetic Inventory investigation and monitoring workflow](../desktop/README.md#reproduce-the-inventory-investigation). The current build supports opt-in structured user-service events, saved Zeek logs and [offline PCAP and PCAPNG preview](../desktop/README.md#review-an-offline-capture). The signed release gate remains open. Retention is manual with separate record limits. Automatic expiry and the storage budget below are proposals.

Build an **offline investigation workbench for one Linux user**. Start with one action an analyst can finish in a minute. Open a file of sign-in events, see why one group triggered an alert, open a case and record a decision. Close the app, reopen it offline and find the same evidence.

Keep the [web demo](https://ecorp-dashboard.vercel.app/) for visitors. Ship the desktop app separately from this repository as a signed Fedora RPM. Its data stays on the machine. A web account, cloud subscription and listening server should all be unnecessary.

| Decision | Recommendation |
| --- | --- |
| Desktop | Tauri 2, Rust, bundled React/Vite views and local SQLite |
| First useful release | File import, detection, search, case history and evidence links. No elevated access |
| Practice | Keep a disposable, offline E Corp workspace. Make it impossible to mix real and training data |
| Monitoring | Start with imported logs. Add opt-in, user-readable journal sources and connection records next |
| Packets | Later, allow offline inspection of selected captures. Keep packet collection out of the first release |
| Distribution | One Linux target, Fedora 44 KDE on Wayland, x86_64. Measure before adding other platforms |

Jump to the [first implementation task](#first-implementation-task), [milestones](#delivery-order), [privacy controls](#workspaces-consent-and-privacy) or [release targets](#release-measurements).

## What would make this a SIEM?

A security information and event management system collects records, turns them into comparable events, detects patterns and helps an analyst investigate the evidence. The console can be browser-based. [Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/overview), for example, is a cloud SIEM with a portal.

A desktop client makes sense here because a user can review sensitive files offline. Call the first release a **local security event investigator**. Claim single-host SIEM functionality once it can follow a real authorized source, recover after interruption, correlate different event types, explain its alerts and expire data predictably. Central collection from a fleet, team permissions, immutable evidence storage, antivirus and prevention remain outside this scope.

### A scenario worth demonstrating

1. In practice mode, open the Inventory case. The fictional client `192.0.2.88` generated a burst of successful sign-ins. Inspect the event times and the rule that counted them.
2. Compare warehouse proxy versions v17 and v18. The later snapshot adds `192.0.2.80/28`, which contains that client. Open the linked scanner observation. These are leads. Neither a policy change nor a report proves what caused the burst.
3. In a later milestone, load a **synthetic** connection summary for the same interval. Show the common address, time overlap, source and uncertainty. Let the analyst link the summary, document what remains unknown, and resolve or reopen the case.
4. Switch to **This computer**. There should be no E Corp accounts, cases, filters or suggested detections there. Show a separate, user-selected test file and demonstrate deletion.

## Current code and gaps

Reviewed [main at 7232673](https://github.com/VedantBandre/Security-Dashboard/tree/72326731630fcf6eb1d2979fb6cbbe680ce3dd91). Use [the existing workflow](ROADMAP.md) and [E Corp walkthrough](ECORP.md) as acceptance examples.

| Existing behavior | Desktop decision |
| --- | --- |
| [React app](../frontend/src/App.jsx), [HTTP client](../frontend/src/api.js) and [session provider](../frontend/src/auth/SessionProvider.jsx) depend on Django identity, cookies and a workspace header | Extract view inputs, actions and a data adapter. Web keeps its session provider. Desktop starts at a workspace picker with no login form or fallback URL |
| [Login ingestion](../backend/app/services.py) and [event views](../backend/app/views.py) store sign-ins, flag every event from a matching IP and return full lists | Keep source history searchable. Distinguish the exact contributing events from other activity at the same address. Query bounded pages and aggregates in the database |
| [Rules](../backend/app/detection.py) keep a snapshot per source and rule during cooldown | Establish parity on synthetic replay before adding a new rule. Version the detection and store its inputs and time window |
| [Models](../backend/app/models.py) pair a case with one finding. [Case detail](../frontend/src/components/CaseDetail.jsx) and [linked evidence](../frontend/src/components/CaseEvidence.jsx) already support decisions, notes and evidence review | Keep the initiating finding, add explicit related findings and events. Preserve the revision check and history. Single-user ownership comes from the local profile |
| [Interactive demo](../backend/app/demo_workspace.py) uses a temporary database per session | Generate a sanitized training bundle at development time. Never ship a Django database, password hash, browser session or production secret |

### Use the companion projects as data sources

- **[Proxy-Based-Firewall](https://github.com/VedantBandre/Proxy-Based-Firewall/blob/37e519d1235988f9e5760b70dec63376abc61b94/api.py)** manages Squid policy lists for domains, ports and MAC addresses. Use the dashboard’s [version 1 snapshot format](FIREWALL_POLICIES.md) and its [before](examples/firewall-policy-before.json) and [after](examples/firewall-policy-after.json) examples. Preserve stable rule IDs, condition order, negation, relative rule moves and unordered membership. The [offline converter](../scripts/squid-snapshot.mjs) combines the three managed lists with explicit starter rules for a proposal. Lists alone cannot establish effective access. Use an ordered policy export to model an existing configuration. Do not start the management API, edit Squid or reload services.
- **[Vulnerability-Scanner](https://github.com/VedantBandre/Vulnerability-Scanner/blob/2b13ccc9c23a6da19510ceb7a69faf809d93a133/utils.py)** prints a report with a local timestamp and severity totals. Match [the report parser](../backend/app/scanner_reports.py), keep only the target origin, validate counts and deduplicate normalized reports. Prompt for a timezone if a timestamp lacks an offset, or label it unresolved and exclude it from timed correlations. Import a saved report only. Never fetch its target or run a scan.
- Keep the existing report limits of 32 KiB and 100 findings. Limit policy snapshots to 64 KiB, 100 rules and 50 groups. Reuse [the synthetic Inventory records](../backend/app/portfolio_evidence.py) and [attachment tests](../backend/app/test_investigation_evidence.py) for duplicate, missing and cross-workspace references.

## Technical direction

| Option | Fit and tradeoff |
| --- | --- |
| **[Tauri 2](https://v2.tauri.app/concept/architecture/) + Rust** | Reuses the current React design through [system WebKitGTK](https://v2.tauri.app/reference/webview-versions/). Rust handles ingestion, queries and permissions. Costs include a second implementation of key Django rules and testing the actual Linux webview |
| [Electron](https://www.electronjs.org/docs/latest/) | Familiar JavaScript tooling and predictable Chromium rendering. Bundles Chromium and Node, adding release size and a [runtime update obligation](https://www.electronjs.org/docs/latest/tutorial/security). Reconsider if WebKit breaks an essential interaction |
| [GTK 4 + Rust](https://gtk-rs.org/gtk4-rs/stable/latest/book/) | Strong choice for native widgets. Rebuilding the tables, case reader, keyboard navigation and themes would delay the first useful investigation |
| Bundled Django on loopback | Best Python reuse, with a second runtime, server lifecycle, port and local client authentication to maintain. Keep Django as the web implementation and test oracle |

**Pick Tauri provisionally.** The application shell is native and React renders inside the system webview. Measure the complete process tree on Fedora before claiming lower memory use. Keep the Rust library independent of Tauri so a different shell remains possible.

```text
frontend/src/                    shared display components and data contracts
  web entry                      existing session provider → HTTP → Django
  desktop entry                  local workspace → typed IPC → Rust
desktop/src-tauri/               window policy, file dialogs, specific commands, RPM
desktop/crates/core/             events, rules, case transitions and retention
desktop/crates/store/            migrations, queries, source checkpoints and backups
desktop/crates/importer/         isolated parsing worker for selected files
desktop/fixtures/                synthetic inputs and expected results, no real captures
```

These paths describe the proposed layout. Use separate build entries. Only the web build may include the network client, sign-in or demo reset code. The desktop release loads packaged assets and has no localhost service. Exclude desktop build output, captures and local stores in both Git and Docker ignore files before development starts. Run desktop checks separately from the current web and PostgreSQL jobs.

**Start at the data boundary.** Give the same case reader a web adapter and a desktop adapter. Define versioned, typed operations such as `list_events(filters, cursor, limit)`, `get_finding(id)`, `open_case(finding_id, title)` and `add_note(id, expected_revision, text)`. The backend owns the active workspace, identity, authorization, timestamps and limits. It returns small objects and typed errors. No arbitrary SQL, command strings, file paths or URLs from the webview.

## Workspaces, consent and privacy

Open on two clear choices. Nothing is collected on first launch.

| Choice | Behavior |
| --- | --- |
| **Try E Corp offline** | Load an embedded synthetic dataset into a disposable in-memory store. Show a persistent Practice badge. Allow investigation and reset. Disable system sources and personal imports. Discard on exit or switch |
| **This computer** | Begin with an empty persistent store. Show enabled sources, last successful event, retention and storage used. Preserve investigations across restarts. Allow explicit import, export, pause, revoke and delete |

Use separate stores. Switching cancels work, closes handles, clears rendered results, search caches and selection, and invalidates outstanding requests and source grants. Give each request a workspace generation, reject stale replies and clear the webview’s history. Do not carry real event data in URLs. Do not rely on a front-end filter. Store no events or notes in browser storage. Disable automatic reload of the last case in the other mode.

### What the user can authorize

| Action | Initial state and scope | Ending access |
| --- | --- | --- |
| Import file | One file picked via the [desktop file chooser](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.FileChooser.html). Preview recognized fields, size, date range and data to be kept before committing | Cancel discards the preview. Commit closes the input. Deleting the import leaves the original intact |
| Follow my user journal | Off. User selects a supported unit and fields. Start from now for this session only. Display coverage and dropped or unreadable records | Pause stops reads. Revoke closes the reader, cancels queued writes and clears its checkpoint. Offer separate deletion of stored history |
| Review connection logs or a capture | Off. One selected file. Show privacy implications before parsing. Offer a metadata preview before saving any summary | Closing the preview clears it. Show exactly which summaries were linked to a case |
| Export | Off. Select one case, preview redacted JSON, choose a local destination and confirm | No upload or background sync. Warn that copies outside the app are outside its retention controls |

A consent dialog expresses a choice. Linux permissions still decide what the process can read. A portal picker alone does not confine a regular RPM process.

- Use [local, current-user journal access](https://www.freedesktop.org/software/systemd/man/latest/sd_journal_open.html) and validate the trusted [user and unit fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html). Only recognized adapters may produce authentication events. Discard unrelated message text before storage. Do not treat arbitrary journal messages as sign-ins.
- User logs may be empty or lack system authentication records such as sshd failures. Report **source unavailable**, **no matching entries** and **permission denied** separately. Offer an authorized, sanitized export. Never request group membership, root, packet capabilities or relaxed SELinux for the GUI.
- No telemetry, advertising, external fonts, DNS lookups, remote enrichment, crash uploads, automatic update calls or network listeners in the release. Supply updates through deliberate package installation. Do not log paths, credentials, usernames, addresses, payloads or case text in diagnostics. Make sanitized diagnostics reviewable before export.

### Security boundaries and storage

1. **Treat all records as hostile input.** Use a local-only window, a restrictive [content security policy](https://v2.tauri.app/security/csp/) allowing only bundled assets and required IPC, text rendering and no external navigation. Explicitly register [capabilities](https://v2.tauri.app/security/capabilities/) and scope the app commands through `AppManifest::commands`. Tauri custom commands are broadly available by default. Check permissions and input again in Rust. Exclude shell, general filesystem, HTTP and updater plugins.
2. **Confine importers.** The broker opens a selected regular file read-only, rejects devices, pipes and symlinks, validates the opened handle and passes only that handle to an unprivileged worker. No inherited secrets, database handles or network access. Use [Landlock](https://man7.org/linux/man-pages/man7/landlock.7.html) for filesystem restrictions and a tested [seccomp](https://man7.org/linux/man-pages/man2/seccomp.2.html) policy for worker operations. Limit bytes, rows, nesting, output, memory, CPU and wall time. Revalidate worker output. If isolation is unavailable, disable the affected importer and explain why.
3. **Keep the database private.** Use an app-specific directory under [XDG_DATA_HOME](https://specifications.freedesktop.org/basedir-spec/latest/) with mode `0700`, private files `0600` and restrictive creation permissions. Include temporary files, backups and [SQLite WAL side files](https://sqlite.org/wal.html). Use parameterized queries, foreign keys and transactions. Do not allow arbitrary SQLite files or extensions. Use consistent [database backups](https://www.sqlite.org/backup.html) before migrations. Keep backups private and expire them.
4. **Describe protection honestly.** Filesystem permissions do not stop root, malware running as the same user or someone reading an unencrypted disk offline. For sensitive deployments, evaluate a maintained encrypted store and key management, including unavailable or locked KDE wallets, explicit recovery and no silent plaintext fallback. Do not claim tamper-proof history, guaranteed secure erasure or database encryption without tested support.
5. **Minimize retained data.** Proposed defaults are 7 days or 250 MiB of ordinary events, whichever comes first. Show a warning before eviction. Pin only the necessary evidence for open cases, with review after 30 days. Expire resolved case data after a visible, configurable period, initially 30 days. Cap total storage including pinned records. Pause imports at the cap instead of silently losing evidence. Preview effects on linked cases, indexes and backups before deletion. Never delete the source file.

## How the event pipeline works

```text
selected input → bounded parser → validation and preview → normalized events
                                                          ↓
case timeline ← frozen evidence ← explainable rules ← indexed local store
```

- **Normalize.** Start with versioned JSON Lines. Record source, host alias, stable source record ID, type, observed UTC time, received time, precision, actor, service, outcome, optional source and destination endpoints, parser version and import ID. Allow unknown fields only under a documented schema policy. Never save a raw log line by default.
- **Preserve provenance.** Deduplicate on source identity plus a stable record ID, or file digest plus record position for a replay of the same file. Two identical attempts at different positions must still count twice. Store accepted, skipped, duplicate and rejected counts with sanitized reasons. Commit batches and their cursor together. On cancellation, roll back staged rows or explicitly report completed batches. Surface journal rotation and gaps.
- **Bound work.** Index by time and ID, source and time, and actor and time. Page by cursor, initially 100 rows. Have one writer with a bounded queue, batched inserts and batched UI notifications. Run parsing away from the UI. Limit the first JSON Lines importer to 32 MiB, 100,000 rows and 16 KiB per record. Reopening an inbox must never load the entire event table.
- **Preserve the two rules.** For the same source IP, the sixth failure within 300 seconds triggers a high finding. The eleventh attempt of either outcome in 60 seconds triggers a medium finding. Include both window endpoints. Exclude future records. Freeze the evidence IDs, rule version, threshold, actual count and interval at detection. Reuse a finding only during its original cooldown. Test against [Django’s investigation suite](../backend/app/test_investigations.py).
- **Handle time explicitly.** Replay imports in event-time order with a deterministic tie breaker. Separate late arrivals from live alerts. Recompute affected windows as a labeled revision, never silently change evidence already attached to a case. Quarantine impossible dates or unresolved zones. Never combine unrelated sources solely because two machines share an IP.
- **Add a cross-source lead.** A service account sign-in burst and a matching new connection for that host within five minutes can appear as related activity. Require known host mapping and overlapping time, show the matching fields, and include a counterexample with shared NAT or a missing host. Let the analyst decide. Keep new correlations separate from the original findings.

Example of one **synthetic** input record for the proposed importer. This file contract is independent of the current HTTP login endpoint.

```json
{"v":1,"id":"lab-001","source":"training-auth","host":"lab-01","type":"auth","observed_at":"2026-12-10T10:00:00Z","actor":"demo-user","service":"samba","src_ip":"192.0.2.88","outcome":"failure"}
```

Use six distinct IDs over two minutes as a positive fixture. With five failures, or one of the six more than 300 seconds earlier, expect zero high findings. Replay the same file twice and confirm there is still only one finding for the positive case.

## Network visibility without a privileged desktop

Start with [Zeek connection logs](https://docs.zeek.org/en/current/logs/conn.html) in JSON Lines. Import only authorized exports. Map time, endpoints, protocol, duration and byte counts with their original meanings. Show a timeline, top peers, protocol totals and a filter from case to related flows. Missing counters stay unknown. A connection record cannot prove a successful sign-in. Label every view with its capture interval and the limits of its coverage.

Add a lightweight capture explorer only after the importer sandbox passes its tests.

1. Choose one uncompressed [PCAP or PCAPNG file](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html). Evaluate a maintained [streaming Rust parser](https://docs.rs/pcap-parser/latest/pcap_parser/) against a synthetic corpus before locking the dependency. Begin with Ethernet, IPv4/IPv6 and TCP/UDP summaries. Document unsupported link types, fragments and timestamp precision.
2. Start with a 64 MiB input cap, 250,000 packet limit and bounded flow table. Reject unreasonable block lengths before allocation. Test truncated data, mixed interfaces, malformed lengths, missing timestamps, cancellation and limit exhaustion. Never display partial totals as complete.
3. Render packet time, endpoints, ports, protocol and length, grouped into conversations. Keep the preview in memory. Persist only a chosen summary, provenance, counters and the analyst’s note. Discard payloads, comments, name-resolution records and embedded secrets. No reassembly, decryption, protocol plugins, live capture or active network probing.
4. Validate counters against known fixture results and an independent offline reader. Ensure malformed files cannot hang the UI, read unrelated files, access the network or leave partial evidence. Revisit continuous flow monitoring only after a separate permission and threat review.

## Delivery order

Each row is a proposed reviewable milestone. Stop at a failed gate. The first public download can ship after steps 1–4 and the packaging checks in step 7. Defer continuous monitoring and packet features until their own gates pass.

| Step | Scope | Exit test |
| --- | --- | --- |
| 1. Contracts | Capture expected event, finding, case, note and comparison results from synthetic Django tests. Introduce the case-reader adapter with web behavior unchanged | The same component renders the web and local fixtures. All current web checks stay green |
| 2. Fedora prototype | Minimal Tauri window, packaged views, two workspaces and the offline E Corp exercise | With network disabled, see 676 interactive sign-ins, seven cases and two unclaimed findings. Open an eighth case, reset practice, prove local data unchanged. Compare with [interactive tests](../backend/app/test_demo_workspace.py) |
| 3. Real import | One authorized JSON Lines file, worker isolation, preview, normalized SQLite store, both rules, search and an evidence timeline | Empty, cancelled, malformed and repeated imports behave predictably. With the six-event fixture, create a case, add a note, restart and verify the frozen evidence |
| 4. Local investigations | Add saved reports, policy comparisons, decision history, reopening, redacted export and deletion | Reproduce the Inventory investigation without any external service. Verify conflicting versions fail and duplicate links preserve the original author and note |
| 5. Monitoring | Opt-in user journal for a supported source, connection log import, checkpoints and one explainable cross-source rule | Test denied and empty sources, pause, revoke, gaps, restart, duplicate records and an unrelated same-IP event. No reads or writes after revocation |
| 6. Capture preview | Bounded offline PCAP and PCAPNG summaries in the restricted worker | Pass the malformed-file corpus, denial tests and resource limits. No payload in the database, logs or exports |
| 7. Release gate for each version | Reproducible build instructions, locked dependencies, signed RPM, checksums, dependency list, migration and rollback exercise | Clean Fedora VM installs, launches offline, upgrades and restores the previous version and backup. Removing the app preserves user data unless separately deleted |

### First implementation task

Start with [InvestigationsPage](../frontend/src/pages/InvestigationsPage.jsx) and [CaseDetail](../frontend/src/components/CaseDetail.jsx). Move only their read operations and necessary child lookups behind the adapter. Keep the HTTP implementation as the web default. Add a synthetic adapter test that fails if the local path touches `fetch`. Compare the case title, contributing events, timestamps, note order and linked evidence against the current web result. Add desktop writes once this boundary is tested. Avoid a full UI rewrite or a second repository.

### Fedora setup for the implementation branch

The planning host was Fedora 44 KDE x86_64 with SELinux enforcing. The shell lacked Cargo, Rust, GCC and `rpmbuild`, and the WebKitGTK and GTK development packages were absent. This plan installs nothing. Confirm again on the build machine.

```sh
cat /etc/fedora-release
uname -m
getenforce
command -v rustc cargo gcc rpmbuild
pkg-config --modversion webkit2gtk-4.1 gtk+-3.0
```

Use a clean Fedora 44 build environment and the [Fedora-specific Tauri prerequisites](https://v2.tauri.app/start/prerequisites/). Install the Rust toolchain, C development tools, WebKitGTK 4.1 and package build dependencies there. Pin Rust, the Tauri CLI and JavaScript dependencies to tested versions. Commit lockfiles. Build using a non-root account. Keep SELinux enforcing in the test VM. Check KDE file selection, cancellation, scaling, keyboard focus, light and dark themes and offline startup in the actual packaged WebKit window.

Once the proposed `desktop/` workspace exists, run Rust formatting, Clippy, locked tests and worker fuzz cases in addition to the existing web suite. Build and [sign the RPM](https://v2.tauri.app/distribute/rpm/) in a protected release job. Keep signing keys out of pull requests. Reject an unknown newer database schema. Test recovery from an interrupted migration using a consistent pre-upgrade backup and the matching prior binary.

### Release measurements

These are proposed targets. No desktop benchmark has run. Record machine, OS, WebKit version and release commit. Compare repeated cold and warm starts separately.

| Check | Initial acceptance target |
| --- | --- |
| Responsiveness | Usable inbox within 2 seconds on a warm launch. First 100 rows of a common indexed query within 200 ms at p95 over 100,000 synthetic events |
| Resources | Idle CPU under 1% of one core over five minutes without monitoring. Total idle proportional memory under 200 MiB including WebKit helpers. Measure peak usage and package size separately |
| Import | Process 100,000 synthetic records in 30 seconds or less on the reference machine. Cancel within one second. Stay responsive and recover cleanly from disk full and worker exit |
| Privacy | With network available in a controlled VM, observe zero app-initiated external connections or DNS requests across launch, practice, import, search, case work and exit. Check child processes too. Repeat disconnected and verify all local workflows |
| Separation | Switch modes mid-import, restart after a crash, revoke a source, expire records and inspect exports, caches and logs for synthetic sentinel values. No cross-workspace results or unapproved data retention |

## Protect the public demo

Keep the existing web entry and [Render deployment](RENDER-SQLITE.md) independent. Vercel serves the UI and forwards dashboard API requests to Render. That deployment was published separately from the desktop branch. The frontend can appear while the [free Render service wakes](https://render.com/docs/free). Its session still needs Django.

Do not put real events, packet files, local paths, private databases or credentials in the repository, build context, public demo or CI artifacts. Only generated synthetic fixtures may travel between the web and desktop test suites. Keep Azure planning independent. Update the main README and add a download link only when a tested release exists.
