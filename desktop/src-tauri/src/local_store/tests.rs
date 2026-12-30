use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static DIRECTORY_ID: AtomicU64 = AtomicU64::new(0);
const BASE: i64 = 1_800_000_000_000_000_000;
const SECOND: i64 = 1_000_000_000;

pub(super) struct TestDirectory(PathBuf);

impl TestDirectory {
    pub(super) fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "security-dashboard-store-{}-{}",
            std::process::id(),
            DIRECTORY_ID.fetch_add(1, Ordering::Relaxed)
        )))
    }

    pub(super) fn database(&self) -> PathBuf {
        self.0.join("workspace.sqlite3")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn event(id: impl ToString, offset: i64, success: bool) -> Event {
    let timestamp = BASE + offset * SECOND;
    Event {
        source: "training-auth".to_owned(),
        record_id: id.to_string(),
        host: "lab-01".to_owned(),
        actor: "sample-user".to_owned(),
        service: "samba".to_owned(),
        src_ip: "192.0.2.88".to_owned(),
        observed_at: utc(timestamp),
        observed_unix_nanos: timestamp,
        success,
    }
}

fn parsed(events: Vec<Event>) -> ParsedImport {
    ParsedImport {
        events,
        skipped: 0,
        rejected: 0,
    }
}

fn six() -> Vec<Event> {
    [0, 60, 120, 180, 240, 300]
        .into_iter()
        .enumerate()
        .map(|(index, offset)| event(index, offset, false))
        .collect()
}

#[test]
fn preview_does_not_write_and_replay_deduplicates_by_source_host_record_id() {
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    let mut other_host = event("first", 5, true);
    other_host.host = "lab-02".to_owned();
    let input = ParsedImport {
        events: vec![
            event("first", 10, false),
            other_host,
            event("first", 1, false),
        ],
        skipped: 1,
        rejected: 2,
    };
    let expected = json!({"accepted":2,"duplicate":1,"skipped":1,"rejected":2,
        "earliest":utc(BASE+5*SECOND),"latest":utc(BASE+10*SECOND)});
    assert_eq!(store.preview(&input).unwrap(), expected);
    let empty = store
        .read(Read::Events {
            query: String::new(),
            before: None,
        })
        .unwrap();
    assert_eq!(empty, json!({"rows":[],"next_before":null}));
    assert_eq!(store.commit(&input).unwrap(), expected);
    assert_eq!(store.preview(&input).unwrap()["duplicate"], 3);
    assert_eq!(
        store.commit(&input).unwrap(),
        json!({"accepted":0,"duplicate":3,
        "skipped":1,"rejected":2,"earliest":null,"latest":null})
    );
    let provenance = store
        .connection
        .query_row(
            "SELECT count(*), accepted, duplicate FROM imports",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(provenance, (1, 2, 1));
    assert_eq!(
        fs::metadata(dir.database()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn inclusive_window_freezes_case_and_notes_across_duplicates_late_entries_and_reopen() {
    let dir = TestDirectory::new();
    let path = dir.database();
    let mut store = Store::open(&path).unwrap();
    let mut events = six();
    events.reverse();
    let first = parsed(events);
    store.commit(&first).unwrap();
    let findings = store.read(Read::Findings).unwrap();
    assert_eq!(findings.as_array().unwrap().len(), 1);
    assert_eq!(findings[0]["observed_count"], 6);
    assert_eq!(findings[0]["severity"], "high");
    let finding_id = findings[0]["id"].as_i64().unwrap();
    let case = store
        .change(Change::CreateCase {
            finding_id,
            title: " Replay investigation ".into(),
        })
        .unwrap();
    let id = case["id"].as_i64().unwrap();
    assert_eq!(
        store
            .change(Change::CreateCase {
                finding_id,
                title: "Second attempt".into()
            })
            .unwrap(),
        case
    );
    store
        .change(Change::AddNote {
            id,
            revision: store.read(Read::Case { id }).unwrap()["revision"]
                .as_i64()
                .unwrap(),
            text: "Confirmed with source fixture.".into(),
        })
        .unwrap();
    let original = store.read(Read::Case { id }).unwrap();
    assert_eq!(original["title"], "Replay investigation");
    assert_eq!(original["finding"]["window_start"], utc(BASE));
    assert_eq!(original["finding"]["window_end"], utc(BASE + 300 * SECOND));
    assert_eq!(original["finding"]["threshold"], 5);
    assert_eq!(
        original["notes"][0]["text"],
        "Confirmed with source fixture."
    );
    let evidence = original["finding"]["evidence"].as_array().unwrap();
    assert_eq!(evidence.len(), 6);
    assert_eq!(evidence[0]["observed_at"], utc(BASE));
    assert_eq!(evidence[5]["observed_at"], utc(BASE + 300 * SECOND));

    assert_eq!(store.commit(&first).unwrap()["duplicate"], 6);
    store
        .commit(&parsed(vec![event("late", 50, false)]))
        .unwrap();
    assert_eq!(
        store
            .read(Read::Findings)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    drop(store);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.read(Read::Case { id }).unwrap(), original);
    assert_eq!(store.read(Read::Findings).unwrap()[0]["case_id"], id);
}

#[test]
fn medium_rule_counts_mixed_attempts_and_keeps_source_host_and_ip_isolation() {
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    let mut events: Vec<_> = (0..10).map(|i| event(i, i * 6, i % 2 == 0)).collect();
    let mut other_host = event("host", 60, false);
    other_host.host = "lab-02".to_owned();
    let mut other_ip = event("ip", 60, false);
    other_ip.src_ip = "192.0.2.89".to_owned();
    let mut other_source = event("source", 60, false);
    other_source.source = "another-source".to_owned();
    events.extend([other_host, other_ip, other_source]);
    store.commit(&parsed(events)).unwrap();
    assert_eq!(store.read(Read::Findings).unwrap(), json!([]));
    store.commit(&parsed(vec![event(10, 60, true)])).unwrap();
    let findings = store.read(Read::Findings).unwrap();
    assert_eq!(findings.as_array().unwrap().len(), 1);
    assert_eq!(findings[0]["severity"], "medium");
    assert_eq!(findings[0]["observed_count"], 11);
    assert_eq!(findings[0]["rule"], "rate_abuse");
}

#[test]
fn expired_original_cooldown_does_not_extend_and_outside_window_fails() {
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    let mut beyond = six();
    beyond[0] = event("too-old", -1, false);
    for row in &mut beyond {
        row.host = "lab-negative".to_owned();
    }
    store.commit(&parsed(beyond)).unwrap();
    assert_eq!(store.read(Read::Findings).unwrap(), json!([]));
    store.commit(&parsed(six())).unwrap();
    assert_eq!(store.read(Read::Findings).unwrap()[0]["observed_count"], 6);
    let burst = [310, 370, 430, 490, 550, 600]
        .into_iter()
        .map(|offset| event(offset, offset, false));
    store.commit(&parsed(burst.collect())).unwrap();
    let findings = store.read(Read::Findings).unwrap();
    assert_eq!(findings.as_array().unwrap().len(), 2);
    assert_eq!(findings[0]["detected_at"], utc(BASE + 600 * SECOND));
    assert_eq!(findings[0]["observed_count"], 7);
}

#[test]
fn chronological_search_pages_equal_timestamps_without_duplicates() {
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    let mut events: Vec<_> = (0..105).map(|id| event(id, 20, true)).collect();
    events.push(event("old", 0, true));
    store.commit(&parsed(events)).unwrap();
    let op =
        serde_json::from_value(json!({"op":"events", "query":"SAMBA", "before":null})).unwrap();
    let first = store.read(op).unwrap();
    let pages = first["rows"].as_array().unwrap();
    assert_eq!(pages.len(), 100);
    let cursor = first["next_before"].as_i64().unwrap();
    let last = store
        .read(Read::Events {
            query: "SAMBA".into(),
            before: Some(cursor),
        })
        .unwrap();
    let rest = last["rows"].as_array().unwrap();
    assert!(last["next_before"].is_null());
    assert_eq!(rest.len(), 6);
    assert_eq!(rest.last().unwrap()["observed_at"], utc(BASE));
    let ids: HashSet<_> = pages
        .iter()
        .chain(rest)
        .map(|row| row["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids.len(), 106);
    assert_eq!(
        store
            .read(Read::Events {
                query: "%".into(),
                before: None
            })
            .unwrap()["rows"],
        json!([])
    );
}

#[test]
fn failed_rule_write_rolls_back_events_and_preserves_a_replayable_input() {
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    store
        .connection
        .execute_batch(
            "
        CREATE TRIGGER reject_test_finding BEFORE INSERT ON findings BEGIN
            SELECT RAISE(ABORT, 'test'); END;",
        )
        .unwrap();
    let input = parsed(six());
    assert!(store.commit(&input).is_err());
    assert_eq!(store.preview(&input).unwrap()["accepted"], 6);
    store
        .connection
        .execute_batch("DROP TRIGGER reject_test_finding;")
        .unwrap();
    assert_eq!(store.commit(&input).unwrap()["accepted"], 6);
}

pub(super) fn inventory(store: &mut Store) -> (i64, i64) {
    let events = crate::local_import::parse_example(include_bytes!(
        "../../../fixtures/inventory/sign-ins.jsonl"
    ));
    assert_eq!(store.commit(&events).unwrap()["accepted"], 11);
    let finding = &store.read(Read::Findings).unwrap()[0];
    assert_eq!(finding["rule"], "rate_abuse");
    let id = store
        .change(Change::CreateCase {
            finding_id: finding["id"].as_i64().unwrap(),
            title: "Inventory client".into(),
        })
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    (id, case_revision(store, id))
}

fn case_revision(store: &Store, id: i64) -> i64 {
    store.read(Read::Case { id }).unwrap()["revision"]
        .as_i64()
        .unwrap()
}

fn inventory_sources(store: &mut Store) -> [i64; 3] {
    use crate::evidence::{parse, Kind};
    [
        parse(
            include_bytes!("../../../fixtures/inventory/report.txt"),
            Kind::Report,
        )
        .unwrap(),
        parse(
            include_bytes!("../../../fixtures/inventory/v17.json"),
            Kind::Policy,
        )
        .unwrap(),
        parse(
            include_bytes!("../../../fixtures/inventory/v18.json"),
            Kind::Policy,
        )
        .unwrap(),
    ]
    .map(|input| {
        assert_eq!(store.preview_evidence(&input).unwrap()["duplicate"], false);
        let saved = store.save_evidence(&input).unwrap();
        assert_eq!(saved["duplicate"], false);
        let replay = store.save_evidence(&input).unwrap();
        assert_eq!(replay["duplicate"], true);
        assert_eq!(replay["id"], saved["id"]);
        saved["id"].as_i64().unwrap()
    })
}

#[test]
fn inventory_links_replay_conflicts_and_redaction_survive_reopen() {
    use crate::evidence::{parse, Kind};
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    let (id, revision) = inventory(&mut store);
    let [report_id, before_id, after_id] = inventory_sources(&mut store);
    let sources = store.read(Read::Sources).unwrap();
    assert_eq!(sources["reports"][0]["finding_count"], 2);
    assert_eq!(sources["policies"].as_array().unwrap().len(), 2);
    let conflict = include_str!("../../../fixtures/inventory/v18.json").replace("v18", "v17");
    let conflict = parse(conflict.as_bytes(), Kind::Policy).unwrap();
    assert!(store.preview_evidence(&conflict).is_err());
    assert!(store.save_evidence(&conflict).is_err());
    let diff = store
        .read(Read::Compare {
            before_id,
            after_id,
        })
        .unwrap();
    assert_eq!(
        diff["acls"]["modified"][0]["added_entries"],
        json!(["192.0.2.80/28"])
    );
    assert_eq!(diff["before"]["version"], "v17");
    assert!(store
        .read(Read::Compare {
            before_id,
            after_id: report_id
        })
        .is_err());
    let report = |report_id, finding_index, note: &str| Change::AttachReport {
        id,
        revision,
        report_id,
        finding_index,
        note: note.into(),
    };
    assert!(store
        .change(report(report_id, 2, "Missing finding"))
        .is_err());
    assert!(store.change(report(-1, 0, "Missing report")).is_err());
    assert!(store.change(report(before_id, 0, "Wrong kind")).is_err());
    assert_eq!(
        store
            .change(report(report_id, 0, "Original report note"))
            .unwrap()["duplicate"],
        false
    );
    let original = store.read(Read::Case { id }).unwrap();
    assert_eq!(
        store.change(report(report_id, 0, "Replacement")).unwrap()["duplicate"],
        true
    );
    assert_eq!(store.read(Read::Case { id }).unwrap(), original);
    let policy_revision = case_revision(&store, id);
    let policy = |note: &str| Change::AttachPolicy {
        id,
        revision: policy_revision,
        before_id,
        after_id,
        note: note.into(),
    };
    assert_eq!(
        store.change(policy("Warehouse evidence")).unwrap()["duplicate"],
        false
    );
    let linked = store.read(Read::Case { id }).unwrap();
    assert_eq!(
        store.change(policy("Replacement")).unwrap()["duplicate"],
        true
    );
    assert_eq!(store.read(Read::Case { id }).unwrap(), linked);
    assert_eq!(linked["links"][0]["finding"]["severity"], "low");
    assert_eq!(linked["links"][1]["author"], "Local analyst");
    assert_eq!(linked["links"][1]["after_version"], "v18");
    assert_eq!(linked["links"][1]["note"], "Warehouse evidence");
    store
        .change(Change::AddNote {
            id,
            revision: case_revision(&store, id),
            text: "Private note".into(),
        })
        .unwrap();
    let decide = |revision, action| Change::Decide {
        id,
        revision,
        action,
        reason: "Private review".into(),
    };
    assert!(store.change(decide(revision, Decision::Resolve)).is_err());
    assert!(store
        .change(decide(case_revision(&store, id), Decision::Reopen))
        .is_err());
    let open = case_revision(&store, id);
    store.change(decide(open, Decision::Resolve)).unwrap();
    let closed = case_revision(&store, id);
    assert!(store
        .change(Change::AddNote {
            id,
            revision: closed,
            text: "Closed".into()
        })
        .is_err());
    assert!(store.redacted_export(id, open).is_err());
    let export = store.redacted_export(id, closed).unwrap();
    let safe: Value = serde_json::from_str(&export).unwrap();
    assert_eq!(safe["status"], "resolved");
    assert_eq!(safe["finding"]["observed_count"], 11);
    assert_eq!(safe["report_findings"], 1);
    assert_eq!(safe["policy_comparisons"], 1);
    for sensitive in [
        "Private",
        "Local analyst",
        "192.0.2",
        "inventory",
        "Inventory",
        "Warehouse",
        "warehouse",
        "svc-stock-client",
        "Original report note",
        "Session responses",
    ] {
        assert!(!export.contains(sensitive));
    }
    drop(store);
    let mut store = Store::open(&dir.database()).unwrap();
    assert_eq!(store.redacted_export(id, closed).unwrap(), export);
    store.change(decide(closed, Decision::Reopen)).unwrap();
    let reopened = store.read(Read::Case { id }).unwrap();
    assert_eq!(reopened["status"], "investigating");
    assert_eq!(reopened["history"][0]["action"], "opened");
    assert_eq!(reopened["history"][1]["action"], "resolved");
    assert_eq!(reopened["history"][2]["action"], "reopened");
    assert_eq!(reopened["links"], linked["links"]);
    assert_eq!(reopened["finding"], linked["finding"]);
}

#[test]
fn deletion_requires_current_scoped_preview_and_removes_only_selected_records() {
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    let (id, revision) = inventory(&mut store);
    let [report_id, _, _] = inventory_sources(&mut store);
    store
        .change(Change::AttachReport {
            id,
            revision,
            report_id,
            finding_index: 0,
            note: "Investigation".into(),
        })
        .unwrap();
    let case = Some(id);
    let preview = |store: &Store, id| {
        store.read(Read::Deletion { id }).unwrap()["revision"]
            .as_i64()
            .unwrap()
    };
    let request = |id, revision| Change::Delete { id, revision };
    let first = preview(&store, case);
    assert!(serde_json::from_value::<Change>(json!({"op":"delete","revision":first})).is_err());
    assert!(store.change(request(None, first)).is_err());
    let first = preview(&store, case);
    store.cancel_deletion();
    assert!(store.change(request(case, first)).is_err());
    let stale = preview(&store, None);
    let mut other = Store::open(&dir.database()).unwrap();
    other
        .change(Change::AddNote {
            id,
            revision: case_revision(&other, id),
            text: "New note".into(),
        })
        .unwrap();
    assert!(store.change(request(None, stale)).is_err());
    let counts = store.read(Read::Deletion { id: case }).unwrap();
    assert_eq!(counts["notes"], 1);
    assert_eq!(counts["links"], 1);
    assert_eq!(counts["reports"], 0);
    assert_eq!(counts["events"], 0);
    let old = case_revision(&store, id);
    store
        .change(request(case, counts["revision"].as_i64().unwrap()))
        .unwrap();
    assert!(store.read(Read::Case { id }).is_err());
    let all = store.read(Read::Deletion { id: None }).unwrap();
    assert_eq!(all["notes"], 0);
    assert_eq!(all["decisions"], 0);
    assert_eq!(all["links"], 0);
    assert_eq!(all["events"], 11);
    assert_eq!(all["reports"], 1);
    assert_eq!(all["policies"], 2);
    assert_eq!(all["findings"], 1);
    assert_eq!(all["imports"], 1);
    store.connection.execute_batch("CREATE TRIGGER stop_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'test'); END;").unwrap();
    assert!(store
        .change(request(None, all["revision"].as_i64().unwrap()))
        .is_err());
    assert_eq!(store.read(Read::Deletion { id: None }).unwrap(), all);
    store
        .connection
        .execute_batch("DROP TRIGGER stop_delete;")
        .unwrap();
    store
        .change(request(None, all["revision"].as_i64().unwrap()))
        .unwrap();
    assert_eq!(
        store.read(Read::Sources).unwrap(),
        json!({"reports":[],"policies":[]})
    );
    assert_eq!(store.read(Read::Findings).unwrap(), json!([]));
    let (new_id, _) = inventory(&mut store);
    assert_ne!(new_id, id);
    assert!(other.read(Read::Deletion { id: case }).is_err());
    assert!(store
        .change(Change::AddNote {
            id: new_id,
            revision: old,
            text: "Stale".into()
        })
        .is_err());
    assert!(store.read(Read::Source { id: report_id }).is_err());
}

#[test]
fn upgrade_preserves_v1_cases_and_expires_the_private_snapshot() {
    let dir = TestDirectory::new();
    let path = dir.database();
    secure_database_file(&path).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db.execute_batch(
        "
        INSERT INTO findings VALUES (1,'rate_abuse',1,'lab','host','192.0.2.88','Sample',
            'medium',11,'2026-12-10T11:15:50Z',1,'2026-12-10T11:14:50Z',10,0);
        INSERT INTO cases VALUES (1,1,'Saved case','2026-12-10T11:16:00Z');
        INSERT INTO notes VALUES (1,1,'Original note','2026-12-10T11:16:10Z');
        CREATE TABLE decisions (blocked INTEGER);
    ",
    )
    .unwrap();
    let backup = path.with_extension("sqlite3.v1-migration");
    assert!(Store::open(&path).is_err());
    assert_eq!(
        fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let saved = Connection::open(&backup).unwrap();
    assert_eq!(
        saved
            .query_row("SELECT text FROM notes", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "Original note"
    );
    drop(saved);
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    db.execute_batch("DROP TABLE decisions;").unwrap();
    drop(db);
    let store = Store::open(&path).unwrap();
    assert!(!backup.exists());
    let case = store.read(Read::Case { id: 1 }).unwrap();
    assert_eq!(case["notes"][0]["text"], "Original note");
    assert_eq!(case["history"][0]["action"], "opened");
    assert_eq!(case["history"][0]["created_at"], case["created_at"]);
    assert_eq!(case["status"], "investigating");
    store
        .connection
        .execute_batch("PRAGMA user_version = 999;")
        .unwrap();
    assert!(Store::open(&path).is_err());
}

fn capture_summary() -> Value {
    let time = "2026-12-10T11:16:00.123456789Z";
    json!({
        "format":"pcapng", "sha256":"ab".repeat(32), "parser_version":1,
        "size_bytes":480, "packets":4, "skipped":1, "conversations":2,
        "earliest":time, "latest":time,
        "conversation":{"id":0,"a":"[2001:db8::1]:42550","b":"[2001:db8::2]:443",
            "protocol":"tcp","packets":2,"a_to_b":1,"b_to_a":1,
            "bytes":200,"captured_bytes":180,"earliest":time,"latest":time}
    })
}

#[test]
fn capture_links_are_frozen_case_scoped_and_count_only_in_exports() {
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    let (id, revision) = inventory(&mut store);
    let summary = capture_summary();
    let original = store.read(Read::Case { id }).unwrap();
    let attach =
        |store: &mut Store, s: &Value, note: &str| store.attach_capture(id, revision, s, note);
    assert!(attach(&mut store, &summary, "   ").is_err());
    for key in ["path", "comments", "packets_raw"] {
        let mut bad = summary.clone();
        bad[key] = json!("CANARY_NEVER_STORE");
        assert!(attach(&mut store, &bad, "Rejected").is_err());
    }
    let mut bad = summary.clone();
    bad["conversation"]["rows"] = json!([{"payload":"CANARY_NEVER_STORE"}]);
    assert!(attach(&mut store, &bad, "Rejected").is_err());
    assert_eq!(store.read(Read::Case { id }).unwrap(), original);
    assert_eq!(
        attach(&mut store, &summary, "Private capture note").unwrap()["duplicate"],
        false
    );
    let saved = store.read(Read::Case { id }).unwrap();
    assert_eq!(saved["finding"], original["finding"]);
    assert_eq!(saved["links"][0]["kind"], "capture");
    assert_eq!(saved["links"][0]["capture"], summary);
    assert_eq!(saved["links"][0]["note"], "Private capture note");
    assert_eq!(saved["links"][0]["author"], "Local analyst");
    assert_eq!(
        attach(&mut store, &summary, "Replacement").unwrap()["duplicate"],
        true
    );
    let mut different = summary.clone();
    different["conversation"]["bytes"] = json!(201);
    assert!(attach(&mut store, &different, "Changed").is_err());
    different["conversation"]["id"] = json!(1);
    assert!(attach(&mut store, &different, "Stale").is_err());
    drop(store);
    assert!(
        !String::from_utf8_lossy(&fs::read(dir.database()).unwrap()).contains("CANARY_NEVER_STORE")
    );
    let mut store = Store::open(&dir.database()).unwrap();
    assert_eq!(store.read(Read::Case { id }).unwrap(), saved);
    let revision = case_revision(&store, id);
    let export = store.redacted_export(id, revision).unwrap();
    let redacted: Value = serde_json::from_str(&export).unwrap();
    assert_eq!(redacted["capture_summaries"], 1);
    for private in [
        "Private capture note",
        "2001:db8",
        "pcapng",
        "abababab",
        "captured_bytes",
        "42550",
    ] {
        assert!(!export.contains(private));
    }

    store
        .change(Change::Decide {
            id,
            revision,
            action: Decision::Resolve,
            reason: "Complete".into(),
        })
        .unwrap();
    assert!(store
        .attach_capture(id, case_revision(&store, id), &different, "Closed")
        .is_err());
    let counts = store.read(Read::Deletion { id: Some(id) }).unwrap();
    assert_eq!(counts["links"], 1);
    store
        .change(Change::Delete {
            id: Some(id),
            revision: counts["revision"].as_i64().unwrap(),
        })
        .unwrap();
    assert_eq!(store.read(Read::Deletion { id: None }).unwrap()["links"], 0);
}

#[test]
fn captures_share_evidence_cap_with_reports_and_clear_with_the_workspace() {
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    let (id, revision) = inventory(&mut store);
    let [report_id, before_id, after_id] = inventory_sources(&mut store);
    store
        .change(Change::AttachReport {
            id,
            revision,
            report_id,
            finding_index: 0,
            note: "Report".into(),
        })
        .unwrap();
    let mut summary = capture_summary();
    let mut revision = case_revision(&store, id);
    for n in 1..investigations::MAX_LINKS {
        summary["sha256"] = json!(format!("{n:064x}"));
        store
            .attach_capture(id, revision, &summary, "Selected")
            .unwrap();
        revision += 1;
    }
    assert!(store
        .attach_capture(id, revision, &capture_summary(), "Over limit")
        .is_err());
    assert!(store
        .change(Change::AttachPolicy {
            id,
            revision,
            before_id,
            after_id,
            note: "Over limit".into()
        })
        .is_err());
    assert_eq!(case_revision(&store, id), revision);
    let all = store.read(Read::Deletion { id: None }).unwrap();
    assert_eq!(all["links"], investigations::MAX_LINKS);
    store
        .change(Change::Delete {
            id: None,
            revision: all["revision"].as_i64().unwrap(),
        })
        .unwrap();
    assert_eq!(store.read(Read::Deletion { id: None }).unwrap()["links"], 0);
}

#[test]
fn failed_v3_upgrade_preserves_existing_investigation_for_retry() {
    let dir = TestDirectory::new();
    let path = dir.database();
    let mut store = Store::open(&path).unwrap();
    let (id, revision) = inventory(&mut store);
    let existing = store.read(Read::Case { id }).unwrap();
    // Reconstruct the v3 schema with a deliberate conflict to exercise rollback.
    store
        .connection
        .execute_batch(
            "DROP VIEW evidence_links; DROP TABLE capture_links;
        PRAGMA user_version=3; CREATE TABLE evidence_links (blocked INTEGER);",
        )
        .unwrap();
    drop(store);
    assert!(Store::open(&path).is_err());
    let backup = path.with_extension("sqlite3.v3-migration");
    assert_eq!(
        fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        3
    );
    assert!(db.prepare("SELECT 1 FROM capture_links").is_err());
    db.execute_batch("DROP TABLE evidence_links;").unwrap();
    drop(db);
    let mut store = Store::open(&path).unwrap();
    assert!(!backup.exists());
    assert_eq!(store.read(Read::Case { id }).unwrap(), existing);
    store
        .attach_capture(id, revision, &capture_summary(), "After migration")
        .unwrap();
}

#[test]
fn editor_saves_immutable_policy_versions_and_loads_full_sources_after_comparison() {
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    let save = |snapshot: &str| {
        serde_json::from_value::<Change>(json!({"op":"save_policy", "snapshot":snapshot})).unwrap()
    };
    let v17 = include_str!("../../../fixtures/inventory/v17.json");
    let v18 = include_str!("../../../fixtures/inventory/v18.json");
    let first = store.change(save(v17)).unwrap();
    assert_eq!(first["duplicate"], false);
    let before_id = first["id"].as_i64().unwrap();
    let original = store.read(Read::Source { id: before_id }).unwrap();
    let revision = store.read(Read::Deletion { id: None }).unwrap()["revision"].clone();

    let replay = v17.replace("11:00:00Z", "12:00:00+01:00");
    let duplicate = store.change(save(&replay)).unwrap();
    assert_eq!(duplicate["duplicate"], true);
    assert_eq!(duplicate["id"], before_id);
    assert!(store.change(save(&v18.replace("v18", "v17"))).is_err());
    assert_eq!(
        store.read(Read::Deletion { id: None }).unwrap()["revision"],
        revision
    );
    let second = store.change(save(v18)).unwrap();
    let after_id = second["id"].as_i64().unwrap();
    assert_ne!(before_id, after_id);
    drop(store);

    let store = Store::open(&dir.database()).unwrap();
    let diff = store
        .read(Read::Compare {
            before_id,
            after_id,
        })
        .unwrap();
    assert_eq!(
        diff["acls"]["modified"][0]["added_entries"],
        json!(["192.0.2.80/28"])
    );
    assert_eq!(
        store.read(Read::Source { id: before_id }).unwrap(),
        original
    );
    let loaded = store.read(Read::Source { id: after_id }).unwrap();
    let draft: Value = serde_json::from_str(v18).unwrap();
    for field in [
        "schema_version",
        "policy",
        "version",
        "exported_at",
        "rules",
        "acls",
    ] {
        assert_eq!(loaded[field], draft[field]);
    }
    assert_eq!(loaded["kind"], "policy");
    assert_eq!(loaded["id"], after_id);
    assert!(loaded["imported_at"].is_string());
}

#[test]
fn editor_rejects_malformed_or_oversized_inline_policies_before_saving() {
    let dir = TestDirectory::new();
    let mut store = Store::open(&dir.database()).unwrap();
    let v17 = include_str!("../../../fixtures/inventory/v17.json");
    let limit = crate::evidence::Kind::Policy.byte_limit();
    let at_limit = format!("{v17}{}", " ".repeat(limit - v17.len()));
    let initial = store.read(Read::Deletion { id: None }).unwrap();
    for snapshot in [
        "{".to_owned(),
        include_str!("../../../fixtures/inventory/report.txt").to_owned(),
        v17.replace("\"schema_version\": 1", "\"schema_version\": 2"),
        v17.replace("default-deny", "inventory"),
        v17.replace("2026-12-09T11:00:00Z", "2026-12-09T11:00:00"),
        v17.replacen('{', "{\"path\":\"not-a-file\",", 1),
        format!("{at_limit} "),
    ] {
        assert!(store.change(Change::SavePolicy { snapshot }).is_err());
    }
    assert!(
        serde_json::from_value::<Change>(json!({"op":"save_policy","snapshot":v17,"id":1}))
            .is_err()
    );
    assert!(serde_json::from_value::<Change>(json!({"op":"save_policy","snapshot":{}})).is_err());
    assert_eq!(store.read(Read::Deletion { id: None }).unwrap(), initial);
    assert!(store
        .change(Change::SavePolicy { snapshot: at_limit })
        .is_ok());
}
