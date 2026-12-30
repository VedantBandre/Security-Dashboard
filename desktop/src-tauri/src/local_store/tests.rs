use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static DIRECTORY_ID: AtomicU64 = AtomicU64::new(0);
const BASE: i64 = 1_800_000_000_000_000_000;
const SECOND: i64 = 1_000_000_000;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "security-dashboard-store-{}-{}",
            std::process::id(),
            DIRECTORY_ID.fetch_add(1, Ordering::Relaxed)
        )))
    }

    fn database(&self) -> PathBuf {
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
