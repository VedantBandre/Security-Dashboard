mod captures;
pub(crate) mod flows;
mod investigations;
mod migration;
pub(crate) mod monitor;
mod privacy;

use std::cell::Cell;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::local_import::{Event, ParsedImport};

const MAX_EVENTS: i64 = 250_000;
const MAX_CASES: i64 = 1_000;
const MAX_NOTES_PER_CASE: i64 = 200;
const EVENT_PAGE_SIZE: usize = 100;
const SCHEMA_VERSION: i64 = 4;
const DATABASE_ERROR: &str = "The local workspace could not complete the database operation.";

const SCHEMA: &str = "
CREATE TABLE imports (
    id INTEGER PRIMARY KEY,
    received_at TEXT NOT NULL,
    parser_version INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    duplicate INTEGER NOT NULL,
    skipped INTEGER NOT NULL,
    rejected INTEGER NOT NULL
);
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    import_id INTEGER NOT NULL REFERENCES imports (id),
    source TEXT NOT NULL,
    record_id TEXT NOT NULL,
    host TEXT NOT NULL,
    actor TEXT NOT NULL,
    service TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    observed_ns INTEGER NOT NULL,
    success INTEGER NOT NULL CHECK (success IN (0, 1)),
    UNIQUE (source, host, record_id)
);
CREATE INDEX events_by_time ON events (observed_ns DESC, id DESC);
CREATE INDEX events_by_detection_scope ON events (source, host, src_ip, observed_ns, record_id);
CREATE TABLE findings (
    id INTEGER PRIMARY KEY,
    rule TEXT NOT NULL,
    rule_version INTEGER NOT NULL,
    source TEXT NOT NULL,
    host TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    observed_count INTEGER NOT NULL,
    detected_at TEXT NOT NULL,
    detected_ns INTEGER NOT NULL,
    window_start TEXT NOT NULL,
    threshold INTEGER NOT NULL,
    is_revision INTEGER NOT NULL CHECK (is_revision IN (0, 1)),
    UNIQUE (source, host, src_ip, rule, detected_ns)
);
CREATE TABLE finding_evidence (
    finding_id INTEGER NOT NULL REFERENCES findings (id),
    event_id INTEGER NOT NULL REFERENCES events (id),
    position INTEGER NOT NULL,
    PRIMARY KEY (finding_id, position)
);
CREATE TABLE cases (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL UNIQUE REFERENCES findings (id),
    title TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE notes (
    id INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES cases (id),
    text TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX notes_by_case ON notes (case_id, id);
PRAGMA user_version = 1;
";

const INSERT_EVENT: &str = "
INSERT INTO events (import_id, source, record_id, host, actor, service, src_ip, observed_at, observed_ns, success)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
ON CONFLICT (source, host, record_id) DO NOTHING";

const FINDING_COLUMNS: &str = "
SELECT f.id, f.title, f.severity, f.src_ip, f.host, f.observed_count, f.detected_at, c.id,
       f.rule, f.rule_version, f.source, f.is_revision, f.window_start, f.threshold
FROM findings f LEFT JOIN cases c ON c.finding_id = f.id";

pub struct Store {
    connection: Connection,
    deletion_preview: Cell<Option<(privacy::Target, i64)>>,
    monitoring: monitor::Monitoring,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Read {
    Events {
        query: String,
        before: Option<i64>,
    },
    Findings,
    Cases,
    Case {
        id: i64,
    },
    Sources,
    Source {
        id: i64,
    },
    Compare {
        before_id: i64,
        after_id: i64,
    },
    Flows {
        case_id: Option<i64>,
        before: Option<i64>,
    },
    Monitoring,
    JournalDeletion,
    Deletion {
        id: Option<i64>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Resolve,
    Reopen,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    SavePolicy {
        snapshot: String,
    },
    CreateCase {
        finding_id: i64,
        title: String,
    },
    AddNote {
        id: i64,
        revision: i64,
        text: String,
    },
    DeleteJournal {
        revision: i64,
    },
    AttachFlow {
        id: i64,
        revision: i64,
        flow_id: i64,
        note: String,
    },
    AttachReport {
        id: i64,
        revision: i64,
        report_id: i64,
        finding_index: usize,
        note: String,
    },
    AttachPolicy {
        id: i64,
        revision: i64,
        before_id: i64,
        after_id: i64,
        note: String,
    },
    Decide {
        id: i64,
        revision: i64,
        action: Decision,
        reason: String,
    },
    Delete {
        #[serde(deserialize_with = "Option::deserialize")]
        id: Option<i64>,
        revision: i64,
    },
}

#[derive(Serialize)]
struct ImportSummary {
    accepted: usize,
    duplicate: usize,
    skipped: usize,
    rejected: usize,
    earliest: Option<String>,
    latest: Option<String>,
    #[serde(skip)]
    span: Option<(i64, i64)>,
}

impl ImportSummary {
    fn new(parsed: &ParsedImport) -> Self {
        Self {
            accepted: 0,
            duplicate: 0,
            skipped: parsed.skipped,
            rejected: parsed.rejected,
            earliest: None,
            latest: None,
            span: None,
        }
    }

    fn include(&mut self, event: &Event) {
        let timestamp = event.observed_unix_nanos;
        let (first, last) = self.span.unwrap_or((timestamp, timestamp));
        if self.span.is_none() || timestamp < first {
            self.earliest = Some(event.observed_at.clone());
        }
        if self.span.is_none() || timestamp > last {
            self.latest = Some(event.observed_at.clone());
        }
        self.span = Some((first.min(timestamp), last.max(timestamp)));
        self.accepted += 1;
    }
}

fn database_error(_: rusqlite::Error) -> String {
    DATABASE_ERROR.to_owned()
}

fn value(value: impl Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|_| DATABASE_ERROR.to_owned())
}

fn secure_database_file(path: &Path) -> Result<(), String> {
    let failed = || "The local workspace could not open a private database.".to_owned();
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(failed)?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .map_err(|_| failed())?;
    let directory = fs::symlink_metadata(parent).map_err(|_| failed())?;
    if !directory.is_dir() || directory.permissions().mode() & 0o077 != 0 {
        return Err(failed());
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => return Err(failed()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(failed()),
    }
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|_| failed())?;
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(|_| failed())
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        secure_database_file(path)?;
        let mut connection = Connection::open(path).map_err(database_error)?;
        connection
            .busy_timeout(Duration::from_secs(2))
            .map_err(database_error)?;
        connection.execute_batch("PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY; PRAGMA trusted_schema = OFF; PRAGMA secure_delete = ON;")
            .map_err(database_error)?;
        migration::prepare(&mut connection, path)?;
        connection.execute_batch("CREATE TEMP TABLE journal_position (id INTEGER PRIMARY KEY CHECK(id=1), cursor TEXT)").map_err(database_error)?;
        Ok(Self {
            monitoring: monitor::Monitoring::default(),
            connection,
            deletion_preview: Cell::new(None),
        })
    }

    pub fn preview(&self, parsed: &ParsedImport) -> Result<Value, String> {
        let mut seen = HashSet::new();
        let mut summary = ImportSummary::new(parsed);
        let mut exists = self
            .connection
            .prepare_cached(
                "SELECT id FROM events WHERE source = ?1 AND host = ?2 AND record_id = ?3",
            )
            .map_err(database_error)?;
        for event in &parsed.events {
            let key = (&event.source, &event.host, &event.record_id);
            if seen.insert(key)
                && exists
                    .query_row(params![key.0, key.1, key.2], |row| row.get::<_, i64>(0))
                    .optional()
                    .map_err(database_error)?
                    .is_none()
            {
                summary.include(event);
            } else {
                summary.duplicate += 1;
            }
        }
        value(summary)
    }

    pub fn commit(&mut self, parsed: &ParsedImport) -> Result<Value, String> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        let summary = Self::insert_events(&tx, parsed)?;
        tx.commit().map_err(database_error)?;
        value(summary)
    }

    fn insert_events(tx: &Transaction<'_>, parsed: &ParsedImport) -> Result<ImportSummary, String> {
        if parsed.events.is_empty() {
            return Ok(ImportSummary::new(parsed));
        }
        let (count, last_existing_id) = tx
            .query_row(
                "SELECT count(*), coalesce(max(id), 0) FROM events",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .map_err(database_error)?;
        let mut summary = ImportSummary::new(parsed);
        let mut affected = BTreeSet::new();
        tx.execute("
            INSERT INTO imports (received_at, parser_version, accepted, duplicate, skipped, rejected)
            VALUES (?1, 1, 0, 0, ?2, ?3)
        ", params![now()?, parsed.skipped as i64, parsed.rejected as i64]).map_err(database_error)?;
        let import_id = tx.last_insert_rowid();
        {
            let mut insert = tx.prepare_cached(INSERT_EVENT).map_err(database_error)?;
            for event in &parsed.events {
                let inserted = insert
                    .execute(params![
                        import_id,
                        event.source,
                        event.record_id,
                        event.host,
                        event.actor,
                        event.service,
                        event.src_ip,
                        event.observed_at,
                        event.observed_unix_nanos,
                        event.success
                    ])
                    .map_err(database_error)?;
                if inserted == 0 {
                    summary.duplicate += 1;
                    continue;
                }
                summary.include(event);
                if count + summary.accepted as i64 > MAX_EVENTS {
                    return Err(
                        "The local workspace has reached its event limit. No events were imported."
                            .to_owned(),
                    );
                }
                let scope = (&*event.source, &*event.host, &*event.src_ip);
                affected.insert(scope);
            }
        }
        if summary.accepted == 0 {
            tx.execute("DELETE FROM imports WHERE id=?1", [import_id])
                .map_err(database_error)?;
            return Ok(summary);
        }
        for scope in affected {
            evaluate_scope(tx, scope, last_existing_id).map_err(database_error)?;
        }
        tx.execute(
            "UPDATE imports SET accepted = ?1, duplicate = ?2 WHERE id = ?3",
            params![summary.accepted as i64, summary.duplicate as i64, import_id],
        )
        .map_err(database_error)?;
        investigations::next_revision(tx)?;
        Ok(summary)
    }

    pub fn read(&self, request: Read) -> Result<Value, String> {
        // Multi-query details must come from the same snapshot if another instance is open.
        let _snapshot = self
            .connection
            .unchecked_transaction()
            .map_err(database_error)?;
        match request {
            Read::Events { query, before } => self.events(&query, before),
            Read::Findings => self.findings(),
            Read::Cases => self.cases(),
            Read::Case { id } => self.case_detail(id),
            Read::Sources => self.sources(),
            Read::Source { id } => self.source(id),
            Read::Compare {
                before_id,
                after_id,
            } => self.compare(before_id, after_id),
            Read::Flows { case_id, before } => self.flows(case_id, before),
            Read::Deletion { id } => self.preview_deletion(id.into()),
            Read::Monitoring => self.storage(),
            Read::JournalDeletion => self.preview_deletion(privacy::Target::Journal),
        }
    }

    pub fn change(&mut self, request: Change) -> Result<Value, String> {
        match request {
            Change::SavePolicy { snapshot } => self.save_policy(&snapshot),
            Change::CreateCase { finding_id, title } => self.create_case(finding_id, &title),
            Change::AddNote { id, revision, text } => self.add_note(id, revision, &text),
            Change::AttachReport {
                id,
                revision,
                report_id,
                finding_index,
                note,
            } => self.attach(
                id,
                revision,
                investigations::Link::Report {
                    report_id,
                    finding_index,
                },
                &note,
            ),
            Change::AttachPolicy {
                id,
                revision,
                before_id,
                after_id,
                note,
            } => self.attach(
                id,
                revision,
                investigations::Link::Policy {
                    before_id,
                    after_id,
                },
                &note,
            ),
            Change::Decide {
                id,
                revision,
                action,
                reason,
            } => self.decide(id, revision, action, &reason),
            Change::AttachFlow {
                id,
                revision,
                flow_id,
                note,
            } => self.attach_flow(id, revision, flow_id, &note),
            Change::Delete { id, revision } => self.delete(id.into(), revision),
            Change::DeleteJournal { revision } => self.delete(privacy::Target::Journal, revision),
        }
    }
}

#[derive(Serialize)]
struct EventRow {
    source: String,
    id: i64,
    actor: String,
    service: String,
    src_ip: String,
    host: String,
    observed_at: String,
    success: bool,
}

fn event_row(row: &Row<'_>) -> rusqlite::Result<EventRow> {
    Ok(EventRow {
        source: row.get(7)?,
        id: row.get(0)?,
        actor: row.get(1)?,
        service: row.get(2)?,
        src_ip: row.get(3)?,
        host: row.get(4)?,
        observed_at: row.get(5)?,
        success: row.get(6)?,
    })
}

#[derive(Serialize)]
struct FindingSummary {
    id: i64,
    title: String,
    severity: String,
    src_ip: String,
    host: String,
    observed_count: i64,
    detected_at: String,
    case_id: Option<i64>,
    rule: String,
    rule_version: i64,
    source: String,
    is_revision: bool,
}

fn finding_row(row: &Row<'_>) -> rusqlite::Result<FindingSummary> {
    Ok(FindingSummary {
        id: row.get(0)?,
        title: row.get(1)?,
        severity: row.get(2)?,
        src_ip: row.get(3)?,
        host: row.get(4)?,
        observed_count: row.get(5)?,
        detected_at: row.get(6)?,
        case_id: row.get(7)?,
        rule: row.get(8)?,
        rule_version: row.get(9)?,
        source: row.get(10)?,
        is_revision: row.get(11)?,
    })
}

#[derive(Serialize)]
struct CaseSummary {
    id: i64,
    title: String,
    finding_id: i64,
    created_at: String,
    status: String,
    revision: i64,
}

fn case_row(row: &Row<'_>) -> rusqlite::Result<CaseSummary> {
    Ok(CaseSummary {
        id: row.get(0)?,
        title: row.get(1)?,
        finding_id: row.get(2)?,
        created_at: row.get(3)?,
        status: row.get(4)?,
        revision: row.get(5)?,
    })
}

fn utc(nanos: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(nanos))
        .expect("an i64 nanosecond timestamp is within the calendar range")
        .format(&Rfc3339)
        .expect("an i64 nanosecond timestamp has an RFC 3339 year")
}

fn now() -> Result<String, String> {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| DATABASE_ERROR.to_owned())
}

fn checked_text<'a>(input: &'a str, length: usize, empty_or_long: &str) -> Result<&'a str, String> {
    let text = input.trim();
    if text.is_empty() || text.chars().count() > length || text.contains('\0') {
        return Err(empty_or_long.to_owned());
    }
    Ok(text)
}

impl Store {
    fn events(&self, query: &str, before: Option<i64>) -> Result<Value, String> {
        let query = query.trim();
        if query.chars().count() > 200 {
            return Err("Search is limited to 200 characters.".to_owned());
        }
        let cursor = before
            .map(|id| {
                self.connection
                    .query_row(
                        "SELECT observed_ns FROM events WHERE id = ?1",
                        [id],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()
                    .map_err(database_error)?
                    .ok_or_else(|| "The event page changed. Start the search again.".to_owned())
            })
            .transpose()?;
        let mut events = self.connection.prepare_cached("
            SELECT id, actor, service, src_ip, host, observed_at, success, source FROM events
            WHERE (observed_ns, id) < (?2, ?3) AND (
                ?1 = '' OR instr(lower(actor), lower(?1)) > 0 OR instr(lower(service), lower(?1)) > 0
                OR instr(lower(src_ip), lower(?1)) > 0 OR instr(lower(host), lower(?1)) > 0
                OR instr(lower(source), lower(?1)) > 0)
            ORDER BY observed_ns DESC, id DESC LIMIT ?4
        ").map_err(database_error)?;
        let mut rows = events
            .query_map(
                params![
                    query,
                    cursor.unwrap_or(i64::MAX),
                    before.unwrap_or(i64::MAX),
                    (EVENT_PAGE_SIZE + 1) as i64
                ],
                event_row,
            )
            .map_err(database_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(database_error)?;
        let has_more = rows.len() > EVENT_PAGE_SIZE;
        rows.truncate(EVENT_PAGE_SIZE);
        let next_before = rows.last().filter(|_| has_more).map(|row| row.id);
        Ok(json!({ "rows": rows, "next_before": next_before }))
    }

    fn findings(&self) -> Result<Value, String> {
        let sql = format!("{FINDING_COLUMNS} ORDER BY f.detected_ns DESC, f.id DESC");
        let mut findings = self.connection.prepare(&sql).map_err(database_error)?;
        let rows = findings
            .query_map([], finding_row)
            .map_err(database_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(database_error)?;
        value(rows)
    }

    fn cases(&self) -> Result<Value, String> {
        let mut cases = self
            .connection
            .prepare_cached("SELECT id, title, finding_id, created_at, status, revision FROM cases ORDER BY id DESC")
            .map_err(database_error)?;
        let rows = cases
            .query_map([], case_row)
            .map_err(database_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(database_error)?;
        value(rows)
    }

    fn case_detail(&self, id: i64) -> Result<Value, String> {
        let case = self
            .connection
            .query_row(
                "SELECT id, title, finding_id, created_at, status, revision FROM cases WHERE id = ?1",
                [id],
                case_row,
            )
            .optional()
            .map_err(database_error)?
            .ok_or_else(|| "The case was not found.".to_owned())?;
        let sql = format!("{FINDING_COLUMNS} WHERE f.id = ?1");
        let (summary, window_start, threshold) = self
            .connection
            .query_row(&sql, [case.finding_id], |row| {
                Ok((
                    finding_row(row)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, i64>(13)?,
                ))
            })
            .map_err(database_error)?;
        let mut evidence = self
            .connection
            .prepare_cached(
                "
            SELECT e.id, e.actor, e.service, e.src_ip, e.host, e.observed_at, e.success, e.source
            FROM finding_evidence link JOIN events e ON e.id = link.event_id
            WHERE link.finding_id = ?1 ORDER BY link.position
        ",
            )
            .map_err(database_error)?;
        let evidence = evidence
            .query_map([case.finding_id], event_row)
            .map_err(database_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(database_error)?;
        let mut notes = self
            .connection
            .prepare_cached("SELECT id, text, created_at FROM notes WHERE case_id = ?1 ORDER BY id")
            .map_err(database_error)?;
        let notes = notes
            .query_map([id], |row| {
                Ok(
                    json!({ "id": row.get::<_, i64>(0)?, "text": row.get::<_, String>(1)?,
                "created_at": row.get::<_, String>(2)? }),
                )
            })
            .map_err(database_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(database_error)?;
        let window_end = summary.detected_at.clone();
        let finding = value(FindingDetail {
            summary,
            window_start,
            window_end,
            threshold,
            evidence,
        })?;
        Ok(
            json!({ "id": case.id, "title": case.title, "finding_id": case.finding_id,
            "created_at": case.created_at, "status": case.status, "revision": case.revision,
            "finding": finding, "notes": notes, "links": self.links(id)?, "history": self.history(id)? }),
        )
    }

    fn create_case(&mut self, finding_id: i64, title: &str) -> Result<Value, String> {
        let title = checked_text(title, 120, "Use a case title between 1 and 120 characters.")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        let existing = tx
            .query_row(
                "SELECT id FROM cases WHERE finding_id = ?1",
                [finding_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(database_error)?;
        if let Some(id) = existing {
            return Ok(json!({ "id": id }));
        }
        let count = tx
            .query_row("SELECT count(*) FROM cases", [], |row| row.get::<_, i64>(0))
            .map_err(database_error)?;
        if count >= MAX_CASES {
            return Err("The local workspace has reached its case limit.".to_owned());
        }
        // Use the sequence for the ID too, so another instance's stale case list
        // cannot open or preview deletion of a replacement with the same row ID.
        let revision = investigations::next_revision(&tx)?;
        let created_at = now()?;
        let inserted = tx
            .execute(
                "
            INSERT INTO cases (id, finding_id, title, created_at, revision)
            SELECT ?4, id, ?2, ?3, ?4 FROM findings WHERE id = ?1
        ",
                params![finding_id, title, created_at, revision],
            )
            .map_err(database_error)?;
        if inserted == 0 {
            return Err("The finding was not found.".to_owned());
        }
        let id = tx.last_insert_rowid();
        investigations::record_decision(&tx, id, "opened", "", &created_at)?;
        tx.commit().map_err(database_error)?;
        Ok(json!({ "id": id }))
    }

    fn add_note(&mut self, id: i64, revision: i64, text: &str) -> Result<Value, String> {
        let text = checked_text(text, 4_000, "Use a note between 1 and 4,000 characters.")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        investigations::revise_case(&tx, id, revision, "investigating", "investigating")?;
        let count = tx
            .query_row(
                "SELECT count(*) FROM notes WHERE case_id = ?1",
                [id],
                |row| row.get::<_, i64>(0),
            )
            .map_err(database_error)?;
        if count >= MAX_NOTES_PER_CASE {
            return Err("This case has reached its note limit.".to_owned());
        }
        tx.execute(
            "INSERT INTO notes (case_id, text, created_at) VALUES (?1, ?2, ?3)",
            params![id, text, now()?],
        )
        .map_err(database_error)?;
        let id = tx.last_insert_rowid();
        tx.commit().map_err(database_error)?;
        Ok(json!({ "id": id }))
    }
}

#[derive(Serialize)]
struct FindingDetail {
    #[serde(flatten)]
    summary: FindingSummary,
    window_start: String,
    window_end: String,
    threshold: i64,
    evidence: Vec<EventRow>,
}

type Scope<'a> = (&'a str, &'a str, &'a str);

struct Rule {
    id: &'static str,
    title: &'static str,
    severity: &'static str,
    threshold: usize,
    window_ns: i64,
    failed_only: bool,
}

const RULES: [Rule; 2] = [
    Rule {
        id: "brute_force",
        title: "Repeated failed logins",
        severity: "high",
        threshold: 5,
        window_ns: 300 * 1_000_000_000,
        failed_only: true,
    },
    Rule {
        id: "rate_abuse",
        title: "High login attempt rate",
        severity: "medium",
        threshold: 10,
        window_ns: 60 * 1_000_000_000,
        failed_only: false,
    },
];

struct DetectionEvent {
    id: i64,
    nanos: i64,
    success: bool,
}

fn evaluate_scope(
    tx: &Transaction<'_>,
    scope: Scope<'_>,
    last_existing_id: i64,
) -> rusqlite::Result<()> {
    let mut statement = tx.prepare_cached(
        "
        SELECT id, observed_ns, success FROM events
        WHERE source = ?1 AND host = ?2 AND src_ip = ?3 ORDER BY observed_ns, record_id
    ",
    )?;
    let events = statement
        .query_map(params![scope.0, scope.1, scope.2], |row| {
            Ok(DetectionEvent {
                id: row.get(0)?,
                nanos: row.get(1)?,
                success: row.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let previous_latest = events
        .iter()
        .rev()
        .find(|event| event.id <= last_existing_id)
        .map(|event| event.nanos);
    for rule in &RULES {
        if events.len() > rule.threshold {
            evaluate_rule(tx, scope, rule, &events, previous_latest)?;
        }
    }
    Ok(())
}

fn evaluate_rule(
    tx: &Transaction<'_>,
    scope: Scope<'_>,
    rule: &Rule,
    events: &[DetectionEvent],
    previous_latest: Option<i64>,
) -> rusqlite::Result<()> {
    let mut findings = tx.prepare_cached(
        "
        SELECT detected_ns FROM findings
        WHERE source = ?1 AND host = ?2 AND src_ip = ?3 AND rule = ?4 ORDER BY detected_ns
    ",
    )?;
    let frozen = findings
        .query_map(params![scope.0, scope.1, scope.2, rule.id], |row| {
            row.get::<_, i64>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut window = VecDeque::new();
    let mut latest_created: Option<i64> = None;
    for simultaneous in events.chunk_by(|left, right| left.nanos == right.nanos) {
        let timestamp = simultaneous[0].nanos;
        let start = timestamp.saturating_sub(rule.window_ns);
        while window
            .front()
            .is_some_and(|event: &&DetectionEvent| event.nanos < start)
        {
            window.pop_front();
        }
        window.extend(
            simultaneous
                .iter()
                .filter(|event| !rule.failed_only || !event.success),
        );
        if window.len() <= rule.threshold || latest_created.is_some_and(|created| created > start) {
            continue;
        }
        // A replay must leave previously frozen findings intact. Reserve their cooldown intervals
        // as well as the intervals of findings created during this replay.
        let next = frozen.partition_point(|detected| *detected < timestamp);
        let overlaps_frozen = frozen.get(next).is_some_and(|detected| {
            *detected == timestamp || detected.saturating_sub(timestamp) < rule.window_ns
        }) || next
            .checked_sub(1)
            .is_some_and(|index| frozen[index] > start);
        if overlaps_frozen {
            continue;
        }
        let revision = previous_latest.is_some_and(|prior| timestamp <= prior);
        write_finding(tx, scope, rule, &window, timestamp, revision)?;
        latest_created = Some(timestamp);
    }
    Ok(())
}

fn write_finding(
    tx: &Transaction<'_>,
    scope: Scope<'_>,
    rule: &Rule,
    window: &VecDeque<&DetectionEvent>,
    timestamp: i64,
    revision: bool,
) -> rusqlite::Result<()> {
    tx.execute("
        INSERT INTO findings (rule, rule_version, source, host, src_ip, title, severity, observed_count,
            detected_at, detected_ns, window_start, threshold, is_revision)
        VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
    ", params![rule.id, scope.0, scope.1, scope.2, rule.title, rule.severity, window.len() as i64,
        utc(timestamp), timestamp, utc(timestamp.saturating_sub(rule.window_ns)), rule.threshold as i64, revision])?;
    let id = tx.last_insert_rowid();
    let mut evidence = tx.prepare_cached(
        "INSERT INTO finding_evidence (finding_id, event_id, position) VALUES (?1, ?2, ?3)",
    )?;
    for (position, event) in window.iter().enumerate() {
        evidence.execute(params![id, event.id, position as i64])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
