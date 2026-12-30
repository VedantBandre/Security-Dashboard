use super::*;
use crate::{
    connections::{Flow, Parsed},
    local_import::{valid_actor, valid_identifier},
};
use std::collections::HashMap;
use std::net::IpAddr;

pub(super) const MAX_FLOWS: i64 = 250_000;
const CONFLICT: &str =
    "A connection ID for this sensor already has different data or a different host mapping.";

// Mapping columns are only populated on rows with the exact selected responder.
// The local ID is never reused, even if an old case view survives a workspace clear.
pub(super) const SCHEMA: &str = "
CREATE TABLE flow_imports (
    id INTEGER PRIMARY KEY,
    received_at TEXT NOT NULL,
    parser_version INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    duplicate INTEGER NOT NULL,
    skipped INTEGER NOT NULL,
    rejected INTEGER NOT NULL
);
CREATE TABLE flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    import_id INTEGER NOT NULL REFERENCES flow_imports (id),
    sensor TEXT NOT NULL,
    uid TEXT NOT NULL,
    observed_ns INTEGER NOT NULL,
    orig_ip TEXT NOT NULL,
    resp_ip TEXT NOT NULL,
    orig_port INTEGER NOT NULL,
    resp_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    duration REAL,
    orig_bytes INTEGER,
    resp_bytes INTEGER,
    auth_source TEXT,
    host TEXT,
    actor TEXT,
    CHECK ((auth_source IS NULL) = (host IS NULL) AND (host IS NULL) = (actor IS NULL)),
    UNIQUE (sensor, uid)
);
CREATE INDEX flows_by_start ON flows (observed_ns DESC, id DESC);
CREATE INDEX flows_by_endpoint ON flows (orig_ip, observed_ns) WHERE auth_source IS NOT NULL;
CREATE INDEX flows_by_responder ON flows (resp_ip);
CREATE INDEX flows_by_protocol ON flows (protocol);

-- The frozen evidence must all identify one known account, even for simultaneous
-- attempts that take a window past eleven. Cache just the eligible finding IDs
-- so a timeline never rescans a large burst for each matching connection.
CREATE VIEW eligible_flow_bursts AS
    SELECT f.id FROM findings f
    JOIN finding_evidence x ON x.finding_id = f.id
    JOIN events e ON e.id = x.event_id
    WHERE f.rule = 'rate_abuse' AND f.rule_version = 1 AND f.observed_count >= 11
    GROUP BY f.id HAVING count(*) = f.observed_count AND
        min(e.actor) = max(e.actor) AND min(e.actor) != '[withheld]';
CREATE TABLE flow_bursts (id INTEGER PRIMARY KEY REFERENCES findings (id) ON DELETE CASCADE);
INSERT INTO flow_bursts SELECT id FROM eligible_flow_bursts;
CREATE TRIGGER index_flow_burst AFTER INSERT ON finding_evidence
WHEN NEW.position >= 10 AND NEW.position + 1 = (
    SELECT observed_count FROM findings WHERE id = NEW.finding_id AND rule = 'rate_abuse'
)
BEGIN
    INSERT INTO flow_bursts SELECT id FROM eligible_flow_bursts WHERE id = NEW.finding_id;
END;

-- Lead v1. The responder maps to a source, host and service account explicitly
-- supplied by the analyst. A shared originator address alone is insufficient.
CREATE VIEW flow_matches AS
    SELECT g.*, f.id AS finding_id, f.detected_at, f.detected_ns, c.id AS case_id
    FROM flows g
    JOIN findings f ON f.source = g.auth_source AND f.host = g.host AND f.src_ip = g.orig_ip
        AND f.rule = 'rate_abuse' AND f.detected_ns BETWEEN g.observed_ns - 300000000000 AND g.observed_ns
    JOIN flow_bursts b ON b.id = f.id
    JOIN finding_evidence x ON x.finding_id = f.id AND x.position = 0
    JOIN events e ON e.id = x.event_id AND e.actor = g.actor
    LEFT JOIN cases c ON c.finding_id = f.id;
";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub sensor: String,
    pub mapping: Option<Mapping>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub resp_ip: String,
    pub source: String,
    pub host: String,
    pub actor: String,
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_identifier(&self.sensor, 64) {
            return Err("Enter a sensor identifier of up to 64 characters.".into());
        }
        if let Some(m) = &self.mapping {
            let journal = m.source.strip_prefix("journal/").is_some_and(|unit| {
                unit.ends_with(".service")
                    && !unit.ends_with("@.service")
                    && valid_identifier(unit, 56)
            });
            if m.resp_ip.parse::<IpAddr>().is_err()
                || !(valid_identifier(&m.source, 64) || journal)
                || !valid_identifier(&m.host, 128)
                || !valid_actor(&m.actor)
                || m.actor == "[withheld]"
            {
                return Err(
                    "Enter a responder IP, sign-in source, host and known service account.".into(),
                );
            }
        }
        Ok(())
    }

    fn mapped(&self, flow: &Flow) -> Option<&Mapping> {
        self.mapping.as_ref().filter(|m| m.resp_ip == flow.resp_ip)
    }
}

fn stored(row: &Row<'_>) -> rusqlite::Result<(Flow, Option<Mapping>)> {
    let flow = Flow {
        uid: row.get("uid")?,
        observed_ns: row.get("observed_ns")?,
        orig_ip: row.get("orig_ip")?,
        resp_ip: row.get("resp_ip")?,
        orig_port: row.get("orig_port")?,
        resp_port: row.get("resp_port")?,
        protocol: row.get("protocol")?,
        duration: row.get("duration")?,
        orig_bytes: row.get("orig_bytes")?,
        resp_bytes: row.get("resp_bytes")?,
    };
    let mapping = match row.get::<_, Option<String>>("auth_source")? {
        None => None,
        Some(source) => Some(Mapping {
            resp_ip: flow.resp_ip.clone(),
            source,
            host: row.get("host")?,
            actor: row.get("actor")?,
        }),
    };
    Ok((flow, mapping))
}

// Both preview and commit use the same validation, with an IMMEDIATE transaction
// on commit so another window cannot race the duplicate/conflict check.
fn plan<'a>(
    db: &Connection,
    parsed: &'a Parsed,
    config: &mut Config,
) -> Result<(Value, Vec<&'a Flow>), String> {
    config.validate()?;
    if let Some(m) = &mut config.mapping {
        m.resp_ip = m
            .resp_ip
            .parse::<IpAddr>()
            .map_err(|_| "Invalid responder IP.")?
            .to_string();
    }
    let mut existing = db
        .prepare_cached("SELECT * FROM flows WHERE sensor = ?1 AND uid = ?2")
        .map_err(database_error)?;
    let mut seen = HashMap::new();
    let mut new = Vec::new();
    for row in &parsed.rows {
        if let Some(previous) = seen.insert(&row.uid, row) {
            if previous != row {
                return Err(CONFLICT.into());
            }
            continue;
        }
        if let Some((saved, mapping)) = existing
            .query_row(params![config.sensor, row.uid], stored)
            .optional()
            .map_err(database_error)?
        {
            if saved != *row || mapping.as_ref() != config.mapped(row) {
                return Err(CONFLICT.into());
            }
        } else {
            new.push(row);
        }
    }
    let count: i64 = db
        .query_row("SELECT count(*) FROM flows", [], |row| row.get(0))
        .map_err(database_error)?;
    if count + new.len() as i64 > MAX_FLOWS {
        return Err(
            "The workspace cannot hold more than 250,000 connections. Nothing was saved.".into(),
        );
    }
    let starts = new.iter().map(|f| f.observed_ns);
    let summary = json!({
        "sensor":config.sensor, "mapping":config.mapping,
        "accepted":new.len(), "duplicate":parsed.rows.len()-new.len(),
        "skipped":parsed.skipped, "rejected":parsed.rejected,
        "earliest":starts.clone().min().map(utc), "latest":starts.max().map(utc),
        "mapped":new.iter().filter(|f| config.mapped(f).is_some()).count()
    });
    Ok((summary, new))
}

impl Store {
    pub fn preview_flows(&self, parsed: &Parsed, config: &Config) -> Result<Value, String> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(database_error)?;
        plan(&tx, parsed, &mut config.clone()).map(|(summary, _)| summary)
    }

    pub fn commit_flows(&mut self, parsed: &Parsed, config: &Config) -> Result<Value, String> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        let mut config = config.clone();
        let (summary, new) = plan(&tx, parsed, &mut config)?;
        if new.is_empty() {
            return Ok(summary);
        }
        tx.execute(
            "INSERT INTO flow_imports
            (received_at, parser_version, accepted, duplicate, skipped, rejected)
            VALUES (?1, 1, ?2, ?3, ?4, ?5)",
            params![
                now()?,
                new.len() as i64,
                (parsed.rows.len() - new.len()) as i64,
                parsed.skipped as i64,
                parsed.rejected as i64
            ],
        )
        .map_err(database_error)?;
        let import_id = tx.last_insert_rowid();
        {
            let mut add = tx
                .prepare_cached(
                    "INSERT INTO flows
                (import_id,sensor,uid,observed_ns,orig_ip,resp_ip,orig_port,resp_port,
                    protocol,duration,orig_bytes,resp_bytes,auth_source,host,actor)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
                )
                .map_err(database_error)?;
            for f in new {
                let mapping = config.mapped(f);
                add.execute(params![
                    import_id,
                    config.sensor,
                    f.uid,
                    f.observed_ns,
                    f.orig_ip,
                    f.resp_ip,
                    f.orig_port,
                    f.resp_port,
                    f.protocol,
                    f.duration,
                    f.orig_bytes,
                    f.resp_bytes,
                    mapping.map(|m| &m.source),
                    mapping.map(|m| &m.host),
                    mapping.map(|m| &m.actor)
                ])
                .map_err(database_error)?;
            }
        }
        investigations::next_revision(&tx)?;
        tx.commit().map_err(database_error)?;
        Ok(summary)
    }

    pub(super) fn flows(&self, case_id: Option<i64>, before: Option<i64>) -> Result<Value, String> {
        page(&self.connection, case_id, before).map_err(database_error)
    }
}

// The general timeline shows the closest preceding eligible burst. A case filter
// must match its own frozen finding, even if another burst occurred more recently.
fn display(db: &Connection, row: &Row<'_>, case_id: Option<i64>) -> rusqlite::Result<Value> {
    let id: i64 = row.get("id")?;
    let (f, mapping) = stored(row)?;
    let lead = if let Some(m) = &mapping {
        let mut matches = db.prepare_cached(
            "SELECT finding_id, case_id, detected_at FROM flow_matches
             WHERE id = ?1 AND (?2 IS NULL OR case_id = ?2)
             ORDER BY detected_ns DESC, finding_id DESC LIMIT 1",
        )?;
        matches
            .query_row(params![id, case_id], |r| {
                Ok(json!({
                    "rule": "service_burst_connection", "rule_version": 1,
                    "finding_id": r.get::<_, i64>(0)?, "case_id": r.get::<_, Option<i64>>(1)?,
                    "detected_at": r.get::<_, String>(2)?, "source": m.source,
                    "host": m.host, "actor": m.actor
                }))
            })
            .optional()?
    } else {
        None
    };
    Ok(json!({
        "id":id, "sensor":row.get::<_,String>("sensor")?, "uid":f.uid, "observed_at":utc(f.observed_ns),
        "orig_ip":f.orig_ip, "resp_ip":f.resp_ip, "orig_port":f.orig_port, "resp_port":f.resp_port,
        "protocol":f.protocol,"duration":f.duration,"orig_bytes":f.orig_bytes,"resp_bytes":f.resp_bytes,
        "mapping":mapping,"lead":lead
    }))
}

pub(super) fn link_summary(db: &Connection, case_id: i64, flow_id: i64) -> Result<Value, String> {
    db.query_row("SELECT * FROM flows WHERE id = ?1", [flow_id], |row| {
        display(db, row, Some(case_id))
    })
    .optional()
    .map_err(database_error)?
    .filter(|flow| !flow["lead"].is_null())
    .ok_or_else(|| "Choose a connection matching this case.".into())
}

fn page(db: &Connection, case_id: Option<i64>, before: Option<i64>) -> rusqlite::Result<Value> {
    let scope = if let Some(id) = case_id {
        db.query_row("SELECT 1 FROM cases WHERE id = ?1", [id], |_| Ok(()))?;
        "FROM flow_matches g WHERE g.case_id = ?1"
    } else {
        "FROM flows g WHERE ?1 IS NULL"
    };
    let (total, first, last) = db.query_row(
        &format!("SELECT count(*), min(g.observed_ns), max(g.observed_ns) {scope}"),
        [case_id],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<i64>>(2)?,
            ))
        },
    )?;
    let protocols = db
        .prepare(&format!(
            "SELECT g.protocol, count(*) {scope}
        GROUP BY g.protocol ORDER BY count(*) DESC, g.protocol"
        ))?
        .query_map([case_id], |r| {
            Ok(json!({"protocol":r.get::<_,String>(0)?,"count":r.get::<_,i64>(1)?}))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let peers = db
        .prepare(&format!(
            "SELECT g.resp_ip, count(*) {scope}
        GROUP BY g.resp_ip ORDER BY count(*) DESC, g.resp_ip LIMIT 5"
        ))?
        .query_map([case_id], |r| {
            Ok(json!({"resp_ip":r.get::<_,String>(0)?,"count":r.get::<_,i64>(1)?}))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let cursor = before
        .map(|id| {
            db.query_row(
                &format!("SELECT g.observed_ns {scope} AND g.id = ?2"),
                params![case_id, id],
                |row| row.get::<_, i64>(0),
            )
        })
        .transpose()?;
    let mut rows = db
        .prepare(&format!(
            "SELECT g.* {scope}
        AND (g.observed_ns, g.id) < (?2, ?3)
        ORDER BY g.observed_ns DESC, g.id DESC LIMIT ?4"
        ))?
        .query_map(
            params![
                case_id,
                cursor.unwrap_or(i64::MAX),
                before.unwrap_or(i64::MAX),
                (EVENT_PAGE_SIZE + 1) as i64
            ],
            |row| display(db, row, case_id),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let more = rows.len() > EVENT_PAGE_SIZE;
    rows.truncate(EVENT_PAGE_SIZE);
    let next = rows.last().filter(|_| more).map(|row| &row["id"]);
    Ok(
        json!({"rows":rows,"next_before":next,"total":total,"earliest":first.map(utc),
        "latest":last.map(utc),"protocols":protocols,"peers":peers}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_import::{parse_connection_example, parse_example};
    use crate::local_store::tests::{inventory, TestDirectory};

    fn sample() -> Parsed {
        parse_connection_example(include_bytes!(
            "../../../fixtures/inventory/connections.jsonl"
        ))
    }

    fn config() -> Config {
        Config {
            sensor: "branch-office".into(),
            mapping: Some(Mapping {
                resp_ip: "192.0.2.10".into(),
                source: "inventory".into(),
                host: "warehouse".into(),
                actor: "svc-stock-client".into(),
            }),
        }
    }

    #[test]
    fn only_a_matching_flow_can_be_linked_and_export_keeps_just_the_count() {
        let dir = TestDirectory::new();
        let mut store = Store::open(&dir.database()).unwrap();
        let (id, revision) = inventory(&mut store);
        let original = store.read(Read::Case { id }).unwrap();
        let parsed = sample();
        let preview = store.preview_flows(&parsed, &config()).unwrap();
        assert_eq!(preview["accepted"], 3);
        assert_eq!(preview["mapped"], 2);
        assert_eq!(store.flows(None, None).unwrap()["total"], 0);
        assert_eq!(store.commit_flows(&parsed, &config()).unwrap(), preview);
        assert_eq!(
            store.commit_flows(&parsed, &config()).unwrap()["duplicate"],
            3
        );
        assert_eq!(store.read(Read::Case { id }).unwrap(), original);
        let all = store.flows(None, None).unwrap();
        assert_eq!(all["total"], 3);
        assert_eq!(all["earliest"], "2026-12-10T11:16:00.123456Z");
        assert_eq!(all["latest"], "2026-12-10T11:20:50.000001Z");
        assert_eq!(
            all["protocols"],
            json!([{"protocol":"tcp","count":2},{"protocol":"udp","count":1}])
        );
        assert_eq!(all["peers"][0], json!({"resp_ip":"192.0.2.10","count":2}));
        assert_eq!(all["rows"][0]["uid"], "CLateSync");
        assert!(all["rows"][0]["orig_bytes"].is_null());
        assert!(all["rows"][0]["resp_bytes"].is_null());
        assert!(all["rows"][0]["duration"].is_null());
        assert!(all["rows"][0]["lead"].is_null());
        assert_eq!(all["rows"][1]["uid"], "CSharedNAT");
        assert!(all["rows"][1]["mapping"].is_null());
        assert!(all["rows"][1]["lead"].is_null());
        let related = store
            .read(Read::Flows {
                case_id: Some(id),
                before: None,
            })
            .unwrap();
        assert_eq!(related["total"], 1);
        let flow = &related["rows"][0];
        assert_eq!(flow["uid"], "CStockSync");
        assert_eq!(flow["lead"]["case_id"], id);
        assert_eq!(flow["lead"]["actor"], "svc-stock-client");
        assert_eq!(flow["lead"]["detected_at"], "2026-12-10T11:15:50Z");
        let flow_id = flow["id"].as_i64().unwrap();
        let attach = |flow_id, note: &str| Change::AttachFlow {
            id,
            revision,
            flow_id,
            note: note.into(),
        };
        assert!(store
            .change(attach(all["rows"][1]["id"].as_i64().unwrap(), "Bad match"))
            .is_err());
        assert_eq!(
            store.change(attach(flow_id, "Private lead")).unwrap()["duplicate"],
            false
        );
        assert_eq!(
            store.change(attach(flow_id, "Override")).unwrap()["duplicate"],
            true
        );
        drop(store);
        let mut store = Store::open(&dir.database()).unwrap();
        let case = store.read(Read::Case { id }).unwrap();
        assert_eq!(case["finding"], original["finding"]);
        assert_eq!(case["links"][0]["flow"], *flow);
        assert_eq!(case["links"][0]["note"], "Private lead");
        assert_eq!(case["links"][0]["author"], "Local analyst");
        let export = store
            .redacted_export(id, case["revision"].as_i64().unwrap())
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&export).unwrap()["connections"],
            1
        );
        for private in [
            "Private lead",
            "branch-office",
            "CStockSync",
            "svc-stock-client",
            "192.0.2.",
        ] {
            assert!(!export.contains(private));
        }
        let deletion = store.read(Read::Deletion { id: None }).unwrap();
        assert_eq!(deletion["links"], 1);
        assert_eq!(deletion["flows"], 3);
        assert_eq!(deletion["flow_imports"], 1);
        store
            .change(Change::Delete {
                id: None,
                revision: deletion["revision"].as_i64().unwrap(),
            })
            .unwrap();
        assert_eq!(store.flows(None, None).unwrap()["total"], 0);
        store.commit_flows(&parsed, &config()).unwrap();
        let (replacement, _) = inventory(&mut store);
        assert!(link_summary(&store.connection, replacement, flow_id).is_err());
        assert_eq!(store.flows(Some(replacement), None).unwrap()["total"], 1);
    }

    #[test]
    fn exact_endpoints_and_times_are_required_even_when_authentication_arrives_later() {
        let dir = TestDirectory::new();
        let mut store = Store::open(&dir.database()).unwrap();
        let mut parsed = sample();
        let mut outside_origin = parsed.rows[0].clone();
        outside_origin.uid = "CWrongSource".into();
        outside_origin.orig_ip = "192.0.2.89".into();
        parsed.rows.push(outside_origin);
        let detection = 1_796_901_350_000_000_000_i64;
        for offset in [-1, 0, 300_000_000_000, 300_000_000_001] {
            let mut item = parsed.rows[0].clone();
            item.uid = format!("C{offset}");
            item.observed_ns = detection + offset;
            parsed.rows.push(item);
        }
        store.commit_flows(&parsed, &config()).unwrap();
        for field in ["none", "source", "host", "actor"] {
            let mut wrong = config();
            wrong.sensor = field.into();
            let m = wrong.mapping.as_mut().unwrap();
            match field {
                "source" => m.source = "unrelated".into(),
                "host" => m.host = "other".into(),
                "actor" => m.actor = "different".into(),
                _ => wrong.mapping = None,
            }
            store.commit_flows(&parsed, &wrong).unwrap();
        }
        let (id, _) = inventory(&mut store);
        let matches = store.flows(Some(id), None).unwrap();
        assert_eq!(matches["total"], 3);
        assert_eq!(matches["rows"][0]["uid"], "C300000000000");
        assert_eq!(matches["rows"][1]["uid"], "CStockSync");
        assert_eq!(matches["rows"][2]["uid"], "C0");
    }

    #[test]
    fn mixed_accounts_cannot_be_attributed_to_one_service_account() {
        let dir = TestDirectory::new();
        let mut store = Store::open(&dir.database()).unwrap();
        let mut auth = parse_example(include_bytes!("../../../fixtures/inventory/sign-ins.jsonl"));
        auth.events[1].actor = "another-user".into();
        store.commit(&auth).unwrap();
        assert_eq!(store.read(Read::Findings).unwrap()[0]["rule"], "rate_abuse");
        store.commit_flows(&sample(), &config()).unwrap();
        assert!(store.flows(None, None).unwrap()["rows"][2]["lead"].is_null());
        let mut hidden = config();
        hidden.mapping.as_mut().unwrap().actor = "[withheld]".into();
        assert!(store.preview_flows(&sample(), &hidden).is_err());
    }

    #[test]
    fn conflicts_fail_the_entire_batch_and_pagination_preserves_tied_timestamps() {
        let dir = TestDirectory::new();
        let mut store = Store::open(&dir.database()).unwrap();
        let mut parsed = sample();
        let mut conflict = parsed.rows[0].clone();
        conflict.orig_bytes = Some(999);
        parsed.rows.push(conflict.clone());
        assert!(store.preview_flows(&parsed, &config()).is_err());
        assert!(store.commit_flows(&parsed, &config()).is_err());
        assert_eq!(store.flows(None, None).unwrap()["total"], 0);
        parsed.rows.pop();
        parsed.rows.push(parsed.rows[0].clone());
        assert_eq!(
            store.commit_flows(&parsed, &config()).unwrap()["duplicate"],
            1
        );
        let mut replacement = config();
        replacement.mapping = None;
        assert!(store.commit_flows(&parsed, &replacement).is_err());
        parsed.rows = (0..101)
            .map(|id| Flow {
                uid: format!("CPage{id}"),
                ..conflict.clone()
            })
            .collect();
        parsed.rows.push(conflict);
        assert!(store.commit_flows(&parsed, &config()).is_err());
        assert_eq!(store.flows(None, None).unwrap()["total"], 3);
        parsed.rows.pop();
        store.commit_flows(&parsed, &config()).unwrap();
        let page = store.flows(None, None).unwrap();
        assert_eq!(page["rows"].as_array().unwrap().len(), 100);
        let cursor = page["next_before"].as_i64().unwrap();
        let rest = store.flows(None, Some(cursor)).unwrap();
        assert_eq!(rest["total"], 104);
        assert_eq!(rest["rows"].as_array().unwrap().len(), 4);
        assert!(rest["next_before"].is_null());
        assert!(rest["rows"][0]["id"].as_i64().unwrap() < cursor);
    }

    #[test]
    fn v2_upgrade_backfills_existing_frozen_bursts_without_replaying_authentication() {
        let dir = TestDirectory::new();
        let path = dir.database();
        secure_database_file(&path).unwrap();
        let mut db = Connection::open(&path).unwrap();
        db.execute_batch(crate::local_store::SCHEMA).unwrap();
        db.execute_batch(migration::MIGRATE_V1).unwrap();
        let auth = parse_example(include_bytes!("../../../fixtures/inventory/sign-ins.jsonl"));
        let tx = db.transaction().unwrap();
        assert_eq!(Store::insert_events(&tx, &auth).unwrap().accepted, 11);
        tx.execute_batch(
            "INSERT INTO cases (id, finding_id, title, created_at, revision)
             SELECT 1, id, 'Saved case', detected_at, 1 FROM findings;
             CREATE TABLE flows (blocked INTEGER);",
        )
        .unwrap();
        tx.commit().unwrap();

        // A schema conflict must leave the original intact and its backup private.
        let backup = path.with_extension("sqlite3.v2-migration");
        assert!(Store::open(&path).is_err());
        assert_eq!(
            fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            db.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            2
        );
        db.execute_batch("DROP TABLE flows;").unwrap();
        drop(db);

        let mut store = Store::open(&path).unwrap();
        assert!(!backup.exists());
        let original = store.read(Read::Case { id: 1 }).unwrap();
        assert_eq!(
            original["finding"]["evidence"].as_array().unwrap().len(),
            11
        );
        store.commit_flows(&sample(), &config()).unwrap();
        assert_eq!(store.flows(Some(1), None).unwrap()["total"], 1);
        assert_eq!(store.read(Read::Case { id: 1 }).unwrap(), original);
    }
}
