use super::*;
use crate::journal::{self, Batch, Config, Failure};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Start { config: Config },
    Poll { generation: u32 },
    Pause { generation: u32 },
    Resume { generation: u32 },
    Revoke { generation: u32 },
}

#[derive(Default)]
pub(super) struct Monitoring {
    generation: u32,
    session: Option<Session>,
}

#[derive(Serialize)]
struct Session {
    config: Config,
    #[serde(skip)]
    since_us: u64,
    since: String,
    state: &'static str,
    checked: Option<String>,
    last_event: Option<String>,
    accepted: usize,
    duplicate: usize,
    skipped: usize,
    rejected: usize,
    gaps: usize,
    more: bool,
}

impl Session {
    fn new(config: Config) -> Result<Self, String> {
        config.validate()?;
        let mut session = Self {
            config,
            since_us: 0,
            since: String::new(),
            state: "starting",
            checked: None,
            last_event: None,
            accepted: 0,
            duplicate: 0,
            skipped: 0,
            rejected: 0,
            gaps: 0,
            more: false,
        };
        session.start_now()?;
        Ok(session)
    }

    fn start_now(&mut self) -> Result<(), String> {
        let start = OffsetDateTime::now_utc();
        self.since_us = ((start.unix_timestamp_nanos() + 999) / 1000)
            .try_into()
            .map_err(|_| DATABASE_ERROR)?;
        self.since = start.format(&Rfc3339).map_err(|_| DATABASE_ERROR)?;
        self.state = "starting";
        self.checked = None;
        self.more = false;
        Ok(())
    }

    fn running(&self) -> bool {
        matches!(self.state, "starting" | "following" | "empty")
    }
}

impl Store {
    pub(super) fn storage(&self) -> Result<Value, String> {
        let pages: i64 = self
            .connection
            .query_row("PRAGMA main.page_count", [], |r| r.get(0))
            .map_err(database_error)?;
        let size: i64 = self
            .connection
            .query_row("PRAGMA main.page_size", [], |r| r.get(0))
            .map_err(database_error)?;
        self.connection.query_row(
            "SELECT count(*), (SELECT observed_at FROM events ORDER BY observed_ns DESC,id DESC LIMIT 1) FROM events",[],
            |r|Ok(json!({"database_bytes":pages*size, "events":r.get::<_,i64>(0)?, "event_limit":MAX_EVENTS,
                "flow_limit":flows::MAX_FLOWS,"last_event":r.get::<_,Option<String>>(1)?}))
        ).map_err(database_error)
    }

    pub(super) fn monitoring_granted(&self) -> bool {
        self.monitoring.session.is_some()
    }

    pub fn journal_action(&mut self, action: Action) -> Result<Value, String> {
        self.update_monitor(action, journal::read)
    }

    fn update_monitor(
        &mut self,
        action: Action,
        read: impl FnOnce(&Config, u64, Option<&str>) -> Result<Batch, Failure>,
    ) -> Result<Value, String> {
        let monitor = &mut self.monitoring;
        let db = &mut self.connection;
        let stale = "This journal session has ended.";
        let mut added = 0;
        match action {
            Action::Start { config } => {
                if monitor.session.is_some() {
                    return Err("Revoke the current journal access first.".into());
                }
                monitor.session = Some(Session::new(config)?);
            }
            Action::Poll { generation } => {
                let Some(session) = monitor
                    .session
                    .as_mut()
                    .filter(|s| s.running() && generation == monitor.generation)
                else {
                    return Ok(Value::Null);
                };
                let previous: Option<String> = db
                    .query_row(
                        "SELECT cursor FROM temp.journal_position WHERE id=1",
                        [],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(database_error)?;
                match read(&session.config, session.since_us, previous.as_deref()) {
                    Err(error) => {
                        session.more = false;
                        session.state = match error {
                            Failure::Denied => "denied",
                            Failure::Unavailable => "unavailable",
                        };
                    }
                    Ok(batch) => {
                        let checked = now()?;
                        match save_batch(db, &batch, previous.as_deref()) {
                            Ok(summary) => {
                                added = summary.accepted;
                                session.accepted += added;
                                session.skipped += summary.skipped;
                                session.duplicate += summary.duplicate;
                                session.rejected += summary.rejected;
                                session.gaps += usize::from(batch.gap);
                                session.more = batch.more;
                                session.checked = Some(checked);
                                if summary.latest.is_some() {
                                    session.last_event = summary.latest;
                                }
                                session.state = if batch.cursor.is_some() {
                                    "following"
                                } else {
                                    "empty"
                                };
                            }
                            Err(_) => {
                                session.more = false;
                                session.state = "storage_error";
                            }
                        }
                    }
                }
                return Ok(json!({"generation":generation, "session":session, "added":added}));
            }
            Action::Pause { generation }
            | Action::Resume { generation }
            | Action::Revoke { generation } => {
                let session = monitor
                    .session
                    .as_mut()
                    .filter(|_| generation == monitor.generation)
                    .ok_or(stale)?;
                match action {
                    Action::Pause { .. } if session.running() => {
                        session.state = "paused";
                        session.more = false;
                    }
                    Action::Resume { .. } if !session.running() => {
                        db.execute("DELETE FROM temp.journal_position", [])
                            .map_err(database_error)?;
                        session.start_now()?;
                        session.gaps += 1;
                    }
                    Action::Revoke { .. } => {
                        monitor.session = None;
                        db.execute("DELETE FROM temp.journal_position", [])
                            .map_err(database_error)?;
                    }
                    _ => return Err(stale.into()),
                }
            }
        }
        // Invalidate timer ticks queued before a pause, resume or revoke, including
        // ticks that arrive after a different service was authorized.
        monitor.generation = monitor.generation.checked_add(1).ok_or(stale)?;
        Ok(json!({"generation":monitor.generation, "session":monitor.session, "added":added}))
    }
}

// SQLite's TEMP database is memory-only for this connection. The cursor advances
// atomically with the events and is never reusable after the workspace closes.
fn save_batch(
    db: &mut Connection,
    batch: &Batch,
    previous: Option<&str>,
) -> Result<ImportSummary, String> {
    if batch.cursor.as_deref() == previous && batch.parsed.events.is_empty() {
        return Ok(ImportSummary::new(&batch.parsed));
    }
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(database_error)?;
    let summary = Store::insert_events(&tx, &batch.parsed)?;
    if let Some(cursor) = &batch.cursor {
        tx.execute(
            "INSERT OR REPLACE INTO temp.journal_position VALUES(1,?1)",
            [cursor],
        )
        .map_err(database_error)?;
    } else {
        tx.execute("DELETE FROM temp.journal_position", [])
            .map_err(database_error)?;
    }
    tx.commit().map_err(database_error)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{inventory, TestDirectory};
    use super::*;

    fn start(store: &mut Store) -> u32 {
        control(
            store,
            Action::Start {
                config: Config {
                    host: "warehouse".into(),
                    unit: "inventory.service".into(),
                    include_actor: true,
                },
            },
        )
    }

    fn control(store: &mut Store, action: Action) -> u32 {
        store
            .update_monitor(action, |_, _, _| {
                panic!("control must not read the journal")
            })
            .unwrap()["generation"]
            .as_u64()
            .unwrap() as u32
    }

    fn assert_inactive(store: &mut Store, generation: u32) {
        let before = store.connection.total_changes();
        assert_eq!(
            store
                .update_monitor(Action::Poll { generation }, |_, _, _| panic!(
                    "stale poll read journal"
                ))
                .unwrap(),
            Value::Null
        );
        assert_eq!(store.connection.total_changes(), before);
    }

    fn position(store: &Store) -> Option<String> {
        store
            .connection
            .query_row("SELECT cursor FROM temp.journal_position", [], |row| {
                row.get(0)
            })
            .optional()
            .unwrap()
    }

    fn sample(cursor: &str) -> Batch {
        let mut parsed = crate::local_import::parse_example(include_bytes!(
            "../../../fixtures/inventory/sign-ins.jsonl"
        ));
        for event in &mut parsed.events {
            event.source = "journal/inventory.service".into();
        }
        Batch {
            parsed,
            cursor: Some(cursor.into()),
            gap: false,
            more: false,
        }
    }

    #[test]
    fn denied_empty_pause_resume_and_revoke_gate_every_poll() {
        let dir = TestDirectory::new();
        let mut store = Store::open(&dir.database()).unwrap();
        assert_inactive(&mut store, 0);
        let generation = start(&mut store);
        let rejected = store
            .update_monitor(Action::Poll { generation }, |_, _, _| Err(Failure::Denied))
            .unwrap();
        assert_eq!(rejected["session"]["state"], "denied");
        assert_inactive(&mut store, generation);
        let resumed = control(&mut store, Action::Resume { generation });
        let empty = store
            .update_monitor(
                Action::Poll {
                    generation: resumed,
                },
                |_, since, cursor| {
                    assert!(since > 0 && cursor.is_none());
                    Ok(Batch {
                        parsed: ParsedImport {
                            events: vec![],
                            skipped: 0,
                            rejected: 0,
                        },
                        cursor: None,
                        gap: false,
                        more: false,
                    })
                },
            )
            .unwrap();
        assert_eq!(empty["session"]["state"], "empty");
        let paused = control(
            &mut store,
            Action::Pause {
                generation: resumed,
            },
        );
        assert_inactive(&mut store, resumed);
        assert_inactive(&mut store, paused);
        let generation = control(&mut store, Action::Resume { generation: paused });
        assert_inactive(&mut store, resumed);
        let saved = store
            .update_monitor(Action::Poll { generation }, |_, _, c| {
                assert!(c.is_none());
                Ok(sample("first"))
            })
            .unwrap();
        assert_eq!(saved["added"], 11);
        assert_eq!(position(&store).as_deref(), Some("first"));
        let replay = store
            .update_monitor(Action::Poll { generation }, |_, _, c| {
                assert_eq!(c, Some("first"));
                Ok(Batch {
                    gap: true,
                    ..sample("second")
                })
            })
            .unwrap();
        assert_eq!(replay["added"], 0);
        assert_eq!(replay["session"]["duplicate"], 11);
        assert_eq!(replay["session"]["gaps"], 3);
        assert_eq!(position(&store).as_deref(), Some("second"));
        assert!(store.read(Read::JournalDeletion).is_err());
        let revoked = control(&mut store, Action::Revoke { generation });
        assert!(position(&store).is_none());
        assert_inactive(&mut store, generation);
        assert_inactive(&mut store, revoked);
        start(&mut store);
        assert_inactive(&mut store, generation);
        assert_eq!(
            store
                .read(Read::Findings)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn failed_checkpoint_rolls_back_events_and_restart_requires_new_consent() {
        let dir = TestDirectory::new();
        let mut store = Store::open(&dir.database()).unwrap();
        let generation = start(&mut store);
        store
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER fail_cursor BEFORE INSERT ON journal_position
            BEGIN SELECT RAISE(ABORT,'test'); END;",
            )
            .unwrap();
        let result = store
            .update_monitor(Action::Poll { generation }, |_, _, _| {
                Ok(sample("never saved"))
            })
            .unwrap();
        assert_eq!(result["session"]["state"], "storage_error");
        assert_inactive(&mut store, generation);
        assert!(position(&store).is_none());
        assert_eq!(store.read(Read::Findings).unwrap(), json!([]));
        store
            .connection
            .execute_batch("DROP TRIGGER fail_cursor")
            .unwrap();
        let generation = control(&mut store, Action::Resume { generation });
        let result = store
            .update_monitor(Action::Poll { generation }, |_, _, _| {
                Ok(sample("committed"))
            })
            .unwrap();
        assert_eq!(result["added"], 11);
        drop(store);
        let mut store = Store::open(&dir.database()).unwrap();
        assert!(position(&store).is_none());
        assert!(!store.monitoring_granted());
        assert_inactive(&mut store, generation);
        assert_eq!(store.read(Read::JournalDeletion).unwrap()["events"], 11);
    }

    #[test]
    fn journal_deletion_is_previewed_and_separate_from_file_imports() {
        let dir = TestDirectory::new();
        let mut store = Store::open(&dir.database()).unwrap();
        let (original, _) = inventory(&mut store);
        let generation = start(&mut store);
        store
            .update_monitor(Action::Poll { generation }, |_, _, _| Ok(sample("one")))
            .unwrap();
        let findings = store.read(Read::Findings).unwrap();
        let finding = findings
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["source"] == "journal/inventory.service")
            .unwrap();
        store
            .change(Change::CreateCase {
                finding_id: finding["id"].as_i64().unwrap(),
                title: "Local".into(),
            })
            .unwrap();
        control(&mut store, Action::Revoke { generation });
        let preview = store.read(Read::JournalDeletion).unwrap();
        assert_eq!(preview["cases"], 1);
        assert_eq!(preview["findings"], 1);
        assert_eq!(preview["events"], 11);
        let revision = preview["revision"].as_i64().unwrap();
        assert!(store.change(Change::Delete { id: None, revision }).is_err());
        store.read(Read::JournalDeletion).unwrap();
        store.change(Change::DeleteJournal { revision }).unwrap();
        assert_eq!(store.read(Read::JournalDeletion).unwrap()["events"], 0);
        let storage = store.read(Read::Monitoring).unwrap();
        assert_eq!(storage["events"], 11);
        assert!(storage["database_bytes"].as_i64().unwrap() > 0);
        let retained = store.read(Read::Deletion { id: None }).unwrap();
        assert_eq!(retained["imports"], 1);
        assert_eq!(retained["cases"], 1);
        assert_eq!(retained["events"], 11);
        assert!(store.read(Read::Case { id: original }).is_ok());
    }
}
