use super::*;
use crate::evidence::{self, Evidence};

const MAX_SOURCES: i64 = 512;
pub(super) const MAX_LINKS: i64 = 100;
pub(super) const CHANGED: &str = "This case has changed. Reopen its details and try again.";

pub(super) fn next_revision(tx: &Transaction<'_>) -> Result<i64, String> {
    tx.query_row(
        "UPDATE workspace_revision SET revision = revision + 1 RETURNING revision",
        [],
        |row| row.get(0),
    )
    .map_err(database_error)
}

pub(super) fn revise_case(
    tx: &Transaction<'_>,
    id: i64,
    revision: i64,
    from: &str,
    to: &str,
) -> Result<(), String> {
    let next = next_revision(tx)?;
    let changed = tx.execute(
        "UPDATE cases SET status = ?1, revision = ?2 WHERE id = ?3 AND revision = ?4 AND status = ?5",
        params![to, next, id, revision, from],
    ).map_err(database_error)?;
    if changed == 0 {
        return Err(CHANGED.into());
    }
    Ok(())
}

pub(super) fn record_decision(
    tx: &Transaction<'_>,
    id: i64,
    action: &str,
    reason: &str,
    when: &str,
) -> Result<(), String> {
    tx.execute(
        "INSERT INTO decisions (case_id, action, reason, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![id, action, reason, when],
    )
    .map_err(database_error)?;
    Ok(())
}

pub(super) enum Link {
    Report {
        report_id: i64,
        finding_index: usize,
    },
    Policy {
        before_id: i64,
        after_id: i64,
    },
}

fn policy_key(input: &Evidence) -> (Option<&str>, Option<&str>) {
    match input {
        Evidence::Report { .. } => (None, None),
        Evidence::Policy {
            policy, version, ..
        } => (Some(policy), Some(version)),
    }
}

// Input has already been normalized by the parser, including unordered ACL membership.
// Compare the canonical payload itself, so no additional fingerprint or raw file is kept.
fn existing_source(
    db: &Connection,
    input: &Evidence,
    payload: &str,
) -> Result<Option<i64>, String> {
    let (policy, version) = policy_key(input);
    let stored = db
        .query_row(
            "SELECT id, payload = ?3 FROM sources
         WHERE (policy = ?1 AND version = ?2)
            OR (?1 IS NULL AND policy IS NULL AND payload = ?3)",
            params![policy, version, payload],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
        )
        .optional()
        .map_err(database_error)?;
    match stored {
        Some((_, false)) => Err(
            "A different snapshot already uses this policy version. Choose another version.".into(),
        ),
        Some((id, true)) => Ok(Some(id)),
        None => Ok(None),
    }
}

fn load(db: &Connection, id: i64) -> Result<(Evidence, String), String> {
    let (payload, imported_at): (String, String) = db
        .query_row(
            "SELECT payload, imported_at FROM sources WHERE id = ?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(database_error)?
        .ok_or("The saved evidence was not found.")?;
    Ok((
        serde_json::from_str(&payload).map_err(|_| DATABASE_ERROR)?,
        imported_at,
    ))
}

fn comparison(db: &Connection, before_id: i64, after_id: i64) -> Result<Value, String> {
    let (before, _) = load(db, before_id)?;
    let (after, _) = load(db, after_id)?;
    let mut result = evidence::compare(&before, &after)?;
    for (name, id, source) in [("before", before_id, before), ("after", after_id, after)] {
        if let Evidence::Policy {
            policy,
            version,
            exported_at,
            ..
        } = source
        {
            result[name] =
                json!({"id": id, "policy": policy, "version": version, "exported_at": exported_at});
        }
    }
    Ok(result)
}

impl Store {
    pub fn preview_evidence(&self, evidence: &Evidence) -> Result<Value, String> {
        let payload = serde_json::to_string(evidence).map_err(|_| DATABASE_ERROR)?;
        let id = existing_source(&self.connection, evidence, &payload)?;
        Ok(json!({"id":id, "duplicate":id.is_some(), "evidence":evidence}))
    }

    // Editor drafts are inline v1 snapshots. File imports still use the
    // isolated worker and a separate confirmation before reaching save_evidence.
    pub(super) fn save_policy(&mut self, snapshot: &str) -> Result<Value, String> {
        let kind = evidence::Kind::Policy;
        if snapshot.len() > kind.byte_limit() {
            return Err("The policy snapshot exceeds 64 KiB.".into());
        }
        let policy = evidence::parse(snapshot.as_bytes(), kind)?;
        self.save_evidence(&policy)
    }

    pub fn save_evidence(&mut self, evidence: &Evidence) -> Result<Value, String> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        let payload = serde_json::to_string(evidence).map_err(|_| DATABASE_ERROR)?;
        if let Some(id) = existing_source(&tx, evidence, &payload)? {
            return Ok(json!({"id":id, "duplicate":true, "evidence": evidence}));
        }
        let (policy, version) = policy_key(evidence);
        let count = tx
            .execute(
                "INSERT INTO sources (imported_at, policy, version, payload)
             SELECT ?1, ?2, ?3, ?4 WHERE (SELECT count(*) FROM sources) < ?5",
                params![now()?, policy, version, payload, MAX_SOURCES],
            )
            .map_err(database_error)?;
        if count == 0 {
            return Err("The workspace has reached its saved evidence limit.".into());
        }
        let id = tx.last_insert_rowid();
        next_revision(&tx)?;
        tx.commit().map_err(database_error)?;
        Ok(json!({"id":id, "duplicate":false, "evidence":evidence}))
    }

    pub(super) fn sources(&self) -> Result<Value, String> {
        let mut statement = self
            .connection
            .prepare_cached(
                "SELECT id, imported_at, policy, version, json_extract(payload,'$.exported_at'),
                    json_extract(payload,'$.target'), json_extract(payload,'$.reported_at'),
                    json_array_length(payload,'$.findings') FROM sources ORDER BY id DESC",
            )
            .map_err(database_error)?;
        let mut reports = Vec::new();
        let mut policies = Vec::new();
        let mut rows = statement.query([]).map_err(database_error)?;
        while let Some(row) = rows.next().map_err(database_error)? {
            let id: i64 = row.get(0).map_err(database_error)?;
            let imported_at: String = row.get(1).map_err(database_error)?;
            if let Some(policy) = row.get::<_, Option<String>>(2).map_err(database_error)? {
                policies.push(json!({"id":id, "policy":policy, "imported_at":imported_at,
                    "version":row.get::<_,String>(3).map_err(database_error)?,
                    "exported_at":row.get::<_,String>(4).map_err(database_error)?}));
            } else {
                reports.push(json!({"id":id, "imported_at":imported_at,
                    "target":row.get::<_,String>(5).map_err(database_error)?,
                    "reported_at":row.get::<_,String>(6).map_err(database_error)?,
                    "finding_count":row.get::<_,i64>(7).map_err(database_error)?}));
            }
        }
        Ok(json!({"reports":reports,"policies":policies}))
    }

    pub(super) fn source(&self, id: i64) -> Result<Value, String> {
        let (source, imported_at) = load(&self.connection, id)?;
        let mut result = value(source)?;
        result["id"] = json!(id);
        result["imported_at"] = json!(imported_at);
        Ok(result)
    }

    pub(super) fn compare(&self, before_id: i64, after_id: i64) -> Result<Value, String> {
        comparison(&self.connection, before_id, after_id)
    }

    pub(super) fn attach(
        &mut self,
        id: i64,
        revision: i64,
        link: Link,
        note: &str,
    ) -> Result<Value, String> {
        let note = checked_text(
            note,
            2000,
            "Enter an evidence note between 1 and 2,000 characters.",
        )?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        let (source_id, finding_index, after_id) = match link {
            Link::Report {
                report_id,
                finding_index,
            } => {
                let (report, _) = load(&tx, report_id)?;
                if !matches!(report, Evidence::Report {ref findings, ..} if finding_index < findings.len())
                {
                    return Err("Choose an existing finding from the saved report.".into());
                }
                (report_id, Some(finding_index as i64), None)
            }
            Link::Policy {
                before_id,
                after_id,
            } => {
                comparison(&tx, before_id, after_id)?;
                (before_id, None, Some(after_id))
            }
        };
        // A retry can carry the revision from before the first successful attachment.
        // Never replace an existing link's timestamp, attribution or original note.
        let duplicate = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM links WHERE case_id = ?1 AND source_id = ?2
                AND finding_index IS ?3 AND after_id IS ?4)",
                params![id, source_id, finding_index, after_id],
                |row| row.get::<_, bool>(0),
            )
            .map_err(database_error)?;
        if duplicate {
            return Ok(json!({"duplicate":true}));
        }
        revise_case(&tx, id, revision, "investigating", "investigating")?;
        let inserted = tx
            .execute(
                "INSERT INTO links (case_id,source_id,finding_index,after_id,note,created_at)
             SELECT ?1,?2,?3,?4,?5,?6 WHERE (SELECT count(*) FROM evidence_links WHERE case_id = ?1) < ?7",
                params![
                    id,
                    source_id,
                    finding_index,
                    after_id,
                    note,
                    now()?,
                    MAX_LINKS
                ],
            )
            .map_err(database_error)?;
        if inserted == 0 {
            return Err("This case has reached its evidence link limit.".into());
        }
        tx.commit().map_err(database_error)?;
        Ok(json!({"duplicate":false}))
    }

    pub(super) fn links(&self, id: i64) -> Result<Vec<Value>, String> {
        let mut statement = self
            .connection
            .prepare_cached(
                "SELECT l.id,l.author,l.note,l.created_at,l.source_id,l.finding_index,l.after_id,
                 s.policy,s.version,a.version,json_extract(s.payload,'$.target'),
                 json_extract(s.payload,'$.reported_at'),
                 CASE WHEN l.finding_index IS NOT NULL
                      THEN json_extract(s.payload,'$.findings[' || l.finding_index || ']') END
             FROM links l JOIN sources s ON l.source_id=s.id LEFT JOIN sources a ON l.after_id=a.id
             WHERE l.case_id=?1 ORDER BY l.id",
            )
            .map_err(database_error)?;
        let mut rows = statement.query([id]).map_err(database_error)?;
        let mut links = Vec::new();
        while let Some(row) = rows.next().map_err(database_error)? {
            let source_id: i64 = row.get(4).map_err(database_error)?;
            let mut item =
                if let Some(after_id) = row.get::<_, Option<i64>>(6).map_err(database_error)? {
                    json!({"kind":"policy","before_id":source_id, "after_id":after_id,
                    "policy":row.get::<_,String>(7).map_err(database_error)?,
                    "before_version":row.get::<_,String>(8).map_err(database_error)?,
                    "after_version":row.get::<_,String>(9).map_err(database_error)?})
                } else {
                    let finding: String = row.get(12).map_err(database_error)?;
                    json!({"kind":"report","report_id":source_id,
                    "finding_index":row.get::<_,i64>(5).map_err(database_error)?,
                    "target":row.get::<_,String>(10).map_err(database_error)?,
                    "reported_at":row.get::<_,String>(11).map_err(database_error)?,
                    "finding":serde_json::from_str::<Value>(&finding).map_err(|_| DATABASE_ERROR)?})
                };
            item["id"] = json!(row.get::<_, i64>(0).map_err(database_error)?);
            item["author"] = json!(row.get::<_, String>(1).map_err(database_error)?);
            item["note"] = json!(row.get::<_, String>(2).map_err(database_error)?);
            item["created_at"] = json!(row.get::<_, String>(3).map_err(database_error)?);
            links.push(item);
        }
        let mut summaries = self.connection.prepare(
            "SELECT id,author,created_at,note,summary,'flow' AS kind FROM flow_links WHERE case_id=?1
             UNION ALL
             SELECT id,author,created_at,note,summary,'capture' AS kind FROM capture_links WHERE case_id=?1
             ORDER BY kind DESC, id"
        ).map_err(database_error)?;
        let mut rows = summaries.query([id]).map_err(database_error)?;
        while let Some(row) = rows.next().map_err(database_error)? {
            let summary: String = row.get(4).map_err(database_error)?;
            let kind: String = row.get(5).map_err(database_error)?;
            let mut item = json!({"kind":kind,"id":row.get::<_,i64>(0).map_err(database_error)?,
                "author":row.get::<_,String>(1).map_err(database_error)?,
                "created_at":row.get::<_,String>(2).map_err(database_error)?,
                "note":row.get::<_,String>(3).map_err(database_error)?});
            item[kind] = serde_json::from_str(&summary).map_err(|_| DATABASE_ERROR)?;
            links.push(item);
        }
        Ok(links)
    }

    pub(super) fn attach_flow(
        &mut self,
        id: i64,
        revision: i64,
        flow_id: i64,
        note: &str,
    ) -> Result<Value, String> {
        let note = checked_text(
            note,
            2000,
            "Enter an evidence note between 1 and 2,000 characters.",
        )?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        if tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM flow_links WHERE case_id=?1 AND flow_id=?2)",
                params![id, flow_id],
                |row| row.get::<_, bool>(0),
            )
            .map_err(database_error)?
        {
            return Ok(json!({"duplicate":true}));
        }
        revise_case(&tx, id, revision, "investigating", "investigating")?;
        // Freeze the matched fields and rule version from the database, never from the webview.
        let summary = flows::link_summary(&tx, id, flow_id)?;
        let inserted = tx
            .execute(
                "INSERT INTO flow_links (case_id,flow_id,summary,created_at,note)
            SELECT ?1,?2,?3,?4,?5 WHERE (SELECT count(*) FROM evidence_links WHERE case_id=?1) < ?6",
                params![id, flow_id, summary.to_string(), now()?, note, MAX_LINKS],
            )
            .map_err(database_error)?;
        if inserted == 0 {
            return Err("This case has reached its evidence link limit.".into());
        }
        tx.commit().map_err(database_error)?;
        Ok(json!({"duplicate":false}))
    }

    pub(super) fn decide(
        &mut self,
        id: i64,
        revision: i64,
        action: Decision,
        reason: &str,
    ) -> Result<Value, String> {
        let reason = checked_text(
            reason,
            2_000,
            "Enter a reason between 1 and 2,000 characters.",
        )?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        let (from, to, event) = match action {
            Decision::Resolve => ("investigating", "resolved", "resolved"),
            Decision::Reopen => ("resolved", "investigating", "reopened"),
        };
        revise_case(&tx, id, revision, from, to)?;
        record_decision(&tx, id, event, reason, &now()?)?;
        tx.commit().map_err(database_error)?;
        Ok(json!({"id":id}))
    }

    pub(super) fn history(&self, id: i64) -> Result<Vec<Value>, String> {
        let mut statement = self.connection.prepare_cached(
            "SELECT id,action,author,reason,created_at FROM decisions WHERE case_id=?1 ORDER BY id"
        ).map_err(database_error)?;
        let rows = statement
            .query_map([id], |row| {
                Ok(json!({
                    "id":row.get::<_,i64>(0)?, "action":row.get::<_,String>(1)?,
                    "author":row.get::<_,String>(2)?, "reason":row.get::<_,String>(3)?,
                    "created_at":row.get::<_,String>(4)?
                }))
            })
            .map_err(database_error)?;
        rows.collect::<rusqlite::Result<_>>()
            .map_err(database_error)
    }
}
