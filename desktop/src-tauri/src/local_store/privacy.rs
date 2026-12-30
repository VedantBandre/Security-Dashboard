use super::*;

// Start from an empty document and copy only known values. No pasted text, labels,
// identities, paths, database IDs, report bodies or policy data may cross this boundary.
fn timestamp(text: &str) -> Result<String, String> {
    OffsetDateTime::parse(text, &Rfc3339)
        .map_err(|_| DATABASE_ERROR)?
        .checked_to_offset(time::UtcOffset::UTC)
        .ok_or(DATABASE_ERROR)?
        .format(&Rfc3339)
        .map_err(|_| DATABASE_ERROR.into())
}

fn revision(db: &Connection) -> Result<i64, String> {
    db.query_row("SELECT revision FROM workspace_revision", [], |row| {
        row.get(0)
    })
    .map_err(database_error)
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Target {
    Case(i64),
    Workspace,
    Journal,
}
impl From<Option<i64>> for Target {
    fn from(id: Option<i64>) -> Self {
        id.map_or(Self::Workspace, Self::Case)
    }
}
impl Target {
    fn id(self) -> Option<i64> {
        if let Self::Case(id) = self {
            Some(id)
        } else {
            None
        }
    }
}

impl Store {
    pub fn redacted_export(&self, id: i64, revision: i64) -> Result<String, String> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(database_error)?;
        let mut statement = tx
            .prepare(
                "SELECT c.status,c.created_at,f.rule,f.rule_version,f.observed_count,f.threshold,
                    f.window_start,f.detected_at,
                    (SELECT count(*) FROM notes WHERE case_id = c.id),
                    (SELECT count(*) FROM links WHERE case_id = c.id AND finding_index IS NOT NULL),
                    (SELECT count(*) FROM links WHERE case_id = c.id AND after_id IS NOT NULL),
                    (SELECT count(*) FROM flow_links WHERE case_id = c.id),
                    (SELECT count(*) FROM capture_links WHERE case_id = c.id)
             FROM cases c JOIN findings f ON c.finding_id = f.id
             WHERE c.id = ?1 AND c.revision = ?2",
            )
            .map_err(database_error)?;
        let mut rows = statement
            .query(params![id, revision])
            .map_err(database_error)?;
        let row = rows
            .next()
            .map_err(database_error)?
            .ok_or(investigations::CHANGED)?;
        let status: String = row.get(0).map_err(database_error)?;
        let rule: String = row.get(2).map_err(database_error)?;
        if !matches!(status.as_str(), "investigating" | "resolved")
            || !RULES.iter().any(|entry| entry.id == rule)
        {
            return Err(DATABASE_ERROR.into());
        }
        let mut decisions = tx
            .prepare("SELECT action,created_at FROM decisions WHERE case_id = ?1 ORDER BY id")
            .map_err(database_error)?;
        let mut actions = decisions.query([id]).map_err(database_error)?;
        let mut history = Vec::new();
        while let Some(action) = actions.next().map_err(database_error)? {
            let name: String = action.get(0).map_err(database_error)?;
            if !matches!(name.as_str(), "opened" | "resolved" | "reopened") {
                return Err(DATABASE_ERROR.into());
            }
            history.push(json!({"action":name,"at":timestamp(&action.get::<_,String>(1).map_err(database_error)?)?}));
        }
        let summary = json!({
            "schema_version": 1,
            "redacted": true,
            "status": status,
            "opened_at": timestamp(&row.get::<_,String>(1).map_err(database_error)?)?,
            "finding": {
                "rule": rule, "rule_version":row.get::<_,i64>(3).map_err(database_error)?,
                "observed_count": row.get::<_,i64>(4).map_err(database_error)?,
                "threshold": row.get::<_,i64>(5).map_err(database_error)?,
                "window_start": timestamp(&row.get::<_,String>(6).map_err(database_error)?)?,
                "window_end": timestamp(&row.get::<_,String>(7).map_err(database_error)?)?
            },
            "notes": row.get::<_,i64>(8).map_err(database_error)?,
            "report_findings": row.get::<_,i64>(9).map_err(database_error)?,
            "policy_comparisons": row.get::<_,i64>(10).map_err(database_error)?,
            "connections": row.get::<_,i64>(11).map_err(database_error)?,
            "capture_summaries": row.get::<_,i64>(12).map_err(database_error)?,
            "history": history
        });
        serde_json::to_string_pretty(&summary).map_err(|_| DATABASE_ERROR.into())
    }

    pub fn cancel_deletion(&self) {
        self.deletion_preview.set(None);
    }

    pub(super) fn preview_deletion(&self, target: Target) -> Result<Value, String> {
        self.deletion_preview.set(None);
        let id = target.id();
        if id.is_none() && self.monitoring_granted() {
            return Err("Revoke journal access in Monitoring before deleting history.".into());
        }
        let revision = revision(&self.connection)?;
        let counts = self.connection.query_row(
            "WITH selected AS (SELECT c.id FROM cases c JOIN findings f ON c.finding_id=f.id
                WHERE (?1 IS NULL OR c.id=?1) AND (NOT ?2 OR f.source GLOB 'journal/*'))
             SELECT (SELECT count(*) FROM selected),
                    (SELECT count(*) FROM notes WHERE case_id IN selected),
                    (SELECT count(*) FROM evidence_links WHERE case_id IN selected),
                    (SELECT count(*) FROM decisions WHERE case_id IN selected),
                    (SELECT count(*) FROM sources WHERE ?3 AND policy IS NULL),
                    (SELECT count(*) FROM sources WHERE ?3 AND policy IS NOT NULL),
                    (SELECT count(*) FROM events WHERE ?3 OR (?2 AND source GLOB 'journal/*')),
                    (SELECT count(*) FROM findings WHERE ?3 OR (?2 AND source GLOB 'journal/*')),
                    (SELECT count(*) FROM imports WHERE ?3 OR (?2 AND id IN (SELECT import_id FROM events WHERE source GLOB 'journal/*'))),
                    (SELECT count(*) FROM flows WHERE ?3), (SELECT count(*) FROM flow_imports WHERE ?3)",
            params![id,target==Target::Journal,target==Target::Workspace],
            |row| Ok(json!({
                "revision":revision, "cases":row.get::<_, i64>(0)?, "notes":row.get::<_,i64>(1)?,
                "links":row.get::<_,i64>(2)?, "decisions":row.get::<_,i64>(3)?,
                "reports":row.get::<_,i64>(4)?, "policies":row.get::<_,i64>(5)?,
                "events":row.get::<_,i64>(6)?, "findings":row.get::<_,i64>(7)?,
                "imports":row.get::<_,i64>(8)?, "flows":row.get::<_,i64>(9)?, "flow_imports":row.get::<_,i64>(10)?
            })),
        ).map_err(database_error)?;
        if id.is_some() && counts["cases"] == 0 {
            return Err("The case was not found.".into());
        }
        self.deletion_preview.set(Some((target, revision)));
        Ok(counts)
    }

    pub(super) fn delete(&mut self, target: Target, expected: i64) -> Result<Value, String> {
        if self.deletion_preview.take() != Some((target, expected)) {
            return Err("Preview this deletion before confirming.".into());
        }
        if target.id().is_none() && self.monitoring_granted() {
            return Err("Revoke journal access before deleting history.".into());
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        if revision(&tx)? != expected {
            return Err("The workspace has changed. Review the deletion again.".into());
        }
        // Evidence links and decisions cascade from their owning case.
        if target == Target::Journal {
            tx.execute_batch("
                DELETE FROM notes WHERE case_id IN (SELECT c.id FROM cases c JOIN findings f ON f.id=c.finding_id WHERE f.source GLOB 'journal/*');
                DELETE FROM cases WHERE finding_id IN (SELECT id FROM findings WHERE source GLOB 'journal/*');
                DELETE FROM finding_evidence WHERE finding_id IN (SELECT id FROM findings WHERE source GLOB 'journal/*');
                DELETE FROM findings WHERE source GLOB 'journal/*';
                DELETE FROM events WHERE source GLOB 'journal/*';
                DELETE FROM imports WHERE id NOT IN (SELECT import_id FROM events);
            ").map_err(database_error)?;
        } else {
            tx.execute(
                "DELETE FROM notes WHERE ?1 IS NULL OR case_id = ?1",
                [target.id()],
            )
            .map_err(database_error)?;
            tx.execute(
                "DELETE FROM cases WHERE ?1 IS NULL OR id = ?1",
                [target.id()],
            )
            .map_err(database_error)?;
            if target == Target::Workspace {
                tx.execute_batch("DELETE FROM flows; DELETE FROM flow_imports; DELETE FROM sources;
                    DELETE FROM finding_evidence; DELETE FROM findings; DELETE FROM events; DELETE FROM imports;").map_err(database_error)?;
            }
        }
        investigations::next_revision(&tx)?;
        tx.commit().map_err(database_error)?;
        Ok(json!({"deleted":true}))
    }
}
