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
                    (SELECT count(*) FROM links WHERE case_id = c.id AND after_id IS NOT NULL)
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
            "history": history
        });
        serde_json::to_string_pretty(&summary).map_err(|_| DATABASE_ERROR.into())
    }

    pub fn cancel_deletion(&self) {
        self.deletion_preview.set(None);
    }

    pub(super) fn preview_deletion(&self, id: Option<i64>) -> Result<Value, String> {
        self.deletion_preview.set(None);
        let revision = revision(&self.connection)?;
        let counts = self.connection.query_row(
            "SELECT (SELECT count(*) FROM cases WHERE ?1 IS NULL OR id = ?1),
                    (SELECT count(*) FROM notes WHERE ?1 IS NULL OR case_id = ?1),
                    (SELECT count(*) FROM links WHERE ?1 IS NULL OR case_id = ?1),
                    (SELECT count(*) FROM decisions WHERE ?1 IS NULL OR case_id = ?1),
                    (SELECT count(*) FROM sources WHERE ?1 IS NULL AND policy IS NULL),
                    (SELECT count(*) FROM sources WHERE ?1 IS NULL AND policy IS NOT NULL),
                    (SELECT count(*) FROM events WHERE ?1 IS NULL),
                    (SELECT count(*) FROM findings WHERE ?1 IS NULL),
                    (SELECT count(*) FROM imports WHERE ?1 IS NULL)",
            [id],
            |row| Ok(json!({
                "revision":revision, "cases":row.get::<_, i64>(0)?, "notes":row.get::<_,i64>(1)?,
                "links":row.get::<_,i64>(2)?, "decisions":row.get::<_,i64>(3)?,
                "reports":row.get::<_,i64>(4)?, "policies":row.get::<_,i64>(5)?,
                "events":row.get::<_,i64>(6)?, "findings":row.get::<_,i64>(7)?,
                "imports":row.get::<_,i64>(8)?
            })),
        ).map_err(database_error)?;
        if id.is_some() && counts["cases"] == 0 {
            return Err("The case was not found.".into());
        }
        self.deletion_preview.set(Some((id, revision)));
        Ok(counts)
    }

    pub(super) fn delete(&mut self, id: Option<i64>, expected: i64) -> Result<Value, String> {
        if self.deletion_preview.take() != Some((id, expected)) {
            return Err("Preview this deletion before confirming.".into());
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        if revision(&tx)? != expected {
            return Err("The workspace has changed. Review the deletion again.".into());
        }
        // Links and decisions reference their owning case with ON DELETE CASCADE.
        tx.execute("DELETE FROM notes WHERE ?1 IS NULL OR case_id = ?1", [id])
            .map_err(database_error)?;
        tx.execute("DELETE FROM cases WHERE ?1 IS NULL OR id = ?1", [id])
            .map_err(database_error)?;
        if id.is_none() {
            tx.execute_batch(
                "DELETE FROM sources; DELETE FROM finding_evidence; DELETE FROM findings;
                 DELETE FROM events; DELETE FROM imports;",
            )
            .map_err(database_error)?;
        }
        investigations::next_revision(&tx)?;
        tx.commit().map_err(database_error)?;
        Ok(json!({"deleted":true}))
    }
}
