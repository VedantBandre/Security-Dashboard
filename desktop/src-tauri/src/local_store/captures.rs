use super::*;
use std::net::SocketAddr;

pub(super) const SCHEMA: &str = "
CREATE TABLE capture_links (
    id INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    digest TEXT NOT NULL,
    conversation_index INTEGER NOT NULL,
    summary TEXT NOT NULL,
    author TEXT NOT NULL DEFAULT 'Local analyst',
    created_at TEXT NOT NULL,
    note TEXT NOT NULL,
    UNIQUE (case_id, digest, conversation_index)
);
CREATE VIEW evidence_links AS
    SELECT case_id FROM links UNION ALL
    SELECT case_id FROM flow_links UNION ALL
    SELECT case_id FROM capture_links;
PRAGMA user_version=4;
";

// Fail closed if a later preview starts returning packet rows, file paths or text
// alongside the summary. Only known metadata can cross this persistence boundary.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    format: String,
    sha256: String,
    parser_version: u32,
    size_bytes: u64,
    packets: u32,
    skipped: u32,
    conversations: u32,
    earliest: String,
    latest: String,
    conversation: Conversation,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Conversation {
    id: u32,
    a: SocketAddr,
    b: SocketAddr,
    protocol: String,
    packets: u32,
    a_to_b: u32,
    b_to_a: u32,
    bytes: u64,
    captured_bytes: u64,
    earliest: String,
    latest: String,
}

impl Summary {
    fn from_preview(value: &Value) -> Result<Self, String> {
        let invalid = "Choose a conversation from the current capture preview.";
        let summary: Self = serde_json::from_value(value.clone()).map_err(|_| invalid)?;
        let c = &summary.conversation;
        if !matches!(summary.format.as_str(), "pcap" | "pcapng")
            || summary.sha256.len() != 64
            || !summary
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || summary.parser_version != 1
            || !matches!(c.protocol.as_str(), "tcp" | "udp")
            || c.id >= summary.conversations
            || c.packets == 0
            || c.a_to_b.checked_add(c.b_to_a) != Some(c.packets)
            || summary
                .packets
                .checked_sub(summary.skipped)
                .is_none_or(|count| count < c.packets)
            || c.captured_bytes > c.bytes
            || [&summary.earliest, &summary.latest, &c.earliest, &c.latest]
                .iter()
                .any(|t| t.len() > 40 || OffsetDateTime::parse(t, &Rfc3339).is_err())
        {
            return Err(invalid.into());
        }
        Ok(summary)
    }
}

impl Store {
    // The workspace obtains the selected summary directly from its active preview.
    // There is deliberately no Change command accepting a supplied summary.
    pub fn attach_capture(
        &mut self,
        id: i64,
        revision: i64,
        summary: &Value,
        note: &str,
    ) -> Result<Value, String> {
        let note = checked_text(
            note,
            2000,
            "Enter an evidence note between 1 and 2,000 characters.",
        )?;
        let summary = Summary::from_preview(summary)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        let index = summary.conversation.id;
        let existing: Option<String> = tx
            .query_row(
                "SELECT summary FROM capture_links
                 WHERE case_id=?1 AND digest=?2 AND conversation_index=?3",
                params![id, summary.sha256, index],
                |row| row.get(0),
            )
            .optional()
            .map_err(database_error)?;
        let frozen = serde_json::to_string(&summary).map_err(|_| DATABASE_ERROR)?;
        if let Some(original) = existing {
            if frozen != original {
                return Err("This conversation already has a different saved summary.".into());
            }
            return Ok(json!({"duplicate":true}));
        }
        investigations::revise_case(&tx, id, revision, "investigating", "investigating")?;
        let inserted = tx
            .execute(
                "INSERT INTO capture_links (case_id,digest,conversation_index,summary,note,created_at)
                 SELECT ?1,?2,?3,?4,?5,?6
                 WHERE (SELECT count(*) FROM evidence_links WHERE case_id=?1) < ?7",
                params![id, summary.sha256, index, frozen, note, now()?, investigations::MAX_LINKS],
            )
            .map_err(database_error)?;
        if inserted == 0 {
            return Err("This case has reached its evidence link limit.".into());
        }
        tx.commit().map_err(database_error)?;
        Ok(json!({"duplicate":false}))
    }
}
