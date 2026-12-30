use super::*;

// Sequence values are never reset by deleting a case or clearing the workspace.
// An old view cannot edit a later case even if SQLite reuses its row ID.
pub(super) const MIGRATE_V1: &str = "
ALTER TABLE cases ADD COLUMN status TEXT NOT NULL DEFAULT 'investigating'
    CHECK (status IN ('investigating', 'resolved'));
ALTER TABLE cases ADD COLUMN revision INTEGER NOT NULL DEFAULT 0;
UPDATE cases SET revision = id;
CREATE TABLE workspace_revision (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL
);
INSERT INTO workspace_revision SELECT 1, coalesce(max(id), 0) FROM cases;
CREATE TABLE decisions (
    id INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK (action IN ('opened', 'resolved', 'reopened')),
    author TEXT NOT NULL DEFAULT 'Local analyst',
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX decisions_by_case ON decisions (case_id, id);
INSERT INTO decisions (case_id, action, reason, created_at)
    SELECT id, 'opened', '', created_at FROM cases;

CREATE TABLE sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    imported_at TEXT NOT NULL,
    policy TEXT,
    version TEXT,
    payload TEXT NOT NULL,
    CHECK ((policy IS NULL) = (version IS NULL)),
    UNIQUE (policy, version)
);
CREATE TABLE links (
    id INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
    source_id INTEGER NOT NULL REFERENCES sources (id),
    finding_index INTEGER,
    after_id INTEGER REFERENCES sources (id),
    author TEXT NOT NULL DEFAULT 'Local analyst',
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    CHECK ((finding_index IS NULL) != (after_id IS NULL)),
    CHECK (finding_index >= 0),
    CHECK (source_id != after_id),
    UNIQUE (case_id, source_id, finding_index),
    UNIQUE (case_id, source_id, after_id)
);
PRAGMA user_version = 2;
";

const BACKUP_ERROR: &str = "The workspace migration backup could not be prepared or expired.";

fn check_database(connection: &Connection) -> Result<(), String> {
    let checked: String = connection
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(database_error)?;
    let broken_links = connection
        .prepare("PRAGMA foreign_key_check")
        .map_err(database_error)?
        .exists([])
        .map_err(database_error)?;
    if checked != "ok" || broken_links {
        return Err("Workspace integrity check failed.".to_owned());
    }
    Ok(())
}

pub(super) fn prepare(connection: &mut Connection, path: &Path) -> Result<(), String> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(database_error)?;
    let version = tx
        .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
        .map_err(database_error)?;
    if !matches!(version, 0..=SCHEMA_VERSION) {
        return Err("The local workspace database uses an unsupported schema version.".to_owned());
    }

    // Only the app's reserved migration snapshot can be expired. An interrupted upgrade
    // may leave it behind. Check the original before expiring any such snapshot.
    let migrating = version > 0 && version < SCHEMA_VERSION;
    for prior in 1..SCHEMA_VERSION {
        let backup = path.with_extension(format!("sqlite3.v{prior}-migration"));
        let interrupted = backup.try_exists().map_err(|_| BACKUP_ERROR)?;
        if (migrating && version == prior) || interrupted {
            check_database(&tx)?;
        }
        if interrupted {
            if version == 0
                || !fs::symlink_metadata(&backup)
                    .map_err(|_| BACKUP_ERROR)?
                    .is_file()
            {
                return Err(BACKUP_ERROR.into());
            }
            let previous = Connection::open_with_flags(
                &backup,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(|_| BACKUP_ERROR)?;
            let version: i64 = previous
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(|_| BACKUP_ERROR)?;
            if version != prior {
                return Err(BACKUP_ERROR.into());
            }
            drop(previous);
            fs::remove_file(&backup).map_err(|_| BACKUP_ERROR)?;
        }
    }
    let backup = path.with_extension(format!("sqlite3.v{version}-migration"));
    if migrating {
        // VACUUM INTO requires its own connection. The IMMEDIATE lock above prevents
        // writers from changing the source between this copy and the schema upgrade.
        let target = backup.to_str().ok_or(BACKUP_ERROR)?;
        let reader = Connection::open(path).map_err(database_error)?;
        reader
            .execute_batch("PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY;")
            .map_err(database_error)?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&backup)
            .map_err(|_| BACKUP_ERROR)?;
        if reader.execute("VACUUM main INTO ?1", [target]).is_err() {
            // A full disk can leave a partial copy. No schema writes have happened.
            let _ = fs::remove_file(&backup);
            return Err(BACKUP_ERROR.into());
        }
    }
    if version == 0 {
        tx.execute_batch(SCHEMA).map_err(database_error)?;
    }
    if version < 2 {
        tx.execute_batch(MIGRATE_V1).map_err(database_error)?;
    }
    if version < 3 {
        tx.execute_batch(flows::SCHEMA).map_err(database_error)?;
        tx.execute_batch(
            "
            CREATE TABLE flow_links (
                id INTEGER PRIMARY KEY,
                case_id INTEGER NOT NULL REFERENCES cases (id) ON DELETE CASCADE,
                flow_id INTEGER NOT NULL REFERENCES flows (id),
                summary TEXT NOT NULL,
                author TEXT NOT NULL DEFAULT 'Local analyst',
                created_at TEXT NOT NULL,
                note TEXT NOT NULL,
                UNIQUE (case_id,flow_id)
            );
            PRAGMA user_version=3;
        ",
        )
        .map_err(database_error)?;
    }
    if version < 4 {
        tx.execute_batch(captures::SCHEMA).map_err(database_error)?;
        check_database(&tx)?;
    }
    tx.commit().map_err(database_error)?;
    if migrating {
        // A second instance can finish expiration after the write lock is released.
        match fs::remove_file(backup) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(BACKUP_ERROR.into()),
        }
    }
    Ok(())
}
