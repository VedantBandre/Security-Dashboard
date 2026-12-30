//! Session-scoped adapter for structured auth-v1 records from one user service.
//! Only the coordinator retains a cursor. Each call closes its own native reader.
mod native;

use std::ffi::CStr;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::local_import::{valid_actor, valid_identifier, Event, ParsedImport};

const BATCH_SIZE: usize = 100;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub unit: String,
    pub host: String,
    pub include_actor: bool,
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if !self.unit.ends_with(".service")
            || !valid_identifier(&self.unit, 56)
            || self.unit.ends_with("@.service")
        {
            return Err(
                "Choose one exact user service name ending in .service (up to 56 characters)."
                    .into(),
            );
        }
        if !valid_identifier(&self.host, 128) {
            return Err(
                "Enter a host alias starting with a letter or digit (up to 128 characters).".into(),
            );
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Batch {
    pub parsed: ParsedImport,
    pub cursor: Option<String>,
    pub gap: bool,
    pub more: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Denied,
    Unavailable,
}

#[derive(Debug, PartialEq, Eq)]
enum RecordError {
    Denied,
    Invalid,
}

fn auth_record(
    config: &Config,
    uid: &str,
    timestamp_us: u64,
    mut field: impl FnMut(&CStr) -> Result<String, RecordError>,
) -> Result<Event, RecordError> {
    use RecordError::Invalid;
    // Check journal-owned fields again before accessing any application data.
    if field(c"_UID")? != uid
        || field(c"_SYSTEMD_USER_UNIT")? != config.unit
        || field(c"SD_EVENT")? != "auth-v1"
    {
        return Err(Invalid);
    }
    let record_id = field(c"SD_ID")?;
    let service = field(c"SD_SERVICE")?;
    if !valid_identifier(&record_id, 128) || !valid_identifier(&service, 64) {
        return Err(Invalid);
    }
    let actor = if config.include_actor {
        let actor = field(c"SD_ACTOR")?;
        if !valid_actor(&actor) {
            return Err(Invalid);
        }
        actor
    } else {
        "[withheld]".into()
    };
    let src_ip = field(c"SD_SRC_IP")?
        .parse::<IpAddr>()
        .map_err(|_| Invalid)?
        .to_string();
    let success = match field(c"SD_OUTCOME")?.as_str() {
        "success" => true,
        "failure" => false,
        _ => return Err(Invalid),
    };
    let observed_unix_nanos =
        i64::try_from(i128::from(timestamp_us) * 1_000).map_err(|_| Invalid)?;
    let timestamp = OffsetDateTime::from_unix_timestamp_nanos(i128::from(observed_unix_nanos))
        .map_err(|_| Invalid)?;
    if timestamp > OffsetDateTime::now_utc() {
        return Err(Invalid);
    }
    Ok(Event {
        // '/' is outside the file import identifier alphabet and reserves this namespace.
        source: format!("journal/{}", config.unit),
        record_id,
        host: config.host.clone(),
        actor,
        service,
        src_ip,
        observed_at: timestamp.format(&Rfc3339).map_err(|_| Invalid)?,
        observed_unix_nanos,
        success,
    })
}

pub fn read(config: &Config, since_us: u64, cursor: Option<&str>) -> Result<Batch, Failure> {
    config.validate().map_err(|_| Failure::Unavailable)?;
    let (mut reader, uid) = native::Reader::open(&config.unit)?;
    // A rotated cursor can seek to a *nearby* record. Replay only the current
    // grant's interval and rely on stable event IDs rather than skipping it.
    let gap = reader.position(since_us, cursor)?;
    let mut batch = Batch {
        parsed: ParsedImport {
            events: Vec::new(),
            skipped: 0,
            rejected: 0,
        },
        cursor: if gap { None } else { cursor.map(str::to_owned) },
        gap,
        more: false,
    };
    for _ in 0..BATCH_SIZE {
        if !reader.next()? {
            return Ok(batch);
        }
        batch.cursor = Some(reader.cursor()?);
        let timestamp = reader.timestamp_us()?;
        if timestamp < since_us {
            batch.parsed.skipped += 1;
            continue;
        }
        match auth_record(config, &uid, timestamp, |name| reader.field(name)) {
            Ok(event) => batch.parsed.events.push(event),
            Err(RecordError::Invalid) => batch.parsed.rejected += 1,
            Err(RecordError::Denied) => return Err(Failure::Denied),
        }
    }
    // A full batch may have more records. Never consume a lookahead entry.
    batch.more = true;
    Ok(batch)
}

#[cfg(test)]
mod tests;
