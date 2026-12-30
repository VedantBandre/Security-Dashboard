use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::LazyLock;
use time::format_description::{parse_borrowed, well_known::Rfc3339};
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};
use url::Url;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Report,
    Policy,
}

impl Kind {
    pub fn byte_limit(self) -> usize {
        match self {
            Self::Report => 32 * 1024,
            Self::Policy => 64 * 1024,
        }
    }

    pub fn invalid(self) -> &'static str {
        match self {
            Self::Report => "Choose one complete UTF-8 scanner report with matching severity totals.",
            Self::Policy => "Choose a version 1 firewall snapshot with unique rule IDs and ACL names, and a timestamp with a UTC offset.",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub tag: String,
    pub message: String,
    pub severity: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub action: String,
    pub conditions: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Acl {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    pub entries: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Evidence {
    Report {
        target: String,
        // A scanner wall time has no offset. Never treat it as an instant.
        reported_at: String,
        findings: Vec<Finding>,
    },
    Policy {
        schema_version: u8,
        policy: String,
        version: String,
        exported_at: String,
        rules: Vec<Rule>,
        acls: Vec<Acl>,
    },
}

fn safe_text(text: &str, max_chars: usize) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= max_chars
        && !text.chars().any(|c| {
            c.is_control() || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn origin(raw: &str) -> Option<String> {
    let (scheme, authority) = raw.split_once("://")?;
    if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        || authority.starts_with('/')
        || raw.contains(['\\', ' '])
        || raw.chars().any(char::is_control)
    {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    if !url.has_host() {
        return None;
    }
    let origin = url.origin().ascii_serialization();
    (origin.len() <= 255).then_some(origin)
}

static HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^SCAN REPORT\s+—\s+(\S+)$").unwrap());
static FINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[[+!✗?]\] ([A-Z][A-Z0-9_-]{0,15}): (.+) \((High|Medium|Low|None)\)$").unwrap()
});
static TOTALS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Summary - High: ([0-9]{1,3})\s+Medium: ([0-9]{1,3})\s+Low: ([0-9]{1,3})$")
        .unwrap()
});
// Compile the fixed patterns before seccomp denies random seed requests made
// by the regex engine. The file itself is only read in the restricted worker.
pub fn prepare_report_patterns() {
    LazyLock::force(&HEADER);
    LazyLock::force(&FINDING);
    LazyLock::force(&TOTALS);
}

fn report(text: &str) -> Option<Evidence> {
    const DIVIDER: &str = "=======================================================";
    const SUMMARY: &str = "-------------------------------------------------------";

    let lines: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let mut headers = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| HEADER.captures(line).map(|captures| (index, captures)));
    let (index, header) = headers.next()?;
    let lines = &lines[index..];
    if headers.next().is_some() || lines.len() < 7 || lines[2] != DIVIDER {
        return None;
    }
    let end = lines.iter().position(|line| *line == SUMMARY)?;
    if end < 4 || end - 3 > 100 || lines.get(end + 2)? != &DIVIDER {
        return None;
    }
    let totals = TOTALS.captures(lines[end + 1])?;
    let mut findings = Vec::new();
    if lines[3..end] != ["No issues found"] {
        for line in &lines[3..end] {
            let item = FINDING.captures(line)?;
            findings.push(Finding {
                tag: item[1].into(),
                message: item[2].into(),
                severity: item[3].to_ascii_lowercase(),
            });
        }
    }
    for (index, severity) in ["high", "medium", "low"].iter().enumerate() {
        if findings
            .iter()
            .filter(|item| item.severity == *severity)
            .count()
            != totals[index + 1].parse::<usize>().ok()?
        {
            return None;
        }
    }
    Some(Evidence::Report {
        target: origin(&header[1])?,
        reported_at: lines[1].into(),
        findings,
    })
}

fn policy(bytes: &[u8]) -> Option<Evidence> {
    // The exported snapshot is untagged. Accept exactly the schema's fields.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Snapshot {
        schema_version: u8,
        policy: String,
        version: String,
        exported_at: String,
        rules: Vec<Rule>,
        acls: Vec<Acl>,
    }
    let raw: Snapshot = serde_json::from_slice(bytes).ok()?;
    Some(Evidence::Policy {
        schema_version: raw.schema_version,
        policy: raw.policy,
        version: raw.version,
        exported_at: raw.exported_at,
        rules: raw.rules,
        acls: raw.acls,
    })
}

fn identifier(value: &str, limit: usize) -> bool {
    value.len() <= limit
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

impl Finding {
    fn is_valid(&self) -> bool {
        let tag = self.tag.as_bytes();
        tag.first().is_some_and(u8::is_ascii_uppercase)
            && tag.len() <= 16
            && tag
                .iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
            && safe_text(&self.message, 500)
            && matches!(self.severity.as_str(), "high" | "medium" | "low" | "none")
    }
}

impl Rule {
    fn is_valid(&self) -> bool {
        identifier(&self.id, 64)
            && matches!(self.action.as_str(), "allow" | "deny")
            && (1..=16).contains(&self.conditions.len())
            && self.conditions.iter().all(|token| {
                token.len() <= 65 && identifier(token.strip_prefix('!').unwrap_or(token), 65)
            })
    }
}

fn normalize_groups(groups: &mut [Acl]) -> Option<()> {
    groups.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if groups.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return None;
    }
    for group in groups {
        if !identifier(&group.name, 64)
            || !identifier(&group.group_type, 32)
            || group.entries.len() > 250
        {
            return None;
        }
        for entry in &mut group.entries {
            if !safe_text(entry, 128) {
                return None;
            }
            *entry = entry.trim().to_owned();
        }
        group.entries.sort_unstable();
        group.entries.dedup();
    }
    Some(())
}

impl Evidence {
    // Apply the same structural checks to the parser result and the reply from
    // the isolated process. Only canonical values may cross the worker boundary.
    fn normalize(&mut self, kind: Kind) -> Option<()> {
        match self {
            Self::Report {
                target,
                reported_at,
                findings,
            } if kind == Kind::Report => {
                let pattern =
                    parse_borrowed::<2>("[year]-[month]-[day] [hour]:[minute]:[second]").ok()?;
                (reported_at.len() == 19
                    && PrimitiveDateTime::parse(reported_at, &pattern).ok()?.year() >= 1
                    && origin(target)? == *target
                    && findings.len() <= 100
                    && findings.iter().all(Finding::is_valid))
                .then_some(())
            }
            Self::Policy {
                schema_version,
                policy,
                version,
                exported_at,
                rules,
                acls,
            } if kind == Kind::Policy => {
                if *schema_version != 1
                    || !identifier(policy, 64)
                    || !identifier(version, 64)
                    || exported_at.len() > 40
                    || !(1..=100).contains(&rules.len())
                    || acls.len() > 50
                {
                    return None;
                }
                *exported_at = OffsetDateTime::parse(exported_at, &Rfc3339)
                    .ok()?
                    .checked_to_offset(UtcOffset::UTC)?
                    .format(&Rfc3339)
                    .ok()?;
                let mut ids = BTreeSet::new();
                if !rules
                    .iter()
                    .all(|rule| rule.is_valid() && ids.insert(&rule.id))
                {
                    return None;
                }
                normalize_groups(acls)
            }
            _ => None,
        }
    }

    pub fn is_canonical(&self, kind: Kind) -> bool {
        let mut checked = self.clone();
        checked.normalize(kind).is_some() && checked == *self
    }
}

pub fn parse(input: &[u8], kind: Kind) -> Result<Evidence, String> {
    if input.len() > kind.byte_limit() {
        return Err(format!(
            "The selected file exceeds {} KiB.",
            kind.byte_limit() / 1024
        ));
    }
    let mut data = match kind {
        Kind::Report => std::str::from_utf8(input)
            .ok()
            .and_then(|text| report(text.trim_start_matches('\u{feff}'))),
        Kind::Policy => policy(input),
    }
    .ok_or(kind.invalid())?;
    data.normalize(kind).ok_or(kind.invalid())?;
    Ok(data)
}

fn changes<T: Serialize + Eq>(
    before: &[T],
    after: &[T],
    key: fn(&T) -> &str,
    modified: fn(&T, &T) -> Value,
) -> Value {
    let mut added = Vec::new();
    let mut edits = Vec::new();
    for new in after {
        match before.iter().find(|old| key(old) == key(new)) {
            None => added.push(new),
            Some(old) if old != new => edits.push(modified(old, new)),
            _ => (),
        }
    }
    let removed: Vec<_> = before
        .iter()
        .filter(|old| !after.iter().any(|new| key(new) == key(old)))
        .collect();
    json!({"added": added, "removed": removed, "modified": edits})
}

fn missing<'a>(entries: &'a [String], other: &[String]) -> Vec<&'a String> {
    entries
        .iter()
        .filter(|entry| other.binary_search(entry).is_err())
        .collect()
}

pub fn compare(before: &Evidence, after: &Evidence) -> Result<Value, String> {
    let invalid = "Choose two different versions of the same policy.";
    let (
        Evidence::Policy {
            policy: old_policy,
            version: old_version,
            rules: old_rules,
            acls: old_groups,
            ..
        },
        Evidence::Policy {
            policy: new_policy,
            version: new_version,
            rules: new_rules,
            acls: new_groups,
            ..
        },
    ) = (before, after)
    else {
        return Err(invalid.into());
    };
    if old_policy != new_policy || old_version == new_version {
        return Err(invalid.into());
    }
    let mut rules = changes(
        old_rules,
        new_rules,
        |rule| &rule.id,
        |old, new| json!({"before": old, "after": new}),
    );
    let before_order: Vec<_> = old_rules.iter().map(|rule| &rule.id).collect();
    let after_order: Vec<_> = new_rules.iter().map(|rule| &rule.id).collect();
    // Insertions and removals alone cannot reorder the surviving rules.
    let moved = before_order
        .iter()
        .filter(|id| after_order.contains(id))
        .ne(after_order.iter().filter(|id| before_order.contains(id)));
    rules["order_changed"] = json!(moved);
    rules["before_order"] = json!(before_order);
    rules["after_order"] = json!(after_order);

    let acls = changes(
        old_groups,
        new_groups,
        |group| &group.name,
        |old, new| {
            json!({
                "before": old, "after": new,
                "added_entries": missing(&new.entries, &old.entries),
                "removed_entries": missing(&old.entries, &new.entries),
            })
        },
    );
    Ok(json!({"rules": rules, "acls": acls}))
}

#[cfg(test)]
mod tests;
