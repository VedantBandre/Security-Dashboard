//! Offline practice only. The bundled snapshot is the sole data source.
//! Commands never accept a file name, URL, actor, password or database query.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Mutex;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const SEED: &str = include_str!("../../fixtures/ecorp.json");
const ACTOR: &str = "alex.morgan";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Default)]
pub struct Session(Mutex<Option<Practice>>);

#[derive(Deserialize)]
struct Practice {
    #[serde(skip)]
    epoch: u32,
    #[serde(skip)]
    edits: u32,
    analysts: Vec<Value>,
    events: Vec<Value>,
    findings: Vec<Value>,
    cases: Vec<Case>,
    links: BTreeMap<u32, Vec<Value>>,
    snapshots: Vec<Value>,
    comparisons: Vec<Value>,
    reports: Vec<Value>,
}

#[derive(Deserialize, Serialize, Clone)]
struct Case {
    id: u32,
    title: String,
    finding: Value,
    owner: String,
    owner_user: Option<u32>,
    status: String,
    severity: String,
    revision: u32,
    notes: Vec<Value>,
    history: Vec<Value>,
    disposition: String,
    closure_reason: String,
    created_at: String,
    updated_at: String,
    resolved_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Read {
    Events,
    Stats,
    Suspicious,
    Findings,
    Finding { id: u32 },
    Cases,
    Case { id: u32 },
    Analysts,
    Evidence { id: u32 },
    Reports,
    Report { id: u32 },
    Snapshots,
    Compare { before: u32, after: u32 },
}

// Absence means keep the current owner. An explicit null unassigns it.
fn assignment<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Option<u32>>, D::Error> {
    Option::<u32>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    revision: u32,
    #[serde(default, deserialize_with = "assignment")]
    owner_user: Option<Option<u32>>,
    status: Option<String>,
    severity: Option<String>,
    disposition: Option<String>,
    closure_reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Source {
    ScannerFinding {
        report_id: u32,
        finding_index: usize,
    },
    FirewallComparison {
        before_id: u32,
        after_id: u32,
    },
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    Create {
        finding_id: u32,
        title: Option<String>,
    },
    Update {
        id: u32,
        patch: Patch,
    },
    Note {
        id: u32,
        text: String,
    },
    Attach {
        id: u32,
        source: Source,
        note: String,
    },
}

fn row(rows: &[Value], id: u32) -> Result<&Value> {
    rows.iter()
        .find(|r| r["id"] == id)
        .ok_or("Unknown practice record.")
}

fn checked(text: String, limit: usize) -> Result<String> {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > limit || text.contains('\0') {
        return Err("Supply a non-empty value within the field limit.");
    }
    Ok(text.to_owned())
}

impl Case {
    fn snapshot(&self) -> Value {
        json!({"title":self.title,"severity":self.severity,"status":self.status,
            "owner":self.owner,"owner_user_id":self.owner_user,"revision":self.revision,
            "disposition":self.disposition,"closure_reason":self.closure_reason})
    }

    fn audit(
        &mut self,
        action: &str,
        before: Value,
        after: Value,
        actor: &Value,
        at: &str,
        key: u32,
    ) {
        self.history.push(
            json!({"id":key,"action":action,"before":before,"after":after,
            "created_at":at,"actor":ACTOR,"actor_user":actor["id"]}),
        );
    }

    fn update(&mut self, input: Patch, analysts: &[Value], at: &str) -> Result<&'static str> {
        if self.revision != input.revision {
            return Err("This case has changed. Refresh before saving.");
        }
        if input.status.is_none() && input.owner_user.is_none() && input.severity.is_none() {
            return Err("Choose a change.");
        }
        if let Some(owner) = input.owner_user {
            self.owner = match owner {
                Some(id) => row(analysts, id)?["username"]
                    .as_str()
                    .ok_or("Unknown analyst.")?
                    .into(),
                None => String::new(),
            };
            self.owner_user = owner;
        }
        if let Some(severity) = input.severity {
            if !matches!(severity.as_str(), "low" | "medium" | "high") {
                return Err("Invalid severity.");
            }
            self.severity = severity;
        }
        let status = input.status.unwrap_or_else(|| self.status.clone());
        let action = match (self.status.as_str(), status.as_str()) {
            ("new", "investigating") => "updated",
            ("investigating", "resolved") => "resolved",
            ("resolved", "investigating") => "reopened",
            (old, new) if old == new => "updated",
            _ => return Err("Start investigating before resolving this case."),
        };
        if action == "resolved" {
            let disposition = input.disposition.ok_or("Choose a disposition.")?;
            if !matches!(
                disposition.as_str(),
                "true_positive" | "false_positive" | "benign"
            ) {
                return Err("Invalid disposition.");
            }
            self.disposition = disposition;
            self.closure_reason =
                checked(input.closure_reason.ok_or("Explain the decision.")?, 2000)?;
            self.resolved_at = Some(at.into());
        } else if input.disposition.is_some() || input.closure_reason.is_some() {
            return Err("Resolution fields require a resolution.");
        } else if action == "reopened" {
            self.disposition.clear();
            self.closure_reason.clear();
            self.resolved_at = None;
        }
        self.status = status;
        self.updated_at = at.into();
        self.revision += 1;
        Ok(action)
    }
}

impl Practice {
    fn new(epoch: u32) -> Result<Self> {
        let mut data: Self =
            serde_json::from_str(SEED).map_err(|_| "Cannot load bundled training data.")?;
        data.epoch = epoch;
        Ok(data)
    }

    fn case_index(&self, id: u32) -> Result<usize> {
        self.cases
            .iter()
            .position(|c| c.id == id)
            .ok_or("Unknown practice case.")
    }

    fn comparison(&self, before: u32, after: u32) -> Result<&Value> {
        self.comparisons
            .iter()
            .find(|c| c["before"]["id"] == before && c["after"]["id"] == after)
            .ok_or("Select two different snapshots of the same policy.")
    }

    fn read(&self, op: Read) -> Result<Value> {
        Ok(match op {
            Read::Events => json!(self.events),
            Read::Suspicious => Value::Array(
                self.events
                    .iter()
                    .filter(|e| e["is_suspicious"] == true)
                    .cloned()
                    .collect(),
            ),
            Read::Stats => {
                let total = self.events.len();
                let failed = self.events.iter().filter(|e| e["success"] == false).count();
                let suspicious = self
                    .events
                    .iter()
                    .filter(|e| e["is_suspicious"] == true)
                    .count();
                json!({"total":total,"succeeded":total-failed,"failed":failed,"suspicious":suspicious})
            }
            Read::Analysts => json!(self.analysts),
            Read::Findings => json!(self.findings),
            Read::Finding { id } => row(&self.findings, id)?.clone(),
            Read::Cases => json!(self
                .cases
                .iter()
                .map(|case| {
                    let mut summary = case.snapshot();
                    summary["id"] = json!(case.id);
                    summary["finding"] = case.finding.clone();
                    summary["created_at"] = json!(case.created_at);
                    summary["updated_at"] = json!(case.updated_at);
                    summary["resolved_at"] = json!(case.resolved_at);
                    summary["owner_user"] = json!(case.owner_user);
                    summary
                })
                .collect::<Vec<_>>()),
            Read::Case { id } => json!(self.cases[self.case_index(id)?]),
            Read::Evidence { id } => json!(self.links.get(&id).ok_or("Unknown practice case.")?),
            Read::Reports => json!(self.reports),
            Read::Report { id } => row(&self.reports, id)?.clone(),
            Read::Snapshots => json!(self.snapshots),
            Read::Compare { before, after } => self.comparison(before, after)?.clone(),
        })
    }

    fn source(&self, source: Source) -> Result<Value> {
        match source {
            Source::ScannerFinding {
                report_id,
                finding_index,
            } => {
                let report = row(&self.reports, report_id)?;
                let finding = report["findings"]
                    .get(finding_index)
                    .ok_or("Unknown scanner observation.")?;
                Ok(
                    json!({"type":"scanner_finding","report_id":report_id,"target":report["target"],
                    "reported_at":report["reported_at"],"finding_index":finding_index,"finding":finding}),
                )
            }
            Source::FirewallComparison {
                before_id,
                after_id,
            } => {
                let comparison = self.comparison(before_id, after_id)?;
                Ok(
                    json!({"type":"firewall_comparison","policy":comparison["before"]["policy"],
                    "before_id":before_id,"before_version":comparison["before"]["version"],
                    "after_id":after_id,"after_version":comparison["after"]["version"]}),
                )
            }
        }
    }

    fn change(&mut self, op: Change) -> Result<Value> {
        if self.edits >= 500 {
            return Err("Practice session full. Reset to continue.");
        }
        let at = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|_| "Clock unavailable.")?;
        let actor = self
            .analysts
            .iter()
            .find(|a| a["username"] == ACTOR)
            .ok_or("Missing analyst.")?;
        // Reserve IDs beyond the small fixed training set. Nothing is persisted.
        let key = 1000 + self.edits;
        let result = match op {
            Change::Create { finding_id, title } => {
                let finding = self
                    .findings
                    .iter_mut()
                    .find(|f| f["id"] == finding_id)
                    .ok_or("Unknown finding.")?;
                if !finding["investigation_id"].is_null() {
                    return Err("This finding already has a case.");
                }
                let title = match title {
                    Some(text) => checked(text, 200)?,
                    None => format!(
                        "{} — {}",
                        finding["title"].as_str().unwrap_or_default(),
                        finding["ip_address"].as_str().unwrap_or_default()
                    ),
                };
                let id = self.cases.iter().map(|c| c.id).max().unwrap_or(0) + 1;
                finding["investigation_id"] = json!(id);
                let mut case = Case {
                    id,
                    title,
                    finding: finding.clone(),
                    status: "new".into(),
                    revision: 1,
                    severity: finding["severity"].as_str().unwrap_or("medium").to_owned(),
                    created_at: at.clone(),
                    updated_at: at.clone(),
                    resolved_at: None,
                    notes: vec![],
                    history: vec![],
                    disposition: String::new(),
                    closure_reason: String::new(),
                    owner: String::new(),
                    owner_user: None,
                };
                case.audit("created", json!({}), case.snapshot(), actor, &at, key);
                self.links.insert(id, vec![]);
                self.cases.insert(0, case);
                json!(self.cases[0])
            }
            Change::Update { id, patch } => {
                let index = self.case_index(id)?;
                // Validate on a copy so a bad resolution cannot partly change ownership.
                let mut case = self.cases[index].clone();
                let before = case.snapshot();
                let action = case.update(patch, &self.analysts, &at)?;
                case.audit(action, before, case.snapshot(), actor, &at, key);
                self.cases.remove(index);
                self.cases.insert(0, case);
                json!(self.cases[0])
            }
            Change::Note { id, text } => {
                let text = checked(text, 5000)?;
                let index = self.case_index(id)?;
                let case = &mut self.cases[index];
                let note = json!({"id":key,"text":text,"author":ACTOR,"author_user":actor["id"],"created_at":at});
                case.notes.push(note.clone());
                case.audit(
                    "note_added",
                    json!({}),
                    json!({"note_id":key}),
                    actor,
                    &at,
                    key,
                );
                note
            }
            Change::Attach { id, source, note } => {
                let source = self.source(source)?;
                let links = self.links.get_mut(&id).ok_or("Unknown practice case.")?;
                if let Some(item) = links.iter().find(|item| item["source"] == source) {
                    return Ok(item.clone());
                }
                let note = if note.is_empty() {
                    note
                } else {
                    checked(note, 1000)?
                };
                let item = json!({"id":key,"attached_by":ACTOR,"attached_at":at,"note":note,"source":source});
                links.insert(0, item.clone());
                item
            }
        };
        self.edits += 1;
        Ok(result)
    }
}

impl Session {
    fn reset(&self) -> Result<u32> {
        let mut state = self.0.lock().map_err(|_| "Restart the application.")?;
        let epoch = state.as_ref().map_or(1, |p| p.epoch + 1);
        *state = Some(Practice::new(epoch)?);
        Ok(epoch)
    }

    fn access(&self, epoch: u32, op: impl FnOnce(&mut Practice) -> Result<Value>) -> Result<Value> {
        let mut state = self.0.lock().map_err(|_| "Restart the application.")?;
        let current = state
            .as_mut()
            .filter(|p| p.epoch == epoch)
            .ok_or("Practice session expired.")?;
        op(current)
    }
}

#[tauri::command]
pub fn reset_practice(state: tauri::State<'_, Session>) -> Result<u32> {
    state.reset()
}
#[tauri::command]
pub fn read_practice(state: tauri::State<'_, Session>, epoch: u32, request: Read) -> Result<Value> {
    state.access(epoch, |data| data.read(request))
}
#[tauri::command]
pub fn change_practice(
    state: tauri::State<'_, Session>,
    epoch: u32,
    request: Change,
) -> Result<Value> {
    state.access(epoch, |data| data.change(request))
}

#[cfg(test)]
mod tests;
