use crate::{capture, evidence, local_import, local_store, practice};
use serde::Deserialize;
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use tauri::{Manager, State};

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Default)]
pub struct Workspaces(Arc<Mutex<Scope>>);

#[derive(Default)]
struct Scope {
    epoch: u32,
    active: Option<Active>,
    last_capture: u32,
}

enum Active {
    Practice(practice::Session),
    Local {
        store: Box<local_store::Store>,
        preview: Preview,
    },
}

enum Preview {
    Idle,
    Choosing,
    Ready(Import),
    ReadingCapture(CaptureJob),
    Capture {
        token: u32,
        data: Box<capture::Preview>,
    },
    Export {
        id: i64,
        revision: i64,
        json: String,
    },
}

enum Import {
    Events(local_import::ParsedImport),
    Evidence(Box<evidence::Evidence>),
    Connections(crate::connections::Parsed, local_store::flows::Config),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    Practice,
    Local,
}

impl Workspaces {
    // A monitor poll must never cause us to lose a completed chooser result or
    // reject a request to stop monitoring. Nonessential operations can retry.
    fn wait(&self) -> Result<MutexGuard<'_, Scope>> {
        self.0.lock().map_err(|_| "Restart the application.".into())
    }

    fn lock(&self) -> Result<MutexGuard<'_, Scope>> {
        self.0.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => "A workspace operation is running. Please wait.".into(),
            TryLockError::Poisoned(_) => "Restart the application.".into(),
        })
    }
}

impl Scope {
    fn next_epoch(&self) -> Result<u32> {
        self.epoch
            .checked_add(1)
            .ok_or_else(|| "Restart the application.".into())
    }

    fn set(&mut self, epoch: u32, active: Active) -> u32 {
        self.epoch = epoch;
        self.last_capture = 0;
        self.active = Some(active);
        epoch
    }

    fn active(&mut self, epoch: u32) -> Result<&mut Active> {
        if self.epoch != epoch {
            return Err("This workspace is no longer open.".into());
        }
        self.active
            .as_mut()
            .ok_or_else(|| "This workspace is no longer open.".into())
    }

    fn practice(&mut self, epoch: u32) -> Result<&practice::Session> {
        match self.active(epoch)? {
            Active::Practice(session) => Ok(session),
            _ => Err("Open the practice workspace first.".into()),
        }
    }

    fn local(&mut self, epoch: u32) -> Result<(&mut local_store::Store, &mut Preview)> {
        match self.active(epoch)? {
            Active::Local { store, preview } => Ok((store, preview)),
            _ => Err("Open This computer first.".into()),
        }
    }

    fn begin_preview(&mut self, epoch: u32) -> Result<()> {
        let (_, preview) = self.local(epoch)?;
        if !matches!(preview, Preview::Idle) {
            return Err("Finish or discard the current preview first.".into());
        }
        *preview = Preview::Choosing;
        Ok(())
    }

    fn ensure_choosing(&mut self, epoch: u32) -> Result<()> {
        let (_, preview) = self.local(epoch)?;
        if matches!(preview, Preview::Choosing) {
            Ok(())
        } else {
            Err("This import preview is no longer active.".into())
        }
    }

    fn finish_preview(
        &mut self,
        epoch: u32,
        result: Result<Option<Import>>,
    ) -> Result<Option<Value>> {
        self.ensure_choosing(epoch)?;
        let (store, preview) = self.local(epoch)?;
        *preview = Preview::Idle;
        let Some(parsed) = result? else {
            return Ok(None);
        };
        let summary = match &parsed {
            Import::Events(data) => store.preview(data)?,
            Import::Connections(data, config) => store.preview_flows(data, config)?,
            Import::Evidence(data) => store.preview_evidence(data)?,
        };
        *preview = Preview::Ready(parsed);
        Ok(Some(summary))
    }
}

// A picker may outlive its workspace. Dropping this job also interrupts a
// worker on cancellation, workspace replacement or window close.
struct CaptureJob {
    token: u32,
    cancel: Arc<AtomicBool>,
}

impl Drop for CaptureJob {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum CaptureAction {
    Page {
        conversation: Option<usize>,
        offset: usize,
    },
    Attach {
        id: i64,
        revision: i64,
        conversation: usize,
        note: String,
    },
    Discard,
}

const STALE_CAPTURE: &str = "This capture preview has ended.";

impl Scope {
    fn begin_capture(&mut self, epoch: u32, token: u32) -> Result<Arc<AtomicBool>> {
        if token <= self.last_capture {
            return Err(STALE_CAPTURE.into());
        }
        let (_, preview) = self.local(epoch)?;
        if !matches!(preview, Preview::Idle) {
            return Err("Finish or discard the current preview first.".into());
        }
        let cancel = Arc::new(AtomicBool::new(false));
        *preview = Preview::ReadingCapture(CaptureJob {
            token,
            cancel: cancel.clone(),
        });
        self.last_capture = token;
        Ok(cancel)
    }

    fn finish_capture(
        &mut self,
        epoch: u32,
        token: u32,
        result: Result<Option<capture::Preview>>,
    ) -> Result<Option<Value>> {
        let (_, preview) = self.local(epoch)?;
        if !matches!(preview, Preview::ReadingCapture(job) if job.token == token) {
            return Err(STALE_CAPTURE.into());
        }
        *preview = Preview::Idle;
        let Some(data) = result? else {
            return Ok(None);
        };
        let page = data.page(None, 0)?;
        *preview = Preview::Capture {
            token,
            data: Box::new(data),
        };
        Ok(Some(page))
    }

    fn capture_action(&mut self, epoch: u32, token: u32, action: CaptureAction) -> Result<Value> {
        let pending = token > self.last_capture;
        let (store, preview) = self.local(epoch)?;
        match preview {
            // The async discard can reach the mutex before the chooser starts.
            // Retire that request so it cannot leave a hidden preview behind.
            Preview::Idle if pending && matches!(action, CaptureAction::Discard) => {
                self.last_capture = token;
                Ok(Value::Null)
            }
            Preview::ReadingCapture(job)
                if job.token == token && matches!(action, CaptureAction::Discard) =>
            {
                *preview = Preview::Idle;
                Ok(Value::Null)
            }
            Preview::Capture {
                token: current,
                data,
            } if *current == token => {
                let result = match action {
                    CaptureAction::Page {
                        conversation,
                        offset,
                    } => return data.page(conversation, offset),
                    CaptureAction::Attach {
                        id,
                        revision,
                        conversation,
                        note,
                    } => {
                        // Never accept endpoints, counters or a file identity from the webview.
                        let summary = data.summary(conversation)?;
                        store.attach_capture(id, revision, &summary, &note)?
                    }
                    CaptureAction::Discard => Value::Null,
                };
                *preview = Preview::Idle;
                Ok(result)
            }
            _ => Err(STALE_CAPTURE.into()),
        }
    }
}

#[tauri::command]
pub async fn preview_capture(
    state: State<'_, Workspaces>,
    epoch: u32,
    token: u32,
) -> Result<Option<Value>> {
    let cancel = state.wait()?.begin_capture(epoch, token)?;
    let file = rfd::AsyncFileDialog::new()
        .set_title("Choose one authorized offline capture")
        .add_filter("Uncompressed packet capture", &["pcap", "pcapng", "cap"])
        .pick_file()
        .await;
    let result = if let Some(file) = file {
        let path = file.path().to_path_buf();
        tauri::async_runtime::spawn_blocking(move || {
            if cancel.load(Ordering::Acquire) {
                return Err(STALE_CAPTURE.into());
            }
            local_import::parse_capture(&path, &cancel).map(Some)
        })
        .await
        .unwrap_or_else(|_| Err("The capture worker could not finish.".into()))
    } else {
        Ok(None)
    };
    state.wait()?.finish_capture(epoch, token, result)
}

#[tauri::command]
pub async fn capture_action(
    state: State<'_, Workspaces>,
    epoch: u32,
    token: u32,
    action: CaptureAction,
) -> Result<Value> {
    let workspaces = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        workspaces.wait()?.capture_action(epoch, token, action)
    })
    .await
    .map_err(|_| "Could not finish the capture operation.".to_owned())?
}

#[tauri::command]
pub fn open_workspace(
    app: tauri::AppHandle,
    state: State<'_, Workspaces>,
    choice: Choice,
) -> Result<u32> {
    let mut scope = state.lock()?;
    let epoch = scope.next_epoch()?;
    let active = match choice {
        Choice::Practice => Active::Practice(practice::Session::new(epoch)?),
        Choice::Local => {
            let folder = app
                .path()
                .app_local_data_dir()
                .map_err(|_| "Cannot locate the private application data directory.")?
                .join("local");
            Active::Local {
                store: Box::new(local_store::Store::open(&folder.join("workspace.sqlite3"))?),
                preview: Preview::Idle,
            }
        }
    };
    Ok(scope.set(epoch, active))
}

#[tauri::command]
pub fn close_workspace(state: State<'_, Workspaces>, epoch: u32) -> Result<()> {
    let mut scope = state.wait()?;
    scope.active(epoch)?;
    scope.active = None;
    Ok(())
}

#[tauri::command]
pub fn read_practice(
    state: State<'_, Workspaces>,
    epoch: u32,
    request: practice::Read,
) -> Result<Value> {
    let mut scope = state.lock()?;
    Ok(scope.practice(epoch)?.read(epoch, request)?)
}

#[tauri::command]
pub fn change_practice(
    state: State<'_, Workspaces>,
    epoch: u32,
    request: practice::Change,
) -> Result<Value> {
    let mut scope = state.lock()?;
    Ok(scope.practice(epoch)?.change(epoch, request)?)
}

async fn pick_import(kind: Option<evidence::Kind>, connections: bool) -> Option<PathBuf> {
    let dialog = rfd::AsyncFileDialog::new();
    let dialog = match kind {
        None if connections => dialog
            .set_title("Choose an authorized Zeek connection log")
            .add_filter("Zeek JSON Lines", &["log", "jsonl", "ndjson"]),
        None => dialog
            .set_title("Choose one sign-in event file")
            .add_filter("JSON Lines", &["jsonl", "ndjson"]),
        Some(evidence::Kind::Report) => dialog
            .set_title("Choose a saved scanner report")
            .add_filter("Text report", &["txt", "log"]),
        Some(evidence::Kind::Policy) => dialog
            .set_title("Choose a saved firewall policy")
            .add_filter("JSON snapshot", &["json"]),
    };
    dialog
        .pick_file()
        .await
        .map(|file| file.path().to_path_buf())
}

#[tauri::command]
pub async fn preview_local_import(
    state: State<'_, Workspaces>,
    epoch: u32,
    kind: Option<evidence::Kind>,
    connections: Option<local_store::flows::Config>,
) -> Result<Option<Value>> {
    if let Some(config) = &connections {
        if kind.is_some() {
            return Err("Choose one type of import.".into());
        }
        config.validate()?;
    }
    state.lock()?.begin_preview(epoch)?;

    let result = if let Some(path) = pick_import(kind, connections.is_some()).await {
        // The picker can outlive its workspace. Recheck before opening the file.
        state.lock()?.ensure_choosing(epoch)?;
        let parsed = tauri::async_runtime::spawn_blocking(move || match kind {
            Some(kind) => local_import::parse_evidence(&path, kind)
                .map(|data| Import::Evidence(Box::new(data))),
            None => match connections {
                Some(config) => local_import::parse_connections(&path)
                    .map(|data| Import::Connections(data, config)),
                None => local_import::parse_selected(&path).map(Import::Events),
            },
        })
        .await;
        match parsed {
            Ok(result) => result.map(Some),
            Err(_) => Err("Could not run the isolated importer.".into()),
        }
    } else {
        Ok(None)
    };

    state.wait()?.finish_preview(epoch, result)
}

#[tauri::command]
pub fn cancel_local_preview(state: State<'_, Workspaces>, epoch: u32) -> Result<()> {
    let mut scope = state.lock()?;
    let (store, preview) = scope.local(epoch)?;
    if matches!(preview, Preview::Choosing) {
        return Err("Close the file picker or wait for the preview first.".into());
    }
    if matches!(
        preview,
        Preview::ReadingCapture(_) | Preview::Capture { .. }
    ) {
        return Err("Close the capture preview first.".into());
    }
    store.cancel_deletion();
    *preview = Preview::Idle;
    Ok(())
}

#[tauri::command]
pub async fn commit_local_import(state: State<'_, Workspaces>, epoch: u32) -> Result<Value> {
    let workspaces = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut scope = workspaces.lock()?;
        let (store, preview) = scope.local(epoch)?;
        let Preview::Ready(parsed) = preview else {
            return Err("Preview a file before importing.".into());
        };
        let summary = match parsed {
            Import::Events(data) => store.commit(data)?,
            Import::Connections(data, config) => store.commit_flows(data, config)?,
            Import::Evidence(data) => store.save_evidence(data)?,
        };
        *preview = Preview::Idle;
        Ok(summary)
    })
    .await
    .map_err(|_| "Could not finish importing that file.".to_owned())?
}

#[tauri::command]
pub fn preview_local_export(
    state: State<'_, Workspaces>,
    epoch: u32,
    id: i64,
    revision: i64,
) -> Result<String> {
    let mut scope = state.lock()?;
    let (store, preview) = scope.local(epoch)?;
    if !matches!(preview, Preview::Idle) {
        return Err("Finish or discard the current preview first.".into());
    }
    let json = store.redacted_export(id, revision)?;
    *preview = Preview::Export {
        id,
        revision,
        json: json.clone(),
    };
    Ok(json)
}

// Publish only a complete private file. The hard link fails if a file or symlink
// already occupies the destination, even if it appeared after the dialog closed.
fn write_export(path: &Path, json: &str) -> Result<()> {
    let error = "Could not save the export. Choose a new filename in a writable local folder.";
    let temporary = path.with_file_name(format!(".security-dashboard-{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|_| error)?;
    let result = file
        .write_all(json.as_bytes())
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::hard_link(&temporary, path));
    let _ = fs::remove_file(&temporary);
    result.map_err(|_| error.to_owned())
}

#[tauri::command]
pub async fn save_local_export(
    state: State<'_, Workspaces>,
    epoch: u32,
    id: i64,
    revision: i64,
) -> Result<bool> {
    let workspaces = state.inner().clone();
    let stale = "Review the current case export before saving.";
    if !matches!(workspaces.lock()?.local(epoch)?.1,
        Preview::Export { id: case_id, revision: rev, .. } if *case_id == id && *rev == revision)
    {
        return Err(stale.into());
    }
    let Some(destination) = rfd::AsyncFileDialog::new()
        .set_title("Save redacted case summary")
        .set_file_name("case-summary.json")
        .add_filter("JSON", &["json"])
        .save_file()
        .await
    else {
        return Ok(false);
    };
    tauri::async_runtime::spawn_blocking(move || {
        let mut scope = workspaces.lock()?;
        let (store, preview) = scope.local(epoch)?;
        let Preview::Export {
            id: case_id,
            revision: rev,
            json,
        } = preview
        else {
            return Err(stale.into());
        };
        if *case_id != id || *rev != revision || *json != store.redacted_export(id, revision)? {
            return Err(stale.into());
        }
        write_export(destination.path(), json)?;
        *preview = Preview::Idle;
        Ok(true)
    })
    .await
    .map_err(|_| "Could not save the case export.".to_owned())?
}

#[tauri::command]
pub async fn journal_action(
    state: State<'_, Workspaces>,
    epoch: u32,
    action: local_store::monitor::Action,
) -> Result<Value> {
    let workspaces = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        // Keep the grant check, bounded read and commit serialized with revocation.
        // Never queue a poll behind another operation or a pending preview.
        let poll = matches!(action, local_store::monitor::Action::Poll { .. });
        let mut scope = if poll {
            match workspaces.0.try_lock() {
                Ok(scope) => scope,
                Err(TryLockError::WouldBlock) => return Ok(Value::Null),
                Err(_) => return Err("Restart the application.".into()),
            }
        } else {
            workspaces.wait()?
        };
        let (store, preview) = scope.local(epoch)?;
        if poll && !matches!(preview, Preview::Idle) {
            return Ok(Value::Null);
        }
        store.journal_action(action)
    })
    .await
    .map_err(|_| "Could not update journal monitoring.".to_owned())?
}

#[tauri::command]
pub fn read_local(
    state: State<'_, Workspaces>,
    epoch: u32,
    request: local_store::Read,
) -> Result<Value> {
    let mut scope = state.lock()?;
    scope.local(epoch)?.0.read(request)
}

#[tauri::command]
pub async fn change_local(
    state: State<'_, Workspaces>,
    epoch: u32,
    request: local_store::Change,
) -> Result<Value> {
    let workspaces = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut scope = workspaces.lock()?;
        let (store, preview) = scope.local(epoch)?;
        if !matches!(preview, Preview::Idle) {
            return Err("Finish or discard the current preview first.".into());
        }
        store.change(request)
    })
    .await
    .map_err(|_| "Could not finish the local workspace change.".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_creates_a_private_file_without_replacing_existing_files() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let folder = std::env::temp_dir().join(format!("case-export-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        let path = folder.join("example.json");
        let alias = folder.join("link.json");
        write_export(&path, "{}").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        symlink(&path, &alias).unwrap();
        assert!(write_export(&alias, "replaced").is_err());
        assert!(write_export(&path, "replaced").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{}");
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 2);
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn discard_before_the_chooser_starts_retires_only_that_request() {
        let folder = std::env::temp_dir().join(format!("preview-early-{}", std::process::id()));
        let mut scope = Scope::default();
        let epoch = scope.set(
            1,
            Active::Local {
                store: Box::new(
                    local_store::Store::open(&folder.join("workspace.sqlite3")).unwrap(),
                ),
                preview: Preview::Idle,
            },
        );
        assert!(scope
            .capture_action(epoch + 1, 7, CaptureAction::Discard)
            .is_err());
        scope
            .capture_action(epoch, 1, CaptureAction::Discard)
            .unwrap();
        assert!(scope.begin_capture(epoch, 1).is_err());
        let next = scope.begin_capture(epoch, 2).unwrap();
        assert!(scope
            .capture_action(epoch, 1, CaptureAction::Discard)
            .is_err());
        assert!(!next.load(Ordering::Acquire));
        assert!(scope.finish_capture(epoch, 2, Ok(None)).unwrap().is_none());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn cancelled_workers_and_stale_dialogs_cannot_repopulate_a_preview() {
        let folder = std::env::temp_dir().join(format!("preview-cancel-{}", std::process::id()));
        let mut scope = Scope::default();
        let epoch = scope.set(
            1,
            Active::Local {
                store: Box::new(
                    local_store::Store::open(&folder.join("workspace.sqlite3")).unwrap(),
                ),
                preview: Preview::Idle,
            },
        );
        let first = scope.begin_capture(epoch, 1).unwrap();
        assert!(scope.begin_capture(epoch, 2).is_err());
        assert!(scope.begin_preview(epoch).is_err());
        assert!(scope
            .capture_action(epoch, 2, CaptureAction::Discard)
            .is_err());
        assert!(!first.load(Ordering::Acquire));
        scope
            .capture_action(epoch, 1, CaptureAction::Discard)
            .unwrap();
        assert!(first.load(Ordering::Acquire));
        assert!(scope.begin_capture(epoch, 1).is_err());
        let next = scope.begin_capture(epoch, 2).unwrap();
        assert!(scope.finish_capture(epoch, 1, Ok(None)).is_err());
        assert!(!next.load(Ordering::Acquire));
        scope.set(2, Active::Practice(practice::Session::new(2).unwrap()));
        assert!(next.load(Ordering::Acquire));
        assert!(scope.finish_capture(epoch, 2, Ok(None)).is_err());
        assert!(scope.begin_capture(2, 3).is_err());
        assert!(serde_json::from_str::<CaptureAction>(
            r#"{"op":"attach","id":1,"revision":1,"conversation":0,"note":"test","bytes":42}"#
        )
        .is_err());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn old_commands_and_preview_results_cannot_cross_workspace_boundaries() {
        let mut scope = Scope::default();
        let first = scope.next_epoch().unwrap();
        scope.set(
            first,
            Active::Practice(practice::Session::new(first).unwrap()),
        );
        assert!(scope.practice(first).is_ok());
        assert!(scope.begin_preview(first).is_err());
        let next = scope.next_epoch().unwrap();
        scope.set(
            next,
            Active::Practice(practice::Session::new(next).unwrap()),
        );
        assert!(scope.practice(first).is_err());
        assert!(scope.finish_preview(first, Ok(None)).is_err());
        scope.active = None;
        assert!(scope.practice(next).is_err());
    }
}
