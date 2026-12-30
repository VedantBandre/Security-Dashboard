use crate::{local_import, local_store, practice};
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use tauri::{Manager, State};

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Default)]
pub struct Workspaces(Arc<Mutex<Scope>>);

#[derive(Default)]
struct Scope {
    epoch: u32,
    active: Option<Active>,
}

enum Active {
    Practice(practice::Session),
    Local {
        store: local_store::Store,
        preview: Preview,
    },
}

enum Preview {
    Idle,
    Choosing,
    Ready(local_import::ParsedImport),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    Practice,
    Local,
}

impl Workspaces {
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
            return Err("Finish or discard the current import preview first.".into());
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
        result: Result<Option<local_import::ParsedImport>>,
    ) -> Result<Option<Value>> {
        self.ensure_choosing(epoch)?;
        let (store, preview) = self.local(epoch)?;
        *preview = Preview::Idle;
        let Some(parsed) = result? else {
            return Ok(None);
        };
        let summary = store.preview(&parsed)?;
        *preview = Preview::Ready(parsed);
        Ok(Some(summary))
    }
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
                store: local_store::Store::open(&folder.join("workspace.sqlite3"))?,
                preview: Preview::Idle,
            }
        }
    };
    Ok(scope.set(epoch, active))
}

#[tauri::command]
pub fn close_workspace(state: State<'_, Workspaces>, epoch: u32) -> Result<()> {
    let mut scope = state.lock()?;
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

async fn pick_import() -> Option<PathBuf> {
    rfd::AsyncFileDialog::new()
        .set_title("Choose one sign-in event file")
        .add_filter("JSON Lines", &["jsonl", "ndjson"])
        .pick_file()
        .await
        .map(|file| file.path().to_path_buf())
}

#[tauri::command]
pub async fn preview_local_import(
    state: State<'_, Workspaces>,
    epoch: u32,
) -> Result<Option<Value>> {
    state.lock()?.begin_preview(epoch)?;

    let result = if let Some(path) = pick_import().await {
        // The picker can outlive its workspace. Recheck before opening the file.
        state.lock()?.ensure_choosing(epoch)?;
        match tauri::async_runtime::spawn_blocking(move || local_import::parse_selected(&path))
            .await
        {
            Ok(result) => result.map(Some),
            Err(_) => Err("Could not run the isolated importer.".into()),
        }
    } else {
        Ok(None)
    };

    state.lock()?.finish_preview(epoch, result)
}

#[tauri::command]
pub fn cancel_local_import(state: State<'_, Workspaces>, epoch: u32) -> Result<()> {
    let mut scope = state.lock()?;
    let (_, preview) = scope.local(epoch)?;
    if matches!(preview, Preview::Choosing) {
        return Err("Close the file picker or wait for the preview first.".into());
    }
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
        let summary = store.commit(parsed)?;
        *preview = Preview::Idle;
        Ok(summary)
    })
    .await
    .map_err(|_| "Could not finish importing that file.".to_owned())?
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
pub fn change_local(
    state: State<'_, Workspaces>,
    epoch: u32,
    request: local_store::Change,
) -> Result<Value> {
    let mut scope = state.lock()?;
    scope.local(epoch)?.0.change(request)
}

#[cfg(test)]
mod tests {
    use super::*;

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
