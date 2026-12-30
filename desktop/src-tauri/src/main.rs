mod local_import;
mod local_store;
mod practice;
mod workspace;

use std::ffi::OsStr;

fn main() {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(OsStr::new("--local-import-worker")) && args.next().is_none()
    {
        let status = if local_import::run_worker().is_ok() {
            0
        } else {
            1
        };
        std::process::exit(status);
    }

    tauri::Builder::default()
        .manage(workspace::Workspaces::default())
        .invoke_handler(tauri::generate_handler![
            workspace::open_workspace,
            workspace::close_workspace,
            workspace::read_practice,
            workspace::change_practice,
            workspace::preview_local_import,
            workspace::cancel_local_import,
            workspace::commit_local_import,
            workspace::read_local,
            workspace::change_local
        ])
        .run(tauri::generate_context!())
        .expect("start the Security Dashboard window");
}
