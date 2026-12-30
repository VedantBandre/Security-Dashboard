mod capture;
mod connections;
mod evidence;
mod journal;
mod local_import;
mod local_store;
mod practice;
mod workspace;

fn main() {
    let mut args = std::env::args_os().skip(1);
    if let (Some(flag), None) = (args.next(), args.next()) {
        let result = match flag.to_str() {
            Some("--local-import-worker") => local_import::run_worker(),
            Some("--capture-worker") => local_import::run_capture_worker(),
            Some("--connection-worker") => local_import::run_connection_worker(),
            Some("--report-worker") => local_import::run_evidence_worker(evidence::Kind::Report),
            Some("--policy-worker") => local_import::run_evidence_worker(evidence::Kind::Policy),
            _ => return run_app(),
        };
        std::process::exit(i32::from(result.is_err()));
    }
    run_app();
}

fn run_app() {
    tauri::Builder::default()
        .manage(workspace::Workspaces::default())
        .invoke_handler(tauri::generate_handler![
            workspace::open_workspace,
            workspace::close_workspace,
            workspace::read_practice,
            workspace::change_practice,
            workspace::preview_capture,
            workspace::capture_action,
            workspace::preview_local_import,
            workspace::cancel_local_preview,
            workspace::commit_local_import,
            workspace::preview_local_export,
            workspace::save_local_export,
            workspace::journal_action,
            workspace::read_local,
            workspace::change_local
        ])
        .run(tauri::generate_context!())
        .expect("start the Security Dashboard window");
}
