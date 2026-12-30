fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "open_workspace",
            "close_workspace",
            "read_practice",
            "change_practice",
            "preview_local_import",
            "cancel_local_import",
            "commit_local_import",
            "read_local",
            "change_local",
        ]),
    ))
    .expect("compile desktop resources");
}
