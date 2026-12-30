fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "reset_practice",
            "read_practice",
            "change_practice",
        ]),
    ))
    .expect("compile desktop resources");
}
