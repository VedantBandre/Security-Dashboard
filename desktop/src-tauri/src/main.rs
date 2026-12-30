mod practice;

fn main() {
    tauri::Builder::default()
        .manage(practice::Session::default())
        .invoke_handler(tauri::generate_handler![
            practice::reset_practice,
            practice::read_practice,
            practice::change_practice
        ])
        .run(tauri::generate_context!())
        .expect("start the E Corp practice window");
}
