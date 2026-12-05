mod autolock;
mod backup;
mod commands;
mod crypto;
mod db;
mod error;
mod generator;
mod models;
mod screen_shield;
mod security;
mod state;
mod totp;
mod vault_query;

use state::VaultState;
use std::time::Duration;
use tauri::{Manager, WindowEvent};
use tauri_plugin_clipboard_manager::ClipboardExt;

fn setup(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = app.path().app_data_dir()?;
    let connection = db::open(&data_dir.join("voidvault.sqlite3"))?;
    let state = VaultState::new(connection)?;
    let screen_shield = state.screen_shield_enabled();
    app.manage(state);

    // Окно уже создано к моменту setup; защита применяется до первого кадра
    // с секретами. На не-Windows платформах функция ничего не делает.
    screen_shield::apply(app.handle(), screen_shield);

    // Ключ обнуляется в Rust даже если frontend перестал отвечать.
    autolock::spawn_watcher(app.handle().clone(), Duration::from_secs(1));

    if let Some(window) = app.get_webview_window("main") {
        let handle = app.handle().clone();
        window.on_window_event(move |event| {
            if matches!(event, WindowEvent::CloseRequested { .. } | WindowEvent::Destroyed) {
                if let Some(state) = handle.try_state::<VaultState>() {
                    state.lock();
                }
                let _ = handle.clipboard().clear();
            }
        });
    }

    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(setup)
        .invoke_handler(tauri::generate_handler![
            commands::vault_status,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::set_auto_lock,
            commands::set_clipboard_seconds,
            commands::set_screen_shield,
            commands::touch_vault,
            commands::list_items,
            commands::get_item,
            commands::save_item,
            commands::delete_item,
            commands::toggle_favorite,
            commands::password_strength,
            commands::generate_password,
            commands::generate_passphrase,
            commands::copy_secret,
            commands::clear_clipboard,
            commands::authorize_backup,
            commands::export_backup,
            commands::import_backup,
            commands::export_backup_file,
            commands::import_backup_file,
            commands::otpauth_uri,
            commands::security_audit,
        ])
        .run(tauri::generate_context!())
        .expect("error while running VoidVault");
}
