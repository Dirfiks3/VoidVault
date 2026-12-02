use crate::{db, error::AppResult};
use rusqlite::Connection;

const META_KEY: &str = "screenShield";

/// Защита включена по умолчанию: отсутствие настройки в старой базе не должно
/// оставлять окно видимым для скриншотов после обновления.
pub fn load_enabled(conn: &Connection) -> AppResult<bool> {
    Ok(match db::get_meta(conn, META_KEY)? {
        Some(value) => value != "0",
        None => true,
    })
}

pub fn persist(conn: &Connection, enabled: bool) -> AppResult<()> {
    db::set_meta(conn, META_KEY, if enabled { "1" } else { "0" })
}

/// Применяет защиту к главному окну. На Windows это WDA_EXCLUDEFROMCAPTURE:
/// обычные скриншоты и запись экрана не захватывают содержимое окна. На Android
/// аналог FLAG_SECURE выставляется в MainActivity. Это защита от случайной
/// утечки, а не от злоумышленника с правами администратора или камеры.
pub fn apply(app: &tauri::AppHandle, enabled: bool) {
    #[cfg(windows)]
    {
        use tauri::Manager;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
        };

        let Some(window) = app.get_webview_window("main") else {
            return;
        };
        match window.hwnd() {
            Ok(hwnd) => {
                let affinity = if enabled {
                    WDA_EXCLUDEFROMCAPTURE
                } else {
                    WDA_NONE
                };
                // Best effort: на старых сборках Windows вызов может быть
                // недоступен, и приложение должно продолжить работу.
                let applied = unsafe { SetWindowDisplayAffinity(hwnd.0, affinity) };
                if applied == 0 {
                    eprintln!("screen shield: SetWindowDisplayAffinity failed");
                }
            }
            Err(error) => eprintln!("screen shield hwnd: {error}"),
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (app, enabled);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use uuid::Uuid;

    #[test]
    fn screen_shield_defaults_on_and_persists() {
        let path =
            std::env::temp_dir().join(format!("voidvault-shield-test-{}.sqlite3", Uuid::new_v4()));
        let conn = db::open(&path).unwrap();
        assert!(load_enabled(&conn).unwrap());
        persist(&conn, false).unwrap();
        assert!(!load_enabled(&conn).unwrap());
        persist(&conn, true).unwrap();
        assert!(load_enabled(&conn).unwrap());
        drop(conn);
        let _ = std::fs::remove_file(path);
    }
}
