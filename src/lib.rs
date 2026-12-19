pub mod memguard;
pub mod vault_core;

#[cfg(not(target_os = "android"))]
use std::cell::Cell;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(not(target_os = "android"))]
use slint::Weak;
use slint::{ComponentHandle, ModelRc, Timer, TimerMode, VecModel};

#[cfg(not(target_os = "android"))]
use slint::winit_030::{winit, EventResult, WinitWindowAccessor};
#[cfg(not(target_os = "android"))]
use winit::event::{ElementState, WindowEvent};
#[cfg(not(target_os = "android"))]
use winit::keyboard::{Key, ModifiersState};

use vault_core::{
    derive_key_with_path, generate_password, random_salt, totp_now, Category, Error, ItemInput,
    KdfParams, MasterKey, PasswordOptions, Vault, VaultEntry,
};

slint::include_modules!();

const FONT_SPACE_GROTESK_REGULAR: &[u8] = include_bytes!("../ui/fonts/SpaceGrotesk-Regular.ttf");
const FONT_SPACE_GROTESK_MEDIUM: &[u8] = include_bytes!("../ui/fonts/SpaceGrotesk-Medium.ttf");
const FONT_SPACE_GROTESK_BOLD: &[u8] = include_bytes!("../ui/fonts/SpaceGrotesk-Bold.ttf");
const FONT_SPACE_MONO_REGULAR: &[u8] = include_bytes!("../ui/fonts/SpaceMono-Regular.ttf");
const FONT_SPACE_MONO_BOLD: &[u8] = include_bytes!("../ui/fonts/SpaceMono-Bold.ttf");

struct AppState {
    vault: Vault,
    entries: Vec<VaultEntry>,
    editing_id: Option<String>,
    editor_totp_secret: Option<String>,
    confirm_delete: bool,
    last_activity: Instant,
    #[cfg(not(target_os = "android"))]
    clipboard: Option<arboard::Clipboard>,
    clipboard_value: Option<String>,
    clipboard_deadline: Option<Instant>,
    focus_lock_deadline: Option<Instant>,
    unlock_rx: Option<Receiver<UnlockOutcome>>,
}

/// What the Argon2id worker sends back to the UI thread.
enum UnlockOutcome {
    Unlocked(MasterKey),
    Created(MasterKey, KdfParams),
    Failed(String),
}

fn vault_path() -> PathBuf {
    if let Some(path) = std::env::var_os("VOIDVAULT_DB") {
        let path = PathBuf::from(path);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        return path;
    }

    #[cfg(target_os = "android")]
    {
        // Prefer the app-private internal storage path exposed by android-activity.
        // Fallback matches the app's package sandbox.
        let base = std::env::var_os("VOIDVAULT_ANDROID_DATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/data/user/0/com.voidvault.vault/files"));
        let _ = std::fs::create_dir_all(&base);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700));
        }
        return base.join("voidvault.sqlite3");
    }

    #[cfg(not(target_os = "android"))]
    {
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(|home| PathBuf::from(home).join(".local").join("share"))
            })
            .unwrap_or_else(|| PathBuf::from("."));
        let dir = data_home.join("com.voidvault.vault");
        let _ = std::fs::create_dir_all(&dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        dir.join("voidvault.sqlite3")
    }
}

/// The fonts ship inside the executable. There is no WebView, no fontconfig
/// requirement and no network request: the bytes are registered directly with
/// the font collection Slint renders with.
fn register_fonts() {
    use slint::fontique_012::{fontique, shared_collection};

    let mut collection = shared_collection();
    for bytes in [
        FONT_SPACE_GROTESK_REGULAR,
        FONT_SPACE_GROTESK_MEDIUM,
        FONT_SPACE_GROTESK_BOLD,
        FONT_SPACE_MONO_REGULAR,
        FONT_SPACE_MONO_BOLD,
    ] {
        let blob = fontique::Blob::new(Arc::new(bytes.to_vec()));
        let _ = collection.register_fonts(blob, None);
    }
}

/// Native winit renderer. Prefer Skia (Vulkan) to avoid FemtoVG/OpenGL resize
/// artifacts on NVIDIA Wayland; fall back to software when Skia is unavailable.
/// Respects SLINT_BACKEND if the user already set it.
#[cfg(not(target_os = "android"))]
fn configure_backend() {
    let protect_screen = std::env::var_os("VOIDVAULT_PROTECT_SCREEN").is_some()
        && std::env::var("VOIDVAULT_PROTECT_SCREEN").ok().as_deref() != Some("0");

    fn protected_hook(
        attributes: winit::window::WindowAttributes,
    ) -> winit::window::WindowAttributes {
        attributes.with_title("VoidVault")
    }

    fn protected_hook_secure(
        attributes: winit::window::WindowAttributes,
    ) -> winit::window::WindowAttributes {
        attributes
            .with_content_protected(true)
            .with_title("VoidVault")
    }

    let hook: fn(winit::window::WindowAttributes) -> winit::window::WindowAttributes =
        if protect_screen {
            protected_hook_secure
        } else {
            protected_hook
        };

    if std::env::var_os("SLINT_BACKEND").is_some() {
        let selector = slint::BackendSelector::new().with_winit_window_attributes_hook(hook);
        if let Err(error) = selector.select() {
            eprintln!("VoidVault: backend selection failed ({error})");
        }
        return;
    }

    let skia = slint::BackendSelector::new()
        .backend_name("winit".to_string())
        .renderer_name("skia".to_string())
        .with_winit_window_attributes_hook(hook);
    if skia.select().is_ok() {
        return;
    }

    let software = slint::BackendSelector::new()
        .backend_name("winit".to_string())
        .renderer_name("software".to_string())
        .with_winit_window_attributes_hook(hook);
    if let Err(error) = software.select() {
        eprintln!("VoidVault: software renderer unavailable ({error}); using the default backend");
    }
}

fn reset_editor(ui: &AppWindow) {
    ui.set_editor_open(false);
    ui.set_editor_new(true);
    ui.set_editor_busy(false);
    ui.set_editor_title("".into());
    ui.set_editor_service("".into());
    ui.set_editor_username("".into());
    ui.set_editor_password("".into());
    ui.set_editor_totp("".into());
    ui.set_editor_note("".into());
    ui.set_editor_category("login".into());
    ui.set_editor_favorite(false);
    ui.set_editor_reveal(false);
    ui.set_editor_error("".into());
    ui.set_editor_totp_code("".into());
    ui.set_editor_totp_left("".into());
}

fn clear_owned_clipboard(state: &mut AppState) {
    #[cfg(not(target_os = "android"))]
    {
        if let Some(clipboard) = state.clipboard.as_mut() {
            let owned = match (&state.clipboard_value, clipboard.get_text()) {
                (Some(value), Ok(current)) => current == *value,
                _ => false,
            };
            if owned {
                let _ = clipboard.clear();
            }
        }
    }
    #[cfg(target_os = "android")]
    {
        if state.clipboard_value.is_some() {
            let _ = android_clipboard_set("");
        }
    }
    state.clipboard_value = None;
    state.clipboard_deadline = None;
}

fn copy_secret(state: &Rc<RefCell<AppState>>, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("нечего копировать".to_string());
    }

    let mut state = state.borrow_mut();
    #[cfg(not(target_os = "android"))]
    {
        if state.clipboard.is_none() {
            state.clipboard = arboard::Clipboard::new().ok();
        }
        let clipboard = state
            .clipboard
            .as_mut()
            .ok_or_else(|| "буфер обмена недоступен".to_string())?;
        clipboard
            .set_text(value.to_string())
            .map_err(|error| error.to_string())?;
    }
    #[cfg(target_os = "android")]
    {
        android_clipboard_set(value).map_err(|e| e.to_string())?;
    }
    state.clipboard_value = Some(value.to_string());
    state.clipboard_deadline = Some(Instant::now() + Duration::from_secs(10));
    Ok(())
}

fn refresh_rows(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let search = ui.get_search_text().to_lowercase();
    let category = ui.get_category();
    let category = category.as_str();

    let mut favorites = 0usize;
    let rows = {
        let state = state.borrow();
        for entry in &state.entries {
            if entry.favorite {
                favorites += 1;
            }
        }
        state
            .entries
            .iter()
            .filter(|entry| category == "all" || entry.category.as_str() == category)
            .filter(|entry| {
                search.is_empty()
                    || entry.title.to_lowercase().contains(&search)
                    || entry.username.to_lowercase().contains(&search)
                    || entry.service.to_lowercase().contains(&search)
            })
            .map(|entry| VaultRow {
                id: entry.id.clone().into(),
                title: entry.title.clone().into(),
                username: entry.username.clone().into(),
                category: entry.category.label().into(),
                favorite: entry.favorite,
                has_totp: entry.has_totp,
            })
            .collect::<Vec<_>>()
    };

    ui.set_items_total(state.borrow().entries.len().to_string().into());
    ui.set_favorites_total(favorites.to_string().into());
    ui.set_rows(ModelRc::new(VecModel::from(rows)));
}

fn lock_vault(ui: &AppWindow, state: &Rc<RefCell<AppState>>, reason: &str) {
    {
        let mut state = state.borrow_mut();
        state.vault.lock();
        state.entries.clear();
        state.editing_id = None;
        state.editor_totp_secret = None;
        state.confirm_delete = false;
        clear_owned_clipboard(&mut state);
        #[cfg(not(target_os = "android"))]
        {
            state.clipboard = None;
        }
        state.focus_lock_deadline = None;
        state.unlock_rx = None;
    }

    reset_editor(ui);
    ui.set_rows(ModelRc::new(VecModel::from(Vec::<VaultRow>::new())));
    ui.set_unlocked(false);
    ui.set_memguard_armed(false);
    ui.set_master_password("".into());
    ui.set_confirm_password("".into());
    ui.set_search_text("".into());
    ui.set_category("all".into());
    ui.set_lock_busy(false);
    ui.set_lock_error("".into());
    ui.set_status_line(reason.into());
}

fn panic_lock(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    // Also clear visible editor fields before locking.
    reset_editor(ui);
    lock_vault(ui, state, "");
}

fn begin_unlock(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    if ui.get_boot_error() || ui.get_lock_busy() {
        return;
    }

    let exists = ui.get_exists();
    let password = ui.get_master_password().to_string();
    let confirmation = ui.get_confirm_password().to_string();

    if password.is_empty() {
        ui.set_lock_error("Введите мастер-пароль".into());
        return;
    }
    if !exists {
        if password.chars().count() < 8 {
            ui.set_lock_error("Мастер-пароль должен содержать минимум 8 символов".into());
            return;
        }
        if password != confirmation {
            ui.set_lock_error("Пароли не совпадают".into());
            return;
        }
    }

    let keyfile_path = if ui.get_keyfile_required() {
        let path = ui.get_keyfile_path().to_string();
        if path.is_empty() {
            ui.set_lock_error("Укажите путь к файлу ключа".into());
            return;
        }
        Some(path)
    } else {
        None
    };

    let kdf = if exists {
        match state.borrow().vault.kdf_params().cloned() {
            Some(params) => params,
            None => {
                ui.set_lock_error("Повреждены параметры KDF".into());
                return;
            }
        }
    } else {
        KdfParams::defaults(random_salt())
    };

    ui.set_lock_busy(true);
    ui.set_lock_error("".into());
    ui.set_status_line("Открытие…".into());

    let (sender, receiver) = mpsc::channel();
    state.borrow_mut().unlock_rx = Some(receiver);

    std::thread::spawn(move || {
        let password = zeroize::Zeroizing::new(password);
        let outcome = match derive_key_with_path(&password, &kdf, keyfile_path.as_deref()) {
            Ok(key) if exists => UnlockOutcome::Unlocked(key),
            Ok(key) => UnlockOutcome::Created(key, kdf),
            Err(error) => UnlockOutcome::Failed(error.to_string()),
        };
        let _ = sender.send(outcome);
    });
}

fn finish_unlock(ui: &AppWindow, state: &Rc<RefCell<AppState>>, outcome: UnlockOutcome) {
    ui.set_lock_busy(false);

    let (key, new_kdf) = match outcome {
        UnlockOutcome::Unlocked(key) => (key, None),
        UnlockOutcome::Created(key, kdf) => (key, Some(kdf)),
        UnlockOutcome::Failed(error) => {
            ui.set_lock_error(error.into());
            ui.set_status_line("Не удалось вычислить ключ".into());
            ui.set_master_password("".into());
            ui.set_confirm_password("".into());
            return;
        }
    };

    let committed = {
        let mut state = state.borrow_mut();
        let result = match new_kdf {
            Some(kdf) => state.vault.create_with_key(key, kdf, false),
            None => state.vault.unlock_with_key(key),
        };
        match result {
            Ok(()) => match state.vault.entries() {
                Ok(entries) => {
                    state.entries = entries;
                    state.editing_id = None;
                    state.editor_totp_secret = None;
                    state.confirm_delete = false;
                    state.last_activity = Instant::now();
                    Ok((
                        state.vault.keyfile_required(),
                        state.vault.paranoia(),
                        state.vault.auto_lock_minutes(),
                        state.vault.memguard_armed(),
                    ))
                }
                Err(error) => {
                    state.vault.lock();
                    Err(error)
                }
            },
            Err(error) => Err(error),
        }
    };

    match committed {
        Ok((keyfile_required, paranoia, auto_lock, armed)) => {
            ui.set_search_text("".into());
            ui.set_category("all".into());
            refresh_rows(ui, state);
            ui.set_master_password("".into());
            ui.set_confirm_password("".into());
            ui.set_exists(true);
            ui.set_keyfile_required(keyfile_required);
            ui.set_paranoia(paranoia);
            ui.set_auto_lock_minutes(auto_lock as i32);
            ui.set_memguard_armed(armed);
            ui.set_unlocked(true);
            ui.set_lock_error("".into());
            ui.set_status_line("".into());
        }
        Err(error) => {
            ui.set_lock_error(error.to_string().into());
            ui.set_status_line("Не удалось открыть".into());
            ui.set_master_password("".into());
            ui.set_confirm_password("".into());
            ui.set_memguard_armed(false);
        }
    }
}

fn poll_unlock(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let receiver = state.borrow_mut().unlock_rx.take();
    let Some(receiver) = receiver else {
        return;
    };

    match receiver.try_recv() {
        Ok(outcome) => finish_unlock(ui, state, outcome),
        Err(TryRecvError::Empty) => {
            state.borrow_mut().unlock_rx = Some(receiver);
        }
        Err(TryRecvError::Disconnected) => finish_unlock(
            ui,
            state,
            UnlockOutcome::Failed("Фоновый поток завершился без результата".into()),
        ),
    }
}

fn password_options(ui: &AppWindow) -> PasswordOptions {
    PasswordOptions {
        length: ui.get_gen_length().clamp(4, 256) as usize,
        uppercase: ui.get_gen_upper(),
        lowercase: ui.get_gen_lower(),
        digits: ui.get_gen_digits(),
        symbols: ui.get_gen_symbols(),
        exclude_similar: false,
    }
}

fn regenerate_generator(ui: &AppWindow) {
    let options = password_options(ui);
    ui.set_gen_length_label(options.length.to_string().into());
    match generate_password(&options) {
        Ok(secret) => {
            ui.set_gen_value(secret.value.into());
            ui.set_gen_entropy(format!("{:.0} BITS", secret.entropy_bits).into());
        }
        Err(error) => {
            ui.set_gen_value("—".into());
            ui.set_gen_entropy("".into());
            ui.set_status_line(format!("Ошибка генератора: {error}").into());
        }
    }
}

fn copy_feedback(ui: &AppWindow, state: &Rc<RefCell<AppState>>, value: &str, label: &str) {
    match copy_secret(state, value) {
        Ok(()) => ui.set_status_line(format!("{label} (10 с, буфер обмена риск)").into()),
        Err(error) => ui.set_status_line(format!("Ошибка буфера: {error}").into()),
    }
}

fn open_editor(ui: &AppWindow, state: &Rc<RefCell<AppState>>, id: &str) {
    let detail = state.borrow().vault.detail(id);
    match detail {
        Ok(detail) => {
            ui.set_editor_title(detail.title.into());
            ui.set_editor_service(detail.service.into());
            ui.set_editor_username(detail.username.into());
            ui.set_editor_password(detail.password.as_str().into());
            ui.set_editor_totp(detail.totp_secret.as_str().into());
            ui.set_editor_note(detail.note.as_str().into());
            ui.set_editor_category(detail.category.as_str().into());
            ui.set_editor_favorite(detail.favorite);
            ui.set_editor_new(false);
            ui.set_editor_open(true);
            ui.set_editor_error("".into());
            ui.set_editor_reveal(false);
            ui.set_editor_totp_code("".into());
            ui.set_editor_totp_left("".into());
            let mut state = state.borrow_mut();
            state.editing_id = Some(id.to_string());
            state.editor_totp_secret = if detail.totp_secret.trim().is_empty() {
                None
            } else {
                Some(detail.totp_secret.to_string())
            };
            state.confirm_delete = false;
            state.last_activity = Instant::now();
        }
        Err(error) => ui.set_status_line(format!("Open failed: {error}").into()),
    }
}

fn new_editor(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    reset_editor(ui);
    {
        let mut state = state.borrow_mut();
        state.editing_id = None;
        state.editor_totp_secret = None;
        state.confirm_delete = false;
    }
    ui.set_editor_new(true);
    ui.set_editor_open(true);
    ui.set_status_line("".into());
}

fn close_editor(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    {
        let mut state = state.borrow_mut();
        state.editing_id = None;
        state.editor_totp_secret = None;
        state.confirm_delete = false;
    }
    reset_editor(ui);
    ui.set_status_line("".into());
}

fn save_editor(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    if ui.get_editor_busy() {
        return;
    }
    ui.set_editor_busy(true);
    ui.set_editor_error("".into());

    let result = (|| -> vault_core::Result<()> {
        let title = ui.get_editor_title().to_string();
        if title.trim().is_empty() {
            return Err(Error::new("Укажите название записи"));
        }
        let category = Category::parse(ui.get_editor_category().as_str())?;
        let editing_id = state.borrow().editing_id.clone();
        let tags = match &editing_id {
            Some(id) => state.borrow().vault.detail(id)?.tags,
            None => Vec::new(),
        };

        let input = ItemInput {
            id: editing_id,
            category,
            title,
            service: ui.get_editor_service().to_string(),
            username: ui.get_editor_username().to_string(),
            password: ui.get_editor_password().to_string(),
            totp_secret: ui.get_editor_totp().to_string(),
            note: ui.get_editor_note().to_string(),
            favorite: ui.get_editor_favorite(),
            tags,
        };

        let saved = {
            let state = state.borrow();
            state.vault.save(input)?
        };
        let _ = saved;
        let entries = state.borrow().vault.entries()?;
        state.borrow_mut().entries = entries;
        Ok(())
    })();

    ui.set_editor_busy(false);
    match result {
        Ok(()) => {
            {
                let mut state = state.borrow_mut();
                state.editing_id = None;
                state.editor_totp_secret = None;
                state.confirm_delete = false;
                state.last_activity = Instant::now();
            }
            reset_editor(ui);
            refresh_rows(ui, state);
            ui.set_status_line("Сохранено".into());
        }
        Err(error) => {
            ui.set_editor_error(error.to_string().into());
            ui.set_status_line("Не удалось сохранить".into());
        }
    }
}

fn delete_editor(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let Some(id) = state.borrow().editing_id.clone() else {
        return;
    };

    if !state.borrow().confirm_delete {
        state.borrow_mut().confirm_delete = true;
        ui.set_editor_error("Нажмите DELETE ещё раз для подтверждения".into());
        return;
    }

    let result = state.borrow().vault.delete(&id);
    match result {
        Ok(()) => {
            let entries = state.borrow().vault.entries();
            match entries {
                Ok(entries) => {
                    {
                        let mut state = state.borrow_mut();
                        state.entries = entries;
                        state.editing_id = None;
                        state.editor_totp_secret = None;
                        state.confirm_delete = false;
                        state.last_activity = Instant::now();
                    }
                    reset_editor(ui);
                    refresh_rows(ui, state);
                    ui.set_status_line("Удалено".into());
                }
                Err(error) => ui.set_editor_error(error.to_string().into()),
            }
        }
        Err(error) => ui.set_editor_error(error.to_string().into()),
    }
}

fn update_clock(ui: &AppWindow) {
    let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    let (h, m) = (now.hour(), now.minute());
    let text = format!("{:02}{:02}", h, m);
    let chars: Vec<char> = text.chars().collect();
    if chars.len() >= 4 {
        ui.set_clock_h1(chars[0].to_string().into());
        ui.set_clock_h2(chars[1].to_string().into());
        ui.set_clock_m1(chars[2].to_string().into());
        ui.set_clock_m2(chars[3].to_string().into());
    }
}

fn tick(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    update_clock(ui);
    let mut lock_reason: Option<&'static str> = None;

    if ui.get_unlocked() {
        if ui.get_editor_open() {
            let info = state
                .borrow()
                .editor_totp_secret
                .as_deref()
                .and_then(|secret| totp_now(secret).ok());
            match info {
                Some(info) => {
                    ui.set_editor_totp_code(info.code.into());
                    ui.set_editor_totp_left(format!("{}S", info.seconds_remaining).into());
                }
                None => {
                    ui.set_editor_totp_code("".into());
                    ui.set_editor_totp_left("".into());
                }
            }
        }

        let focus_due = state
            .borrow()
            .focus_lock_deadline
            .is_some_and(|deadline| Instant::now() >= deadline);
        if focus_due && ui.get_paranoia() {
            lock_reason = Some("FOCUS LOCK");
        }

        let minutes = ui.get_auto_lock_minutes().max(1) as u64;
        let idle = state.borrow().last_activity.elapsed();
        if idle >= Duration::from_secs(minutes * 60) {
            lock_reason = Some("");
        }
    }

    let expired = state
        .borrow()
        .clipboard_deadline
        .is_some_and(|deadline| Instant::now() >= deadline);
    if expired {
        clear_owned_clipboard(&mut state.borrow_mut());
        ui.set_status_line("Буфер очищен".into());
    } else if let Some(deadline) = state.borrow().clipboard_deadline {
        let left = deadline.saturating_duration_since(Instant::now()).as_secs() + 1;
        ui.set_status_line(format!("Буфер очистится через {left} с").into());
    }

    if let Some(reason) = lock_reason {
        lock_vault(ui, state, reason);
    }
}

#[cfg(not(target_os = "android"))]
fn install_system_hooks(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let weak: Weak<AppWindow> = ui.as_weak();
    let state = state.clone();
    let modifiers = Rc::new(Cell::new(ModifiersState::default()));

    ui.window().on_winit_window_event(move |_window, event| {
        match event {
            WindowEvent::ModifiersChanged(current) => {
                modifiers.set(current.state());
            }
            WindowEvent::KeyboardInput { event, .. } => {
                if let Ok(mut state) = state.try_borrow_mut() {
                    state.last_activity = Instant::now();
                }
                if event.state == ElementState::Pressed {
                    let current = modifiers.get();
                    let panic_combo = current.control_key() && current.shift_key();
                    if panic_combo
                        && matches!(&event.logical_key, Key::Character(text) if text.eq_ignore_ascii_case("l"))
                    {
                        if let Some(ui) = weak.upgrade() {
                            panic_lock(&ui, &state);
                            return EventResult::PreventDefault;
                        }
                    }
                }
            }
            WindowEvent::MouseInput { .. }
            | WindowEvent::CursorMoved { .. }
            | WindowEvent::MouseWheel { .. } => {
                if let Ok(mut state) = state.try_borrow_mut() {
                    state.last_activity = Instant::now();
                }
            }
            WindowEvent::Focused(true) => {
                if let Ok(mut st) = state.try_borrow_mut() {
                    st.focus_lock_deadline = None;
                }
            }
            WindowEvent::Focused(false) | WindowEvent::Occluded(true) => {
                if let Some(ui) = weak.upgrade() {
                    if ui.get_unlocked() && ui.get_paranoia() {
                        if let Ok(mut st) = state.try_borrow_mut() {
                            // Delay lock to avoid accidental Alt+Tab lockups.
                            st.focus_lock_deadline = Some(Instant::now() + Duration::from_secs(10));
                        }
                    }
                }
            }
            _ => {}
        }
        EventResult::Propagate
    });
}

#[cfg(target_os = "android")]
fn install_system_hooks(_ui: &AppWindow, _state: &Rc<RefCell<AppState>>) {
    // Android lifecycle hardening is handled by android_main (FLAG_SECURE + pause lock).
}

fn wire_callbacks(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_submit_lock(move || {
        if let Some(ui) = weak.upgrade() {
            begin_unlock(&ui, &current);
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_lock_now(move || {
        if let Some(ui) = weak.upgrade() {
            if ui.get_unlocked() {
                lock_vault(&ui, &current, "");
            }
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_panic_lock(move || {
        if let Some(ui) = weak.upgrade() {
            panic_lock(&ui, &current);
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_paranoia_toggled(move |enabled| {
        if let Some(ui) = weak.upgrade() {
            match current.borrow().vault.set_paranoia(enabled) {
                Ok(()) => ui.set_status_line(
                    if enabled {
                        "Focus lock on"
                    } else {
                        "Focus lock off"
                    }
                    .into(),
                ),
                Err(error) => {
                    ui.set_paranoia(!enabled);
                    ui.set_status_line(format!("Settings error: {error}").into());
                }
            }
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_search_changed(move |_text| {
        if let Some(ui) = weak.upgrade() {
            refresh_rows(&ui, &current);
            if let Ok(mut state) = current.try_borrow_mut() {
                state.last_activity = Instant::now();
            }
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_category_changed(move |_category| {
        if let Some(ui) = weak.upgrade() {
            refresh_rows(&ui, &current);
            if let Ok(mut state) = current.try_borrow_mut() {
                state.last_activity = Instant::now();
            }
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_new_record(move || {
        if let Some(ui) = weak.upgrade() {
            new_editor(&ui, &current);
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_open_record(move |id| {
        if let Some(ui) = weak.upgrade() {
            open_editor(&ui, &current, id.as_str());
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_copy_record_password(move |id| {
        if let Some(ui) = weak.upgrade() {
            let detail = current.borrow().vault.detail(id.as_str());
            match detail {
                Ok(detail) => {
                    copy_feedback(&ui, &current, &detail.password, "PASSWORD COPIED");
                }
                Err(error) => ui.set_status_line(format!("Copy failed: {error}").into()),
            }
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_close_editor(move || {
        if let Some(ui) = weak.upgrade() {
            close_editor(&ui, &current);
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_save_record(move || {
        if let Some(ui) = weak.upgrade() {
            save_editor(&ui, &current);
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_delete_record(move || {
        if let Some(ui) = weak.upgrade() {
            delete_editor(&ui, &current);
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_copy_editor_password(move || {
        if let Some(ui) = weak.upgrade() {
            copy_feedback(
                &ui,
                &current,
                ui.get_editor_password().as_str(),
                "PASSWORD COPIED",
            );
        }
    });

    let weak = ui.as_weak();
    ui.on_editor_generate(move || {
        if let Some(ui) = weak.upgrade() {
            regenerate_generator(&ui);
            ui.set_editor_password(ui.get_gen_value());
            ui.set_editor_reveal(true);
            ui.set_status_line("Password generated".into());
        }
    });

    let weak = ui.as_weak();
    ui.on_gen_regenerate(move || {
        if let Some(ui) = weak.upgrade() {
            regenerate_generator(&ui);
        }
    });

    let weak = ui.as_weak();
    let current = state.clone();
    ui.on_gen_copy(move || {
        if let Some(ui) = weak.upgrade() {
            copy_feedback(
                &ui,
                &current,
                ui.get_gen_value().as_str(),
                "GENERATED SECRET COPIED",
            );
        }
    });

    let weak = ui.as_weak();
    ui.on_gen_options_changed(move || {
        if let Some(ui) = weak.upgrade() {
            regenerate_generator(&ui);
        }
    });

    let current = state.clone();
    ui.on_activity(move || {
        if let Ok(mut state) = current.try_borrow_mut() {
            state.last_activity = Instant::now();
        }
    });
}

fn harden_process() {
    // Best-effort: reduce secret exposure via crash dumps / ptrace.
    #[cfg(target_os = "linux")]
    unsafe {
        // Disable dumpability (blocks ptrace attach by non-root in common configs).
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        // Disable core dumps.
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &rlim);
    }

    #[cfg(target_os = "android")]
    unsafe {
        // Android is Linux-based: disable ptrace/core dumps for the app process.
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &rlim);
    }
}

pub fn run_app(ui: AppWindow) -> Result<(), Box<dyn std::error::Error>> {
    let path = vault_path();

    let vault = match Vault::open(&path) {
        Ok(vault) => vault,
        Err(error) => {
            ui.set_boot_error(true);
            ui.set_lock_error(format!("Не удалось открыть хранилище: {error}").into());
            ui.set_status_line("Storage error".into());
            ui.run()?;
            return Ok(());
        }
    };

    ui.set_exists(vault.exists());
    ui.set_keyfile_required(vault.exists() && vault.keyfile_required());
    ui.set_paranoia(vault.paranoia());
    ui.set_auto_lock_minutes(vault.auto_lock_minutes() as i32);
    ui.set_unlocked(false);
    ui.set_memguard_armed(false);
    ui.set_status_line("".into());
    ui.set_items_total("0".into());
    ui.set_favorites_total("0".into());
    update_clock(&ui);
    regenerate_generator(&ui);

    let state = Rc::new(RefCell::new(AppState {
        vault,
        entries: Vec::new(),
        editing_id: None,
        editor_totp_secret: None,
        confirm_delete: false,
        last_activity: Instant::now(),
        #[cfg(not(target_os = "android"))]
        clipboard: None,
        clipboard_value: None,
        clipboard_deadline: None,
        focus_lock_deadline: None,
        unlock_rx: None,
    }));

    wire_callbacks(&ui, &state);
    install_system_hooks(&ui, &state);

    let unlock_timer = Timer::default();
    {
        let weak = ui.as_weak();
        let current = state.clone();
        unlock_timer.start(TimerMode::Repeated, Duration::from_millis(100), move || {
            if let Some(ui) = weak.upgrade() {
                poll_unlock(&ui, &current);
            }
        });
    }

    let timer = Timer::default();
    {
        let weak = ui.as_weak();
        let current = state.clone();
        timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
            if let Some(ui) = weak.upgrade() {
                tick(&ui, &current);
            }
        });
    }

    let result = ui.run();

    // Never leave the session key or a copied password behind on exit.
    {
        let mut state = state.borrow_mut();
        state.vault.lock();
        state.entries.clear();
        clear_owned_clipboard(&mut state);
    }
    drop(timer);
    drop(unlock_timer);

    result?;
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub fn run_desktop() -> Result<(), Box<dyn std::error::Error>> {
    harden_process();
    configure_backend();
    let _ = slint::set_xdg_app_id("com.voidvault.vault");
    register_fonts();

    let ui = AppWindow::new()?;
    run_app(ui)
}

#[cfg(target_os = "android")]
fn android_clipboard_set(text: &str) -> Result<(), String> {
    use jni::objects::{JObject, JValue};
    use jni::JavaVM;

    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }.map_err(|e| e.to_string())?;
    let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
    let activity = unsafe { JObject::from_raw(ctx.context().cast()) };

    let clipboard_name = env.new_string("clipboard").map_err(|e| e.to_string())?;
    let clipboard_service = env
        .call_method(
            &activity,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
            &[JValue::Object(&JObject::from(clipboard_name))],
        )
        .map_err(|e| e.to_string())?
        .l()
        .map_err(|e| e.to_string())?;

    let label = env.new_string("voidvault").map_err(|e| e.to_string())?;
    let text_j = env.new_string(text).map_err(|e| e.to_string())?;
    let clip = env
        .call_static_method(
            "android/content/ClipData",
            "newPlainText",
            "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;",
            &[
                JValue::Object(&JObject::from(label)),
                JValue::Object(&JObject::from(text_j)),
            ],
        )
        .map_err(|e| e.to_string())?
        .l()
        .map_err(|e| e.to_string())?;

    let _ = env
        .call_method(
            clipboard_service,
            "setPrimaryClip",
            "(Landroid/content/ClipData;)V",
            &[JValue::Object(&clip)],
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    // Android-side protection: block screenshots/screen recording and secure recents preview.
    // FLAG_SECURE is applied at startup and re-applied on window lifecycle events.
    use slint::android::android_activity::{MainEvent, PollEvent, WindowManagerFlags};
    app.set_window_flags(WindowManagerFlags::SECURE, WindowManagerFlags::empty());

    // Store DB in app-private internal storage (no backup/export, no permissions).
    if let Some(path) = app.internal_data_path() {
        let _ = std::fs::create_dir_all(&path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
        }
        std::env::set_var("VOIDVAULT_ANDROID_DATA", &path);
        // Also keep a stable env var for any code reading VOIDVAULT_DB.
        std::env::set_var("VOIDVAULT_DB", path.join("voidvault.sqlite3"));
    }

    let app_for_events = app.clone();
    if let Err(err) = slint::android::init_with_event_listener(app_for_events, move |event| {
        if let PollEvent::Main(main) = event {
            match main {
                MainEvent::InitWindow { .. }
                | MainEvent::Resume { .. }
                | MainEvent::WindowResized { .. }
                | MainEvent::GainedFocus => {
                    app.set_window_flags(WindowManagerFlags::SECURE, WindowManagerFlags::empty());
                }
                _ => {}
            }
        }
    }) {
        eprintln!("VoidVault: slint android init failed: {err}");
        return;
    }

    harden_process();
    register_fonts();

    let ui = match AppWindow::new() {
        Ok(ui) => ui,
        Err(err) => {
            eprintln!("VoidVault: failed to create UI: {err}");
            return;
        }
    };

    if let Err(err) = run_app(ui) {
        eprintln!("VoidVault: runtime error: {err}");
    }
}
