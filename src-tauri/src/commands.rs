use crate::{
    backup, crypto, db,
    error::{err, AppError, AppResult},
    generator,
    models::{
        Category, ClipboardStatus, GeneratedSecret, ImportMode, ImportResult, ItemFields,
        ItemInput, ItemSummary, KdfParams, PassphraseOptions, PasswordOptions, VaultItem,
        VaultStatus,
    },
    screen_shield, security,
    state::VaultState,
    totp,
    vault_query::{self, SortMode},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Utc;
use std::sync::atomic::Ordering;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_clipboard_manager::ClipboardExt;
use uuid::Uuid;
use zeroize::Zeroizing;

#[tauri::command]
pub fn vault_status(state: State<'_, VaultState>) -> AppResult<VaultStatus> {
    let conn = state.conn.lock().unwrap();
    let exists = db::get_meta(&conn, "kdf")?.is_some();
    let item_count = db::query_items(&conn)?.len();
    drop(conn);
    Ok(VaultStatus {
        exists,
        unlocked: state.is_unlocked(),
        auto_lock_minutes: state.auto_lock_minutes(),
        clipboard_seconds: state.clipboard_seconds(),
        item_count,
        kdf: state.kdf(),
        keyfile_required: state.requires_keyfile(),
        screen_shield: state.screen_shield_enabled(),
    })
}

#[tauri::command]
pub fn create_vault(
    state: State<'_, VaultState>,
    master_password: String,
    keyfile_path: Option<String>,
) -> AppResult<VaultStatus> {
    if master_password.len() < 8 {
        return Err(AppError::new(
            "Мастер-пароль должен содержать минимум 8 символов",
        ));
    }
    if state.has_kdf() {
        return Err(AppError::new("Хранилище уже существует"));
    }

    let kdf = KdfParams::defaults(crypto::random_salt());
    let key = crypto::derive_key_with_path(&master_password, &kdf, keyfile_path.as_deref())?;
    let verifier = crypto::encrypt_field(&key, crypto::AAD_VERIFIER, crypto::VERIFIER_PLAINTEXT)?;
    let keyfile_required = keyfile_path.is_some();

    {
        let conn = state.conn.lock().unwrap();
        let tx = conn.unchecked_transaction().map_err(err)?;
        db::set_meta(&tx, "schemaVersion", db::SCHEMA_VERSION)?;
        db::set_meta(&tx, "kdf", &serde_json::to_string(&kdf).map_err(err)?)?;
        db::set_meta(&tx, "verifier", &verifier)?;
        db::set_meta(&tx, "autoLockMinutes", "5")?;
        db::set_meta(
            &tx,
            "keyfileRequired",
            if keyfile_required { "1" } else { "0" },
        )?;
        db::set_meta(&tx, "screenShield", "1")?;
        tx.commit().map_err(err)?;
    }

    state.set_keyfile_required(keyfile_required);
    state.unlock(key, kdf);
    vault_status(state)
}

#[tauri::command]
pub fn unlock_vault(
    state: State<'_, VaultState>,
    master_password: String,
    keyfile_path: Option<String>,
) -> AppResult<VaultStatus> {
    state.unlock_limiter().ensure_allowed()?;

    let key = match security::derive_and_verify_master_key(
        &state,
        &master_password,
        keyfile_path.as_deref(),
    ) {
        Ok(key) => key,
        Err(error) => {
            state.unlock_limiter().record_failure();
            return Err(error);
        }
    };
    let kdf = state
        .kdf()
        .ok_or_else(|| AppError::new("Хранилище не создано"))?;
    state.unlock_limiter().reset();
    state.unlock(key, kdf);
    vault_status(state)
}

#[tauri::command]
pub fn lock_vault(app: AppHandle, state: State<'_, VaultState>) -> AppResult<VaultStatus> {
    state.lock();
    if let Err(error) = app.clipboard().clear() {
        eprintln!("clipboard clear failed: {error}");
    }
    vault_status(state)
}

#[tauri::command]
pub fn set_auto_lock(state: State<'_, VaultState>, minutes: u64) -> AppResult<VaultStatus> {
    state.set_auto_lock_minutes(minutes)?;
    vault_status(state)
}

#[tauri::command]
pub fn set_clipboard_seconds(state: State<'_, VaultState>, seconds: u64) -> AppResult<VaultStatus> {
    state.set_clipboard_seconds(seconds)?;
    vault_status(state)
}

#[tauri::command]
pub fn set_screen_shield(
    app: AppHandle,
    state: State<'_, VaultState>,
    enabled: bool,
) -> AppResult<VaultStatus> {
    state.ensure_unlocked()?;
    state.set_screen_shield(enabled)?;
    screen_shield::apply(&app, enabled);
    vault_status(state)
}

#[tauri::command]
pub fn touch_vault(state: State<'_, VaultState>) -> AppResult<()> {
    state.ensure_unlocked()?;
    Ok(())
}

fn decrypt_tags(key: &crypto::MasterKey, item_id: &str, blob: &str) -> AppResult<Vec<String>> {
    let aad = crypto::field_aad(item_id, "tags");
    let json = crypto::decrypt_field(key, &aad, blob)?;
    if json.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&json).map_err(err)
}

fn stored_to_summary(key: &crypto::MasterKey, stored: &db::StoredItem) -> AppResult<ItemSummary> {
    let title = crypto::decrypt_field(key, &crypto::field_aad(&stored.id, "title"), &stored.title)?;
    let service = crypto::decrypt_field(
        key,
        &crypto::field_aad(&stored.id, "service"),
        &stored.service,
    )?;
    let username = crypto::decrypt_field(
        key,
        &crypto::field_aad(&stored.id, "username"),
        &stored.username,
    )?;
    let password = crypto::decrypt_field(
        key,
        &crypto::field_aad(&stored.id, "password"),
        &stored.password,
    )?;
    let totp_secret = crypto::decrypt_field(
        key,
        &crypto::field_aad(&stored.id, "totpSecret"),
        &stored.totp_secret,
    )?;
    let tags = decrypt_tags(key, &stored.id, &stored.tags)?;

    let totp = if totp_secret.is_empty() {
        None
    } else {
        totp::generate(&totp_secret).ok()
    };

    Ok(ItemSummary {
        id: stored.id.clone(),
        category: Category::parse(&stored.category)?,
        title,
        service,
        username,
        favorite: stored.favorite,
        tags,
        has_password: !password.is_empty(),
        has_totp: !totp_secret.is_empty(),
        totp,
        created_at: stored.created_at.clone(),
        updated_at: stored.updated_at.clone(),
    })
}

#[tauri::command]
pub fn list_items(
    state: State<'_, VaultState>,
    query: Option<String>,
    category: Option<Category>,
    favorites_only: Option<bool>,
    sort: Option<SortMode>,
) -> AppResult<Vec<ItemSummary>> {
    let key = state.ensure_unlocked()?;
    let conn = state.conn.lock().unwrap();
    let stored_items = db::query_items(&conn)?;
    drop(conn);

    let mut summaries = Vec::with_capacity(stored_items.len());
    for stored in &stored_items {
        summaries.push(stored_to_summary(&key, stored)?);
    }

    let filter = vault_query::ItemFilter::new(query, category, favorites_only);
    Ok(vault_query::apply_filter(
        summaries,
        &filter,
        sort.unwrap_or_default(),
    ))
}

#[tauri::command]
pub fn get_item(state: State<'_, VaultState>, id: String) -> AppResult<VaultItem> {
    let key = state.ensure_unlocked()?;
    let conn = state.conn.lock().unwrap();
    let stored = db::query_item(&conn, &id)?.ok_or_else(|| AppError::new("Запись не найдена"))?;
    drop(conn);

    let title = crypto::decrypt_field(&key, &crypto::field_aad(&id, "title"), &stored.title)?;
    let service = crypto::decrypt_field(&key, &crypto::field_aad(&id, "service"), &stored.service)?;
    let username =
        crypto::decrypt_field(&key, &crypto::field_aad(&id, "username"), &stored.username)?;
    let password =
        crypto::decrypt_field(&key, &crypto::field_aad(&id, "password"), &stored.password)?;
    let totp_secret = crypto::decrypt_field(
        &key,
        &crypto::field_aad(&id, "totpSecret"),
        &stored.totp_secret,
    )?;
    let note = crypto::decrypt_field(&key, &crypto::field_aad(&id, "note"), &stored.note)?;
    let tags = decrypt_tags(&key, &id, &stored.tags)?;

    Ok(VaultItem {
        id: stored.id,
        created_at: stored.created_at,
        updated_at: stored.updated_at,
        fields: ItemFields {
            category: Category::parse(&stored.category)?,
            title,
            service,
            username,
            password,
            totp_secret,
            note,
            favorite: stored.favorite,
            tags,
        },
    })
}

#[tauri::command]
pub fn save_item(state: State<'_, VaultState>, payload: ItemInput) -> AppResult<String> {
    let key = state.ensure_unlocked()?;
    let id = payload
        .id
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let now = Utc::now().to_rfc3339();
    let conn = state.conn.lock().unwrap();
    let previous = db::query_item(&conn, &id)?;
    let created_at = previous
        .as_ref()
        .map(|item| item.created_at.clone())
        .unwrap_or_else(|| now.clone());
    drop(conn);

    let encrypt =
        |name: &str, value: &str| crypto::encrypt_field(&key, &crypto::field_aad(&id, name), value);
    let tags_json = serde_json::to_string(&payload.fields.tags).map_err(err)?;
    let stored = db::StoredItem {
        id: id.clone(),
        category: payload.fields.category.as_str().to_string(),
        title: encrypt("title", &payload.fields.title)?,
        service: encrypt("service", &payload.fields.service)?,
        username: encrypt("username", &payload.fields.username)?,
        password: encrypt("password", &payload.fields.password)?,
        totp_secret: encrypt("totpSecret", &payload.fields.totp_secret)?,
        note: encrypt("note", &payload.fields.note)?,
        favorite: payload.fields.favorite,
        tags: encrypt("tags", &tags_json)?,
        created_at,
        updated_at: now,
    };

    let conn = state.conn.lock().unwrap();
    db::save_item(&conn, &stored)?;
    drop(conn);
    state.touch();
    Ok(id)
}

#[tauri::command]
pub fn delete_item(state: State<'_, VaultState>, id: String) -> AppResult<()> {
    state.ensure_unlocked()?;
    let conn = state.conn.lock().unwrap();
    db::delete_item(&conn, &id)?;
    drop(conn);
    state.touch();
    Ok(())
}

#[tauri::command]
pub fn toggle_favorite(state: State<'_, VaultState>, id: String) -> AppResult<()> {
    state.ensure_unlocked()?;
    let conn = state.conn.lock().unwrap();
    let mut stored =
        db::query_item(&conn, &id)?.ok_or_else(|| AppError::new("Запись не найдена"))?;
    stored.favorite = !stored.favorite;
    stored.updated_at = Utc::now().to_rfc3339();
    db::save_item(&conn, &stored)?;
    drop(conn);
    state.touch();
    Ok(())
}

#[tauri::command]
pub fn password_strength(password: String) -> security::PasswordAssessment {
    security::assess_password(&password)
}

#[tauri::command]
pub fn generate_password(options: PasswordOptions) -> AppResult<GeneratedSecret> {
    generator::generate_password(&options)
}

#[tauri::command]
pub fn generate_passphrase(options: PassphraseOptions) -> AppResult<GeneratedSecret> {
    generator::generate_passphrase(&options)
}

#[tauri::command]
pub fn copy_secret(
    app: AppHandle,
    state: State<'_, VaultState>,
    text: String,
) -> AppResult<ClipboardStatus> {
    state.ensure_unlocked()?;
    let secret = Zeroizing::new(text);
    if secret.is_empty() {
        return Err(AppError::new("Нечего копировать"));
    }
    let seconds = state.clipboard_seconds();
    let token = state.clipboard_token.fetch_add(1, Ordering::SeqCst) + 1;
    app.clipboard()
        .write_secret(&*secret)
        .map_err(|error| AppError::new(format!("Не удалось скопировать: {error}")))?;

    // Держим копию только внутри потока очистки: если за N секунд пользователь
    // скопировал что-то другое, буфер трогать нельзя. Zeroizing снимет копию
    // при завершении потока даже при ошибке чтения буфера.
    let expected = Zeroizing::new(secret.as_bytes().to_vec());
    let app_handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
        let current = app_handle
            .state::<VaultState>()
            .clipboard_token
            .load(Ordering::SeqCst);
        let actual = match app_handle.clipboard().read_text() {
            Ok(value) => Zeroizing::new(value),
            Err(_) => return,
        };
        if !security::should_clear_clipboard(current, token, actual.as_bytes(), &expected) {
            return;
        }
        let _ = app_handle.clipboard().clear();
        let _ = app_handle.emit("clipboard-cleared", ());
    });

    Ok(ClipboardStatus {
        expires_in_seconds: seconds,
    })
}

#[tauri::command]
pub fn clear_clipboard(app: AppHandle, state: State<'_, VaultState>) -> AppResult<()> {
    state.clipboard_token.fetch_add(1, Ordering::SeqCst);
    app.clipboard().clear().map_err(err)?;
    Ok(())
}

#[tauri::command]
pub fn authorize_backup(
    state: State<'_, VaultState>,
    master_password: String,
    keyfile_path: Option<String>,
) -> AppResult<u64> {
    const WINDOW_SECONDS: u64 = 120;

    state.backup_limiter().ensure_allowed()?;
    if let Err(error) =
        security::verify_master_password(&state, &master_password, keyfile_path.as_deref())
    {
        state.backup_limiter().record_failure();
        return Err(error);
    }
    state.backup_limiter().reset();
    state.authorize_backup(WINDOW_SECONDS);
    Ok(WINDOW_SECONDS)
}

#[tauri::command]
pub fn export_backup(state: State<'_, VaultState>) -> AppResult<String> {
    state.ensure_backup_authorized()?;
    backup::export_vault(&state)
}

#[tauri::command]
pub fn import_backup(
    state: State<'_, VaultState>,
    backup_text: String,
    mode: ImportMode,
    backup_password: Option<String>,
    keyfile_path: Option<String>,
) -> AppResult<ImportResult> {
    state.ensure_backup_authorized()?;
    backup::import_vault(
        &state,
        &backup_text,
        mode,
        backup_password,
        keyfile_path.as_deref(),
    )
}

#[tauri::command]
pub fn export_backup_file(state: State<'_, VaultState>, path: String) -> AppResult<()> {
    state.ensure_backup_authorized()?;
    backup::export_to_file(&state, &path)
}

#[tauri::command]
pub fn import_backup_file(
    state: State<'_, VaultState>,
    path: String,
    mode: ImportMode,
    backup_password: Option<String>,
    keyfile_path: Option<String>,
) -> AppResult<ImportResult> {
    state.ensure_backup_authorized()?;
    backup::import_from_file(
        &state,
        &path,
        mode,
        backup_password,
        keyfile_path.as_deref(),
    )
}

#[tauri::command]
pub fn otpauth_uri(state: State<'_, VaultState>, id: String) -> AppResult<String> {
    let key = state.ensure_unlocked()?;
    let conn = state.conn.lock().unwrap();
    let stored = db::query_item(&conn, &id)?.ok_or_else(|| AppError::new("Запись не найдена"))?;
    drop(conn);
    let secret = crypto::decrypt_field(
        &key,
        &crypto::field_aad(&id, "totpSecret"),
        &stored.totp_secret,
    )?;
    let title = crypto::decrypt_field(&key, &crypto::field_aad(&id, "title"), &stored.title)?;
    let encoded_secret = STANDARD.encode(secret.as_bytes());
    let label = urlencode(&format!("VoidVault:{title}"));
    Ok(format!(
        "otpauth://totp/{label}?secret={encoded_secret}&issuer=VoidVault&algorithm=SHA1&digits=6&period=30"
    ))
}

#[tauri::command]
pub fn security_audit(state: State<'_, VaultState>) -> AppResult<crate::models::SecurityAudit> {
    use crate::models::{SecurityAudit, SecurityIssue};
    use std::collections::HashMap;

    let key = state.ensure_unlocked()?;
    let conn = state.conn.lock().unwrap();
    let items = db::query_items(&conn)?;
    drop(conn);

    let now = Utc::now();
    let mut issues: Vec<SecurityIssue> = Vec::new();
    let mut weak_passwords = 0usize;
    let mut short_passwords = 0usize;
    let mut common_passwords = 0usize;
    let mut missing_totp = 0usize;
    let mut old_passwords = 0usize;
    let mut empty_passwords = 0usize;
    let mut seen: HashMap<String, Vec<String>> = HashMap::new();
    let mut total_logins = 0usize;

    for stored in &items {
        let id = &stored.id;
        let title = crypto::decrypt_field(&key, &crypto::field_aad(id, "title"), &stored.title)?;
        let password = crypto::decrypt_field(&key, &crypto::field_aad(id, "password"), &stored.password)?;
        let totp_secret = crypto::decrypt_field(&key, &crypto::field_aad(id, "totpSecret"), &stored.totp_secret)?;
        let category = Category::parse(&stored.category)?;
        let label = if title.trim().is_empty() { "Без названия".to_string() } else { title.clone() };

        if category == Category::Login {
            total_logins += 1;
            if totp_secret.trim().is_empty() {
                missing_totp += 1;
                issues.push(SecurityIssue {
                    id: id.clone(),
                    title: label.clone(),
                    kind: "missing_totp".to_string(),
                    severity: "medium".to_string(),
                    detail: "Для логина не настроен 2FA-код".to_string(),
                });
            }
        }

        if password.is_empty() {
            if matches!(category, Category::Login | Category::ApiKey | Category::Ssh) {
                empty_passwords += 1;
                issues.push(SecurityIssue {
                    id: id.clone(),
                    title: label.clone(),
                    kind: "empty_password".to_string(),
                    severity: "high".to_string(),
                    detail: "Пустой пароль/секрет".to_string(),
                });
            }
        } else {
            let chars = password.chars().count();
            let assessment = security::assess_password(&password);
            if chars < 12 {
                short_passwords += 1;
                issues.push(SecurityIssue {
                    id: id.clone(),
                    title: label.clone(),
                    kind: "short".to_string(),
                    severity: "medium".to_string(),
                    detail: format!("Слишком короткий пароль ({chars} симв.)"),
                });
            }
            if security::is_common_password(&password) {
                common_passwords += 1;
                issues.push(SecurityIssue {
                    id: id.clone(),
                    title: label.clone(),
                    kind: "common".to_string(),
                    severity: "high".to_string(),
                    detail: "Пароль найден в списке распространённых".to_string(),
                });
            } else if assessment.score <= 1 {
                weak_passwords += 1;
                issues.push(SecurityIssue {
                    id: id.clone(),
                    title: label.clone(),
                    kind: "weak".to_string(),
                    severity: "high".to_string(),
                    detail: format!("Слабый пароль ({} / {} бит)", assessment.label, assessment.entropy_bits.round() as i64),
                });
            }
            seen.entry(password.clone()).or_default().push(label.clone());
        }

        if let Ok(updated) = chrono::DateTime::parse_from_rfc3339(&stored.updated_at) {
            let age_days = (now - updated.with_timezone(&Utc)).num_days();
            if age_days > 180 && !password.is_empty() {
                old_passwords += 1;
                issues.push(SecurityIssue {
                    id: id.clone(),
                    title: label.clone(),
                    kind: "old".to_string(),
                    severity: "low".to_string(),
                    detail: format!("Пароль не менялся {age_days} дн."),
                });
            }
        }
    }

    let mut reused_passwords = 0usize;
    for (pw, labels) in &seen {
        if labels.len() > 1 {
            reused_passwords += labels.len();
            let shown: Vec<String> = labels.iter().take(3).cloned().collect();
            let more = if labels.len() > 3 { format!(" и ещё {}", labels.len() - 3) } else { String::new() };
            // mask pw in detail not needed; we don't show it
            let _ = pw;
            issues.push(SecurityIssue {
                id: String::new(),
                title: shown.join(", "),
                kind: "reused".to_string(),
                severity: "high".to_string(),
                detail: format!("Один пароль используется в {} записях{more}", labels.len()),
            });
        }
    }

    // score: start at 100, subtract penalties
    let mut score: i32 = 100;
    score -= (weak_passwords as i32) * 10;
    score -= (common_passwords as i32) * 15;
    score -= (reused_passwords as i32) * 8;
    score -= (short_passwords as i32) * 5;
    score -= (empty_passwords as i32) * 12;
    score -= (old_passwords as i32) * 2;
    score -= (missing_totp as i32) * 2;
    let score = score.clamp(0, 100) as u8;

    // Sort issues by severity
    issues.sort_by(|a, b| {
        let rank = |s: &str| match s { "high" => 0, "medium" => 1, _ => 2 };
        rank(&a.severity).cmp(&rank(&b.severity))
    });
    issues.truncate(60);

    let _ = total_logins;
    Ok(SecurityAudit {
        score,
        total_items: items.len(),
        weak_passwords,
        reused_passwords,
        short_passwords,
        common_passwords,
        missing_totp,
        old_passwords,
        empty_passwords,
        issues,
    })
}


fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}
