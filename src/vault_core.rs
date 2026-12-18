//! VoidVault core: storage, cryptography, generator and TOTP.
//!
//! This is a faithful port of the original backend. The on-disk format is
//! unchanged (same SQLite schema, same meta keys, same AES-256-GCM blobs and
//! AAD strings), so an existing vault opens without migration.

use crate::memguard::{constant_time_eq, secure_copy, SecureBuf};
use aes_gcm::{
    aead::{Aead, AeadInPlace, Payload},
    Aes256Gcm, KeyInit, Nonce, Tag,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::rngs::OsRng;
use rand::TryRngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const KEY_BYTES: usize = 32;
pub const KEYFILE_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 12;
pub const GCM_TAG_BYTES: usize = 16;
pub const SCHEMA_VERSION: &str = "1";
pub const VERIFIER_PLAINTEXT: &str = "VOIDVAULT-OK";
pub const AAD_VERIFIER: &str = "voidvault/verifier/v1";
pub const AAD_ITEMS_INTEGRITY: &str = "voidvault/items-integrity/v1";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Error(String);

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn err(error: impl fmt::Display) -> Error {
    Error::new(error.to_string())
}

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfParams {
    pub algorithm: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub hash_len: usize,
    pub salt: String,
}

impl KdfParams {
    pub fn defaults(salt: String) -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
            hash_len: KEY_BYTES,
            salt,
        }
    }

    /// Parameters come from a file an attacker may control; enforce bounds so
    /// a tampered vault cannot turn unlock into a memory or CPU bomb.
    pub fn validate(&self) -> Result<()> {
        if self.algorithm != "argon2id" {
            return Err(Error::new("Неподдерживаемый алгоритм KDF"));
        }
        if !(1024..=262_144).contains(&self.memory_kib) {
            return Err(Error::new("Недопустимый объём памяти KDF"));
        }
        if !(1..=10).contains(&self.iterations) {
            return Err(Error::new("Недопустимое число итераций KDF"));
        }
        if !(1..=8).contains(&self.parallelism) {
            return Err(Error::new("Недопустимая параллельность KDF"));
        }
        if self.hash_len != KEY_BYTES {
            return Err(Error::new("Недопустимая длина ключа KDF"));
        }
        let salt = STANDARD.decode(&self.salt).map_err(err)?;
        if salt.len() != 16 {
            return Err(Error::new("Недопустимая длина соли KDF"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Category {
    #[default]
    Login,
    Card,
    Note,
    ApiKey,
    Ssh,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Card => "card",
            Self::Note => "note",
            Self::ApiKey => "apiKey",
            Self::Ssh => "ssh",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "LOGIN",
            Self::Card => "CARD",
            Self::Note => "NOTE",
            Self::ApiKey => "API KEY",
            Self::Ssh => "SSH",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "login" => Ok(Self::Login),
            "card" => Ok(Self::Card),
            "note" => Ok(Self::Note),
            "apiKey" => Ok(Self::ApiKey),
            "ssh" => Ok(Self::Ssh),
            other => Err(Error::new(format!("Неизвестная категория: {other}"))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ItemInput {
    pub id: Option<String>,
    pub category: Category,
    pub title: String,
    pub service: String,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
    pub note: String,
    pub favorite: bool,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VaultEntry {
    pub id: String,
    pub category: Category,
    pub title: String,
    pub service: String,
    pub username: String,
    pub favorite: bool,
    pub has_totp: bool,
}

#[derive(Debug, Clone)]
pub struct ItemDetail {
    #[allow(dead_code)]
    pub id: String,
    pub category: Category,
    pub title: String,
    pub service: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub totp_secret: Zeroizing<String>,
    pub note: Zeroizing<String>,
    pub favorite: bool,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedSecret {
    pub value: String,
    pub entropy_bits: f64,
}

#[derive(Debug, Clone)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_similar: bool,
}

#[derive(Debug, Clone)]
pub struct TotpInfo {
    pub code: String,
    pub seconds_remaining: u64,
}

// ---------------------------------------------------------------------------
// Master key and crypto
// ---------------------------------------------------------------------------

pub struct MasterKey {
    bytes: SecureBuf,
}

impl MasterKey {
    #[cfg(test)]
    fn from_bytes(bytes: &[u8]) -> Self {
        let mut buffer = SecureBuf::zeroed(KEY_BYTES);
        let copy = if bytes.len() >= KEY_BYTES {
            &bytes[..KEY_BYTES]
        } else {
            bytes
        };
        buffer.as_mut_slice()[..copy.len()].copy_from_slice(copy);
        Self { bytes: buffer }
    }

    fn expose(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// True when `mlock`/`VirtualLock` succeeded for the key buffer.
    pub fn is_locked(&self) -> bool {
        self.bytes.is_locked()
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("locked", &self.bytes.is_locked())
            .finish_non_exhaustive()
    }
}

pub fn random_salt() -> String {
    let mut bytes = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .expect("OS CSPRNG unavailable");
    STANDARD.encode(bytes)
}

pub fn field_aad(item_id: &str, field: &str) -> String {
    format!("voidvault/field/v1/{item_id}/{field}")
}

pub fn hash_keyfile(path: &str) -> Result<Zeroizing<Vec<u8>>> {
    let file = File::open(path).map_err(err)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = Zeroizing::new(vec![0u8; 8 * 1024]);
    let mut total = 0usize;
    loop {
        let read = reader.read(&mut buffer[..]).map_err(err)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read;
    }
    if total == 0 {
        return Err(Error::new("Файл ключа пуст"));
    }
    Ok(Zeroizing::new(hasher.finalize().to_vec()))
}

pub fn derive_key(password: &str, kdf: &KdfParams, keyfile: Option<&[u8]>) -> Result<MasterKey> {
    kdf.validate()?;
    let salt = STANDARD.decode(&kdf.salt).map_err(err)?;
    let params = Params::new(
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
        Some(kdf.hash_len),
    )
    .map_err(err)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    if let Some(digest) = keyfile {
        if digest.len() != KEYFILE_BYTES {
            return Err(Error::new("Некорректный хэш файла ключа"));
        }
    }
    let password_bytes = password.as_bytes();
    let material_len = password_bytes.len() + keyfile.map_or(0, <[u8]>::len);
    let mut material = SecureBuf::zeroed(material_len);
    if !secure_copy(
        &mut material.as_mut_slice()[..password_bytes.len()],
        password_bytes,
    ) {
        return Err(Error::new(
            "Не удалось скопировать пароль в защищённый буфер",
        ));
    }
    if let Some(digest) = keyfile {
        if !secure_copy(&mut material.as_mut_slice()[password_bytes.len()..], digest) {
            return Err(Error::new("Не удалось скопировать хэш файла ключа"));
        }
    }

    let mut key = SecureBuf::zeroed(KEY_BYTES);
    argon2
        .hash_password_into(material.as_slice(), &salt, key.as_mut_slice())
        .map_err(err)?;
    Ok(MasterKey { bytes: key })
}

pub fn derive_key_with_path(
    password: &str,
    kdf: &KdfParams,
    keyfile_path: Option<&str>,
) -> Result<MasterKey> {
    let keyfile = keyfile_path.map(hash_keyfile).transpose()?;
    derive_key(
        password,
        kdf,
        keyfile.as_ref().map(|digest| digest.as_slice()),
    )
}

fn cipher(key: &MasterKey) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key.expose()).map_err(err)
}

pub fn encrypt_field(key: &MasterKey, aad: &str, value: &str) -> Result<String> {
    let mut nonce = [0u8; NONCE_BYTES];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| Error::new("OS CSPRNG unavailable"))?;
    let ciphertext = cipher(key)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: value.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(err)?;
    let mut blob = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(STANDARD.encode(blob))
}

pub fn decrypt_field(key: &MasterKey, aad: &str, blob: &str) -> Result<Zeroizing<String>> {
    if blob.is_empty() {
        return Ok(Zeroizing::new(String::new()));
    }
    let raw = Zeroizing::new(STANDARD.decode(blob).map_err(err)?);
    if raw.len() < NONCE_BYTES + GCM_TAG_BYTES {
        return Err(Error::new("Повреждённые зашифрованные данные"));
    }
    let (nonce, ciphertext_and_tag) = raw.split_at(NONCE_BYTES);
    let tag_offset = ciphertext_and_tag.len() - GCM_TAG_BYTES;
    let (ciphertext, tag) = ciphertext_and_tag.split_at(tag_offset);

    let mut plaintext = SecureBuf::new(ciphertext.to_vec());
    cipher(key)?
        .decrypt_in_place_detached(
            Nonce::from_slice(nonce),
            aad.as_bytes(),
            plaintext.as_mut_slice(),
            Tag::from_slice(tag),
        )
        .map_err(|_| Error::new("Не удалось расшифровать данные"))?;
    let text = String::from_utf8(plaintext.as_slice().to_vec()).map_err(err)?;
    Ok(Zeroizing::new(text))
}

pub fn canonical_items_manifest(ids: &[String]) -> String {
    let mut sorted = ids.to_vec();
    sorted.sort();
    let mut out = String::from("v1\n");
    out.push_str(&sorted.len().to_string());
    for id in &sorted {
        out.push('\n');
        out.push_str(id);
    }
    out
}

pub fn seal_items_integrity(key: &MasterKey, ids: &[String]) -> Result<String> {
    encrypt_field(key, AAD_ITEMS_INTEGRITY, &canonical_items_manifest(ids))
}

pub fn verify_items_integrity(key: &MasterKey, sealed: &str, ids: &[String]) -> Result<()> {
    let expected = canonical_items_manifest(ids);
    let actual = decrypt_field(key, AAD_ITEMS_INTEGRITY, sealed)?;
    if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        return Err(Error::new(
            "Нарушена целостность списка записей (обнаружено изменение вне приложения)",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SQLite storage (schema kept compatible with existing vault databases)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct StoredItem {
    pub id: String,
    pub category: String,
    pub title: String,
    pub service: String,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
    pub note: String,
    pub favorite: bool,
    pub tags: String,
    pub created_at: String,
    pub updated_at: String,
}

fn harden_storage_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        // WAL/SHM are created by SQLite next to the main DB file.
        let wal = path.with_extension("sqlite3-wal");
        let shm = path.with_extension("sqlite3-shm");
        if wal.exists() {
            let _ = std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o600));
        }
        if shm.exists() {
            let _ = std::fs::set_permissions(&shm, std::fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn open_db(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let conn = Connection::open(path).map_err(err)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA foreign_keys=ON;
         PRAGMA synchronous=FULL;
         PRAGMA secure_delete=ON;
         PRAGMA trusted_schema=OFF;
         PRAGMA cell_size_check=ON;
         PRAGMA temp_store=MEMORY;
         CREATE TABLE IF NOT EXISTS meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS items (
             id TEXT PRIMARY KEY,
             category TEXT NOT NULL,
             title TEXT NOT NULL,
             service TEXT NOT NULL DEFAULT '',
             username TEXT NOT NULL DEFAULT '',
             password TEXT NOT NULL DEFAULT '',
             totp_secret TEXT NOT NULL DEFAULT '',
             note TEXT NOT NULL DEFAULT '',
             favorite INTEGER NOT NULL DEFAULT 0,
             tags TEXT NOT NULL DEFAULT '',
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_items_favorite_updated
             ON items(favorite DESC, updated_at DESC);",
    )
    .map_err(err)?;
    harden_storage_permissions(path);
    Ok(conn)
}

fn get_meta(conn: &Connection, key: &str) -> Result<Option<String>> {
    conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
        row.get(0)
    })
    .optional()
    .map_err(err)
}

fn set_meta(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map_err(err)?;
    Ok(())
}

fn query_items(conn: &Connection) -> Result<Vec<StoredItem>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, category, title, service, username, password, totp_secret,
                    note, favorite, tags, created_at, updated_at
             FROM items
             ORDER BY favorite DESC, updated_at DESC",
        )
        .map_err(err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(StoredItem {
                id: row.get(0)?,
                category: row.get(1)?,
                title: row.get(2)?,
                service: row.get(3)?,
                username: row.get(4)?,
                password: row.get(5)?,
                totp_secret: row.get(6)?,
                note: row.get(7)?,
                favorite: row.get::<_, i64>(8)? != 0,
                tags: row.get(9)?,
                created_at: row.get(10)?,
                updated_at: row.get(11)?,
            })
        })
        .map_err(err)?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row.map_err(err)?);
    }
    Ok(items)
}

fn query_item(conn: &Connection, id: &str) -> Result<Option<StoredItem>> {
    conn.query_row(
        "SELECT id, category, title, service, username, password, totp_secret,
                note, favorite, tags, created_at, updated_at
         FROM items WHERE id = ?1",
        [id],
        |row| {
            Ok(StoredItem {
                id: row.get(0)?,
                category: row.get(1)?,
                title: row.get(2)?,
                service: row.get(3)?,
                username: row.get(4)?,
                password: row.get(5)?,
                totp_secret: row.get(6)?,
                note: row.get(7)?,
                favorite: row.get::<_, i64>(8)? != 0,
                tags: row.get(9)?,
                created_at: row.get(10)?,
                updated_at: row.get(11)?,
            })
        },
    )
    .optional()
    .map_err(err)
}

fn save_stored(conn: &Connection, item: &StoredItem) -> Result<()> {
    conn.execute(
        "INSERT INTO items(
            id, category, title, service, username, password, totp_secret,
            note, favorite, tags, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(id) DO UPDATE SET
            category = excluded.category,
            title = excluded.title,
            service = excluded.service,
            username = excluded.username,
            password = excluded.password,
            totp_secret = excluded.totp_secret,
            note = excluded.note,
            favorite = excluded.favorite,
            tags = excluded.tags,
            updated_at = excluded.updated_at",
        params![
            item.id,
            item.category,
            item.title,
            item.service,
            item.username,
            item.password,
            item.totp_secret,
            item.note,
            item.favorite as i64,
            item.tags,
            item.created_at,
            item.updated_at,
        ],
    )
    .map_err(err)?;
    Ok(())
}

fn delete_stored(conn: &Connection, id: &str) -> Result<()> {
    conn.execute("DELETE FROM items WHERE id = ?1", [id])
        .map_err(err)?;
    Ok(())
}

fn list_ids(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT id FROM items ORDER BY id ASC")
        .map_err(err)?;
    let rows = stmt.query_map([], |row| row.get(0)).map_err(err)?;
    let mut ids = Vec::new();
    for row in rows {
        ids.push(row.map_err(err)?);
    }
    Ok(ids)
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------

pub struct Vault {
    conn: Connection,
    key: Option<MasterKey>,
    kdf: Option<KdfParams>,
    lock_after: u64,
}

impl Vault {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = open_db(path)?;
        if let Some(version) = get_meta(&conn, "schemaVersion")? {
            if version != SCHEMA_VERSION {
                return Err(Error::new(format!(
                    "Неподдерживаемая версия схемы: {version}"
                )));
            }
        }
        let kdf = match get_meta(&conn, "kdf")? {
            Some(raw) => Some(serde_json::from_str::<KdfParams>(&raw).map_err(err)?),
            None => None,
        };
        let lock_after = get_meta(&conn, "autoLockMinutes")?
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|minutes| (1..=120).contains(minutes))
            .unwrap_or(5);
        Ok(Self {
            conn,
            key: None,
            kdf,
            lock_after,
        })
    }

    pub fn exists(&self) -> bool {
        self.kdf.is_some()
    }

    pub fn memguard_armed(&self) -> bool {
        self.key.as_ref().is_some_and(MasterKey::is_locked)
    }

    pub fn keyfile_required(&self) -> bool {
        get_meta(&self.conn, "keyfileRequired")
            .ok()
            .flatten()
            .as_deref()
            == Some("1")
    }

    pub fn auto_lock_minutes(&self) -> u64 {
        self.lock_after
    }

    /// Paranoia is on unless explicitly disabled. Focus loss/minimisation then
    /// locks the vault immediately.
    pub fn paranoia(&self) -> bool {
        get_meta(&self.conn, "paranoia").ok().flatten().as_deref() != Some("0")
    }

    pub fn set_paranoia(&self, enabled: bool) -> Result<()> {
        set_meta(&self.conn, "paranoia", if enabled { "1" } else { "0" })
    }

    pub fn kdf_params(&self) -> Option<&KdfParams> {
        self.kdf.as_ref()
    }

    /// Commit a freshly created vault after Argon2id ran on a worker thread.
    pub fn create_with_key(
        &mut self,
        key: MasterKey,
        kdf: KdfParams,
        keyfile_required: bool,
    ) -> Result<()> {
        if self.exists() {
            return Err(Error::new("Хранилище уже существует"));
        }
        let verifier = encrypt_field(&key, AAD_VERIFIER, VERIFIER_PLAINTEXT)?;

        let tx = self.conn.unchecked_transaction().map_err(err)?;
        set_meta(&tx, "schemaVersion", SCHEMA_VERSION)?;
        set_meta(&tx, "kdf", &serde_json::to_string(&kdf).map_err(err)?)?;
        set_meta(&tx, "verifier", &verifier)?;
        set_meta(&tx, "autoLockMinutes", "5")?;
        set_meta(
            &tx,
            "keyfileRequired",
            if keyfile_required { "1" } else { "0" },
        )?;
        set_meta(&tx, "screenShield", "1")?;
        set_meta(&tx, "paranoia", "1")?;
        let sealed = seal_items_integrity(&key, &[])?;
        set_meta(&tx, "itemsIntegrity", &sealed)?;
        tx.commit().map_err(err)?;

        self.lock_after = 5;
        self.kdf = Some(kdf);
        self.key = Some(key);
        Ok(())
    }

    /// Commit an unlocked key after Argon2id ran on a worker thread.
    pub fn unlock_with_key(&mut self, key: MasterKey) -> Result<()> {
        self.verify_verifier(&key)?;
        self.verify_integrity(&key)?;
        self.key = Some(key);
        Ok(())
    }

    fn verify_verifier(&self, key: &MasterKey) -> Result<()> {
        let verifier = get_meta(&self.conn, "verifier")?
            .ok_or_else(|| Error::new("В хранилище отсутствует верификатор"))?;
        let actual = decrypt_field(key, AAD_VERIFIER, &verifier)?;
        if !constant_time_eq(actual.as_bytes(), VERIFIER_PLAINTEXT.as_bytes()) {
            return Err(Error::new("Неверный мастер-пароль или файл ключа"));
        }
        Ok(())
    }

    fn verify_integrity(&self, key: &MasterKey) -> Result<()> {
        let ids = list_ids(&self.conn)?;
        match get_meta(&self.conn, "itemsIntegrity")? {
            Some(sealed) => verify_items_integrity(key, &sealed, &ids),
            None => {
                // Migration: seal the current state once for older vaults.
                let sealed = seal_items_integrity(key, &ids)?;
                set_meta(&self.conn, "itemsIntegrity", &sealed)
            }
        }
    }

    pub fn lock(&mut self) {
        // Dropping the key wipes and unlocks the SecureBuf.
        self.key = None;
    }

    fn key(&self) -> Result<&MasterKey> {
        self.key
            .as_ref()
            .ok_or_else(|| Error::new("Хранилище заблокировано"))
    }

    fn unseal_tags(&self, key: &MasterKey, id: &str, blob: &str) -> Result<Vec<String>> {
        let plain = decrypt_field(key, &field_aad(id, "tags"), blob)?;
        if plain.is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&plain).map_err(err)
    }

    pub fn entries(&self) -> Result<Vec<VaultEntry>> {
        let key = self.key()?;
        let stored = query_items(&self.conn)?;
        let mut entries = Vec::with_capacity(stored.len());
        for item in stored {
            let title = decrypt_field(key, &field_aad(&item.id, "title"), &item.title)?;
            let service = decrypt_field(key, &field_aad(&item.id, "service"), &item.service)?;
            let username = decrypt_field(key, &field_aad(&item.id, "username"), &item.username)?;
            let totp_secret =
                decrypt_field(key, &field_aad(&item.id, "totpSecret"), &item.totp_secret)?;
            entries.push(VaultEntry {
                id: item.id.clone(),
                category: Category::parse(&item.category)?,
                title: title.to_string(),
                service: service.to_string(),
                username: username.to_string(),
                favorite: item.favorite,
                has_totp: !totp_secret.is_empty(),
            });
        }
        Ok(entries)
    }

    pub fn detail(&self, id: &str) -> Result<ItemDetail> {
        let key = self.key()?;
        let item = query_item(&self.conn, id)?.ok_or_else(|| Error::new("Запись не найдена"))?;
        let read = |field: &str, blob: &str| decrypt_field(key, &field_aad(id, field), blob);
        Ok(ItemDetail {
            id: item.id.clone(),
            category: Category::parse(&item.category)?,
            title: read("title", &item.title)?.to_string(),
            service: read("service", &item.service)?.to_string(),
            username: read("username", &item.username)?.to_string(),
            password: read("password", &item.password)?,
            totp_secret: read("totpSecret", &item.totp_secret)?,
            note: read("note", &item.note)?,
            favorite: item.favorite,
            tags: self.unseal_tags(key, id, &item.tags)?,
        })
    }

    pub fn save(&self, input: ItemInput) -> Result<String> {
        let key = self.key()?;
        self.verify_integrity(key)?;

        let id = input
            .id
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let now = now_rfc3339();
        let previous = query_item(&self.conn, &id)?;
        let created_at = previous
            .as_ref()
            .map(|item| item.created_at.clone())
            .unwrap_or_else(|| now.clone());

        let encrypt = |field: &str, value: &str| encrypt_field(key, &field_aad(&id, field), value);
        let tags_json = serde_json::to_string(&input.tags).map_err(err)?;
        let stored = StoredItem {
            id: id.clone(),
            category: input.category.as_str().to_string(),
            title: encrypt("title", &input.title)?,
            service: encrypt("service", &input.service)?,
            username: encrypt("username", &input.username)?,
            password: encrypt("password", &input.password)?,
            totp_secret: encrypt("totpSecret", &input.totp_secret)?,
            note: encrypt("note", &input.note)?,
            favorite: input.favorite,
            tags: encrypt("tags", &tags_json)?,
            created_at,
            updated_at: now,
        };

        let tx = self.conn.unchecked_transaction().map_err(err)?;
        save_stored(&tx, &stored)?;
        let ids = list_ids(&tx)?;
        set_meta(&tx, "itemsIntegrity", &seal_items_integrity(key, &ids)?)?;
        tx.commit().map_err(err)?;
        Ok(id)
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        let key = self.key()?;
        self.verify_integrity(key)?;
        let tx = self.conn.unchecked_transaction().map_err(err)?;
        delete_stored(&tx, id)?;
        let ids = list_ids(&tx)?;
        set_meta(&tx, "itemsIntegrity", &seal_items_integrity(key, &ids)?)?;
        tx.commit().map_err(err)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Password generator (ported unchanged)
// ---------------------------------------------------------------------------

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/";
const SIMILAR: &[char] = &['0', 'O', '1', 'l', 'I', '|', 'i'];
pub fn generate_password(options: &PasswordOptions) -> Result<GeneratedSecret> {
    if !(4..=256).contains(&options.length) {
        return Err(Error::new("Длина пароля должна быть от 4 до 256"));
    }
    let filtered = |pool: &str| -> Vec<char> {
        pool.chars()
            .filter(|c| !options.exclude_similar || !SIMILAR.contains(c))
            .collect()
    };

    let mut pools: Vec<Vec<char>> = Vec::new();
    if options.lowercase {
        pools.push(filtered(LOWER));
    }
    if options.uppercase {
        pools.push(filtered(UPPER));
    }
    if options.digits {
        pools.push(filtered(DIGITS));
    }
    if options.symbols {
        pools.push(filtered(SYMBOLS));
    }

    let mut combined: Vec<char> = Vec::new();
    for pool in &pools {
        for ch in pool {
            if !combined.contains(ch) {
                combined.push(*ch);
            }
        }
    }
    if combined.is_empty() {
        return Err(Error::new("Выберите хотя бы один набор символов"));
    }
    if pools.len() > options.length {
        return Err(Error::new(
            "Длина пароля меньше количества наборов символов",
        ));
    }

    use rand::seq::IndexedRandom;
    use rand::seq::SliceRandom;

    let mut rng = rand::rng();
    let mut chars: Vec<char> = pools
        .iter()
        .filter_map(|pool| pool.choose(&mut rng).copied())
        .collect();
    while chars.len() < options.length {
        if let Some(ch) = combined.choose(&mut rng) {
            chars.push(*ch);
        }
    }
    chars.shuffle(&mut rng);

    Ok(GeneratedSecret {
        value: chars.into_iter().collect(),
        entropy_bits: options.length as f64 * (combined.len() as f64).log2(),
    })
}

// ---------------------------------------------------------------------------
// TOTP
// ---------------------------------------------------------------------------

fn decode_base32(secret: &str) -> Result<Vec<u8>> {
    let cleaned: String = secret
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_uppercase();
    if cleaned.is_empty() {
        return Err(Error::new("TOTP-секрет пуст"));
    }
    let padded = if cleaned.len().is_multiple_of(8) {
        cleaned.clone()
    } else {
        format!("{}{}", cleaned, "=".repeat(8 - cleaned.len() % 8))
    };
    base32::decode(base32::Alphabet::RFC4648 { padding: true }, &padded)
        .or_else(|| base32::decode(base32::Alphabet::RFC4648 { padding: false }, &cleaned))
        .ok_or_else(|| Error::new("Некорректный Base32 TOTP-секрет"))
}

pub fn totp_now(secret: &str) -> Result<TotpInfo> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    totp_at(secret, now)
}

fn totp_at(secret: &str, unix_seconds: u64) -> Result<TotpInfo> {
    let bytes = decode_base32(secret)?;
    let raw = totp_rs::Secret::Raw(bytes).to_bytes().map_err(err)?;
    let totp = totp_rs::TOTP::new(totp_rs::Algorithm::SHA1, 6, 1, 30, raw).map_err(err)?;
    Ok(TotpInfo {
        code: totp.generate(unix_seconds),
        seconds_remaining: 30 - (unix_seconds % 30),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_kdf() -> KdfParams {
        KdfParams {
            algorithm: "argon2id".to_string(),
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
            hash_len: KEY_BYTES,
            salt: random_salt(),
        }
    }

    #[test]
    fn field_encryption_roundtrips_and_binds_aad() {
        let key = derive_key("unit-test-password", &test_kdf(), None).unwrap();
        let ciphertext = encrypt_field(&key, "voidvault/test/field", "Секрет").unwrap();
        assert_ne!(ciphertext, "Секрет");
        assert_eq!(
            decrypt_field(&key, "voidvault/test/field", &ciphertext)
                .unwrap()
                .as_str(),
            "Секрет"
        );
        assert!(decrypt_field(&key, "voidvault/test/other", &ciphertext).is_err());
    }

    #[test]
    fn totp_known_vector() {
        let secret = base32::encode(
            base32::Alphabet::RFC4648 { padding: false },
            b"12345678901234567890",
        );
        assert_eq!(totp_at(&secret, 59).unwrap().code, "287082");
    }

    #[test]
    fn master_key_is_page_locked() {
        let key = MasterKey::from_bytes(&[7u8; KEY_BYTES]);
        assert!(key.is_locked(), "mlock should succeed for a 32-byte buffer");
        assert_eq!(key.expose()[0], 7);
    }

    #[test]
    fn generator_respects_length() {
        let secret = generate_password(&PasswordOptions {
            length: 24,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_similar: false,
        })
        .unwrap();
        assert_eq!(secret.value.chars().count(), 24);
    }
}
