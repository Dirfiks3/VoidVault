use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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

    pub fn parse(value: &str) -> AppResult<Self> {
        match value {
            "login" => Ok(Self::Login),
            "card" => Ok(Self::Card),
            "note" => Ok(Self::Note),
            "apiKey" => Ok(Self::ApiKey),
            "ssh" => Ok(Self::Ssh),
            other => Err(AppError::new(format!("Неизвестная категория: {other}"))),
        }
    }
}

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
            hash_len: 32,
            salt,
        }
    }

    /// Параметры KDF приходят из локальной БД и из imported-бэкапа — то есть
    /// из файлов, которые злоумышленник может подменить. Без жёстких границ
    /// подмена `memoryKib` или `iterations` превращает разблокировку в DoS:
    /// Argon2id съест всю память или будет крутиться часами.
    pub fn validate(&self) -> crate::error::AppResult<()> {
        use crate::error::{err, AppError};
        use base64::{engine::general_purpose::STANDARD, Engine};

        if self.algorithm != "argon2id" {
            return Err(AppError::new("Неподдерживаемый алгоритм KDF"));
        }
        if !(1024..=262_144).contains(&self.memory_kib) {
            return Err(AppError::new("Недопустимый объём памяти KDF"));
        }
        if !(1..=10).contains(&self.iterations) {
            return Err(AppError::new("Недопустимое число итераций KDF"));
        }
        if !(1..=8).contains(&self.parallelism) {
            return Err(AppError::new("Недопустимая параллельность KDF"));
        }
        // AES-256-GCM ждёт ровно 32 байта; любой другой размер здесь не имеет смысла.
        if self.hash_len != 32 {
            return Err(AppError::new("Недопустимая длина ключа KDF"));
        }
        let salt = STANDARD.decode(&self.salt).map_err(err)?;
        if salt.len() != 16 {
            return Err(AppError::new("Недопустимая длина соли KDF"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemFields {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemInput {
    pub id: Option<String>,
    #[serde(flatten)]
    pub fields: ItemFields,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItem {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(flatten)]
    pub fields: ItemFields,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpInfo {
    pub code: String,
    pub seconds_remaining: u64,
    pub period: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemSummary {
    pub id: String,
    pub category: Category,
    pub title: String,
    pub service: String,
    pub username: String,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub has_password: bool,
    pub has_totp: bool,
    pub totp: Option<TotpInfo>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatus {
    pub exists: bool,
    pub unlocked: bool,
    pub auto_lock_minutes: u64,
    pub clipboard_seconds: u64,
    pub item_count: usize,
    pub kdf: Option<KdfParams>,
    pub keyfile_required: bool,
    pub screen_shield: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ImportMode {
    Merge,
    Replace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub imported: usize,
    pub skipped: usize,
    pub mode: ImportMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_similar: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub append_digit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedSecret {
    pub value: String,
    pub entropy_bits: f64,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardStatus {
    pub expires_in_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityIssue {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub severity: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAudit {
    pub score: u8,
    pub total_items: usize,
    pub weak_passwords: usize,
    pub reused_passwords: usize,
    pub short_passwords: usize,
    pub common_passwords: usize,
    pub missing_totp: usize,
    pub old_passwords: usize,
    pub empty_passwords: usize,
    pub issues: Vec<SecurityIssue>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_salt;
    use base64::{engine::general_purpose::STANDARD, Engine};

    #[test]
    fn default_kdf_parameters_are_valid() {
        KdfParams::defaults(random_salt()).validate().unwrap();
    }

    #[test]
    fn tampered_kdf_parameters_are_rejected() {
        let mut params = KdfParams::defaults(random_salt());
        params.memory_kib = u32::MAX;
        assert!(params.validate().is_err());

        let mut params = KdfParams::defaults(random_salt());
        params.iterations = 10_000;
        assert!(params.validate().is_err());

        let mut params = KdfParams::defaults(random_salt());
        params.parallelism = 64;
        assert!(params.validate().is_err());

        let mut params = KdfParams::defaults(random_salt());
        params.hash_len = 16;
        assert!(params.validate().is_err());

        let mut params = KdfParams::defaults(random_salt());
        params.hash_len = 1024;
        assert!(params.validate().is_err());

        let mut params = KdfParams::defaults(random_salt());
        params.algorithm = "md5".into();
        assert!(params.validate().is_err());

        let mut params = KdfParams::defaults(random_salt());
        params.salt = "not-base64!!!".into();
        assert!(params.validate().is_err());

        let mut params = KdfParams::defaults(random_salt());
        params.salt = STANDARD.encode([0u8; 8]);
        assert!(params.validate().is_err());
    }
}
