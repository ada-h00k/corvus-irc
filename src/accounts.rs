//! Where corvus-irc keeps its accounts on disk and what one account remembers.
//!
//! One account is one IRC server plus one nick (`nick@host` or, for a
//! non-standard port, `nick@host:port`). Each account owns one directory whose
//! name is an opaque hash of the account id, so backups and directory listings
//! do not repeat who the user talks to. The real id and the login live inside.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Maximum number of channels stored for one account.
pub const MAX_CHANNELS: usize = 100;

const ENVELOPE_VERSION: u32 = 1;
const KDF_NAME: &str = "argon2id";
const CIPHER_NAME: &str = "xchacha20poly1305";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
/// 64 MiB, matching the defaults corvus-cli uses for its keyring.
const ARGON2_MEMORY_KIB: u32 = 65_536;
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_LANES: u32 = 1;
const ACCOUNT_CONFIG_AAD: &[u8] = b"corvus-irc:account-config:v1";
const KEY_CACHE_CAPACITY: usize = 8;

/// The unlock secret Corvus passes to its backends. The current secret is used
/// for new encryptions; the previous secret only opens data after a passphrase
/// change so it can be re-encrypted with the current one.
#[derive(Default)]
struct Secrets {
    current: Option<String>,
    previous: Option<String>,
}

impl Secrets {
    fn primary(&self) -> Option<&str> {
        self.current
            .as_deref()
            .or(self.previous.as_deref())
            .filter(|value| !value.is_empty())
    }

    fn candidates(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(2);
        if let Some(primary) = self.primary() {
            out.push(primary);
        }
        if let Some(previous) = self.previous.as_deref() {
            if !previous.is_empty() && !out.contains(&previous) {
                out.push(previous);
            }
        }
        out
    }
}

static SECRETS: OnceLock<Secrets> = OnceLock::new();

struct CachedKey {
    tag: [u8; 32],
    key: [u8; KEY_LEN],
}

static KEY_CACHE: OnceLock<Mutex<Vec<CachedKey>>> = OnceLock::new();

#[derive(Serialize, Deserialize)]
struct EncryptedConfig {
    version: u32,
    kdf: String,
    cipher: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// Reads Corvus's unlock secret from the environment once and removes the
/// variables so the long-running process does not keep them in its environment.
pub fn init_secrets() {
    let _ = SECRETS.get_or_init(read_secrets_from_env);
}

fn secrets() -> &'static Secrets {
    SECRETS.get_or_init(read_secrets_from_env)
}

fn read_secrets_from_env() -> Secrets {
    Secrets {
        current: take_env_secret("CORVUS_CLI_SECRET"),
        previous: take_env_secret("CORVUS_CLI_SECRET_PREVIOUS"),
    }
}

fn take_env_secret(name: &str) -> Option<String> {
    let value = std::env::var_os(name);
    std::env::remove_var(name);
    value
        .and_then(|value| value.into_string().ok())
        .filter(|value| !value.is_empty())
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; N];
    rng.fill(&mut bytes)
        .map_err(|_| "cannot get random bytes from the system".to_string())?;
    Ok(bytes)
}

fn cache_tag(secret: &str, salt: &[u8; SALT_LEN]) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(b"corvus-irc account key cache");
    context.update(salt);
    context.update(secret.as_bytes());
    let digest = context.finish();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(digest.as_ref());
    tag
}

/// Derives the config key with Argon2id. The derived key is cached per salt
/// and secret so saving a config after each channel join does not repeat the
/// expensive derivation.
fn derive_key(secret: &str, salt: &[u8; SALT_LEN]) -> Result<[u8; KEY_LEN], String> {
    let tag = cache_tag(secret, salt);
    let cache = KEY_CACHE.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(entries) = cache.lock() {
        if let Some(entry) = entries.iter().find(|entry| entry.tag == tag) {
            return Ok(entry.key);
        }
    }
    let params = argon2::Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_LANES,
        Some(KEY_LEN),
    )
    .map_err(|error| format!("cannot set up the account key derivation: {error}"))?;
    let argon2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(secret.as_bytes(), salt, &mut key)
        .map_err(|error| format!("cannot derive the account key: {error}"))?;
    if let Ok(mut entries) = cache.lock() {
        if entries.len() >= KEY_CACHE_CAPACITY {
            entries.remove(0);
        }
        entries.push(CachedKey { tag, key });
    }
    Ok(key)
}

fn decode_fixed<const N: usize>(value: &str, what: &str) -> Result<[u8; N], String> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| format!("the encrypted account has an invalid {what}"))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("the encrypted account has an invalid {what}"))
}

fn encrypt_config(
    config: &AccountConfig,
    secret: &str,
    salt: &[u8; SALT_LEN],
) -> Result<String, String> {
    let plaintext = serde_json::to_vec(config)
        .map_err(|error| format!("cannot encode the account: {error}"))?;
    let key = derive_key(secret, salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "cannot set up the account cipher".to_string())?;
    let nonce_bytes: [u8; NONCE_LEN] = random_bytes()?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: ACCOUNT_CONFIG_AAD,
            },
        )
        .map_err(|_| "cannot encrypt the account configuration".to_string())?;
    let envelope = EncryptedConfig {
        version: ENVELOPE_VERSION,
        kdf: KDF_NAME.to_string(),
        cipher: CIPHER_NAME.to_string(),
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce_bytes),
        ciphertext: STANDARD.encode(ciphertext),
    };
    serde_json::to_string_pretty(&envelope)
        .map_err(|error| format!("cannot encode the encrypted account: {error}"))
}

fn decrypt_config(envelope: &EncryptedConfig, secret: &str) -> Result<AccountConfig, String> {
    if envelope.version != ENVELOPE_VERSION
        || envelope.kdf != KDF_NAME
        || envelope.cipher != CIPHER_NAME
    {
        return Err("the encrypted account uses an unsupported format".into());
    }
    let salt: [u8; SALT_LEN] = decode_fixed(&envelope.salt, "salt")?;
    let nonce: [u8; NONCE_LEN] = decode_fixed(&envelope.nonce, "nonce")?;
    let ciphertext = STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|_| "the encrypted account is damaged".to_string())?;
    let key = derive_key(secret, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "cannot set up the account cipher".to_string())?;
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: ACCOUNT_CONFIG_AAD,
            },
        )
        .map_err(|_| "wrong secret or damaged data".to_string())?;
    serde_json::from_slice(&plaintext).map_err(|_| "the decrypted account is damaged".to_string())
}

fn existing_salt(path: &Path) -> Option<[u8; SALT_LEN]> {
    let text = fs::read_to_string(path).ok()?;
    let envelope: EncryptedConfig = serde_json::from_str(&text).ok()?;
    decode_fixed(&envelope.salt, "salt").ok()
}

fn stored_config_is_encrypted(path: &Path) -> Result<bool, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("cannot read the account configuration: {error}")),
    };
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| format!("the account configuration is damaged: {error}"))?;
    Ok(value.get("ciphertext").is_some())
}

fn validate_stored_config(account: &str, config: AccountConfig) -> Result<AccountConfig, String> {
    if config.account != account || config.server.is_empty() || config.nick.is_empty() {
        return Err(format!("the account {account:?} is damaged"));
    }
    Ok(config)
}

fn root_from(
    data_dir: Option<OsString>,
    xdg_data_home: Option<OsString>,
    home: Option<OsString>,
) -> Result<PathBuf, String> {
    if let Some(dir) = data_dir {
        let path = PathBuf::from(dir);
        if !path.as_os_str().is_empty() {
            return Ok(path);
        }
    }
    if let Some(data) = xdg_data_home {
        let path = PathBuf::from(data);
        if !path.as_os_str().is_empty() {
            return Ok(path.join("corvus-irc"));
        }
    }
    if let Some(home) = home {
        let path = PathBuf::from(home);
        if !path.as_os_str().is_empty() {
            return Ok(path.join(".local/share/corvus-irc"));
        }
    }
    Err("cannot find the data directory: set HOME or XDG_DATA_HOME".into())
}

/// `<data>/corvus-irc`, following the XDG base directory rules the Qt side
/// uses for its own history. `CORVUS_IRC_DATA_DIR` overrides it (used by tests
/// and unusual setups). A missing `HOME` and `XDG_DATA_HOME` is an error
/// rather than a shared temporary directory.
pub fn root() -> Result<PathBuf, String> {
    root_from(
        std::env::var_os("CORVUS_IRC_DATA_DIR"),
        std::env::var_os("XDG_DATA_HOME"),
        std::env::var_os("HOME"),
    )
}

/// A stable, opaque directory name for one account id. SHA-256 keeps a
/// crafted account id from colliding with another account's directory.
pub fn directory_name(account: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, account.as_bytes());
    let mut name = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        let _ = write!(name, "{byte:02x}");
    }
    name
}

/// The FNV-1a directory name used by earlier builds. It is only consulted to
/// find existing accounts and move them once they are written again.
fn legacy_directory_name(account: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in account.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn account_dir_in(root: &Path, account: &str) -> PathBuf {
    root.join("accounts").join(directory_name(account))
}

fn legacy_account_dir_in(root: &Path, account: &str) -> PathBuf {
    root.join("accounts").join(legacy_directory_name(account))
}

/// The directory of one account, whether or not it exists yet.
pub fn account_dir(account: &str) -> Result<PathBuf, String> {
    Ok(account_dir_in(&root()?, account))
}

fn legacy_account_dir(account: &str) -> Result<PathBuf, String> {
    Ok(legacy_account_dir_in(&root()?, account))
}

#[cfg(unix)]
fn create_dir_private(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn create_dir_private(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

/// Atomic write, owner-only on Unix. The config holds passwords, so the file
/// must not be readable by other local users even briefly.
#[cfg(unix)]
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)
}

#[cfg(not(unix))]
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

pub const DEFAULT_TLS_PORT: u16 = 6697;
pub const DEFAULT_PLAIN_PORT: u16 = 6667;

pub fn default_port(tls: bool) -> u16 {
    if tls {
        DEFAULT_TLS_PORT
    } else {
        DEFAULT_PLAIN_PORT
    }
}

/// The configuration of one account. `account` is the canonical account id,
/// `nick` keeps the spelling the user gave, `channels` are the channels the
/// backend rejoins after a reconnect.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountConfig {
    pub account: String,
    pub server: String,
    pub port: u16,
    pub tls: bool,
    pub nick: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub sasl_password: Option<String>,
    #[serde(default)]
    pub channels: Vec<String>,
}

impl std::fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountConfig")
            .field("account", &self.account)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("nick", &self.nick)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field(
                "sasl_password",
                &self.sasl_password.as_ref().map(|_| "<redacted>"),
            )
            .field("channels", &self.channels)
            .finish()
    }
}

/// Lower-case key for case-insensitive IRC comparisons (nicks, channels).
pub fn case_key(text: &str) -> String {
    text.to_lowercase()
}

/// Trims and checks a server host name. IPv6 literals and URLs are refused on
/// purpose: the account id is `nick@host`, which needs a plain host name.
pub fn validate_server(server: &str) -> Result<String, String> {
    let host = server.trim().to_ascii_lowercase();
    if host.is_empty() {
        return Err("the server address is empty".into());
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control())
        || host.contains(['/', ':', '@', '#', '?', '\\'])
    {
        return Err(format!("not a valid server address: {server:?}"));
    }
    Ok(host)
}

/// Checks a nick and keeps its spelling.
pub fn validate_nick(nick: &str) -> Result<String, String> {
    let nick = nick.trim();
    if nick.is_empty() {
        return Err("the nick is empty".into());
    }
    if nick.len() > 64 {
        return Err("the nick is too long".into());
    }
    if nick.chars().any(|c| c.is_whitespace() || c.is_control())
        || nick.contains([',', ':', '!', '@'])
        || nick.starts_with(['#', '&', '+', '%', '~'])
    {
        return Err(format!("not a valid nick: {nick:?}"));
    }
    Ok(nick.to_owned())
}

/// Normalises one channel name: a missing prefix becomes `#`. Only `#` and `&`
/// channels are supported because Corvus keys channels as `g:<id>`, and `!`
/// would collide with Matrix group keys there.
pub fn normalize_channel(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("the channel name is empty".into());
    }
    let channel = if trimmed.starts_with(['#', '&']) {
        trimmed.to_owned()
    } else if trimmed.starts_with(['!', '+']) {
        return Err(format!("only # and & channels are supported: {name:?}"));
    } else {
        format!("#{trimmed}")
    };
    if channel.len() < 2 || channel.len() > 64 {
        return Err(format!("not a valid channel name: {name:?}"));
    }
    if channel
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ',' | ':' | '\u{7}'))
    {
        return Err(format!("not a valid channel name: {name:?}"));
    }
    Ok(channel)
}

/// Parses a comma-separated channel list (`#a, #b`).
pub fn parse_channels(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let channel = normalize_channel(part)?;
        if !out
            .iter()
            .any(|existing| case_key(existing) == case_key(&channel))
        {
            if out.len() >= MAX_CHANNELS {
                return Err(format!("too many channels (at most {MAX_CHANNELS})"));
            }
            out.push(channel);
        }
    }
    Ok(out)
}

/// The canonical account id for one server and nick.
pub fn account_id(server: &str, port: u16, tls: bool, nick: &str) -> String {
    let server = server.trim().to_ascii_lowercase();
    let nick = nick.trim().to_lowercase();
    if port == default_port(tls) {
        format!("{nick}@{server}")
    } else {
        format!("{nick}@{server}:{port}")
    }
}

/// Stores the account id and the configuration of one account. When an unlock
/// secret is available, the configuration is encrypted with it.
pub fn save_config(config: &AccountConfig) -> Result<(), String> {
    let root = root()?;
    save_config_at(&root, config, secrets())
}

fn save_config_at(root: &Path, config: &AccountConfig, secrets: &Secrets) -> Result<(), String> {
    let dir = account_dir_in(root, &config.account);
    let legacy = legacy_account_dir_in(root, &config.account);
    let config_path = dir.join("config.json");
    let stored = if let Some(secret) = secrets.primary() {
        let salt = match existing_salt(&config_path) {
            Some(salt) => salt,
            None => random_bytes::<SALT_LEN>()?,
        };
        encrypt_config(config, secret, &salt)?
    } else {
        if stored_config_is_encrypted(&config_path)?
            || stored_config_is_encrypted(&legacy.join("config.json"))?
        {
            return Err(format!(
                "the account {:?} is encrypted; set CORVUS_CLI_SECRET to save it",
                config.account
            ));
        }
        serde_json::to_string_pretty(config)
            .map_err(|e| format!("cannot encode the account: {e}"))?
    };
    create_dir_private(&dir).map_err(|e| format!("cannot create the account directory: {e}"))?;
    write_atomic(&dir.join("account"), config.account.as_bytes())
        .map_err(|e| format!("cannot store the account id: {e}"))?;
    write_atomic(&config_path, stored.as_bytes())
        .map_err(|e| format!("cannot store the account configuration: {e}"))?;
    // Earlier builds used an FNV-1a directory name. Drop that copy once the new
    // one is complete so no stale credentials stay behind.
    if legacy != dir && legacy.is_dir() {
        let _ = fs::remove_dir_all(&legacy);
    }
    Ok(())
}

/// Loads the configuration of one account. Encrypted configs require the
/// matching secret; plaintext configs are encrypted on load when a secret is
/// available.
pub fn load_config(account: &str) -> Result<AccountConfig, String> {
    let root = root()?;
    load_config_at(&root, account, secrets())
}

fn load_config_at(root: &Path, account: &str, secrets: &Secrets) -> Result<AccountConfig, String> {
    let mut path = account_dir_in(root, account).join("config.json");
    let mut from_legacy = false;
    if !path.exists() {
        let legacy_path = legacy_account_dir_in(root, account).join("config.json");
        if legacy_path.exists() {
            path = legacy_path;
            from_legacy = true;
        }
    }
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("cannot read the account {account:?}: {e}"))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("the account {account:?} is damaged: {e}"))?;
    if value.get("ciphertext").is_some() {
        let envelope: EncryptedConfig = serde_json::from_value(value)
            .map_err(|e| format!("the account {account:?} is damaged: {e}"))?;
        let Some(primary) = secrets.primary() else {
            return Err(format!(
                "the account {account:?} is encrypted; set CORVUS_CLI_SECRET or start it from Corvus"
            ));
        };
        let mut found: Option<(&str, AccountConfig)> = None;
        for candidate in secrets.candidates() {
            if let Ok(config) = decrypt_config(&envelope, candidate) {
                found = Some((candidate, config));
                break;
            }
        }
        let Some((used, config)) = found else {
            return Err(format!(
                "cannot decrypt the account {account:?}: wrong CORVUS_CLI_SECRET or damaged configuration"
            ));
        };
        let config = validate_stored_config(account, config)?;
        if used != primary || from_legacy {
            if let Err(error) = save_config_at(root, &config, secrets) {
                eprintln!("corvus-irc: cannot re-encrypt the account configuration: {error}");
            }
        }
        Ok(config)
    } else {
        let config: AccountConfig = serde_json::from_value(value)
            .map_err(|e| format!("the account {account:?} is damaged: {e}"))?;
        let config = validate_stored_config(account, config)?;
        if secrets.primary().is_some() {
            if let Err(error) = save_config_at(root, &config, secrets) {
                eprintln!("corvus-irc: cannot encrypt the account configuration: {error}");
            }
        }
        Ok(config)
    }
}

/// True when one account has a stored configuration, including configs
/// written by earlier builds under the old directory name.
pub fn config_exists(account: &str) -> Result<bool, String> {
    if account_dir(account)?.join("config.json").exists() {
        return Ok(true);
    }
    Ok(legacy_account_dir(account)?.join("config.json").exists())
}

/// The account id stored in one directory, if it is a corvus-irc account.
pub fn account_of(dir: &Path) -> Option<String> {
    let text = fs::read_to_string(dir.join("account")).ok()?;
    let text = text.trim().to_owned();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Every account with a directory, sorted for stable output.
pub fn list() -> Vec<String> {
    let Ok(base) = root().map(|root| root.join("accounts")) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut accounts: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| account_of(&entry.path()))
        .collect();
    accounts.sort();
    accounts.dedup();
    accounts
}

/// Removes an account and everything stored for it, including a directory
/// left under the old name by an earlier build.
pub fn remove(account: &str) -> Result<(), String> {
    let dir = account_dir(account)?;
    let legacy = legacy_account_dir(account)?;
    let mut removed = false;
    for candidate in [dir, legacy] {
        if candidate.is_dir() {
            fs::remove_dir_all(&candidate)
                .map_err(|e| format!("cannot remove the account {account:?}: {e}"))?;
            removed = true;
        }
    }
    if !removed {
        return Err(format!("no such account: {account}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_name_hides_the_account_and_is_stable() {
        let a = directory_name("alice@irc.example.org");
        let b = directory_name("alice@irc.example.org");
        let c = directory_name("bob@irc.example.org");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
        assert!(!a.contains("alice") && !a.contains("example"));
        let legacy = legacy_directory_name("alice@irc.example.org");
        assert_eq!(legacy.len(), 16);
        assert_ne!(legacy, a);
    }

    #[test]
    fn the_data_directory_needs_a_home_or_an_override() {
        let none: Option<OsString> = None;
        assert_eq!(
            root_from(Some(OsString::from("/custom")), none.clone(), none.clone())
                .expect("override"),
            PathBuf::from("/custom")
        );
        assert_eq!(
            root_from(
                none.clone(),
                Some(OsString::from("/xdg")),
                Some(OsString::from("/home/u"))
            )
            .expect("xdg"),
            PathBuf::from("/xdg/corvus-irc")
        );
        assert_eq!(
            root_from(none.clone(), none.clone(), Some(OsString::from("/home/u"))).expect("home"),
            PathBuf::from("/home/u/.local/share/corvus-irc")
        );
        assert!(root_from(
            none.clone(),
            Some(OsString::from("")),
            Some(OsString::from(""))
        )
        .is_err());
        assert!(root_from(none.clone(), none.clone(), none).is_err());
    }

    #[test]
    fn debug_output_hides_passwords() {
        let config = AccountConfig {
            account: "alice@irc.example.org".into(),
            server: "irc.example.org".into(),
            port: 6697,
            tls: true,
            nick: "Alice".into(),
            password: Some("server-secret".into()),
            sasl_password: Some("nickserv-secret".into()),
            channels: vec!["#test".into()],
        };
        let text = format!("{config:?}");
        assert!(!text.contains("server-secret"));
        assert!(!text.contains("nickserv-secret"));
        assert!(text.contains("redacted"));
    }

    #[test]
    fn the_account_id_omits_the_default_port() {
        assert_eq!(
            account_id("IRC.Libera.Chat", 6697, true, "Alice"),
            "alice@irc.libera.chat"
        );
        assert_eq!(
            account_id("irc.libera.chat", 6697, true, "alice"),
            "alice@irc.libera.chat"
        );
        assert_eq!(
            account_id("irc.libera.chat", 6667, false, "alice"),
            "alice@irc.libera.chat"
        );
        assert_eq!(
            account_id("irc.example.org", 6667, true, "alice"),
            "alice@irc.example.org:6667"
        );
        assert_eq!(
            account_id("irc.example.org", 6697, false, "alice"),
            "alice@irc.example.org:6697"
        );
    }

    #[test]
    fn channels_get_a_prefix_and_reject_unsafe_names() {
        assert_eq!(normalize_channel("test").expect("a channel"), "#test");
        assert_eq!(
            normalize_channel("  &local  ").expect("a channel"),
            "&local"
        );
        assert!(normalize_channel("#").is_err());
        assert!(normalize_channel("#a b").is_err());
        assert!(normalize_channel("#a,b").is_err());
        assert!(normalize_channel("!secret").is_err());
        assert!(normalize_channel("+modeless").is_err());
        assert_eq!(
            parse_channels("#a, b, #A").expect("a list"),
            vec!["#a".to_string(), "#b".to_string()]
        );
        assert!(parse_channels("#a, bad channel").is_err());
        let many = (0..=MAX_CHANNELS)
            .map(|index| format!("#c{index}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_channels(&many).is_err());
    }

    #[test]
    fn servers_and_nicks_are_checked() {
        assert_eq!(
            validate_server(" IRC.Example.org ").expect("a server"),
            "irc.example.org"
        );
        assert!(validate_server("").is_err());
        assert!(validate_server("irc://example.org").is_err());
        assert!(validate_server("a b").is_err());
        assert_eq!(validate_nick(" Alice ").expect("a nick"), "Alice");
        assert!(validate_nick("").is_err());
        assert!(validate_nick("a b").is_err());
        assert!(validate_nick("#channel").is_err());
        assert!(validate_nick("a,b").is_err());
    }

    #[test]
    fn a_config_round_trips_on_disk_and_migrates_from_the_old_name() {
        let dir = std::env::temp_dir().join(format!("corvus-irc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        // SAFETY: this is the only test that changes the environment variable.
        unsafe { std::env::set_var("CORVUS_IRC_DATA_DIR", &dir) };
        let account = "alice@irc.example.org";
        let config = AccountConfig {
            account: account.into(),
            server: "irc.example.org".into(),
            port: 6697,
            tls: true,
            nick: "Alice".into(),
            password: Some("server-secret".into()),
            sasl_password: Some("nickserv-secret".into()),
            channels: vec!["#test".into()],
        };
        save_config(&config).expect("save");
        assert_eq!(list(), vec![account.to_string()]);
        assert_eq!(load_config(account).expect("load"), config);

        // An account written by an earlier build lives under the FNV-1a name.
        let legacy_dir = dir.join("accounts").join(legacy_directory_name(account));
        fs::create_dir_all(&legacy_dir).expect("legacy directory");
        let json = serde_json::to_string_pretty(&config).expect("encode");
        fs::write(legacy_dir.join("account"), account).expect("legacy account");
        fs::write(legacy_dir.join("config.json"), json).expect("legacy config");
        fs::remove_dir_all(account_dir(account).expect("new directory")).expect("remove new");
        assert!(config_exists(account).expect("exists"));
        assert_eq!(list(), vec![account.to_string()]);
        assert_eq!(load_config(account).expect("load legacy"), config);

        save_config(&config).expect("migrate");
        assert!(!legacy_dir.exists());
        assert!(account_dir(account).expect("new directory").is_dir());
        assert_eq!(list(), vec![account.to_string()]);

        remove(account).expect("remove");
        assert!(list().is_empty());
        let _ = fs::remove_dir_all(&dir);
        // SAFETY: as above.
        unsafe { std::env::remove_var("CORVUS_IRC_DATA_DIR") };
    }

    fn vault_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("corvus-irc-vault-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn test_config(account: &str) -> AccountConfig {
        AccountConfig {
            account: account.into(),
            server: "irc.example.org".into(),
            port: 6697,
            tls: true,
            nick: "Alice".into(),
            password: Some("server-secret".into()),
            sasl_password: Some("nickserv-secret".into()),
            channels: vec!["#test".into()],
        }
    }

    fn secret(value: &str) -> Secrets {
        Secrets {
            current: Some(value.into()),
            previous: None,
        }
    }

    #[test]
    fn encrypted_config_round_trips_and_hides_passwords() {
        let dir = vault_dir("encrypted");
        let account = "alice@irc.example.org";
        let config = test_config(account);
        let key = secret("corvus-test-secret");
        save_config_at(&dir, &config, &key).expect("save");
        let path = account_dir_in(&dir, account).join("config.json");
        let stored = fs::read_to_string(&path).expect("read");
        assert!(stored.contains("\"ciphertext\""));
        assert!(!stored.contains("server-secret"));
        assert!(!stored.contains("nickserv-secret"));
        assert!(!stored.contains("irc.example.org"));
        assert_eq!(load_config_at(&dir, account, &key).expect("load"), config);

        // Without the secret an existing encrypted config must not be overwritten.
        assert!(save_config_at(&dir, &config, &Secrets::default()).is_err());
        assert_eq!(load_config_at(&dir, account, &key).expect("load"), config);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plaintext_config_is_encrypted_when_a_secret_becomes_available() {
        let dir = vault_dir("migrate");
        let account = "bob@irc.example.org";
        let config = test_config(account);
        let none = Secrets::default();
        save_config_at(&dir, &config, &none).expect("save plain");
        let path = account_dir_in(&dir, account).join("config.json");
        let stored = fs::read_to_string(&path).expect("read");
        assert!(stored.contains("server-secret"));

        let key = secret("corvus-test-secret");
        assert_eq!(load_config_at(&dir, account, &key).expect("load"), config);
        let stored = fs::read_to_string(&path).expect("read");
        assert!(stored.contains("\"ciphertext\""));
        assert!(!stored.contains("server-secret"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_config_requires_the_right_secret_and_rotates_from_previous() {
        let dir = vault_dir("rotation");
        let account = "carol@irc.example.org";
        let config = test_config(account);
        let old = secret("old-corvus-secret");
        save_config_at(&dir, &config, &old).expect("save");

        let error = load_config_at(&dir, account, &Secrets::default()).expect_err("needs a secret");
        assert!(error.contains("encrypted"));
        assert!(load_config_at(&dir, account, &secret("wrong-corvus-secret")).is_err());

        let rotate = Secrets {
            current: Some("new-corvus-secret".into()),
            previous: Some("old-corvus-secret".into()),
        };
        assert_eq!(
            load_config_at(&dir, account, &rotate).expect("rotate"),
            config
        );
        let new_only = secret("new-corvus-secret");
        assert_eq!(
            load_config_at(&dir, account, &new_only).expect("new secret"),
            config
        );
        assert!(load_config_at(&dir, account, &old).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
