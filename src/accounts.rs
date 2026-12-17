//! Where corvus-irc keeps its accounts on disk and what one account remembers.
//!
//! One account is one IRC server plus one nick (`nick@host` or, for a
//! non-standard port, `nick@host:port`). Each account owns one directory whose
//! name is an opaque hash of the account id, so backups and directory listings
//! do not repeat who the user talks to. The real id and the login live inside.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// `<data>/corvus-irc`, following the XDG base directory rules the Qt side
/// uses for its own history. `CORVUS_IRC_DATA_DIR` overrides it (used by tests
/// and unusual setups).
pub fn root() -> PathBuf {
    if let Some(dir) = std::env::var_os("CORVUS_IRC_DATA_DIR") {
        let path = PathBuf::from(dir);
        if !path.as_os_str().is_empty() {
            return path;
        }
    }
    if let Some(data) = std::env::var_os("XDG_DATA_HOME") {
        let path = PathBuf::from(data);
        if !path.as_os_str().is_empty() {
            return path.join("corvus-irc");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/share/corvus-irc");
    }
    std::env::temp_dir().join("corvus-irc")
}

/// A stable, opaque directory name for one account id.
pub fn directory_name(account: &str) -> String {
    // FNV-1a, 64 bit: short, dependency-free and stable across releases.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in account.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// The directory of one account, whether or not it exists yet.
pub fn account_dir(account: &str) -> PathBuf {
    root().join("accounts").join(directory_name(account))
}

#[cfg(unix)]
pub fn create_account_dir(account: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = account_dir(account);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
pub fn create_account_dir(account: &str) -> std::io::Result<()> {
    fs::create_dir_all(account_dir(account))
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

/// Stores the account id and the configuration of one account.
pub fn save_config(config: &AccountConfig) -> Result<(), String> {
    let dir = account_dir(&config.account);
    create_account_dir(&config.account)
        .map_err(|e| format!("cannot create the account directory: {e}"))?;
    let json = serde_json::to_string_pretty(config)
        .map_err(|e| format!("cannot encode the account: {e}"))?;
    write_atomic(&dir.join("account"), config.account.as_bytes())
        .map_err(|e| format!("cannot store the account id: {e}"))?;
    write_atomic(&dir.join("config.json"), json.as_bytes())
        .map_err(|e| format!("cannot store the account configuration: {e}"))
}

/// Loads the configuration of one account.
pub fn load_config(account: &str) -> Result<AccountConfig, String> {
    let path = account_dir(account).join("config.json");
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("cannot read the account {account:?}: {e}"))?;
    let config: AccountConfig = serde_json::from_str(&text)
        .map_err(|e| format!("the account {account:?} is damaged: {e}"))?;
    if config.account != account || config.server.is_empty() || config.nick.is_empty() {
        return Err(format!("the account {account:?} is damaged"));
    }
    Ok(config)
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
    let base = root().join("accounts");
    let Ok(entries) = fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut accounts: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| account_of(&entry.path()))
        .collect();
    accounts.sort();
    accounts
}

/// Removes an account and everything stored for it.
pub fn remove(account: &str) -> Result<(), String> {
    let dir = account_dir(account);
    if !dir.is_dir() {
        return Err(format!("no such account: {account}"));
    }
    fs::remove_dir_all(&dir).map_err(|e| format!("cannot remove the account {account:?}: {e}"))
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
        assert_eq!(a.len(), 16);
        assert!(!a.contains("alice") && !a.contains("example"));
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
    fn a_config_round_trips_on_disk() {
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
        remove(account).expect("remove");
        assert!(list().is_empty());
        let _ = fs::remove_dir_all(&dir);
        // SAFETY: as above.
        unsafe { std::env::remove_var("CORVUS_IRC_DATA_DIR") };
    }
}
