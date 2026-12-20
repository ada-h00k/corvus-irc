//! corvus-irc: the IRC backend for Corvus.
//!
//! Corvus drives its backends as separate programs over a line protocol, the
//! same way it drives `corvus-cli` for Signal and `corvus-matrix` for Matrix.
//! This program speaks that protocol for IRC: one account is one IRC server
//! plus one nick.
//!
//! ```
//! corvus-irc --version            # the version Corvus reads
//! corvus-irc describe             # identity and capabilities, as JSON
//! corvus-irc login --server irc.libera.chat --nick alice [--tls] [--channels "#corvus"]
//! corvus-irc -o json listAccounts # the stored accounts
//! corvus-irc -a alice@irc.libera.chat jsonRpc   # the session Corvus talks to
//! ```

mod accounts;
mod envelope;
mod irc;
mod protocol;

use serde_json::json;

const NAME: &str = "corvus-irc";
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The backend protocol this program implements. 1 is the version `corvus-cli`
/// speaks today.
const PROTOCOL_VERSION: u32 = 1;

fn main() {
    // Read Corvus's unlock secret once and remove it from the environment
    // before any worker thread starts.
    accounts::init_secrets();
    // The `irc` crate uses rustls, which needs a process-wide crypto provider.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(message) = run(&args) {
        eprintln!("{NAME}: {message}");
        std::process::exit(1);
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let first = args.first().map(String::as_str).unwrap_or("");
    match first {
        "" | "--help" | "-h" => {
            help();
            Ok(())
        }
        "--version" | "-v" => {
            println!("{NAME} {VERSION}");
            Ok(())
        }
        "describe" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&describe()).expect("a JSON value")
            );
            Ok(())
        }
        "login" => login(&args[1..]),
        "logout" => logout(&args[1..]),
        _ => {
            if args.iter().any(|arg| arg == "listAccounts") {
                return list_accounts();
            }
            if args.iter().any(|arg| arg == "jsonRpc") {
                let account = args
                    .iter()
                    .position(|arg| arg == "-a")
                    .and_then(|index| args.get(index + 1))
                    .cloned()
                    .ok_or("jsonRpc needs an account (-a <account>)")?;
                return daemon(&account);
            }
            Err(format!(
                "unknown command \"{}\"; try --help",
                args.join(" ")
            ))
        }
    }
}

fn help() {
    println!(
        "{NAME} {VERSION} — the IRC backend for Corvus\n\
         \n\
         usage:\n  \
         {NAME} --version\n  \
         {NAME} describe\n  \
         {NAME} login --server <host> --nick <nick> [--port <port>] [--tls|--no-tls]\n    \
         [--sasl-password <password>] [--server-password <password>] [--channels <#a,#b>]\n  \
         {NAME} logout -a <account>\n  \
         {NAME} -o json listAccounts\n  \
         {NAME} -a <account> jsonRpc\n\
         \n\
         One account is one server plus one nick (nick@host, or nick@host:port for a\n\
         non-standard port). The passwords can also come from CORVUS_IRC_SASL_PASSWORD\n\
         and CORVUS_IRC_SERVER_PASSWORD; Corvus passes them that way so they never show\n\
         up in the process list. TLS is on unless --no-tls is given.\n\
         \n\
         Corvus also passes its unlock secret as CORVUS_CLI_SECRET. When that variable\n\
         is set, the stored account configuration is encrypted; without it the file is\n\
         plain text with owner-only permissions.\n\
         \n\
         The account directory lives in $XDG_DATA_HOME/corvus-irc (falling back to\n\
         $HOME/.local/share/corvus-irc). CORVUS_IRC_DATA_DIR overrides the location."
    );
}

/// The handshake Corvus uses to know what this backend can do.
fn describe() -> serde_json::Value {
    json!({
        "protocol": "corvus-backend",
        "version": PROTOCOL_VERSION,
        "id": "irc",
        "name": "IRC",
        "program": NAME,
        "programVersion": VERSION,
        "accounts": accounts::list(),
        // Only what is really implemented. Attachments, reactions, edits,
        // deletes, polls, receipts and read markers are absent rather than
        // half-working.
        "capabilities": [
            "text",
            "groups",
            "rooms",
            "profiles"
        ]
    })
}

fn list_accounts() -> Result<(), String> {
    let accounts: Vec<serde_json::Value> = accounts::list()
        .iter()
        .map(|account| json!({"number": account}))
        .collect();
    println!("{}", json!(accounts));
    Ok(())
}

fn daemon(account: &str) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the async runtime: {e}"))?;
    runtime.block_on(irc::serve(account))
}

/// Picks the value of a `--name value` or `--name=value` option.
fn take_value(args: &[String], index: &mut usize, name: &str) -> Result<String, String> {
    let arg = &args[*index];
    if let Some((_, value)) = arg.split_once('=') {
        return Ok(value.to_owned());
    }
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("{name} needs a value"))
}

fn option_name(arg: &str) -> &str {
    arg.split_once('=').map(|(name, _)| name).unwrap_or(arg)
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn login(args: &[String]) -> Result<(), String> {
    let mut server: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut tls: Option<bool> = None;
    let mut nick: Option<String> = None;
    let mut sasl_password: Option<String> = None;
    let mut server_password: Option<String> = None;
    let mut channels_text: Option<String> = None;

    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        match option_name(arg) {
            "--server" => server = Some(take_value(args, &mut index, "--server")?),
            "--port" => {
                let raw = take_value(args, &mut index, "--port")?;
                let parsed: u16 = raw
                    .parse()
                    .map_err(|_| format!("not a valid port: {raw:?}"))?;
                if parsed == 0 {
                    return Err("not a valid port: 0".into());
                }
                port = Some(parsed);
            }
            "--tls" => {
                if arg.contains('=') {
                    return Err("--tls takes no value".into());
                }
                match tls {
                    Some(false) => return Err("--tls and --no-tls cannot be combined".into()),
                    _ => tls = Some(true),
                }
            }
            "--no-tls" => {
                if arg.contains('=') {
                    return Err("--no-tls takes no value".into());
                }
                match tls {
                    Some(true) => return Err("--tls and --no-tls cannot be combined".into()),
                    _ => tls = Some(false),
                }
            }
            "--nick" => nick = Some(take_value(args, &mut index, "--nick")?),
            "--sasl-password" => {
                sasl_password = Some(take_value(args, &mut index, "--sasl-password")?)
            }
            "--server-password" => {
                server_password = Some(take_value(args, &mut index, "--server-password")?)
            }
            "--channels" => channels_text = Some(take_value(args, &mut index, "--channels")?),
            other => return Err(format!("unknown option {other:?}")),
        }
        index += 1;
    }

    let server_raw = server.ok_or("login needs --server <host>")?;
    let nick_raw = nick.ok_or("login needs --nick <nick>")?;
    let server = accounts::validate_server(&server_raw)?;
    let nick = accounts::validate_nick(&nick_raw)?;
    let tls = tls.unwrap_or(true);
    let port = port.unwrap_or_else(|| accounts::default_port(tls));
    let sasl_password = sasl_password
        .filter(|value| !value.is_empty())
        .or_else(|| non_empty_env("CORVUS_IRC_SASL_PASSWORD"));
    let server_password = server_password
        .filter(|value| !value.is_empty())
        .or_else(|| non_empty_env("CORVUS_IRC_SERVER_PASSWORD"));
    let parsed_channels = match &channels_text {
        Some(text) => accounts::parse_channels(text)?,
        None => Vec::new(),
    };
    let account = accounts::account_id(&server, port, tls, &nick);
    if accounts::config_exists(&account)? {
        // Logging in again updates the credentials but keeps channels the user
        // joined since the first login, unless a channel list was given.
        let previous = accounts::load_config(&account)?;
        let channels = if channels_text.is_some() {
            parsed_channels
        } else {
            previous.channels
        };
        let config = accounts::AccountConfig {
            account: account.clone(),
            server,
            port,
            tls,
            nick,
            password: server_password,
            sasl_password,
            channels,
        };
        accounts::save_config(&config)?;
    } else {
        let config = accounts::AccountConfig {
            account: account.clone(),
            server,
            port,
            tls,
            nick,
            password: server_password,
            sasl_password,
            channels: parsed_channels,
        };
        accounts::save_config(&config)?;
    }
    println!("{account}");
    Ok(())
}

fn logout(args: &[String]) -> Result<(), String> {
    let mut account: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match option_name(&args[index]) {
            "-a" | "--account" => account = Some(take_value(args, &mut index, "-a")?),
            other => return Err(format!("unknown option {other:?}")),
        }
        index += 1;
    }
    let account = account.ok_or("logout needs an account (-a <account>)")?;
    accounts::remove(&account)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_line_names_this_program() {
        assert!(format!("{NAME} {VERSION}").starts_with("corvus-irc "));
    }

    #[test]
    fn describe_declares_the_protocol_it_speaks() {
        let described = describe();
        assert_eq!(described["protocol"], json!("corvus-backend"));
        assert_eq!(described["version"], json!(PROTOCOL_VERSION));
        assert_eq!(described["id"], json!("irc"));
        assert_eq!(described["name"], json!("IRC"));
        let capabilities = described["capabilities"].as_array().expect("a list");
        assert!(capabilities.iter().any(|capability| capability == "text"));
        assert!(!capabilities
            .iter()
            .any(|capability| capability == "attachments"));
    }

    #[test]
    fn jsonrpc_without_an_account_is_refused() {
        let args: Vec<String> = ["jsonRpc"].iter().map(|s| s.to_string()).collect();
        assert!(run(&args).is_err());
    }

    #[test]
    fn an_unknown_command_is_refused() {
        let args: Vec<String> = ["frobnicate"].iter().map(|s| s.to_string()).collect();
        assert!(run(&args).is_err());
    }

    #[test]
    fn login_refuses_contradicting_options() {
        let args: Vec<String> = "--server irc.example.org --nick alice --tls --no-tls"
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        assert!(login(&args).is_err());
        let args: Vec<String> = "--server irc.example.org --nick alice --port 0"
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        assert!(login(&args).is_err());
        let args: Vec<String> = "--nick alice"
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        assert!(login(&args).is_err());
    }
}
