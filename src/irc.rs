//! The running IRC connection behind the JSON-RPC session.
//!
//! One account is one connection. This file owns the socket, keeps the state
//! Corvus asks about (joined channels, members, topics), turns incoming IRC
//! lines into `receive` notifications and answers the RPC methods. A dropped
//! connection is re-established with a growing pause; the channels the user
//! joined are restored from the account configuration.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use futures_util::StreamExt;
use irc::client::prelude::{Client, Command as IrcCommand, Config, Message, Sender};
use irc::proto::message::Tag;
use irc::proto::{CapSubCommand, Response};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex, Semaphore};

use crate::{accounts, envelope, protocol};

/// Bounds for data from the IRC server and for the queues between tasks.
const MAX_STATE_CHANNELS: usize = 256;
const MAX_CHANNEL_MEMBERS: usize = 4096;
const MAX_LIST_ENTRIES: usize = 5000;
const MAX_WHOIS_LINES: usize = 128;
const MAX_NAMES_ENTRIES: usize = 4096;
const OUT_QUEUE_CAPACITY: usize = 1024;
const REQUEST_QUEUE_CAPACITY: usize = 64;
const MAX_PENDING_REQUESTS: usize = 32;
const MAX_REQUEST_LINE: usize = 1024 * 1024;

/// One request from the RPC side to the connection task.
enum Request {
    Send {
        group: Option<String>,
        recipient: Option<String>,
        text: String,
        action: bool,
        reply: oneshot::Sender<Result<Value, String>>,
    },
    Join {
        channel: String,
        key: Option<String>,
        reply: oneshot::Sender<Result<String, String>>,
    },
    Leave {
        channel: String,
        reason: Option<String>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Topic {
        channel: String,
        topic: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Typing {
        target: String,
        active: bool,
        reply: oneshot::Sender<Result<(), String>>,
    },
    List {
        reply: oneshot::Sender<Result<Value, String>>,
    },
    Whois {
        nick: String,
        reply: oneshot::Sender<Result<Value, String>>,
    },
    Names {
        channel: Option<String>,
        reply: oneshot::Sender<Result<Value, String>>,
    },
    Nick {
        nick: String,
        reply: oneshot::Sender<Result<String, String>>,
    },
    Command {
        line: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Quit,
}

struct PendingJoin {
    channel: String,
    waiters: Vec<oneshot::Sender<Result<String, String>>>,
    deadline: tokio::time::Instant,
}

struct PendingList {
    entries: Vec<Value>,
    reply: oneshot::Sender<Result<Value, String>>,
    deadline: tokio::time::Instant,
}

struct PendingWhois {
    nick: String,
    lines: Vec<String>,
    reply: oneshot::Sender<Result<Value, String>>,
    deadline: tokio::time::Instant,
}

struct PendingNames {
    channel: String,
    names: Vec<String>,
    reply: oneshot::Sender<Result<Value, String>>,
    deadline: tokio::time::Instant,
}

struct PendingNick {
    nick: String,
    reply: oneshot::Sender<Result<String, String>>,
    deadline: tokio::time::Instant,
}

#[derive(Clone, Default)]
struct ChannelView {
    name: String,
    topic: String,
    /// Lower-case nick -> spelling the server uses.
    members: BTreeMap<String, String>,
}

impl ChannelView {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            topic: String::new(),
            members: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Default)]
struct StateView {
    connected: bool,
    nickname: String,
    channels: BTreeMap<String, ChannelView>,
    supports_typing: bool,
}

struct Shared {
    config: Mutex<accounts::AccountConfig>,
    state: Mutex<StateView>,
    out: mpsc::Sender<String>,
    tx: mpsc::Sender<Request>,
}

/// Runs one JSON-RPC session for one account until stdin is closed.
pub async fn serve(account: &str) -> Result<(), String> {
    let config = accounts::load_config(account)?;
    let (out_tx, mut out_rx) = mpsc::channel::<String>(OUT_QUEUE_CAPACITY);

    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = out_rx.recv().await {
            if stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdout.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = stdout.flush().await;
        }
    });

    let (tx, rx) = mpsc::channel::<Request>(REQUEST_QUEUE_CAPACITY);
    let shared = Arc::new(Shared {
        config: Mutex::new(config),
        state: Mutex::new(StateView::default()),
        out: out_tx.clone(),
        tx,
    });

    let connection_shared = shared.clone();
    let connection = tokio::spawn(async move {
        connection_loop(connection_shared, rx).await;
    });

    let slots = Arc::new(Semaphore::new(MAX_PENDING_REQUESTS));
    let mut stdin = tokio::io::stdin();
    let mut chunk = [0u8; 8192];
    let mut line: Vec<u8> = Vec::new();
    let mut discard = false;
    loop {
        let read = stdin
            .read(&mut chunk)
            .await
            .map_err(|e| format!("cannot read stdin: {e}"))?;
        if read == 0 {
            if !discard && !line.is_empty() {
                accept_line(&shared, &out_tx, &slots, &line).await;
            }
            break;
        }
        for &byte in &chunk[..read] {
            if byte == b'\n' {
                if discard {
                    discard = false;
                    line.clear();
                    continue;
                }
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if !line.is_empty() {
                    accept_line(&shared, &out_tx, &slots, &line).await;
                }
                line.clear();
            } else if !discard {
                if line.len() < MAX_REQUEST_LINE {
                    line.push(byte);
                } else {
                    discard = true;
                    line.clear();
                    let _ = out_tx
                        .send(protocol::error(&None, "the request line is too long").to_string())
                        .await;
                }
            }
        }
    }

    // Stdin is closed: stop the connection and let the writer flush what is
    // still queued.
    connection.abort();
    {
        let mut state = shared.state.lock().await;
        state.connected = false;
    }
    let _ = shared.tx.send(Request::Quit).await;
    drop(shared);
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    Ok(())
}

/// Handles one complete stdin line. Long lines are already cut off by the
/// caller, and the semaphore limits how many requests run at once.
async fn accept_line(
    shared: &Arc<Shared>,
    out: &mpsc::Sender<String>,
    slots: &Arc<Semaphore>,
    raw: &[u8],
) {
    let text = match std::str::from_utf8(raw) {
        Ok(text) => text,
        Err(_) => {
            let _ = out
                .send(protocol::error(&None, "the request is not valid UTF-8").to_string())
                .await;
            return;
        }
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    match protocol::parse_request(trimmed) {
        Ok(request) => {
            let Ok(permit) = slots.clone().acquire_owned().await else {
                return;
            };
            let id = request.id.clone();
            let method = request.method.clone();
            let params = request.params.clone();
            let shared = shared.clone();
            let out = out.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let answer = match dispatch(&shared, &method, &params).await {
                    Ok(result) => protocol::response(&id, result),
                    Err(message) => protocol::error(&id, message),
                };
                let _ = out.send(answer.to_string()).await;
            });
        }
        Err(message) => {
            let _ = out.send(protocol::error(&None, message).to_string()).await;
        }
    }
}

/// Escapes control characters so server text cannot inject terminal
/// sequences into stderr logs.
fn safe_log(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            for escaped in c.escape_default() {
                out.push(escaped);
            }
        } else {
            out.push(c);
        }
    }
    out
}

async fn notify(shared: &Shared, method: &str, params: Value) {
    let _ = shared
        .out
        .send(protocol::notification(method, params).to_string())
        .await;
}

async fn notify_rooms(shared: &Shared) {
    notify(shared, "roomsChanged", json!({})).await;
}

fn fail_request(request: Request, message: &str) {
    let message = message.to_owned();
    match request {
        Request::Send { reply, .. } => {
            let _ = reply.send(Err(message));
        }
        Request::Join { reply, .. } => {
            let _ = reply.send(Err(message));
        }
        Request::Leave { reply, .. } => {
            let _ = reply.send(Err(message));
        }
        Request::Topic { reply, .. } => {
            let _ = reply.send(Err(message));
        }
        Request::Typing { reply, .. } => {
            let _ = reply.send(Err(message));
        }
        Request::List { reply } => {
            let _ = reply.send(Err(message));
        }
        Request::Whois { reply, .. } => {
            let _ = reply.send(Err(message));
        }
        Request::Names { reply, .. } => {
            let _ = reply.send(Err(message));
        }
        Request::Nick { reply, .. } => {
            let _ = reply.send(Err(message));
        }
        Request::Command { reply, .. } => {
            let _ = reply.send(Err(message));
        }
        Request::Quit => {}
    }
}

async fn connection_loop(shared: Arc<Shared>, mut rx: mpsc::Receiver<Request>) {
    let mut backoff = Duration::from_secs(2);
    loop {
        let (outcome, was_connected) = run_connection(&shared, &mut rx).await;
        {
            let mut state = shared.state.lock().await;
            state.connected = false;
            state.channels.clear();
            state.supports_typing = false;
        }
        match outcome {
            Ok(()) => return,
            Err(message) => eprintln!("corvus-irc: {}", safe_log(&message)),
        }
        if was_connected {
            backoff = Duration::from_secs(2);
        }
        let deadline = tokio::time::Instant::now() + backoff;
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                request = rx.recv() => match request {
                    Some(request) => fail_request(request, "not connected to the IRC server"),
                    None => return,
                },
            }
        }
        if !was_connected {
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
    }
}

/// Remembers a channel the user joined so a reconnect can re-join it. The
/// name is normalised and the list is capped; server data never grows it.
async fn remember_channel(shared: &Shared, channel: &str) {
    let Ok(channel) = accounts::normalize_channel(channel) else {
        return;
    };
    let mut config = shared.config.lock().await;
    if config
        .channels
        .iter()
        .any(|existing| accounts::case_key(existing) == accounts::case_key(&channel))
    {
        return;
    }
    if config.channels.len() >= accounts::MAX_CHANNELS {
        return;
    }
    config.channels.push(channel);
    if let Err(error) = accounts::save_config(&config) {
        eprintln!("corvus-irc: {}", safe_log(&error));
    }
}

async fn forget_channel(shared: &Shared, channel: &str) {
    let Ok(channel) = accounts::normalize_channel(channel) else {
        return;
    };
    let mut config = shared.config.lock().await;
    let before = config.channels.len();
    config
        .channels
        .retain(|existing| accounts::case_key(existing) != accounts::case_key(&channel));
    if config.channels.len() != before {
        if let Err(error) = accounts::save_config(&config) {
            eprintln!("corvus-irc: {}", safe_log(&error));
        }
    }
}

fn cap_fields(third: Option<String>, fourth: Option<String>) -> (String, bool) {
    match (third, fourth) {
        (Some(marker), Some(list)) => (list, marker == "*"),
        (Some(list), None) => (list, false),
        (None, Some(list)) => (list, false),
        (None, None) => (String::new(), false),
    }
}

/// Routine server notices during registration. They only report that the
/// server checked the client's ident and host name; they are not chat messages.
fn is_connect_notice(target: &str, body: &str) -> bool {
    if target != "*" {
        return false;
    }
    let body = body.trim_start_matches("***").trim_start();
    body == "Checking Ident"
        || body == "No Ident response"
        || body.starts_with("Looking up your hostname")
        || body.starts_with("Found your hostname")
        || body.starts_with("Couldn't look up your hostname")
}

/// Some servers send Latin-1 bytes in topics (Libera's channel list has such a
/// topic). With the encoding feature, UTF-8 decoding replaces invalid bytes
/// with U+FFFD instead of failing the connection.
fn connection_config(cfg: &accounts::AccountConfig) -> Config {
    Config {
        nickname: Some(cfg.nick.clone()),
        username: Some(cfg.nick.clone()),
        realname: Some(cfg.nick.clone()),
        server: Some(cfg.server.clone()),
        port: Some(cfg.port),
        use_tls: Some(cfg.tls),
        password: cfg.password.clone(),
        alt_nicks: vec![format!("{}_", cfg.nick), format!("{}__", cfg.nick)],
        encoding: Some("UTF-8".to_owned()),
        ..Config::default()
    }
}

fn capability_names(list: &str) -> Vec<String> {
    list.split_whitespace()
        .map(|token| token.trim_start_matches(['-', '~']))
        .map(|token| token.split('=').next().unwrap_or("").to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect()
}

fn strip_nick_prefix(token: &str) -> &str {
    token.trim_start_matches(['@', '+', '%', '~', '&'])
}

fn is_error_for_join(response: Response) -> bool {
    matches!(
        response,
        Response::ERR_NOSUCHCHANNEL
            | Response::ERR_TOOMANYCHANNELS
            | Response::ERR_CHANNELISFULL
            | Response::ERR_INVITEONLYCHAN
            | Response::ERR_BANNEDFROMCHAN
            | Response::ERR_BADCHANNELKEY
    )
}

fn resolve_pending_join(
    pending: &mut HashMap<String, PendingJoin>,
    channel: &str,
    result: Result<String, String>,
) {
    if let Some(entry) = pending.remove(&accounts::case_key(channel)) {
        for waiter in entry.waiters {
            let _ = waiter.send(result.clone());
        }
    }
}

fn resolve_all_pending(
    joins: &mut HashMap<String, PendingJoin>,
    list: &mut Option<PendingList>,
    whois: &mut Option<PendingWhois>,
    names: &mut Option<PendingNames>,
    nick: &mut Option<PendingNick>,
    message: &str,
) {
    for (_, entry) in joins.drain() {
        for waiter in entry.waiters {
            let _ = waiter.send(Err(message.to_owned()));
        }
    }
    if let Some(entry) = list.take() {
        let _ = entry.reply.send(Err(message.to_owned()));
    }
    if let Some(entry) = whois.take() {
        let _ = entry.reply.send(Err(message.to_owned()));
    }
    if let Some(entry) = names.take() {
        let _ = entry.reply.send(Err(message.to_owned()));
    }
    if let Some(entry) = nick.take() {
        let _ = entry.reply.send(Err(message.to_owned()));
    }
}

/// Splits a raw IRC command line into the command and its arguments. A
/// parameter starting with `:` is the trailing parameter and keeps its spaces.
fn parse_raw_line(line: &str) -> Result<(String, Vec<String>), String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("the IRC command is empty".into());
    }
    if trimmed.contains(['\r', '\n']) {
        return Err("an IRC command cannot contain line breaks".into());
    }
    let mut rest = trimmed;
    let command = match rest.find(char::is_whitespace) {
        Some(index) => {
            let command = rest[..index].to_owned();
            rest = rest[index..].trim_start();
            command
        }
        None => {
            let command = rest.to_owned();
            rest = "";
            command
        }
    };
    if command.is_empty()
        || command.len() > 32
        || !command.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Err(format!("not a valid IRC command: {command:?}"));
    }
    let mut args = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        if let Some(trailing) = rest.strip_prefix(':') {
            args.push(trailing.to_owned());
            break;
        }
        match rest.find(char::is_whitespace) {
            Some(index) => {
                args.push(rest[..index].to_owned());
                rest = &rest[index..];
            }
            None => {
                args.push(rest.to_owned());
                break;
            }
        }
    }
    Ok((command.to_ascii_uppercase(), args))
}

fn valid_nick(nick: &str) -> bool {
    !nick.is_empty()
        && nick.len() <= 30
        && !nick
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '#' | '&' | ':' | ','))
}

/// A direct-chat target must not look like a channel, a status-prefixed
/// channel or carry extra IRC parameters.
fn valid_direct_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 64
        && !target
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '#' | '&' | '!' | '+' | '%' | '@' | '~'))
        && !target.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '#' | '&' | ':' | ',' | '!' | '@')
        })
}

/// Channel names in a local raw `JOIN` command, so the matching server echo
/// can be accepted. `JOIN 0` (leave all) names no channel.
fn raw_join_channels(command: &str, args: &[String]) -> Vec<String> {
    if !command.eq_ignore_ascii_case("JOIN") {
        return Vec::new();
    }
    let Some(list) = args.first() else {
        return Vec::new();
    };
    if list == "0" {
        return Vec::new();
    }
    list.split(',')
        .filter_map(|part| accounts::normalize_channel(part).ok())
        .collect()
}

/// Adds a WHOIS line while the reply is still under the size limit.
fn whois_push(entry: &mut PendingWhois, line: String) {
    if entry.lines.len() < MAX_WHOIS_LINES {
        entry.lines.push(line);
    }
}

fn whois_target(args: &[String]) -> Option<&str> {
    args.get(1).map(String::as_str)
}

fn whois_matches(pending: &Option<PendingWhois>, args: &[String]) -> bool {
    pending.as_ref().is_some_and(|entry| {
        whois_target(args)
            .is_some_and(|nick| accounts::case_key(nick) == accounts::case_key(&entry.nick))
    })
}

async fn run_connection(
    shared: &Arc<Shared>,
    rx: &mut mpsc::Receiver<Request>,
) -> (Result<(), String>, bool) {
    let cfg = shared.config.lock().await.clone();
    let irc_config = connection_config(&cfg);

    let mut client = match tokio::time::timeout(
        Duration::from_secs(20),
        Client::from_config(irc_config),
    )
    .await
    {
        Ok(Ok(client)) => client,
        Ok(Err(error)) => {
            return (
                Err(format!(
                    "cannot connect to {}:{}: {error}",
                    cfg.server, cfg.port
                )),
                false,
            )
        }
        Err(_) => {
            return (
                Err(format!(
                    "connecting to {}:{} timed out",
                    cfg.server, cfg.port
                )),
                false,
            )
        }
    };
    let mut stream = match client.stream() {
        Ok(stream) => stream,
        Err(error) => {
            return (Err(format!("cannot open the IRC stream: {error}")), false);
        }
    };
    let sender: Sender = client.sender();

    let mut current_nick = cfg.nick.clone();
    let mut available: HashSet<String> = HashSet::new();
    let mut cap_requested = false;
    let mut supports_typing = false;
    let mut sasl_in_progress = false;
    let mut sasl_sent = false;
    let mut identified = false;
    let mut registered = false;
    let mut was_connected = false;

    let mut pending_joins: HashMap<String, PendingJoin> = HashMap::new();
    let mut pending_list: Option<PendingList> = None;
    let mut pending_whois: Option<PendingWhois> = None;
    let mut pending_names: Option<PendingNames> = None;
    let mut pending_nick: Option<PendingNick> = None;
    let mut locally_requested: HashSet<String> = HashSet::new();
    let mut rejoining: HashSet<String> = HashSet::new();

    if let Err(error) = sender.send(IrcCommand::CAP(
        None,
        CapSubCommand::LS,
        Some("302".to_owned()),
        None,
    )) {
        return (
            Err(format!("cannot start capability negotiation: {error}")),
            false,
        );
    }

    let handshake_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await; // consume the immediate first tick

    let mut last_seen = Instant::now();
    let mut last_ping = Instant::now();

    loop {
        tokio::select! {
            incoming = stream.next() => {
                let message: Message = match incoming {
                    Some(Ok(message)) => message,
                    Some(Err(error)) => {
                        let hint = if !registered {
                            format!("the IRC login failed: {error}")
                        } else {
                            format!("the IRC connection failed: {error}")
                        };
                        resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                        return (Err(hint), was_connected);
                    }
                    None => {
                        resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                        return (Err("the IRC server closed the connection".into()), was_connected);
                    }
                };
                last_seen = Instant::now();
                let source_nick = message.source_nickname().map(str::to_owned);
                let server_time = envelope::timestamp_from_tags(&message.tags);

                match message.command {
                    IrcCommand::PING(token, _) => {
                        if let Err(error) = sender.send_pong(token) {
                            resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                            return (Err(format!("cannot answer the server ping: {error}")), was_connected);
                        }
                    }
                    IrcCommand::ERROR(text) => {
                        resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                        return (Err(format!("the IRC server closed the connection: {text}")), was_connected);
                    }
                    IrcCommand::CAP(_, sub, third, fourth) => {
                        let (list, more) = cap_fields(third, fourth);
                        match sub {
                            CapSubCommand::LS => {
                                for name in capability_names(&list) {
                                    available.insert(name);
                                }
                                if more {
                                    continue;
                                }
                                let mut wanted: Vec<&str> = Vec::new();
                                if available.contains("server-time") {
                                    wanted.push("server-time");
                                }
                                if available.contains("message-tags") {
                                    wanted.push("message-tags");
                                }
                                let server_has_sasl = available.contains("sasl");
                                if cfg.sasl_password.is_some() && !server_has_sasl {
                                    resolve_all_pending(
                                        &mut pending_joins,
                                        &mut pending_list,
                                        &mut pending_whois,
                                        &mut pending_names,
                                        &mut pending_nick,
                                        "the connection was closed",
                                    );
                                    return (
                                        Err("the IRC server does not support SASL authentication".into()),
                                        was_connected,
                                    );
                                }
                                let want_sasl = cfg.sasl_password.is_some() && server_has_sasl;
                                if want_sasl {
                                    wanted.push("sasl");
                                }
                                if wanted.is_empty() {
                                    if !identified {
                                        if let Err(error) = client.identify() {
                                            resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                                            return (Err(format!("cannot log in to the IRC server: {error}")), was_connected);
                                        }
                                        identified = true;
                                    }
                                } else {
                                    cap_requested = true;
                                    if let Err(error) = sender.send(IrcCommand::CAP(
                                        None,
                                        CapSubCommand::REQ,
                                        None,
                                        Some(wanted.join(" ")),
                                    )) {
                                        resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                                        return (Err(format!("cannot request IRC capabilities: {error}")), was_connected);
                                    }
                                }
                            }
                            CapSubCommand::ACK => {
                                let granted = capability_names(&list);
                                let sasl_granted = granted.iter().any(|name| name == "sasl" || name == "sasl=plain");
                                if granted.iter().any(|name| name == "message-tags") {
                                    supports_typing = true;
                                }
                                if cfg.sasl_password.is_some() {
                                    if !sasl_granted {
                                        resolve_all_pending(
                                            &mut pending_joins,
                                            &mut pending_list,
                                            &mut pending_whois,
                                            &mut pending_names,
                                            &mut pending_nick,
                                            "the connection was closed",
                                        );
                                        return (
                                            Err("the IRC server did not grant SASL authentication".into()),
                                            was_connected,
                                        );
                                    }
                                    if let Err(error) = sender.send(IrcCommand::AUTHENTICATE("PLAIN".to_owned())) {
                                        resolve_all_pending(
                                            &mut pending_joins,
                                            &mut pending_list,
                                            &mut pending_whois,
                                            &mut pending_names,
                                            &mut pending_nick,
                                            "the connection was lost",
                                        );
                                        return (Err(format!("cannot start SASL authentication: {error}")), was_connected);
                                    }
                                    sasl_in_progress = true;
                                } else if !identified {
                                    if let Err(error) = client.identify() {
                                        resolve_all_pending(
                                            &mut pending_joins,
                                            &mut pending_list,
                                            &mut pending_whois,
                                            &mut pending_names,
                                            &mut pending_nick,
                                            "the connection was lost",
                                        );
                                        return (Err(format!("cannot log in to the IRC server: {error}")), was_connected);
                                    }
                                    identified = true;
                                }
                            }
                            CapSubCommand::NAK => {
                                if cfg.sasl_password.is_some() {
                                    resolve_all_pending(
                                        &mut pending_joins,
                                        &mut pending_list,
                                        &mut pending_whois,
                                        &mut pending_names,
                                        &mut pending_nick,
                                        "the connection was closed",
                                    );
                                    return (
                                        Err("the IRC server rejected the requested capabilities; SASL authentication is required".into()),
                                        was_connected,
                                    );
                                }
                                eprintln!(
                                    "corvus-irc: {}",
                                    safe_log(&format!(
                                        "the server rejected the requested capabilities ({list})"
                                    ))
                                );
                                if !identified {
                                    if let Err(error) = client.identify() {
                                        resolve_all_pending(
                                            &mut pending_joins,
                                            &mut pending_list,
                                            &mut pending_whois,
                                            &mut pending_names,
                                            &mut pending_nick,
                                            "the connection was lost",
                                        );
                                        return (Err(format!("cannot log in to the IRC server: {error}")), was_connected);
                                    }
                                    identified = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    IrcCommand::AUTHENTICATE(data) => {
                        if sasl_in_progress && data == "+" {
                            sasl_in_progress = false;
                            let password = cfg.sasl_password.clone().unwrap_or_default();
                            let payload = base64::engine::general_purpose::STANDARD
                                .encode(format!("\0{}\0{}", cfg.nick, password));
                            let mut chunks: Vec<String> = payload
                                .as_bytes()
                                .chunks(400)
                                .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                                .collect();
                            if chunks.is_empty() {
                                chunks.push(String::new());
                            }
                            let last_was_full = chunks.last().map(|chunk| chunk.len() == 400).unwrap_or(false);
                            for chunk in chunks {
                                if let Err(error) = sender.send(IrcCommand::AUTHENTICATE(chunk)) {
                                    resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                                    return (Err(format!("cannot send the SASL response: {error}")), was_connected);
                                }
                            }
                            if last_was_full {
                                let _ = sender.send(IrcCommand::AUTHENTICATE("+".to_owned()));
                            }
                            sasl_sent = true;
                        }
                    }
                    IrcCommand::PRIVMSG(target, body) => {
                        let Some(nick) = source_nick.clone() else { continue };
                        if nick.eq_ignore_ascii_case(&current_nick) {
                            continue;
                        }
                        let Some(body) = envelope::clean_body(&body) else { continue };
                        let ts_ms = server_time.unwrap_or_else(envelope::now_ms);
                        let group = if envelope::is_channel(&target) {
                            let state = shared.state.lock().await;
                            Some(
                                state
                                    .channels
                                    .get(&accounts::case_key(&target))
                                    .map(|channel| channel.name.clone())
                                    .unwrap_or_else(|| target.clone()),
                            )
                        } else {
                            None
                        };
                        let incoming = envelope::Incoming {
                            group,
                            sender_nick: nick.clone(),
                            sender_key: envelope::sender_key(&nick),
                            body,
                            ts_ms,
                        };
                        if let Some(envelope) = incoming.to_envelope() {
                            notify(shared, "receive", json!({"envelope": envelope})).await;
                        }
                    }
                    IrcCommand::NOTICE(target, body) => {
                        let nick = source_nick
                            .clone()
                            .unwrap_or_else(|| "server".to_owned());
                        if nick.eq_ignore_ascii_case(&current_nick) {
                            continue;
                        }
                        let Some(body) = envelope::clean_body(&body) else { continue };
                        let body = body.trim();
                        if body.is_empty() {
                            continue;
                        }
                        if !registered
                            && source_nick.is_none()
                            && is_connect_notice(&target, body)
                        {
                            continue;
                        }
                        let ts_ms = server_time.unwrap_or_else(envelope::now_ms);
                        let group = if envelope::is_channel(&target) {
                            let state = shared.state.lock().await;
                            Some(
                                state
                                    .channels
                                    .get(&accounts::case_key(&target))
                                    .map(|channel| channel.name.clone())
                                    .unwrap_or_else(|| target.clone()),
                            )
                        } else {
                            None
                        };
                        let incoming = envelope::Incoming {
                            group,
                            sender_nick: nick.clone(),
                            sender_key: envelope::sender_key(&nick),
                            body: format!("[notice] {body}"),
                            ts_ms,
                        };
                        if let Some(envelope) = incoming.to_envelope() {
                            notify(shared, "receive", json!({"envelope": envelope})).await;
                        }
                    }
                    IrcCommand::JOIN(channels, _, _) => {
                        let Some(nick) = source_nick.clone() else { continue };
                        let ours = nick.eq_ignore_ascii_case(&current_nick);
                        let mut changed = false;
                        for channel in channels.split(',') {
                            let channel = channel.trim();
                            let Ok(channel) = accounts::normalize_channel(channel) else {
                                continue;
                            };
                            let lower = accounts::case_key(&channel);
                            let own_key = accounts::case_key(&nick);
                            if ours {
                                // Only accept a JOIN of our own nick when the local
                                // user asked for it (joinRoom, raw JOIN or re-join).
                                let was_local = locally_requested.remove(&lower);
                                let was_rejoin = rejoining.remove(&lower);
                                let requested = if let Some(entry) = pending_joins.get(&lower) {
                                    Some(entry.channel.clone())
                                } else if was_local || was_rejoin {
                                    Some(channel.clone())
                                } else {
                                    None
                                };
                                let Some(requested) = requested else {
                                    continue;
                                };
                                {
                                    let mut state = shared.state.lock().await;
                                    if !state.channels.contains_key(&lower)
                                        && state.channels.len() >= MAX_STATE_CHANNELS
                                    {
                                        drop(state);
                                        resolve_pending_join(
                                            &mut pending_joins,
                                            &channel,
                                            Err("too many channels".into()),
                                        );
                                        continue;
                                    }
                                    let entry = state
                                        .channels
                                        .entry(lower.clone())
                                        .or_insert_with(|| ChannelView::new(&channel));
                                    if entry.name.is_empty() {
                                        entry.name = channel.clone();
                                    }
                                    if entry.members.len() < MAX_CHANNEL_MEMBERS
                                        || entry.members.contains_key(&own_key)
                                    {
                                        entry.members.insert(own_key, nick.clone());
                                    }
                                }
                                remember_channel(shared, &requested).await;
                                resolve_pending_join(
                                    &mut pending_joins,
                                    &channel,
                                    Ok(channel.clone()),
                                );
                                changed = true;
                            } else {
                                let mut state = shared.state.lock().await;
                                if let Some(entry) = state.channels.get_mut(&lower) {
                                    let can_insert = entry.members.len() < MAX_CHANNEL_MEMBERS
                                        || entry.members.contains_key(&own_key);
                                    if can_insert
                                        && entry.members.insert(own_key, nick.clone()).is_none()
                                    {
                                        changed = true;
                                    }
                                }
                            }
                        }
                        if changed {
                            notify_rooms(shared).await;
                        }
                    }
                    IrcCommand::PART(channels, _) => {
                        let Some(nick) = source_nick.clone() else { continue };
                        let ours = nick.eq_ignore_ascii_case(&current_nick);
                        let mut changed = false;
                        for channel in channels.split(',') {
                            let channel = channel.trim();
                            let Ok(channel) = accounts::normalize_channel(channel) else {
                                continue;
                            };
                            let lower = accounts::case_key(&channel);
                            let mut removed_own = false;
                            {
                                let mut state = shared.state.lock().await;
                                if ours {
                                    removed_own = state.channels.remove(&lower).is_some();
                                    changed |= removed_own;
                                } else if let Some(entry) = state.channels.get_mut(&lower) {
                                    if entry.members.remove(&accounts::case_key(&nick)).is_some() {
                                        changed = true;
                                    }
                                }
                            }
                            if removed_own {
                                forget_channel(shared, &channel).await;
                            }
                        }
                        if changed {
                            notify_rooms(shared).await;
                        }
                    }
                    IrcCommand::KICK(channel, target, _) => {
                        let target_nick = target;
                        let ours = target_nick.eq_ignore_ascii_case(&current_nick);
                        let Ok(channel) = accounts::normalize_channel(&channel) else {
                            continue;
                        };
                        let lower = accounts::case_key(&channel);
                        let mut removed_own = false;
                        let mut changed = false;
                        {
                            let mut state = shared.state.lock().await;
                            if ours {
                                removed_own = state.channels.remove(&lower).is_some();
                                changed = removed_own;
                            } else if let Some(entry) = state.channels.get_mut(&lower) {
                                if entry
                                    .members
                                    .remove(&accounts::case_key(&target_nick))
                                    .is_some()
                                {
                                    changed = true;
                                }
                            }
                        }
                        if removed_own {
                            forget_channel(shared, &channel).await;
                        }
                        if changed {
                            notify_rooms(shared).await;
                        }
                    }
                    IrcCommand::QUIT(_) => {
                        let Some(nick) = source_nick.clone() else { continue };
                        let lower_nick = accounts::case_key(&nick);
                        let mut changed = false;
                        {
                            let mut state = shared.state.lock().await;
                            for channel in state.channels.values_mut() {
                                if channel.members.remove(&lower_nick).is_some() {
                                    changed = true;
                                }
                            }
                        }
                        if changed {
                            notify_rooms(shared).await;
                        }
                    }
                    IrcCommand::NICK(new_nick) => {
                        let Some(old_nick) = source_nick.clone() else { continue };
                        let ours = old_nick.eq_ignore_ascii_case(&current_nick);
                        let old_lower = accounts::case_key(&old_nick);
                        let mut changed = false;
                        {
                            let mut state = shared.state.lock().await;
                            for channel in state.channels.values_mut() {
                                if channel.members.remove(&old_lower).is_some() {
                                    if channel.members.len() < MAX_CHANNEL_MEMBERS
                                        || channel
                                            .members
                                            .contains_key(&accounts::case_key(&new_nick))
                                    {
                                        channel.members.insert(
                                            accounts::case_key(&new_nick),
                                            new_nick.clone(),
                                        );
                                    }
                                    changed = true;
                                }
                            }
                            if ours {
                                state.nickname = new_nick.clone();
                            }
                        }
                        if ours {
                            current_nick = new_nick.clone();
                            if let Some(entry) = pending_nick.take() {
                                let _ = entry.reply.send(Ok(new_nick.clone()));
                            }
                            match accounts::validate_nick(&new_nick) {
                                Ok(nick) => {
                                    let mut config = shared.config.lock().await;
                                    if config.nick != nick {
                                        config.nick = nick;
                                        if let Err(error) = accounts::save_config(&config) {
                                            eprintln!("corvus-irc: {}", safe_log(&error));
                                        }
                                    }
                                }
                                Err(_) => {
                                    eprintln!(
                                        "corvus-irc: the IRC server sent an invalid nickname; keeping the stored one"
                                    );
                                }
                            }
                        }
                        if changed {
                            notify_rooms(shared).await;
                        }
                    }
                    IrcCommand::TOPIC(channel, Some(topic)) => {
                        let lower = accounts::case_key(&channel);
                        let mut changed = false;
                        {
                            let mut state = shared.state.lock().await;
                            if let Some(entry) = state.channels.get_mut(&lower) {
                                if entry.topic != topic {
                                    entry.topic = topic;
                                    changed = true;
                                }
                            }
                        }
                        if changed {
                            notify_rooms(shared).await;
                        }
                    }
                    IrcCommand::Response(response, args) => {
                        match response {
                            Response::RPL_WELCOME => {
                                registered = true;
                                was_connected = true;
                                if let Some(nick) = args.first().filter(|nick| !nick.is_empty()) {
                                    current_nick = nick.clone();
                                }
                                let channels = shared.config.lock().await.channels.clone();
                                rejoining = channels
                                    .iter()
                                    .map(|channel| accounts::case_key(channel))
                                    .collect();
                                {
                                    let mut state = shared.state.lock().await;
                                    state.connected = true;
                                    state.nickname = current_nick.clone();
                                    state.supports_typing = supports_typing;
                                    state.channels.clear();
                                }
                                for channel in channels {
                                    if let Err(error) = sender.send(IrcCommand::JOIN(channel.clone(), None, None)) {
                                        rejoining.remove(&accounts::case_key(&channel));
                                        eprintln!(
                                            "corvus-irc: {}",
                                            safe_log(&format!("cannot join {channel}: {error}"))
                                        );
                                    }
                                }
                            }
                            Response::RPL_LOGGEDIN => {}
                            Response::RPL_SASLSUCCESS => {
                                sasl_sent = false;
                                if !identified {
                                    if let Err(error) = client.identify() {
                                        resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                                        return (Err(format!("cannot log in to the IRC server: {error}")), was_connected);
                                    }
                                    identified = true;
                                }
                            }
                            Response::ERR_SASLFAIL
                            | Response::ERR_SASLTOOLONG
                            | Response::ERR_SASLABORT
                            | Response::ERR_SASLALREADY => {
                                if sasl_sent || sasl_in_progress {
                                    let detail = args.last().cloned().unwrap_or_default();
                                    resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                                    return (
                                        Err(format!("SASL authentication failed: {detail}")),
                                        was_connected,
                                    );
                                }
                            }
                            Response::ERR_PASSWDMISMATCH | Response::ERR_YOUREBANNEDCREEP => {
                                if !registered {
                                    let detail = args.last().cloned().unwrap_or_default();
                                    resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                                    return (Err(format!("the IRC server refused the login: {detail}")), was_connected);
                                }
                            }
                            Response::ERR_UNKNOWNCOMMAND => {
                                if !identified && !cap_requested && !sasl_sent {
                                    if cfg.sasl_password.is_some() {
                                        resolve_all_pending(
                                            &mut pending_joins,
                                            &mut pending_list,
                                            &mut pending_whois,
                                            &mut pending_names,
                                            &mut pending_nick,
                                            "the connection was closed",
                                        );
                                        return (
                                            Err("the IRC server does not support SASL authentication".into()),
                                            was_connected,
                                        );
                                    }
                                    if let Err(error) = client.identify() {
                                        resolve_all_pending(
                                            &mut pending_joins,
                                            &mut pending_list,
                                            &mut pending_whois,
                                            &mut pending_names,
                                            &mut pending_nick,
                                            "the connection was lost",
                                        );
                                        return (Err(format!("cannot log in to the IRC server: {error}")), was_connected);
                                    }
                                    identified = true;
                                }
                            }
                            Response::RPL_LIST => {
                                if let Some(entry) = pending_list.as_mut() {
                                    if args.len() >= 3 && entry.entries.len() < MAX_LIST_ENTRIES {
                                        let name = args[1].clone();
                                        let users = args[2].parse::<u64>().unwrap_or(0);
                                        let topic = args.get(3).cloned().unwrap_or_default();
                                        entry.entries.push(json!({
                                            "name": name,
                                            "users": users,
                                            "topic": topic,
                                        }));
                                    }
                                }
                            }
                            Response::RPL_LISTEND => {
                                if let Some(entry) = pending_list.take() {
                                    let mut entries = entry.entries;
                                    entries.sort_by(|a, b| {
                                        let a_users = a.get("users").and_then(Value::as_u64).unwrap_or(0);
                                        let b_users = b.get("users").and_then(Value::as_u64).unwrap_or(0);
                                        b_users.cmp(&a_users).then_with(|| {
                                            let a_name = a.get("name").and_then(Value::as_str).unwrap_or("");
                                            let b_name = b.get("name").and_then(Value::as_str).unwrap_or("");
                                            a_name
                                                .to_ascii_lowercase()
                                                .cmp(&b_name.to_ascii_lowercase())
                                        })
                                    });
                                    let _ = entry.reply.send(Ok(json!({"channels": entries})));
                                }
                            }
                            Response::RPL_WHOISUSER => {
                                if whois_matches(&pending_whois, &args) {
                                    if let Some(entry) = pending_whois.as_mut() {
                                        let nick = args.get(1).cloned().unwrap_or_default();
                                        let user = args.get(2).cloned().unwrap_or_default();
                                        let host = args.get(3).cloned().unwrap_or_default();
                                        let realname = args.get(5).cloned().unwrap_or_default();
                                        let line = if realname.is_empty() {
                                            format!("{nick} is {user}@{host}")
                                        } else {
                                            format!("{nick} is {user}@{host} ({realname})")
                                        };
                                        whois_push(entry, line);
                                    }
                                }
                            }
                            Response::RPL_WHOISSERVER => {
                                if whois_matches(&pending_whois, &args) {
                                    if let Some(entry) = pending_whois.as_mut() {
                                        let server = args.get(2).cloned().unwrap_or_default();
                                        let info = args.get(3).cloned().unwrap_or_default();
                                        let line = if info.is_empty() {
                                            format!("Server: {server}")
                                        } else {
                                            format!("Server: {server} ({info})")
                                        };
                                        whois_push(entry, line);
                                    }
                                }
                            }
                            Response::RPL_WHOISOPERATOR => {
                                if whois_matches(&pending_whois, &args) {
                                    if let Some(entry) = pending_whois.as_mut() {
                                        let detail = args.last().cloned().unwrap_or_default();
                                        whois_push(
                                            entry,
                                            if detail.is_empty() {
                                                "IRC operator".to_owned()
                                            } else {
                                                detail
                                            },
                                        );
                                    }
                                }
                            }
                            Response::RPL_WHOISCHANNELS => {
                                if whois_matches(&pending_whois, &args) {
                                    if let Some(entry) = pending_whois.as_mut() {
                                        let channels = args.last().cloned().unwrap_or_default();
                                        if !channels.is_empty() {
                                            whois_push(entry, format!("Channels: {channels}"));
                                        }
                                    }
                                }
                            }
                            Response::RPL_WHOISIDLE => {
                                if whois_matches(&pending_whois, &args) {
                                    if let Some(entry) = pending_whois.as_mut() {
                                        let idle = args.get(2).cloned().unwrap_or_default();
                                        let signon = args.get(3).cloned().unwrap_or_default();
                                        let mut line = format!("Idle: {idle} seconds");
                                        if !signon.is_empty() {
                                            line.push_str(&format!(", signed on {signon}"));
                                        }
                                        whois_push(entry, line);
                                    }
                                }
                            }
                            Response::RPL_AWAY => {
                                if whois_matches(&pending_whois, &args) {
                                    if let Some(entry) = pending_whois.as_mut() {
                                        let away = args.last().cloned().unwrap_or_default();
                                        if !away.is_empty() {
                                            whois_push(entry, format!("Away: {away}"));
                                        }
                                    }
                                }
                            }
                            Response::RPL_WHOISCERTFP => {
                                if whois_matches(&pending_whois, &args) {
                                    if let Some(entry) = pending_whois.as_mut() {
                                        let detail = args.last().cloned().unwrap_or_default();
                                        if !detail.is_empty() {
                                            whois_push(entry, detail);
                                        }
                                    }
                                }
                            }
                            Response::RPL_ENDOFWHOIS => {
                                if whois_matches(&pending_whois, &args) {
                                    if let Some(entry) = pending_whois.take() {
                                        let _ = entry.reply.send(Ok(json!({
                                            "nick": entry.nick,
                                            "lines": entry.lines,
                                        })));
                                    }
                                }
                            }
                            Response::ERR_NOSUCHNICK => {
                                if whois_matches(&pending_whois, &args) {
                                    if let Some(entry) = pending_whois.take() {
                                        let detail = args.last().cloned().unwrap_or_default();
                                        let message = if detail.is_empty() {
                                            format!("no user named {}", entry.nick)
                                        } else {
                                            format!("{}: {detail}", entry.nick)
                                        };
                                        let _ = entry.reply.send(Err(message));
                                    }
                                }
                            }
                            Response::ERR_ERRONEOUSNICKNAME
                            | Response::ERR_NICKNAMEINUSE
                            | Response::ERR_NICKCOLLISION
                            | Response::ERR_NONICKNAMEGIVEN => {
                                if let Some(entry) = pending_nick.take() {
                                    let detail = args.last().cloned().unwrap_or_default();
                                    let message = if detail.is_empty() {
                                        format!("cannot change the nickname to {}", entry.nick)
                                    } else {
                                        format!("cannot change the nickname to {}: {detail}", entry.nick)
                                    };
                                    let _ = entry.reply.send(Err(message));
                                }
                            }
                            Response::RPL_TOPIC => {
                                if args.len() >= 3 {
                                    let channel = args[1].clone();
                                    let topic = args[2].clone();
                                    let lower = accounts::case_key(&channel);
                                    let mut changed = false;
                                    {
                                        let mut state = shared.state.lock().await;
                                        if let Some(entry) = state.channels.get_mut(&lower) {
                                            if entry.topic != topic {
                                                entry.topic = topic;
                                                changed = true;
                                            }
                                        }
                                    }
                                    if changed {
                                        notify_rooms(shared).await;
                                    }
                                }
                            }
                            Response::RPL_NAMREPLY => {
                                if args.len() >= 4 {
                                    let channel = args[2].clone();
                                    let names = args[3].clone();
                                    let lower = accounts::case_key(&channel);
                                    let mut changed = false;
                                    {
                                        let mut state = shared.state.lock().await;
                                        if let Some(entry) = state.channels.get_mut(&lower) {
                                            for token in names.split_whitespace() {
                                                let nick = strip_nick_prefix(token);
                                                if nick.is_empty() {
                                                    continue;
                                                }
                                                let key = accounts::case_key(nick);
                                                if !entry.members.contains_key(&key)
                                                    && entry.members.len() < MAX_CHANNEL_MEMBERS
                                                {
                                                    entry.members.insert(key, nick.to_owned());
                                                    changed = true;
                                                }
                                            }
                                        }
                                    }
                                    if let Some(entry) = pending_names.as_mut() {
                                        if entry.channel.is_empty()
                                            || accounts::case_key(&entry.channel) == lower
                                        {
                                            for token in names.split_whitespace() {
                                                let nick = strip_nick_prefix(token);
                                                if !nick.is_empty()
                                                    && entry.names.len() < MAX_NAMES_ENTRIES
                                                {
                                                    entry.names.push(nick.to_owned());
                                                }
                                            }
                                        }
                                    }
                                    if changed {
                                        notify_rooms(shared).await;
                                    }
                                }
                            }
                            Response::RPL_ENDOFNAMES => {
                                let channel = args.get(1).cloned().unwrap_or_default();
                                let matches = pending_names.as_ref().is_some_and(|entry| {
                                    entry.channel.is_empty()
                                        || accounts::case_key(&entry.channel)
                                            == accounts::case_key(&channel)
                                });
                                if matches {
                                    if let Some(entry) = pending_names.take() {
                                        let mut names = entry.names;
                                        names.sort_by_key(|name| name.to_ascii_lowercase());
                                        names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
                                        let resolved = if entry.channel.is_empty() {
                                            channel
                                        } else {
                                            entry.channel
                                        };
                                        let _ = entry.reply.send(Ok(json!({
                                            "channel": resolved,
                                            "names": names,
                                        })));
                                    }
                                }
                            }
                            other if is_error_for_join(other) && !registered => {}
                            other if is_error_for_join(other) => {
                                let channel = args.get(1).cloned().unwrap_or_default();
                                let detail = args.last().cloned().unwrap_or_default();
                                let message = if detail.is_empty() {
                                    format!("the server refused to join {channel}")
                                } else {
                                    format!("cannot join {channel}: {detail}")
                                };
                                let known = pending_joins.contains_key(&accounts::case_key(&channel));
                                if known {
                                    resolve_pending_join(&mut pending_joins, &channel, Err(message));
                                } else {
                                    eprintln!("corvus-irc: {}", safe_log(&message));
                                }
                            }
                            _ => {}
                        }
                    }
                    IrcCommand::Raw(command, args)
                        if command.chars().all(|c| c.is_ascii_digit())
                            && whois_matches(&pending_whois, &args) =>
                    {
                        if let Some(entry) = pending_whois.as_mut() {
                            match command.as_str() {
                                "330" => {
                                    if let Some(account) = args.get(2) {
                                        whois_push(entry, format!("Logged in as: {account}"));
                                    }
                                }
                                "338" | "378" => {
                                    let detail = args.last().cloned().unwrap_or_default();
                                    if !detail.is_empty() {
                                        whois_push(entry, detail);
                                    }
                                }
                                "671" => {
                                    whois_push(entry, "Secure connection".to_owned());
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            request = rx.recv() => {
                let Some(request) = request else { return (Ok(()), was_connected); };
                if matches!(request, Request::Quit) {
                    let _ = sender.send_quit("Leaving");
                    resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was closed",
                            );
                    return (Ok(()), was_connected);
                }
                if !registered {
                    fail_request(request, "not connected to the IRC server");
                    continue;
                }
                match request {
                    Request::Send { group, recipient, text, action, reply } => {
                        let target = if let Some(channel) = group {
                            let lower = accounts::case_key(&channel);
                            let state = shared.state.lock().await;
                            match state.channels.get(&lower) {
                                Some(entry) => entry.name.clone(),
                                None => {
                                    let _ = reply.send(Err(format!("not in channel {channel}")));
                                    continue;
                                }
                            }
                        } else {
                            let Some(recipient) = recipient else {
                                let _ = reply.send(Err("no recipient".into()));
                                continue;
                            };
                            let nick = recipient
                                .strip_prefix("irc:")
                                .unwrap_or(recipient.as_str())
                                .trim()
                                .to_owned();
                            if !valid_direct_target(&nick) {
                                let _ = reply.send(Err(format!("not a valid nick: {recipient:?}")));
                                continue;
                            }
                            // The server keeps the spelling the user gave; the
                            // conversation key is lower-case, which IRC accepts.
                            nick
                        };
                        let pieces = envelope::split_message(&text, if action { 380 } else { 400 });
                        if pieces.is_empty() {
                            let _ = reply.send(Err("the message is empty".into()));
                            continue;
                        }
                        let mut failed = None;
                        for piece in &pieces {
                            let body = if action {
                                format!("\u{1}ACTION {piece}\u{1}")
                            } else {
                                piece.clone()
                            };
                            if let Err(error) = sender.send(IrcCommand::PRIVMSG(target.clone(), body)) {
                                failed = Some(format!("the message was not sent: {error}"));
                                break;
                            }
                        }
                        match failed {
                            Some(error) => {
                                let _ = reply.send(Err(error));
                            }
                            None => {
                                let _ = reply.send(Ok(json!({"timestamp": envelope::now_ms()})));
                            }
                        }
                    }
                    Request::Join { channel, key, reply } => {
                        let lower = accounts::case_key(&channel);
                        let existing = {
                            let state = shared.state.lock().await;
                            state.channels.get(&lower).map(|entry| entry.name.clone())
                        };
                        if let Some(name) = existing {
                            remember_channel(shared, &channel).await;
                            let _ = reply.send(Ok(name));
                            continue;
                        }
                        if let Some(entry) = pending_joins.get_mut(&lower) {
                            entry.waiters.push(reply);
                            continue;
                        }
                        if let Err(error) = sender.send(IrcCommand::JOIN(channel.clone(), key, None)) {
                            let _ = reply.send(Err(format!("cannot join {channel}: {error}")));
                            continue;
                        }
                        pending_joins.insert(
                            lower,
                            PendingJoin {
                                channel,
                                waiters: vec![reply],
                                deadline: tokio::time::Instant::now() + Duration::from_secs(15),
                            },
                        );
                    }
                    Request::Leave { channel, reason, reply } => {
                        let lower = accounts::case_key(&channel);
                        let existing = {
                            let mut state = shared.state.lock().await;
                            state.channels.remove(&lower).map(|entry| entry.name)
                        };
                        if let Some(name) = existing {
                            if let Err(error) = sender.send(IrcCommand::PART(name.clone(), reason)) {
                                let _ = reply.send(Err(format!("cannot leave {name}: {error}")));
                                continue;
                            }
                            forget_channel(shared, &name).await;
                            notify_rooms(shared).await;
                            let _ = reply.send(Ok(()));
                        } else {
                            forget_channel(shared, &channel).await;
                            let _ = reply.send(Ok(()));
                        }
                    }
                    Request::Topic { channel, topic, reply } => {
                        let lower = accounts::case_key(&channel);
                        let canonical = {
                            let state = shared.state.lock().await;
                            state.channels.get(&lower).map(|entry| entry.name.clone())
                        };
                        let Some(canonical) = canonical else {
                            let _ = reply.send(Err(format!("not in channel {channel}")));
                            continue;
                        };
                        if let Err(error) = sender.send(IrcCommand::TOPIC(canonical.clone(), Some(topic.clone()))) {
                            let _ = reply.send(Err(format!("cannot set the topic: {error}")));
                            continue;
                        }
                        {
                            let mut state = shared.state.lock().await;
                            if let Some(entry) = state.channels.get_mut(&lower) {
                                entry.topic = topic;
                            }
                        }
                        notify_rooms(shared).await;
                        let _ = reply.send(Ok(()));
                    }
                    Request::List { reply } => {
                        if pending_list.is_some() {
                            let _ = reply.send(Err("the channel list is already loading".into()));
                            continue;
                        }
                        if let Err(error) = sender.send(IrcCommand::LIST(None, None)) {
                            let _ = reply.send(Err(format!("cannot read the channel list: {error}")));
                            continue;
                        }
                        pending_list = Some(PendingList {
                            entries: Vec::new(),
                            reply,
                            deadline: tokio::time::Instant::now() + Duration::from_secs(30),
                        });
                    }
                    Request::Whois { nick, reply } => {
                        if pending_whois.is_some() {
                            let _ = reply.send(Err("a WHOIS request is already running".into()));
                            continue;
                        }
                        if let Err(error) = sender.send(IrcCommand::WHOIS(None, nick.clone())) {
                            let _ = reply.send(Err(format!("cannot query {nick}: {error}")));
                            continue;
                        }
                        pending_whois = Some(PendingWhois {
                            nick,
                            lines: Vec::new(),
                            reply,
                            deadline: tokio::time::Instant::now() + Duration::from_secs(15),
                        });
                    }
                    Request::Names { channel, reply } => {
                        if pending_names.is_some() {
                            let _ = reply.send(Err("a NAMES request is already running".into()));
                            continue;
                        }
                        if let Err(error) = sender.send(IrcCommand::NAMES(channel.clone(), None)) {
                            let _ = reply.send(Err(format!("cannot list the names: {error}")));
                            continue;
                        }
                        pending_names = Some(PendingNames {
                            channel: channel.unwrap_or_default(),
                            names: Vec::new(),
                            reply,
                            deadline: tokio::time::Instant::now() + Duration::from_secs(15),
                        });
                    }
                    Request::Nick { nick, reply } => {
                        if pending_nick.is_some() {
                            let _ = reply.send(Err("a nickname change is already running".into()));
                            continue;
                        }
                        if let Err(error) = sender.send(IrcCommand::NICK(nick.clone())) {
                            let _ = reply.send(Err(format!("cannot change the nickname: {error}")));
                            continue;
                        }
                        pending_nick = Some(PendingNick {
                            nick,
                            reply,
                            deadline: tokio::time::Instant::now() + Duration::from_secs(15),
                        });
                    }
                    Request::Command { line, reply } => {
                        let (command, args) = match parse_raw_line(&line) {
                            Ok(parsed) => parsed,
                            Err(error) => {
                                let _ = reply.send(Err(error));
                                continue;
                            }
                        };
                        for channel in raw_join_channels(&command, &args) {
                            if locally_requested.len() < MAX_STATE_CHANNELS {
                                locally_requested.insert(accounts::case_key(&channel));
                            }
                        }
                        match sender.send(IrcCommand::Raw(command, args)) {
                            Ok(()) => {
                                let _ = reply.send(Ok(()));
                            }
                            Err(error) => {
                                let _ = reply.send(Err(format!("cannot send the IRC command: {error}")));
                            }
                        }
                    }
                    Request::Typing { target, active, reply } => {
                        let typing = shared.state.lock().await.supports_typing;
                        if !typing {
                            let _ = reply.send(Err("the IRC server does not support typing notifications".into()));
                            continue;
                        }
                        let message = Message {
                            tags: Some(vec![Tag(
                                "+typing".to_owned(),
                                Some(if active { "active" } else { "done" }.to_owned()),
                            )]),
                            prefix: None,
                            command: IrcCommand::Raw("TAGMSG".to_owned(), vec![target]),
                        };
                        match sender.send(message) {
                            Ok(()) => {
                                let _ = reply.send(Ok(()));
                            }
                            Err(error) => {
                                let _ = reply.send(Err(format!("cannot send the typing notice: {error}")));
                            }
                        }
                    }
                    Request::Quit => {}
                }
            }
            _ = tick.tick() => {
                let now = tokio::time::Instant::now();
                let expired: Vec<String> = pending_joins
                    .iter()
                    .filter(|(_, entry)| entry.deadline <= now)
                    .map(|(key, _)| key.clone())
                    .collect();
                for key in expired {
                    if let Some(entry) = pending_joins.remove(&key) {
                        for waiter in entry.waiters {
                            let _ = waiter.send(Err(format!(
                                "the server did not answer the join for {}",
                                entry.channel
                            )));
                        }
                    }
                }
                if pending_list.as_ref().is_some_and(|entry| entry.deadline <= now) {
                    if let Some(entry) = pending_list.take() {
                        let _ = entry.reply.send(Err(
                            "the server did not send the channel list in time".into(),
                        ));
                    }
                }
                if pending_whois.as_ref().is_some_and(|entry| entry.deadline <= now) {
                    if let Some(entry) = pending_whois.take() {
                        let _ = entry.reply.send(Err(format!(
                            "the server did not answer the WHOIS for {}",
                            entry.nick
                        )));
                    }
                }
                if pending_names.as_ref().is_some_and(|entry| entry.deadline <= now) {
                    if let Some(entry) = pending_names.take() {
                        let _ = entry.reply.send(Err(
                            "the server did not send the names in time".into(),
                        ));
                    }
                }
                if pending_nick.as_ref().is_some_and(|entry| entry.deadline <= now) {
                    if let Some(entry) = pending_nick.take() {
                        let _ = entry.reply.send(Err(format!(
                            "the server did not answer the nickname change to {}",
                            entry.nick
                        )));
                    }
                }
                if registered {
                    if last_ping.elapsed() >= Duration::from_secs(90) {
                        let token = format!("corvus{}", envelope::now_ms());
                        if let Err(error) = sender.send(IrcCommand::PING(token, None)) {
                            resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection was lost",
                            );
                            return (Err(format!("cannot ping the IRC server: {error}")), was_connected);
                        }
                        last_ping = Instant::now();
                    }
                    if last_seen.elapsed() > Duration::from_secs(300) {
                        resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection timed out",
                            );
                        return (Err("the IRC connection timed out".into()), was_connected);
                    }
                }
            }
            _ = tokio::time::sleep_until(handshake_deadline), if !registered => {
                resolve_all_pending(
                                &mut pending_joins,
                                &mut pending_list,
                                &mut pending_whois,
                                &mut pending_names,
                                &mut pending_nick,
                                "the connection timed out",
                            );
                return (Err("the IRC server did not finish the login in time".into()), was_connected);
            }
        }
    }
}

/// The first string in a request field: either the value itself or the first
/// entry of an array (`"recipients": ["irc:alice"]`).
fn param<'a>(params: &'a Map<String, Value>, names: &[&str]) -> Option<&'a str> {
    for name in names {
        match params.get(*name) {
            Some(Value::String(text)) if !text.is_empty() => return Some(text),
            Some(Value::Array(list)) => {
                if let Some(text) = list.first().and_then(Value::as_str) {
                    if !text.is_empty() {
                        return Some(text);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

async fn dispatch(shared: &Arc<Shared>, method: &str, params: &Value) -> Result<Value, String> {
    let empty = Map::new();
    let params = match params {
        Value::Null => &empty,
        Value::Object(map) => map,
        _ => return Err("params must be a JSON object".into()),
    };
    match method {
        "send" => {
            if params
                .get("attachments")
                .and_then(Value::as_array)
                .map(|list| !list.is_empty())
                .unwrap_or(false)
            {
                return Err("attachments are not supported in IRC chats".into());
            }
            if params.get("viewOnce").and_then(Value::as_bool) == Some(true) {
                return Err("view-once messages are not supported in IRC chats".into());
            }
            if params
                .get("editTimestamp")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                > 0
            {
                return Err("editing messages is not supported in IRC chats".into());
            }
            let text = params
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if text.trim().is_empty() {
                return Err("the message is empty".into());
            }
            if text.contains(['\r', '\n']) {
                return Err("IRC messages cannot contain line breaks".into());
            }
            let group = match params.get("groupId").and_then(Value::as_str) {
                Some(raw) if !raw.is_empty() => {
                    let raw = raw.strip_prefix("g:").unwrap_or(raw);
                    Some(accounts::normalize_channel(raw)?)
                }
                _ => None,
            };
            let recipient = if group.is_some() {
                None
            } else {
                Some(
                    param(params, &["recipient", "recipients"])
                        .ok_or_else(|| "no recipient".to_string())?
                        .to_owned(),
                )
            };
            let action = params
                .get("action")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Send {
                    group,
                    recipient,
                    text,
                    action,
                    reply,
                })
                .await
                .map_err(|_| "the IRC connection is not running".to_string())?;
            answer
                .await
                .map_err(|_| "the connection was lost before the message was sent".to_string())?
        }
        "joinRoom" | "createRoom" => {
            let raw = param(params, &["roomId", "name", "channel"])
                .ok_or_else(|| "no channel given".to_string())?;
            let channel = accounts::normalize_channel(raw)?;
            let key = params
                .get("key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|key| !key.is_empty())
                .map(str::to_owned);
            if let Some(key) = &key {
                if key.contains([' ', '\t', '\r', '\n', ',']) {
                    return Err("not a valid channel key".into());
                }
            }
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Join {
                    channel,
                    key,
                    reply,
                })
                .await
                .map_err(|_| "the IRC connection is not running".to_string())?;
            let channel = answer.await.map_err(|_| {
                "the connection was lost before the channel was joined".to_string()
            })??;
            Ok(json!({"roomId": channel}))
        }
        "leaveRoom" => {
            let raw = param(params, &["roomId", "channel"])
                .ok_or_else(|| "no channel given".to_string())?;
            let channel = accounts::normalize_channel(raw)?;
            let reason = params
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|reason| !reason.is_empty())
                .map(str::to_owned);
            if let Some(reason) = &reason {
                if reason.contains(['\r', '\n']) {
                    return Err("the leave reason cannot contain line breaks".into());
                }
            }
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Leave {
                    channel,
                    reason,
                    reply,
                })
                .await
                .map_err(|_| "the IRC connection is not running".to_string())?;
            answer
                .await
                .map_err(|_| "the connection was lost before the channel was left".to_string())??;
            Ok(json!({}))
        }
        "updateRoom" => {
            let raw = param(params, &["roomId", "channel"])
                .ok_or_else(|| "no channel given".to_string())?;
            let channel = accounts::normalize_channel(raw)?;
            if let Some(name) = params.get("name").and_then(Value::as_str) {
                let renamed = accounts::normalize_channel(name)?;
                if accounts::case_key(&renamed) != accounts::case_key(&channel) {
                    return Err("channels cannot be renamed in IRC".into());
                }
            }
            let Some(topic) = params.get("topic").and_then(Value::as_str) else {
                return Err("only the topic can be changed in an IRC channel".into());
            };
            if topic.contains(['\r', '\n']) {
                return Err("the topic cannot contain line breaks".into());
            }
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Topic {
                    channel,
                    topic: topic.to_owned(),
                    reply,
                })
                .await
                .map_err(|_| "the IRC connection is not running".to_string())?;
            answer.await.map_err(|_| {
                "the connection was lost before the topic was changed".to_string()
            })??;
            Ok(json!({}))
        }
        "listChannels" | "listRooms" => {
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::List { reply })
                .await
                .map_err(|_| "the IRC connection is not running".to_string())?;
            let result = answer.await.map_err(|_| {
                "the connection was lost before the channel list arrived".to_string()
            })??;
            Ok(result)
        }
        "whois" => {
            let nick = param(params, &["nick", "target", "query"])
                .ok_or_else(|| "no nickname given".to_string())?
                .trim()
                .to_owned();
            if !valid_nick(&nick) {
                return Err(format!("not a valid nick: {nick:?}"));
            }
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Whois { nick, reply })
                .await
                .map_err(|_| "the IRC connection is not running".to_string())?;
            let result = answer
                .await
                .map_err(|_| "the connection was lost before the WHOIS arrived".to_string())??;
            Ok(result)
        }
        "names" => {
            let channel = match param(params, &["roomId", "channel", "name"]) {
                Some(raw) => Some(accounts::normalize_channel(raw)?),
                None => None,
            };
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Names { channel, reply })
                .await
                .map_err(|_| "the IRC connection is not running".to_string())?;
            let result = answer
                .await
                .map_err(|_| "the connection was lost before the names arrived".to_string())??;
            Ok(result)
        }
        "nick" => {
            let nick = param(params, &["nick", "name"])
                .ok_or_else(|| "no nickname given".to_string())?
                .trim()
                .to_owned();
            if !valid_nick(&nick) {
                return Err(format!("not a valid nick: {nick:?}"));
            }
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Nick { nick, reply })
                .await
                .map_err(|_| "the IRC connection is not running".to_string())?;
            let nick = answer
                .await
                .map_err(|_| "the connection was lost before the nickname changed".to_string())??;
            Ok(json!({"nick": nick}))
        }
        "command" | "sendCommand" => {
            let line = if let Some(line) = params
                .get("line")
                .or_else(|| params.get("raw"))
                .and_then(Value::as_str)
            {
                line.to_owned()
            } else if let Some(command) = params.get("command").and_then(Value::as_str) {
                let mut line = command.trim().to_owned();
                if let Some(args) = params.get("args").and_then(Value::as_array) {
                    for arg in args {
                        let Some(arg) = arg.as_str() else {
                            return Err("command arguments must be strings".into());
                        };
                        line.push(' ');
                        if arg.is_empty() || arg.contains(' ') || arg.starts_with(':') {
                            line.push(':');
                        }
                        line.push_str(arg);
                    }
                }
                line
            } else {
                return Err("no IRC command given".into());
            };
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Command { line, reply })
                .await
                .map_err(|_| "the IRC connection is not running".to_string())?;
            answer
                .await
                .map_err(|_| "the connection was lost before the command was sent".to_string())??;
            Ok(json!({}))
        }
        "roomInfo" => {
            let raw = param(params, &["roomId", "channel"])
                .ok_or_else(|| "no channel given".to_string())?;
            let channel = accounts::normalize_channel(raw)?;
            let (config, state) = {
                let config = shared.config.lock().await.clone();
                let state = shared.state.lock().await.clone();
                (config, state)
            };
            let entry = state
                .channels
                .get(&accounts::case_key(&channel))
                .ok_or_else(|| format!("not in channel {channel}"))?;
            let members: Vec<Value> = entry
                .members
                .values()
                .map(|nick| {
                    let uuid = if nick.eq_ignore_ascii_case(&config.nick) {
                        config.account.clone()
                    } else {
                        envelope::sender_key(nick)
                    };
                    json!({"number": "", "uuid": uuid, "name": nick, "isAdmin": false})
                })
                .collect();
            Ok(json!({
                "id": entry.name,
                "roomId": entry.name,
                "name": entry.name,
                "topic": entry.topic,
                "description": entry.topic,
                "isMember": true,
                "members": members,
            }))
        }
        "listGroups" => {
            let config = shared.config.lock().await.clone();
            let state = shared.state.lock().await.clone();
            let groups: Vec<Value> = state
                .channels
                .values()
                .map(|channel| {
                    let members: Vec<Value> = channel
                        .members
                        .values()
                        .map(|nick| {
                            let uuid = if nick.eq_ignore_ascii_case(&config.nick) {
                                config.account.clone()
                            } else {
                                envelope::sender_key(nick)
                            };
                            json!({"number": "", "uuid": uuid, "name": nick, "isAdmin": false})
                        })
                        .collect();
                    json!({
                        "id": channel.name,
                        "name": channel.name,
                        "description": channel.topic,
                        "isMember": true,
                        "isBlocked": false,
                        "isArchived": false,
                        "members": members,
                    })
                })
                .collect();
            Ok(Value::Array(groups))
        }
        "listContacts" => Ok(Value::Array(Vec::new())),
        "listIdentities" => Ok(Value::Array(Vec::new())),
        "getProfile" => {
            let config = shared.config.lock().await.clone();
            Ok(json!({
                "name": config.nick,
                "account": config.account,
                "server": config.server,
                "port": config.port,
                "tls": config.tls,
            }))
        }
        "getAvatar" => Ok(json!({})),
        "sendTyping" => {
            let group = param(params, &["groupIds"]);
            let recipient = param(params, &["recipients"]);
            let target = if let Some(channel) = group {
                let channel = channel.strip_prefix("g:").unwrap_or(channel);
                accounts::normalize_channel(channel)?
            } else if let Some(recipient) = recipient {
                let nick = recipient
                    .strip_prefix("irc:")
                    .unwrap_or(recipient)
                    .trim()
                    .to_owned();
                if !valid_direct_target(&nick) {
                    return Err(format!("not a valid nick: {recipient:?}"));
                }
                nick
            } else {
                return Err("no typing target".into());
            };
            let stop = params.get("stop").and_then(Value::as_bool).unwrap_or(false);
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Typing {
                    target,
                    active: !stop,
                    reply,
                })
                .await
                .map_err(|_| "the IRC connection is not running".to_string())?;
            answer.await.map_err(|_| {
                "the connection was lost before the typing notice was sent".to_string()
            })??;
            Ok(json!({}))
        }
        "invite" => Err("invitations are not supported in IRC".into()),
        "sendReceipt" => Err("read receipts are not supported in IRC".into()),
        "createDirectRoom" => Err("IRC private chats start from a nickname".into()),
        other => Err(format!("unknown method \"{other}\"")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_lists_are_split_and_normalised() {
        let names = capability_names("sasl=PLAIN server-time message-tags -deprecated");
        assert_eq!(
            names,
            vec!["sasl", "server-time", "message-tags", "deprecated"]
        );
    }

    #[test]
    fn cap_params_handle_single_and_continued_lines() {
        assert_eq!(
            cap_fields(Some("sasl server-time".into()), None),
            ("sasl server-time".into(), false)
        );
        assert_eq!(
            cap_fields(Some("*".into()), Some("sasl".into())),
            ("sasl".into(), true)
        );
    }

    #[test]
    fn names_strip_their_prefixes() {
        assert_eq!(strip_nick_prefix("@Alice"), "Alice");
        assert_eq!(strip_nick_prefix("+bob"), "bob");
        assert_eq!(strip_nick_prefix("~&carol"), "carol");
        assert_eq!(strip_nick_prefix("dave"), "dave");
    }

    #[test]
    fn raw_commands_split_the_trailing_parameter() {
        assert_eq!(
            parse_raw_line("privmsg #room :hello world"),
            Ok((
                "PRIVMSG".to_owned(),
                vec!["#room".into(), "hello world".into()]
            ))
        );
        assert_eq!(
            parse_raw_line("WHOIS alice"),
            Ok(("WHOIS".to_owned(), vec!["alice".into()]))
        );
        assert_eq!(parse_raw_line("QUIT"), Ok(("QUIT".to_owned(), vec![])));
        assert!(parse_raw_line("PRIVMSG #room :hi\r\nJOIN #evil").is_err());
        assert!(parse_raw_line("bad-command x").is_err());
        assert!(parse_raw_line("   ").is_err());
    }

    #[test]
    fn nicknames_are_checked_before_changing_them() {
        assert!(valid_nick("Alice_1"));
        assert!(valid_nick("bob[away]"));
        assert!(!valid_nick(""));
        assert!(!valid_nick("#channel"));
        assert!(!valid_nick("two nicks"));
        assert!(!valid_nick("nick,name"));
    }

    #[test]
    fn a_recipient_can_be_a_string_or_a_list() {
        let list = json!({"recipients": ["irc:alice"]});
        let object = list.as_object().expect("an object");
        assert_eq!(
            param(object, &["recipient", "recipients"]),
            Some("irc:alice")
        );
        let single = json!({"recipient": "irc:bob"});
        let object = single.as_object().expect("an object");
        assert_eq!(param(object, &["recipient", "recipients"]), Some("irc:bob"));
        assert_eq!(param(object, &["groupIds"]), None);
    }

    #[test]
    fn direct_targets_cannot_look_like_channels_or_split_parameters() {
        assert!(valid_direct_target("Alice"));
        assert!(valid_direct_target("bob[away]"));
        assert!(!valid_direct_target(""));
        assert!(!valid_direct_target("#channel"));
        assert!(!valid_direct_target("&channel"));
        assert!(!valid_direct_target("@#channel"));
        assert!(!valid_direct_target("+#channel"));
        assert!(!valid_direct_target("+alice"));
        assert!(!valid_direct_target("two nicks"));
        assert!(!valid_direct_target("alice\r\nPRIVMSG #chan :x"));
        assert!(!valid_direct_target("alice,bob"));
        assert!(!valid_direct_target("alice:test"));
        assert!(!valid_direct_target("alice!user@host"));
    }

    #[test]
    fn raw_join_channels_are_extracted_from_local_commands() {
        assert_eq!(
            raw_join_channels("JOIN", &["#a,#b".to_string()]),
            vec!["#a".to_string(), "#b".to_string()]
        );
        assert!(raw_join_channels("JOIN", &["0".to_string()]).is_empty());
        assert!(raw_join_channels("PART", &["#a".to_string()]).is_empty());
        assert!(raw_join_channels("JOIN", &[]).is_empty());
    }

    #[test]
    fn log_text_escapes_control_characters() {
        assert_eq!(safe_log("plain text"), "plain text");
        assert_eq!(safe_log("bad\u{1b}[31m"), "bad\\u{1b}[31m");
        assert_eq!(safe_log("a\nb"), "a\\nb");
        assert_eq!(safe_log("gruesse \u{fc}"), "gruesse \u{fc}");
    }

    #[test]
    fn registration_notices_are_not_chat_messages() {
        assert!(is_connect_notice("*", "*** Checking Ident"));
        assert!(is_connect_notice("*", "*** No Ident response"));
        assert!(is_connect_notice("*", "*** Looking up your hostname..."));
        assert!(is_connect_notice("*", "*** Couldn't look up your hostname"));
        assert!(!is_connect_notice(
            "*",
            "*** You are banned from this server"
        ));
        assert!(!is_connect_notice("#test", "*** No Ident response"));
        assert!(!is_connect_notice("alice", "*** No Ident response"));
    }

    #[test]
    fn the_connection_uses_lossy_utf8_decoding() {
        let cfg = accounts::AccountConfig {
            account: "alice@irc.example.org".into(),
            server: "irc.example.org".into(),
            port: 6697,
            tls: true,
            nick: "Alice".into(),
            password: None,
            sasl_password: None,
            channels: Vec::new(),
        };
        let config = connection_config(&cfg);
        assert_eq!(config.encoding(), "UTF-8");
        assert_eq!(config.nickname().expect("a nickname"), "Alice");
        assert_eq!(config.username(), "Alice");
    }
}
