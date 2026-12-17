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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, Mutex};

use crate::{accounts, envelope, protocol};

/// One request from the RPC side to the connection task.
enum Request {
    Send {
        group: Option<String>,
        recipient: Option<String>,
        text: String,
        reply: oneshot::Sender<Result<Value, String>>,
    },
    Join {
        channel: String,
        reply: oneshot::Sender<Result<String, String>>,
    },
    Leave {
        channel: String,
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
    Quit,
}

struct PendingJoin {
    channel: String,
    waiters: Vec<oneshot::Sender<Result<String, String>>>,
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
    out: mpsc::UnboundedSender<String>,
    tx: mpsc::UnboundedSender<Request>,
}

/// Runs one JSON-RPC session for one account until stdin is closed.
pub async fn serve(account: &str) -> Result<(), String> {
    let config = accounts::load_config(account)?;
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();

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

    let (tx, rx) = mpsc::unbounded_channel::<Request>();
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

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|e| format!("cannot read stdin: {e}"))?
    {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match protocol::parse_request(trimmed) {
            Ok(request) => {
                let id = request.id.clone();
                let method = request.method.clone();
                let params = request.params.clone();
                let shared = shared.clone();
                let out = out_tx.clone();
                tokio::spawn(async move {
                    let answer = match dispatch(&shared, &method, &params).await {
                        Ok(result) => protocol::response(&id, result),
                        Err(message) => protocol::error(&id, message),
                    };
                    let _ = out.send(answer.to_string());
                });
            }
            Err(message) => {
                let _ = out_tx.send(protocol::error(&None, message).to_string());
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
    let _ = shared.tx.send(Request::Quit);
    drop(shared);
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    Ok(())
}

fn notify(shared: &Shared, method: &str, params: Value) {
    let _ = shared
        .out
        .send(protocol::notification(method, params).to_string());
}

fn notify_rooms(shared: &Shared) {
    notify(shared, "roomsChanged", json!({}));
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
        Request::Quit => {}
    }
}

async fn connection_loop(shared: Arc<Shared>, mut rx: mpsc::UnboundedReceiver<Request>) {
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
            Err(message) => eprintln!("corvus-irc: {message}"),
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

/// Waits for a channel where the server's JOIN echo resolves pending waiters.
async fn remember_channel(shared: &Shared, canonical: &str) {
    let mut config = shared.config.lock().await;
    if !config
        .channels
        .iter()
        .any(|existing| accounts::case_key(existing) == accounts::case_key(canonical))
    {
        config.channels.push(canonical.to_owned());
        if let Err(error) = accounts::save_config(&config) {
            eprintln!("corvus-irc: {error}");
        }
    }
}

async fn forget_channel(shared: &Shared, canonical: &str) {
    let mut config = shared.config.lock().await;
    let before = config.channels.len();
    config
        .channels
        .retain(|existing| accounts::case_key(existing) != accounts::case_key(canonical));
    if config.channels.len() != before {
        if let Err(error) = accounts::save_config(&config) {
            eprintln!("corvus-irc: {error}");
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

fn resolve_all_pending(pending: &mut HashMap<String, PendingJoin>, message: &str) {
    for (_, entry) in pending.drain() {
        for waiter in entry.waiters {
            let _ = waiter.send(Err(message.to_owned()));
        }
    }
}

async fn run_connection(
    shared: &Arc<Shared>,
    rx: &mut mpsc::UnboundedReceiver<Request>,
) -> (Result<(), String>, bool) {
    let cfg = shared.config.lock().await.clone();
    let irc_config = Config {
        nickname: Some(cfg.nick.clone()),
        username: Some(cfg.nick.clone()),
        realname: Some(cfg.nick.clone()),
        server: Some(cfg.server.clone()),
        port: Some(cfg.port),
        use_tls: Some(cfg.tls),
        password: cfg.password.clone(),
        alt_nicks: vec![format!("{}_", cfg.nick), format!("{}__", cfg.nick)],
        ..Config::default()
    };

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
                        resolve_all_pending(&mut pending_joins, "the connection was lost");
                        return (Err(hint), was_connected);
                    }
                    None => {
                        resolve_all_pending(&mut pending_joins, "the connection was lost");
                        return (Err("the IRC server closed the connection".into()), was_connected);
                    }
                };
                last_seen = Instant::now();
                let source_nick = message.source_nickname().map(str::to_owned);
                let server_time = envelope::timestamp_from_tags(&message.tags);

                match message.command {
                    IrcCommand::PING(token, _) => {
                        if let Err(error) = sender.send_pong(token) {
                            resolve_all_pending(&mut pending_joins, "the connection was lost");
                            return (Err(format!("cannot answer the server ping: {error}")), was_connected);
                        }
                    }
                    IrcCommand::ERROR(text) => {
                        resolve_all_pending(&mut pending_joins, "the connection was lost");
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
                                let want_sasl = cfg.sasl_password.is_some() && available.contains("sasl");
                                if want_sasl {
                                    wanted.push("sasl");
                                }
                                if wanted.is_empty() {
                                    if !identified {
                                        if let Err(error) = client.identify() {
                                            resolve_all_pending(&mut pending_joins, "the connection was lost");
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
                                        resolve_all_pending(&mut pending_joins, "the connection was lost");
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
                                if sasl_granted && cfg.sasl_password.is_some() {
                                    if let Err(error) = sender.send(IrcCommand::AUTHENTICATE("PLAIN".to_owned())) {
                                        resolve_all_pending(&mut pending_joins, "the connection was lost");
                                        return (Err(format!("cannot start SASL authentication: {error}")), was_connected);
                                    }
                                    sasl_in_progress = true;
                                } else if !identified {
                                    if let Err(error) = client.identify() {
                                        resolve_all_pending(&mut pending_joins, "the connection was lost");
                                        return (Err(format!("cannot log in to the IRC server: {error}")), was_connected);
                                    }
                                    identified = true;
                                }
                            }
                            CapSubCommand::NAK => {
                                eprintln!("corvus-irc: the server rejected the requested capabilities ({list})");
                                if cfg.sasl_password.is_some() {
                                    eprintln!("corvus-irc: continuing without SASL authentication");
                                }
                                if !identified {
                                    if let Err(error) = client.identify() {
                                        resolve_all_pending(&mut pending_joins, "the connection was lost");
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
                                    resolve_all_pending(&mut pending_joins, "the connection was lost");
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
                            notify(shared, "receive", json!({"envelope": envelope}));
                        }
                    }
                    IrcCommand::JOIN(channels, _, _) => {
                        let Some(nick) = source_nick.clone() else { continue };
                        let ours = nick.eq_ignore_ascii_case(&current_nick);
                        let mut joined_own: Vec<String> = Vec::new();
                        for channel in channels.split(',') {
                            let channel = channel.trim();
                            if channel.is_empty() {
                                continue;
                            }
                            let lower = accounts::case_key(channel);
                            {
                                let mut state = shared.state.lock().await;
                                let entry = state
                                    .channels
                                    .entry(lower.clone())
                                    .or_insert_with(|| ChannelView::new(channel));
                                if entry.name.is_empty() {
                                    entry.name = channel.to_owned();
                                }
                                entry.members.insert(accounts::case_key(&nick), nick.clone());
                            }
                            if ours {
                                remember_channel(shared, channel).await;
                                resolve_pending_join(&mut pending_joins, channel, Ok(channel.to_owned()));
                                joined_own.push(channel.to_owned());
                            }
                        }
                        if !joined_own.is_empty() || !ours {
                            notify_rooms(shared);
                        }
                    }
                    IrcCommand::PART(channels, _) => {
                        let Some(nick) = source_nick.clone() else { continue };
                        let ours = nick.eq_ignore_ascii_case(&current_nick);
                        for channel in channels.split(',') {
                            let channel = channel.trim();
                            if channel.is_empty() {
                                continue;
                            }
                            let lower = accounts::case_key(channel);
                            let mut removed_own = false;
                            {
                                let mut state = shared.state.lock().await;
                                if ours {
                                    removed_own = state.channels.remove(&lower).is_some();
                                } else if let Some(entry) = state.channels.get_mut(&lower) {
                                    entry.members.remove(&accounts::case_key(&nick));
                                }
                            }
                            if removed_own {
                                forget_channel(shared, channel).await;
                            }
                            notify_rooms(shared);
                        }
                    }
                    IrcCommand::KICK(channel, target, _) => {
                        let target_nick = target;
                        let ours = target_nick.eq_ignore_ascii_case(&current_nick);
                        let lower = accounts::case_key(&channel);
                        let mut removed_own = false;
                        {
                            let mut state = shared.state.lock().await;
                            if ours {
                                removed_own = state.channels.remove(&lower).is_some();
                            } else if let Some(entry) = state.channels.get_mut(&lower) {
                                entry.members.remove(&accounts::case_key(&target_nick));
                            }
                        }
                        if removed_own {
                            forget_channel(shared, &channel).await;
                        }
                        notify_rooms(shared);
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
                            notify_rooms(shared);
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
                                    channel.members.insert(accounts::case_key(&new_nick), new_nick.clone());
                                    changed = true;
                                }
                            }
                            if ours {
                                state.nickname = new_nick.clone();
                            }
                        }
                        if ours {
                            current_nick = new_nick;
                        }
                        if changed {
                            notify_rooms(shared);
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
                            notify_rooms(shared);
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
                                {
                                    let mut state = shared.state.lock().await;
                                    state.connected = true;
                                    state.nickname = current_nick.clone();
                                    state.supports_typing = supports_typing;
                                    state.channels.clear();
                                }
                                for channel in channels {
                                    if let Err(error) = sender.send(IrcCommand::JOIN(channel.clone(), None, None)) {
                                        eprintln!("corvus-irc: cannot join {channel}: {error}");
                                    }
                                }
                            }
                            Response::RPL_LOGGEDIN => {}
                            Response::RPL_SASLSUCCESS => {
                                sasl_sent = false;
                                if !identified {
                                    if let Err(error) = client.identify() {
                                        resolve_all_pending(&mut pending_joins, "the connection was lost");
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
                                    resolve_all_pending(&mut pending_joins, "the connection was lost");
                                    return (
                                        Err(format!("SASL authentication failed: {detail}")),
                                        was_connected,
                                    );
                                }
                            }
                            Response::ERR_PASSWDMISMATCH | Response::ERR_YOUREBANNEDCREEP => {
                                if !registered {
                                    let detail = args.last().cloned().unwrap_or_default();
                                    resolve_all_pending(&mut pending_joins, "the connection was lost");
                                    return (Err(format!("the IRC server refused the login: {detail}")), was_connected);
                                }
                            }
                            Response::ERR_UNKNOWNCOMMAND => {
                                if !identified && !cap_requested && !sasl_sent {
                                    if let Err(error) = client.identify() {
                                        resolve_all_pending(&mut pending_joins, "the connection was lost");
                                        return (Err(format!("cannot log in to the IRC server: {error}")), was_connected);
                                    }
                                    identified = true;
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
                                        notify_rooms(shared);
                                    }
                                }
                            }
                            Response::RPL_NAMREPLY => {
                                if args.len() >= 4 {
                                    let channel = args[2].clone();
                                    let names = args[3].clone();
                                    let lower = accounts::case_key(&channel);
                                    {
                                        let mut state = shared.state.lock().await;
                                        if let Some(entry) = state.channels.get_mut(&lower) {
                                            for token in names.split_whitespace() {
                                                let nick = strip_nick_prefix(token);
                                                if nick.is_empty() {
                                                    continue;
                                                }
                                                entry.members.insert(accounts::case_key(nick), nick.to_owned());
                                            }
                                        }
                                    }
                                    notify_rooms(shared);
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
                                    eprintln!("corvus-irc: {message}");
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            request = rx.recv() => {
                let Some(request) = request else { return (Ok(()), was_connected); };
                if matches!(request, Request::Quit) {
                    let _ = sender.send_quit("Leaving");
                    resolve_all_pending(&mut pending_joins, "the connection was closed");
                    return (Ok(()), was_connected);
                }
                if !registered {
                    fail_request(request, "not connected to the IRC server");
                    continue;
                }
                match request {
                    Request::Send { group, recipient, text, reply } => {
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
                            if nick.is_empty() || nick.starts_with(['#', '&']) || nick.contains([' ', ',', ':', '\r', '\n']) {
                                let _ = reply.send(Err(format!("not a valid nick: {recipient:?}")));
                                continue;
                            }
                            // The server keeps the spelling the user gave; the
                            // conversation key is lower-case, which IRC accepts.
                            nick
                        };
                        let pieces = envelope::split_message(&text, 400);
                        if pieces.is_empty() {
                            let _ = reply.send(Err("the message is empty".into()));
                            continue;
                        }
                        let mut failed = None;
                        for piece in &pieces {
                            if let Err(error) = sender.send(IrcCommand::PRIVMSG(target.clone(), piece.clone())) {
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
                    Request::Join { channel, reply } => {
                        let lower = accounts::case_key(&channel);
                        let existing = {
                            let state = shared.state.lock().await;
                            state.channels.get(&lower).map(|entry| entry.name.clone())
                        };
                        if let Some(name) = existing {
                            remember_channel(shared, &name).await;
                            let _ = reply.send(Ok(name));
                            continue;
                        }
                        if let Some(entry) = pending_joins.get_mut(&lower) {
                            entry.waiters.push(reply);
                            continue;
                        }
                        if let Err(error) = sender.send(IrcCommand::JOIN(channel.clone(), None, None)) {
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
                    Request::Leave { channel, reply } => {
                        let lower = accounts::case_key(&channel);
                        let existing = {
                            let mut state = shared.state.lock().await;
                            state.channels.remove(&lower).map(|entry| entry.name)
                        };
                        if let Some(name) = existing {
                            if let Err(error) = sender.send(IrcCommand::PART(name.clone(), None)) {
                                let _ = reply.send(Err(format!("cannot leave {name}: {error}")));
                                continue;
                            }
                            forget_channel(shared, &name).await;
                            notify_rooms(shared);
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
                        notify_rooms(shared);
                        let _ = reply.send(Ok(()));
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
                if registered {
                    if last_ping.elapsed() >= Duration::from_secs(90) {
                        let token = format!("corvus{}", envelope::now_ms());
                        if let Err(error) = sender.send(IrcCommand::PING(token, None)) {
                            resolve_all_pending(&mut pending_joins, "the connection was lost");
                            return (Err(format!("cannot ping the IRC server: {error}")), was_connected);
                        }
                        last_ping = Instant::now();
                    }
                    if last_seen.elapsed() > Duration::from_secs(300) {
                        resolve_all_pending(&mut pending_joins, "the connection timed out");
                        return (Err("the IRC connection timed out".into()), was_connected);
                    }
                }
            }
            _ = tokio::time::sleep_until(handshake_deadline), if !registered => {
                resolve_all_pending(&mut pending_joins, "the connection timed out");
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
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Send {
                    group,
                    recipient,
                    text,
                    reply,
                })
                .map_err(|_| "the IRC connection is not running".to_string())?;
            answer
                .await
                .map_err(|_| "the connection was lost before the message was sent".to_string())?
        }
        "joinRoom" | "createRoom" => {
            let raw = param(params, &["roomId", "name", "channel"])
                .ok_or_else(|| "no channel given".to_string())?;
            let channel = accounts::normalize_channel(raw)?;
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Join { channel, reply })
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
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Leave { channel, reply })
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
                .map_err(|_| "the IRC connection is not running".to_string())?;
            answer.await.map_err(|_| {
                "the connection was lost before the topic was changed".to_string()
            })??;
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
                accounts::normalize_channel(channel)?
            } else if let Some(recipient) = recipient {
                recipient
                    .strip_prefix("irc:")
                    .unwrap_or(recipient)
                    .trim()
                    .to_owned()
            } else {
                return Err("no typing target".into());
            };
            if target.is_empty() {
                return Err("no typing target".into());
            }
            let stop = params.get("stop").and_then(Value::as_bool).unwrap_or(false);
            let (reply, answer) = oneshot::channel();
            shared
                .tx
                .send(Request::Typing {
                    target,
                    active: !stop,
                    reply,
                })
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
}
