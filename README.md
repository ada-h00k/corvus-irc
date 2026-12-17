# corvus-irc

The IRC backend for [Corvus](https://github.com/ada-h00k/Corvus). It is a
separate program: Corvus starts it, talks to it over the same line protocol it
uses for `corvus-cli` (Signal) and `corvus-matrix` (Matrix), and shows the IRC
chats next to the other chats. Installing it is optional.

```
Corvus (Qt)  ──JSON-RPC over stdin/stdout──▶  corvus-cli     (Signal)
             ├──────────────────────────────▶  corvus-matrix  (Matrix)
             └──────────────────────────────▶  corvus-irc     (IRC)
```

One account is one IRC server plus one nick. Corvus runs one `jsonRpc` process
per account, so several servers can be connected at the same time.

## What works in 0.1

| Area | State |
| --- | --- |
| One account per server and nick, session survives restarts | yes |
| TLS (default port 6697) and plain connections (default port 6667) | yes |
| Server password (`PASS`) and SASL PLAIN | yes |
| Channels (`#` and `&`), joining, leaving, channel topic | yes |
| Private messages, multi-line splitting of long messages | yes |
| CTCP ACTION (`/me`) shown as a normal text message | yes |
| Other CTCP requests | ignored |
| Server-time tags (`server-time`) for message timestamps | yes, when the server supports them |
| Reconnects with backoff and automatic channel re-join | yes |
| Attachments, reactions, edits, pins, typing, receipts, avatars | no |
| History from before the backend was started | no |

A feature Corvus asks for that is not in the list above is answered with an
error, not with a silent no-op.

## Build

```sh
cargo build --release --locked
# -> target/release/corvus-irc
```

Rust 1.85 or newer.

## Use

1. Put `corvus-irc` somewhere on your `PATH`, or choose its path in Corvus.
2. Log in an account:

   ```sh
   corvus-irc login --server irc.libera.chat --nick alice --channels "#corvus"
   ```

   Optional: `--port <port>`, `--no-tls`, `--sasl-password` or
   `CORVUS_IRC_SASL_PASSWORD`, `--server-password` or
   `CORVUS_IRC_SERVER_PASSWORD`. Corvus passes the passwords in the
   environment, never on the command line.

   The printed line is the account id, for example `alice@irc.libera.chat`
   (or `alice@irc.example.org:6667` for a non-standard port).
3. In Corvus: **Accounts → IRC → Add account …**, or turn IRC on in
   **Settings → Advanced** first.

Accounts live under `$CORVUS_IRC_DATA_DIR`, else
`$XDG_DATA_HOME/corvus-irc/accounts/<hash>/`, with `0600` permissions for the
config and `0700` for the directories.

`corvus-irc logout -a <account>` removes the local account config. It does not
log you out on the IRC server (IRC has no such logout).

## Protocol

`corvus-irc` implements the `corvus-cli` backend contract:

- `--version`, `describe`, `login`, `logout`, `-o json listAccounts`
- `-a <account> jsonRpc`: JSON-RPC on stdin/stdout, one JSON object per line,
  logs on stderr
- notifications: `receive` (envelopes) and `roomsChanged`
- methods: `send` (optional `action` for CTCP ACTION),
  `listGroups` / `listContacts` / `listIdentities` / `listChannels`,
  `joinRoom` (optional `key`) / `createRoom`, `leaveRoom` (optional `reason`),
  `roomInfo`, `updateRoom` (topic only), `whois`, `names`, `nick`, `command`,
  `getProfile`, `getAvatar`, `sendTyping`
- unsupported methods return an error

Conversation keys follow the Corvus convention: channels are `g:#name`
(backend group id `#name`), direct chats are `irc:<lower-case nick>`.

## Test

```sh
cargo test --locked
cargo fmt --check
cargo clippy --all-targets
```
