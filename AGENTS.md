# AGENTS.md

Instructions for contributors working on corvus-irc.

corvus-irc is the IRC backend of [Corvus](https://github.com/ada-h00k/Corvus), a
desktop multi-messenger. It is a single Rust executable. Corvus starts it as a
separate process and talks to it over a JSON-RPC line protocol on stdin/stdout,
the same protocol it uses for `corvus-cli` (Signal) and `corvus-matrix`
(Matrix). Read [README.md](README.md) first.

## Hard rules

1. **Reuse what exists.** Before adding something, check whether the standard
   library, a crate already in `Cargo.toml` or an existing helper does the job.
   Do not add a second implementation of the same thing.
2. **Rust only.** No other languages or native code in this repository, apart
   from what dependencies bring. Avoid `unsafe`.
3. **Code comments are in English.** This includes source comments, test names,
   log and error messages and docs.
4. **Commit messages must not name AI agents.** No `Co-Authored-By` trailers, no
   "Generated with …", no agent or vendor names. Write short English commit
   messages in the imperative mood that say what changed and why.

## What this program is

- A backend that speaks the `corvus-cli` protocol for IRC: `--version`,
  `describe`, `login`, `logout`, `-o json listAccounts` and
  `-a <account> jsonRpc`.
- One account per server and nick. Corvus starts one `jsonRpc` process per
  account.
- `stdout` of `jsonRpc` carries protocol lines only: one JSON object per line,
  written through `src/protocol.rs`. Logs go to `stderr`.
- Corvus is the intended client. Method names, parameters and envelope fields
  are a contract with it.

## Repository layout

| File | What it does |
|---|---|
| `src/main.rs` | Command line, `--version`, `describe`, `login`, `logout`, dispatch |
| `src/accounts.rs` | Account config on disk (hashed directory names, 0600/0700, XDG data dir) |
| `src/protocol.rs` | JSON-RPC line framing and error shape Corvus reads |
| `src/envelope.rs` | IRC messages to the `receive` envelope Corvus parses (pure, unit tested) |
| `src/irc.rs` | Connection, CAP/SASL handshake, state, RPC methods, reconnect, keepalive |

## Contract with Corvus

- Account ids are `nick@host`, or `nick@host:port` for a non-default port.
- Conversation keys: channels are `g:<channel>` with the channel name as group
  id; direct chats are `irc:<lower-case nick>` with the server's spelling in
  `sourceName`.
- Envelopes use `source`, `sourceUuid`, `sourceName`, `timestamp` (milliseconds)
  and `dataMessage` with `timestamp`, `message`, `expiresInSeconds` and
  `groupInfo`.
- `login` must not print anything except the account id on stdout. Passwords
  come from the environment (`CORVUS_IRC_SASL_PASSWORD`,
  `CORVUS_IRC_SERVER_PASSWORD`) or command-line flags; never log them.
- Unsupported methods return an error instead of a silent success.
- Account directory names are hashes; do not put nicks or server names in file
  or directory names.
- Treat everything from the IRC server as untrusted input. Bound message sizes,
  ignore unknown commands, and never write server text to the account files.

## Build and test

```sh
cargo build --release --locked
cargo test --locked
cargo fmt --check
cargo clippy --all-targets
```

Tests must be deterministic and offline; they must not contact a real IRC
server. Use `example.org` style names and values.
