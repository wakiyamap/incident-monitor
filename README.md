# incident-monitor

A Rust daemon that watches Telegram security channels, analyzes each message
with an LLM (Claude), and posts detected incidents to a Discord webhook.

Sources are abstracted behind the `Source` trait, notification sinks behind the
`Notifier` trait, and LLM analysis behind the `Analyzer` trait, so each side can
be extended or swapped independently.

```
[Telegram] --(RawMessage)--> [Claude] --(Incident)--> [Discord webhook]
 (grammers)                  (structured           (rich embed)
  multi-channel               tool use)
```

## Requirements

- Rust (edition 2024) and a C toolchain (`build-essential` — grammers pulls a
  SQLite backend).
- Telegram API credentials from <https://my.telegram.org> (`api_id`, `api_hash`).
- An Anthropic API key.
- A Discord webhook URL.

## Configuration

Secrets come **only** from environment variables; everything else from a TOML
file. Copy the example and edit it:

```sh
cp config.example.toml config.toml
```

Set the secrets (e.g. in a `.env` file, which is auto-loaded and gitignored):

```sh
TG_API_ID=123456
TG_API_HASH=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
ANTHROPIC_API_KEY=sk-ant-...
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
```

`config.toml` holds the monitored channels, Claude model, and tuning knobs — see
`config.example.toml` for all options. Channels accept `@username` or a numeric
channel id (as a string); an empty list monitors every channel the account
receives updates from.

By default the analyzer uses `claude-haiku-4-5` (cheap); set
`model = "claude-opus-4-8"` under `[analyzer]` for higher accuracy.

## First-time login

Sign in once to create the persisted session file (`session.session`, gitignored):

```sh
cargo run -- login
```

You will be prompted for your phone number, the login code Telegram sends you,
and (if enabled) your 2FA password. This only needs to be done once; the daemon
reuses the saved session.

## Running

```sh
cargo run          # or: cargo run -- run
```

The daemon streams new messages, analyzes them, and posts confirmed incidents to
Discord. Press Ctrl+C to stop. Logging verbosity is controlled with
`RUST_LOG` (e.g. `RUST_LOG=incident_monitor=debug`).

## Development

```sh
cargo build
cargo test
cargo clippy -- -D warnings
```

## Notes on dependencies

grammers is used from its git repository (`github.com/Lonami/grammers`) because
the crates.io release currently fails to build (a transitive dependency, `core2`,
was yanked from crates.io and its upstream repo emptied). The still-available
`core2` 0.4.0 crate tarball is vendored under `vendor/core2` and wired in via a
`[patch.crates-io]` entry in `Cargo.toml`, which keeps the build reproducible.
