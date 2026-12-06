# signal-rs

A Signal messenger client written in Rust, with a CLI, a terminal UI and an AI assistant bridge.

> [!WARNING]
> **signal-rs is experimental.** Most features are incomplete, and it has known defects, including security defects that are being fixed. Do not use it with a Signal account that matters: link it only to a spare test account.

## Status

Today, 1:1 text messaging works once a session with the contact exists. The first messages with a new contact can be lost. The table shows the state of each feature.

| Feature | Status |
|---------|--------|
| Device linking (secondary device) | Partial: linking works; PNI pre-keys are not stored, and the key upload after linking can fail without an error |
| Registration (primary device) | Not working: registration cannot complete |
| Send/receive (1:1) | Partial: works once a session exists; the first messages with a new contact can be lost |
| Groups v2 | Not implemented: creating, changing, joining and leaving groups return an error; group messages can be neither sent nor read |
| Sealed sender | Partial: no sealed sender v2 |
| Reactions | Partial: not compatible with the official apps; reactions to your own messages are not matched |
| Edit/delete messages | Partial: edits and deletes of your own messages are not matched |
| Typing indicators | Partial: sent, but incoming indicators are ignored |
| Read/delivery receipts | Partial: incoming receipts are dropped, and receipts are sent more often than they should be |
| Disappearing messages | Not working: the timer is not sent, and messages are never deleted |
| Polls | Not working: polls are sent as JSON text in the message body |
| Attachments | Partial: upload is untested; received attachments cannot be downloaded |
| Sticker packs | Not working |
| Profile fetch/update | Not working: profiles are not fetched, and updates are not readable by other clients |
| Username lookup | Partial |
| Contact sync (storage service) | Partial: read-only import; some records are not imported correctly |
| X3DH/PQXDH, double ratchet, Kyber | Partial: the protocol is implemented by hand (libsignal is used only for Kyber); key derivation matches libsignal. It is being moved to libsignal's own implementation |
| SQLCipher encrypted database | Working, with known reliability defects |
| Terminal UI | Partial |
| AI assistant bridge | Experimental: not safe to run yet (see [the bridge section](#6-ai-assistant-bridge)) |
| Voice/video calls | Not implemented |
| Remote backup/restore | Not implemented |
| Stories | Not implemented |

Commands for features marked "Not working" may still report success. Check the result in the official app.

## Architecture

```
signal-rs workspace (8 crates)

  signal-rs-cli ──────┐
  signal-rs-tui ──────┤
  signal-rs-bridge ───┤
                      ▼
              signal-rs-manager    Orchestration & business logic
                 │         │
     signal-rs-service  signal-rs-store
     HTTP/WS comms      SQLCipher encrypted persistence
                 │
          signal-rs-protocol       Signal Protocol crypto
                 │
          signal-rs-protos         Protobuf definitions
```

| Crate | Purpose |
|-------|---------|
| `signal-rs-protos` | Protocol buffer message definitions |
| `signal-rs-protocol` | Signal Protocol: X3DH/PQXDH, double ratchet, sealed sender |
| `signal-rs-store` | SQLCipher encrypted persistence layer |
| `signal-rs-service` | HTTP REST + WebSocket communication |
| `signal-rs-manager` | High-level operations orchestration |
| `signal-rs-cli` | Command-line interface (60 commands; see [Status](#status) for what works) |
| `signal-rs-tui` | Terminal UI with real-time messaging |
| `signal-rs-bridge` | AI assistant bridge: pipes Signal messages to a CLI command |

## Prerequisites

- Rust 1.93.1 or newer (edition 2024): install with [rustup](https://rustup.rs)
- A C compiler (for the bundled SQLCipher and OpenSSL)
  - macOS: `xcode-select --install`
  - Ubuntu/Debian: `apt install build-essential`
  - Fedora: `dnf install gcc`
- cmake (for libsignal's boring-sys)
  - macOS: `brew install cmake`
  - Ubuntu/Debian: `apt install cmake`
- protoc, the Protocol Buffers compiler (for the protobuf build scripts)
  - macOS: `brew install protobuf`
  - Ubuntu/Debian: `apt install protobuf-compiler`
- An existing Signal account on a phone, for device linking. Use a spare test account (see the warning above).

## Building

```bash
cargo build --release --locked
```

The binaries will be at:
- `target/release/signal-rs` (CLI)
- `target/release/signal-rs-tui` (TUI)
- `target/release/signal-rs-bridge` (AI assistant bridge)

## Usage

### 1. Link as a secondary device

```bash
signal-rs link -n "my-device"
```

This displays a QR code. Scan it from your primary Signal app (Settings > Linked Devices).

### 2. Sync contacts

```bash
signal-rs send-sync-request
signal-rs receive
signal-rs list-contacts
```

### 3. Send a message

```bash
signal-rs send -r "+1234567890" -m "Hello from signal-rs"
```

### 4. Receive messages

```bash
signal-rs receive
```

### 5. Launch the TUI

```bash
signal-rs-tui
```

### 6. AI Assistant Bridge

> [!WARNING]
> **Do not run the bridge yet.** It runs a command on your machine for each message it accepts, and it has known security defects that are being fixed. Until they are, do not run it on a machine, or with an account, that matters.

Pipe Signal messages to any CLI assistant (Claude Code, etc.) and get responses back:

```bash
# Link a dedicated Signal account for the bot
signal-rs link -n "assistant-bot"

# Start the bridge (defaults to `claude` command)
signal-rs-bridge \
  --owner <your-uuid-or-phone> \
  --directory /path/to/project

# Or use a custom command
signal-rs-bridge \
  --owner <your-uuid> \
  --claude-command my-assistant-alias \
  --dangerously-skip-permissions
```

Send messages from your phone to the bot's Signal number. They are piped to the configured command, and the response is sent back.

**Bridge commands** (send via Signal):

| Command | Action |
|---------|--------|
| `/sessions` | List recent sessions in the working directory |
| `/resume [id]` | Resume a specific session (handover from desktop) |
| `/reset` | Start a fresh conversation |
| `/model [name]` | Show or switch the model |
| `/status` | Show bridge uptime and session info |
| `/help` | Show all commands |

**Options**: `--claude-command <cmd>` for custom commands/aliases, `--model <name>`, `--max-message-length <n>`, `--dangerously-skip-permissions`.

### CLI commands

Run `signal-rs --help` for the full list of 60 commands, and `signal-rs <command> --help` for one command's options. Key commands:

```
Account:     link, register, verify, unregister
Messaging:   send, receive, send-reaction, remote-delete
Groups:      update-group, join-group, quit-group, list-groups
Contacts:    list-contacts, update-contact, list-identities
Devices:     add-device, remove-device, list-devices
Stickers:    upload-sticker-pack, list-sticker-packs
Polls:       send-poll-create, send-poll-vote, send-poll-terminate
Other:       daemon, backup, search, history
```

`unregister` removes this device from the account when it is a linked device, and stops message delivery when it is the primary device. The account itself stays.

> [!CAUTION]
> `unregister --delete-account` deletes the whole Signal account from the server, for every device, and cannot be undone. It asks you to type the account's phone number first; `--yes` skips that.

Many commands belong to features the [Status](#status) table marks as partial or not working.

### One process per account

Only one signal-rs process can use an account at a time. The daemon, the TUI, the bridge and every command that talks to Signal take a lock on the account's database; a second one stops at once with "another signal-rs process is using this account". Commands that only read (`history`, `search`, `status` and the `list-*` commands) work alongside.

Until the daemon accepts commands from other processes, stop it (or the TUI, or the bridge) before running a one-shot command such as `send`.

### Output formats

```bash
signal-rs list-contacts --output json
signal-rs list-contacts --output table
signal-rs list-contacts --output plain
```

## Testing

```bash
cargo test --workspace --locked
```

[CONTRIBUTING.md](CONTRIBUTING.md) lists every check CI runs.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on building, testing, and submitting pull requests.

## Dependencies

Key dependencies:
- [libsignal](https://github.com/signalapp/libsignal) v0.87.4: Signal's official library, used for the Kyber KEM (the rest of the protocol is still implemented in `signal-rs-protocol`)
- [rusqlite](https://github.com/rusqlite/rusqlite): SQLCipher encrypted database
- [tokio](https://tokio.rs): async runtime
- [reqwest](https://github.com/seanmonstar/reqwest) and [tokio-tungstenite](https://github.com/snapview/tokio-tungstenite): HTTP and WebSocket
- [ratatui](https://ratatui.rs): terminal UI framework
- [clap](https://github.com/clap-rs/clap): CLI argument parsing

## License

AGPL-3.0-only
