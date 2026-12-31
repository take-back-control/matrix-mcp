# matrix-mcp

Connects an AI assistant to your Matrix account, on your behalf, including
end-to-end-encrypted rooms.

Part of [Take Back Control](https://github.com/take-back-control): self-hosted MCP servers
for services you run or own.

The server speaks MCP Streamable HTTP on one side and the Matrix
Client-Server API on the other.
[matrix-rust-sdk](https://github.com/matrix-org/matrix-rust-sdk) does the
Olm, Megolm and cross-signing work. Encrypted history decrypts once the
server's device is cross-signed, which `/setup` arranges with your recovery
key.

It has two mounts that share one deployment's auth, clients and encrypted
stores:

| Mount | For |
|---|---|
| `/mcp` | Any MCP client. All tools below. |
| `/channel` | A running [Claude Code](https://code.claude.com) session that should react to Matrix messages while nobody is watching. Pushes inbound messages and offers an eight-tool subset. See [`docs/channel.md`](docs/channel.md). |

## What it can do

| Tool | Access | What it does |
|---|---|---|
| `admin_get_power_levels` | read · reaches others | Return current power-level assignments for a Matrix room. |
| `admin_set_power_level` | write · destructive · reaches others | Set a user's power level in a Matrix room. |
| `bootstrap_cross_signing` | write · additive | Create a cross-signing identity for the authenticated account so its device stops showing as unverified. |
| `download_attachment` | read · reaches others | Download an attachment from a Matrix room event and return it as base64, a picture also as an image. |
| `end_poll` | write · destructive · reaches others | End a poll that the user started. |
| `get_account_data` | read | Read a global account-data event by type. |
| `get_event_receipts` | read · reaches others | List the people whose latest public read receipt is exactly on a specific event. An empty list does not mean unread. |
| `get_presence` | read · reaches others | Get a user's presence state (online/offline/unavailable) plus optional status message. |
| `get_room_state` | read · reaches others | Fetch state events of a given type in a room. |
| `get_space_hierarchy` | read · reaches others | List the rooms inside a Matrix space (`is_space` in `list_joined_rooms`). |
| `get_unread_summary` | read · reaches others | Summarise rooms with unread messages, sorted by latest activity. |
| `get_user_receipts` | read · reaches others | Fetch each user's most recent public read receipt in a room. |
| `ignore_user` | write · additive | Ignore a Matrix user. |
| `invite_user` | write · additive · reaches others | Invite a Matrix user to a room. |
| `invites_accept` | write · additive · reaches others | Accept a pending Matrix room invite (join the room). |
| `invites_list` | read · reaches others | List pending Matrix room invites (rooms invited to but not yet joined or rejected), with who sent them and why. |
| `invites_reject` | write · additive · reaches others | Reject a pending Matrix room invite (leave without joining). |
| `join_room` | write · additive · reaches others | Join a Matrix room by id or alias. |
| `leave_room` | write · destructive · reaches others | Leave a Matrix room. |
| `list_ignored_users` | read | List Matrix user IDs you currently have ignored. |
| `list_joined_rooms` | read · reaches others | List Matrix rooms the authenticated user has joined. |
| `list_recent_activity` | read · reaches others | List every joined room sorted by latest activity (newest first), regardless of unread state. |
| `list_threads_in_room` | read · reaches others | List threads in a room (newest first). |
| `mark_read` | write · additive · reaches others | Mark a room (or a specific event) as read. |
| `me_set_avatar` | write · destructive · reaches others | Set this user's Matrix avatar from an HTTPS URL. |
| `me_set_displayname` | write · destructive · reaches others | Set this user's Matrix display name. |
| `message_edit` | write · destructive · reaches others | Edit a previously-sent text message (new body replaces the original via m.replace). Images, files, audio and video cannot be edited. |
| `message_forward` | write · additive · reaches others | Forward the text of a message into another room. |
| `read_poll` | read · reaches others | Read a poll with its votes. |
| `read_reactions` | read · reaches others | Read the reactions (m.annotation relations) on a Matrix event. |
| `read_message` | read · reaches others | Read one message by its id. |
| `read_recent_messages` | read · reaches others | Read recent events (newest first) from a Matrix room. |
| `read_room_verification_state` | read | Read current joined-user IDs and encryption algorithm for one small room directly from the homeserver. |
| `read_thread` | read · reaches others | Read events in a Matrix thread rooted at a given event id (newest first). |
| `redact_message` | write · destructive · reaches others | Redact (delete) a Matrix event, with the edits of a message. |
| `request_room_keys` | write · additive | Re-request missing megolm session keys for a Matrix room from server-side key backup. |
| `room_ban` | write · destructive · reaches others | Ban a user from a Matrix room. |
| `room_create` | write · additive · reaches others | Create a new Matrix room. |
| `room_create_dm` | write · additive · reaches others | Get or create the encrypted direct chat with another Matrix user. |
| `room_info` | read · reaches others | Return metadata about a joined Matrix room (name, topic, encryption, members, power level). |
| `room_kick` | write · destructive · reaches others | Kick a user from a Matrix room. |
| `room_members` | read · reaches others | List joined members of a Matrix room (mxid, display name, avatar, power level). |
| `room_pin_message` | write · additive · reaches others | Pin a message in a Matrix room (append to m.room.pinned_events). |
| `room_unban` | write · additive · reaches others | Unban a previously banned user from a Matrix room. |
| `room_unpin_message` | write · additive · reaches others | Unpin a message in a Matrix room (remove from m.room.pinned_events). |
| `search_messages` | read · reaches others | Search Matrix room history by full-text query. |
| `send_audio` | write · additive · reaches others | Send an audio clip from an HTTPS URL into a Matrix room (m.audio). |
| `send_broadcast` | write · additive · reaches others | Broadcast a text body to every joined Matrix room, except spaces and rooms above `max_room_members`. |
| `send_bulk` | write · additive · reaches others | Send the same text body to multiple Matrix rooms (max 20 per call). |
| `send_file` | write · additive · reaches others | Send a generic file from an HTTPS URL into a Matrix room (m.file). |
| `send_image_from_url` | write · additive · reaches others | Fetch an image from an HTTPS URL and post it to a Matrix room as m.image. |
| `send_poll` | write · additive · reaches others | Start a poll in a Matrix room. |
| `send_reaction` | write · additive · reaches others | Add an emoji reaction to a Matrix event. |
| `send_text_message` | write · additive · reaches others | Send a text message to a Matrix room (markdown-rendered). |
| `send_tts_voice_message` | write · additive · reaches others | Synthesize speech and post it as a Matrix voice message (TTS → m.audio + MSC3245). |
| `send_video` | write · additive · reaches others | Send a video from an HTTPS URL into a Matrix room (m.video). |
| `send_voice_message` | write · additive · reaches others | Send a voice message from an HTTPS URL (m.audio + MSC3245 voice flag). |
| `set_account_data` | write · destructive | Write a global account-data event by type with arbitrary JSON content. |
| `set_audit_room` | write · destructive | Set the audit room for self-audit m.notice events. |
| `set_presence` | write · destructive · reaches others | Set the caller's presence state (online/offline/unavailable) plus optional status message. |
| `set_room_name` | write · destructive · reaches others | Set a Matrix room's name (m.room.name state event). |
| `set_room_favourite` | write · additive | Mark a room as a favourite in all your Matrix apps, or take the mark away. |
| `set_room_notifications` | write · destructive | Set what a room notifies you about: everything, mentions only, or nothing. |
| `set_room_topic` | write · destructive · reaches others | Set a Matrix room's topic (m.room.topic state event). |
| `unignore_user` | write · additive | Unignore a previously-ignored Matrix user. |
| `upload_media_from_url` | write · additive · reaches others | Fetch media from an HTTPS URL and upload to the homeserver, returning the mxc:// URI without sending. |
| `users_get_profile` | read · reaches others | Fetch another user's public Matrix profile (display name + avatar URL). |
| `users_search` | read · reaches others | Find people by part of their display name or Matrix user id. |
| `verify_status` | read | Report the cross-signing / verification status of this matrix-mcp device. |
| `vote_in_poll` | write · destructive · reaches others | Vote in a poll, change the vote or take it back. |
| `whoami` | read | Return the authenticated Matrix user id and device id. |

*Access* comes from each tool's MCP annotations (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`), which are set on every tool.
Clients use them to decide what to confirm with you first. "Reaches others" means
the call reads or writes rooms, profiles or presence that other people share, or
fetches an arbitrary URL. Moderation tools are limited by your own power level in
the room.

Arguments and return shapes for the most-used tools are in
[`docs/api-reference.md`](docs/api-reference.md).

## Quick start

```sh
docker run --rm --platform linux/amd64 -p 3000:3000 --env-file .env \
  -v matrix-mcp-store:/var/lib/matrix-mcp \
  ghcr.io/take-back-control/matrix-mcp:latest
```

The image is built for `linux/amd64` only. On an ARM host build it yourself first:
`docker build -t matrix-mcp https://github.com/take-back-control/matrix-mcp.git`.
Then use the command above without `--platform linux/amd64` and with `matrix-mcp`
as the image name.

[`.env.example`](.env.example) lists every variable; copy it to `.env` and fill it in first.

Then add `https://<your-host>/mcp` as a remote MCP server in your client, ask it
to call `verify_status`, and open `https://<your-host>/setup` once to import your
recovery key.

You need:

- A Synapse homeserver (1.130 or later) with
  [Matrix Authentication Service](https://github.com/element-hq/matrix-authentication-service)
  (MSC3861). Password-only homeservers do not work.
- An OAuth client registered in MAS, see
  [`docs/installation.md`](docs/installation.md#1-register-an-oauth-client-in-mas).
- A Matrix account with cross-signing set up, and its recovery key.
- A public HTTPS hostname for the server.

For Kubernetes see [`docs/installation.md`](docs/installation.md); for a single
host with a reverse proxy see
[`examples/docker-compose.yml`](examples/docker-compose.yml). Connecting from
claude.ai step by step: [`docs/onboarding.md`](docs/onboarding.md).

Clients that support [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview)
show rooms, messages and search results as a conversation. The view is a
static page without network access; other clients get the same result as text.

## Connecting a client

| Client | How |
|---|---|
| Claude (web, desktop, mobile) | Customize → Connectors → Add → Add custom connector → `https://<your-host>/mcp` |
| ChatGPT | Plugins → + → Add custom MCP server → `https://<your-host>/mcp` (OAuth) |
| Claude Code | `claude mcp add --transport http matrix https://<your-host>/mcp` |
| Other | Any client that speaks MCP Streamable HTTP |

## Authentication

OAuth 2.1, with your Matrix Authentication Service (MAS) as the authorization
server. The server is an OAuth resource server: it publishes RFC 9728
protected-resource metadata at `/.well-known/oauth-protected-resource`, and the
client gets a token from MAS. Every request's bearer token is checked with MAS
token introspection (RFC 7662), using the client id and secret in
`MATRIX_MCP_INTROSPECTION_CLIENT_ID` / `_SECRET`. Required scopes are the
Matrix client API scope (`urn:matrix:org.matrix.msc2967.client:api:*`) and a
device scope.

Any active token with these scopes is accepted, so by default every user on your
homeserver can connect. A token whose audience names another resource is refused.
A token without an audience is accepted, because some clients do not ask for one,
so a token MAS issued to another Matrix client works here too
([ADR-03](docs/decisions.md#adr-03-accept-tokens-without-aud-claim)). Each user gets their own encrypted SQLite
store (keys and sync state), their own matrix-sdk client and their own rate
limits. Store keys are derived from `MATRIX_MCP_STORE_PEPPER`. Access tokens are
not written to disk. See [`docs/multi-user.md`](docs/multi-user.md) and
[`docs/multi-device.md`](docs/multi-device.md).

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `MATRIX_MCP_RESOURCE_URL` | yes | — | Public URL of this server, without `/mcp` and without a trailing slash. Also the allowed `Host` and the default allowed `Origin`. |
| `MATRIX_MCP_AUTHORIZATION_SERVER` | yes | — | MAS issuer, copied byte for byte from the `issuer` field of its metadata, usually with a trailing slash: `https://mas.example.com/`. Clients refuse the metadata when the two differ. |
| `MATRIX_MCP_HOMESERVER_URL` | yes | — | Homeserver client API URL, e.g. `https://matrix.example.com`. |
| `MATRIX_MCP_SERVER_NAME` | yes | — | Matrix server name, e.g. `example.com`. |
| `MATRIX_MCP_INTROSPECTION_CLIENT_ID` | yes | — | OAuth client id (a ULID) for MAS introspection and the `/setup` sign-in. Register `<MATRIX_MCP_RESOURCE_URL>/setup/callback` as its redirect URI. |
| `MATRIX_MCP_INTROSPECTION_CLIENT_SECRET` | yes | — | Its client secret. |
| `MATRIX_MCP_STORE_DIR` | yes | — | Directory for the per-user encrypted stores. Persist it. |
| `MATRIX_MCP_STORE_PEPPER` | yes | — | At least 32 bytes of random data. Losing or changing it makes every store unreadable. |
| `MATRIX_MCP_READ_ONLY` | no | `false` | `true` offers only the tools that change nothing. `/channel` then relays no permission prompts, because it would post them to a room. |
| `MATRIX_MCP_TOOLS` | no | all | Comma-separated tools to offer; `*` stands for any text, as in `list_*`. |
| `MATRIX_MCP_DISABLED_TOOLS` | no | none | Comma-separated tools to switch off, also with `*`. Wins over the two settings above. A name that matches no tool stops startup. |
| `MATRIX_MCP_REQUIRE_AUDIENCE` | no | `false` | `true` refuses access tokens without an `aud` claim. Clients that do not name the server when they sign in then cannot connect. |
| `MATRIX_MCP_BIND_ADDR` | no | `0.0.0.0:3000` | Listener for `/mcp`, `/channel`, `/setup`, `/health`. |
| `MATRIX_MCP_METRICS_BIND_ADDR` | no | `$POD_IP:9090`, else `127.0.0.1:9090` | Listener for `/metrics`. |
| `POD_IP` | no | — | Set by Kubernetes; used for the metrics default above. |
| `MATRIX_MCP_ALLOWED_ORIGINS` | no | origin of `MATRIX_MCP_RESOURCE_URL` plus loopback | Comma-separated browser origins allowed on `/mcp` and `/channel`. Replaces the default list. |
| `MATRIX_MCP_TRUSTED_PROXY_HOPS` | no | `1` | Proxies in front of the server, counted from the right of `X-Forwarded-For`. |
| `MATRIX_MCP_RATE_LIMIT_READS_PER_MIN` | no | `60` | Per-user read quota. |
| `MATRIX_MCP_RATE_LIMIT_WRITES_PER_MIN` | no | `30` | Per-user write quota. |
| `MATRIX_MCP_MAX_INITIALIZES_PER_IDENTITY` | no | `16` | MCP `initialize` burst per user. |
| `MATRIX_MCP_INITIALIZE_REFILL_SECS` | no | `120` | Refill interval for that burst. |
| `MATRIX_MCP_DOWNLOAD_MAX_BYTES` | no | `5242880` | Largest attachment `download_attachment` returns. |
| `MATRIX_MCP_UPLOAD_MAX_BYTES` | no | `10485760` | Largest file fetched from a URL for upload. |
| `MATRIX_MCP_DEVICE_ID_BOOTSTRAP` | no | — | One-time device id to adopt on first start; see [`docs/cross-signing-recover-flow.md`](docs/cross-signing-recover-flow.md). |
| `MATRIX_MCP_TTS_BASE_URL` | no | — | OpenAI-compatible TTS endpoint for `send_tts_voice_message`. Without it the tool is refused. |
| `MATRIX_MCP_TTS_BEARER_TOKEN` | with TTS | — | Bearer token for that endpoint. |
| `MATRIX_MCP_TTS_VOICE` | no | `default` | Voice preset when a call names none. |
| `MATRIX_MCP_TTS_LANGUAGE` | no | `en` | Language code when a call names none. |
| `MATRIX_MCP_TTS_EXAGGERATION` | no | `0.5` | Expressiveness (0 to 1) when a call names none. |
| `MATRIX_MCP_HTTP_DIAG` | no | off | `1`/`true`/`on`/`yes` logs sanitized per-request HTTP metadata. |
| `MATRIX_MCP_LOG_FORMAT` | no | compact | `json` for JSON log lines. |
| `RUST_LOG` | no | `matrix_mcp=info,tower_http=info,axum=info,info` | Log filter. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | no | — | Enables OpenTelemetry trace export over gRPC, e.g. `http://otel-collector:4317`. `https://` is not supported. |

A tool that is switched off is missing from the list and refused when called, on `/mcp` and `/channel`.

To check your settings without starting the server:

```sh
docker run --rm --platform linux/amd64 --env-file .env ghcr.io/take-back-control/matrix-mcp:latest --check-config
```

## Security

- **Transport:** Streamable HTTP. `Host` is checked against the host of
  `MATRIX_MCP_RESOURCE_URL` plus loopback names, and `Origin` against
  `MATRIX_MCP_ALLOWED_ORIGINS`; requests without `Origin` (non-browser
  clients) are accepted, a foreign `Origin` gets 403.
- **Logging:** the server's own request and rejection lines carry method, path,
  status and fixed reason codes only: never tokens, query strings, request
  bodies, message contents or Matrix IDs. The MCP SDK's own WARN lines include
  a rejected `Host` or `Origin` value and session ids, and its INFO line on
  `initialize` names the client. One INFO line per tool call on the
  `matrix_mcp::audit` target records the caller's Matrix ID, the tool, the
  room id and the outcome. Other lines (client start-up, `/channel`, failed
  tool calls, matrix-sdk request errors) can also contain user and room ids,
  so treat the logs as private. Do not run with `RUST_LOG=debug` in
  production: the MCP SDK logs full tool results at debug level.
- **Message content:** each message body is also returned wrapped and escaped in
  `untrusted_body` (`read_message` also returns the raw event), and text that looks like a
  prompt injection is marked `suspicious`.
  `/channel` delivers nothing until the account lists allowed senders in its
  own account data.
- **Outbound fetches:** tools that take a URL accept HTTPS only and refuse
  private and loopback addresses.
- **Image:** distroless, non-root, digest-pinned base; every release image is scanned with
  Trivy before it is published.
- This server sees your **decrypted** Matrix content, and so does the AI
  client you connect. Run your own instance. Scope and trust boundaries:
  [`THREAT_MODEL.md`](THREAT_MODEL.md), implementation notes:
  [`docs/security.md`](docs/security.md).
- Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Operations

Health: `GET /health` (`ok`) and `GET /version` (release tag and revision).
Metrics: `9090/metrics` (Prometheus). Pepper and client-secret rotation,
debugging and recovery for accounts with no human:
[`docs/operations.md`](docs/operations.md).

## Compatibility

| | |
|---|---|
| MCP protocol | 2024-11-05 to 2025-11-25, negotiated via `initialize`; no 2026-07-28 or `server/discover` |
| SDK | rmcp 3, matrix-sdk 0.20.1 |
| Rust | 1.96 (lint with 1.98.0, as CI does) |

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
```

Conventional Commits for messages. Engineering notes for
contributors and agents are in [`AGENTS.md`](AGENTS.md). Further reading:
[`docs/architecture.md`](docs/architecture.md),
[`docs/decisions.md`](docs/decisions.md),
[`CHANGELOG.md`](CHANGELOG.md).

## License

MIT (SPDX: `MIT`) — Copyright (c) 2026 Julian Lindner, as in [LICENSE](LICENSE).
