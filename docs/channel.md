# Push Matrix into a running agent (`/channel`)

A [Claude Code channel](https://code.claude.com/docs/en/channels) is an MCP
server that pushes events into a session that is already open, so the agent
reacts to things happening while you are away from the terminal. `/channel`
implements it for Matrix: message the account from your phone and it lands in
the session's context; the agent answers in the room.

Point a session at it. The header is static and cannot refresh, so the token has
to be long-lived and bound to a device. The access token of a normal OAuth
sign-in expires after minutes. MAS issues a token without an expiry:

```sh
mas-cli manage issue-compatibility-token <username> <device-id>
```

Choose a new device id for each session, for example `AGENT-CHANNEL-1`.

```json
{ "mcpServers": { "matrix": {
    "type": "http",
    "url": "https://matrix-mcp.your-domain.example/channel",
    "headers": { "Authorization": "Bearer ${MATRIX_TOKEN}" } } } }
```

```sh
export MATRIX_TOKEN=...            # from your secret manager, not a file
claude --dangerously-load-development-channels server:matrix
```

The flag is not a testing step. During the channels research preview
`--channels` accepts only plugins on an Anthropic-maintained allowlist, and a
private marketplace does not qualify, so any self-hosted channel uses the
development flag permanently. It shows a full-screen confirmation at startup.
Channels also need Anthropic authentication (claude.ai or a Console key) and
are unavailable on Bedrock, Vertex and Foundry.

**Nothing is pushed until you say who may push.** The sender allowlist lives in
the account's own Matrix account data, so each account configures itself:

```jsonc
// event type: app.matrix_mcp.channel
{
  "allowed_senders": ["@you:your-domain.example"],
  // optional: where permission prompts go. See below.
  "permission_room": "!your-dm-with-the-bot:your-domain.example"
}
```

Write the event with a Matrix client's developer tools or the client-server
API. The `set_account_data` tool refuses it, so an assistant cannot be talked
into adding a sender.

Absent or empty means nothing is delivered. An ungated channel is a
prompt-injection vector: message bodies reach a model holding live credentials
with no human turn in front of them. Gating is on the **sender**, never the
room, because those differ in a group. Bodies are wrapped and escaped by the
same content sandbox the read tools use, and anything tripping the injection
heuristic is tagged `suspicious="true"`.

Messages that arrive while no session is listening are replayed when one
attaches, watermarked by the account's own read receipt. The server never
writes that receipt itself — it cannot observe delivery — so the agent
acknowledges with `mark_read` and delivery is at-least-once.

When the homeserver stops accepting the token, the session gets one last event
that says so. Nothing arrives after it until the session reconnects with a valid
token.

**Approving tool calls from Matrix.** The channel mount also declares
`claude/channel/permission`, so when a session on it hits a permission prompt
the same prompt arrives as a Matrix message carrying a five-letter request id:

```
Claude wants to run Bash: Run shell command
{"command": "cargo test --all-features"}

Reply "yes qmzkd" or "no qmzkd"
```

Answer `yes <id>` or `no <id>` and the tool call runs or is rejected. The
terminal dialog stays open the whole time; whichever answer arrives first wins.
The id is not shown in the terminal, so that message is the only place to learn
it. Relay covers tool-use approvals only — project trust and MCP consent
dialogs never leave the terminal.

The reply goes through the **same sender allowlist** as everything else, and it
must, because anyone who can reply can approve tool use in the session. A
verdict from a sender who is not on the list is dropped without being applied
and without being forwarded as chat.

Prompts go to `permission_room` when the account data sets one; otherwise to
the room an allowlisted sender last wrote in. If neither is known the prompt is
dropped with a log line rather than sent somewhere guessed — set
`permission_room` if a session may need approval before anyone has messaged it.

## Accounts with no human

A bot cannot run the browser `/setup` flow, so `bootstrap_cross_signing`
creates its cross-signing identity directly and writes it to Secret Storage
under a passphrase derived from your pepper. Recovery therefore survives losing
the volume, with nothing to configure. It refuses to run where an identity
already exists, so it can never reset one.

**One matrix-sdk client per access token.** Two clients on one device id both
generate identity keys, only one set is advertised, and the loser decrypts
nothing while looking perfectly healthy. Reissuing the token does not fix it.
Give every consumer its own account.
