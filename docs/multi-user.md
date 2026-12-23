# Multi-user

matrix-mcp can serve multiple Matrix users from a single deployment.
Each authenticated user gets their own matrix-sdk client, encrypted SQLite
store, rate-limit bucket and audit room. This page documents the isolation
guarantees.

## State that is per-user

| Thing | Where it lives | Keyed by |
|---|---|---|
| matrix-sdk client | `MatrixClientCache` (in-memory) | MXID + device id |
| Encrypted SQLite store | legacy `<store_root>/<sha256(MXID)[..32]>/` for the device recorded in it; otherwise `<store_root>/devices/<hash(MXID, device)>/` | MXID + device id |
| Store encryption key | legacy: `HKDF-SHA256(salt = MXID, ikm = pepper, info = "matrix-mcp-store-cipher v1")`; per-device: the same with the device id bound into `info` | MXID (+ device) + global pepper |
| Channel sessions, allowlist cache, permission prompts | `ChannelRegistry` (in-memory) | MXID + device id |
| Audit room id | Matrix `account_data` event `m.audit_room` | the user's own account |
| Rate-limit bucket | In-memory token bucket map | access token and MAS subject |
| Recovery-key prompt cookie | `__Secure-` cookie, `Path=/setup`, `SameSite=Lax` | per browser session |

Two users connecting from claude.ai with distinct, non-collidable
MXIDs share **none** of the above. Two devices of the **same** user share
only what is per account (audit room, rate-limit subject, Secret Storage);
see [`multi-device.md`](multi-device.md). The only thing they share is the
deployment-wide pepper, which is never exposed to either user.

## MXID cannot be spoofed

The MXID for an incoming request is derived inside MAS introspection
(`src/mas.rs`), not taken from anywhere the client controls:

```
identity.mxid = "@" + introspection.username + ":" + config.server_name
```

`username` comes from MAS's response to `POST /oauth2/introspect`,
which is authenticated with matrix-mcp's pre-registered client secret
over TLS. `server_name` is a static deployment config value. The
client never gets to influence either.

A malicious user can't even race the resolution: introspection
happens before tool dispatch, in the same async task, and the result
is moved by value into the tool handler. There is no in-between
moment where another MXID could be substituted.

## Store-path collisions are not realistic

`mxid_dir_name(mxid)` returns the first 16 bytes of `sha256(mxid)` as
32 hex characters. SHA-256 collision resistance is the security
boundary; two **distinct** MXIDs producing the same 16-byte prefix is
not a realistic event.

Tests in `src/matrix_client.rs`:

- `mxid_dir_name_is_stable` – same input → same output.
- `mxid_dir_name_differs_per_user` – different MXIDs → different
  paths.

## Reused usernames

A store belongs to the MAS subject that created it. If a username is reassigned,
another subject that presents the same MXID and device is refused; see
[`multi-device.md`](multi-device.md).

## Audit room is per-user by protocol

`set_audit_room(room_id)` calls `client.account().set_account_data(...)`
with an `m.audit_room` event. Matrix `account_data` is
scoped to the calling user account – Synapse refuses cross-user reads
and writes at the API level. A user setting an audit room only
affects their own audit timeline.

When matrix-mcp emits a notice, it does so via that user's matrix-sdk
client, posting as that user. Another user's matrix-sdk client never
touches the room.

## What is **not** isolated

- The deployment-wide pepper. If it leaks while on-disk stores still
  exist, every user's store decrypts. Rotation is destructive –
  every user re-runs `/setup`. See
  [`docs/operations.md`](operations.md) for the procedure.
- The matrix-mcp operator. Whoever runs the binary has unfettered
  access to every connected user's decrypted content. See
  [`THREAT_MODEL.md`](../THREAT_MODEL.md).
- Synapse and MAS. Both are upstream of the isolation boundary – a
  compromise there compromises everyone.
- Process-global resource limits. The session pool (`MAX_SESSIONS =
  2048`), the global key-backup concurrency cap (`MAX_CONCURRENT = 4`),
  and the upload/download byte caps apply across all users in
  aggregate. The per-bearer + per-MAS-subject rate limits then ensure
  no single user can monopolise the shared budget.

## How to verify

1. Connect two test users from two browsers.
2. `ls <store_root>` – two directories, both 32-char hex, neither
   matching either MXID in plaintext.
3. Have user A call `set_audit_room` for a room user A controls.
4. Have user B make a write call. Confirm the notice does **not**
   appear in user A's audit room.
5. Tail the audit-log stream and confirm each tool call carries the
   correct `mxid` envelope.
