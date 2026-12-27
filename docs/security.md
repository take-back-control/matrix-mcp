# Security

## What matrix-mcp is, security-wise

matrix-mcp is a Matrix client running on a server. It holds per-user
E2EE device keys and can decrypt messages on behalf of users. From a
threat-model perspective it is **part of the user's TCB** for E2EE –
equivalent to Element X on a laptop or a mautrix bridge in the cluster.

Any operator deploying this server should treat its pod like a
cross-signing device: compromise of the pod means compromise of every
room key for every user who has used that pod.

---

## Attacker model

We consider the following adversaries:

1. **External network attacker** – can observe traffic from outside the cluster.
2. **Rogue claude.ai client** – a claude.ai session (or bearer token
   holder) calling tools with malicious intent.
3. **Leaked bearer token** – a valid MAS access token extracted from
   network traffic or session data.
4. **Pod compromise** – attacker has code execution inside the container.
5. **Disk-only access** – attacker exfiltrates the PVC without the pod env.
6. **Pepper compromise** – attacker reads `MATRIX_MCP_STORE_PEPPER` only.
7. **MAS compromise** – attacker can mint tokens that pass introspection.
8. **Synapse compromise** – attacker controls the homeserver.

---

## What each compromise gives an attacker

| Attacker | Gets | Doesn't get | Primary defence |
|---|---|---|---|
| External network | Nothing – traffic is encrypted | Plaintext requests | TLS at your reverse proxy |
| Rogue claude.ai client | Tool calls as that user | Other users' data | Per-user isolation, rate limits, audit log |
| Leaked bearer token | Same as rogue client for that user | Persistent access (tokens expire) | Token TTL, 60 s introspection cache max |
| Pod compromise (read) | Pepper + disk → all user key stores | Audit logs already shipped elsewhere | PSS restricted, read-only root FS |
| Pod compromise (exec) | Full control of all active sessions | Keys for users not yet synced | Single replica, no root, no privilege escalation |
| Disk-only (PVC exfil) | Encrypted SQLite blobs | Plaintext keys (no pepper) | HKDF key derivation; pepper lives only in env |
| Pepper-only | Derivation formula | Nothing without the stores | Pepper and disk must both be compromised |
| MAS compromise | Mint passing tokens → pod-level access | Historical keys (users not connected since) | Token expiry, Synapse scope re-validation |
| Synapse compromise | All Matrix data | Nothing new beyond Synapse compromise | Out of scope – Synapse compromise is terminal |

### Headline risk

**Full pod compromise reveals all room keys for all users who have
connected to this pod.** This is inherent to server-side E2EE – a
server holding device keys must be treated as a trusted device.

Mitigating factors: single-replica (blast radius bounded to one pod),
PSS-restricted namespace, read-only root filesystem, audit logging.

---

## Mitigations in place

### Storage encryption

- SQLite stores encrypted by `matrix-sdk`'s `StoreCipher`.
- Per-user passphrase = `HKDF-SHA256(salt=mxid, ikm=pepper,
  info="matrix-mcp-store-cipher v1")`; a per-device store also has the device
  id in `info`.
- A store belongs to one Matrix device and to the MAS subject that created it;
  see [`multi-device.md`](multi-device.md).
- Pepper is a Kubernetes Secret sourced from your secret store.
  **Never written to disk.**

### Pod hardening (PSS restricted)

- `runAsNonRoot: true`, `runAsUser: 65532`
- `readOnlyRootFilesystem: true`
- `allowPrivilegeEscalation: false`
- `capabilities.drop: ["ALL"]`
- `seccompProfile.type: RuntimeDefault`

### Network boundary

The server does not restrict source addresses. Add an IP allowlist or
NetworkPolicy in front if you need one.

### Authentication

- MAS opaque-token introspection on every request.
- Tokens **must** carry a Matrix C-S API scope token
  (`urn:matrix:client:api:*` or MSC2967 unstable equivalent).
- `aud` validated against our resource URL when present; missing `aud`
  accepted with a WARN log (claude.ai behaviour – see ADR-03).
- Introspection cached 60 s or token TTL, whichever is shorter.
- Cache invalidates on a 401 from Synapse.
- MAS `sub` (stable ULID) is carried in the authenticated identity and used
  for per-identity controls such as rate limiting. Key-backup cooldowns are per
  subject and device, because a pull fills only that device's store.
  Stores are keyed by MXID and device, and record the subject that owns them.

### /setup hardening

- OAuth state and PKCE verifier live in a cookie, so a sign-in finishes only in
  the browser that started it. Setup sessions are capped at 64 and TTL-pruned.
- CSRF token on `POST /setup/recover`, validated in constant time.
- Both cookies: `__Secure-` prefix, `Path=/setup`, `HttpOnly`,
  `SameSite=Lax`, session-only (no Max-Age).
- Setup sessions are isolated from the `/mcp` auth path.

### Rate limiting

- Per-identity token-bucket: `sha256(bearer)[..16]` + MAS subject ULID.
- Defaults: 60 reads/min, 30 writes/min. Configurable via env.

### Audit logging

- Every tool call: timestamp, MXID, tool name, room_id, outcome, latency,
  error class.
- Every token introspection: MXID, outcome and the first 16 hex characters of
  the token's SHA-256.
- **Never logged:** message bodies, recovery keys, bearer tokens, room content.
- Written to stdout with the other log lines.

### Input caps

- `read_recent_messages`: limit capped at 200.
- `send_text_message`: body capped at 64 KiB.
- `room_members`: capped at 1000.
- `read_room_verification_state`: 1–16 joined IDs; streamed 64 KiB membership /
  4 KiB encryption cap, 8-second overall deadline and no redirects.
- `search_messages`: capped at 100 results.
- `download_attachment`: declared + actual size checked against cap (default 5 MiB).
- `send_image_from_url`: HTTPS only, 3 redirects, 15 s timeout, cap 10 MiB.

### Supply chain

- CI `cargo deny` + OSV on every PR and daily.
- Container base images digest-pinned in Dockerfile.
- GitHub Actions pinned to full commit SHAs.
- `#![forbid(unsafe_code)]` at the crate root.

---

## Residual risk

| Risk | Status |
|---|---|
| Pod compromise leaks all active user key stores | **Accepted** – inherent to server-side E2EE. Mitigated by pod hardening + audit log. |
| vodozemac X25519 contributory-check issue (Feb 2026) | **Monitor** – will bump matrix-sdk when the fix lands upstream. |

---

## Things we explicitly do NOT do

- **No persistent refresh-token storage.** Refresh tokens flow claude.ai → MAS → claude.ai.
- **No unsafe Rust.** `#![forbid(unsafe_code)]` enforced.
- **No rate-limit bypass paths.** All tool calls share the same middleware.
- **No SAS verification path.** Cross-signing uses `/setup` only.
- **No recovery key in chat.** The `recover_with_key` MCP tool was removed;
  the key flows only via the browser `/setup` form.
