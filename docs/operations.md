# Operations

Request checks, logging, debug recipes and rotation procedures. The
[README](../README.md#configuration) lists every environment variable.

---

## Requests and sessions

### `Origin` validation

The MCP Streamable HTTP spec says servers MUST validate `Origin`, and both
`/mcp` and `/channel` always do. With `MATRIX_MCP_ALLOWED_ORIGINS` unset the
allow-list is this server's own public origin (scheme and authority of
`MATRIX_MCP_RESOURCE_URL`) plus the loopback origins `http://localhost`,
`https://localhost`, `http://127.0.0.1`, `https://127.0.0.1`, `http://[::1]`
and `https://[::1]`, each on any port. `Host` is validated as well.

A request with no `Origin` header passes: that is what non-browser MCP
clients (Claude Desktop, VS Code, Cursor, CLI tools, server-side connectors)
send. A present `Origin` that is not on the list gets 403, and rmcp logs the
rejected value at WARN under `rmcp::*`. If a client sends an app-private
`Origin`, list it in `MATRIX_MCP_ALLOWED_ORIGINS`; setting the variable
replaces the default list, so include the public origin too if browsers on
it should still pass. Startup logs `Origin validation enabled for /mcp and /channel`
with the number of origins, not the origins.

### Rejection and request logging

Every 401 and 429 this server produces itself logs one WARN line, target
`matrix_mcp::rejection`, message `request rejected`, with four fixed fields:
`status`, `method` (fixed label), `path` (fixed label: `/mcp`, `/channel`,
`/mcp/*`, `/channel/*`, `/token/introspect` or `other`) and `reason`
(`missing_bearer`, `token_inactive`, `audience_mismatch`,
`initialize_rate_limited`). No header value, token, token hash, query
string, MXID or session id. The `/setup` 429 (`setup_session_map_full`) logs the same four fields on
its existing WARN line. These are on whatever `MATRIX_MCP_HTTP_DIAG` says.

tower-http's per-request span (`tower_http::trace::make_span`, DEBUG, name
`request`) records only `method` and `path`, never the query string or a
header.

`MATRIX_MCP_HTTP_DIAG=1` logs one INFO event per `/mcp` and `/channel` request
(`matrix_mcp::http_diag`): method, path class, status, latency and fixed labels
or booleans for the common headers. No header values, query strings, bodies or
identities. Use it for a short time only. No event is written while a tracing
span is active, so keep `RUST_LOG` without `tower_http=debug` or span
directives; with a filter that enables the request span the switch is ignored
and logs the WARN `MATRIX_MCP_HTTP_DIAG ignored: …` at startup.

rmcp logs on its own: WARN or ERROR with a rejected `Host`, `Origin` or
`MCP-Protocol-Version` value or a session id, and on every `initialize` an INFO
line with the client's `clientInfo`.

### Durable MCP sessions

Session state is persisted under `{MATRIX_MCP_STORE_DIR}/mcp-sessions/` — one
small JSON file per session, named `sha256(session_id)`, holding the client's
`initialize` parameters (no tokens, no identity). A restart, a rollout, or an
idle eviction therefore does not invalidate a client's `Mcp-Session-Id`: the
next request carrying it is restored transparently instead of getting a `404`
that would force a fresh handshake.

Entries expire seven days after their last write and the directory is capped at
4096 sessions.

---

## Debug recipes

### "/setup/callback: Unknown or expired state"

The state is kept in a cookie. The sign-in was finished in another browser,
the browser refused the cookie, or a second sign-in replaced it. Start again
from `/setup`.

### "MAS returned active token without aud claim; accepting" in logs

Normal behaviour when claude.ai's MCP connector omits the `resource=`
parameter in the token request. The log is a WARN but the token is still
accepted – compensating controls (Matrix scope check, Synapse re-validation)
remain in place. Not actionable unless it disappears entirely (would mean
all tokens suddenly have `aud`, indicating a MAS behaviour change).

### "parse device_id from scope" or device_id missing

MAS sometimes omits `device_id` from the introspection response even with
`X-MAS-Supports-Device-Id: 1`. matrix-mcp falls back to parsing it from
the scope string (`urn:matrix:client:device:<id>`). If both are missing,
`device_id` is `null` in `whoami`, and every tool except `whoami` and
`read_room_verification_state` fails with `OAuth token has no device_id`. The
client has to request the device scope that
`/.well-known/oauth-protected-resource` lists; reconnect it.

Check the raw introspection response by temporarily adding a debug log,
or by calling the MAS introspect endpoint directly:

```bash
curl -su 'CLIENT_ID:CLIENT_SECRET' \
  https://matrixauthservice.example.com/oauth2/introspect \
  -d "token=<bearer>" | jq .
```

### verify_status returns cross_signed: false after /setup

Wait ~30 s for the sync task to pick up the updated key state. If it's
still false after a minute:

1. Check the pod logs for `request_user_identity` errors.
2. Try `verify_status` again – a transient /keys/query failure will
   resolve on retry.
3. If the device doesn't appear in Element X's verified devices list at
   all, the recovery key may have been wrong. Run `/setup` again.

### MCP session expired / auth loop

claude.ai holds its own refresh token. When the access token expires,
claude.ai refreshes via MAS. If the loop restarts entirely (new DCR
registration), it's because MAS revoked the claude.ai client. This can
happen after a MAS restart with ephemeral client storage. Re-adding the
connector in claude.ai settings reregisters the client.

### "rate limit exceeded" on every call

Check if the rate limit env vars were set to very low values. Defaults
are 60 reads/min and 30 writes/min per identity. If a single claude.ai
session is hitting this under normal use, raise the limits:

```yaml
# in deployment.yaml env section
- name: MATRIX_MCP_RATE_LIMIT_READS_PER_MIN
  value: "120"
```

---

## Pepper rotation (destructive)

**This destroys every user's encrypted store. All users must reconnect and re-run /setup.**

1. Generate a new pepper:
   ```bash
   openssl rand -hex 32
   ```
2. Update `MATRIX_MCP_STORE_PEPPER` in your secret store.
3. Stop the server, delete its volume and create an empty one. The image has no
   shell, so the files cannot be deleted from inside the container:
   ```bash
   kubectl -n matrix-mcp scale deploy/matrix-mcp --replicas=0
   kubectl -n matrix-mcp delete pvc matrix-mcp-data
   ```
4. Apply the PVC again and scale back to 1. The server starts with no user
   stores and no sync state.
5. Each user must remove and re-add the connector, call one tool such as
   `list_joined_rooms`, and then open `/setup` to import the recovery key.

Element X will prompt users to verify the new matrix-mcp device.

---

## OAuth client_secret rotation

Rotates the MAS introspection credentials. Non-destructive – existing
user sessions continue after rotation.

1. Generate a new secret:
   ```bash
   openssl rand -hex 32
   ```
2. Update `MATRIX_MCP_INTROSPECTION_CLIENT_SECRET` in your secret store.
3. Update the matching client secret in your MAS configuration.
4. Apply the updated ExternalSecret (or wait for the refresh interval):
   ```bash
   kubectl -n matrix-mcp annotate externalsecret matrix-mcp \
     force-sync=$(date +%s) --overwrite
   ```
5. Restart the pod to pick up the new secret from env.
6. Verify: `curl -i https://matrix-mcp.example.com/health` should return
   200. If MCP calls return 500 with `introspection upstream error` and the log
   says `MAS introspection endpoint returned non-2xx: 401`, the secret in MAS
   and the one here differ – double-check step 3.

---

## Recovery key change (user-initiated)

If a user changes their Matrix Secret Storage recovery key in Element X,
the old key imported via `/setup` is no longer valid for future key
backups. The existing cross-signing state is not affected – the user
is already verified.

To update: user visits `/setup` again and pastes the new recovery key.
The `recover()` call replaces the old secret storage credentials.
No data is lost; the existing store remains valid.


## Recovery for accounts with no human

`/setup` is how a cross-signing identity gets into this deployment, and it is a
browser flow: sign in at MAS, paste the recovery key Element produced. That
assumes somebody can sign in.

A **bot account has nobody**. Its identity would therefore live in exactly one
place — this deployment's encrypted store. Lose the volume, move the
deployment, or rebuild the store, and the identity is stranded: the homeserver
still holds a master key, so `bootstrap_cross_signing` correctly refuses to
mint a second one, and the account is left permanently unverifiable.

**Nothing needs configuring.** When `bootstrap_cross_signing` creates an
identity, it also writes it to Secret Storage under a passphrase derived from
the pepper and the MXID:

```text
passphrase = HKDF-SHA256(salt = mxid, ikm = pepper,
                         info = "matrix-mcp-recovery v1")
```

the same construction as for the store cipher, with a different `info` string. When a client is built for that account
later — on another pod, after a volume loss, in a fresh deployment — the
identity is imported back automatically.

### What this does and does not grant

It grants nobody anything new. The pepper already decrypts every per-user
store, and those stores already contain the same cross-signing private keys.
Anyone holding the pepper could read them before this existed.

It never touches a human's identity. The passphrase is only ever *written* by
`bootstrap_cross_signing`, which refuses to run on an account that already has
a cross-signing identity — so it only ever applies to accounts this deployment
set up itself. Reading is a `recover()` attempt that simply fails for every
human user, whose Secret Storage is locked with their own key and is left
untouched. `/setup` remains the route for those.

Pepper rotation is already documented as destructive to the stores. It is
equally destructive here: rotate it and previously created identities can no
longer be recovered.

### One matrix-sdk client per device

**Never point two matrix-sdk clients at the
same access token.** Both build a crypto store and generate identity keys for
the same device id, only one set can be advertised, and the loser can decrypt
nothing while looking perfectly healthy. Reissuing the token does not fix it —
the device id, and its keys, survive. Recovery cannot fix it either: it
restores an identity, not a device. Give each consumer its own account.
