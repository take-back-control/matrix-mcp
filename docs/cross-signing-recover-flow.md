# Cross-signing & /setup recovery flow

This document is the operational reference for matrix-mcp's E2EE
bootstrap and recovery: how cross-signing is set up the first time,
what auto-rotates and what doesn't, and how to verify
cryptographically that the device is actually trusted from outside
the SDK's own opinion of itself.

If the connector "works in claude.ai" but other clients (Element X
on iPhone, Element for macOS) treat matrix-mcp's device as
*Unverified*, this is the document.

## The three keys that have to agree

For a Matrix client (e.g. Element on the account owner's laptop) to trust
matrix-mcp's device and share megolm room keys with it on request,
**three** things must be true on Synapse simultaneously:

1. The user has cross-signing **public** keys published — master,
   self-signing, user-signing — at `/_matrix/client/v3/keys/query`.
   These ed25519 pubkeys are derived from **private** keys held
   client-side; the user typically wrote them once when first
   enabling Secure Backup in Element.
2. matrix-mcp's **device** is registered on Synapse with a specific
   ed25519 + curve25519 keypair, under the device id matrix-mcp
   advertises in its protected-resource metadata.
3. matrix-mcp's device record carries a **cross-signing signature**
   from the user's self-signing key — a signature whose payload is
   the canonical-JSON of the device's keys, and whose ed25519 must
   verify against the published self-signing pubkey.

If signature #3 fails to verify against pubkey #1, peers refuse to
trust the device. They don't share keys. Decryption of historical
E2EE messages fails for any session the device wasn't an in-room
recipient of.

You can verify all three independently against the live Synapse
database — see *Verifying cryptographically* near the end.

## First-time setup

Call a Matrix tool before you open `/setup`: `/setup` only uses the client that
tool call built, and returns HTTP 428 when there is none.

1. **Connect** the Matrix MCP connector in claude.ai. Step through
   MAS consent.
2. **In claude.ai**, send a message that uses any *real* matrix-mcp
   tool — for example: *"Use matrix-mcp list_joined_rooms."*
   - This step builds the matrix-sdk client server-side with
     claude.ai's properly device-bound token.
   - `whoami` does **not** count — it only reads the OAuth
     introspection result, never touches the matrix-sdk client.
     Tools that do count: `list_joined_rooms`, `read_recent_messages`,
     `verify_status`, anything that actually queries Matrix state.
3. **Browser → `https://<your-matrix-mcp-host>/setup`** → sign in
   → paste your Secret Storage recovery key → submit.
4. The page says "Encrypted rooms are unlocked". Done.

If step 3 returns HTTP 428 ("matrix-mcp has no active Matrix session for your
account"), go do step 2 first. This also happens after a server restart, or when
the session has expired since the last tool call.

## Auto-rotating device id

matrix-mcp picks its Matrix device id at startup from
`<MATRIX_MCP_STORE_DIR>/.device-id` (the PVC root). The resolution
order is:

1. **File exists** → use the value verbatim.
2. **File missing**, env `MATRIX_MCP_DEVICE_ID_BOOTSTRAP=<id>` set →
   write `<id>` to the file, use it. *One-shot, to keep a known id.*
3. **File missing**, no env override → generate `MATRIXMCP-XXXXXXXX`
   (8 random Crockford-base32-ish chars), write it, use it.

After step 2 or 3, subsequent boots take path 1 and the id is
stable. The well-known doc advertises whatever id was resolved.

The id lives on the PVC so that it is lost together with the keys. A new
keypair under an old device id would be refused by Synapse
(`SigningKeyChanged`); a fresh id is not.

### If the PVC is lost

When the PVC is wiped:
- New pod boots, sees no `.device-id`, generates a new one (e.g.
  `MATRIXMCP-7K3PXQ8N`), writes it to the fresh PVC.
- Well-known doc now advertises `device:MATRIXMCP-7K3PXQ8N`.
- claude.ai's existing connector token is bound to the **old**
  device id. The server has no store for it, and Synapse already
  holds that device's keys, so building a client for it is refused
  rather than minting a second keypair (see
  [`multi-device.md`](multi-device.md)). Tool calls return that
  refusal.
- User notices the connector is broken → in claude.ai, **disconnect
  and reconnect** the Matrix MCP connector. claude.ai re-fetches the
  well-known doc, requests the new scope, MAS issues a fresh
  device-bound token.
- User continues from step 2 of *First-time setup*.

Old device ids accumulate as zombie records in MAS sessions and
Synapse `e2e_device_keys_json`. They're cosmetic — Element will
ignore unverified zombie devices on /keys/query. Remove them from
the MAS sessions page when you feel like it; no rush.

## Verifying cryptographically (without trusting the SDK)

When in doubt, ignore `verify_status` and check the chain
directly against the Synapse database. Three SELECTs
plus a tiny ed25519 verification script.

```bash
# 1. Pull device's published keys + inline signatures.
kubectl -n <postgres-namespace> exec <postgres-pod> -c postgres -- psql -U postgres -d synapse -tA -c "
  SELECT key_json
  FROM e2e_device_keys_json
  WHERE user_id='@<user>:<server>' AND device_id='<DEVICE_ID>';
"

# 2. Pull user's cross-signing pubkeys (master + self_signing + user_signing).
kubectl -n <postgres-namespace> exec <postgres-pod> -c postgres -- psql -U postgres -d synapse -tA -c "
  SELECT keytype, keydata
  FROM e2e_cross_signing_keys
  WHERE user_id='@<user>:<server>'
  ORDER BY stream_id DESC LIMIT 6;
"

# 3. (Optional, older signature storage path) Pull from the legacy
#    signatures table — signatures uploaded *after* the device
#    existed inline often go here instead of into key_json.
kubectl -n <postgres-namespace> exec <postgres-pod> -c postgres -- psql -U postgres -d synapse -tA -c "
  SELECT key_id, signature
  FROM e2e_cross_signing_signatures
  WHERE target_user_id='@<user>:<server>' AND target_device_id='<DEVICE_ID>';
"
```

The verification: canonical-JSON-encode the `key_json` from query 1
*after stripping the `signatures` field*, then `ed25519.verify`
that canonical-bytes against the published self-signing pubkey
from query 2.

A worked example lives at `scripts/verify-device-signature.py`
(uses `PyNaCl` and `canonicaljson`). Three outcomes:

| Step 1 (master → self_signing) | Step 2 (self_signing → device) | Diagnosis |
| --- | --- | --- |
| ✓ | ✓ | Device is properly cross-signed. If peers still don't trust it, their `/keys/query` cache is stale; restart the peer client. |
| ✓ | ✗ | The signature on Synapse was made with a different private key than the published self-signing pubkey's pair. Most likely cause: cross-signing was reset after the last `/setup`. Recovery: run `/setup` again with the current recovery key. |
| ✗ | * | Master and self-signing keys on Synapse are inconsistent with each other — Secret Storage / Synapse drift from a prior partial reset. This is a user-account issue, not a matrix-mcp issue; the user needs to reset cross-signing identity from a verified primary client. |
