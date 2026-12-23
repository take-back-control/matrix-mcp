# Several devices on one Matrix account

matrix-mcp serves any device-bound OAuth token MAS accepts. Two agents can
therefore connect as the **same** Matrix account, each with its own device:
for example `@alice:example.org` as `AGENTA-MCP01` and as
`AGENTB-MCP01`. This page says what the server does with that and what
an operator does to move an existing volume onto it.

## Stores and clients

**One client and one store per `(MXID, device)`, and one channel route per
`(MXID, device, MAS subject)`** (`ClientKey` in `src/matrix_client.rs`). All
of it comes from MAS introspection, never from the client.

```text
{store_root}/
  .device-id                               the advertised default device (unchanged)
  {sha256(mxid)[..32]}/                    legacy per-MXID store, never created/moved/deleted
    matrix-sdk-crypto.sqlite3
    matrix-mcp-device-binding              optional; written by an operator, never by the server
  devices/
    {sha256("matrix-mcp device store v1\n" mxid "\n" device)[..32]}/
      matrix-sdk-crypto.sqlite3            one store per device, created on first use
```

### Which store a device gets (`store_layout::resolve_store`)

Decided **before any client is built**. Every refusal leaves the store
contents as they were. **This is not strictly read-only.** Reading an
account opens an existing crypto database through matrix-sdk's own
read-write open path. That can create `-wal`/`-shm` files, runs a WAL
checkpoint, and **migrates a schema older than this build's matrix-sdk**. From
matrix-sdk 0.19 that is every store a 0.17 build wrote: see
[Upgrading matrix-sdk](#upgrading-matrix-sdk-017--019-schema-migration-and-rollback).
It never writes an account, keys or sessions. A missing or **empty** database file
is not opened (the SDK would initialise it). A file that is not SQLite is
refused unopened.

1. **Who owns the legacy store** is read from the Olm account *inside* it,
   by opening it with the unchanged per-MXID key and unpickling the account.
   Never from `.device-id`, never from which grant arrived first.
   - The account names another user → refuse every device.
   - A binding file exists and disagrees with the account → refuse every
     device on the account until an operator resolves it.
   - No account (or no crypto database), binding names a device → that
     device owns it.
   - No account, no binding → refuse every device (`LegacyUnbound`): the
     first token to arrive would otherwise claim it.
   - The database cannot be opened, decrypted, or even `stat`ed → refuse.
     An I/O error is never read as "absent".
2. The legacy owner gets the legacy store, with its original key, history
   and ed25519 identity. If a per-device store **also** exists for that
   device → refuse (`BothClaim`).
3. Any other device gets `devices/<hash>/`. If that exists and holds an
   account, the account must name this `(MXID, device)` or it is refused.
4. **Whenever opening the chosen store would make matrix-sdk mint a new Olm
   account**, the server first asks the homeserver (`POST /keys/query`,
   with the device's own bearer, no redirects, 1 MiB cap) whether it already
   holds keys for that device. The cases are:
   - no store yet;
   - a `devices/<hash>/` directory or crypto database with no account in
     it, e.g. left by a build that died part-way;
   - a legacy store assigned by binding only.

   **Yes** means the device's keys were made by a store this deployment
   does not have, and a new account would be the `SigningKeyChanged`
   failure: refuse. **No usable answer** also refuses. That covers network
   errors, a non-2xx status, a body that does not parse as a keys response
   (typed: `device_keys` must be a map of maps, so `{}` or
   `{"device_keys": null}` is an error, not "no keys"), and a non-empty
   `failures`. Only a well-formed **no** lets the mint happen, and only
   then is a new directory created. A store that already holds this
   device's account is never probed: its keys are on the homeserver because
   it published them.

Per-device stores use
`HKDF-SHA256(salt = mxid, ikm = pepper, info = "matrix-mcp-store-cipher v2 device\n" || device)`,
so one device's store cannot be opened with another's key. The Secret
Storage (recovery) passphrase is still per account, because Secret Storage
is account data.

### Tokens

- **A token only ever reaches its own device's client.** A token for device
  B cannot be looked up under device A's key.
- **The cached client always holds the token being presented.** Any other
  token for the same device (a refresh, an older token still in flight, or
  a second grant bound to the same device id) replaces the client rather
  than being swapped into it. The old client is retired (sync aborted), the
  server waits up to 15 s for in-flight calls to release it, and then it
  rebuilds on the same store, keeping the same keys. If the old client is
  still in use at the ceiling, the call fails with a retryable error rather
  than open a second `OlmMachine` on one store. A request authorised by one
  grant is therefore never carried out with another, possibly revoked,
  token. The cost: tokens that alternate for one device rebuild each time.
- **A different MAS subject for a cached `(MXID, device)`** (a reassigned
  localpart) is refused. It can neither use nor replace the cached client,
  and its channel sessions register under a different route, so they never
  receive the first subject's pushes. `/setup` only sees clients built for
  its own sign-in's subject. **The binding also survives a restart**,
  because each store records its owner in `<store dir>/matrix-mcp-subject`
  (`store_layout::check_subject`). A different subject is refused whether or
  not a client is cached. The server writes the record only when it is about
  to mint a new account in a store, so the recorded subject is the one that
  made the keys. A store that already holds an account and has no record is
  refused for **every** subject until an operator writes one. That covers
  every store written before this, legacy or per-device: the server cannot
  tell the owner apart from a reassigned localpart presenting a token for the
  same device. Any token of the recorded subject, including one issued before
  the restart or a refresh, is accepted.
- A 401 on one device's tool call evicts that device's client only.

### Previously issued grants, and new ones

- **Previously issued device-bound tokens keep working**, whatever device
  they are bound to: the bearer layer never compared the token's device with
  the advertised one, and still does not. Each one is routed to its own
  device's store by the rules above.
- **The RFC 9728 metadata still advertises one default device**, the one in
  `<store_root>/.device-id` (`MATRIXMCP-EXAMPLE1` on the production volume).
  A client that re-runs OAuth from the metadata asks for that device. It
  gets `devices/<hash>/` unless the legacy store's account names it, and it
  is refused if Synapse already has keys for it from a store that no longer
  exists.
- Two grants bound to the **same** device id share one store. Used
  concurrently, they rebuild the client each time the presented token
  changes, so give each agent its own device.

### No automatic store wipes

The device-key "self-heal" that wiped the per-MXID store when `/keys/query`
did not list our device is **gone**. With several devices per account, that
store may belong to a different device from the token that noticed. A wipe
destroys megolm history and mints a second keypair for a device id Synapse
already knows. The check still runs once per client and reports
`matrix_mcp_client_cache_self_heal_total{reason="wipe_disabled"}` and a
`warn` line. Repair is an operator decision.

### `/setup`

`/setup`'s own token is unbound, so it acts on a cached device client. With
exactly one device connected for the account nothing changes. With several,
the form page answers `409` and lists them, and the operator picks one
(`/setup/form?device=<id>`); the choice travels in the form to
`/setup/recover`. It never guesses.

## Migration contract (for the operator)

Nothing here needs data movement. The legacy store stays where it is and
keeps serving the device recorded in it. Steps are written for someone with
cluster access; the author of this change had none and has verified none of
it live.

**0. Before rollout: preserve.** Take a fresh VolumeSnapshot of the
matrix-mcp PVC, and leave any existing ready snapshot alone. Do not delete,
move, or `chmod` anything under the store root.

**0a. Before rollout: nothing else may open the volume while the new image
does.** The first time the new image opens a store it migrates it. The new
image serialises its own opens with an OS lock (`flock` on
`<store root>/<sha256(mxid)[..32]>.lock`, released by the kernel if the
holder dies, so it cannot go stale), but **the 0.17 image does not take that
lock**. An old pod still running when the new one starts can therefore
write a store that is being migrated underneath it. Scale the old deployment
to zero, or use the `Recreate` strategy, and check before starting the new
pod:

```bash
kubectl get pods -n matrix-mcp -o wide   # no matrix-mcp pod may be Running or Terminating
```

This is not checked by the server, and the author could not check the
deployment's strategy (no cluster access). The lock is also held only while
stores are opened, not for a client's lifetime, so even between two new
pods it does not stop both serving one device. Keep rollouts non-overlapping
after the upgrade too.

**1. Before rollout: confirm the legacy owner, on a copy.**
Restore the snapshot to a scratch PVC (or copy the legacy directory to a
scratch volume) and run the new image against it with the production
pepper:

```bash
MATRIX_MCP_STORE_DIR=/scratch/store \
MATRIX_MCP_STORE_PEPPER=<production pepper> \
  matrix-mcp inspect-store @alice:example.org \
    AGENTA-MCP01 AGENTB-MCP01 MATRIXMCP-EXAMPLE1
echo "exit $?"
```

The legacy directory for that account is
`0123456789abcdef0123456789abcdef` (first 32 hex characters of
`sha256("@alice:example.org")`). **`inspect-store` exits non-zero if any
line is `REFUSED`**, so a script can gate on it. On a volume whose stores
predate subject records, the first run is expected to exit non-zero with:

```text
legacy owner: AGENTA-MCP01
AGENTA-MCP01: REFUSED: the store at …/0123456789abcdef0123456789abcdef holds an Olm account but no record of which MAS account it belongs to; …
AGENTB-MCP01: fresh …/devices/fedcba9876543210fedcba9876543210 (no account yet: …) [subject: recorded at first mint]
MATRIXMCP-EXAMPLE1: fresh …/devices/… (no account yet: …) [subject: recorded at first mint]
```

**1a. Record the owner of every store that holds an account.** Take the
owning account's MAS subject (its user id in MAS, a ULID) **from MAS**, not
from a server log, since a log line records whoever presented a token.
Write it alone on one line to `<store dir>/matrix-mcp-subject` on the live
volume, for the legacy directory and for any `devices/<hash>/` directory
that holds an account. The 0.17 image ignores the file. Then re-run step 1
on a fresh copy with `--subject <that subject>`, and expect exit 0 and
`[subject: recorded, matches]` on AGENTA's line. The subject is never
printed. A store recorded for the wrong subject refuses its real owner
until the file is corrected.

`inspect-store` creates nothing but the account's lock file and deletes
nothing, but it is not read-only.
Opening an existing crypto database goes through matrix-sdk's read-write
open path (`-wal`/`-shm` files, a WAL checkpoint, a migration if the schema
is older). **With the matrix-sdk 0.19 image, every store written by the 0.17
image is older**: `inspect-store` migrates the copy's crypto database from
schema 17 to 19 on first open. That is a write, and why it runs on a copy.
A copy it has opened is no longer a copy of what production holds, so use
a fresh one for every run. A line ending in *"no account yet:
the server asks the homeserver before minting one"* marks a store the server
will probe. `inspect-store` itself asks the homeserver nothing, so `fresh`
here does not yet mean the probe in step 4 above will pass.

**2. If the owner is not what you expect, stop.** Do not roll out. In
particular:

- `REFUSED: … holds no Olm account and has no matrix-mcp-device-binding`:
  the store has no account to read an owner from. Only if you **know** which
  device it belongs to, write that id, alone on one line, to
  `<legacy dir>/matrix-mcp-device-binding` on the live volume, then re-run
  step 1 on a fresh copy.
- `REFUSED: could not read the Olm account`: the pepper is wrong or the
  database is damaged. Do not proceed; nothing will open it.
- An owner other than AGENTA: the rest of this procedure still works, but
  AGENTA will be treated as a new device (step 4).

**3. Roll out** the reviewed image. **Rollback is to the step 0 snapshot,
not to the previous image on the same volume.** The first client build
migrates every store it opens to matrix-sdk 0.19's schema, and 0.17 does not
refuse a newer schema; it runs against it (see
[Upgrading matrix-sdk](#upgrading-matrix-sdk-017--019-schema-migration-and-rollback)).
Restoring the snapshot discards whatever the new image wrote since: room keys
received after rollout, and any `devices/` store, including AGENTB's. AGENTB's
keys will already be on the homeserver, so after a later roll-forward the
mint probe refuses AGENTB until it is re-consented (step 4). While rolled
back, stop AGENTB's agent first: with AGENTA cached, an AGENTB token aborts the
old process.

**4. Watch the first build of each device.** Expected log lines
(`kubectl logs -n matrix-mcp <pod> | grep 'building matrix-sdk client'`):

```text
building matrix-sdk client route="@alice:example.org AGENTA-MCP01" store="legacy" …
building matrix-sdk client route="@alice:example.org AGENTB-MCP01"   store="fresh"  …
```

and, on later rebuilds of AGENTB, `store="device"`. A refusal is logged as
`refusing to open a store` with the reason and counted as
`matrix_mcp_client_cache_self_heal_total{reason="store_refused"}`. The tool
call returns the reason.

If AGENTB is refused with *"the homeserver already holds device keys for
AGENTB-MCP01 but this deployment has no store for it"*, AGENTB's keys were
uploaded from a store that is not on this volume. Either restore that store
into `devices/<hash>/`, or sign `AGENTB-MCP01` out in MAS and have AGENTB's
agent reconnect, which is a **re-consent**: a new grant gets a new device.

**5. After AGENTB's first build**, AGENTB is a new, unverified device with no
history:

- Cross-sign it: open `/setup/form?device=AGENTB-MCP01` (with both
  devices connected, `/setup` asks which), or rely on the automatic import
  if this account's Secret Storage was created by this deployment.
- Messages sent before AGENTB existed decrypt only from key backup
  (`request_room_keys`) or not at all. AGENTA's history is untouched in the
  legacy store.

**6. Verify.** Evidence that the change works live, none of which the test
suite can supply:

- Both devices appear in Element for the account, and AGENTA's ed25519 key is
  unchanged from before rollout (Synapse `e2e_device_keys_json` for that
  device, or Element's session list).
- `ls <store_root>/devices/` has exactly one new directory per new device,
  and the legacy directory's mtime/size is otherwise as before.
- One inbound message in a shared room produces one `channel: pushed` line
  per device route with `written` equal to that device's session count, not
  duplicated across routes.
- A token refresh on either device logs `replacing cached matrix-sdk client`
  for that route only, and the pod does not restart.
- AGENTA still decrypts a message from before rollout.

## Upgrading matrix-sdk (0.19 → 0.20): schema migration and rollback

From v0.10.22 this build uses matrix-sdk 0.20.0 (ruma 0.18). The crypto store
keeps schema version 19: no key, session or account table changes. Two
event-cache migrations (019 `timestamp`, 020 `state_key`) each empty the event
cache before adding a nullable column, so the first start refetches room
history on demand, as after the 0.17 → 0.19 reset below. The state store gains
one table (`unavailable_global_profiles`, migration 015).

**Rollback to v0.10.21 on the same volume works:** matrix-sdk-sqlite 0.19.1
only runs migrations for versions below its own (`if version < N`) and does not
refuse a newer database. It ignores the extra table and leaves the new nullable
columns `NULL` on the events it writes. Rolling forward again does not re-run
the migrations, so those events stay without a timestamp in the cache until it
is shrunk or reset; this affects only the cache.

0.20 also enables the event cache by default and removes
`EventCache::subscribe`; the client build now refuses a client without it.

## Upgrading matrix-sdk (0.17 → 0.19): schema migration and rollback

This build uses matrix-sdk 0.19.1. The stores on the volume were written by
0.17.0. The first time 0.19.1 opens one, it **migrates it in place**. No key,
session or account is rewritten, but the database files change and three
things are deleted. The event cache is reset (below). Crypto migration 18 adds
a unique `info` column to `key_requests` and fills it with `UPDATE OR
REPLACE`, which collapses duplicate outgoing key and secret requests to one
row each. Those rows are request bookkeeping, not keys. Migration 19 clears
the sliding-sync position, which this server does not use (read from
matrix-sdk-sqlite 0.19.1 `src/crypto_store.rs` and
`migrations/crypto_store/018_add_gossip_request_info.sql`). Measured on a copy of the
checked-in 0.17.0 fixture (`tests/fixtures/sdk-0.17-store`) by reading each
database's `kv` table `version` row before and after one 0.19.1 `build` +
`restore_session`, outside the test suite:

| database | written by 0.17.0 | after 0.19.1 opens it |
|---|---|---|
| `matrix-sdk-crypto.sqlite3` | 17 | 19 |
| `matrix-sdk-state.sqlite3` | 15 | 16 |
| `matrix-sdk-event-cache.sqlite3` | 14 | 18 (contents reset) |
| `matrix-sdk-media.sqlite3` | 2 | 2 |

- **What was checked to survive**, by
  `a_store_root_written_by_matrix_sdk_0_17_keeps_its_devices_keys_and_history`:
  each device's ed25519 and curve25519 keys, the Olm session with a peer,
  both Megolm sessions, and decryption of a message from each. It checks this
  through the device-scoped cache with two tokens on one MXID, a refresh, and
  both the legacy cipher and a per-device one. The checked-in fixture stays
  byte-identical.
- **The first opens after rollout race the migration unless serialised.**
  Every device of an account opens the legacy crypto database to read its
  owner, so AGENTA and AGENTB reconnecting together both start the 17 → 19
  migration. The loser failed with `duplicate column name: info` and that
  device was refused (fail-closed, and a retry succeeds, but it lands on a
  tool call). Two processes on one volume race the same way. All of an
  account's store opens, and the mint probe with the mint, now happen under
  an OS lock per account (`store_layout::AccountLock`). A waiter gives up
  after 30 s with a retryable refusal. Six concurrent `inspect-store`
  processes on one fixture copy hit the error before the lock, and pass
  every run with it (`tests/inspect_store.rs`).
- **The event cache is reset.** 0.19 stores event ids hashed and drops what
  0.17 cached. The cache refills from sync, and until then
  `get_unread_summary` can show no latest event for a room.
- **`inspect-store` writes only the crypto database**, because it opens
  only that one. The state, event-cache and media databases migrate when the
  server first builds a client on the store. Pinned by
  `reading_the_account_of_a_0_17_store_writes_the_crypto_database_and_nothing_else`.
- **0.17 does not refuse a store 0.19 has migrated.** Measured on a copy:
  the 0.17.0 SDK built a client on it, restored the session, reported the
  same keys and decrypted both pre-upgrade messages, all without an error.
  It left the stored versions at 19/16/18. That is not a supported downgrade.
  0.17 is running against schema versions it does not know, and the probe did
  not sync, receive keys, or write the event cache. So **roll back from the
  snapshot**, not by redeploying the old image on the migrated volume. Step 3
  says what a snapshot restore costs.
- The store cipher derivations and the passphrase path are unchanged. The
  build does **not** use 0.19's `high_entropy_passphrase`. That converts each
  store to a key-based setup, and the 0.17 image opens stores by passphrase,
  so even the unsupported fallback above would be gone.

## Residual risks

- **The drain before a rebuild tracks our `Arc<Client>` handles only.**
  `Client` clones moved into detached tasks (channel replay, audit notices,
  the `/setup` back-fill) and matrix-sdk's own tasks are not visible to it,
  so a rebuild can, briefly, overlap an old clone still writing the same
  store. The pre-existing stale-client rebuild path had the same property.
- **The mint probe is a point-in-time check.** A device that uploads
  keys from somewhere else between the probe and our first upload is not
  caught.
- **The account lock covers opening, not serving.** Two processes of this
  version cannot migrate or mint concurrently, but once both have built a
  client for one device, both run an `OlmMachine` on its store. Rollouts must
  not overlap (step 0a). `flock` also depends on the filesystem honouring
  it: a local or block-backed PVC does, some network filesystems do not.
- **A roll-back of the image on a migrated volume is unsupported**, even
  though it was measured to open. See the section above.
- **matrix-sdk can panic at runtime shutdown.** `deadpool-sync` 0.2.0
  panics with `Task has been cancelled` when a pending connection is
  cancelled, and under `panic = "abort"` that is an abort rather than a clean
  exit. Seen intermittently when a probe process exited right after opening a
  store, with **both** 0.17.0 and 0.19.1 (1 in 3 runs each), so it predates
  this upgrade. It has not been seen outside process exit.
- The replay watermark is the account's read receipt, so `mark_read` from one
  device's session also advances it for the other devices.
- The call-site glue that passes a route rather than an MXID into the channel
  registry (`install_event_handler`, `on_initialized`,
  `on_custom_notification`) needs a live `Room` or peer and is covered by
  review, not by a test. Reverting `push_message`'s lookups to the MXID
  leaves the suite green.
