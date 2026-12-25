# Several devices on one Matrix account

matrix-mcp serves any device-bound OAuth token MAS accepts. Two agents can
therefore connect as the **same** Matrix account, each with its own device:
for example `@alice:example.org` as `AGENTA-MCP01` and as
`AGENTB-MCP01`. This page says what the server does with that.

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
checkpoint, and **migrates a schema older than this build's matrix-sdk**, see
[Updates and rollback](#updates-and-rollback).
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
- **When the homeserver rejects a client's token, the client is removed**, and
  the next tool call builds a new one. One MAS subject can have 16 clients at
  once; a call for a further device is refused.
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
  refused for **every** subject until an operator
  [writes one](#record-the-owner-of-an-existing-store): the server cannot
  tell the owner apart from a reassigned localpart presenting a token for the
  same device. Any token of the recorded subject, including one issued before
  the restart or a refresh, is accepted.
- A 401 on one device's tool call evicts that device's client only.

### Which device a client gets

- **A device-bound token works whatever device it is bound to.** Each one is
  routed to its own device's store by the rules above.
- **The RFC 9728 metadata advertises one default device**, the one in
  `<store_root>/.device-id`. A client that re-runs OAuth from the metadata asks
  for that device. It gets `devices/<hash>/` unless the legacy store's account names it, and it
  is refused if Synapse already has keys for it from a store that no longer
  exists.
- Two grants bound to the **same** device id share one store. Used
  concurrently, they rebuild the client each time the presented token
  changes, so give each agent its own device.

### No automatic store wipes

The server checks once per client whether the homeserver holds the device's
keys. If it does not, the server does not wipe the store: that would destroy
megolm history and mint a second keypair for a device id Synapse already knows.
It reports
`matrix_mcp_client_cache_self_heal_total{reason="wipe_disabled"}` and a
`warn` line. Repair is an operator decision.

### `/setup`

`/setup`'s own token is unbound, so it acts on a cached device client. With
exactly one device connected for the account nothing changes. With several,
the form page answers `409` and lists them, and the operator picks one
(`/setup/form?device=<id>`); the choice travels in the form to
`/setup/recover`. It never guesses.

If there is no connected device, `/setup` asks for a tool call first.

## Record the owner of an existing store

A store that holds an account but no `matrix-mcp-subject` file is refused for
every token. This affects stores from builds before 0.11.0.

1. Take the account's user id (a ULID) **from MAS**, not from a server log: a log
   line names whoever presented a token.
2. Stop the server and write that id, alone on one line, to
   `<store dir>/matrix-mcp-subject`. The error message names the directory.
3. Check the result on a copy of the store root, because `inspect-store` can
   migrate the crypto database it opens:

   ```bash
   MATRIX_MCP_STORE_DIR=/scratch/store \
   MATRIX_MCP_STORE_PEPPER=<pepper> \
     matrix-mcp inspect-store @alice:example.org AGENTA-MCP01 --subject <id>
   echo "exit $?"
   ```

   It exits non-zero if any line is `REFUSED`, and prints
   `[subject: recorded, matches]` when the file is right. It asks the homeserver
   nothing, so a store it calls `fresh` can still be refused by the check in
   step 4 above.

If it says that the store `holds no Olm account and has no
matrix-mcp-device-binding`, and only if you **know** which device the store
belongs to, write that device id alone on one line to
`<legacy dir>/matrix-mcp-device-binding`. `could not read the Olm account` means
a wrong pepper or a damaged database.

## Updates and rollback

- **Two servers must never run on one volume.** Stop the old one before the new
  one starts; on Kubernetes that is `strategy: Recreate`.
- **Take a snapshot of the volume before an update.** A newer matrix-sdk migrates
  each store the first time it opens it, and an older one opens the result
  without an error although it does not know the schema. Roll back by restoring
  the snapshot, not by starting the old image on the migrated volume. A restore
  loses the room keys received since, and a device created since is refused
  until its client reconnects as a new device.
- A migration can empty the event cache. It refills from sync, and until then
  `get_unread_summary` can show no latest event for a room.

## Residual risks

- **The drain before a rebuild tracks our `Arc<Client>` handles only.**
  `Client` clones moved into detached tasks (channel replay, audit notices,
  the `/setup` back-fill) and matrix-sdk's own tasks are not visible to it,
  so a rebuild can briefly overlap an old clone that still writes the store.
- **The mint probe is a point-in-time check.** A device that uploads
  keys from somewhere else between the probe and our first upload is not
  caught.
- **The account lock covers opening, not serving.** Two processes cannot
  migrate or mint concurrently, but once both have built a client for one
  device, both run an `OlmMachine` on its store. `flock` also depends on the
  filesystem honouring it: a local or block-backed PVC does, some network
  filesystems do not.
- The replay watermark is the account's read receipt, so `mark_read` from one
  device's session also advances it for the other devices.
