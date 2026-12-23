# A store root written by matrix-sdk 0.17.0

Used by `a_store_root_written_by_matrix_sdk_0_17_keeps_its_devices_keys_and_history`
in `src/matrix_client.rs`. It exists so that an SDK upgrade is tested against
databases the **released** SDK wrote, not against databases the new SDK writes
for itself in a temp directory.

**Test-only material.** The pepper in `manifest.json` is the test constant
`store_layout::tests::PEPPER`, the users are `example.org`, and nothing here
came from a deployment.

## What is in it

```text
manifest.json                                  keys, session ids, ciphertexts, expected plaintexts
store/74a0c8afdea77efbe3b4f0d332c6dd03/         legacy per-MXID store for @julian:example.org
                                               (legacy cipher), owned by HERMESHONOKA-MCP01
store/devices/3d0a52a5c494b3824c260d37535da890/ HERMESLUCY-MCP01's per-device store (device cipher)
```

Both directories were built the way `build_cached` built them on 0.17:
`Client::builder().sqlite_store(..)` then `restore_session`, which minted the
account and wrote the state, event-cache, media and crypto databases. The
legacy store then took part in a real Olm exchange with a peer device
(`@peer:example.org` / `PEERDEVICE`): HONOKA's keys were uploaded, the peer
claimed a one-time key, and the peer's room key reached HONOKA as an
`m.room.encrypted` to-device event through `receive_sync_changes`. HONOKA
also created its own outbound Megolm session. One message from each sender was
encrypted and recorded, and both were decrypted on 0.17 before the fixture was
written.

The `-wal` files are part of the fixture and hold committed data: the
generator exited without a checkpoint, as a killed pod would. The `-shm`
files were removed because SQLite rebuilds them.

## Regenerating

`generate.rs.txt` and `generate.Cargo.toml.txt` are the generator. They are
not compiled by this crate. To reproduce, put them in a scratch crate as
`src/main.rs` and `Cargo.toml`, copy in this repository's `Cargo.lock` from
`1f95788` (the matrix-sdk 0.17.0 lock), and run `cargo run -- <new-dir>`. Keys
are random, so a regenerated fixture has different keys, session ids and
ciphertexts. `manifest.json` changes with it.

**Never open these files in place.** Opening a store with a newer SDK
migrates its schema. The test copies the tree to a temp directory and asserts
that the checked-in files are byte-identical afterwards.
