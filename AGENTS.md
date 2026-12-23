# matrix-mcp

Rust (`axum` + `rmcp`) streamable-HTTP MCP server for Matrix, built on
matrix-rust-sdk. `/mcp` serves all tools, `/channel` pushes messages into a
running session. One process, one replica, encrypted stores on one volume.

Design documents: `docs/architecture.md`, `docs/decisions.md`,
`docs/multi-device.md` (stores and devices), `docs/channel.md`.

## Verification

After every change run:

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo deny check
```

## Toolchains

- The code builds on Rust 1.96 (`rust-version` and the `Dockerfile` builder,
  because matrix-sdk needs it). fmt and clippy run on 1.98.0.
- Clippy 1.97 and older fail because `src/mcp.rs` allows
  `clippy::unused_async_trait_impl`, a lint they do not know. The lint fires on
  code that rmcp's `#[tool_handler]` generates, so the attribute has to stay.
- `session_store.rs` keeps `duration_suboptimal_units` allowed because
  `Duration::from_days` is unstable.
- Newer clippy releases add lints that fire on unchanged code. Pin an exact
  version in CI, never `stable`.

## Stores and devices

- **One crypto store is one device.** Clients, stores and channel routes are
  keyed by `(MXID, device)` (`ClientKey`). The legacy per-MXID store belongs to
  the device named by the Olm account inside it. `store_layout::resolve_store`
  decides before a client exists and refuses anything ambiguous.
- **Never wipe or recreate a store automatically.** It destroys history and
  gives a known device id a second keypair.
- **Before opening a store ask whether it holds this device's account**
  (`StoreChoice::mints_account`), not whether it exists: matrix-sdk creates an
  account in any store without one. Use `try_exists`; `Path::exists` reads an
  I/O error as "absent". A malformed `/keys/query` answer must refuse, never
  count as "no keys".
- **Each store records its owning MAS subject** in `matrix-mcp-subject`. Another
  subject is refused, also after a restart. An existing store without a record is
  refused until an operator writes one.
- **The account lock is a `flock`** (`store_layout::AccountLock`), because the
  `inspect-store` command and a second process open the same volume. Test it with
  real processes (`tests/inspect_store.rs`).
- **Directory names and key derivation must not change.** The golden values in
  `tests/fixtures/derivation-vectors.json` were calculated independently.
- **A matrix-sdk upgrade migrates every store it opens** and the old version may
  open the result without an error. Test upgrades against
  `tests/fixtures/sdk-0.17-store`, and roll back only from a snapshot.

## matrix-sdk

- `restore_session` on a client that already has a session panics, and
  `panic = "abort"` ends the process. A new token means a new client on the same
  store; the SDK has no public token setter.
- Keep the features `e2e-encryption` (without it `download_attachment` returns
  ciphertext without an error) and `rustls-aws-lc-rs` (without it the first
  `Client::build` panics). With `default-features = false`, compare the SDK's
  feature table on every upgrade.
- Dropping our `Arc<Client>` does not free a client that has synced.
  `LatestEventsRuntime` stops the SDK tasks that hold it;
  `a_replaced_client_that_has_synced_is_freed` tests this.
- The local store always contains our own device. To know what the homeserver
  has, send `/keys/query`.
- `get_room`, `room_members` and `get_room_state` read the local store, which also
  holds left, invited and banned rooms. Check `room.state()`.
  `read_room_verification_state` asks the homeserver.

## Authentication

- The published RFC 9728 `resource` and the accepted token audience are the same
  value and come from one place.
- Never normalise `MATRIX_MCP_AUTHORIZATION_SERVER`: clients compare the issuer
  byte for byte. Trim the slash only when building an endpoint URL.
- This origin does not serve `/.well-known/oauth-authorization-server`; a strict
  client would reject the copy. `scripts/strict-oauth-discovery.py <origin>/mcp`
  checks discovery on a live deployment.
- `/setup/recover` uses the cached client and its token, not the `/setup` sign-in.
  If that token is dead, only the connector can issue a new one, so do not retry,
  and do not blame the recovery key.
- `MATRIX_MCP_TRUSTED_PROXY_HOPS` (default 1) is a claim about the deployment that
  the process cannot check. Too high lets a caller choose the logged address.
  `xff_entries` is the only place that splits the header.
- Rate limits on `initialize` hit the user's first tool call. Size them by how
  often clients reconnect.

## Channel

- The sender allowlist is checked before a permission verdict is read and before
  the prompt room is remembered. Anyone who can reply can approve a
  tool call.
- The live path and the replay path must apply the same gates (joined room, own
  events, allowlist) and send the same attributes. Keep each decision in a free
  function that both use and a test can call without a live `Room`.
- A quotation is untrusted content on a second route: `quote_excerpt` and
  `quotable_body` reuse the escaping and the judgement of the delivery path.
- For an edit deliver `m.new_content`, never the `* ` fallback body. Read
  `m.new_content` only when the event is a replacement.
- Everything the sender controls needs a size limit, attributes included
  (`REACTION_KEY_MAX`).
- Clients cut server instructions at 2048 bytes. `CHANNEL_INSTRUCTIONS` keeps the
  trust rules first and must fit completely; tests check both.
- The agent acknowledges with `mark_read`. The server never sends a receipt itself.

## Tools

- Every tool sets all four MCP annotations and appears in the README table; tests
  compare both.
- "Could not tell" must never look like "none": return counts of unreadable
  entries, and report when a page limit was hit.
- Limit a remote body while streaming it, not after `response.bytes()`. Do not
  follow redirects with a bearer token attached.
- `body_base64` uses padded `STANDARD`, PKCE uses `URL_SAFE_NO_PAD`. Test payload
  lengths that are not a multiple of three.
- Cut text only on character boundaries. Offset test strings by one ASCII byte, or
  the cut lands on a boundary by chance.
- `inspect-store` exits non-zero on every refusal.

## Memory

The allocator is jemalloc. `matrix_mcp_heap_bytes` on `/metrics` tells a leak
(`allocated` grows) from allocator overhead (`resident` grows). The crate forbids
`unsafe`, so allocator options go through `tikv-jemalloc-ctl`.

## CI and releases

- Pin every action by full commit SHA.
- Require the `cargo` check in branch protection, not `container`: `container` is
  skipped when `cargo` fails, and GitHub counts a skipped check as passing.
- Check both RustSec (`cargo deny check`) and OSV; they do not list the same
  advisories. Both also run daily. Check again before a tag.
- A merge to `main` publishes nothing. Releases publish only from a `vX.Y.Z` tag on
  `main` that matches the Cargo version and has a `## [X.Y.Z]` section in
  `CHANGELOG.md`. The workflow builds one OCI archive, scans it and publishes those
  bytes by digest with all attestations. Do not rebuild after the scan.
- `src/build_info.rs` takes the tag and commit from build arguments. The Dockerfile
  compares them with the binary's `--version`, so a stale cached binary fails the
  build. An image without them reports `unstamped` on `/version`.
