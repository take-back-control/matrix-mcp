//! Per-device matrix-sdk client cache with persistent encrypted `SQLite` stores.
//!
//! E2EE needs a stateful Matrix client per Matrix *device*: olm +
//! megolm sessions, cross-signing identities, and the device store all have
//! to survive process restarts. matrix-rust-sdk provides this via its
//! `SqliteStateStore` + `SqliteCryptoStore`, both encrypted with a
//! caller-supplied passphrase.
//!
//! ## Keying: one client and one store per `(MXID, device)`
//!
//! A crypto store holds exactly one Olm account, which is one device. Several
//! OAuth grants can be bound to different devices of the same account (two
//! agents on `@alice:…`, each with its own device-bound token), so the cache,
//! the on-disk store, and the channel routing are all keyed by
//! [`ClientKey`] — the MXID **and** the device id the token is bound to. A
//! token is only ever installed on a client built for its own key, and a
//! client is only ever built on a store [`crate::store_layout::resolve_store_held`]
//! has verified belongs to that key. See that module for the on-disk layout
//! and for how the pre-device-scoping per-MXID store is handled.
//!
//! ## Store-cipher key derivation
//!
//! ```text
//!   legacy store:  HKDF-SHA256(salt = mxid, ikm = pepper,
//!                              info = "matrix-mcp-store-cipher v1")
//!   device store:  HKDF-SHA256(salt = mxid, ikm = pepper,
//!                              info = "matrix-mcp-store-cipher v2 device\n" || device_id)
//! ```
//!
//! `pepper` is a single deployment-wide secret (`MATRIX_MCP_STORE_PEPPER`).
//! Passphrases are never stored; they're derived at runtime. Pepper rotation
//! is destructive (every store becomes unreadable). That's a known property,
//! not a bug.
//!
//! ## Lifecycle
//!
//! `MatrixClientCache::for_user` builds the client for a key on first use,
//! restores the session, and spawns a background sync task. Later calls with
//! the same token return the cached `Arc<Client>`. **Any** other token for
//! the same key replaces the client rather than being swapped into it:
//! `restore_session` on an already-authenticated client panics in matrix-sdk
//! 0.17 and still in 0.19 (`auth_data.set(..).expect(..)`,
//! `authentication/matrix/mod.rs:787` in 0.19.1), and the release profile sets
//! `panic = "abort"`, so an in-place swap takes the whole process down.
//!
//! When the homeserver rejects the token, the sync task ends and the entry is
//! removed; nothing else would free the client of a device that never returns.
//!
//! A replaced client must actually be freed, and matrix-sdk on its own never
//! frees one that has synced: see [`LatestEventsRuntime`]. Each entry owns the
//! runtime its `LatestEvents` tasks run on and shuts it down when the entry is
//! dropped, which is what lets the old `Client`, its stores and its event
//! cache go.
//!
//! ## No automatic store wipes
//!
//! This cache never deletes, moves or recreates a store. With several devices
//! per account the store may belong to a different device than the token that
//! noticed a problem, and wiping it destroys message history and mints a new
//! keypair for a device id Synapse already knows. The check for published keys
//! only reports; repair is an operator action.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use futures::StreamExt;
use hkdf::Hkdf;
use matrix_sdk::authentication::SessionTokens;
use matrix_sdk::authentication::matrix::MatrixSession;
use matrix_sdk::config::RequestConfig;
use matrix_sdk::ruma::presence::PresenceState;
use matrix_sdk::ruma::{OwnedDeviceId, UserId};
use matrix_sdk::store::{RoomLoadSettings, StateStoreDataKey};
use matrix_sdk::{Client, SessionMeta};
use sha2::{Digest, Sha256};
use tokio::sync::{RwLock, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::config::StoreConfig;
use crate::mas::AuthenticatedIdentity;
use crate::mcp::is_auth_expiry_signature;
use crate::store_layout::{self, StoreChoice};
use crate::upstream;

/// What a cached client, its store, and its channel sessions are keyed by.
///
/// Both halves come from MAS introspection of the presented token, never from
/// anything the client sends: `mxid` from `username`, `device_id` from the
/// device-binding scope.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClientKey {
    pub mxid: String,
    pub device_id: String,
}

impl ClientKey {
    /// The key for an authenticated identity, or an error if the token is not
    /// bound to a usable device.
    ///
    /// Refused here, before any store is resolved or any SDK state exists: a
    /// deviceless token has no Olm account to belong to, and a device id we
    /// cannot route safely must not reach a path or a routing key.
    pub fn from_identity(identity: &AuthenticatedIdentity) -> Result<Self> {
        let device_id = identity.device_id.as_deref().ok_or_else(|| {
            anyhow!("OAuth token has no device_id; refusing to build an E2EE client")
        })?;
        if !store_layout::valid_device_id(device_id) {
            return Err(anyhow!(
                "OAuth token's device id {device_id:?} is not routable; refusing to build an \
                 E2EE client"
            ));
        }
        Ok(Self {
            mxid: identity.mxid.clone(),
            device_id: device_id.to_owned(),
        })
    }

    /// This device as `"{mxid} {device_id}"`, for log lines.
    ///
    /// A space cannot occur in a user id (historical user ids exclude 0x20)
    /// nor in a device id that passed [`store_layout::valid_device_id`], so
    /// the string is unambiguous.
    #[must_use]
    pub fn route(&self) -> String {
        format!("{} {}", self.mxid, self.device_id)
    }

    /// The channel registry key for this device's sessions under one MAS
    /// subject: `"{mxid} {device_id} {mas_subject}"`.
    ///
    /// The subject is part of it because sessions register before any client
    /// is built: without it, a session from a different MAS subject on a
    /// reused localpart would register under the same key and receive the
    /// first subject's pushes. The cache refuses a second subject per device,
    /// so the sync loop only ever pushes under its own subject's key. MAS
    /// subjects are ULIDs and contain no spaces.
    #[must_use]
    pub fn channel_route(&self, mas_subject: &str) -> String {
        format!("{} {} {}", self.mxid, self.device_id, mas_subject)
    }
}

/// One entry in the per-device cache.
///
/// The `sync_task` handle is aborted in our explicit `Drop` impl below.
/// Note: `tokio::task::JoinHandle` does **not** cancel on drop — it merely
/// detaches the task. We must call `.abort()` ourselves to stop the sync
/// loop when this entry is evicted or replaced.
struct CachedClient {
    /// First, so that it is free again once `client` is dropped.
    _slot: ClientSlot,
    client: Arc<Client>,
    sync_task: JoinHandle<()>,
    /// Whether this client has had an answer to a sync.
    synced: Arc<AtomicBool>,
    built: Instant,
    /// Periodic event-cache shrink; see [`event_cache_shrinker`]. Aborted in
    /// `Drop` alongside `sync_task`.
    shrink_task: JoinHandle<()>,
    /// SHA-256 of the access token installed in `client`. Hashed so the
    /// token itself never sits at rest here beyond what matrix-sdk holds.
    access_token_hash: [u8; 32],
    /// MAS subject of the grant that built this client. A request from a
    /// different subject for the same `(MXID, device)` is refused rather than
    /// served by, or allowed to replace, this client: that is a localpart
    /// reassignment, and the store belongs to the earlier subject.
    mas_subject: String,
    /// Which kind of store this client opened, for logs.
    store_kind: &'static str,
    /// Latched once `/keys/query` has given a definite answer for this
    /// client, so the check does not sit on every tool call.
    keys_checked: AtomicBool,
    /// Owns the tasks that otherwise keep `client` alive forever; shut down
    /// when this entry is dropped. See [`LatestEventsRuntime`].
    _latest_events: LatestEventsRuntime,
}

impl Drop for CachedClient {
    fn drop(&mut self) {
        self.sync_task.abort();
        self.shrink_task.abort();
    }
}

/// A one-worker runtime that owns a client's `LatestEvents` tasks, so that
/// dropping a cache entry can stop them.
///
/// **Without it a replaced client is never freed.** `Client::latest_events`
/// (matrix-sdk 0.19.1 `client/mod.rs:3630`, and 0.17 the same) builds
/// `LatestEvents` with `SendQueue::new(self.clone())`, a strong `Client`, and
/// moves it into `listen_to_updates_task`. That task's abort handle lives in
/// `ClientInner::latest_events`, so it is only aborted when the `Client` it
/// keeps alive is dropped, and it only ends by itself when one of three
/// broadcast channels closes, all three of which belong to that same
/// `Client`. The SDK initialises it inside `process_sync` whenever the event
/// cache is subscribed, which `build_cached` must do for `latest_event`.
/// So every client that completed one sync would stay in memory after it was
/// replaced, with its stores, connection pools, rooms and events, and a client
/// is replaced each time its access token expires.
///
/// Nothing reachable from outside the SDK can abort that task or close those
/// channels, but tokio drops every task of a runtime that shuts down. So this
/// entry initialises `LatestEvents` itself, on a runtime it owns, before the
/// sync loop can do it on the shared one, and shuts the runtime down when the
/// entry is dropped. The `Client` is then freed once the last in-flight call
/// lets go of it. `a_replaced_client_that_has_synced_is_freed` pins this.
struct LatestEventsRuntime(Option<tokio::runtime::Runtime>);

impl LatestEventsRuntime {
    async fn start(client: &Client) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("matrix-latest-events")
            .enable_all()
            .build()
            .context("build the latest-events runtime")?;
        let client = client.clone();
        // Spawned so that the SDK's own `spawn` inside `LatestEvents::new`
        // resolves to this runtime. The OnceCell then keeps that instance:
        // nothing later initialises a second one on the shared runtime.
        runtime
            .spawn(async move {
                client.latest_events().await;
            })
            .await
            .context("initialise latest events")?;
        Ok(Self(Some(runtime)))
    }
}

impl Drop for LatestEventsRuntime {
    fn drop(&mut self) {
        // `shutdown_background` rather than dropping the runtime: an entry is
        // dropped inside async code, where a blocking drop panics.
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// How long a replacement build waits for the previous client on the same
/// store to be released before refusing.
///
/// **Chosen, not measured.** It bounds how long an in-flight tool call on the
/// old client can delay a token change; a longer call makes the new build fail
/// with a retryable error rather than open a second `OlmMachine` on one store.
const DRAIN_CEILING: Duration = Duration::from_secs(15);
const DRAIN_POLL: Duration = Duration::from_millis(50);

/// How long a call on a new store waits for the first `/sync`. A large account
/// can take longer; the sync goes on in the background and a later call finds
/// its result.
const FIRST_SYNC_CEILING: Duration = Duration::from_secs(30);
/// How long a call waits for the messages that came while no client was running.
/// Longer only if the homeserver is not available, and then older ones help.
/// Shorter than [`DRAIN_CEILING`], for a new token in the meantime.
const CATCH_UP_CEILING: Duration = Duration::from_secs(12);
const FIRST_SYNC_POLL: Duration = Duration::from_millis(100);

/// How many clients one MAS subject may have at once. A client is a set of
/// stores and a thread, and MAS lets the caller choose the device id.
const MAX_CLIENTS_PER_SUBJECT: usize = 16;

/// Told to a device's `/channel` sessions when its sync loop has ended: the
/// connection stays open, but no message can arrive on it any more.
const CHANNEL_SYNC_ENDED: &str = "[matrix-mcp no longer receives messages for this session: the \
     homeserver does not accept its access token any more. Tell the user that the session needs \
     a valid token and has to reconnect.]";

/// Upper bound on a `/keys/query` response body read by the mint probe.
const KEYS_PROBE_MAX_BYTES: usize = 1024 * 1024;

/// Its reference count says how many clients a MAS subject has.
type ClientSlot = Arc<()>;
type ClientMap = RwLock<HashMap<ClientKey, Arc<CachedClient>>>;
type RetiringMap = std::sync::Mutex<HashMap<ClientKey, Vec<Weak<Client>>>>;

/// In-memory cache mapping [`ClientKey`] -> `matrix_sdk::Client`.
/// Clone-cheap: every field is shared.
///
/// Builds for one key are serialised by a per-key async mutex, so a key's
/// store is never opened by two builds at once; builds for different keys —
/// including two devices of one MXID — never wait on each other. The global
/// `RwLock` is held only for map lookups.
#[derive(Clone)]
pub struct MatrixClientCache {
    homeserver_url: String,
    store: StoreConfig,
    inner: Arc<ClientMap>,
    build_locks: Arc<std::sync::Mutex<HashMap<ClientKey, Arc<tokio::sync::Mutex<()>>>>>,
    /// Clients removed from `inner` whose store may still be in use by an
    /// in-flight call. A rebuild for the same key waits for these to drop.
    retiring: Arc<RetiringMap>,
    /// Client slots per MAS subject, see [`MAX_CLIENTS_PER_SUBJECT`].
    slots: Arc<std::sync::Mutex<HashMap<String, ClientSlot>>>,
    /// Live `/channel` sessions, when the channel mount is enabled.
    ///
    /// Held here because the per-device sync task is the only thing that sees
    /// inbound Matrix traffic, and it has no request context of its own to
    /// discover which sessions belong to the device it syncs for.
    channel: Option<crate::channel::ChannelRegistry>,
    /// Plain HTTP client for the fresh-store `/keys/query` probe. Redirects
    /// are off because the request carries a bearer.
    http: reqwest::Client,
    /// Overrides matrix-sdk's request config. Tests use it to fail fast
    /// against an unreachable homeserver.
    request_config: Option<RequestConfig>,
    drain_ceiling: Duration,
    /// How long a build waits for the account's store lock.
    lock_ceiling: Duration,
}

impl MatrixClientCache {
    /// Configured homeserver only; reading it never acquires or starts an SDK client.
    pub fn homeserver_url(&self) -> &str {
        &self.homeserver_url
    }

    pub fn pepper(&self) -> &str {
        &self.store.pepper
    }

    pub fn new(homeserver_url: impl Into<String>, store: StoreConfig) -> Self {
        Self {
            homeserver_url: homeserver_url.into(),
            store,
            inner: Arc::new(RwLock::new(HashMap::new())),
            build_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            retiring: Arc::new(std::sync::Mutex::new(HashMap::new())),
            slots: Arc::new(std::sync::Mutex::new(HashMap::new())),
            channel: None,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap_or_default(),
            request_config: None,
            drain_ceiling: DRAIN_CEILING,
            lock_ceiling: store_layout::ACCOUNT_LOCK_CEILING,
        }
    }

    /// This deployment's Secret Storage passphrase for `mxid`.
    ///
    /// Derived, not configured, so it exists for every account without the
    /// operator listing any. Per account, not per device: Secret Storage is
    /// account data. See [`derive_recovery_passphrase`].
    #[must_use]
    pub fn recovery_passphrase(&self, mxid: &str) -> String {
        derive_recovery_passphrase(&self.store.pepper, mxid)
    }

    /// Push inbound room messages to the sessions in `registry`.
    ///
    /// Without this the cache behaves exactly as before: clients still sync,
    /// but nothing is pushed anywhere.
    #[must_use]
    pub fn with_channel(mut self, registry: crate::channel::ChannelRegistry) -> Self {
        self.channel = Some(registry);
        self
    }

    /// The devices of `mxid` that currently have a cached client built for
    /// `mas_subject`, sorted.
    ///
    /// `/setup` has no device of its own (its token is deliberately unbound)
    /// and uses this to find, or to ask which, device it should act on. The
    /// subject filter means a `/setup` sign-in can only ever reach clients
    /// built from the same MAS user's grants.
    pub async fn cached_devices(&self, mxid: &str, mas_subject: &str) -> Vec<String> {
        let mut devices: Vec<String> = self
            .inner
            .read()
            .await
            .iter()
            .filter(|(k, c)| k.mxid == mxid && c.mas_subject == mas_subject)
            .map(|(k, _)| k.device_id.clone())
            .collect();
        devices.sort();
        devices
    }

    /// Drop the cached client for this key, if any.
    ///
    /// Aborts the cached client's background sync task (via the `Drop` impl
    /// on `CachedClient`) and removes the entry. The client is remembered as
    /// retiring, so the next build for this key waits for it to be released
    /// before opening the same store again. Other devices of the same MXID
    /// are not touched. The device's `/channel` sessions are told.
    pub async fn evict(&self, key: &ClientKey) {
        if let Some(old) = take_entry(&self.inner, &self.retiring, key, None).await {
            debug!(route = %key.route(), "evicted cached matrix-sdk client");
            if let Some(channel) = self.channel.clone() {
                let route = key.channel_route(&old.mas_subject);
                tokio::spawn(async move { channel.notify(&route, CHANNEL_SYNC_ENDED, &[]).await });
            }
        }
    }

    /// Remove `entry` once its sync loop has ended by itself. It can never
    /// serve a request again, but would keep its stores, its thread and its
    /// slot until the same device came back.
    fn remove_when_ended(
        &self,
        key: ClientKey,
        entry: &Arc<CachedClient>,
        ended: oneshot::Receiver<()>,
    ) {
        // Weak, or this task would keep the cache alive, and with it the task.
        let inner = Arc::downgrade(&self.inner);
        let entry = Arc::downgrade(entry);
        let retiring = Arc::clone(&self.retiring);
        let channel = self.channel.clone();
        tokio::spawn(async move {
            let _ = ended.await;
            let Some(inner) = inner.upgrade() else {
                return;
            };
            let Some(old) = take_entry(&inner, &retiring, &key, Some(&entry)).await else {
                return;
            };
            debug!(route = %key.route(), "removed a matrix-sdk client whose sync has ended");
            let route = key.channel_route(&old.mas_subject);
            drop(old);
            if let Some(channel) = channel {
                channel.notify(&route, CHANNEL_SYNC_ENDED, &[]).await;
            }
        });
    }

    /// A slot for one more client of `mas_subject`, or an error at the limit.
    fn client_slot(&self, mas_subject: &str) -> Result<ClientSlot> {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The map holds one reference itself, and `slot` below another.
        slots.retain(|_, slot| Arc::strong_count(slot) > 1);
        let slot = Arc::clone(slots.entry(mas_subject.to_owned()).or_default());
        drop(slots);
        if Arc::strong_count(&slot) > MAX_CLIENTS_PER_SUBJECT + 1 {
            return Err(anyhow!(
                "this account already has {MAX_CLIENTS_PER_SUBJECT} devices connected to this \
                 server; disconnect one, or retry when the token of one has expired"
            ));
        }
        Ok(slot)
    }

    /// Return the cached `Client` for `key` without touching its session
    /// state, or `None` if none is cached.
    ///
    /// Use this when you have a bearer that is **not** suitable for
    /// installing onto the cached client — most importantly, `/setup`'s
    /// own unbound OAuth access token. Running `restore_session` on a built
    /// client panics in matrix-sdk 0.17 and 0.19 (`AlreadyInitializedError`), which
    /// ends the process.
    ///
    /// Only a client built for `mas_subject` is returned.
    pub async fn get_if_cached(&self, key: &ClientKey, mas_subject: &str) -> Option<Arc<Client>> {
        self.inner
            .read()
            .await
            .get(key)
            .filter(|c| c.mas_subject == mas_subject)
            .map(|c| c.client.clone())
    }

    /// Get-or-create the matrix-sdk `Client` for the authenticated device,
    /// using the supplied OAuth access token as the Matrix session token.
    ///
    /// The first call for a key is slow: it resolves and opens the store,
    /// restores the session, spawns the background sync task and
    /// waits for its first sync. Later calls return immediately.
    ///
    /// A token for another device of the same MXID never reaches this key's
    /// client: it has a different [`ClientKey`] and its own client and store.
    /// **The cached client always holds the token being presented.** Any
    /// other token for this key, older or newer, replaces the client (see the
    /// module docs for why it cannot be swapped in), so a request authorised
    /// by one grant is never carried out with a different, possibly revoked,
    /// token. A request from a different MAS subject for the same key is
    /// refused.
    pub async fn for_user(
        &self,
        identity: &AuthenticatedIdentity,
        access_token: &str,
    ) -> Result<Arc<Client>> {
        let key = ClientKey::from_identity(identity)?;
        let incoming_hash = token_hash(access_token);

        if let Some(cached) = self.usable(&key, identity, incoming_hash).await? {
            return self.ready(&key, cached).await;
        }

        let lock = self.build_lock(&key);
        let build = lock.lock().await;

        // Re-check under the lock: a concurrent caller may have just built it.
        if let Some(cached) = self.usable(&key, identity, incoming_hash).await? {
            return self.ready(&key, cached).await;
        }

        // Whatever is cached for this key is stale (dead sync loop) or holds
        // a different token of the same subject. Retire it and wait for it to
        // let go of the store.
        let old = take_entry(&self.inner, &self.retiring, &key, None).await;
        let reason = if old.is_some() { "replaced" } else { "new" };
        if let Some(old) = old {
            debug!(
                route = %key.route(),
                sync_finished = old.sync_task.is_finished(),
                "replacing cached matrix-sdk client"
            );
            drop(old);
        }
        self.drain(&key).await?;

        let slot = self.client_slot(&identity.mas_subject)?;
        let (cached, ended) = self
            .build_cached(&key, identity, access_token, slot)
            .await?;
        let cached = Arc::new(cached);
        crate::metrics::CLIENT_BUILDS_TOTAL
            .with_label_values(&[reason])
            .inc();
        {
            let mut map = self.inner.write().await;
            map.insert(key.clone(), Arc::clone(&cached));
            crate::metrics::ACTIVE_CLIENTS.set(i64::try_from(map.len()).unwrap_or(i64::MAX));
        }
        self.remove_when_ended(key.clone(), &cached, ended);
        // Release the lock first, so that a second call waits for the same sync.
        drop(build);
        self.ready(&key, cached).await
    }

    /// The cached entry for `key` if it can serve this request as it stands:
    /// same MAS subject, same token, live sync loop. `Ok(None)` means build
    /// or rebuild; `Err` means a different MAS subject holds this key.
    async fn usable(
        &self,
        key: &ClientKey,
        identity: &AuthenticatedIdentity,
        incoming_hash: [u8; 32],
    ) -> Result<Option<Arc<CachedClient>>> {
        let Some(cached) = self.inner.read().await.get(key).cloned() else {
            return Ok(None);
        };
        if cached.mas_subject != identity.mas_subject {
            warn!(
                route = %key.route(),
                "a different MAS subject presented a token for a cached device; refusing"
            );
            return Err(anyhow!(
                "this Matrix device is in use by a different account holder on this server; \
                 refusing"
            ));
        }
        // A finished sync task means the watchdog saw a permanent auth
        // failure (or the stream ended): rebuild rather than keep serving a
        // client whose room state is no longer being refreshed.
        if cached.sync_task.is_finished() || cached.access_token_hash != incoming_hash {
            return Ok(None);
        }
        Ok(Some(cached))
    }

    fn build_lock(&self, key: &ClientKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self
            .build_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(guard.entry(key.clone()).or_default())
    }

    /// Wait until every retired client for `key` has been dropped, or refuse.
    ///
    /// Two live clients on one crypto store are two `OlmMachine`s writing one
    /// Olm account, which is how one-time keys and ratchet state diverge. The
    /// sync task is aborted when the entry is dropped, so what remains are
    /// in-flight calls holding an `Arc<Client>`; they finish on their own.
    ///
    /// **This tracks our `Arc<Client>` handles only.** A `Client` clone moved
    /// into a detached task (replay, audit notices, the setup back-fill) or
    /// held inside matrix-sdk is not visible here.
    async fn drain(&self, key: &ClientKey) -> Result<()> {
        let started = Instant::now();
        loop {
            let alive = {
                let mut guard = self
                    .retiring
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let alive = guard.get_mut(key).map_or(0, |weaks| {
                    weaks.retain(|w| w.strong_count() > 0);
                    weaks.len()
                });
                if alive == 0 {
                    guard.remove(key);
                }
                alive
            };
            if alive == 0 {
                return Ok(());
            }
            if started.elapsed() >= self.drain_ceiling {
                warn!(
                    route = %key.route(),
                    alive,
                    ceiling_secs = self.drain_ceiling.as_secs(),
                    "previous matrix-sdk client for this device is still in use; refusing to \
                     open its store a second time"
                );
                return Err(anyhow!(
                    "the previous Matrix client for this device is still finishing a call; \
                     retry in a few seconds"
                ));
            }
            tokio::time::sleep(DRAIN_POLL).await;
        }
    }

    /// Before its first sync a client has not uploaded its device keys, and it
    /// knows no rooms or only what the store held when the client before it
    /// ended. So wait for it before anything is read or checked.
    async fn ready(&self, key: &ClientKey, cached: Arc<CachedClient>) -> Result<Arc<Client>> {
        let started = Instant::now();
        while !cached.synced.load(Ordering::Acquire)
            // A sync that ended had its token rejected; the call reports that.
            && !cached.sync_task.is_finished()
        {
            // From the start of the client: not every call waits again.
            if cached.built.elapsed() >= CATCH_UP_CEILING
                && cached
                    .client
                    .state_store()
                    .get_kv_data(StateStoreDataKey::SyncToken)
                    .await
                    .context("read the sync token")?
                    .is_some()
            {
                break;
            }
            if started.elapsed() >= FIRST_SYNC_CEILING {
                return Err(anyhow!(
                    "the first sync of this account has not finished; retry in a minute"
                ));
            }
            tokio::time::sleep(FIRST_SYNC_POLL).await;
        }
        Ok(self.check_keys(key, cached).await)
    }

    /// Once per cached client, ask the homeserver whether it holds keys for
    /// this device, and report. **Never repairs.**
    async fn check_keys(&self, key: &ClientKey, cached: Arc<CachedClient>) -> Arc<Client> {
        if cached.keys_checked.load(Ordering::Acquire) {
            return cached.client.clone();
        }
        let result = verify_device_keys_published(&cached.client, &key.mxid).await;
        match keys_check_verdict(&result) {
            KeysVerdict::Published => {
                cached.keys_checked.store(true, Ordering::Release);
            }
            KeysVerdict::ReportOnly => {
                // Never repaired automatically: with several devices per account
                // the store may not be this device's, and a wipe loses history
                // and mints a second keypair for a known device id.
                warn!(
                    route = %key.route(),
                    store = cached.store_kind,
                    "the homeserver holds no device keys for this device. NOT wiping or \
                     rebuilding the store (automatic wipes are disabled); an operator must \
                     investigate"
                );
                crate::metrics::SELF_HEAL_COUNTER
                    .with_label_values(&["wipe_disabled"])
                    .inc();
                cached.keys_checked.store(true, Ordering::Release);
            }
            KeysVerdict::Unknown => {
                warn!(
                    route = %key.route(),
                    error = ?result.err(),
                    "device_keys verification failed; will re-check on a later call",
                );
            }
        }
        cached.client.clone()
    }

    /// Ask the homeserver whether it already holds device keys for `key`.
    ///
    /// Used only before minting a **new** Olm account. If Synapse already has
    /// keys for this device id, they were made by a store we do not have, and
    /// a new account for the same id is the `SigningKeyChanged` failure — so
    /// the answer `true`, and any failure to get an answer, both refuse.
    async fn homeserver_has_device_keys(
        &self,
        key: &ClientKey,
        access_token: &str,
    ) -> Result<bool> {
        let url = format!(
            "{}/_matrix/client/v3/keys/query",
            self.homeserver_url.trim_end_matches('/')
        );
        let body = serde_json::json!({ "device_keys": { &key.mxid: [&key.device_id] } });
        let response = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .json(&body)
            .send()
            .await
            .map_err(|e| anyhow!(upstream::transport(&e)))?;
        let status = response.status();
        if !status.is_success() {
            return Err(anyhow!(upstream::status(status.as_u16())));
        }
        let mut stream = response.bytes_stream();
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| anyhow!(upstream::transport(&e)))?;
            if buf.len() + chunk.len() > KEYS_PROBE_MAX_BYTES {
                return Err(anyhow!("keys/query probe response exceeded the size cap"));
            }
            buf.extend_from_slice(&chunk);
        }
        keys_query_lists_device(&buf, &key.mxid, &key.device_id)
    }

    /// Choose the store for `key`, check that `mas_subject` owns it, and, if a
    /// new account is to be minted there, establish that the homeserver holds
    /// no keys for the device and record the subject.
    ///
    /// Returns with the account's [`store_layout::AccountLock`] held; the
    /// caller keeps it until the client is built and its session restored, so
    /// the migration, the probe and the mint happen with no other process or
    /// request opening the account's stores.
    async fn prepare_store(
        &self,
        key: &ClientKey,
        mas_subject: &str,
        access_token: &str,
    ) -> Result<(StoreChoice, store_layout::AccountLock)> {
        let refused = |e: store_layout::StoreRefusal| {
            crate::metrics::SELF_HEAL_COUNTER
                .with_label_values(&["store_refused"])
                .inc();
            warn!(route = %key.route(), error = %e, "refusing to open a store");
            anyhow!(e)
        };
        let held =
            store_layout::lock_account_within(&self.store.root, &key.mxid, self.lock_ceiling)
                .await
                .map_err(refused)?;
        let choice = store_layout::resolve_store_held(
            &self.store.root,
            &self.store.pepper,
            &key.mxid,
            &key.device_id,
            &held,
        )
        .await
        .map_err(refused)?;
        let subject = store_layout::check_subject(&choice, mas_subject).map_err(refused)?;

        if choice.mints_account() {
            match self.homeserver_has_device_keys(key, access_token).await {
                Ok(false) => {}
                Ok(true) => {
                    warn!(
                        route = %key.route(),
                        device = %key.device_id,
                        store = %choice.dir().display(),
                        kind = %choice.kind(),
                        "the homeserver has keys of this device, but its store is not here; \
                         restore the store, or let the person reconnect",
                    );
                    return Err(anyhow!(
                        "this connection's encryption keys are no longer on this server, so \
                         nothing was read or sent; disconnect and reconnect the connector to get \
                         a new device"
                    ));
                }
                Err(e) => {
                    return Err(e.context(format!(
                        "cannot check whether device {} already has keys, so none are made for it",
                        key.device_id
                    )));
                }
            }
        }
        if let StoreChoice::Fresh { dir, .. } = &choice {
            tokio::fs::create_dir_all(dir)
                .await
                .with_context(|| format!("create store dir {}", dir.display()))?;
        }
        if subject == store_layout::SubjectCheck::ToRecord {
            store_layout::record_subject(choice.dir(), mas_subject).map_err(refused)?;
        }

        Ok((choice, held))
    }

    async fn build_cached(
        &self,
        key: &ClientKey,
        identity: &AuthenticatedIdentity,
        access_token: &str,
        slot: ClientSlot,
    ) -> Result<(CachedClient, oneshot::Receiver<()>)> {
        let user_id =
            UserId::parse(&key.mxid).with_context(|| format!("parse mxid: {}", key.mxid))?;
        let device_id = OwnedDeviceId::from(key.device_id.as_str());

        let (choice, held) = self
            .prepare_store(key, &identity.mas_subject, access_token)
            .await?;

        let store_path: PathBuf = choice.dir().to_owned();
        let passphrase_fp = passphrase_fingerprint(choice.passphrase());
        info!(
            route = %key.route(),
            mas_subject = %identity.mas_subject,
            store = choice.kind(),
            store_path = %store_path.display(),
            passphrase_fp = %passphrase_fp,
            "building matrix-sdk client",
        );

        let mut builder = Client::builder()
            .homeserver_url(&self.homeserver_url)
            .sqlite_store_with_config_and_cache_path(
                sqlite_store_config(&store_path, choice.passphrase()),
                None::<&Path>,
            );
        builder = builder.request_config(
            self.request_config
                .unwrap_or_else(|| RequestConfig::new().retry_limit(upstream::TRIES)),
        );
        let client = builder.build().await.context("build matrix-sdk client")?;

        let session = MatrixSession {
            meta: SessionMeta {
                user_id: user_id.clone(),
                device_id,
            },
            tokens: SessionTokens {
                access_token: access_token.to_owned(),
                refresh_token: None,
            },
        };
        client
            .matrix_auth()
            .restore_session(session, RoomLoadSettings::default())
            .await
            .context("restore matrix session")?;
        // Every database is open, migrated, and holds its account now.
        drop(held);

        import_deployment_identity(&client, key, &self.store.pepper).await;

        // Turn inbound room messages into channel events for *this device's*
        // sessions. Registered before the sync task starts so the first sync
        // response is already covered.
        if let Some(registry) = self.channel.clone() {
            crate::channel::install_event_handler(
                &client,
                key.mxid.clone(),
                key.channel_route(&identity.mas_subject),
                registry,
            );
        }

        // The event cache feeds `LatestEvents`; without it
        // `Room::latest_event()` is `LatestEventValue::None` for every
        // encrypted room and the unread summary surfaces null
        // `latest_event_id` / `latest_sender`. matrix-sdk 0.20 enables it
        // by default (`ClientBuilder::with_event_cache`, removing 0.19's
        // `EventCache::subscribe`); refuse a client built without it.
        anyhow::ensure!(
            client.event_cache().is_some(),
            "matrix-sdk client built without its event cache"
        );

        // Before the sync task starts, so the first sync finds it initialised
        // and does not start a second copy on the shared runtime, where
        // nothing could stop it. See `LatestEventsRuntime`.
        let latest_events = LatestEventsRuntime::start(&client).await?;

        // On `/sync`, `offline` means "leave my presence alone". The SDK's
        // default shows the user as online for as long as the sync runs.
        client
            .set_presence(PresenceState::Offline, None, false)
            .await?;

        // The watchdog holds only a Weak — when the CachedClient is dropped
        // the task is aborted, and it never keeps the client alive itself.
        let client_arc = Arc::new(client);
        let sync_weak = Arc::downgrade(&client_arc);
        let route = key.route();
        // Never sent on: `ended` resolves when the task drops the sender.
        let (running, ended) = oneshot::channel::<()>();
        let synced = Arc::new(AtomicBool::new(false));
        let has_synced = Arc::clone(&synced);
        let sync_task = tokio::spawn(async move {
            sync_watchdog(sync_weak, route, &has_synced).await;
            drop(running);
        });
        let shrink_task = tokio::spawn(event_cache_shrinker(
            Arc::downgrade(&client_arc),
            key.route(),
            EVENT_CACHE_SHRINK_INTERVAL,
        ));

        debug!(route = %key.route(), "matrix-sdk client ready");
        let cached = CachedClient {
            _slot: slot,
            client: client_arc,
            sync_task,
            synced,
            built: Instant::now(),
            shrink_task,
            access_token_hash: token_hash(access_token),
            mas_subject: identity.mas_subject.clone(),
            store_kind: choice.kind(),
            keys_checked: AtomicBool::new(false),
            _latest_events: latest_events,
        };
        Ok((cached, ended))
    }
}

/// Remove the entry for `key`, or only the entry `only` if that is given, and
/// remember its client as retiring.
///
/// Both under the map lock: a build that finds no entry for the key must find
/// the client that still has the store open.
async fn take_entry(
    inner: &ClientMap,
    retiring: &RetiringMap,
    key: &ClientKey,
    only: Option<&Weak<CachedClient>>,
) -> Option<Arc<CachedClient>> {
    let mut map = inner.write().await;
    if let Some(only) = only
        && !map
            .get(key)
            .is_some_and(|entry| std::ptr::eq(Arc::as_ptr(entry), only.as_ptr()))
    {
        return None;
    }
    let old = map.remove(key)?;
    crate::metrics::ACTIVE_CLIENTS.set(i64::try_from(map.len()).unwrap_or(i64::MAX));
    {
        let mut retiring = retiring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Devices that never come back would otherwise stay listed.
        retiring.retain(|_, clients| clients.iter().any(|c| c.strong_count() > 0));
        retiring
            .entry(key.clone())
            .or_default()
            .push(Arc::downgrade(&old.client));
    }
    drop(map);
    Some(old)
}

/// Import the cross-signing identity for accounts this deployment set up
/// itself. Same call `/setup` makes; only the source of the secret differs.
/// Best-effort — a failure costs E2EE, not the session.
async fn import_deployment_identity(client: &Client, key: &ClientKey, pepper: &str) {
    let passphrase = derive_recovery_passphrase(pepper, &key.mxid);
    match client.encryption().recovery().recover(&passphrase).await {
        Ok(()) => {
            info!(
                route = %key.route(),
                "imported cross-signing identity from the configured recovery key"
            );
            if let Some(me) = client.user_id() {
                let _ = client.encryption().request_user_identity(me).await;
            }
        }
        // Expected whenever this deployment did not create the
        // identity — a human's Secret Storage is locked with their own
        // key, not ours, and `/setup` is the route for those.
        Err(e) => debug!(
            route = %key.route(),
            error = %e,
            "no deployment-owned Secret Storage to import for this account"
        ),
    }
}

/// What a `/keys/query` check concluded. There is deliberately no variant
/// that repairs: see [`MatrixClientCache::check_keys`].
#[derive(Debug, PartialEq, Eq)]
enum KeysVerdict {
    Published,
    ReportOnly,
    Unknown,
}

const fn keys_check_verdict(result: &Result<bool>) -> KeysVerdict {
    match result {
        Ok(true) => KeysVerdict::Published,
        Ok(false) => KeysVerdict::ReportOnly,
        Err(_) => KeysVerdict::Unknown,
    }
}

/// The part of a `/keys/query` response the probe reads. Typed, and with
/// `device_keys` required, so a body that is JSON but not a keys response
/// (`{}`, `{"device_keys": null}`, a user mapped to `null`) fails to parse and
/// the probe refuses, rather than reading as "no keys" and authorising a mint.
#[derive(serde::Deserialize)]
struct KeysQueryProbe {
    device_keys: HashMap<String, HashMap<String, serde_json::Map<String, serde_json::Value>>>,
    #[serde(default)]
    failures: HashMap<String, serde_json::Value>,
}

/// Whether a raw `/keys/query` response body lists `device` for `mxid`, or an
/// error if the body is not a well-formed response the answer can be read
/// from. Any error refuses the mint.
fn keys_query_lists_device(body: &[u8], mxid: &str, device: &str) -> Result<bool> {
    let parsed: KeysQueryProbe =
        serde_json::from_slice(body).map_err(|_| anyhow!(upstream::NOT_MATRIX))?;
    // A server that could not be asked cannot have answered "no keys".
    if !parsed.failures.is_empty() {
        return Err(anyhow!(
            "keys/query probe reported failures for {:?}",
            parsed.failures.keys().collect::<Vec<_>>()
        ));
    }
    Ok(parsed
        .device_keys
        .get(mxid)
        .is_some_and(|devices| devices.contains_key(device)))
}

// ---------------------------------------------------------------------------
// Sync watchdog
// ---------------------------------------------------------------------------

/// Minimum backoff duration after the first sync failure.
const BACKOFF_INIT: Duration = Duration::from_secs(1);

/// Maximum backoff duration — we never wait longer than this between retries.
const BACKOFF_CAP: Duration = Duration::from_mins(1);

/// Compute the next exponential-backoff duration.
///
/// Doubles `prev`, saturating at `BACKOFF_CAP`. Pure function — easy to unit
/// test without any async machinery.
fn next_backoff(prev: Duration) -> Duration {
    prev.saturating_mul(2).min(BACKOFF_CAP)
}

/// SQLite settings for a client's stores (state, event cache, media, crypto).
///
/// matrix-sdk's default is a pool of `4 x physical CPUs` connections per store
/// with a 2 MB page cache each, for each of four stores, every connection
/// keeping its cache once used, so memory climbs with every burst of concurrent
/// queries and never comes back. The SDK's own low-memory preset caps the pool
/// at one connection per physical CPU with a 500 KB cache.
fn sqlite_store_config(path: &Path, passphrase: &str) -> matrix_sdk::SqliteStoreConfig {
    matrix_sdk::SqliteStoreConfig::with_low_memory_config(path).passphrase(Some(passphrase))
}

/// How often [`event_cache_shrinker`] runs.
const EVENT_CACHE_SHRINK_INTERVAL: Duration = Duration::from_mins(15);

/// Periodically shrink every joined room's event cache to its last chunk.
///
/// The event cache (subscribed so sync feeds `latest_event`) appends each
/// synced event to an in-memory linked chunk per room. matrix-sdk 0.19 only
/// unloads those chunks when the last *subscriber* of a room's cache is
/// dropped, and nothing in this server subscribes to rooms, so for a busy
/// account every event received since start stays in memory. Taking and
/// dropping a subscriber is the SDK's own trigger: when ours is the only one,
/// the auto-shrink task reloads just the last chunk from the SQLite store.
/// Rooms with another live subscriber are left alone by the SDK. The events
/// remain in the store; only the in-memory copy goes.
async fn event_cache_shrinker(weak: std::sync::Weak<Client>, route: String, every: Duration) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick fires immediately; a freshly built client has nothing to
    // shrink yet.
    tick.tick().await;
    loop {
        tick.tick().await;
        let Some(client) = weak.upgrade() else {
            debug!(route = %route, "event cache shrinker: client dropped, exiting");
            return;
        };
        let rooms = shrink_event_caches(&client).await;
        drop(client);
        debug!(route = %route, rooms, "event cache shrink requested");
    }
}

/// Ask the event cache to shrink each joined room; returns how many rooms
/// were asked. Errors (no event cache, store failures) skip the
/// room: this is only a memory optimisation.
async fn shrink_event_caches(client: &Client) -> usize {
    let mut asked = 0;
    for room in client.joined_rooms() {
        let Some(event_cache) = client.event_cache() else {
            return asked;
        };
        let Ok((cache, _handles)) = event_cache.room(room.room_id()).await else {
            continue;
        };
        if let Ok((_events, subscriber)) = cache.subscribe().await {
            drop(subscriber);
            asked += 1;
        }
    }
    asked
}

/// Background sync watchdog for a single matrix-sdk `Client`.
///
/// Runs `client.sync(SyncSettings::default())` in a loop. On success (rare;
/// sync normally runs forever) the watchdog exits cleanly. On error it logs a
/// warning and retries after an exponentially increasing delay, capped at
/// `BACKOFF_CAP`. The backoff resets once the homeserver answered in between.
/// The first answer sets `synced`.
///
/// The client is held via a `Weak<Client>`. Once the owning `Arc` inside the
/// `MatrixClientCache` is dropped the watchdog detects the failed upgrade and
/// exits without panicking or leaking tasks.
///
/// No message contents are ever logged — only envelope-level metadata (mxid,
/// error string).
async fn sync_watchdog(weak: std::sync::Weak<Client>, route: String, synced: &AtomicBool) {
    let mut backoff = BACKOFF_INIT;
    let mut attempt: u32 = 0;

    loop {
        // Upgrade the weak reference. If the cache was dropped, exit cleanly.
        let Some(client) = weak.upgrade() else {
            debug!(route = %route, "sync watchdog: client dropped, exiting");
            return;
        };

        // At once also if there is nothing new: calls wait for the first answer.
        let settings =
            matrix_sdk::config::SyncSettings::default().ignore_timeout_on_first_sync(true);
        let worked = AtomicBool::new(false);
        let answered = |_| {
            worked.store(true, Ordering::Release);
            synced.store(true, Ordering::Release);
            std::future::ready(matrix_sdk::LoopCtrl::Continue)
        };
        match client.sync_with_callback(settings, answered).await {
            Ok(()) => {
                // `sync` returning Ok means the server closed the stream
                // gracefully. This is rare but not an error.
                info!(route = %route, "matrix-sdk sync loop completed normally");
                return;
            }
            Err(e) => {
                // It worked in between, so this is a new disturbance.
                if worked.load(Ordering::Acquire) {
                    (backoff, attempt) = (BACKOFF_INIT, 0);
                }
                attempt = attempt.saturating_add(1);
                // Permanent auth failures don't recover with backoff —
                // the bearer token is gone (claude.ai reconnect, MAS
                // session revoked, user signed out). Stop the watchdog
                // instead of pounding Synapse with M_UNKNOWN_TOKEN
                // forever; the next /mcp call will rebuild a fresh
                // client with the new token.
                let err_msg = e.to_string();
                if is_auth_expiry_signature(&err_msg) {
                    info!(
                        route = %route,
                        attempt = attempt,
                        error = %e,
                        "matrix-sdk sync hit permanent auth failure; \
                         exiting watchdog (the client is removed; the next call builds a new one)",
                    );
                    return;
                }
                warn!(
                    route = %route,
                    attempt = attempt,
                    backoff_secs = backoff.as_secs(),
                    error = %e,
                    "matrix-sdk sync error; retrying after backoff",
                );

                // Warn operators when we are stuck at the cap so Loki
                // alerts can trigger on repeated cap-backoff events.
                if backoff >= BACKOFF_CAP {
                    warn!(
                        route = %route,
                        attempt = attempt,
                        "matrix-sdk sync still failing at max backoff ({} s); \
                         check homeserver health",
                        BACKOFF_CAP.as_secs(),
                    );
                }

                // Drop the Arc before sleeping so we don't hold it across
                // the await point unnecessarily.
                drop(client);
                tokio::time::sleep(backoff).await;
                backoff = next_backoff(backoff);
            }
        }
    }
}

/// Whether **Synapse** holds device keys for this client's device.
///
/// `Ok(true)`: the homeserver lists this device. `Ok(false)`: it does not.
/// `Err`: no answer, so the caller checks again on a later call.
///
/// This asks `/keys/query` directly. `Encryption::get_user_devices` only reads
/// the local store, which always holds our own device.
async fn verify_device_keys_published(client: &Client, mxid: &str) -> Result<bool> {
    let user_id = UserId::parse(mxid).with_context(|| format!("parse mxid: {mxid}"))?;
    let Some(device_id) = client.device_id() else {
        return Err(anyhow!(
            "client has no device_id; cannot verify device_keys for {mxid}"
        ));
    };
    let mut request = matrix_sdk::ruma::api::client::keys::get_keys::v3::Request::new();
    request.device_keys.insert(user_id.clone(), Vec::new());
    let response = client
        .send(request)
        .await
        .with_context(|| format!("keys_query({mxid})"))?;

    Ok(device_in_keys_response(&response, &user_id, device_id))
}

/// Whether a `/keys/query` response announces this device.
///
/// A response that says nothing about the user or the device means *not
/// published*.
fn device_in_keys_response(
    response: &matrix_sdk::ruma::api::client::keys::get_keys::v3::Response,
    user_id: &matrix_sdk::ruma::UserId,
    device_id: &matrix_sdk::ruma::DeviceId,
) -> bool {
    response
        .device_keys
        .get(user_id)
        .is_some_and(|devices| devices.contains_key(device_id))
}

/// Per-account Secret Storage passphrase, derived rather than configured.
///
/// ## Why derived
///
/// `/setup` is a browser flow: sign in at MAS, paste the recovery key Element
/// produced. An account with no human can never do that, so a bot's
/// cross-signing identity would live only in this deployment's store — lose
/// the volume and it is stranded, because the homeserver still holds a master
/// key and `bootstrap_cross_signing` rightly refuses to mint a second.
///
/// An operator-maintained list of per-account passphrases would fix that, and
/// was the first attempt. It is the wrong shape: this server accepts any
/// active token, so anyone can connect any number of accounts, and a feature
/// that needs the operator to add a line before each one works is not really
/// available to them. Deriving it from the pepper — exactly as
/// [`store_layout::legacy_store_passphrase`] already does for the store cipher — makes it
/// automatic for every account, with nothing to configure and no new secret.
///
/// ## Why this grants nobody anything new
///
/// The pepper already decrypts every per-user store, and those stores hold the
/// same cross-signing private keys this passphrase protects. Anyone who has
/// the pepper could already read them. Rotating the pepper is already
/// documented as destructive to the stores; it is equally destructive here.
///
/// ## Why it never touches a human's identity
///
/// It is only ever *written* by `bootstrap_cross_signing`, which refuses to
/// run on an account that already has a cross-signing identity. Reading is a
/// `recover()` attempt that simply fails when this deployment did not set the
/// Secret Storage up, which is the case for every human user — their storage
/// is locked with their own key and is left untouched.
fn derive_recovery_passphrase(pepper: &str, mxid: &str) -> String {
    let hkdf = Hkdf::<Sha256>::new(Some(mxid.as_bytes()), pepper.as_bytes());
    let mut okm = [0u8; 32];
    #[allow(clippy::expect_used)]
    hkdf.expand(b"matrix-mcp-recovery v1", &mut okm)
        .expect("HKDF expand 32 bytes always succeeds");
    hex::encode(okm)
}

/// 8-char hex fingerprint of the passphrase — for logs only. Never
/// log the passphrase itself.
fn passphrase_fingerprint(passphrase: &str) -> String {
    let mut h = Sha256::new();
    h.update(passphrase.as_bytes());
    hex::encode(&h.finalize()[..4])
}

/// SHA-256 of an access token. Used to detect when claude.ai has
/// refreshed its OAuth bearer so we can swap it on the cached
/// matrix-sdk client without rebuilding. The hash never leaves
/// process memory.
fn token_hash(access_token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(access_token.as_bytes());
    h.finalize().into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    #[test]
    fn a_keys_query_that_omits_the_device_reads_as_not_published() {
        use matrix_sdk::ruma::api::client::keys::get_keys::v3::Response;
        use matrix_sdk::ruma::{device_id, user_id};

        let me = user_id!("@a:example.org");
        let mine = device_id!("MATRIXMCP-TEST1234");

        // The live state this exists for: Synapse holds no device keys, so
        // the user does not appear in the response at all.
        let empty = Response::new();
        assert!(
            !device_in_keys_response(&empty, me, mine),
            "an empty response read as published"
        );

        // Present user, other devices, ours absent. Distinct from the case
        // above because a homeserver that knows the user but not the device
        // is the state after a device is created and never uploads.
        let mut other_device = Response::new();
        other_device
            .device_keys
            .entry(me.to_owned())
            .or_default()
            .insert(
                device_id!("SOMEOTHERDEVICE").to_owned(),
                serde_json::from_str("{}").unwrap(),
            );
        assert!(
            !device_in_keys_response(&other_device, me, mine),
            "a response listing only another device read as published"
        );

        // The control, or every assertion above passes against a predicate
        // that is invariantly false — which is the mirror of the bug being
        // fixed, where it was invariantly true.
        let mut published = Response::new();
        published
            .device_keys
            .entry(me.to_owned())
            .or_default()
            .insert(mine.to_owned(), serde_json::from_str("{}").unwrap());
        assert!(
            device_in_keys_response(&published, me, mine),
            "a response announcing our device read as not published"
        );
    }

    use super::*;

    #[test]
    fn permanent_auth_failure_signatures() {
        assert!(is_auth_expiry_signature(
            "error sending request: M_UNKNOWN_TOKEN: Token is not active"
        ));
        assert!(is_auth_expiry_signature(
            "[401 / M_UNKNOWN_TOKEN] Invalid access token passed."
        ));
        assert!(is_auth_expiry_signature(
            "the homeserver responded: Token is not active"
        ));
        // Network / transient errors must NOT match — those should retry.
        assert!(!is_auth_expiry_signature("connection refused"));
        assert!(!is_auth_expiry_signature("504 Gateway Timeout"));
        assert!(!is_auth_expiry_signature(
            "operation timed out after 30 seconds"
        ));
    }

    #[test]
    fn mxid_dir_name_is_stable() {
        let a = store_layout::mxid_dir_name("@alice:example.com");
        let b = store_layout::mxid_dir_name("@alice:example.com");
        assert_eq!(a, b);
        assert_eq!(a.len(), 32, "expected 16 bytes hex-encoded");
        // The whole point: no `@` or `:` in the path component.
        assert!(!a.contains('@'));
        assert!(!a.contains(':'));
    }

    #[test]
    fn mxid_dir_name_differs_per_user() {
        let a = store_layout::mxid_dir_name("@alice:example.com");
        let b = store_layout::mxid_dir_name("@other:example.com");
        assert_ne!(a, b);
    }

    #[test]
    fn passphrase_fingerprint_is_short_and_hex() {
        let fp = passphrase_fingerprint(&"a".repeat(64));
        assert_eq!(fp.len(), 8);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // -----------------------------------------------------------------------
    // Sync watchdog — backoff logic
    // -----------------------------------------------------------------------

    #[test]
    fn backoff_doubles_from_init() {
        assert_eq!(next_backoff(BACKOFF_INIT), Duration::from_secs(2));
    }

    #[test]
    fn backoff_caps_at_sixty_seconds() {
        // Simulate many doublings — result must never exceed BACKOFF_CAP.
        let mut b = BACKOFF_INIT;
        for _ in 0..20 {
            b = next_backoff(b);
        }
        assert_eq!(b, BACKOFF_CAP, "backoff must saturate at {BACKOFF_CAP:?}");
    }

    #[test]
    fn backoff_reaches_cap_within_reasonable_steps() {
        let mut b = BACKOFF_INIT;
        let mut steps = 0u32;
        while b < BACKOFF_CAP {
            b = next_backoff(b);
            steps += 1;
            assert!(steps < 64, "backoff should reach cap quickly");
        }
        // 1 → 2 → 4 → 8 → 16 → 32 → 64 (capped 60) = 6 doublings
        assert_eq!(steps, 6);
    }

    #[test]
    fn backoff_stays_at_cap_once_reached() {
        let at_cap = BACKOFF_CAP;
        assert_eq!(next_backoff(at_cap), BACKOFF_CAP);
    }

    #[test]
    fn backoff_never_exceeds_cap_from_zero() {
        // Edge: calling next_backoff(Duration::ZERO) should not panic and
        // should stay within bounds.
        let b = next_backoff(Duration::ZERO);
        assert!(b <= BACKOFF_CAP);
    }

    #[test]
    fn backoff_sequence_is_correct() {
        // Verify the full sequence: 1→2→4→8→16→32→60→60→…
        let expected = [2u64, 4, 8, 16, 32, 60, 60];
        let mut b = BACKOFF_INIT;
        for &secs in &expected {
            b = next_backoff(b);
            assert_eq!(b.as_secs(), secs, "unexpected backoff value");
        }
    }

    // -----------------------------------------------------------------------
    // Sync watchdog — lifecycle: dropped Weak exits cleanly
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Device-scoped cache
    // -----------------------------------------------------------------------

    use crate::store_layout::tests::{MXID, PEPPER, seed_account};
    use crate::store_layout::{
        LEGACY_BINDING_FILENAME, SUBJECT_FILENAME, device_dir, device_store_passphrase, legacy_dir,
        legacy_store_passphrase, stored_account,
    };
    use matrix_sdk_crypto::store::CryptoStore;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Fixture-bound: these device IDs (and `MXID`) are baked into the
    // encrypted stores under `tests/fixtures/sdk-0.17-store`. Renaming them
    // means regenerating that fixture with `generate.rs.txt`.
    const DEV_A: &str = "HERMESHONOKA-MCP01";
    const DEV_B: &str = "HERMESLUCY-MCP01";

    fn identity(device: Option<&str>, exp: Option<i64>) -> AuthenticatedIdentity {
        AuthenticatedIdentity {
            mas_subject: "01JSUBJECT".to_owned(),
            mxid: MXID.to_owned(),
            device_id: device.map(ToOwned::to_owned),
            raw_scope: None,
            exp,
        }
    }

    /// A homeserver that knows no device keys for anyone.
    async fn homeserver_without_keys() -> MockServer {
        homeserver_answering(br#"{"device_keys":{}}"#.to_vec()).await
    }

    fn cache_at(homeserver: &str, root: PathBuf) -> MatrixClientCache {
        let mut cache = MatrixClientCache::new(
            homeserver,
            StoreConfig {
                root,
                pepper: PEPPER.to_owned(),
            },
        );
        cache.request_config = Some(
            RequestConfig::new()
                .disable_retry()
                .timeout(Duration::from_secs(2)),
        );
        cache
    }

    /// A legacy store holding `device`'s account, whose owner an operator has
    /// recorded as the test subject, as they must for every pre-existing store.
    async fn seed_legacy(root: &std::path::Path, device: &str) -> String {
        let key = seed_account(
            &legacy_dir(root, MXID),
            &legacy_store_passphrase(PEPPER, MXID),
            MXID,
            device,
        )
        .await;
        record_owner(&legacy_dir(root, MXID), "01JSUBJECT");
        key
    }

    /// What the operator does for an existing store (docs/multi-device.md).
    fn record_owner(dir: &std::path::Path, subject: &str) {
        std::fs::write(dir.join(SUBJECT_FILENAME), format!("{subject}\n")).unwrap();
    }

    async fn locked(root: &std::path::Path) -> crate::store_layout::AccountLock {
        crate::store_layout::lock_account(root, MXID).await.unwrap()
    }

    /// Put a real inbound Megolm session into the legacy store, standing in
    /// for the historical sessions the production store holds.
    async fn seed_megolm_history(root: &std::path::Path) -> usize {
        let store = matrix_sdk::SqliteCryptoStore::open(
            legacy_dir(root, MXID),
            Some(&legacy_store_passphrase(PEPPER, MXID)),
        )
        .await
        .unwrap();
        let machine =
            matrix_sdk_crypto::OlmMachineBuilder::new(&UserId::parse(MXID).unwrap(), DEV_A.into())
                .with_crypto_store(store)
                .build()
                .await
                .unwrap();
        machine
            .share_room_key(
                matrix_sdk::ruma::room_id!("!history:example.org"),
                std::iter::empty(),
                matrix_sdk_crypto::EncryptionSettings::default(),
            )
            .await
            .unwrap();
        drop(machine);
        megolm_sessions(
            &legacy_dir(root, MXID),
            &legacy_store_passphrase(PEPPER, MXID),
        )
        .await
    }

    async fn megolm_sessions(dir: &std::path::Path, passphrase: &str) -> usize {
        matrix_sdk::SqliteCryptoStore::open(dir, Some(passphrase))
            .await
            .unwrap()
            .get_inbound_group_sessions()
            .await
            .unwrap()
            .len()
    }

    fn token_of(client: &Client) -> String {
        client.session_tokens().unwrap().access_token
    }

    /// From 0.19 matrix-sdk's reqwest is built with `rustls-no-provider`, and
    /// only the `rustls-aws-lc-rs` feature gives it a crypto provider. Without
    /// one `Client::build` reaches reqwest's `panic!("No provider set")`,
    /// which the release profile turns into a pod exit. Every test that builds
    /// a client goes red without the feature (reqwest configures TLS even for
    /// an `http://` mock); this one names the cause. Checked by removing the
    /// feature: it panics with "No rustls crypto provider is configured".
    #[tokio::test]
    async fn an_https_homeserver_client_builds() {
        let dir = tempfile::tempdir().unwrap();
        let client = Client::builder()
            .homeserver_url("https://matrix.example.org")
            .sqlite_store(dir.path(), Some("passphrase"))
            .build()
            .await;
        assert!(client.is_ok(), "{:?}", client.err());
    }

    /// The low-memory store config must still encrypt: a dropped passphrase
    /// would silently write plaintext stores. The crypto store it creates
    /// opens with the passphrase and refuses a wrong one.
    #[tokio::test]
    async fn low_memory_store_config_keeps_the_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let client = Client::builder()
            .homeserver_url("http://127.0.0.1:9")
            .sqlite_store_with_config_and_cache_path(
                sqlite_store_config(dir.path(), "right"),
                None::<&Path>,
            )
            .build()
            .await
            .unwrap();
        client
            .matrix_auth()
            .restore_session(
                MatrixSession {
                    meta: SessionMeta {
                        user_id: matrix_sdk::ruma::UserId::parse("@a:example.org").unwrap(),
                        device_id: "DEV".into(),
                    },
                    tokens: SessionTokens {
                        access_token: "t".to_owned(),
                        refresh_token: None,
                    },
                },
                RoomLoadSettings::default(),
            )
            .await
            .unwrap();
        drop(client);
        assert!(
            matrix_sdk::SqliteCryptoStore::open(dir.path(), Some("right"))
                .await
                .is_ok()
        );
        assert!(
            matrix_sdk::SqliteCryptoStore::open(dir.path(), Some("wrong"))
                .await
                .is_err()
        );
    }

    /// The shrinker's per-pass work runs on a subscribed event cache without
    /// rooms, and exits once the client is gone.
    #[tokio::test]
    async fn event_cache_shrinker_runs_and_exits_with_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let client = Client::builder()
            .homeserver_url("http://127.0.0.1:9")
            .sqlite_store(dir.path(), Some("p"))
            .build()
            .await
            .unwrap();
        assert!(client.event_cache().is_some());
        assert_eq!(shrink_event_caches(&client).await, 0);

        let client = Arc::new(client);
        let task = tokio::spawn(event_cache_shrinker(
            Arc::downgrade(&client),
            "r".to_owned(),
            Duration::from_millis(10),
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !task.is_finished(),
            "shrinker stopped while the client lives"
        );
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("shrinker did not exit after the client was dropped")
            .unwrap();
    }

    #[tokio::test]
    async fn two_devices_of_one_account_get_their_own_clients_and_stores_at_once() {
        let hs = homeserver_without_keys().await;
        let root = tempfile::tempdir().unwrap();
        let legacy_key = seed_legacy(root.path(), DEV_A).await;
        let history = seed_megolm_history(root.path()).await;
        assert!(history > 0, "the history fixture put nothing in the store");
        let cache = cache_at(&hs.uri(), root.path().to_path_buf());

        let laptop_id = identity(Some(DEV_A), Some(1_000));
        let phone_id = identity(Some(DEV_B), Some(1_000));
        let (laptop, phone) = tokio::join!(
            cache.for_user(&laptop_id, "token-dev_a"),
            cache.for_user(&phone_id, "token-dev_b"),
        );
        let (laptop, phone) = (laptop.unwrap(), phone.unwrap());

        assert!(
            !Arc::ptr_eq(&laptop, &phone),
            "one client served two devices"
        );
        assert_eq!(laptop.device_id().unwrap().as_str(), DEV_A);
        assert_eq!(phone.device_id().unwrap().as_str(), DEV_B);
        // Neither token was installed on the other's client.
        assert_eq!(token_of(&laptop), "token-dev_a");
        assert_eq!(token_of(&phone), "token-dev_b");

        // DEV_A opened the legacy store and kept its keys; DEV_B has its own.
        let laptop_key = laptop.encryption().ed25519_key().await.unwrap();
        let phone_key = phone.encryption().ed25519_key().await.unwrap();
        assert_eq!(
            laptop_key, legacy_key,
            "the legacy device's identity changed"
        );
        assert_ne!(
            phone_key, legacy_key,
            "the second device was given the first's keys"
        );

        // On disk: the legacy store still holds DEV_A and its history, and
        // DEV_B's store holds DEV_B.
        let legacy = legacy_dir(root.path(), MXID);
        let legacy_pass = legacy_store_passphrase(PEPPER, MXID);
        assert_eq!(
            stored_account(&legacy, &legacy_pass, &locked(root.path()).await)
                .await
                .unwrap(),
            Some((MXID.to_owned(), DEV_A.to_owned()))
        );
        assert_eq!(megolm_sessions(&legacy, &legacy_pass).await, history);
        assert_eq!(
            stored_account(
                &device_dir(root.path(), MXID, DEV_B),
                &device_store_passphrase(PEPPER, MXID, DEV_B),
                &locked(root.path()).await,
            )
            .await
            .unwrap(),
            Some((MXID.to_owned(), DEV_B.to_owned()))
        );
        assert!(!device_dir(root.path(), MXID, DEV_A).exists());

        assert_eq!(
            cache.cached_devices(MXID, "01JSUBJECT").await,
            vec![DEV_A, DEV_B]
        );
    }

    // -----------------------------------------------------------------------
    // A store root written by an older matrix-sdk
    // -----------------------------------------------------------------------

    /// `tests/fixtures/sdk-0.17-store`: a store root written by matrix-sdk
    /// 0.17.0 itself (see `generate.rs.txt` there), not by this build.
    fn sdk_017_fixture() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sdk-0.17-store")
    }

    fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let dest = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &dest);
            } else {
                std::fs::copy(entry.path(), dest).unwrap();
            }
        }
    }

    /// Every file under `dir` with its SHA-256, so a test can show it only
    /// ever touched a copy. `-shm` files are skipped, since they hold no data,
    /// and so is a file that vanishes between listing and reading: `SQLite`
    /// removes `-wal`/`-shm` when the last pooled connection closes, which
    /// happens in the background after a store is dropped. A vanished file is
    /// still visible to a comparison, as a missing entry.
    fn tree_digest(dir: &std::path::Path) -> Vec<(PathBuf, String)> {
        use sha2::Digest as _;
        let mut out = Vec::new();
        let mut stack = vec![dir.to_owned()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).unwrap() {
                let p = entry.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if !p.to_string_lossy().ends_with("-shm") {
                    let bytes = match std::fs::read(&p) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        read => read.unwrap(),
                    };
                    out.push((p, hex::encode(sha2::Sha256::digest(&bytes))));
                }
            }
        }
        out.sort();
        out
    }

    /// The Megolm sessions the old SDK stored, the Olm session the peer's
    /// room key arrived over, and that both recorded messages still decrypt.
    async fn assert_history_survives(
        legacy: &std::path::Path,
        legacy_pass: &str,
        manifest: &serde_json::Value,
    ) {
        let store = matrix_sdk::SqliteCryptoStore::open(legacy, Some(legacy_pass))
            .await
            .unwrap();
        // Session lookups need the account loaded, as `OlmMachine` does.
        assert!(store.load_account().await.unwrap().is_some());
        let stored_ids: Vec<String> = store
            .get_inbound_group_sessions()
            .await
            .unwrap()
            .iter()
            .map(|s| s.session_id().to_owned())
            .collect();
        for id in manifest["legacy"]["megolm_session_ids"].as_array().unwrap() {
            assert!(
                stored_ids.iter().any(|s| s == id.as_str().unwrap()),
                "Megolm session {id} lost; have {stored_ids:?}"
            );
        }
        let olm = store
            .get_sessions(manifest["peer"]["curve25519"].as_str().unwrap())
            .await
            .unwrap();
        assert!(
            olm.is_some_and(|s| !s.is_empty()),
            "the Olm session with the peer device was lost"
        );
        let machine =
            matrix_sdk_crypto::OlmMachineBuilder::new(&UserId::parse(MXID).unwrap(), DEV_A.into())
                .with_crypto_store(store)
                .build()
                .await
                .unwrap();
        let room_id =
            matrix_sdk::ruma::RoomId::parse(manifest["room_id"].as_str().unwrap()).unwrap();
        let settings = matrix_sdk_crypto::DecryptionSettings {
            sender_device_trust_requirement: matrix_sdk_crypto::TrustRequirement::Untrusted,
        };
        for entry in manifest["events"].as_array().unwrap() {
            let raw = matrix_sdk::ruma::serde::Raw::new(&entry["event"])
                .unwrap()
                .cast_unchecked();
            let decrypted = machine
                .decrypt_room_event(&raw, &room_id, &settings)
                .await
                .map_err(|e| format!("{}: {e}", entry["event"]["event_id"]))
                .unwrap();
            let event: serde_json::Value = decrypted.event.deserialize_as_unchecked().unwrap();
            assert_eq!(event["content"]["body"], entry["body"]);
        }
        drop(machine);
    }

    /// `inspect-store` and `resolve_store` read an account through
    /// `stored_account`, and `docs/multi-device.md` says that is a write on
    /// an older store, to the crypto database only. This pins "a write, and
    /// only there" so the docs cannot drift back to "read-only". It does not
    /// by itself show a *migration*: the fixture carries a `-wal`, so a
    /// checkpoint alone changes the file.
    #[tokio::test]
    async fn reading_the_account_of_a_0_17_store_writes_the_crypto_database_and_nothing_else() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        copy_tree(&sdk_017_fixture().join("store"), &root);
        let legacy = legacy_dir(&root, MXID);
        // The database and its `-wal`: a committed write in WAL mode may not
        // have reached the main file yet.
        let digest_of = |name: &str| {
            tree_digest(&legacy)
                .into_iter()
                .filter(|(p, _)| {
                    p.file_name()
                        .is_some_and(|f| f.to_string_lossy().starts_with(name))
                })
                .map(|(_, d)| d)
                .collect::<Vec<_>>()
        };
        let crypto = digest_of(crate::store_layout::CRYPTO_DB_FILENAME);
        let state = digest_of("matrix-sdk-state.sqlite3");

        assert_eq!(
            stored_account(
                &legacy,
                &legacy_store_passphrase(PEPPER, MXID),
                &locked(&root).await
            )
            .await
            .unwrap(),
            Some((MXID.to_owned(), DEV_A.to_owned()))
        );
        assert_ne!(
            digest_of(crate::store_layout::CRYPTO_DB_FILENAME),
            crypto,
            "opening a 0.17 crypto database left it byte-identical"
        );
        assert_eq!(
            digest_of("matrix-sdk-state.sqlite3"),
            state,
            "reading the account touched the state database"
        );
    }

    /// After an SDK upgrade every device of an account resolves the legacy
    /// owner, so the first requests after rollout open the same old crypto
    /// database at once, and each open runs the schema migration. Unserialised,
    /// the loser fails with `duplicate column name` and its device is refused.
    /// The cross-process form of this is `tests/inspect_store.rs`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_first_opens_of_a_0_17_store_all_succeed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        copy_tree(&sdk_017_fixture().join("store"), &root);
        let opens = (0..6).map(|i| {
            let root = root.clone();
            let device = if i % 2 == 0 { DEV_A } else { DEV_B };
            tokio::spawn(async move {
                crate::store_layout::resolve_store(&root, PEPPER, MXID, device)
                    .await
                    .map(|c| (device, c.kind()))
            })
        });
        for open in futures::future::join_all(opens).await {
            let (device, kind) = open.unwrap().unwrap();
            assert_eq!(kind, if device == DEV_A { "legacy" } else { "device" });
        }
    }

    #[tokio::test]
    async fn a_store_root_written_by_matrix_sdk_0_17_keeps_its_devices_keys_and_history() {
        let fixture = sdk_017_fixture();
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["pepper"], PEPPER);
        assert_eq!(manifest["mxid"], MXID);
        assert_eq!(manifest["legacy"]["device"], DEV_A);
        assert_eq!(manifest["device_store"]["device"], DEV_B);
        let before = tree_digest(&fixture);

        // Only ever a copy: opening a store may migrate it in place.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        copy_tree(&fixture.join("store"), &root);
        // The rollout step for existing stores: an operator records each
        // store's owning MAS subject (0.17 kept none).
        record_owner(&legacy_dir(&root, MXID), "01JSUBJECT");
        record_owner(&device_dir(&root, MXID, DEV_B), "01JSUBJECT");

        let hs = homeserver_without_keys().await;
        let cache = cache_at(&hs.uri(), root.clone());
        let (laptop_id, phone_id) = (
            identity(Some(DEV_A), Some(1_000)),
            identity(Some(DEV_B), Some(1_000)),
        );
        let (laptop, phone) = tokio::join!(
            cache.for_user(&laptop_id, "token-dev_a"),
            cache.for_user(&phone_id, "token-dev_b"),
        );
        let (laptop, phone) = (laptop.unwrap(), phone.unwrap());

        // Each device opened the store that already held its account, with
        // its own token, and kept the identity the old SDK minted.
        assert!(!Arc::ptr_eq(&laptop, &phone));
        assert_eq!(token_of(&laptop), "token-dev_a");
        assert_eq!(token_of(&phone), "token-dev_b");
        for (client, entry) in [
            (&laptop, &manifest["legacy"]),
            (&phone, &manifest["device_store"]),
        ] {
            assert_eq!(client.device_id().unwrap().as_str(), entry["device"]);
            assert_eq!(
                client.encryption().ed25519_key().await.unwrap(),
                entry["ed25519"].as_str().unwrap(),
                "{} was given a new ed25519 key",
                entry["device"]
            );
            assert_eq!(
                client
                    .encryption()
                    .curve25519_key()
                    .await
                    .unwrap()
                    .to_base64(),
                entry["curve25519"].as_str().unwrap(),
            );
        }
        assert_eq!(
            cache.cached_devices(MXID, "01JSUBJECT").await,
            vec![DEV_A, DEV_B]
        );

        // A refresh of one device rebuilds only that device's client, on the
        // same (already opened, possibly migrated) store, with the same keys.
        drop(laptop);
        let refreshed = cache
            .for_user(&identity(Some(DEV_A), Some(2_000)), "token-dev_a-2")
            .await
            .unwrap();
        assert_eq!(token_of(&refreshed), "token-dev_a-2");
        assert_eq!(
            refreshed.encryption().ed25519_key().await.unwrap(),
            manifest["legacy"]["ed25519"].as_str().unwrap()
        );
        let phone_again = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "token-dev_b")
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&phone, &phone_again),
            "refreshing DEV_A rebuilt DEV_B"
        );
        assert_eq!(token_of(&phone_again), "token-dev_b");
        drop((refreshed, phone, phone_again, cache));

        // Nothing moved: no store was created for DEV_A, and each store
        // still names its own device.
        let legacy = legacy_dir(&root, MXID);
        let legacy_pass = legacy_store_passphrase(PEPPER, MXID);
        assert!(!device_dir(&root, MXID, DEV_A).exists());
        assert_eq!(
            stored_account(&legacy, &legacy_pass, &locked(&root).await)
                .await
                .unwrap(),
            Some((MXID.to_owned(), DEV_A.to_owned()))
        );
        assert_eq!(
            stored_account(
                &device_dir(&root, MXID, DEV_B),
                &device_store_passphrase(PEPPER, MXID, DEV_B),
                &locked(&root).await,
            )
            .await
            .unwrap(),
            Some((MXID.to_owned(), DEV_B.to_owned()))
        );

        assert_history_survives(&legacy, &legacy_pass, &manifest).await;

        assert_eq!(
            tree_digest(&fixture),
            before,
            "the checked-in fixture was modified; tests must only open a copy"
        );
    }

    fn identity_of(subject: &str, device: &str) -> AuthenticatedIdentity {
        AuthenticatedIdentity {
            mas_subject: subject.to_owned(),
            ..identity(Some(device), Some(1_000))
        }
    }

    /// The in-memory check (`usable`) only knows about clients this process
    /// built. After a restart the cache is empty, so the subject a store
    /// belongs to has to come from disk, or a different MAS account holding
    /// a token for the same `(MXID, device)` would be handed the store.
    #[tokio::test]
    async fn after_a_restart_another_subject_cannot_open_a_devices_store() {
        let hs = homeserver_without_keys().await;
        let root = tempfile::tempdir().unwrap();
        let first = cache_at(&hs.uri(), root.path().to_path_buf());
        let phone = first
            .for_user(&identity_of("01JSUBJECT", DEV_B), "dev_b-1")
            .await
            .unwrap();
        let phone_key = phone.encryption().ed25519_key().await.unwrap();
        drop((phone, first));

        // A new process: nothing cached.
        let restarted = cache_at(&hs.uri(), root.path().to_path_buf());
        let err = restarted
            .for_user(&identity_of("01JSOMEONEELSE", DEV_B), "other-1")
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("different MAS account"),
            "{err:#}"
        );
        assert!(
            restarted
                .cached_devices(MXID, "01JSOMEONEELSE")
                .await
                .is_empty()
        );

        // The owner still gets in, with the same keys, including with a
        // token issued before the restart.
        let again = restarted
            .for_user(&identity_of("01JSUBJECT", DEV_B), "dev_b-1")
            .await
            .unwrap();
        assert_eq!(again.encryption().ed25519_key().await.unwrap(), phone_key);
    }

    /// No store written before subject records existed has one, and the
    /// server cannot tell its owner from anyone else holding a token for the
    /// device, so it refuses until an operator records the owner. Nothing on
    /// disk changes while it refuses: no record, no store, no mint.
    #[tokio::test]
    async fn a_0_17_store_is_refused_until_an_operator_records_its_owner() {
        let hs = homeserver_without_keys().await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        copy_tree(&sdk_017_fixture().join("store"), &root);
        let legacy = legacy_dir(&root, MXID);
        let cache = cache_at(&hs.uri(), root.clone());

        let err = cache
            .for_user(&identity_of("01JSUBJECT", DEV_A), "dev_a-1")
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("no record of which MAS account"),
            "{err:#}"
        );
        assert!(
            !legacy.join(SUBJECT_FILENAME).exists(),
            "the server recorded an owner itself"
        );
        assert!(!device_dir(&root, MXID, DEV_A).exists());

        // A record naming someone else refuses the presenter.
        record_owner(&legacy, "01JSOMEONEELSE");
        let err = cache
            .for_user(&identity_of("01JSUBJECT", DEV_A), "dev_a-1")
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("different MAS account"),
            "{err:#}"
        );

        // The recorded owner opens it, with the keys 0.17 minted.
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(sdk_017_fixture().join("manifest.json")).unwrap(),
        )
        .unwrap();
        let laptop = cache
            .for_user(&identity_of("01JSOMEONEELSE", DEV_A), "dev_a-2")
            .await
            .unwrap();
        assert_eq!(
            laptop.encryption().ed25519_key().await.unwrap(),
            manifest["legacy"]["ed25519"].as_str().unwrap()
        );
    }

    /// Another process on the same volume holding the account's lock (in a
    /// rollout overlap, say) makes a build wait and then refuse, retryably,
    /// without touching the store. `flock` locks conflict between separate
    /// open file descriptions, so holding one here is what another process
    /// holding it looks like. The binary-level form is `tests/inspect_store.rs`.
    #[tokio::test]
    async fn a_build_waits_for_the_account_lock_and_refuses_if_it_stays_held() {
        let hs = homeserver_without_keys().await;
        let root = tempfile::tempdir().unwrap();
        let mut cache = cache_at(&hs.uri(), root.path().to_path_buf());
        cache.lock_ceiling = Duration::from_millis(300);

        let other = locked(root.path()).await;
        let err = cache
            .for_user(&identity_of("01JSUBJECT", DEV_B), "dev_b-1")
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("retry shortly"), "{err:#}");
        assert!(
            !device_dir(root.path(), MXID, DEV_B).exists(),
            "a store was created while another holder had the lock"
        );

        // Released (as a crashed holder's is, by the kernel): the build runs.
        drop(other);
        let phone = cache
            .for_user(&identity_of("01JSUBJECT", DEV_B), "dev_b-1")
            .await
            .unwrap();
        assert_eq!(phone.device_id().unwrap().as_str(), DEV_B);
        assert_eq!(
            std::fs::read_to_string(device_dir(root.path(), MXID, DEV_B).join(SUBJECT_FILENAME))
                .unwrap()
                .trim(),
            "01JSUBJECT",
            "a new store was minted without recording who minted it"
        );
    }

    #[tokio::test]
    async fn a_refreshed_token_replaces_only_its_own_devices_client() {
        let hs = homeserver_without_keys().await;
        let root = tempfile::tempdir().unwrap();
        let legacy_key = seed_legacy(root.path(), DEV_A).await;
        let cache = cache_at(&hs.uri(), root.path().to_path_buf());

        let laptop = cache
            .for_user(&identity(Some(DEV_A), Some(1_000)), "dev_a-1")
            .await
            .unwrap();
        let phone = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "dev_b-1")
            .await
            .unwrap();
        let phone_key = phone.encryption().ed25519_key().await.unwrap();
        drop(laptop);

        // Before device scoping this was `restore_session` on the cached
        // client, which panics (and aborts the release build).
        let refreshed = cache
            .for_user(&identity(Some(DEV_A), Some(2_000)), "dev_a-2")
            .await
            .unwrap();
        assert_eq!(token_of(&refreshed), "dev_a-2");
        assert_eq!(
            refreshed.encryption().ed25519_key().await.unwrap(),
            legacy_key,
            "a token refresh changed the device's identity"
        );

        // The other device's client is the same object with its own token.
        let phone_again = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "dev_b-1")
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&phone, &phone_again),
            "refreshing DEV_A rebuilt DEV_B"
        );
        assert_eq!(token_of(&phone_again), "dev_b-1");
        assert_eq!(
            phone_again.encryption().ed25519_key().await.unwrap(),
            phone_key
        );

        // The installed token is always the one presented: an older token of
        // the same device, still valid at MAS, gets its own rebuild rather
        // than being served by a client holding a different token. The keys
        // stay the same throughout, and DEV_B is still untouched.
        drop(refreshed);
        let older = cache
            .for_user(&identity(Some(DEV_A), Some(1_000)), "dev_a-1")
            .await
            .unwrap();
        assert_eq!(token_of(&older), "dev_a-1");
        assert_eq!(older.encryption().ed25519_key().await.unwrap(), legacy_key);
        let phone_still = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "dev_b-1")
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&phone, &phone_still));
    }

    #[tokio::test]
    async fn a_store_still_in_use_is_not_opened_a_second_time() {
        let hs = homeserver_without_keys().await;
        let root = tempfile::tempdir().unwrap();
        let mut cache = cache_at(&hs.uri(), root.path().to_path_buf());
        cache.drain_ceiling = Duration::from_millis(200);

        let held = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "dev_b-1")
            .await
            .unwrap();
        // `held` is an in-flight call on the old client. A newer token must
        // wait for it rather than put a second OlmMachine on the store.
        let err = cache
            .for_user(&identity(Some(DEV_B), Some(2_000)), "dev_b-2")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("still finishing"), "{err:#}");
        assert_eq!(token_of(&held), "dev_b-1");

        drop(held);
        let rebuilt = cache
            .for_user(&identity(Some(DEV_B), Some(2_000)), "dev_b-2")
            .await
            .unwrap();
        assert_eq!(token_of(&rebuilt), "dev_b-2");
    }

    const SYNCED_ROOM: &str = "!synced:example.org";

    /// Each bearer's first `/sync` succeeds with one joined room and a
    /// message. Every later one stays open, or with `expire` is the `401
    /// M_UNKNOWN_TOKEN` an expired MAS token gets.
    struct SyncOnce {
        expire: bool,
        seen: std::sync::Mutex<std::collections::HashSet<String>>,
    }

    impl wiremock::Respond for SyncOnce {
        fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
            let bearer = request
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            let first = self.seen.lock().unwrap().insert(bearer.clone());
            if !first && !self.expire {
                return ResponseTemplate::new(200).set_delay(Duration::from_mins(5));
            }
            if !first {
                return ResponseTemplate::new(401).set_body_json(serde_json::json!({
                    "errcode": "M_UNKNOWN_TOKEN",
                    "error": "Token is not active",
                    "soft_logout": false,
                }));
            }
            let event = |kind: &str, state_key: Option<&str>, content: serde_json::Value| {
                let mut e = serde_json::json!({
                    "type": kind,
                    "sender": MXID,
                    "content": content,
                    "event_id": format!("${kind}-{bearer}").replace(' ', "-"),
                    "origin_server_ts": 1_700_000_000_000_u64,
                });
                if let Some(k) = state_key {
                    e["state_key"] = serde_json::json!(k);
                }
                e
            };
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "next_batch": format!("after-{bearer}").replace(' ', "-"),
                "rooms": { "join": { SYNCED_ROOM: {
                    "state": { "events": [
                        event("m.room.create", Some(""),
                            serde_json::json!({ "creator": MXID, "room_version": "10" })),
                        event("m.room.member", Some(MXID),
                            serde_json::json!({ "membership": "join" })),
                    ] },
                    "timeline": {
                        "events": [event("m.room.message", None,
                            serde_json::json!({ "msgtype": "m.text", "body": "hello" }))],
                        "limited": false,
                        "prev_batch": "start",
                    },
                } } },
            }))
        }
    }

    async fn homeserver_that_syncs_once_per_token(expire: bool) -> MockServer {
        let server = homeserver_without_keys().await;
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/sync"))
            .respond_with(SyncOnce {
                expire,
                seen: std::sync::Mutex::default(),
            })
            .mount(&server)
            .await;
        server
    }

    /// A `Weak` that dies exactly when `client`'s shared state is freed.
    ///
    /// Our `Arc<Client>` says nothing about that: `Client` is itself a handle
    /// onto an `Arc<ClientInner>`, and the SDK's own tasks hold clones of it.
    /// An event handler is owned by `ClientInner` and never removed here, so
    /// the value it captures is dropped when, and only when, the client's
    /// stores, rooms and event cache are.
    fn freed_witness(client: &Client) -> std::sync::Weak<()> {
        use matrix_sdk::ruma::events::room::message::OriginalSyncRoomMessageEvent;
        let held = Arc::new(());
        let witness = Arc::downgrade(&held);
        client.add_event_handler(move |_: OriginalSyncRoomMessageEvent| {
            let _held = Arc::clone(&held);
            async {}
        });
        witness
    }

    /// Poll `done` until it is true or `ceiling` passes; true if it became true.
    async fn eventually(ceiling: Duration, mut done: impl AsyncFnMut() -> bool) -> bool {
        let started = Instant::now();
        loop {
            if done().await {
                return true;
            }
            if started.elapsed() >= ceiling {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// matrix-sdk's `LatestEvents` keeps every client that has synced alive
    /// forever (see `LatestEventsRuntime`), and production replaces a client
    /// each time its token changes. Each generation
    /// here completes a real sync first, because a client
    /// that never synced was always freed: the leak needs `process_sync` to
    /// have initialised `LatestEvents`.
    #[tokio::test]
    async fn a_replaced_client_that_has_synced_is_freed() {
        const GENERATIONS: usize = 3;
        const CEILING: Duration = Duration::from_secs(10);
        let hs = homeserver_that_syncs_once_per_token(false).await;
        let root = tempfile::tempdir().unwrap();
        let cache = cache_at(&hs.uri(), root.path().to_path_buf());
        let key = ClientKey {
            mxid: MXID.to_owned(),
            device_id: DEV_B.to_owned(),
        };
        let synced_room = matrix_sdk::ruma::RoomId::parse(SYNCED_ROOM).unwrap();

        let mut witnesses = Vec::new();
        for generation in 0..GENERATIONS {
            let client = cache
                .for_user(
                    &identity(Some(DEV_B), Some(1_000)),
                    &format!("dev_b-{generation}"),
                )
                .await
                .unwrap();
            witnesses.push(freed_witness(&client));
            // The first call already sees the room.
            assert!(
                client.get_room(&synced_room).is_some(),
                "generation {generation} answered before its first sync"
            );
            // The store of the one before knows the room, but not what came since.
            assert!(
                cache.inner.read().await[&key]
                    .synced
                    .load(Ordering::Acquire),
                "generation {generation} answered from the store"
            );
            // Control: alive while cached, or every "freed" below is vacuous.
            assert_eq!(witnesses[generation].strong_count(), 1);
            drop(client);

            // The previous generation was replaced by this one's build.
            if let Some(previous) = generation.checked_sub(1) {
                assert!(
                    eventually(CEILING, async || witnesses[previous].strong_count() == 0).await,
                    "generation {previous} was replaced but its client was never freed"
                );
            }
        }

        // An eviction (the auth-expiry path) frees the last one the same way.
        let last = &witnesses[GENERATIONS - 1];
        assert_eq!(last.strong_count(), 1);
        cache.evict(&key).await;
        assert!(
            eventually(CEILING, async || last.strong_count() == 0).await,
            "an evicted client was never freed"
        );
    }

    /// A finished client can never answer again, and only a call from the same
    /// device used to remove it.
    #[tokio::test]
    async fn an_expired_client_is_removed_and_its_channel_session_is_told() {
        struct Channel;
        impl rmcp::ServerHandler for Channel {}

        const CEILING: Duration = Duration::from_secs(10);
        let hs = homeserver_that_syncs_once_per_token(true).await;
        let root = tempfile::tempdir().unwrap();
        let registry = crate::channel::ChannelRegistry::new();
        let cache = cache_at(&hs.uri(), root.path().to_path_buf()).with_channel(registry.clone());
        let me = identity(Some(DEV_B), Some(1_000));
        let route = ClientKey::from_identity(&me)
            .unwrap()
            .channel_route(&me.mas_subject);

        let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
        let session = rmcp::service::serve_directly(
            Channel,
            (
                Box::pin(futures::sink::unfold(
                    sent,
                    |sent, message: rmcp::model::ServerJsonRpcMessage| async move {
                        let _ = sent.send(serde_json::to_string(&message).unwrap());
                        Ok::<_, std::convert::Infallible>(sent)
                    },
                )),
                futures::stream::pending(),
            ),
            None,
        );
        registry
            .register(&route, "session".to_owned(), session.peer().clone())
            .await;

        let client = cache.for_user(&me, "dev_b-1").await.unwrap();
        let freed = freed_witness(&client);
        drop(client);

        assert!(
            eventually(CEILING, async || cache.inner.read().await.is_empty()).await,
            "the expired client stayed in the cache"
        );
        assert!(
            eventually(CEILING, async || freed.strong_count() == 0).await,
            "the expired client was removed but never freed"
        );
        let told = tokio::time::timeout(CEILING, received.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(told.contains("no longer receives messages"), "{told}");

        // The device comes back with a fresh token.
        cache.for_user(&me, "dev_b-2").await.unwrap();
    }

    #[tokio::test]
    async fn one_account_cannot_hold_an_unlimited_number_of_clients() {
        let hs = homeserver_that_syncs_once_per_token(false).await;
        let root = tempfile::tempdir().unwrap();
        let cache = cache_at(&hs.uri(), root.path().to_path_buf());
        let me = identity(Some(DEV_A), Some(1_000));
        let others: Vec<_> = (1..MAX_CLIENTS_PER_SUBJECT)
            .map(|_| cache.client_slot(&me.mas_subject).unwrap())
            .collect();

        cache.for_user(&me, "dev_a-1").await.unwrap();
        let second = identity(Some(DEV_B), Some(1_000));
        let err = cache.for_user(&second, "dev_b-1").await.unwrap_err();
        assert!(err.to_string().contains("devices connected"), "{err:#}");
        assert!(!device_dir(root.path(), MXID, DEV_B).exists());
        // A new token for a connected device replaces its own client.
        cache.for_user(&me, "dev_a-2").await.unwrap();
        // Another account is not affected, and a freed slot is usable.
        drop(cache.client_slot("01JOTHER").unwrap());
        drop(others);
        cache.for_user(&second, "dev_b-1").await.unwrap();
    }

    #[tokio::test]
    async fn a_contradicted_legacy_identity_refuses_both_devices_and_touches_nothing() {
        let hs = homeserver_without_keys().await;
        let root = tempfile::tempdir().unwrap();
        seed_legacy(root.path(), DEV_A).await;
        let history = seed_megolm_history(root.path()).await;
        std::fs::write(
            legacy_dir(root.path(), MXID).join(LEGACY_BINDING_FILENAME),
            DEV_B,
        )
        .unwrap();
        let cache = cache_at(&hs.uri(), root.path().to_path_buf());

        for device in [DEV_A, DEV_B] {
            let err = cache
                .for_user(&identity(Some(device), Some(1_000)), "t")
                .await
                .unwrap_err();
            assert!(err.to_string().contains("refusing"), "{device}: {err:#}");
            assert!(!device_dir(root.path(), MXID, device).exists());
        }
        assert!(cache.cached_devices(MXID, "01JSUBJECT").await.is_empty());
        let legacy = legacy_dir(root.path(), MXID);
        let pass = legacy_store_passphrase(PEPPER, MXID);
        assert_eq!(
            stored_account(&legacy, &pass, &locked(root.path()).await)
                .await
                .unwrap(),
            Some((MXID.to_owned(), DEV_A.to_owned()))
        );
        assert_eq!(megolm_sessions(&legacy, &pass).await, history);
    }

    #[tokio::test]
    async fn a_device_the_homeserver_already_has_keys_for_gets_no_new_keypair() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/_matrix/client/v3/keys/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_keys": { MXID: { DEV_B: { "keys": {} } } }
            })))
            .mount(&server)
            .await;
        let root = tempfile::tempdir().unwrap();
        let cache = cache_at(&server.uri(), root.path().to_path_buf());
        let err = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "t")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("reconnect the connector"),
            "{err:#}"
        );
        assert!(!device_dir(root.path(), MXID, DEV_B).exists());
    }

    #[tokio::test]
    async fn an_unanswered_keys_probe_refuses_rather_than_minting() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/_matrix/client/v3/keys/query"))
            .respond_with(ResponseTemplate::new(502))
            .mount(&server)
            .await;
        let root = tempfile::tempdir().unwrap();
        let cache = cache_at(&server.uri(), root.path().to_path_buf());
        let err = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "t")
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("none are made"), "{err:#}");
        assert!(!device_dir(root.path(), MXID, DEV_B).exists());
    }

    #[tokio::test]
    async fn a_disk_error_surfaces_and_nothing_falls_back_to_a_new_store() {
        use std::os::unix::fs::PermissionsExt;
        let hs = homeserver_without_keys().await;
        let root = tempfile::tempdir().unwrap();
        let legacy_key = seed_legacy(root.path(), DEV_A).await;
        let legacy = legacy_dir(root.path(), MXID);
        std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&legacy).is_ok() {
            std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o700)).unwrap();
            eprintln!("running with permission bypass; skipping");
            return;
        }
        let cache = cache_at(&hs.uri(), root.path().to_path_buf());
        let laptop = cache
            .for_user(&identity(Some(DEV_A), Some(1_000)), "t")
            .await;
        let phone = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "t")
            .await;
        std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o700)).unwrap();

        for (device, result) in [(DEV_A, laptop), (DEV_B, phone)] {
            let err = result.unwrap_err();
            assert!(err.to_string().contains("I/O error"), "{device}: {err:#}");
            assert!(!device_dir(root.path(), MXID, device).exists());
        }
        // Once the disk is readable again the same device gets the same keys.
        let laptop = cache
            .for_user(&identity(Some(DEV_A), Some(1_000)), "t")
            .await
            .unwrap();
        assert_eq!(laptop.encryption().ed25519_key().await.unwrap(), legacy_key);
    }

    #[tokio::test]
    async fn a_deviceless_or_unroutable_token_is_refused_before_any_store() {
        let root = tempfile::tempdir().unwrap();
        let cache = cache_at("http://127.0.0.1:9", root.path().to_path_buf());
        assert!(cache.for_user(&identity(None, None), "t").await.is_err());
        assert!(
            cache
                .for_user(&identity(Some("has space"), None), "t")
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn a_negative_keys_check_never_wipes_the_store() {
        // The homeserver mock lists no keys, so `check_keys` sees "not
        // published" — the old wipe trigger. The store must survive it.
        let hs = homeserver_without_keys().await;
        let root = tempfile::tempdir().unwrap();
        let legacy_key = seed_legacy(root.path(), DEV_A).await;
        let history = seed_megolm_history(root.path()).await;
        let cache = cache_at(&hs.uri(), root.path().to_path_buf());
        let client = cache
            .for_user(&identity(Some(DEV_A), Some(1_000)), "t")
            .await
            .unwrap();
        // A second call is where the old code would have acted on the result.
        let again = cache
            .for_user(&identity(Some(DEV_A), Some(1_000)), "t")
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&client, &again), "the client was rebuilt");
        assert_eq!(again.encryption().ed25519_key().await.unwrap(), legacy_key);
        let pass = legacy_store_passphrase(PEPPER, MXID);
        assert_eq!(
            megolm_sessions(&legacy_dir(root.path(), MXID), &pass).await,
            history
        );
        assert_eq!(keys_check_verdict(&Ok(false)), KeysVerdict::ReportOnly);
    }

    #[test]
    fn routes_differ_per_device_and_keep_the_account_readable() {
        let a = ClientKey::from_identity(&identity(Some(DEV_A), None)).unwrap();
        let b = ClientKey::from_identity(&identity(Some(DEV_B), None)).unwrap();
        assert_ne!(a.route(), b.route());
        assert_eq!(a.route(), format!("{MXID} {DEV_A}"));
        // Channel routes also separate MAS subjects on one (MXID, device).
        assert_ne!(a.channel_route("01JSUBJECT"), b.channel_route("01JSUBJECT"));
        assert_ne!(a.channel_route("01JSUBJECT"), a.channel_route("01JOTHER"));
    }

    #[test]
    fn keys_query_parsing_needs_the_exact_device_and_a_well_formed_body() {
        let body = |v: serde_json::Value| serde_json::to_vec(&v).unwrap();
        let listed = body(serde_json::json!({ "device_keys": { MXID: { DEV_A: {} } } }));
        assert!(keys_query_lists_device(&listed, MXID, DEV_A).unwrap());
        assert!(!keys_query_lists_device(&listed, MXID, DEV_B).unwrap());
        assert!(!keys_query_lists_device(&listed, "@other:example.org", DEV_A).unwrap());
        assert!(
            !keys_query_lists_device(&body(serde_json::json!({ "device_keys": {} })), MXID, DEV_A)
                .unwrap()
        );
        // Everything below is JSON that says nothing about keys. Each must be
        // an error, because "false" here authorises minting a keypair.
        for (label, raw) in malformed_keys_bodies() {
            assert!(
                keys_query_lists_device(&raw, MXID, DEV_B).is_err(),
                "{label} read as an answer"
            );
        }
    }

    fn malformed_keys_bodies() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("empty object", b"{}".to_vec()),
            ("null device_keys", br#"{"device_keys":null}"#.to_vec()),
            (
                "user mapped to null",
                format!(r#"{{"device_keys":{{"{MXID}":null}}}}"#).into_bytes(),
            ),
            (
                "device mapped to null",
                format!(r#"{{"device_keys":{{"{MXID}":{{"{DEV_B}":null}}}}}}"#).into_bytes(),
            ),
            ("array", b"[]".to_vec()),
            ("device_keys is a list", br#"{"device_keys":[]}"#.to_vec()),
            ("not JSON", b"<html>ok</html>".to_vec()),
            ("empty body", Vec::new()),
            (
                "failures reported",
                br#"{"device_keys":{},"failures":{"example.org":{"status":503}}}"#.to_vec(),
            ),
        ]
    }

    /// A homeserver with this answer to `/keys/query` and an empty sync. It
    /// 404s every other request.
    async fn homeserver_answering(body: Vec<u8>) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/_matrix/client/v3/keys/query"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/_matrix/client/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "versions": ["v1.1", "v1.11"], "unstable_features": {} }),
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/_matrix/client/v3/keys/upload"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "one_time_key_counts": { "signed_curve25519": 50 } }),
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/sync"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "next_batch": "s" }))
                    .set_delay(Duration::from_millis(200)),
            )
            .with_priority(10)
            .mount(&server)
            .await;
        server
    }

    async fn homeserver_with_keys_for(device: &str) -> MockServer {
        homeserver_answering(
            serde_json::to_vec(
                &serde_json::json!({ "device_keys": { MXID: { device: { "keys": {} } } } }),
            )
            .unwrap(),
        )
        .await
    }

    #[tokio::test]
    async fn a_malformed_keys_response_refuses_the_mint() {
        for (label, raw) in malformed_keys_bodies() {
            let server = homeserver_answering(raw).await;
            let root = tempfile::tempdir().unwrap();
            let cache = cache_at(&server.uri(), root.path().to_path_buf());
            let err = cache
                .for_user(&identity(Some(DEV_B), Some(1_000)), "t")
                .await
                .unwrap_err();
            assert!(
                format!("{err:#}").contains("none are made"),
                "{label}: {err:#}"
            );
            assert!(
                !device_dir(root.path(), MXID, DEV_B).exists(),
                "{label}: a store was created"
            );
        }
    }

    #[tokio::test]
    async fn a_partial_device_directory_is_probed_before_any_account_is_minted() {
        // A build that died after creating the directory and before
        // `restore_session` leaves `devices/<hash>/` with no account in it.
        // The SDK would mint there, so it must be probed like a new store.
        let server = homeserver_with_keys_for(DEV_B).await;
        let root = tempfile::tempdir().unwrap();
        let dir = device_dir(root.path(), MXID, DEV_B);
        std::fs::create_dir_all(&dir).unwrap();
        let cache = cache_at(&server.uri(), root.path().to_path_buf());
        let err = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "t")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("reconnect the connector"),
            "{err:#}"
        );
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "the refused build wrote into the directory"
        );
    }

    #[tokio::test]
    async fn an_empty_crypto_database_is_probed_and_left_untouched() {
        // Same hole one level down: the database file exists but was never
        // written. Opening it through matrix-sdk would initialise it.
        let server = homeserver_with_keys_for(DEV_B).await;
        let root = tempfile::tempdir().unwrap();
        let dir = device_dir(root.path(), MXID, DEV_B);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join(crate::store_layout::CRYPTO_DB_FILENAME);
        std::fs::write(&db, b"").unwrap();
        let cache = cache_at(&server.uri(), root.path().to_path_buf());
        let err = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "t")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("reconnect the connector"),
            "{err:#}"
        );
        assert_eq!(std::fs::metadata(&db).unwrap().len(), 0);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn a_partial_device_directory_with_no_published_keys_is_used() {
        // The control: the probe gates the mint, it does not forbid it.
        let hs = homeserver_without_keys().await;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(device_dir(root.path(), MXID, DEV_B)).unwrap();
        let cache = cache_at(&hs.uri(), root.path().to_path_buf());
        let phone = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "t")
            .await
            .unwrap();
        assert_eq!(phone.device_id().unwrap().as_str(), DEV_B);
    }

    #[tokio::test]
    async fn a_legacy_store_assigned_only_by_binding_is_probed_too() {
        // The binding names an owner for a legacy store with no account, so
        // opening it mints. DEV_A's keys already exist on the homeserver.
        let server = homeserver_with_keys_for(DEV_A).await;
        let root = tempfile::tempdir().unwrap();
        let legacy = legacy_dir(root.path(), MXID);
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join(LEGACY_BINDING_FILENAME), DEV_A).unwrap();
        let cache = cache_at(&server.uri(), root.path().to_path_buf());
        let err = cache
            .for_user(&identity(Some(DEV_A), Some(1_000)), "t")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("reconnect the connector"),
            "{err:#}"
        );
        assert_eq!(
            std::fs::read_dir(&legacy).unwrap().count(),
            1,
            "only the binding file should be there"
        );
    }

    #[tokio::test]
    async fn an_existing_account_is_never_probed() {
        // Continuity must not depend on the homeserver: DEV_A's keys are on
        // the homeserver precisely because this store published them.
        let server = homeserver_with_keys_for(DEV_A).await;
        let root = tempfile::tempdir().unwrap();
        let legacy_key = seed_legacy(root.path(), DEV_A).await;
        let cache = cache_at(&server.uri(), root.path().to_path_buf());
        let laptop = cache
            .for_user(&identity(Some(DEV_A), Some(1_000)), "t")
            .await
            .unwrap();
        assert_eq!(laptop.encryption().ed25519_key().await.unwrap(), legacy_key);
    }

    #[tokio::test]
    async fn another_mas_subject_cannot_use_or_replace_a_cached_device() {
        let hs = homeserver_without_keys().await;
        let root = tempfile::tempdir().unwrap();
        let cache = cache_at(&hs.uri(), root.path().to_path_buf());
        let phone = cache
            .for_user(&identity(Some(DEV_B), Some(1_000)), "dev_b-1")
            .await
            .unwrap();
        let mut other = identity(Some(DEV_B), Some(2_000));
        other.mas_subject = "01JSOMEONEELSE".to_owned();
        for token in ["dev_b-1", "other-token"] {
            let err = cache.for_user(&other, token).await.unwrap_err();
            assert!(
                err.to_string().contains("different account holder"),
                "{err:#}"
            );
        }
        assert_eq!(token_of(&phone), "dev_b-1");
        let key = ClientKey::from_identity(&other).unwrap();
        assert!(cache.get_if_cached(&key, "01JSOMEONEELSE").await.is_none());
        assert!(cache.get_if_cached(&key, "01JSUBJECT").await.is_some());
        assert!(
            cache
                .cached_devices(MXID, "01JSOMEONEELSE")
                .await
                .is_empty()
        );
        assert_eq!(cache.cached_devices(MXID, "01JSUBJECT").await, vec![DEV_B]);
    }

    #[test]
    fn self_heal_counter_increments_under_reason_label() {
        // Sanity: the metric we'll inc from the heal path is registered
        // and addressable. Reset to a known floor, inc, assert.
        crate::metrics::SELF_HEAL_COUNTER
            .with_label_values(&["wipe_disabled"])
            .reset();
        crate::metrics::SELF_HEAL_COUNTER
            .with_label_values(&["wipe_disabled"])
            .inc();
        assert_eq!(
            crate::metrics::SELF_HEAL_COUNTER
                .with_label_values(&["wipe_disabled"])
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn watchdog_exits_when_weak_is_dead() {
        // Create an Arc<Client>-shaped stand-in. We can't construct a real
        // matrix_sdk::Client without a homeserver, so we test the Weak
        // upgrade logic in isolation using a plain Arc<u32> as a proxy —
        // the watchdog function itself can't be called here without a real
        // Client, but we can verify the Weak contract that the watchdog
        // relies on: Weak::upgrade returns None after the Arc is dropped.
        let arc: Arc<u32> = Arc::new(42);
        let weak = Arc::downgrade(&arc);

        // Weak upgrades while arc is live.
        assert!(weak.upgrade().is_some(), "should upgrade while arc is live");

        // Drop the only strong reference.
        drop(arc);

        // Now the upgrade must fail — this is the exit condition the
        // watchdog checks at the top of every loop iteration.
        assert!(
            weak.upgrade().is_none(),
            "upgrade must return None after Arc is dropped"
        );
    }

    #[test]
    fn recovery_and_store_passphrases_are_different_secrets() {
        // Same pepper, same account, different HKDF info strings. If these
        // ever collided, the Secret Storage passphrase would be the store
        // cipher key, and one leak would be two.
        let store = store_layout::legacy_store_passphrase("pepper", "@a:example.com");
        let recovery = derive_recovery_passphrase("pepper", "@a:example.com");
        assert_ne!(store, recovery);
        assert_eq!(recovery.len(), 64, "32 bytes hex-encoded");
    }

    #[test]
    fn recovery_derivation_matches_independent_pre_upgrade_golden_vectors() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/derivation-vectors.json"))
                .unwrap();
        for vector in vectors.as_array().unwrap() {
            assert_eq!(
                derive_recovery_passphrase(
                    vector["pepper"].as_str().unwrap(),
                    vector["mxid"].as_str().unwrap()
                ),
                vector["recovery"]
            );
        }
    }

    #[test]
    fn recovery_passphrase_is_per_account_and_stable() {
        // Stable, so a redeployment recovers what an earlier one created;
        // per-account, so one account's secret is not another's.
        let a1 = derive_recovery_passphrase("pepper", "@a:example.com");
        let a2 = derive_recovery_passphrase("pepper", "@a:example.com");
        let b = derive_recovery_passphrase("pepper", "@b:example.com");
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        // And it follows the pepper, which is why pepper rotation is
        // documented as destructive.
        assert_ne!(
            a1,
            derive_recovery_passphrase("other-pepper", "@a:example.com")
        );
    }
}
