//! Which on-disk matrix-sdk store a `(MXID, device id)` pair may open.
//!
//! ## Why this exists
//!
//! A matrix-sdk crypto store holds **one** Olm account: one ed25519/curve25519
//! identity for one `(user, device)` pair. Two device-bound grants for one
//! account (for example `AGENTA-MCP01` and `AGENTB-MCP01`) therefore need two
//! stores.
//!
//! This module decides, **before any SDK state is touched**, which store a
//! device may open, and refuses whenever that cannot be established.
//!
//! ## Layout
//!
//! ```text
//! {store_root}/
//!   {sha256(mxid)[..32]}/                     legacy per-MXID store (pre-device-scoping)
//!     matrix-sdk-crypto.sqlite3
//!     matrix-mcp-device-binding               optional, written by an operator only
//!   devices/
//!     {sha256(mxid \n device)[..32]}/         one store per (MXID, device)
//!       matrix-sdk-crypto.sqlite3
//! ```
//!
//! The legacy directory is never created, moved, renamed or deleted by this
//! code. It is opened only for the device its own Olm account names.
//!
//! ## Store ciphers
//!
//! The legacy store keeps its original per-MXID key
//! (`HKDF(salt = mxid, ikm = pepper, info = "matrix-mcp-store-cipher v1")`),
//! because changing it would make the store unreadable. Per-device stores use
//! a key that also binds the device id, so one device's store cannot be
//! decrypted with another device's derivation.
//!
//! ## Resolution
//!
//! See [`resolve_store`]. In short: the legacy store belongs to the device
//! recorded **inside** it (read by decrypting its account, never inferred from
//! `.device-id` or from which grant happened to arrive first); an operator
//! binding file may name the owner only when the store holds no account, and
//! must agree with it when it does. Anything ambiguous, contradictory or
//! unreadable is refused, and an I/O error is returned as an I/O error, never
//! treated as "absent".

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hkdf::Hkdf;
use matrix_sdk_crypto::store::CryptoStore;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// matrix-sdk-sqlite's crypto database file name inside a store directory.
pub const CRYPTO_DB_FILENAME: &str = "matrix-sdk-crypto.sqlite3";

/// Operator-written file naming the device a legacy store belongs to.
///
/// Consulted only as a statement of intent. It is **never** written by this
/// server. When the store holds an Olm account the file must agree with it,
/// or every device on that MXID is refused; when the store holds no account it
/// is the only thing that can assign the store to a device.
pub const LEGACY_BINDING_FILENAME: &str = "matrix-mcp-device-binding";

/// Subdirectory of the store root holding per-device stores.
pub const DEVICES_DIRNAME: &str = "devices";

/// File in a store directory naming the MAS subject (`sub`) the store belongs
/// to. See [`check_subject`].
///
/// The server writes it only when it is about to mint a **new** Olm account in
/// the store, so the subject that minted the keys is the one recorded. For a
/// store that already holds an account and has no record (every store written
/// before this file existed), only an operator can write it.
pub const SUBJECT_FILENAME: &str = "matrix-mcp-subject";

/// Longest MAS subject accepted in a subject record.
const MAX_SUBJECT_LEN: usize = 255;

/// How long a build waits for another holder of an account's lock (another
/// process on the same volume, or another device of the account in this one)
/// before refusing with a retryable error. **Chosen, not measured**: it has to
/// cover a schema migration and the mint probe's 15 s HTTP timeout.
pub const ACCOUNT_LOCK_CEILING: Duration = Duration::from_secs(30);
const ACCOUNT_LOCK_POLL: Duration = Duration::from_millis(50);

/// Longest device id accepted. Matrix does not bound it; we do, because it
/// ends up in log lines, channel routing keys and error pages.
const MAX_DEVICE_ID_LEN: usize = 255;

/// Whether `s` is acceptable as a device id for store routing.
///
/// MSC2967 puts the device id inside an OAuth scope token, so it is restricted
/// to RFC 3986 unreserved characters. We accept exactly that set, which also
/// guarantees it contains no whitespace (see
/// [`crate::matrix_client::ClientKey::route`]).
#[must_use]
pub fn valid_device_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_DEVICE_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// SHA-256 the mxid, hex-encode, take the first 32 chars. Stable and
/// filesystem-safe. This is the legacy directory name and must not change.
#[must_use]
pub fn mxid_dir_name(mxid: &str) -> String {
    let mut h = Sha256::new();
    h.update(mxid.as_bytes());
    let digest = h.finalize();
    hex::encode(&digest[..16]) // 16 bytes = 32 hex chars
}

/// Directory name for one `(mxid, device)` store.
///
/// A newline separates the two because neither a user id nor a valid device
/// id can contain one, so no two distinct pairs hash the same input.
#[must_use]
pub fn device_dir_name(mxid: &str, device_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"matrix-mcp device store v1\n");
    h.update(mxid.as_bytes());
    h.update(b"\n");
    h.update(device_id.as_bytes());
    hex::encode(&h.finalize()[..16])
}

#[must_use]
pub fn legacy_dir(root: &Path, mxid: &str) -> PathBuf {
    root.join(mxid_dir_name(mxid))
}

#[must_use]
pub fn device_dir(root: &Path, mxid: &str, device_id: &str) -> PathBuf {
    root.join(DEVICES_DIRNAME)
        .join(device_dir_name(mxid, device_id))
}

/// The legacy per-MXID store passphrase. **Unchanged from before device
/// scoping** — changing it would make every existing store unreadable.
///
/// We hex-encode the 32-byte output before handing it to matrix-sdk because
/// the SDK's `passphrase` takes `&str`.
#[must_use]
pub fn legacy_store_passphrase(pepper: &str, mxid: &str) -> String {
    let hkdf = Hkdf::<Sha256>::new(Some(mxid.as_bytes()), pepper.as_bytes());
    let mut okm = [0u8; 32];
    // HKDF-SHA256 OKM length up to 8160 bytes is infallible; 32 always
    // succeeds. The only error is OOM-shaped.
    #[allow(clippy::expect_used)]
    hkdf.expand(b"matrix-mcp-store-cipher v1", &mut okm)
        .expect("HKDF expand 32 bytes always succeeds");
    hex::encode(okm)
}

/// The passphrase for a per-device store: the legacy derivation with the
/// device id bound into `info`, so two devices of one account never share a
/// store key.
#[must_use]
pub fn device_store_passphrase(pepper: &str, mxid: &str, device_id: &str) -> String {
    let hkdf = Hkdf::<Sha256>::new(Some(mxid.as_bytes()), pepper.as_bytes());
    let mut info = b"matrix-mcp-store-cipher v2 device\n".to_vec();
    info.extend_from_slice(device_id.as_bytes());
    let mut okm = [0u8; 32];
    #[allow(clippy::expect_used)]
    hkdf.expand(&info, &mut okm)
        .expect("HKDF expand 32 bytes always succeeds");
    hex::encode(okm)
}

/// Where a device's store is, whether it exists yet, and whether it already
/// holds this device's Olm account.
///
/// `has_account: false` matters as much as `Fresh`: matrix-sdk mints a new
/// account in any store that holds none, so a directory left by a partial
/// build, or a legacy store assigned by binding, is a mint just like a new
/// directory. See [`StoreChoice::mints_account`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreChoice {
    /// The legacy per-MXID store, verified to belong to this device (by its
    /// account, or by operator binding when it holds none).
    Legacy {
        dir: PathBuf,
        passphrase: String,
        has_account: bool,
    },
    /// This device's own store directory, already on disk.
    Device {
        dir: PathBuf,
        passphrase: String,
        has_account: bool,
    },
    /// No store exists for this device.
    Fresh { dir: PathBuf, passphrase: String },
}

impl StoreChoice {
    #[must_use]
    pub fn dir(&self) -> &Path {
        match self {
            Self::Legacy { dir, .. } | Self::Device { dir, .. } | Self::Fresh { dir, .. } => dir,
        }
    }

    /// Whether opening this store will make matrix-sdk mint a **new** Olm
    /// account. The caller must establish that the homeserver holds no keys
    /// for the device before letting that happen.
    #[must_use]
    pub const fn mints_account(&self) -> bool {
        match self {
            Self::Legacy { has_account, .. } | Self::Device { has_account, .. } => !*has_account,
            Self::Fresh { .. } => true,
        }
    }

    #[must_use]
    pub fn passphrase(&self) -> &str {
        match self {
            Self::Legacy { passphrase, .. }
            | Self::Device { passphrase, .. }
            | Self::Fresh { passphrase, .. } => passphrase,
        }
    }

    /// Short label for logs and metrics.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Legacy { .. } => "legacy",
            Self::Device { .. } => "device",
            Self::Fresh { .. } => "fresh",
        }
    }
}

/// Why a device was refused a store. Every variant is a refusal: nothing was
/// created, opened for writing by a client, or removed.
#[derive(Debug, Error)]
pub enum StoreRefusal {
    #[error("invalid device id {0:?}; refusing to route it to a store")]
    InvalidDeviceId(String),
    #[error("I/O error on {path}: {source}; refusing to guess whether a store exists")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("could not read the Olm account in {path}: {detail}; refusing to open it")]
    Unreadable { path: PathBuf, detail: String },
    #[error(
        "the legacy store for {mxid} holds an Olm account for a different user ({stored_user}); \
         refusing every device on this account"
    )]
    LegacyWrongUser { mxid: String, stored_user: String },
    #[error(
        "the legacy store for {mxid} holds device {stored} but {LEGACY_BINDING_FILENAME} names \
         {bound}; refusing every device on this account until an operator resolves it"
    )]
    LegacyBindingContradicts {
        mxid: String,
        stored: String,
        bound: String,
    },
    #[error(
        "the legacy store for {mxid} holds no Olm account and has no {LEGACY_BINDING_FILENAME}; \
         which device it belongs to cannot be established, so every device on this account is \
         refused until an operator writes the binding"
    )]
    LegacyUnbound { mxid: String },
    #[error("{path} is not a valid device binding: {detail}")]
    BadBinding { path: PathBuf, detail: String },
    #[error(
        "both the legacy store and a per-device store claim device {device} of {mxid}; refusing \
         to pick one"
    )]
    BothClaim { mxid: String, device: String },
    #[error(
        "the stores for {mxid} are being opened by another process or request (lock {path} \
         still held after {waited:?}); refusing for now, retry shortly"
    )]
    Busy {
        path: PathBuf,
        mxid: String,
        waited: Duration,
    },
    #[error(
        "the store at {path} belongs to a different MAS account than the one presenting this \
         token; refusing"
    )]
    SubjectMismatch { path: PathBuf },
    #[error(
        "the store at {path} holds an Olm account but no record of which MAS account it \
         belongs to; refusing every token for it until an operator writes the owner's MAS \
         subject to {path}/{SUBJECT_FILENAME} (see docs/multi-device.md)"
    )]
    SubjectUnrecorded { path: PathBuf },
    #[error(
        "the store at {path} belongs to device {stored_user}/{stored_device}, not \
         {mxid}/{device}; refusing to open it"
    )]
    DeviceStoreMismatch {
        path: PathBuf,
        mxid: String,
        device: String,
        stored_user: String,
        stored_device: String,
    },
}

/// `try_exists`, with an error reported as an error rather than as absence.
///
/// `Path::exists` returns `false` on a permission or I/O failure, and "absent"
/// is exactly the answer that would lead to minting a new keypair.
fn present(path: &Path) -> Result<bool, StoreRefusal> {
    path.try_exists().map_err(|source| StoreRefusal::Io {
        path: path.to_owned(),
        source,
    })
}

/// First 16 bytes of every `SQLite` 3 database file.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Classify a crypto database file from its header alone, without opening it.
///
/// `Ok(false)`: empty, so it holds no account, and opening it through
/// matrix-sdk would *create* a schema and a store cipher in it; we do not.
/// `Ok(true)`: an `SQLite` database worth opening. Anything else is refused
/// rather than handed to the SDK.
fn crypto_db_initialised(db: &Path) -> Result<bool, StoreRefusal> {
    use std::io::Read as _;
    let io_err = |source| StoreRefusal::Io {
        path: db.to_owned(),
        source,
    };
    let mut file = std::fs::File::open(db).map_err(io_err)?;
    let mut header = [0u8; 16];
    let mut read = 0;
    while read < header.len() {
        match file.read(&mut header[read..]).map_err(io_err)? {
            0 => break,
            n => read += n,
        }
    }
    match read {
        0 => Ok(false),
        16 if &header == SQLITE_MAGIC => Ok(true),
        _ => Err(StoreRefusal::Unreadable {
            path: db.to_owned(),
            detail: "not an SQLite database".to_owned(),
        }),
    }
}

/// An exclusive lock on every store of one MXID, held while any of them is
/// opened through matrix-sdk and across the mint probe and the mint.
///
/// **Why it exists.** Opening a store written by an older matrix-sdk migrates
/// its schema, and the migration is not safe to run twice at once: two opens
/// of a 0.17 crypto database under 0.19 both start the same step, and the
/// loser fails with `duplicate column name: info`. Every device of an account
/// reads the legacy store's owner ([`resolve_store`]), so the first requests
/// after an upgrade race it. So do two processes on one volume, such as an old
/// and a new pod overlapping in a rollout. A new account is the same: the
/// `/keys/query` probe that says "the homeserver has no keys for this device"
/// is only true until someone mints, so the probe and the mint are one critical
/// section.
///
/// **Why an OS advisory lock.** `flock(2)` on `{root}/{sha256(mxid)[..32]}.lock`
/// excludes other processes as well as other requests in this one, since each
/// acquisition opens its own file description. The kernel releases it when the
/// holder exits or crashes, so a stale lock cannot brick a store; the lock
/// file's presence means nothing. A holder that is alive but stuck makes
/// others wait [`ACCOUNT_LOCK_CEILING`] and refuse with a retryable
/// [`StoreRefusal::Busy`], never proceed.
///
/// **Limits.** It coordinates builds of this version and later only: a 0.17
/// image does not take it, so the first upgrade must not overlap an old pod
/// (`docs/multi-device.md`). `flock` is only as good as the filesystem's
/// support; a local or block-backed PVC honours it, some network filesystems
/// do not. It is held for the open, not for a client's lifetime, so it does not
/// by itself stop two processes serving one device at once. That is the
/// non-overlap precondition again.
///
/// Per account, not per device, because a device's resolution opens the
/// legacy store it may not own and the per-device directory name does not
/// reveal the account. Builds are rare (one per token change), so the
/// serialisation costs little.
#[derive(Debug)]
pub struct AccountLock {
    // Closing the file releases the lock.
    _file: std::fs::File,
}

/// The lock file for `mxid`'s stores: a sibling of the legacy directory.
#[must_use]
pub fn account_lock_path(root: &Path, mxid: &str) -> PathBuf {
    root.join(format!("{}.lock", mxid_dir_name(mxid)))
}

/// Take [`AccountLock`] for `mxid`, waiting up to [`ACCOUNT_LOCK_CEILING`].
pub async fn lock_account(root: &Path, mxid: &str) -> Result<AccountLock, StoreRefusal> {
    lock_account_within(root, mxid, ACCOUNT_LOCK_CEILING).await
}

/// [`lock_account`] with an explicit ceiling.
pub async fn lock_account_within(
    root: &Path,
    mxid: &str,
    ceiling: Duration,
) -> Result<AccountLock, StoreRefusal> {
    let path = account_lock_path(root, mxid);
    let io_err = |source| StoreRefusal::Io {
        path: path.clone(),
        source,
    };
    std::fs::create_dir_all(root).map_err(io_err)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(io_err)?;
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(AccountLock { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) if started.elapsed() < ceiling => {
                tokio::time::sleep(ACCOUNT_LOCK_POLL).await;
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(StoreRefusal::Busy {
                    path,
                    mxid: mxid.to_owned(),
                    waited: started.elapsed(),
                });
            }
            Err(std::fs::TryLockError::Error(source)) => return Err(io_err(source)),
        }
    }
}

/// The `(user, device)` whose Olm account a store directory holds, or `None`
/// if it holds no crypto database, an empty one, or no account.
///
/// Opens the store with the SDK's own open path so decryption and unpickling
/// are exactly what a client would do. **That path is read-write, not
/// read-only.** On an existing database it may create `-wal`/`-shm` files, runs
/// a WAL checkpoint, and applies a schema migration if the database predates
/// this matrix-sdk version, which on matrix-sdk 0.19 is every store the 0.17
/// build wrote (crypto schema 17 -> 19). It never writes an account, keys or
/// sessions. It is never pointed at a missing or empty file (the SDK would
/// initialise one), and a file that is not `SQLite` is refused unopened.
///
/// Because of the migration, the caller must hold the account's
/// [`AccountLock`]; the parameter is the proof.
pub async fn stored_account(
    dir: &Path,
    passphrase: &str,
    _held: &AccountLock,
) -> Result<Option<(String, String)>, StoreRefusal> {
    let db = dir.join(CRYPTO_DB_FILENAME);
    if !present(&db)? || !crypto_db_initialised(&db)? {
        return Ok(None);
    }
    let unreadable = |detail: String| StoreRefusal::Unreadable {
        path: dir.to_owned(),
        detail,
    };
    let store = matrix_sdk::SqliteCryptoStore::open(dir, Some(passphrase))
        .await
        .map_err(|e| unreadable(e.to_string()))?;
    let account = store
        .load_account()
        .await
        .map_err(|e| unreadable(e.to_string()))?;
    Ok(account.map(|a| (a.user_id().to_string(), a.device_id().to_string())))
}

/// The operator's binding for a legacy store, if one has been written.
pub fn legacy_binding(legacy: &Path) -> Result<Option<String>, StoreRefusal> {
    let path = legacy.join(LEGACY_BINDING_FILENAME);
    match std::fs::read_to_string(&path) {
        Ok(raw) => {
            let id = raw.trim();
            if valid_device_id(id) {
                Ok(Some(id.to_owned()))
            } else {
                Err(StoreRefusal::BadBinding {
                    path,
                    detail: format!("{} bytes, not a device id", raw.len()),
                })
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(StoreRefusal::Io { path, source }),
    }
}

/// Who owns a legacy store, and on what evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyOwner {
    pub device: String,
    /// True when the owner was read from the Olm account in the store; false
    /// when only an operator binding names it and the store holds no account.
    pub has_account: bool,
}

/// Which device the legacy store for `mxid` belongs to, or `None` if there is
/// no legacy store.
///
/// The account inside the store is authoritative. The binding file is only
/// consulted to name an owner for a store that holds no account, and to be
/// cross-checked against one that does. The caller holds `mxid`'s
/// [`AccountLock`].
pub async fn legacy_owner(
    root: &Path,
    pepper: &str,
    mxid: &str,
    held: &AccountLock,
) -> Result<Option<LegacyOwner>, StoreRefusal> {
    let legacy = legacy_dir(root, mxid);
    if !present(&legacy)? {
        return Ok(None);
    }
    let stored = stored_account(&legacy, &legacy_store_passphrase(pepper, mxid), held).await?;
    let binding = legacy_binding(&legacy)?;
    match (stored, binding) {
        (Some((user, _)), _) if user != mxid => Err(StoreRefusal::LegacyWrongUser {
            mxid: mxid.to_owned(),
            stored_user: user,
        }),
        (Some((_, stored)), Some(bound)) if stored != bound => {
            Err(StoreRefusal::LegacyBindingContradicts {
                mxid: mxid.to_owned(),
                stored,
                bound,
            })
        }
        (Some((_, stored)), _) => Ok(Some(LegacyOwner {
            device: stored,
            has_account: true,
        })),
        (None, Some(bound)) => Ok(Some(LegacyOwner {
            device: bound,
            has_account: false,
        })),
        (None, None) => Err(StoreRefusal::LegacyUnbound {
            mxid: mxid.to_owned(),
        }),
    }
}

/// Decide which store `device_id` of `mxid` may open, taking and releasing
/// the account's [`AccountLock`] around it. See [`resolve_store_held`]; the
/// server uses that, because it keeps the lock through the build.
#[cfg(test)]
pub async fn resolve_store(
    root: &Path,
    pepper: &str,
    mxid: &str,
    device_id: &str,
) -> Result<StoreChoice, StoreRefusal> {
    if !valid_device_id(device_id) {
        return Err(StoreRefusal::InvalidDeviceId(device_id.to_owned()));
    }
    let held = lock_account(root, mxid).await?;
    resolve_store_held(root, pepper, mxid, device_id, &held).await
}

/// Decide which store `device_id` of `mxid` may open, under a lock the caller
/// already holds (and keeps through the build, when building).
///
/// Creates, moves and removes nothing apart from the account's lock file, but
/// is **not** strictly read-only: it opens existing crypto databases through
/// matrix-sdk (see [`stored_account`]). A [`StoreChoice::Fresh`] answer names a
/// directory that does not exist yet. Whenever [`StoreChoice::mints_account`]
/// is true, deciding whether a new Olm account may be minted is the caller's
/// job. So is [`check_subject`].
pub async fn resolve_store_held(
    root: &Path,
    pepper: &str,
    mxid: &str,
    device_id: &str,
    held: &AccountLock,
) -> Result<StoreChoice, StoreRefusal> {
    if !valid_device_id(device_id) {
        return Err(StoreRefusal::InvalidDeviceId(device_id.to_owned()));
    }
    // Resolved first and for every device, not only the one that might own
    // it: an ambiguous legacy store could belong to *this* device, and
    // handing this device a fresh store instead would mint a second keypair
    // for it.
    let owner = legacy_owner(root, pepper, mxid, held).await?;

    let dir = device_dir(root, mxid, device_id);
    let passphrase = device_store_passphrase(pepper, mxid, device_id);
    let own_store = present(&dir)?;

    if let Some(owner) = owner.filter(|o| o.device == device_id) {
        if own_store {
            return Err(StoreRefusal::BothClaim {
                mxid: mxid.to_owned(),
                device: device_id.to_owned(),
            });
        }
        return Ok(StoreChoice::Legacy {
            dir: legacy_dir(root, mxid),
            passphrase: legacy_store_passphrase(pepper, mxid),
            has_account: owner.has_account,
        });
    }

    if own_store {
        // The directory name already binds the device, so a mismatch here
        // means something was copied into place by hand. Refuse rather than
        // let matrix-sdk discover it after the client is half built.
        let stored = stored_account(&dir, &passphrase, held).await?;
        if let Some((stored_user, stored_device)) = &stored
            && (stored_user != mxid || stored_device != device_id)
        {
            return Err(StoreRefusal::DeviceStoreMismatch {
                path: dir,
                mxid: mxid.to_owned(),
                device: device_id.to_owned(),
                stored_user: stored_user.clone(),
                stored_device: stored_device.clone(),
            });
        }
        // A directory without an account (a build that died before
        // `restore_session`, or a crypto database that was never written) is
        // not continuity: the SDK would mint here. Say so, so the caller
        // probes exactly as for a fresh store.
        return Ok(StoreChoice::Device {
            dir,
            passphrase,
            has_account: stored.is_some(),
        });
    }

    Ok(StoreChoice::Fresh { dir, passphrase })
}

/// Whether `s` is acceptable as a recorded MAS subject: printable ASCII
/// without whitespace. MAS subjects are ULIDs; the check is looser so it does
/// not encode that, and strict enough that a stray byte is refused, not read.
#[must_use]
pub fn valid_subject(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SUBJECT_LEN && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The MAS subject recorded for the store `choice` names, if any.
pub fn subject_record(choice: &StoreChoice) -> Result<Option<String>, StoreRefusal> {
    let path = choice.dir().join(SUBJECT_FILENAME);
    match std::fs::read_to_string(&path) {
        Ok(raw) => {
            let subject = raw.trim();
            if valid_subject(subject) {
                Ok(Some(subject.to_owned()))
            } else {
                Err(StoreRefusal::BadBinding {
                    path,
                    detail: format!("{} bytes, not a MAS subject", raw.len()),
                })
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(StoreRefusal::Io { path, source }),
    }
}

/// What [`check_subject`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectCheck {
    /// The store is recorded as `subject`'s.
    Recorded,
    /// Nothing recorded, and the store holds no account: the caller records
    /// `subject` ([`record_subject`]) before minting one.
    ToRecord,
}

/// Whether the MAS account `subject` may open the store `choice` names.
///
/// **This is what survives a restart.** The client cache also remembers which
/// subject built a client, but only in memory; after a restart the cache is
/// empty, and without a durable record the first subject to present a token
/// for an `(MXID, device)` would be handed its store, history and keys.
///
/// - Recorded and equal: allowed. Every token of that subject, older or newer,
///   is accepted; a refresh changes the token, not the subject.
/// - Recorded and different: [`StoreRefusal::SubjectMismatch`].
/// - Not recorded, store holds an account (every store written before this
///   record existed): [`StoreRefusal::SubjectUnrecorded`]. The server cannot
///   tell the owner from anyone else here, so an operator writes the record.
/// - Not recorded, no account yet: [`SubjectCheck::ToRecord`]. The subject
///   about to mint the keys is by construction the owner.
///
/// Called with the account's [`AccountLock`] held, so a concurrent build
/// cannot record a different subject between this check and the mint.
pub fn check_subject(choice: &StoreChoice, subject: &str) -> Result<SubjectCheck, StoreRefusal> {
    let path = choice.dir().to_owned();
    match subject_record(choice)? {
        Some(recorded) if recorded == subject => Ok(SubjectCheck::Recorded),
        Some(_) => Err(StoreRefusal::SubjectMismatch { path }),
        None if choice.mints_account() => Ok(SubjectCheck::ToRecord),
        None => Err(StoreRefusal::SubjectUnrecorded { path }),
    }
}

/// Record `subject` as the owner of the store at `dir`, before an account is
/// minted in it. Written to a temporary file and renamed, so a crash leaves
/// either no record or a whole one. Never overwrites an existing record.
pub fn record_subject(dir: &Path, subject: &str) -> Result<(), StoreRefusal> {
    use std::io::Write as _;
    let path = dir.join(SUBJECT_FILENAME);
    let io_err = |source| StoreRefusal::Io {
        path: path.clone(),
        source,
    };
    if !valid_subject(subject) {
        return Err(StoreRefusal::BadBinding {
            path,
            detail: format!("{} bytes, not a MAS subject", subject.len()),
        });
    }
    if present(&path)? {
        return Err(StoreRefusal::BadBinding {
            path,
            detail: "already recorded; not overwriting".to_owned(),
        });
    }
    std::fs::create_dir_all(dir).map_err(io_err)?;
    let tmp = dir.join(format!("{SUBJECT_FILENAME}.tmp"));
    let mut file = std::fs::File::create(&tmp).map_err(io_err)?;
    file.write_all(format!("{subject}\n").as_bytes())
        .map_err(io_err)?;
    file.sync_all().map_err(io_err)?;
    std::fs::rename(&tmp, &path).map_err(io_err)?;
    Ok(())
}

/// `matrix-mcp inspect-store <mxid> [--subject <sub>] [device ...]`: print
/// which device owns the legacy store and what each named device would be
/// given, then exit. **Exits non-zero if anything was refused**, so a scripted
/// preflight cannot read a refusal as success.
///
/// For an operator checking a volume before rollout, ideally on a copy of a
/// snapshot. Reads `MATRIX_MCP_STORE_DIR` and `MATRIX_MCP_STORE_PEPPER` only,
/// and prints neither the pepper nor any key. Creates the account's lock file
/// and nothing else; opening an existing crypto database does run matrix-sdk's
/// own read-write open path (`-wal`/`-shm` files, a WAL checkpoint, and a
/// schema migration if the database predates this matrix-sdk version: on 0.19,
/// any store the 0.17 build wrote). Run it on a copy, and a fresh one each
/// time. The output says so, because an operator reads that rather than this
/// comment. It takes the account's [`AccountLock`], so it neither races a
/// running server's migration nor misreads a store mid-mint.
///
/// A store holding an account with no subject record is reported as refused,
/// because the server will refuse it. With `--subject`, each device's store is
/// also checked against that MAS subject. The subject is never printed.
pub async fn inspect_cli(args: &[String]) -> anyhow::Result<()> {
    const USAGE: &str = "usage: matrix-mcp inspect-store <mxid> [--subject <sub>] [device ...]";
    let Some((mxid, rest)) = args.split_first() else {
        anyhow::bail!(USAGE);
    };
    let mut subject = None;
    let mut devices = Vec::new();
    let mut rest = rest.iter();
    while let Some(arg) = rest.next() {
        if arg == "--subject" {
            subject = Some(rest.next().ok_or_else(|| anyhow::anyhow!(USAGE))?.as_str());
        } else {
            devices.push(arg.as_str());
        }
    }
    let root = PathBuf::from(
        std::env::var("MATRIX_MCP_STORE_DIR")
            .map_err(|_| anyhow::anyhow!("MATRIX_MCP_STORE_DIR is not set"))?,
    );
    let pepper = std::env::var("MATRIX_MCP_STORE_PEPPER")
        .map_err(|_| anyhow::anyhow!("MATRIX_MCP_STORE_PEPPER is not set"))?;
    let refusals = inspect(&root, &pepper, mxid, subject, &devices).await?;
    if refusals > 0 {
        anyhow::bail!("{refusals} refusal(s); see the REFUSED lines above");
    }
    Ok(())
}

/// The body of [`inspect_cli`]: prints its report and returns how many lines
/// were refusals. `Err` only for a failure to inspect at all (such as a lock
/// that stayed held).
async fn inspect(
    root: &Path,
    pepper: &str,
    mxid: &str,
    subject: Option<&str>,
    devices: &[&str],
) -> anyhow::Result<usize> {
    println!("store root:   {}", root.display());
    println!(
        "note:         opening a crypto database migrates its schema in place if an older \
         matrix-sdk wrote it; run this on a copy"
    );
    println!("legacy dir:   {}", legacy_dir(root, mxid).display());
    let held = lock_account(root, mxid).await?;
    let mut refusals = 0;
    match legacy_owner(root, pepper, mxid, &held).await {
        Ok(Some(owner)) if owner.has_account => println!("legacy owner: {}", owner.device),
        Ok(Some(owner)) => println!(
            "legacy owner: {} (by binding only; the store holds no Olm account)",
            owner.device
        ),
        Ok(None) => println!("legacy owner: (no legacy store)"),
        Err(e) => {
            refusals += 1;
            println!("legacy owner: REFUSED: {e}");
        }
    }
    for device in devices {
        let verdict = match resolve_store_held(root, pepper, mxid, device, &held).await {
            Ok(choice) => inspect_subject(&choice, subject).map(|note| (choice, note)),
            Err(e) => Err(e),
        };
        match verdict {
            Ok((choice, note)) => println!(
                "{device}: {} {}{}{note}",
                choice.kind(),
                choice.dir().display(),
                if choice.mints_account() {
                    " (no account yet: the server asks the homeserver before minting one)"
                } else {
                    ""
                }
            ),
            Err(e) => {
                refusals += 1;
                println!("{device}: REFUSED: {e}");
            }
        }
    }
    Ok(refusals)
}

/// The subject part of an inspection line, or the refusal the server would give.
fn inspect_subject(
    choice: &StoreChoice,
    subject: Option<&str>,
) -> Result<&'static str, StoreRefusal> {
    if let Some(subject) = subject {
        return check_subject(choice, subject).map(|c| match c {
            SubjectCheck::Recorded => " [subject: recorded, matches]",
            SubjectCheck::ToRecord => " [subject: recorded at first mint]",
        });
    }
    match subject_record(choice)? {
        Some(_) => Ok(" [subject: recorded]"),
        None if choice.mints_account() => Ok(" [subject: recorded at first mint]"),
        None => Err(StoreRefusal::SubjectUnrecorded {
            path: choice.dir().to_owned(),
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub mod tests {
    use super::*;
    use matrix_sdk::authentication::SessionTokens;
    use matrix_sdk::authentication::matrix::MatrixSession;
    use matrix_sdk::store::RoomLoadSettings;
    use matrix_sdk::{Client, SessionMeta};

    pub const PEPPER: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    /// Fixture-bound: the encrypted stores under
    /// `tests/fixtures/sdk-0.17-store` were written for this ID.
    pub const MXID: &str = "@julian:example.org";

    /// Put a real Olm account for `(user, device)` into `dir`, the way a
    /// client does on first `restore_session`, and return its ed25519 key.
    pub async fn seed_account(dir: &Path, passphrase: &str, user: &str, device: &str) -> String {
        std::fs::create_dir_all(dir).unwrap();
        let client = Client::builder()
            .homeserver_url("http://127.0.0.1:9")
            .sqlite_store(dir, Some(passphrase))
            .build()
            .await
            .unwrap();
        client
            .matrix_auth()
            .restore_session(
                MatrixSession {
                    meta: SessionMeta {
                        user_id: matrix_sdk::ruma::UserId::parse(user).unwrap(),
                        device_id: device.into(),
                    },
                    tokens: SessionTokens {
                        access_token: "seed".to_owned(),
                        refresh_token: None,
                    },
                },
                RoomLoadSettings::default(),
            )
            .await
            .unwrap();
        client.encryption().ed25519_key().await.unwrap()
    }

    async fn seed_legacy(root: &Path, device: &str) -> String {
        seed_account(
            &legacy_dir(root, MXID),
            &legacy_store_passphrase(PEPPER, MXID),
            MXID,
            device,
        )
        .await
    }

    #[test]
    fn derivation_golden_vectors_preserve_existing_store_keys_and_paths() {
        // Independently computed with Python HMAC/SHA256 and qualified against
        // the pre-upgrade SHA2 0.10 / HKDF 0.12 implementation. Comparing only
        // two calls to the current library would miss a dependency regression.
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/derivation-vectors.json"))
                .unwrap();
        for vector in vectors.as_array().unwrap() {
            let pepper = vector["pepper"].as_str().unwrap();
            let mxid = vector["mxid"].as_str().unwrap();
            let device = vector["device"].as_str().unwrap();
            assert_eq!(legacy_store_passphrase(pepper, mxid), vector["legacy"]);
            assert_eq!(
                device_store_passphrase(pepper, mxid, device),
                vector["device_key"]
            );
            assert_eq!(mxid_dir_name(mxid), vector["legacy_dir"]);
            assert_eq!(device_dir_name(mxid, device), vector["device_dir"]);
        }
    }

    #[test]
    fn device_dirs_differ_per_device_and_from_the_legacy_dir() {
        let a = device_dir_name(MXID, "AGENTA-MCP01");
        let b = device_dir_name(MXID, "AGENTB-MCP01");
        assert_ne!(a, b);
        assert_ne!(a, mxid_dir_name(MXID));
        assert_eq!(a.len(), 32);
        // The separator matters: without it these two pairs hash one input.
        assert_ne!(device_dir_name("@a:b", "cD"), device_dir_name("@a:bc", "D"));
    }

    #[test]
    fn legacy_passphrase_is_unchanged_and_device_passphrases_are_distinct() {
        // Pinned against the pre-device-scoping derivation. If this changes,
        // every existing legacy store becomes unreadable.
        let hk = Hkdf::<Sha256>::new(Some(MXID.as_bytes()), PEPPER.as_bytes());
        let mut okm = [0u8; 32];
        hk.expand(b"matrix-mcp-store-cipher v1", &mut okm).unwrap();
        assert_eq!(legacy_store_passphrase(PEPPER, MXID), hex::encode(okm));

        let dev_a = device_store_passphrase(PEPPER, MXID, "AGENTA-MCP01");
        let dev_b = device_store_passphrase(PEPPER, MXID, "AGENTB-MCP01");
        assert_ne!(dev_a, dev_b);
        assert_ne!(dev_a, legacy_store_passphrase(PEPPER, MXID));
    }

    #[test]
    fn device_ids_are_restricted_to_scope_safe_characters() {
        assert!(valid_device_id("AGENTA-MCP01"));
        assert!(valid_device_id("MATRIXMCP-DLX8SKHK"));
        assert!(valid_device_id("a.b_c~d"));
        assert!(!valid_device_id(""));
        assert!(!valid_device_id("has space"));
        assert!(!valid_device_id("../escape"));
        assert!(!valid_device_id("new\nline"));
        assert!(!valid_device_id(&"A".repeat(MAX_DEVICE_ID_LEN + 1)));
    }

    #[tokio::test]
    async fn no_stores_at_all_is_fresh_and_creates_nothing() {
        let root = tempfile::tempdir().unwrap();
        let choice = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap();
        assert!(matches!(choice, StoreChoice::Fresh { .. }), "{choice:?}");
        assert!(
            !choice.dir().exists(),
            "resolution must not create the store"
        );
        assert!(!legacy_dir(root.path(), MXID).exists());
    }

    #[tokio::test]
    async fn the_legacy_store_goes_to_the_device_recorded_inside_it_and_to_no_other() {
        let root = tempfile::tempdir().unwrap();
        seed_legacy(root.path(), "AGENTA-MCP01").await;

        let dev_a = resolve_store(root.path(), PEPPER, MXID, "AGENTA-MCP01")
            .await
            .unwrap();
        assert_eq!(dev_a.kind(), "legacy");
        assert_eq!(dev_a.dir(), legacy_dir(root.path(), MXID));
        assert_eq!(dev_a.passphrase(), legacy_store_passphrase(PEPPER, MXID));

        // The other grant on the same account gets its own, separate store.
        let dev_b = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap();
        assert_eq!(dev_b.kind(), "fresh");
        assert_ne!(dev_b.dir(), dev_a.dir());

        // And the id this volume advertises is not assumed to be the owner.
        let advertised = resolve_store(root.path(), PEPPER, MXID, "MATRIXMCP-DLX8SKHK")
            .await
            .unwrap();
        assert_eq!(advertised.kind(), "fresh");
    }

    #[tokio::test]
    async fn a_dot_device_id_file_does_not_decide_the_legacy_owner() {
        // The PVC advertises one id; the store holds another. The store wins.
        let root = tempfile::tempdir().unwrap();
        seed_legacy(root.path(), "AGENTA-MCP01").await;
        std::fs::write(root.path().join(".device-id"), "MATRIXMCP-DLX8SKHK").unwrap();
        assert_eq!(
            legacy_owner(
                root.path(),
                PEPPER,
                MXID,
                &lock_account(root.path(), MXID).await.unwrap()
            )
            .await
            .unwrap()
            .map(|o| o.device)
            .as_deref(),
            Some("AGENTA-MCP01")
        );
    }

    #[tokio::test]
    async fn a_binding_that_contradicts_the_stored_account_refuses_every_device() {
        let root = tempfile::tempdir().unwrap();
        seed_legacy(root.path(), "AGENTA-MCP01").await;
        std::fs::write(
            legacy_dir(root.path(), MXID).join(LEGACY_BINDING_FILENAME),
            "AGENTB-MCP01\n",
        )
        .unwrap();
        for device in ["AGENTA-MCP01", "AGENTB-MCP01", "SOMETHINGELSE"] {
            let err = resolve_store(root.path(), PEPPER, MXID, device)
                .await
                .unwrap_err();
            assert!(
                matches!(err, StoreRefusal::LegacyBindingContradicts { .. }),
                "{device}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn an_agreeing_binding_is_accepted() {
        let root = tempfile::tempdir().unwrap();
        seed_legacy(root.path(), "AGENTA-MCP01").await;
        std::fs::write(
            legacy_dir(root.path(), MXID).join(LEGACY_BINDING_FILENAME),
            "AGENTA-MCP01",
        )
        .unwrap();
        let choice = resolve_store(root.path(), PEPPER, MXID, "AGENTA-MCP01")
            .await
            .unwrap();
        assert_eq!(choice.kind(), "legacy");
    }

    #[tokio::test]
    async fn a_legacy_store_without_an_account_or_binding_is_refused_for_everyone() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(legacy_dir(root.path(), MXID)).unwrap();
        for device in ["AGENTA-MCP01", "AGENTB-MCP01"] {
            let err = resolve_store(root.path(), PEPPER, MXID, device)
                .await
                .unwrap_err();
            assert!(matches!(err, StoreRefusal::LegacyUnbound { .. }), "{err}");
            assert!(!device_dir(root.path(), MXID, device).exists());
        }
        // An operator binding is what assigns it.
        std::fs::write(
            legacy_dir(root.path(), MXID).join(LEGACY_BINDING_FILENAME),
            "AGENTA-MCP01",
        )
        .unwrap();
        let bound = resolve_store(root.path(), PEPPER, MXID, "AGENTA-MCP01")
            .await
            .unwrap();
        assert_eq!(bound.kind(), "legacy");
        assert!(
            bound.mints_account(),
            "a binding-only legacy store holds no account; the SDK would mint in it"
        );
        assert_eq!(
            resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
                .await
                .unwrap()
                .kind(),
            "fresh"
        );
    }

    #[tokio::test]
    async fn a_legacy_store_that_cannot_be_decrypted_is_refused_not_skipped() {
        // Written under a different pepper, so our derivation cannot open it.
        // "Unreadable" must not collapse into "no owner", or the owner would
        // be handed a fresh store and a second keypair.
        let root = tempfile::tempdir().unwrap();
        seed_account(
            &legacy_dir(root.path(), MXID),
            &legacy_store_passphrase("other-pepper", MXID),
            MXID,
            "AGENTA-MCP01",
        )
        .await;
        let err = resolve_store(root.path(), PEPPER, MXID, "AGENTA-MCP01")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreRefusal::Unreadable { .. }), "{err}");
        let err = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreRefusal::Unreadable { .. }), "{err}");
    }

    #[tokio::test]
    async fn a_legacy_store_for_another_user_is_refused() {
        let root = tempfile::tempdir().unwrap();
        seed_account(
            &legacy_dir(root.path(), MXID),
            &legacy_store_passphrase(PEPPER, MXID),
            "@someoneelse:example.org",
            "AGENTA-MCP01",
        )
        .await;
        let err = resolve_store(root.path(), PEPPER, MXID, "AGENTA-MCP01")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreRefusal::LegacyWrongUser { .. }), "{err}");
    }

    #[tokio::test]
    async fn a_device_claimed_by_both_stores_is_refused() {
        let root = tempfile::tempdir().unwrap();
        seed_legacy(root.path(), "AGENTA-MCP01").await;
        std::fs::create_dir_all(device_dir(root.path(), MXID, "AGENTA-MCP01")).unwrap();
        let err = resolve_store(root.path(), PEPPER, MXID, "AGENTA-MCP01")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreRefusal::BothClaim { .. }), "{err}");
    }

    #[tokio::test]
    async fn a_per_device_store_holding_another_device_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let dir = device_dir(root.path(), MXID, "AGENTB-MCP01");
        seed_account(
            &dir,
            &device_store_passphrase(PEPPER, MXID, "AGENTB-MCP01"),
            MXID,
            "AGENTA-MCP01",
        )
        .await;
        let err = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap_err();
        assert!(
            matches!(err, StoreRefusal::DeviceStoreMismatch { .. }),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_existing_device_store_is_reused() {
        let root = tempfile::tempdir().unwrap();
        let dir = device_dir(root.path(), MXID, "AGENTB-MCP01");
        seed_account(
            &dir,
            &device_store_passphrase(PEPPER, MXID, "AGENTB-MCP01"),
            MXID,
            "AGENTB-MCP01",
        )
        .await;
        let choice = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap();
        assert_eq!(
            choice,
            StoreChoice::Device {
                dir,
                passphrase: device_store_passphrase(PEPPER, MXID, "AGENTB-MCP01"),
                has_account: true,
            }
        );
    }

    #[tokio::test]
    async fn an_io_error_is_an_error_not_an_absence() {
        // A store root we cannot look into must not read as "no legacy store",
        // which would route the legacy owner to a fresh store and a new
        // keypair. Skipped when running as root, where permissions are moot.
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        seed_legacy(root.path(), "AGENTA-MCP01").await;
        let legacy = legacy_dir(root.path(), MXID);
        std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&legacy).is_ok() {
            std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o700)).unwrap();
            eprintln!("running with permission bypass; skipping");
            return;
        }
        let dev_a = resolve_store(root.path(), PEPPER, MXID, "AGENTA-MCP01").await;
        let dev_b = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01").await;
        std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o700)).unwrap();

        let dev_a = dev_a.unwrap_err();
        assert!(matches!(dev_a, StoreRefusal::Io { .. }), "{dev_a}");
        let dev_b = dev_b.unwrap_err();
        assert!(matches!(dev_b, StoreRefusal::Io { .. }), "{dev_b}");
        assert!(!device_dir(root.path(), MXID, "AGENTA-MCP01").exists());
        // The legacy store is intact afterwards.
        assert_eq!(
            legacy_owner(
                root.path(),
                PEPPER,
                MXID,
                &lock_account(root.path(), MXID).await.unwrap()
            )
            .await
            .unwrap()
            .map(|o| o.device)
            .as_deref(),
            Some("AGENTA-MCP01")
        );
    }

    #[tokio::test]
    async fn a_crypto_db_that_cannot_be_examined_is_an_io_error_even_with_a_binding() {
        // Isolates the `try_exists` guard: the binding file is readable and
        // names DEV_A, so if an unexaminable database read as "absent" the
        // store would be handed to DEV_A as account-less and the SDK would
        // mint a new account in it. A symlink loop makes `stat` fail with
        // ELOOP while leaving the directory itself readable.
        let root = tempfile::tempdir().unwrap();
        let legacy = legacy_dir(root.path(), MXID);
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join(LEGACY_BINDING_FILENAME), "AGENTA-MCP01").unwrap();
        let db = legacy.join(CRYPTO_DB_FILENAME);
        std::os::unix::fs::symlink(&db, &db).unwrap();
        let err = resolve_store(root.path(), PEPPER, MXID, "AGENTA-MCP01")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreRefusal::Io { .. }), "{err}");
    }

    #[tokio::test]
    async fn a_device_directory_without_an_account_is_reported_as_minting() {
        let root = tempfile::tempdir().unwrap();
        let dir = device_dir(root.path(), MXID, "AGENTB-MCP01");
        std::fs::create_dir_all(&dir).unwrap();
        let choice = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap();
        assert_eq!(choice.kind(), "device");
        assert!(
            choice.mints_account(),
            "an empty directory read as continuity"
        );

        // An empty database file is the same, and is not opened (the SDK
        // would initialise it).
        let db = dir.join(CRYPTO_DB_FILENAME);
        std::fs::write(&db, b"").unwrap();
        let choice = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap();
        assert!(choice.mints_account());
        assert_eq!(std::fs::metadata(&db).unwrap().len(), 0);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "wal/shm created"
        );
    }

    #[tokio::test]
    async fn a_crypto_database_that_is_not_sqlite_is_refused_unopened() {
        let root = tempfile::tempdir().unwrap();
        let dir = device_dir(root.path(), MXID, "AGENTB-MCP01");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(CRYPTO_DB_FILENAME), b"definitely not sqlite").unwrap();
        let err = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreRefusal::Unreadable { .. }), "{err}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn only_a_store_holding_the_account_is_continuity() {
        let root = tempfile::tempdir().unwrap();
        seed_legacy(root.path(), "AGENTA-MCP01").await;
        let dev_a = resolve_store(root.path(), PEPPER, MXID, "AGENTA-MCP01")
            .await
            .unwrap();
        assert!(!dev_a.mints_account());
        let dev_b = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap();
        assert!(dev_b.mints_account());
    }

    #[tokio::test]
    async fn subject_records_are_checked_not_guessed() {
        let root = tempfile::tempdir().unwrap();
        let dir = device_dir(root.path(), MXID, "AGENTB-MCP01");
        seed_account(
            &dir,
            &device_store_passphrase(PEPPER, MXID, "AGENTB-MCP01"),
            MXID,
            "AGENTB-MCP01",
        )
        .await;
        let choice = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap();

        // An account and no record: nobody, not even the right subject.
        let err = check_subject(&choice, "01JOWNER").unwrap_err();
        assert!(
            matches!(err, StoreRefusal::SubjectUnrecorded { .. }),
            "{err}"
        );

        // A malformed record is refused rather than read as some subject.
        std::fs::write(dir.join(SUBJECT_FILENAME), "two words\n").unwrap();
        let err = check_subject(&choice, "two").unwrap_err();
        assert!(matches!(err, StoreRefusal::BadBinding { .. }), "{err}");

        std::fs::write(dir.join(SUBJECT_FILENAME), "01JOWNER\n").unwrap();
        assert_eq!(
            check_subject(&choice, "01JOWNER").unwrap(),
            SubjectCheck::Recorded
        );
        let err = check_subject(&choice, "01JOTHER").unwrap_err();
        assert!(matches!(err, StoreRefusal::SubjectMismatch { .. }), "{err}");
        assert!(
            !err.to_string().contains("01JOWNER"),
            "the owner leaked: {err}"
        );

        // The server never overwrites a record.
        let err = record_subject(&dir, "01JOTHER").unwrap_err();
        assert!(matches!(err, StoreRefusal::BadBinding { .. }), "{err}");
        assert_eq!(
            std::fs::read_to_string(dir.join(SUBJECT_FILENAME)).unwrap(),
            "01JOWNER\n"
        );
    }

    #[tokio::test]
    async fn a_store_without_an_account_is_recorded_by_the_subject_about_to_mint() {
        let root = tempfile::tempdir().unwrap();
        let fresh = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap();
        assert_eq!(
            check_subject(&fresh, "01JOWNER").unwrap(),
            SubjectCheck::ToRecord
        );
        record_subject(fresh.dir(), "01JOWNER").unwrap();
        assert!(!fresh.dir().join(format!("{SUBJECT_FILENAME}.tmp")).exists());

        // A build that died after recording but before minting leaves a
        // directory with a record and no account: the record still decides.
        let partial = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap();
        assert!(partial.mints_account());
        assert_eq!(
            check_subject(&partial, "01JOWNER").unwrap(),
            SubjectCheck::Recorded
        );
        assert!(matches!(
            check_subject(&partial, "01JOTHER").unwrap_err(),
            StoreRefusal::SubjectMismatch { .. }
        ));
    }

    #[tokio::test]
    async fn a_malformed_binding_is_refused() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(legacy_dir(root.path(), MXID)).unwrap();
        std::fs::write(
            legacy_dir(root.path(), MXID).join(LEGACY_BINDING_FILENAME),
            "two words",
        )
        .unwrap();
        let err = resolve_store(root.path(), PEPPER, MXID, "AGENTB-MCP01")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreRefusal::BadBinding { .. }), "{err}");
    }
}
