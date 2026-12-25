//! Per-identity rate limiting.
//!
//! ## Why two keys
//!
//! Each tool call is checked against two independent token buckets:
//!
//! 1. `sha256(bearer)[..16]` — protects the homeserver/MAS from a leaked
//!    token: even if the same `sub` has multiple active tokens, a
//!    compromised one can only burn its own bucket before being denied.
//! 2. MAS `sub` (ULID) — protects against the same user spinning up many
//!    tokens (e.g. claude.ai issuing a fresh one per session) and using
//!    the union of their per-token allowances to flood Synapse.
//!
//! Either bucket exceeded → request denied. Both must allow.
//!
//! When `sub` is unavailable (the `/setup` browser flow doesn't go
//! through MAS introspection), only the bearer-hash bucket applies.
//!
//! ## Why two quotas
//!
//! Reads (`list_joined_rooms`, `read_recent_messages`, `whoami`,
//! `verify_status`) are cheap and idempotent — high default quota.
//! Writes (`send_text_message` + future write tools) are more expensive
//! and side-effectful; tighter default.
//!
//! ## Memory bound
//!
//! A refreshed token is a new key, so buckets nobody uses any more pile up.
//! Above [`SWEEP_ABOVE`] entries the buckets that have refilled completely are
//! dropped: a new one behaves the same.
//!
//! ## Quota knobs
//!
//! Configured at startup; no per-request override. Read from env in
//! `config.rs`:
//!
//! - `MATRIX_MCP_RATE_LIMIT_READS_PER_MIN` (default 60)
//! - `MATRIX_MCP_RATE_LIMIT_WRITES_PER_MIN` (default 30)
//! - `MATRIX_MCP_MAX_INITIALIZES_PER_IDENTITY` (default 16)
//! - `MATRIX_MCP_INITIALIZE_REFILL_SECS` (default 120)

use std::num::NonZeroU32;
use std::time::Duration;

use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};

/// Default burst of fresh MCP sessions for one bearer or MAS subject.
/// Operators sharing a MAS subject across multiple clients can raise this
/// through `MATRIX_MCP_MAX_INITIALIZES_PER_IDENTITY`.
///
/// The burst is what protects the *first* tool call of a conversation.
/// Every reconnect — new conversation, new tab, a session the server has
/// evicted or lost across a restart — spends one token here, and spending
/// the last one turns the user's next `whoami` into a 429. Sized so that a
/// normal reconnect churn has some headroom at the default.
pub const MAX_INITIALIZES_PER_IDENTITY: u32 = 16;

/// Default initialize refill: one slot every two minutes.
///
/// Much shorter than the session idle timeout, so an identity that reconnects
/// often is not locked out for hours. Burst plus refills within that timeout
/// allow about 31 sessions, far below `session::MAX_SESSIONS`.
pub const INITIALIZE_REFILL_INTERVAL: Duration = Duration::from_mins(2);

/// Above this many buckets, refilled ones are dropped.
const SWEEP_ABOVE: usize = 1024;

/// One bucket per bearer hash or MAS subject.
type Buckets = DefaultKeyedRateLimiter<String>;

/// Take one token from `key`'s bucket.
fn take(buckets: &Buckets, key: &str) -> Result<(), RateLimited> {
    if buckets.len() > SWEEP_ABOVE {
        buckets.retain_recent();
    }
    buckets.check_key(&key.to_owned()).map_err(|_| RateLimited)
}

/// What kind of MCP tool this call is. Drives which quota applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Read,
    Write,
}

/// Returned when a request would exceed the configured quota.
#[derive(Debug, Clone, Copy)]
pub struct RateLimited;

#[derive(Debug)]
pub struct Limiter {
    bearer_read: Buckets,
    bearer_write: Buckets,
    sub_read: Buckets,
    sub_write: Buckets,
}

impl Limiter {
    /// New limiter with the given per-minute quotas. `0` quotas are
    /// rejected (`None`) — use a large quota to "effectively disable",
    /// don't pass `0`.
    #[must_use]
    pub fn new(reads_per_min: u32, writes_per_min: u32) -> Option<Self> {
        // One token every (60/n) seconds with a burst of `n`.
        let reads = Quota::per_minute(NonZeroU32::new(reads_per_min)?);
        let writes = Quota::per_minute(NonZeroU32::new(writes_per_min)?);
        Some(Self {
            bearer_read: RateLimiter::keyed(reads),
            bearer_write: RateLimiter::keyed(writes),
            sub_read: RateLimiter::keyed(reads),
            sub_write: RateLimiter::keyed(writes),
        })
    }

    /// Check both per-bearer-hash and per-sub buckets. Returns `Ok(())`
    /// if both allow, `Err(RateLimited)` if either denies.
    pub fn check(
        &self,
        bearer_hash: &str,
        sub: Option<&str>,
        category: Category,
    ) -> Result<(), RateLimited> {
        let (bearers, subs) = match category {
            Category::Read => (&self.bearer_read, &self.sub_read),
            Category::Write => (&self.bearer_write, &self.sub_write),
        };
        take(bearers, bearer_hash)?;
        sub.map_or(Ok(()), |sub| take(subs, sub))
    }
}

/// Rate limiter dedicated to fresh MCP session creation (the
/// `initialize` request without an `mcp-session-id` header). Tool-call
/// rate limits do not protect this path because rmcp allocates the
/// session before any tool handler runs, so the per-bucket charge
/// inside [`Limiter::check`] never fires for the initialize request.
///
/// Keyed by bearer-hash AND MAS subject the same way [`Limiter`] is:
/// a stolen token can't fan out more sessions than the bucket allows,
/// and the same `sub` can't accumulate sessions across rotated tokens
/// either.
#[derive(Debug)]
pub struct InitializeLimiter {
    refill_interval: Duration,
    bearer: Buckets,
    sub: Buckets,
}

impl InitializeLimiter {
    /// New limiter that allows up to `burst` initialize calls back-to-back
    /// and then refills one token every `replenish_1_per`.
    #[must_use]
    pub fn new(replenish_1_per: Duration, burst: u32) -> Self {
        let burst = NonZeroU32::new(burst).unwrap_or(NonZeroU32::MIN);
        let quota = Quota::with_period(replenish_1_per)
            .unwrap_or_else(|| Quota::per_minute(NonZeroU32::MIN))
            .allow_burst(burst);
        Self {
            refill_interval: replenish_1_per,
            bearer: RateLimiter::keyed(quota),
            sub: RateLimiter::keyed(quota),
        }
    }

    #[must_use]
    pub const fn refill_interval(&self) -> Duration {
        self.refill_interval
    }

    /// Check both per-bearer-hash and per-sub initialize buckets.
    pub fn check(&self, bearer_hash: &str, sub: Option<&str>) -> Result<(), RateLimited> {
        take(&self.bearer, bearer_hash)?;
        sub.map_or(Ok(()), |sub| take(&self.sub, sub))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn zero_quota_rejected() {
        assert!(Limiter::new(0, 1).is_none());
        assert!(Limiter::new(1, 0).is_none());
    }

    #[test]
    fn reads_and_writes_have_independent_buckets() {
        let l = Limiter::new(2, 2).unwrap();
        // Burn the read bucket.
        l.check("h", Some("s"), Category::Read).unwrap();
        l.check("h", Some("s"), Category::Read).unwrap();
        assert!(l.check("h", Some("s"), Category::Read).is_err());
        // Writes are unaffected.
        l.check("h", Some("s"), Category::Write).unwrap();
        l.check("h", Some("s"), Category::Write).unwrap();
        assert!(l.check("h", Some("s"), Category::Write).is_err());
    }

    #[test]
    fn distinct_bearers_dont_share_a_bucket() {
        let l = Limiter::new(1, 1).unwrap();
        l.check("h1", None, Category::Read).unwrap();
        // Same identity at the bearer-hash level → denied.
        assert!(l.check("h1", None, Category::Read).is_err());
        // Different bearer → fresh bucket.
        l.check("h2", None, Category::Read).unwrap();
    }

    #[test]
    fn sub_bucket_denies_across_bearers_for_same_user() {
        let l = Limiter::new(1, 1).unwrap();
        l.check("h1", Some("user-A"), Category::Read).unwrap();
        // Different bearer, same sub → sub bucket exhausted.
        assert!(l.check("h2", Some("user-A"), Category::Read).is_err());
    }

    #[test]
    fn no_sub_means_bearer_only() {
        let l = Limiter::new(1, 1).unwrap();
        // Without sub, the sub bucket is skipped; only bearer-hash
        // applies.
        l.check("h1", None, Category::Read).unwrap();
        assert!(l.check("h1", None, Category::Read).is_err());
        l.check("h2", None, Category::Read).unwrap();
    }

    #[test]
    fn initialize_limiter_denies_after_burst_on_bearer() {
        let l = InitializeLimiter::new(Duration::from_mins(1), 2);
        l.check("h", Some("s")).unwrap();
        l.check("h", Some("s")).unwrap();
        assert!(l.check("h", Some("s")).is_err());
    }

    #[test]
    fn initialize_limiter_denies_across_bearers_for_same_sub() {
        let l = InitializeLimiter::new(Duration::from_mins(1), 1);
        l.check("h1", Some("s")).unwrap();
        // Different bearer, same sub → sub bucket exhausted.
        assert!(l.check("h2", Some("s")).is_err());
    }

    #[test]
    fn initialize_limiter_no_sub_uses_bearer_only() {
        let l = InitializeLimiter::new(Duration::from_mins(1), 1);
        l.check("h", None).unwrap();
        assert!(l.check("h", None).is_err());
        // Different bearer → fresh bucket.
        l.check("h2", None).unwrap();
    }

    #[test]
    fn refilled_buckets_are_dropped_and_exhausted_ones_kept() {
        let quota = Quota::with_period(Duration::from_secs(1))
            .unwrap()
            .allow_burst(NonZeroU32::new(10).unwrap());
        let buckets = RateLimiter::keyed(quota);
        for token in 0..=SWEEP_ABOVE {
            take(&buckets, &format!("old-{token}")).unwrap();
        }
        // governor counts a bucket as fresh two periods after its first use.
        std::thread::sleep(Duration::from_millis(2100));
        for _ in 0..10 {
            take(&buckets, "busy").unwrap();
        }
        assert!(take(&buckets, "busy").is_err());
        assert!(buckets.len() < 10, "{} buckets left", buckets.len());
        buckets.retain_recent();
        assert!(take(&buckets, "busy").is_err(), "the sweep reset a limit");
    }

    #[test]
    fn configured_initialize_burst_and_refill_are_used() {
        let l = InitializeLimiter::new(Duration::from_millis(20), 3);
        for _ in 0..3 {
            l.check("same-bearer", Some("same-sub")).unwrap();
        }
        assert!(l.check("same-bearer", Some("same-sub")).is_err());
        std::thread::sleep(Duration::from_millis(30));
        l.check("same-bearer", Some("same-sub")).unwrap();
        assert!(l.check("same-bearer", Some("same-sub")).is_err());
    }
}
