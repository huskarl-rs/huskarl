//! Shared hot-swap mechanism backed by [`ArcSwap`].
//!
//! [`Refreshable`] holds a value behind an [`ArcSwap`] and can atomically
//! replace it by re-invoking a factory closure. Concurrent refresh attempts
//! are serialised so that only one factory call runs at a time; waiters that
//! arrive while a refresh is in flight adopt the result.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use arc_swap::ArcSwap;

use crate::{
    error::Error,
    platform::{Duration, MaybeSendFuture, MaybeSendSync},
    time::{MonotonicInstant, PlatformTimer, Timer},
};

/// Object-safe wrapper for a `MaybeSendSync` factory closure.
pub(crate) trait RefreshFactory<V>: MaybeSendSync {
    fn call(&self) -> Pin<Box<dyn MaybeSendFuture<Output = Result<V, Error>>>>;
}

impl<V, F> RefreshFactory<V> for F
where
    F: Fn() -> Pin<Box<dyn MaybeSendFuture<Output = Result<V, Error>>>> + MaybeSendSync,
{
    fn call(&self) -> Pin<Box<dyn MaybeSendFuture<Output = Result<V, Error>>>> {
        self()
    }
}

/// A value that can be atomically refreshed by re-invoking a factory closure.
pub(crate) struct Refreshable<V> {
    value: ArcSwap<V>,
    factory: Box<dyn RefreshFactory<V>>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl<V: std::fmt::Debug> std::fmt::Debug for Refreshable<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Refreshable")
            .field("value", &self.value)
            .finish_non_exhaustive()
    }
}

#[bon::bon]
impl<V: std::fmt::Debug + MaybeSendSync + 'static> Refreshable<V> {
    /// Creates a new [`Refreshable`] using the given factory.
    ///
    /// The factory is called immediately to produce the initial value. The same factory
    /// is called on subsequent refreshes via [`refresh`](Self::refresh).
    ///
    /// # Errors
    ///
    /// Returns an error if the initial factory call fails.
    #[builder]
    pub(crate) async fn new(
        /// Asynchronous source of the current value, called at construction
        /// and on each refresh.
        factory: impl Fn() -> Pin<Box<dyn MaybeSendFuture<Output = Result<V, Error>>>>
        + MaybeSendSync
        + 'static,
    ) -> Result<Self, Error> {
        let initial = factory().await?;
        Ok(Self {
            value: ArcSwap::from_pointee(initial),
            factory: Box::new(factory),
            refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Seeds an explicit initial value without calling the factory (so it cannot
    /// fail). The seam for a tolerated cold start: a placeholder value now,
    /// refreshed through `factory` later.
    pub(crate) fn from_seed(
        seed: V,
        factory: impl Fn() -> Pin<Box<dyn MaybeSendFuture<Output = Result<V, Error>>>>
        + MaybeSendSync
        + 'static,
    ) -> Self {
        Self {
            value: ArcSwap::from_pointee(seed),
            factory: Box::new(factory),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Refreshes the value by re-invoking the factory and atomically swapping
    /// the inner value.
    ///
    /// Concurrent callers are serialised — only one factory call runs at a time.
    /// If another task already refreshed while this one was waiting for the lock,
    /// the new value is adopted without a redundant fetch.
    ///
    /// Returns `Ok(true)` if a new value was fetched by this call, or `Ok(false)`
    /// if another task already refreshed concurrently.
    pub(crate) async fn refresh(&self) -> Result<bool, Error> {
        match self.refresh_gated(|| true, |_| {}).await? {
            GatedRefresh::Refreshed => Ok(true),
            GatedRefresh::Adopted | GatedRefresh::Blocked => Ok(false),
        }
    }

    /// [`refresh`](Self::refresh), but with a `gate` evaluated **after** the
    /// single-flight lock is acquired (and after the adopt-concurrent check):
    /// the factory only runs if the gate returns `true`. The factory's outcome
    /// is reported to `record` **while the lock is still held**, so whatever
    /// state the gate consults is already up to date when the next queued
    /// waiter's gate runs.
    ///
    /// This matters when the fetch can fail: a failed fetch stores nothing, so
    /// the pointer-swap dedup does not fire for it, and every waiter queued on
    /// the lock would otherwise re-invoke the factory in turn. A gate that
    /// consults (and claims) attempt state under the lock — kept current by
    /// `record` — lets the first waiter's failed attempt block the rest of the
    /// queue.
    pub(crate) async fn refresh_gated(
        &self,
        gate: impl FnOnce() -> bool,
        record: impl FnOnce(bool),
    ) -> Result<GatedRefresh, Error> {
        let cur = self.value.load_full();
        let _lock = self.refresh_lock.lock().await;
        if !Arc::ptr_eq(&self.value.load_full(), &cur) {
            // Another task already refreshed while we were waiting for the lock.
            #[cfg(feature = "tracing")]
            tracing::trace!(
                decision = "adopt_refresh",
                "Using the concurrently refreshed value"
            );
            return Ok(GatedRefresh::Adopted);
        }
        if !gate() {
            #[cfg(feature = "tracing")]
            tracing::trace!(
                decision = "defer_refresh",
                "Refresh policy declined the attempt"
            );
            return Ok(GatedRefresh::Blocked);
        }

        self.reload(record).await?;
        Ok(GatedRefresh::Refreshed)
    }

    // The caller holds refresh_lock through publication and outcome recording.
    async fn reload(&self, record: impl FnOnce(bool)) -> Result<(), Error> {
        match self.factory.call().await {
            Ok(new_value) => {
                self.value.store(Arc::new(new_value));
                record(true);
                Ok(())
            }
            Err(e) => {
                record(false);
                Err(e)
            }
        }
    }

    /// Non-blocking, single-flight refresh: if no refresh is in flight, fetch a
    /// new value and swap it in; if another caller already holds the refresh lock,
    /// return immediately without waiting.
    ///
    /// Returns `Ok(None)` if another caller holds the lock. Otherwise the gate and
    /// outcome recording run under the refresh lock, just as in
    /// [`refresh_gated`](Self::refresh_gated), and the result says whether this
    /// call refreshed, adopted a refresh that landed first, or was blocked.
    pub(crate) async fn try_refresh_ahead(
        &self,
        gate: impl FnOnce() -> bool,
        record: impl FnOnce(bool),
    ) -> Result<Option<GatedRefresh>, Error> {
        let cur = self.value.load_full();
        let Ok(_lock) = self.refresh_lock.try_lock() else {
            // Another caller is refreshing; don't block, keep serving `cur`.
            return Ok(None);
        };
        if !Arc::ptr_eq(&self.value.load_full(), &cur) {
            // A refresh landed between our load and taking the lock.
            return Ok(Some(GatedRefresh::Adopted));
        }
        if !gate() {
            #[cfg(feature = "tracing")]
            tracing::trace!(
                decision = "defer_refresh",
                "Refresh policy declined the attempt"
            );
            return Ok(Some(GatedRefresh::Blocked));
        }

        self.reload(record).await?;
        Ok(Some(GatedRefresh::Refreshed))
    }

    /// Returns a cheap guard reference to the current value.
    pub(crate) fn load(&self) -> arc_swap::Guard<Arc<V>> {
        self.value.load()
    }

    /// Returns a cloned `Arc` pointing to the current value.
    pub(crate) fn load_full(&self) -> Arc<V> {
        self.value.load_full()
    }
}

/// Outcome of a [`Refreshable::refresh_gated`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GatedRefresh {
    /// This call invoked the factory and swapped in a new value.
    Refreshed,
    /// Another task refreshed while this one waited for the lock; its value
    /// was adopted without a redundant fetch.
    Adopted,
    /// The gate declined the attempt once the lock was held.
    Blocked,
}

#[allow(clippy::struct_field_names)]
struct RefreshTimestamps {
    /// When a value last loaded successfully. `None` = never (cold seed): reads as
    /// infinitely stale and selects the cold-backoff regime.
    last_refreshed: Option<MonotonicInstant>,
    last_failed_refresh: Option<MonotonicInstant>,
    last_refresh_attempt: Option<MonotonicInstant>,
    /// Consecutive failures while cold; escalates the cold backoff, reset on success.
    consecutive_cold_failures: u32,
}

/// A [`Refreshable`] combined with TTL, failure-backoff, and rate-limiting policy.
pub(crate) struct ScheduledRefreshable<V> {
    inner: Refreshable<V>,
    metrics_name: Option<String>,
    timer: Arc<dyn Timer>,
    ttl: Duration,
    failure_backoff: Duration,
    min_refresh_interval: Duration,
    /// Backoff floor while cold (no value has ever loaded). Escalates per
    /// consecutive failure, capped at `failure_backoff`.
    cold_backoff: Duration,
    /// Lock-free mirror of `timestamps.last_refreshed.is_none()` for the per-verify
    /// [`is_cold`](Self::is_cold) fast path. Monotonic: cleared once a value loads,
    /// never re-set.
    cold: AtomicBool,
    timestamps: std::sync::Mutex<RefreshTimestamps>,
}

impl<V: std::fmt::Debug> std::fmt::Debug for ScheduledRefreshable<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScheduledRefreshable")
            .field("inner", &self.inner)
            .field("ttl", &self.ttl)
            .field("failure_backoff", &self.failure_backoff)
            .field("cold_backoff", &self.cold_backoff)
            .finish_non_exhaustive()
    }
}

#[bon::bon]
impl<V: std::fmt::Debug + MaybeSendSync + 'static> ScheduledRefreshable<V> {
    /// Creates a new [`ScheduledRefreshable`] using the given factory and policy parameters.
    ///
    /// The factory is called immediately to produce the initial value.
    ///
    /// # Errors
    ///
    /// Returns an error if the initial factory call fails.
    #[builder]
    pub(crate) async fn new(
        /// Asynchronous source of the current value, called at construction
        /// and whenever the refresh policy permits a reload.
        factory: impl Fn() -> Pin<Box<dyn MaybeSendFuture<Output = Result<V, Error>>>>
        + MaybeSendSync
        + 'static,
        /// The time-to-live for the cached value.
        #[builder(default = Duration::from_hours(1))]
        ttl: Duration,
        /// The backoff duration after a failed refresh.
        #[builder(default = Duration::from_secs(30))]
        failure_backoff: Duration,
        /// Minimum time between any two refresh attempts, regardless of outcome.
        #[builder(default = Duration::from_mins(1))]
        min_refresh_interval: Duration,
        /// Backoff floor while cold, before any value has loaded. Escalates per
        /// consecutive failure up to `failure_backoff`.
        #[builder(default = Duration::from_millis(250))]
        cold_backoff: Duration,
        /// Opt-in placeholder used if the initial fetch fails: construction then
        /// succeeds in a cold state that self-heals, rather than failing. `None`
        /// (the default) keeps a failed initial fetch fatal.
        fallback: Option<V>,
        /// Stable source name for refresh metrics (requires the metrics feature).
        metrics_name: Option<String>,
        /// Timer used for refresh scheduling.
        #[builder(default = Arc::<PlatformTimer>::default())]
        timer: Arc<dyn Timer>,
    ) -> Result<Self, Error> {
        let now = timer.now();
        let (initial, timestamps) = match (factory().await, fallback) {
            (Ok(value), _) => (
                value,
                RefreshTimestamps {
                    last_refreshed: Some(now),
                    last_failed_refresh: None,
                    last_refresh_attempt: None,
                    consecutive_cold_failures: 0,
                },
            ),
            // Tolerated cold start: seed the placeholder and stamp the failed
            // build as the last failure so the first retry waits one `cold_backoff`
            // (the floor). Escalation begins only once a cold *retry* also fails.
            (Err(e), Some(seed)) => {
                warn_refresh_failed(metrics_name.as_deref(), "init", true, &e);
                (
                    seed,
                    RefreshTimestamps {
                        last_refreshed: None,
                        last_failed_refresh: Some(now),
                        last_refresh_attempt: Some(now),
                        consecutive_cold_failures: 0,
                    },
                )
            }
            (Err(e), None) => return Err(e),
        };
        let cold = AtomicBool::new(timestamps.last_refreshed.is_none());
        Ok(Self {
            inner: Refreshable::from_seed(initial, factory),
            metrics_name,
            timer,
            ttl,
            failure_backoff,
            min_refresh_interval,
            cold_backoff,
            cold,
            timestamps: std::sync::Mutex::new(timestamps),
        })
    }

    /// Whether no value has ever loaded (the initial fetch failed and a placeholder
    /// was seeded). Drives the caller's cold-vs-warm read path. Lock-free: a stale
    /// `true` self-corrects, since the caller re-checks after the miss-refresh.
    pub(crate) fn is_cold(&self) -> bool {
        self.cold.load(Ordering::Acquire)
    }

    /// The abuse-prevention gate — *may* a refresh be attempted right now, quite
    /// apart from whether the value is stale? Evaluated against an already-held
    /// timestamp snapshot. Shared by both refresh paths so neither can hammer the
    /// upstream faster than `min_refresh_interval`, and both honour the
    /// post-failure `failure_backoff`.
    ///
    /// Does **not** consider the TTL — that is a *staleness* bound, not an
    /// attempt-permission. See [`should_refresh_stale`](Self::should_refresh_stale)
    /// versus the miss path's under-lock [`claim_refresh_attempt`](Self::claim_refresh_attempt).
    fn policy_permits_attempt(&self, now: MonotonicInstant, ts: &RefreshTimestamps) -> bool {
        // Cold: no value has ever loaded, so every request is failing now — recover
        // far more urgently than the warm `failure_backoff`/`min_refresh_interval`,
        // which assume a good value is still being served. The first retry waits
        // one `cold_backoff` (the floor), then doubles per consecutive cold
        // failure, capped at `failure_backoff`.
        if ts.last_refreshed.is_none() {
            let backoff = self
                .cold_backoff
                .saturating_mul(1u32 << ts.consecutive_cold_failures.min(16))
                .min(self.failure_backoff);
            return match ts
                .last_failed_refresh
                .and_then(|t| now.checked_duration_since(t))
            {
                Some(elapsed) => elapsed >= backoff,
                None => true,
            };
        }

        // Rate limit: hard floor on refresh frequency.
        if ts
            .last_refresh_attempt
            .and_then(|t| now.checked_duration_since(t))
            .is_some_and(|elapsed| elapsed < self.min_refresh_interval)
        {
            return false;
        }

        // Failure backoff: hold off after a recent failed attempt.
        if ts
            .last_failed_refresh
            .and_then(|t| now.checked_duration_since(t))
            .is_some_and(|elapsed| elapsed < self.failure_backoff)
        {
            return false;
        }

        true
    }

    /// Read-path gate: the value has outlived its TTL *and* policy permits an
    /// attempt. Drives [`poll_refresh_ahead`](Self::poll_refresh_ahead); stale
    /// values remain usable until a refresh succeeds.
    fn should_refresh_stale(&self) -> bool {
        let now = self.timer.now();
        let ts = self
            .timestamps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // Not stale yet — a within-TTL value is left alone. A cold seed
        // (`last_refreshed == None`) reads as infinitely stale.
        if let Some(last) = ts.last_refreshed
            && now
                .checked_duration_since(last)
                .is_some_and(|elapsed| elapsed < self.ttl)
        {
            return false;
        }

        self.policy_permits_attempt(now, &ts)
    }

    fn metric(&self, trigger: &'static str, outcome: &'static str) {
        #[cfg(feature = "metrics")]
        if let Some(name) = &self.metrics_name {
            metrics::counter!("huskarl.crypto.refresh", "name" => name.clone(), "trigger" => trigger, "outcome" => outcome).increment(1);
        }
        #[cfg(not(feature = "metrics"))]
        let _ = (&self.metrics_name, trigger, outcome);
    }

    fn record_refresh(&self, success: bool) {
        #[cfg(feature = "tracing")]
        tracing::debug!(
            operation = "huskarl.crypto.refresh",
            outcome = if success { "success" } else { "error" },
            "Scheduled crypto refresh completed"
        );
        let now = self.timer.now();
        let mut ts = self
            .timestamps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ts.last_refresh_attempt = Some(now);
        if success {
            ts.last_refreshed = Some(now);
            ts.last_failed_refresh = None;
            ts.consecutive_cold_failures = 0;
            // Warm now; publish to the lock-free `is_cold` mirror. `Release`
            // pairs with the `Acquire` load, ordering it after the value swap.
            self.cold.store(false, Ordering::Release);
        } else {
            ts.last_failed_refresh = Some(now);
            // Escalate only while still cold; a warm failure keeps serving the
            // last good value and uses the warm backoff.
            if ts.last_refreshed.is_none() {
                ts.consecutive_cold_failures = ts.consecutive_cold_failures.saturating_add(1);
            }
        }
    }

    /// Manual staleness poll (blocking): if the value has outlived its TTL *and*
    /// the rate-limit/backoff policy permits, reload it and wait for the result; a
    /// within-TTL value is left alone. This is the *outbound* manual-refresh hook
    /// (e.g. the inherent `ScheduledRefreshSigner::refresh_if_stale` /
    /// `ScheduledRefreshCipher::refresh_if_stale`), where "refresh if warranted"
    /// means "refresh if stale" because there is no miss to react to. The *inbound*
    /// miss path uses [`try_refresh_on_miss`](Self::try_refresh_on_miss) instead,
    /// which is deliberately **not** TTL-gated. Returns `true` if this call
    /// refreshed successfully, `false` if the policy blocked it or it failed.
    pub(crate) async fn refresh_if_stale(&self) -> bool {
        // Cheap pre-check so clearly-blocked callers don't queue on the lock.
        if !self.should_refresh_stale() {
            self.metric("stale", "skipped");
            return false;
        }

        self.refresh_with_policy(true).await
    }

    /// Waits for a concurrent refresh or attempts a reload after a key miss.
    /// New attempts obey rate limiting and backoff, but are not TTL-gated.
    /// Returns `true` after a successful reload or adoption, and `false` if
    /// policy blocks the attempt or the reload fails.
    pub(crate) async fn try_refresh_on_miss(&self) -> bool {
        // Join an in-flight refresh before evaluating the attempt policy. Its
        // claimed timestamp throttles new fetches, not adoption of its result.
        // The under-lock gate still blocks another fetch after failure.
        self.refresh_with_policy(false).await
    }

    // Called only with the refresh lock held. The pre-lock policy checks are
    // optimizations; this gate is authoritative for every policy-gated path.
    // Claiming the attempt before the factory runs means a cancelled warm fetch
    // still counts against `min_refresh_interval`.
    fn claim_refresh_attempt(&self, ttl_gated: bool) -> bool {
        let now = self.timer.now();
        let mut ts = self
            .timestamps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if ttl_gated
            && let Some(last) = ts.last_refreshed
            && now
                .checked_duration_since(last)
                .is_some_and(|elapsed| elapsed < self.ttl)
        {
            return false;
        }
        if !self.policy_permits_attempt(now, &ts) {
            return false;
        }
        // Claim the attempt while still under the refresh lock so queued
        // waiters observe it the moment they acquire the lock.
        ts.last_refresh_attempt = Some(now);
        true
    }

    /// Waits for a refresh using [`Refreshable::refresh_gated`], claiming the
    /// attempt and recording its outcome under the lock. `ttl_gated` additionally
    /// requires staleness; the miss path passes `false`.
    async fn refresh_with_policy(&self, ttl_gated: bool) -> bool {
        let trigger = if ttl_gated { "stale" } else { "miss" };
        match self
            .inner
            .refresh_gated(
                || self.claim_refresh_attempt(ttl_gated),
                |success| {
                    self.record_refresh(success);
                    self.metric(trigger, if success { "success" } else { "failure" });
                },
            )
            .await
        {
            // Adopted: another task's refresh landed while we waited; it
            // records its own outcome.
            Ok(GatedRefresh::Refreshed) => true,
            Ok(GatedRefresh::Adopted) => {
                self.metric(trigger, "adopted");
                true
            }
            Ok(GatedRefresh::Blocked) => {
                self.metric(trigger, "skipped");
                false
            }
            Err(e) => {
                warn_refresh_failed(self.metrics_name.as_deref(), trigger, self.is_cold(), &e);
                false
            }
        }
    }

    /// Policy-gated, non-blocking, single-flight refresh-ahead for the read path.
    ///
    /// If the value is stale (its TTL has elapsed) and the rate-limit/backoff
    /// policy allows, the first caller to observe the staleness reloads it in
    /// place while concurrent callers return immediately and keep serving the
    /// current value. Failed reloads retain that value beyond the TTL. There is
    /// no background task: reads drive reload attempts.
    pub(crate) async fn poll_refresh_ahead(&self) {
        if !self.should_refresh_stale() {
            self.metric("read", "skipped");
            return;
        }
        self.refresh_ahead_with_policy().await;
    }

    // Separate from the cheap pre-check so a delayed reader must re-evaluate
    // policy even if another attempt completed after it observed staleness.
    async fn refresh_ahead_with_policy(&self) {
        match self
            .inner
            .try_refresh_ahead(
                || self.claim_refresh_attempt(true),
                |success| {
                    self.record_refresh(success);
                    self.metric("read", if success { "success" } else { "failure" });
                },
            )
            .await
        {
            // The outcome was already recorded under the lock.
            Ok(Some(GatedRefresh::Refreshed)) => {}
            Err(e) => {
                warn_refresh_failed(self.metrics_name.as_deref(), "read", self.is_cold(), &e);
            }
            Ok(Some(GatedRefresh::Blocked)) => self.metric("read", "skipped"),
            // Another caller owns or just finished the load; keep the current snapshot.
            Ok(None | Some(GatedRefresh::Adopted)) => self.metric("read", "in_flight"),
        }
    }

    /// Forces a refresh bypassing the scheduling policy, but still records the outcome.
    pub(crate) async fn refresh(&self) -> Result<bool, Error> {
        match self
            .inner
            .refresh_gated(
                || true,
                |success| {
                    self.record_refresh(success);
                    self.metric("forced", if success { "success" } else { "failure" });
                },
            )
            .await?
        {
            GatedRefresh::Refreshed => Ok(true),
            // Adopted: the concurrent refresher recorded its own outcome.
            // Blocked is unreachable with an always-true gate.
            GatedRefresh::Adopted | GatedRefresh::Blocked => {
                self.metric("forced", "adopted");
                Ok(false)
            }
        }
    }

    /// Returns a cheap guard reference to the current value.
    pub(crate) fn load(&self) -> arc_swap::Guard<Arc<V>> {
        self.inner.load()
    }

    /// Returns a cloned `Arc` pointing to the current value.
    pub(crate) fn load_full(&self) -> Arc<V> {
        self.inner.load_full()
    }
}

fn warn_refresh_failed(name: Option<&str>, trigger: &'static str, cold: bool, error: &Error) {
    #[cfg(feature = "tracing")]
    {
        let message = if trigger == "init" {
            "Initial crypto key load failed; starting cold"
        } else if cold {
            "Cold crypto refresh failed; keys remain unavailable"
        } else {
            "Crypto refresh failed; retaining previous keys"
        };
        tracing::warn!(
            operation = "huskarl.crypto.refresh",
            name,
            trigger,
            error = %error,
            "{message}"
        );
    }
    #[cfg(not(feature = "tracing"))]
    let _ = (name, trigger, cold, error);
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::time::ManualTime;

    /// A factory that counts how many times it has been invoked and returns that
    /// count as the value, so a test can assert exactly how many reloads ran.
    fn counting_factory(
        calls: Arc<AtomicUsize>,
    ) -> impl Fn() -> Pin<Box<dyn MaybeSendFuture<Output = Result<usize, Error>>>>
    + MaybeSendSync
    + 'static {
        move || {
            let calls = Arc::clone(&calls);
            Box::pin(async move { Ok(calls.fetch_add(1, Ordering::SeqCst)) })
        }
    }

    async fn scheduled(
        calls: Arc<AtomicUsize>,
        ttl: Duration,
        min_refresh_interval: Duration,
        failure_backoff: Duration,
    ) -> ScheduledRefreshable<usize> {
        ScheduledRefreshable::builder()
            .timer(Arc::new(ManualTime::default()))
            .factory(counting_factory(calls))
            .ttl(ttl)
            .min_refresh_interval(min_refresh_interval)
            .failure_backoff(failure_backoff)
            .build()
            .await
            .unwrap()
    }

    /// The regression guard for the miss/TTL split: a miss-triggered
    /// `try_refresh_on_miss` must fetch even while the value is well within its
    /// TTL. Before the split the miss path shared the read path's TTL gate and
    /// returned `false` here — silently neutering the additions fast path for the
    /// whole TTL window.
    #[tokio::test]
    async fn miss_refresh_fetches_within_ttl() {
        let calls = Arc::new(AtomicUsize::new(0));
        // Large TTL (nowhere near stale), no rate limit.
        let sr = scheduled(
            calls.clone(),
            Duration::from_hours(1),
            Duration::ZERO,
            Duration::ZERO,
        )
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "initial build");

        assert!(
            sr.try_refresh_on_miss().await,
            "a miss reloads despite being within TTL"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2, "the miss drove one reload");
    }

    /// The miss path is still rate-limited: `min_refresh_interval` caps how often
    /// a burst of misses can fetch, so bogus unknown-kid tokens can't hammer the
    /// upstream.
    #[tokio::test]
    async fn miss_refresh_is_rate_limited() {
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = scheduled(
            calls.clone(),
            Duration::from_hours(1),
            Duration::from_hours(1),
            Duration::ZERO,
        )
        .await;

        assert!(sr.try_refresh_on_miss().await, "first miss fetches");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(
            !sr.try_refresh_on_miss().await,
            "a second miss within min_refresh_interval is blocked"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2, "no extra fetch");
    }

    #[tokio::test]
    async fn concurrent_misses_adopt_in_flight_refresh_without_an_extra_fetch() {
        // Exercise both read-triggered and miss-triggered refreshes. Yielding
        // inside the factory lets the miss callers arrive after the attempt
        // has been claimed, but before the replacement is published.
        for read_triggered in [true, false] {
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = calls.clone();
            let sr = ScheduledRefreshable::builder()
                .factory(move || {
                    let n = counter.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async move {
                        if n > 0 {
                            tokio::task::yield_now().await;
                        }
                        Ok(n)
                    })
                })
                .ttl(Duration::ZERO)
                .min_refresh_interval(Duration::from_mins(1))
                .build()
                .await
                .unwrap();
            let ((), first, second) = tokio::join!(biased;
                async {
                    if read_triggered {
                        sr.poll_refresh_ahead().await;
                    } else {
                        assert!(sr.try_refresh_on_miss().await);
                    }
                },
                sr.try_refresh_on_miss(),
                sr.try_refresh_on_miss(),
            );
            assert!(first && second, "misses must adopt the in-flight refresh");
            assert_eq!(*sr.load_full(), 1);
            assert!(
                !sr.try_refresh_on_miss().await,
                "new fetches stay throttled"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        }
    }

    /// The manual `refresh_if_stale` stays TTL-gated (the outbound staleness poll
    /// used by the inherent `ScheduledRefreshSigner`/`ScheduledRefreshCipher`
    /// methods): a fresh value is left alone, and it fires once the value is stale.
    /// This is the sibling of the miss path and must not inherit its TTL-bypass.
    #[tokio::test]
    async fn refresh_if_stale_is_ttl_gated() {
        let calls = Arc::new(AtomicUsize::new(0));
        let fresh = scheduled(
            calls.clone(),
            Duration::from_hours(1),
            Duration::ZERO,
            Duration::ZERO,
        )
        .await;
        assert!(
            !fresh.refresh_if_stale().await,
            "refresh_if_stale leaves a within-TTL value alone"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "no fetch while fresh");

        let stale_calls = Arc::new(AtomicUsize::new(0));
        let stale = scheduled(
            stale_calls.clone(),
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        )
        .await;
        assert!(
            stale.refresh_if_stale().await,
            "refresh_if_stale fires when stale"
        );
        assert_eq!(stale_calls.load(Ordering::SeqCst), 2);
    }

    /// A factory whose first call (the initial build) succeeds and every later
    /// call fails after yielding — the yield lets concurrent refreshers queue
    /// on the single-flight lock while a failing fetch is in flight.
    fn failing_after_first(
        calls: Arc<AtomicUsize>,
    ) -> impl Fn() -> Pin<Box<dyn MaybeSendFuture<Output = Result<usize, Error>>>>
    + MaybeSendSync
    + 'static {
        move || {
            let calls = Arc::clone(&calls);
            Box::pin(async move {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Ok(n)
                } else {
                    tokio::task::yield_now().await;
                    Err(Error::new(
                        crate::error::RetryAdvice::RETRY,
                        "upstream down",
                    ))
                }
            })
        }
    }

    /// Regression: a burst of concurrent misses against a *failing* upstream
    /// must not re-invoke the factory once per waiter. A failed fetch stores
    /// nothing, so the pointer-swap dedup can't fire; the policy gate claimed
    /// under the single-flight lock is what blocks the queue.
    #[tokio::test]
    async fn queued_misses_do_not_hammer_failing_upstream() {
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = ScheduledRefreshable::builder()
            .timer(Arc::new(ManualTime::default()))
            .factory(failing_after_first(calls.clone()))
            .ttl(Duration::from_hours(1))
            .min_refresh_interval(Duration::from_hours(1))
            .failure_backoff(Duration::from_hours(1))
            .build()
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "initial build");

        let outcomes = tokio::join!(
            sr.try_refresh_on_miss(),
            sr.try_refresh_on_miss(),
            sr.try_refresh_on_miss(),
            sr.try_refresh_on_miss(),
            sr.try_refresh_on_miss(),
        );
        let outcomes = <[bool; 5]>::from(outcomes);
        assert!(
            !outcomes.into_iter().any(|refreshed| refreshed),
            "no miss succeeds: the upstream is down"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "only one waiter reaches the failing upstream; the rest are \
             blocked by the attempt claimed under the lock"
        );
    }

    /// The under-lock gate itself, not just the cheap pre-lock check, blocks
    /// queued waiters. With `min_refresh_interval` zero the claimed attempt is
    /// inert, so every waiter passes the pre-check and queues on the
    /// single-flight lock; only the failure recorded — while the lock is still
    /// held — by the first waiter's fetch stands between the queue and the
    /// failing upstream via `failure_backoff`.
    #[tokio::test]
    async fn queued_waiters_blocked_by_failure_backoff_under_lock() {
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = ScheduledRefreshable::builder()
            .timer(Arc::new(ManualTime::default()))
            .factory(failing_after_first(calls.clone()))
            .ttl(Duration::from_hours(1))
            .min_refresh_interval(Duration::ZERO)
            .failure_backoff(Duration::from_hours(1))
            .build()
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "initial build");

        let outcomes = tokio::join!(
            sr.try_refresh_on_miss(),
            sr.try_refresh_on_miss(),
            sr.try_refresh_on_miss(),
            sr.try_refresh_on_miss(),
            sr.try_refresh_on_miss(),
        );
        let outcomes = <[bool; 5]>::from(outcomes);
        assert!(
            !outcomes.into_iter().any(|refreshed| refreshed),
            "no miss succeeds: the upstream is down"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the failure recorded under the lock blocks every queued waiter \
             via failure_backoff"
        );
    }

    /// The gate of [`Refreshable::refresh_gated`] runs under the lock and a
    /// `false` verdict skips the factory entirely.
    #[tokio::test]
    async fn refresh_gated_blocked_skips_factory() {
        let calls = Arc::new(AtomicUsize::new(0));
        let refreshable = Refreshable::builder()
            .factory(counting_factory(calls.clone()))
            .build()
            .await
            .unwrap();

        let outcome = refreshable.refresh_gated(|| false, |_| {}).await.unwrap();
        assert_eq!(outcome, GatedRefresh::Blocked);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "factory not re-invoked");
    }

    /// The read path stays TTL-gated: a within-TTL value is not reloaded ahead.
    #[tokio::test]
    async fn read_path_skips_within_ttl() {
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = scheduled(
            calls.clone(),
            Duration::from_hours(1),
            Duration::ZERO,
            Duration::ZERO,
        )
        .await;

        sr.poll_refresh_ahead().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "fresh value is left alone by the read path"
        );
    }

    /// The read path reloads once the value is stale (TTL elapsed).
    #[tokio::test]
    async fn read_path_reloads_when_stale() {
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = scheduled(
            calls.clone(),
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        )
        .await;

        sr.poll_refresh_ahead().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a stale value is reloaded on the read path"
        );
    }

    #[tokio::test]
    async fn delayed_reader_rechecks_backoff_after_a_failed_refresh() {
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = ScheduledRefreshable::builder()
            .factory(failing_after_first(calls.clone()))
            .ttl(Duration::ZERO)
            .min_refresh_interval(Duration::ZERO)
            .failure_backoff(Duration::from_hours(1))
            .build()
            .await
            .unwrap();
        // Reader A passes its cheap pre-check, then reader B completes a
        // failed reload before A acquires the lock. No pointer swap occurs.
        assert!(sr.should_refresh_stale());
        sr.poll_refresh_ahead().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        sr.refresh_ahead_with_policy().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "reader A must observe B's backoff under the lock"
        );
        assert_eq!(*sr.load_full(), 0);
    }

    #[tokio::test]
    async fn cancelled_read_refresh_remains_rate_limited() {
        use futures_util::FutureExt as _;

        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let sr = ScheduledRefreshable::builder()
            .factory(move || {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if n == 1 {
                        std::future::pending::<()>().await;
                    }
                    Ok(n)
                })
            })
            .ttl(Duration::ZERO)
            .min_refresh_interval(Duration::from_hours(1))
            .build()
            .await
            .unwrap();

        // Poll the fetch once, then cancel it without waiting on a timer.
        assert!(sr.poll_refresh_ahead().now_or_never().is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        sr.poll_refresh_ahead().await;
        assert!(!sr.try_refresh_on_miss().await);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(*sr.load_full(), 0, "the original value is retained");
    }

    #[tokio::test]
    async fn read_refresh_does_not_block_concurrent_readers() {
        use futures_util::FutureExt as _;

        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let release = Arc::new(tokio::sync::Notify::new());
        let notify = release.clone();
        let sr = ScheduledRefreshable::builder()
            .factory(move || {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                let notify = notify.clone();
                Box::pin(async move {
                    if n > 0 {
                        notify.notified().await;
                    }
                    Ok(n)
                })
            })
            .ttl(Duration::ZERO)
            .min_refresh_interval(Duration::ZERO)
            .build()
            .await
            .unwrap();

        let mut refresh = Box::pin(sr.poll_refresh_ahead());
        assert!(futures_util::poll!(&mut refresh).is_pending());
        assert_eq!(sr.poll_refresh_ahead().now_or_never(), Some(()));
        assert_eq!(*sr.load_full(), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        release.notify_one();
        refresh.await;
        assert_eq!(*sr.load_full(), 1);
    }

    /// A factory whose first call (the initial build) fails and every later call
    /// succeeds — an upstream that is down at startup and then recovers.
    fn ok_after_first_failure(
        calls: Arc<AtomicUsize>,
    ) -> impl Fn() -> Pin<Box<dyn MaybeSendFuture<Output = Result<usize, Error>>>>
    + MaybeSendSync
    + 'static {
        move || {
            let calls = Arc::clone(&calls);
            Box::pin(async move {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Err(Error::new(
                        crate::error::RetryAdvice::RETRY,
                        "upstream down at boot",
                    ))
                } else {
                    Ok(n)
                }
            })
        }
    }

    /// A failed initial fetch with a `fallback` is tolerated: construction succeeds
    /// cold, serves the placeholder, and a later refresh clears the cold state.
    #[tokio::test]
    async fn cold_start_seeds_then_recovers() {
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = ScheduledRefreshable::builder()
            .timer(Arc::new(ManualTime::default()))
            .factory(ok_after_first_failure(calls))
            .cold_backoff(Duration::ZERO) // no wait between cold retries in the test
            .fallback(999_usize)
            .build()
            .await
            .expect("cold start is tolerated, not fatal");
        assert!(sr.is_cold(), "no value has loaded yet");
        assert_eq!(*sr.load_full(), 999, "serving the seeded placeholder");

        assert!(
            sr.try_refresh_on_miss().await,
            "the recovered upstream loads"
        );
        assert!(!sr.is_cold(), "warm once a value has loaded");
        assert_eq!(*sr.load_full(), 1, "serving the fetched value");
    }

    /// A nonzero `cold_backoff` gates the very first cold retry: immediately
    /// after a tolerated cold build (which stamps the failure but leaves the
    /// escalation count at zero), the miss path is held off for one `cold_backoff`
    /// rather than hammering a just-failed upstream, so the source stays cold and
    /// the factory is not re-invoked.
    #[tokio::test]
    async fn cold_backoff_gates_the_first_retry() {
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = ScheduledRefreshable::builder()
            .timer(Arc::new(ManualTime::default()))
            .factory(ok_after_first_failure(Arc::clone(&calls)))
            .cold_backoff(Duration::from_secs(10)) // long enough to block an immediate retry
            .fallback(999_usize)
            .build()
            .await
            .expect("cold start is tolerated");
        assert!(sr.is_cold());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "only the failed build has run"
        );

        assert!(
            !sr.try_refresh_on_miss().await,
            "the cold_backoff floor has not elapsed, so the retry is held off"
        );
        assert!(sr.is_cold(), "still cold; no second fetch was attempted");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the factory was not re-invoked"
        );
    }

    /// Without a `fallback`, a failed initial fetch stays fatal (fail-fast).
    #[tokio::test]
    async fn no_fallback_keeps_initial_failure_fatal() {
        let calls = Arc::new(AtomicUsize::new(0));
        let result = ScheduledRefreshable::builder()
            .timer(Arc::new(ManualTime::default()))
            .factory(ok_after_first_failure(calls))
            .build()
            .await;
        assert!(
            result.is_err(),
            "no fallback => a failed initial fetch is fatal"
        );
    }

    #[cfg(feature = "metrics")]
    mod refresh_metrics {
        use std::{
            collections::HashMap,
            sync::{Mutex, atomic::AtomicU64},
        };

        use metrics::{
            Counter, CounterFn, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString,
            Unit,
        };

        use super::*;

        #[derive(Default)]
        struct Count(AtomicU64);
        impl CounterFn for Count {
            fn increment(&self, value: u64) {
                self.0.fetch_add(value, Ordering::SeqCst);
            }
            fn absolute(&self, value: u64) {
                self.0.fetch_max(value, Ordering::SeqCst);
            }
        }

        #[derive(Default)]
        struct Capture(Mutex<HashMap<Key, Arc<Count>>>);
        impl Recorder for Capture {
            fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
                Counter::from_arc(
                    self.0
                        .lock()
                        .unwrap()
                        .entry(key.clone())
                        .or_default()
                        .clone(),
                )
            }
            fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
                Gauge::noop()
            }
            fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
                Histogram::noop()
            }
        }
        impl Capture {
            fn count(&self, trigger: &str, outcome: &str) -> u64 {
                let has = |key: &Key, name: &str, value: &str| {
                    key.labels().any(|l| l.key() == name && l.value() == value)
                };
                self.0
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(key, _)| {
                        key.name() == "huskarl.crypto.refresh"
                            && has(key, "name", "source")
                            && has(key, "trigger", trigger)
                            && has(key, "outcome", outcome)
                    })
                    .map(|(_, count)| count.0.load(Ordering::SeqCst))
                    .sum()
            }
            fn total(&self) -> u64 {
                self.0
                    .lock()
                    .unwrap()
                    .values()
                    .map(|count| count.0.load(Ordering::SeqCst))
                    .sum()
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn counts_loads_failures_and_policy_skips() {
            let capture = Capture::default();
            let _guard = metrics::set_default_local_recorder(&capture);
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = calls.clone();
            // Construction and the first reload succeed; later reloads fail.
            let sr = ScheduledRefreshable::builder()
                .factory(move || {
                    let n = counter.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async move {
                        if n < 2 {
                            Ok(n)
                        } else {
                            Err(Error::new(crate::error::RetryAdvice::RETRY, "down"))
                        }
                    })
                })
                .ttl(Duration::from_hours(1))
                .min_refresh_interval(Duration::from_hours(1))
                .failure_backoff(Duration::ZERO)
                .metrics_name("source".to_owned())
                .build()
                .await
                .unwrap();

            assert!(!sr.refresh_if_stale().await, "within the TTL");
            assert!(sr.try_refresh_on_miss().await);
            assert!(!sr.try_refresh_on_miss().await, "minimum interval");
            assert!(
                sr.refresh().await.is_err(),
                "forced refresh bypasses policy"
            );
            sr.poll_refresh_ahead().await;

            assert_eq!(capture.count("stale", "skipped"), 1);
            assert_eq!(capture.count("miss", "success"), 1);
            assert_eq!(capture.count("miss", "skipped"), 1);
            assert_eq!(capture.count("forced", "failure"), 1);
            assert_eq!(capture.count("read", "skipped"), 1);
            assert_eq!(capture.total(), 5, "construction is not counted");
        }

        #[tokio::test(flavor = "current_thread")]
        async fn concurrent_callers_are_not_counted_as_loads() {
            let capture = Capture::default();
            let _guard = metrics::set_default_local_recorder(&capture);
            let sr = ScheduledRefreshable::builder()
                .factory(|| {
                    Box::pin(async {
                        tokio::task::yield_now().await;
                        Ok(0_usize)
                    })
                })
                .ttl(Duration::ZERO)
                .min_refresh_interval(Duration::ZERO)
                .failure_backoff(Duration::ZERO)
                .metrics_name("source".to_owned())
                .build()
                .await
                .unwrap();

            tokio::join!(sr.poll_refresh_ahead(), sr.poll_refresh_ahead());
            assert_eq!(capture.count("read", "success"), 1);
            assert_eq!(capture.count("read", "in_flight"), 1);

            let (a, b) = tokio::join!(sr.try_refresh_on_miss(), sr.try_refresh_on_miss());
            assert!(a && b);
            assert_eq!(capture.count("miss", "success"), 1);
            assert_eq!(capture.count("miss", "adopted"), 1);
        }

        /// A read that the policy blocks under the lock is a skip, not a
        /// concurrent load: no other caller is refreshing.
        #[tokio::test(flavor = "current_thread")]
        async fn read_blocked_under_the_lock_is_skipped_not_in_flight() {
            let capture = Capture::default();
            let _guard = metrics::set_default_local_recorder(&capture);
            let sr = ScheduledRefreshable::builder()
                .factory(failing_after_first(Arc::new(AtomicUsize::new(0))))
                .ttl(Duration::ZERO)
                .min_refresh_interval(Duration::ZERO)
                .failure_backoff(Duration::from_hours(1))
                .metrics_name("source".to_owned())
                .build()
                .await
                .unwrap();

            sr.poll_refresh_ahead().await;
            sr.refresh_ahead_with_policy().await;

            assert_eq!(capture.count("read", "failure"), 1);
            assert_eq!(capture.count("read", "skipped"), 1);
            assert_eq!(capture.count("read", "in_flight"), 0);
        }

        #[tokio::test(flavor = "current_thread")]
        async fn unnamed_sources_emit_nothing() {
            let capture = Capture::default();
            let _guard = metrics::set_default_local_recorder(&capture);
            let calls = Arc::new(AtomicUsize::new(0));
            let sr = scheduled(calls, Duration::ZERO, Duration::ZERO, Duration::ZERO).await;
            sr.poll_refresh_ahead().await;
            assert!(sr.try_refresh_on_miss().await);
            assert_eq!(capture.total(), 0);
        }
    }

    #[tokio::test]
    async fn ttl_boundary_ignores_wall_clock_jumps() {
        let time = ManualTime::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = ScheduledRefreshable::builder()
            .factory(counting_factory(calls.clone()))
            .timer(Arc::new(time.clone()))
            .ttl(Duration::from_secs(10))
            .min_refresh_interval(Duration::ZERO)
            .build()
            .await
            .unwrap();

        crate::time::test_support::assert_wall_jumps_ignored(&time, async || {
            assert!(!sr.refresh_if_stale().await);
            sr.poll_refresh_ahead().await;
        })
        .await;
        time.advance_monotonic(Duration::from_secs(10) - Duration::from_nanos(1))
            .unwrap();
        assert!(!sr.refresh_if_stale().await);
        sr.poll_refresh_ahead().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        time.advance_monotonic(Duration::from_nanos(1)).unwrap();
        assert!(sr.refresh_if_stale().await);
        assert_eq!(*sr.load_full(), 1);

        // The read path uses the new successful-refresh timestamp too.
        time.advance_monotonic(Duration::from_secs(10) - Duration::from_nanos(1))
            .unwrap();
        sr.poll_refresh_ahead().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        time.advance_monotonic(Duration::from_nanos(1)).unwrap();
        sr.poll_refresh_ahead().await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn successful_and_forced_refreshes_reset_the_rate_limit() {
        let time = ManualTime::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = ScheduledRefreshable::builder()
            .factory(counting_factory(calls.clone()))
            .timer(Arc::new(time.clone()))
            .min_refresh_interval(Duration::from_secs(10))
            .build()
            .await
            .unwrap();

        assert!(sr.try_refresh_on_miss().await);
        time.advance(Duration::from_secs(10) - Duration::from_nanos(1))
            .unwrap();
        assert!(!sr.try_refresh_on_miss().await);
        time.advance(Duration::from_nanos(1)).unwrap();
        assert!(sr.try_refresh_on_miss().await);

        time.advance(Duration::from_secs(5)).unwrap();
        assert!(sr.refresh().await.unwrap());
        time.advance(Duration::from_secs(10) - Duration::from_nanos(1))
            .unwrap();
        assert!(!sr.try_refresh_on_miss().await);
        time.advance(Duration::from_nanos(1)).unwrap();
        assert!(sr.try_refresh_on_miss().await);
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }

    #[rstest::rstest]
    #[case::backoff_is_longer(10, 30)]
    #[case::rate_limit_is_longer(30, 10)]
    #[tokio::test]
    async fn failed_refresh_waits_for_both_policy_bounds(
        #[case] min_interval_secs: u64,
        #[case] backoff_secs: u64,
    ) {
        let time = ManualTime::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let sr = ScheduledRefreshable::builder()
            .factory(failing_after_first(calls.clone()))
            .timer(Arc::new(time.clone()))
            .ttl(Duration::ZERO)
            .min_refresh_interval(Duration::from_secs(min_interval_secs))
            .failure_backoff(Duration::from_secs(backoff_secs))
            .build()
            .await
            .unwrap();

        assert!(!sr.try_refresh_on_miss().await);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        crate::time::test_support::assert_wall_jumps_ignored(&time, async || {
            assert!(!sr.try_refresh_on_miss().await);
            sr.poll_refresh_ahead().await;
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        })
        .await;
        let wait = Duration::from_secs(min_interval_secs.max(backoff_secs));
        time.advance_monotonic(wait.checked_sub(Duration::from_nanos(1)).unwrap())
            .unwrap();
        assert!(!sr.refresh_if_stale().await);
        sr.poll_refresh_ahead().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        time.advance_monotonic(Duration::from_nanos(1)).unwrap();
        sr.poll_refresh_ahead().await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            *sr.load_full(),
            0,
            "failed reload retains the last good value"
        );
        assert!(!sr.try_refresh_on_miss().await);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "failure restarts the backoff"
        );
    }

    #[tokio::test]
    async fn cold_backoff_doubles_caps_and_recovers() {
        let time = ManualTime::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let sr = ScheduledRefreshable::builder()
            .factory(move || {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if n < 3 {
                        Err(Error::new(
                            crate::error::RetryAdvice::RETRY,
                            "upstream down",
                        ))
                    } else {
                        Ok(n)
                    }
                })
            })
            .timer(Arc::new(time.clone()))
            .cold_backoff(Duration::from_secs(2))
            .failure_backoff(Duration::from_secs(5))
            .min_refresh_interval(Duration::from_secs(20))
            .fallback(999_usize)
            .build()
            .await
            .unwrap();

        for (index, seconds) in [2, 4, 5].into_iter().enumerate() {
            assert!(sr.is_cold());
            time.advance(
                Duration::from_secs(seconds)
                    .checked_sub(Duration::from_nanos(1))
                    .unwrap(),
            )
            .unwrap();
            assert!(!sr.try_refresh_on_miss().await);
            assert_eq!(calls.load(Ordering::SeqCst), index + 1);
            time.advance(Duration::from_nanos(1)).unwrap();
            assert_eq!(sr.try_refresh_on_miss().await, index == 2);
            assert_eq!(calls.load(Ordering::SeqCst), index + 2);
        }
        assert!(!sr.is_cold());
        assert_eq!(*sr.load_full(), 3);
        // Recovery switches from the cold backoff to the warm rate limit.
        time.advance(Duration::from_secs(20) - Duration::from_nanos(1))
            .unwrap();
        assert!(!sr.try_refresh_on_miss().await);
        time.advance(Duration::from_nanos(1)).unwrap();
        assert!(sr.try_refresh_on_miss().await);
    }
}
