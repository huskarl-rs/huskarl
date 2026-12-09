//! Cryptographic interfaces and definitions.
//!
//! Many OAuth 2.0 grants and auxiliary interfaces require cryptographic
//! operations to ensure properties such as integrity, authentication,
//! confidentiality, and non-repudiation.
//!
//! This module holds the signing ([`signer`]), verification ([`verifier`]), and
//! encryption ([`cipher`]) traits, plus the shared key-matching types
//! ([`KeyMatchStrength`]); [`seal`] is a convenience layer over [`cipher`] for
//! self-contained bundles. Concrete implementations live in platform crates.
//!
//! Each base trait comes with a family of composable wrappers (multi-key,
//! refreshable, scheduled-refresh, retrying) that decorate it without changing
//! its interface. See [composing crypto
//! strategies](crate::_docs::explanation::crypto_strategies) for how they stack.
//!
//! # Refresh metrics
//!
//! With the `metrics` feature enabled, [`signer::ScheduledRefreshSigner`],
//! [`verifier::ScheduledRefreshVerifier`], [`cipher::ScheduledRefreshCipher`],
//! and [`crate::jwk::JwksSource`] emit the `huskarl.crypto.refresh` counter on
//! refresh activity. Each builder accepts optional `metric_labels` (extra
//! `metrics::Label` values attached to every emitted counter) so callers can
//! distinguish multiple sources. Label values must come from bounded
//! application configuration, never request headers.
//!
//! Each counter has two built-in labels, plus any configured `metric_labels`:
//!
//! | Label | Values |
//! | --- | --- |
//! | `trigger` | `read` (use of the source), `stale` (manual staleness poll), `miss` (key-miss or cold-start recovery), `forced` (explicit refresh) |
//! | `outcome` | Defined below |
//!
//! | Outcome | Meaning |
//! | --- | --- |
//! | `success` | A factory reload completed successfully |
//! | `failure` | A factory reload returned an error |
//! | `skipped` | TTL, minimum interval, or backoff prevented an attempt |
//! | `adopted` | A waiting caller adopted another caller's successful reload |
//! | `in_flight` | A read passed the policy pre-check but found a reload running or already published |
//!
//! Initial construction and cancelled reloads do not count as `success` or
//! `failure`. Ordinary reads of a fresh snapshot count as `skipped`. Reads during
//! a reload can also count as `skipped` when its claimed attempt triggers the
//! policy pre-check, so `in_flight` does not count every concurrent read.
//! Forced refreshes bypass policy and report `success`, `failure`, or `adopted`.
//! Only `success` and `failure` count completed factory reloads.
//!
//! On [`verifier::ScheduledRefreshVerifier`] and [`crate::jwk::JwksSource`],
//! `metric_labels` are also attached to `huskarl.jws.cold_start` and
//! `huskarl.jws.jwks_key_skipped`.

pub mod cipher;
pub(crate) mod refreshable;
pub mod seal;
pub mod signer;
pub mod verifier;

/// States how well a particular key matched the selection criteria from a JOSE header.
///
/// Used by both JWS verifiers and JWE ciphers to express the strength of a key match,
/// allowing multi-key types to prefer exact matches over algorithm-only matches.
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum KeyMatchStrength {
    /// Both the algorithm and the key ID match exactly.
    ByKeyId,
    /// The algorithm matches but the key ID was not used for matching — either
    /// the header has no `kid`, or this key has no `kid` registered.
    ByAlgorithm,
}

/// The shared `kid` half of the key-matching rules, applied after the
/// algorithm has already been found compatible: both sides present and equal
/// is a `ByKeyId` match, both present and different is a mismatch, and a
/// `kid` missing on either side falls back to `ByAlgorithm`.
pub(crate) fn kid_match_strength(
    requested: Option<&str>,
    registered: Option<&str>,
) -> Option<KeyMatchStrength> {
    match (requested, registered) {
        (Some(requested), Some(registered)) => {
            (requested == registered).then_some(KeyMatchStrength::ByKeyId)
        }
        _ => Some(KeyMatchStrength::ByAlgorithm),
    }
}

#[cfg(all(test, feature = "metrics"))]
pub(crate) mod test_metrics {
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, Ordering},
        },
    };

    use metrics::{
        Counter, CounterFn, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
    };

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
    pub(crate) struct Capture(Mutex<HashMap<Key, Arc<Count>>>);

    impl Recorder for Capture {
        fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
            Counter::from_arc(
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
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
        pub(crate) fn count(&self, metric: &str, labels: &[(&str, &str)]) -> u64 {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|(key, _)| {
                    key.name() == metric
                        && labels.iter().all(|(name, value)| {
                            key.labels()
                                .any(|l| l.key() == *name && l.value() == *value)
                        })
                })
                .map(|(_, count)| count.0.load(Ordering::SeqCst))
                .sum()
        }

        pub(crate) fn total(&self) -> u64 {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .values()
                .map(|count| count.0.load(Ordering::SeqCst))
                .sum()
        }
    }
}
