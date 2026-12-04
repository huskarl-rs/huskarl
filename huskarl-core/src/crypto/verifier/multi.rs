use std::sync::Arc;

use futures_util::future::join_all;
use snafu::prelude::*;

use crate::{
    crypto::{
        KeyMatchStrength,
        verifier::{CreateVerifierError, JwsVerifier, JwsVerifierPlatform, KeyMatch, VerifyError},
    },
    error::Error,
    jwk::PublicJwks,
    platform::MaybeSendBoxFuture,
};

/// The cause of a multi-key verifier construction failure.
#[derive(Debug, snafu::Snafu, huskarl_macros::Classify)]
#[non_exhaustive]
pub(crate) enum MultiVerifierError {
    /// A JWK could not be turned into a verifier.
    #[snafu(display("creating verifier from JWK"))]
    #[classify(with = MultiVerifierError::origin_from_the_factory)]
    CreatingVerifier {
        /// The underlying error.
        source: CreateVerifierError,
    },
    /// The JWKS contains no keys.
    #[snafu(display("JWKS contains no keys"))]
    #[classify(no)]
    EmptyJwks,
    /// The JWKS contains keys, but none can produce a verifier.
    #[snafu(display(
        "JWKS contains no usable verification keys ({unsupported} unsupported, {invalid} invalid)"
    ))]
    #[classify(no)]
    NoSupportedKeys {
        /// Keys skipped because their type, algorithm, or use is unsupported.
        unsupported: usize,
        /// Keys skipped because their key material is invalid.
        invalid: usize,
    },
}

impl MultiVerifierError {
    /// Propagates classifications nested inside [`CreateVerifierError`].
    fn origin_from_the_factory(
        source: &CreateVerifierError,
    ) -> crate::error::propagation::Origin<'_> {
        use crate::error::propagation::Origin;

        match source {
            CreateVerifierError::UnsupportedKey { source: verdict }
            | CreateVerifierError::InvalidKey { source: verdict }
            | CreateVerifierError::Other { source: verdict } => Origin::Propagates(verdict),
            // This leaf establishes a terminal configuration failure.
            CreateVerifierError::MissingJwksUri => {
                Origin::Establishes(crate::error::RetryAdvice::No.into())
            }
        }
    }
}

/// A [`JwsVerifier`] that holds multiple keys and applies RFC 7517 key selection semantics.
///
/// Key selection follows [`KeyMatchStrength`] priority:
/// - A [`ByKeyId`](KeyMatchStrength::ByKeyId) match (algorithm + kid) is definitive — that
///   key is used exclusively.
/// - Multiple [`ByAlgorithm`](KeyMatchStrength::ByAlgorithm) matches are ambiguous; returns
///   [`AmbiguousKeyMatch`](VerifyError::AmbiguousKeyMatch) unless
///   [`try_all_on_ambiguous_match`](Self::try_all_on_ambiguous_match) is set, in which case
///   each candidate is tried in order.
/// - A single `ByAlgorithm` match is used directly.
///
/// For a JWKS-backed verifier with automatic refresh and retry wrapped around
/// this type, use [`JwksSource`](crate::jwk::JwksSource); construct
/// `MultiKeyVerifier` directly only for a custom stack.
#[derive(Debug)]
pub struct MultiKeyVerifier {
    verifiers: Vec<Arc<dyn JwsVerifier>>,
    try_all_on_ambiguous_match: bool,
}

enum GetVerifierResult {
    ByKeyId(Arc<dyn JwsVerifier>),
    ByAlgorithm(Vec<Arc<dyn JwsVerifier>>),
    None,
}

impl GetVerifierResult {
    fn key_match_strength(&self) -> Option<KeyMatchStrength> {
        match self {
            Self::ByKeyId(_) => Some(KeyMatchStrength::ByKeyId),
            Self::ByAlgorithm(_) => Some(KeyMatchStrength::ByAlgorithm),
            Self::None => None,
        }
    }
}

impl MultiKeyVerifier {
    /// Creates a `MultiKeyVerifier` from an explicit list of verifiers.
    #[must_use]
    pub fn new(verifiers: Vec<Arc<dyn JwsVerifier>>) -> Self {
        Self {
            verifiers,
            try_all_on_ambiguous_match: false,
        }
    }

    /// Builds a `MultiKeyVerifier` from a JWKS document.
    ///
    /// Skips individual unsupported or invalid keys so one bad entry cannot
    /// poison good keys in the same document. Fails if no usable keys remain,
    /// so startup fails fast and a refreshing stack keeps its previous keys
    /// instead of replacing them with an empty set.
    /// With the `metrics` feature enabled, increments the
    /// `huskarl.jws.jwks_key_skipped` counter (`reason` = `"unsupported"` or
    /// `"invalid"`) for each skipped key on every call — in a refreshing stack
    /// this counts skipped keys per refresh, not distinct keys.
    ///
    /// This is a general-purpose constructor with no key-count limit: it may be
    /// fed from a trusted source (a KMS, an enclave, a local file) as well as a
    /// remote JWKS. Bounding the key count of an untrusted, remotely-fetched
    /// document is the fetcher's job — see [`JwksSource`](crate::jwk::JwksSource).
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `jwks.keys` is empty,
    /// - every key in `jwks.keys` is unsupported or invalid, or
    /// - a platform backend error occurs while constructing a verifier.
    pub async fn from_jwks(
        jwks: &PublicJwks,
        platform: &dyn JwsVerifierPlatform,
    ) -> Result<Self, Error> {
        Self::from_jwks_with_dropped(jwks, platform, 0).await
    }

    /// Builds a `MultiKeyVerifier` from a `PublicJwks`, counting keys dropped
    /// during `Jwks -> PublicJwks` conversion (such as symmetric `oct` or
    /// unknown-`kty` entries) as unsupported.
    pub(crate) async fn from_jwks_with_dropped(
        jwks: &PublicJwks,
        platform: &dyn JwsVerifierPlatform,
        dropped_unsupported: usize,
    ) -> Result<Self, Error> {
        if jwks.keys.is_empty() {
            return if dropped_unsupported > 0 {
                record_skipped_keys(dropped_unsupported, 0);
                Err(MultiVerifierError::NoSupportedKeys {
                    unsupported: dropped_unsupported,
                    invalid: 0,
                }
                .into())
            } else {
                Err(MultiVerifierError::EmptyJwks.into())
            };
        }

        let results = join_all(
            jwks.keys
                .iter()
                .map(|jwk| platform.create_verifier_from_jwk(jwk.clone())),
        )
        .await;

        let mut verifiers = Vec::with_capacity(results.len());
        let mut unsupported = dropped_unsupported;
        let mut invalid = 0usize;

        for (jwk, result) in jwks.keys.iter().zip(results) {
            match result {
                Ok(v) => verifiers.push(v),
                Err(CreateVerifierError::UnsupportedKey { source }) => {
                    unsupported += 1;
                    #[cfg(feature = "tracing")]
                    tracing::debug!(
                        kid = jwk.kid.as_deref(),
                        error = %source,
                        "Skipping unsupported key in JWKS"
                    );
                    #[cfg(not(feature = "tracing"))]
                    let _ = (jwk, source);
                }
                Err(CreateVerifierError::InvalidKey { source }) => {
                    invalid += 1;
                    #[cfg(feature = "tracing")]
                    tracing::warn!(
                        kid = jwk.kid.as_deref(),
                        error = %source,
                        "Skipping invalid key in JWKS"
                    );
                    #[cfg(not(feature = "tracing"))]
                    let _ = (jwk, source);
                }
                Err(e) => {
                    return Err(e).context(CreatingVerifierSnafu).map_err(Error::from);
                }
            }
        }

        record_skipped_keys(unsupported, invalid);

        if verifiers.is_empty() {
            return Err(MultiVerifierError::NoSupportedKeys {
                unsupported,
                invalid,
            }
            .into());
        }

        Ok(Self {
            verifiers,
            try_all_on_ambiguous_match: false,
        })
    }

    /// Configures whether to try all matching keys when no `kid` is present and multiple
    /// keys match by algorithm.
    ///
    /// When `false` (the default), multiple algorithm matches without a `kid` return
    /// [`AmbiguousKeyMatch`](VerifyError::AmbiguousKeyMatch). When `true`, each candidate
    /// is tried in order and the first success is accepted.
    #[must_use]
    pub fn try_all_on_ambiguous_match(mut self, value: bool) -> Self {
        self.try_all_on_ambiguous_match = value;
        self
    }

    async fn dispatch_verify(
        &self,
        input: &[u8],
        signature: &[u8],
        key_match: &KeyMatch<'_>,
    ) -> Result<(), VerifyError> {
        if self.verifiers.is_empty() {
            return Err(VerifyError::KeysUnavailable);
        }

        let by_algorithm_verifiers = match self.get_verifier(key_match) {
            GetVerifierResult::ByKeyId(verifier) => {
                return verifier.verify(input, signature, key_match).await;
            }
            GetVerifierResult::ByAlgorithm(verifiers) => verifiers,
            GetVerifierResult::None => return Err(VerifyError::NoMatchingKey),
        };

        if by_algorithm_verifiers.len() > 1 && !self.try_all_on_ambiguous_match {
            return Err(VerifyError::AmbiguousKeyMatch);
        }

        let mut last_retryable = None;
        let mut last_non_retryable = None;
        for verifier in by_algorithm_verifiers {
            match verifier.verify(input, signature, key_match).await {
                Ok(()) => return Ok(()),
                // NoMatchingKey means the verifier didn't attempt verification —
                // it is the implicit fallback, not a result to prefer over others.
                Err(VerifyError::NoMatchingKey) => {}
                Err(e) => {
                    if e.is_retryable() {
                        last_retryable = Some(e);
                    } else {
                        last_non_retryable = Some(e);
                    }
                }
            }
        }

        // Prefer a definitive result from a verifier that checked the signature
        // over a retryable failure from one that could not. This also prevents
        // untrusted tokens from turning a partial cold-keyset failure into a 500.
        Err(last_non_retryable
            .or(last_retryable)
            .unwrap_or(VerifyError::NoMatchingKey))
    }

    fn get_verifier(&self, key_match: &KeyMatch) -> GetVerifierResult {
        let mut by_algorithm_verifiers: Vec<Arc<dyn JwsVerifier>> = Vec::new();

        for verifier in &self.verifiers {
            match verifier.key_match(key_match) {
                Some(KeyMatchStrength::ByKeyId) => {
                    return GetVerifierResult::ByKeyId(verifier.clone());
                }
                Some(KeyMatchStrength::ByAlgorithm) => {
                    by_algorithm_verifiers.push(verifier.clone());
                }
                None => {}
            }
        }

        if by_algorithm_verifiers.is_empty() {
            GetVerifierResult::None
        } else {
            GetVerifierResult::ByAlgorithm(by_algorithm_verifiers)
        }
    }
}

impl JwsVerifier for MultiKeyVerifier {
    fn key_match(&self, key_match: &KeyMatch<'_>) -> Option<KeyMatchStrength> {
        self.get_verifier(key_match).key_match_strength()
    }

    fn verify<'a>(
        &'a self,
        input: &'a [u8],
        signature: &'a [u8],
        key_match: &'a KeyMatch<'a>,
    ) -> MaybeSendBoxFuture<'a, Result<(), VerifyError>> {
        Box::pin(self.dispatch_verify(input, signature, key_match))
    }

    fn try_refresh(&self) -> MaybeSendBoxFuture<'_, bool> {
        Box::pin(async move {
            join_all(self.verifiers.iter().map(JwsVerifier::try_refresh))
                .await
                .into_iter()
                .any(|b| b)
        })
    }
}

fn record_skipped_keys(unsupported: usize, invalid: usize) {
    #[cfg(feature = "metrics")]
    {
        if unsupported > 0 {
            ::metrics::counter!("huskarl.jws.jwks_key_skipped", "reason" => "unsupported")
                .increment(u64::try_from(unsupported).unwrap_or(u64::MAX));
        }
        if invalid > 0 {
            ::metrics::counter!("huskarl.jws.jwks_key_skipped", "reason" => "invalid")
                .increment(u64::try_from(invalid).unwrap_or(u64::MAX));
        }
    }
    #[cfg(not(feature = "metrics"))]
    let _ = (unsupported, invalid);
}

#[cfg(test)]
mod verdict_propagation {
    use super::*;
    use crate::error::RetryAdvice;

    // Verifier construction must preserve a factory's classification.
    #[test]
    fn a_factory_verdict_survives_verifier_construction() {
        let upstream = Error::propagate(
            crate::error::propagation::Classification::judged(
                RetryAdvice::retry_after(crate::platform::Duration::from_secs(5)),
                crate::oauth_error::OAuthError::new("temporarily_unavailable"),
            ),
            "verifier factory failed",
        );
        let expected = upstream.classification();

        let err = Error::from(MultiVerifierError::CreatingVerifier {
            source: CreateVerifierError::Other { source: upstream },
        });

        assert_eq!(err.classification(), expected);
    }

    // Preserve the classification even on the normally filtered variant.
    #[test]
    fn an_unsupported_key_propagates_instead_of_reclassifying() {
        let upstream = Error::new(RetryAdvice::RETRY, "unsupported by the backend");

        let err = Error::from(MultiVerifierError::CreatingVerifier {
            source: CreateVerifierError::UnsupportedKey { source: upstream },
        });

        assert_eq!(err.retry_advice(), RetryAdvice::RETRY);
    }

    // Preserve the classification on InvalidKey as well.
    #[test]
    fn an_invalid_key_propagates_instead_of_reclassifying() {
        let upstream = Error::new(RetryAdvice::No, "malformed key material");

        let err = Error::from(MultiVerifierError::CreatingVerifier {
            source: CreateVerifierError::InvalidKey { source: upstream },
        });

        assert_eq!(err.retry_advice(), RetryAdvice::No);
    }

    // A missing URI is a terminal configuration failure.
    #[test]
    fn a_missing_jwks_uri_is_configuration() {
        let err = Error::from(MultiVerifierError::CreatingVerifier {
            source: CreateVerifierError::MissingJwksUri,
        });
        assert_eq!(err.retry_advice(), RetryAdvice::No);
    }
}

#[cfg(test)]
mod jwks_tests {
    use super::*;
    use crate::{
        error::RetryAdvice,
        jwk::{EcPublicKey, PublicJwk},
    };

    fn sample_jwk(kid: &str) -> PublicJwk {
        PublicJwk::builder()
            .key(
                EcPublicKey::builder()
                    .crv("P-256")
                    .x(vec![1u8; 32])
                    .y(vec![2u8; 32])
                    .build(),
            )
            .kid(kid)
            .build()
    }

    #[derive(Debug)]
    struct FixedVerifier {
        kid: String,
    }

    impl JwsVerifier for FixedVerifier {
        fn key_match(&self, key_match: &KeyMatch<'_>) -> Option<KeyMatchStrength> {
            key_match.strength_for(&["ES256"], Some(&self.kid))
        }

        fn verify<'a>(
            &'a self,
            _input: &'a [u8],
            _signature: &'a [u8],
            _key_match: &'a KeyMatch<'a>,
        ) -> MaybeSendBoxFuture<'a, Result<(), VerifyError>> {
            Box::pin(async { Ok(()) })
        }
    }

    /// Routes keys by `kid` prefix: `"ok-"` succeeds, `"unsupported-"` returns
    /// `UnsupportedKey`, `"invalid-"` returns `InvalidKey`, `"boom-"` returns `Other`.
    #[derive(Debug)]
    struct KidRoutingPlatform;

    impl JwsVerifierPlatform for KidRoutingPlatform {
        fn create_verifier_from_jwk(
            &self,
            jwk: PublicJwk,
        ) -> MaybeSendBoxFuture<'static, Result<Arc<dyn JwsVerifier>, CreateVerifierError>>
        {
            let kid = jwk.kid.unwrap_or_default();
            Box::pin(async move {
                if kid.starts_with("ok-") {
                    Ok(Arc::new(FixedVerifier { kid }) as Arc<dyn JwsVerifier>)
                } else if kid.starts_with("unsupported-") {
                    Err(CreateVerifierError::UnsupportedKey {
                        source: Error::new(RetryAdvice::No, "unsupported alg"),
                    })
                } else if kid.starts_with("invalid-") {
                    Err(CreateVerifierError::InvalidKey {
                        source: Error::new(RetryAdvice::No, "bad point"),
                    })
                } else {
                    Err(CreateVerifierError::Other {
                        source: Error::new(RetryAdvice::RETRY, "backend unavailable"),
                    })
                }
            })
        }

        fn supported_signature_algorithms(&self) -> &[&str] {
            &["ES256"]
        }
    }

    #[tokio::test]
    async fn from_jwks_rejects_empty_input() {
        let err = MultiKeyVerifier::from_jwks(&PublicJwks::new(vec![]), &KidRoutingPlatform)
            .await
            .unwrap_err();
        assert!(matches!(
            err.cause().downcast_ref::<MultiVerifierError>(),
            Some(MultiVerifierError::EmptyJwks)
        ));
        assert_eq!(err.retry_advice(), RetryAdvice::No);
    }

    #[tokio::test]
    async fn from_jwks_returns_no_supported_keys_when_all_skipped() {
        let jwks = PublicJwks::new(vec![
            sample_jwk("unsupported-1"),
            sample_jwk("unsupported-2"),
            sample_jwk("invalid-1"),
        ]);
        let err = MultiKeyVerifier::from_jwks(&jwks, &KidRoutingPlatform)
            .await
            .unwrap_err();
        assert!(matches!(
            err.cause().downcast_ref::<MultiVerifierError>(),
            Some(MultiVerifierError::NoSupportedKeys {
                unsupported: 2,
                invalid: 1,
            })
        ));
        assert_eq!(err.retry_advice(), RetryAdvice::No);
    }

    #[tokio::test]
    async fn from_jwks_skips_bad_and_unsupported_keys_when_valid_keys_exist() {
        let jwks = PublicJwks::new(vec![
            sample_jwk("unsupported-1"),
            sample_jwk("invalid-1"),
            sample_jwk("ok-1"),
        ]);
        let verifier = MultiKeyVerifier::from_jwks(&jwks, &KidRoutingPlatform)
            .await
            .unwrap();
        verifier
            .verify(
                b"in",
                b"sig",
                &KeyMatch::builder().alg("ES256").kid("ok-1").build(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn from_jwks_propagates_backend_other_errors() {
        let jwks = PublicJwks::new(vec![sample_jwk("ok-1"), sample_jwk("boom-1")]);
        let err = MultiKeyVerifier::from_jwks(&jwks, &KidRoutingPlatform)
            .await
            .unwrap_err();
        assert_eq!(err.retry_advice(), RetryAdvice::RETRY);
    }

    #[tokio::test]
    async fn empty_multi_key_verifier_returns_keys_unavailable() {
        let verifier = MultiKeyVerifier::new(vec![]);
        let err = verifier
            .verify(b"in", b"sig", &KeyMatch::builder().alg("ES256").build())
            .await
            .unwrap_err();
        assert!(matches!(err, VerifyError::KeysUnavailable));
        assert!(err.is_retryable());
    }

    #[tokio::test]
    async fn nested_empty_verifier_does_not_turn_miss_into_keys_unavailable() {
        let empty = Arc::new(MultiKeyVerifier::new(vec![])) as Arc<dyn JwsVerifier>;
        let valid = Arc::new(FixedVerifier {
            kid: "ok-1".to_string(),
        }) as Arc<dyn JwsVerifier>;
        let outer = MultiKeyVerifier::new(vec![empty, valid]);

        // Miss against a different kid is NoMatchingKey (4xx), not KeysUnavailable (5xx).
        let err = outer
            .verify(
                b"in",
                b"sig",
                &KeyMatch::builder().alg("ES256").kid("other").build(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, VerifyError::NoMatchingKey));
    }

    #[cfg(feature = "metrics")]
    mod metrics_tests {
        use std::{
            collections::HashMap,
            sync::{
                Arc, Mutex,
                atomic::{AtomicU64, Ordering},
            },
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
            fn skipped(&self, reason: &str) -> u64 {
                self.0
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(key, _)| {
                        key.name() == "huskarl.jws.jwks_key_skipped"
                            && key
                                .labels()
                                .any(|l| l.key() == "reason" && l.value() == reason)
                    })
                    .map(|(_, count)| count.0.load(Ordering::SeqCst))
                    .sum()
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn counts_skipped_unsupported_and_invalid_keys() {
            let capture = Capture::default();
            let _guard = metrics::set_default_local_recorder(&capture);

            let jwks = PublicJwks::new(vec![
                sample_jwk("unsupported-1"),
                sample_jwk("invalid-1"),
                sample_jwk("invalid-2"),
                sample_jwk("ok-1"),
            ]);
            MultiKeyVerifier::from_jwks_with_dropped(&jwks, &KidRoutingPlatform, 1)
                .await
                .unwrap();

            assert_eq!(capture.skipped("unsupported"), 2);
            assert_eq!(capture.skipped("invalid"), 2);
        }

        #[tokio::test(flavor = "current_thread")]
        async fn counts_dropped_keys_when_no_public_keys_remain() {
            let capture = Capture::default();
            let _guard = metrics::set_default_local_recorder(&capture);

            let err = MultiKeyVerifier::from_jwks_with_dropped(
                &PublicJwks::new(vec![]),
                &KidRoutingPlatform,
                3,
            )
            .await
            .unwrap_err();
            assert!(matches!(
                err.cause().downcast_ref::<MultiVerifierError>(),
                Some(MultiVerifierError::NoSupportedKeys {
                    unsupported: 3,
                    invalid: 0,
                })
            ));

            assert_eq!(capture.skipped("unsupported"), 3);
            assert_eq!(capture.skipped("invalid"), 0);
        }
    }
}
