use crate::{
    crypto::{
        KeyMatchStrength,
        verifier::{JwsVerifier, KeyMatch, VerifyError},
    },
    platform::MaybeSendBoxFuture,
};

/// The registered JWS `alg` identifiers (RFC 7518 §3.1, `EdDSA` from RFC 8037
/// and its `Ed25519` and `Ed448` variants, `ES256K` from RFC 8812, and
/// `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` from RFC 9964).
const KNOWN_JWS_ALGORITHMS: &[&str] = &[
    "HS256",
    "HS384",
    "HS512",
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "ES256K",
    "PS256",
    "PS384",
    "PS512",
    "EdDSA",
    "Ed25519",
    "Ed448",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "none",
];

/// Maps a JWS header `alg` to a bounded metrics label: a recognised algorithm
/// passes through unchanged, anything else is bucketed as `"other"`.
///
/// The `alg` on a verification comes straight from the (attacker-controlled)
/// JWS header and is recorded even on a miss, so an unbounded label would let a
/// caller supplying arbitrary `alg` values inflate label cardinality and
/// degrade the metrics backend — the same concern that keeps
/// [`enc`/`kid` off the decryptor's labels](crate::crypto::cipher::MetricsAeadDecryptor).
fn alg_label(alg: &str) -> &'static str {
    KNOWN_JWS_ALGORITHMS
        .iter()
        .copied()
        .find(|known| *known == alg)
        .unwrap_or("other")
}

/// A [`JwsVerifier`] wrapper that records a `huskarl.jws.verify` counter for
/// each verification attempt and a `huskarl.jws.refresh` counter for each
/// refresh attempt.
///
/// Optional `metric_labels` are attached to every counter to distinguish
/// multiple wrapped verifiers.
///
/// # Labels
///
/// `huskarl.jws.verify`:
///
/// | Label     | Values                                                                                                                  | Description                              |
/// |-----------|-------------------------------------------------------------------------------------------------------------------------|------------------------------------------|
/// | `alg`     | registered JWS alg (`RS256`, `ES256`, …) or `other`                                                                     | Algorithm from the JWS header            |
/// | `outcome` | `success`, `no_matching_key`, `keys_unavailable`, `ambiguous_key`, `malformed_signature`, `signature_mismatch`, `error` | Verification result                      |
///
/// `huskarl.jws.refresh`:
///
/// | Label     | Values                       | Description                       |
/// |-----------|------------------------------|-----------------------------------|
/// | `outcome` | `refreshed`, `not_refreshed` | Refresh result                    |
///
/// Any configured `metric_labels` are appended to both counters.
///
/// `no_matching_key` and `signature_mismatch` are worth monitoring — elevated
/// rates may indicate key rotation in progress or an attack, as is a spike in
/// `alg` = `other`.
///
/// Note that `not_refreshed` covers "no refresh warranted", "blocked by
/// policy", and "refresh failed" alike — the
/// [`try_refresh`](JwsVerifier::try_refresh) contract does not distinguish
/// them.
///
/// # Example
///
/// ```rust,no_run
/// # use huskarl_core::crypto::verifier::MetricsJwsVerifier;
/// # let my_verifier = (); // your inner `JwsVerifier`
/// let verifier = MetricsJwsVerifier::builder()
///     .inner(my_verifier)
///     .metric_labels(vec![metrics::Label::new("idp", "auth")])
///     .build();
/// # let _ = verifier;
/// ```
#[derive(Debug)]
pub struct MetricsJwsVerifier<V> {
    inner: V,
    metric_labels: Vec<::metrics::Label>,
}

#[bon::bon]
impl<V> MetricsJwsVerifier<V> {
    /// Creates a new [`MetricsJwsVerifier`].
    #[builder]
    pub fn new(
        /// JWS verifier to instrument.
        inner: V,
        /// Extra labels applied to this verifier's metrics.
        #[builder(default)]
        metric_labels: Vec<::metrics::Label>,
    ) -> Self {
        Self {
            inner,
            metric_labels,
        }
    }
}

impl<V> MetricsJwsVerifier<V> {
    /// Returns a reference to the inner verifier.
    pub fn inner(&self) -> &V {
        &self.inner
    }

    /// Unwraps the inner verifier.
    pub fn into_inner(self) -> V {
        self.inner
    }
}

impl<V: JwsVerifier> JwsVerifier for MetricsJwsVerifier<V> {
    fn key_match(&self, key_match: &KeyMatch<'_>) -> Option<KeyMatchStrength> {
        self.inner.key_match(key_match)
    }

    fn verify<'a>(
        &'a self,
        input: &'a [u8],
        signature: &'a [u8],
        key_match: &'a KeyMatch<'a>,
    ) -> MaybeSendBoxFuture<'a, Result<(), VerifyError>> {
        Box::pin(async move {
            let alg = alg_label(key_match.alg);
            let result = self.inner.verify(input, signature, key_match).await;

            let outcome = match &result {
                Ok(()) => "success",
                Err(VerifyError::NoMatchingKey) => "no_matching_key",
                Err(VerifyError::KeysUnavailable) => "keys_unavailable",
                Err(VerifyError::AmbiguousKeyMatch) => "ambiguous_key",
                Err(VerifyError::MalformedSignature { .. }) => "malformed_signature",
                Err(VerifyError::SignatureMismatch) => "signature_mismatch",
                Err(VerifyError::Other { .. }) => "error",
            };

            #[cfg(feature = "tracing")]
            tracing::trace!(
                operation = "huskarl.jws.verify",
                alg,
                outcome,
                "Operation counted"
            );

            if self.metric_labels.is_empty() {
                ::metrics::counter!(
                    "huskarl.jws.verify",
                    "alg" => alg,
                    "outcome" => outcome,
                )
                .increment(1);
            } else {
                let mut labels = Vec::with_capacity(self.metric_labels.len() + 2);
                labels.extend(self.metric_labels.iter().cloned());
                labels.push(::metrics::Label::new("alg", alg));
                labels.push(::metrics::Label::new("outcome", outcome));
                ::metrics::counter!("huskarl.jws.verify", labels).increment(1);
            }

            result
        })
    }

    fn try_refresh(&self) -> MaybeSendBoxFuture<'_, bool> {
        Box::pin(async move {
            let refreshed = self.inner.try_refresh().await;

            let outcome = if refreshed {
                "refreshed"
            } else {
                "not_refreshed"
            };

            #[cfg(feature = "tracing")]
            tracing::trace!(
                operation = "huskarl.jws.refresh",
                outcome,
                "Operation counted"
            );

            if self.metric_labels.is_empty() {
                ::metrics::counter!(
                    "huskarl.jws.refresh",
                    "outcome" => outcome,
                )
                .increment(1);
            } else {
                let mut labels = Vec::with_capacity(self.metric_labels.len() + 1);
                labels.extend(self.metric_labels.iter().cloned());
                labels.push(::metrics::Label::new("outcome", outcome));
                ::metrics::counter!("huskarl.jws.refresh", labels).increment(1);
            }

            refreshed
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_algorithms_pass_through() {
        for alg in [
            "HS256",
            "RS256",
            "ES256",
            "ES256K",
            "PS512",
            "EdDSA",
            "Ed25519",
            "Ed448",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "none",
        ] {
            assert_eq!(alg_label(alg), alg);
        }
    }

    #[test]
    fn unknown_algorithms_bucket_to_other() {
        assert_eq!(alg_label("RS999"), "other");
        assert_eq!(alg_label(""), "other");
        assert_eq!(alg_label("rs256"), "other");
        assert_eq!(alg_label("' OR 1=1--"), "other");
    }
}
