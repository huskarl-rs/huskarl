use std::{borrow::Cow, sync::Arc};

use crate::{
    crypto::{
        KeyMatchStrength,
        cipher::{
            AeadDecryptor, AeadEncryptor, AeadEncryptorSelector, AeadOutput, CipherMatch,
            DecryptError,
        },
    },
    error::Error,
    platform::MaybeSendBoxFuture,
};

/// An [`AeadEncryptorSelector`] wrapper that records a `huskarl.aead.select`
/// counter for each key selection and a `huskarl.aead.encrypt` counter for
/// each encryption.
///
/// Wrap your cipher's encrypt side to instrument encryptions per key — under
/// rotation, the `kid` label shows traffic moving to the new key. Both `kid`
/// labels are read off the frozen snapshot itself, so a rotation landing
/// mid-operation cannot mislabel a count. Select and encrypt need not be 1:1:
/// a caller may hold one snapshot across many encryptions.
///
/// # Labels
///
/// `huskarl.aead.select`:
///
/// | Label     | Values                            | Description                        |
/// |-----------|-----------------------------------|------------------------------------|
/// | `kid`     | registered key ID, or `(none)`    | Key the selection resolved to      |
///
/// `huskarl.aead.encrypt`:
///
/// | Label     | Values                            | Description                        |
/// |-----------|-----------------------------------|------------------------------------|
/// | `kid`     | registered key ID, or `(none)`    | Key that performed the encryption  |
/// | `outcome` | `success`, `error`                | Encryption result                  |
///
/// Any configured `metric_labels` are appended to both counters.
///
/// The `kid` names a key you registered, so its cardinality is bounded by
/// your keyset — unlike the wire-supplied [`CipherMatch`] values kept off
/// [`MetricsAeadDecryptor`]'s labels.
///
/// [`AeadDecryptor`] passes through untouched, so wrapping a full
/// [`AeadCipher`](crate::crypto::cipher::AeadCipher) preserves both
/// directions; pair with [`MetricsAeadDecryptor`] to instrument decryption.
///
/// [`MetricsAeadDecryptor`]: crate::crypto::cipher::MetricsAeadDecryptor
///
/// # Example
///
/// ```rust,no_run
/// # use huskarl_core::crypto::cipher::MetricsAeadEncryptorSelector;
/// # use huskarl_core::crypto::seal::AeadV1Sealer;
/// # let my_cipher = (); // your inner `AeadCipher` / `AeadEncryptorSelector`
/// let sealer = AeadV1Sealer::new(
///     MetricsAeadEncryptorSelector::builder()
///         .inner(my_cipher)
///         .metric_labels(vec![metrics::Label::new("purpose", "session-cookie")])
///         .build(),
/// );
/// # let _ = sealer;
/// ```
#[derive(Debug)]
pub struct MetricsAeadEncryptorSelector<S> {
    inner: S,
    metric_labels: Arc<[::metrics::Label]>,
}

#[bon::bon]
impl<S> MetricsAeadEncryptorSelector<S> {
    /// Creates a new [`MetricsAeadEncryptorSelector`].
    #[builder]
    pub fn new(
        /// Encryptor selector to instrument.
        inner: S,
        /// Extra labels applied to this selector's metrics.
        #[builder(default)]
        metric_labels: Vec<::metrics::Label>,
    ) -> Self {
        Self {
            inner,
            metric_labels: Arc::from(metric_labels),
        }
    }
}

impl<S> MetricsAeadEncryptorSelector<S> {
    /// Returns a reference to the inner selector.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Unwraps the inner selector.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AeadEncryptorSelector> AeadEncryptorSelector for MetricsAeadEncryptorSelector<S> {
    fn select_encryptor(&self) -> MaybeSendBoxFuture<'_, Arc<dyn AeadEncryptor>> {
        Box::pin(async move {
            let snapshot = self.inner.select_encryptor().await;
            let kid = kid_label(snapshot.as_ref());

            #[cfg(feature = "tracing")]
            tracing::trace!(
                operation = "huskarl.aead.select",
                kid = kid.as_str(),
                "Operation counted"
            );

            if self.metric_labels.is_empty() {
                ::metrics::counter!(
                    "huskarl.aead.select",
                    "kid" => kid,
                )
                .increment(1);
            } else {
                let mut labels = Vec::with_capacity(self.metric_labels.len() + 1);
                labels.extend(self.metric_labels.iter().cloned());
                labels.push(::metrics::Label::new("kid", kid));
                ::metrics::counter!("huskarl.aead.select", labels).increment(1);
            }

            Arc::new(MetricsAeadEncryptor {
                inner: snapshot,
                metric_labels: Arc::clone(&self.metric_labels),
            }) as Arc<dyn AeadEncryptor>
        })
    }
}

impl<S: AeadDecryptor> AeadDecryptor for MetricsAeadEncryptorSelector<S> {
    fn cipher_match(&self, m: &CipherMatch<'_>) -> Option<KeyMatchStrength> {
        self.inner.cipher_match(m)
    }

    fn decrypt<'a>(
        &'a self,
        cipher_match: Option<&'a CipherMatch<'a>>,
        nonce: &'a [u8],
        ciphertext: &'a [u8],
        tag: &'a [u8],
        aad: &'a [u8],
    ) -> MaybeSendBoxFuture<'a, Result<Vec<u8>, DecryptError>> {
        self.inner
            .decrypt(cipher_match, nonce, ciphertext, tag, aad)
    }

    fn try_refresh(&self) -> MaybeSendBoxFuture<'_, bool> {
        self.inner.try_refresh()
    }
}

/// The `kid` label for a snapshot: its registered key ID, or `(none)`.
fn kid_label(snapshot: &dyn AeadEncryptor) -> String {
    snapshot
        .key_id()
        .map_or_else(|| "(none)".to_owned(), Cow::into_owned)
}

/// The counting snapshot handed out by [`MetricsAeadEncryptorSelector`]: it
/// reads the `kid` label off its own frozen snapshot, so the key it names is
/// exactly the key that encrypted.
#[derive(Debug)]
struct MetricsAeadEncryptor {
    inner: Arc<dyn AeadEncryptor>,
    metric_labels: Arc<[::metrics::Label]>,
}

impl AeadEncryptor for MetricsAeadEncryptor {
    fn enc_algorithm(&self) -> Cow<'_, str> {
        self.inner.enc_algorithm()
    }

    fn key_id(&self) -> Option<Cow<'_, str>> {
        self.inner.key_id()
    }

    fn encrypt<'a>(
        &'a self,
        plaintext: &'a [u8],
        aad: &'a [u8],
    ) -> MaybeSendBoxFuture<'a, Result<AeadOutput, Error>> {
        Box::pin(async move {
            let result = self.inner.encrypt(plaintext, aad).await;

            let outcome = if result.is_ok() { "success" } else { "error" };
            let kid = kid_label(self.inner.as_ref());

            #[cfg(feature = "tracing")]
            tracing::trace!(
                operation = "huskarl.aead.encrypt",
                kid = kid.as_str(),
                outcome,
                "Operation counted"
            );

            if self.metric_labels.is_empty() {
                ::metrics::counter!(
                    "huskarl.aead.encrypt",
                    "kid" => kid,
                    "outcome" => outcome,
                )
                .increment(1);
            } else {
                let mut labels = Vec::with_capacity(self.metric_labels.len() + 2);
                labels.extend(self.metric_labels.iter().cloned());
                labels.push(::metrics::Label::new("kid", kid));
                labels.push(::metrics::Label::new("outcome", outcome));
                ::metrics::counter!("huskarl.aead.encrypt", labels).increment(1);
            }

            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct MockEncryptor;

    impl AeadEncryptor for MockEncryptor {
        fn enc_algorithm(&self) -> Cow<'_, str> {
            "A256GCM".into()
        }

        fn key_id(&self) -> Option<Cow<'_, str>> {
            Some("kid-1".into())
        }

        fn encrypt<'a>(
            &'a self,
            plaintext: &'a [u8],
            _aad: &'a [u8],
        ) -> MaybeSendBoxFuture<'a, Result<AeadOutput, Error>> {
            Box::pin(async move {
                Ok(AeadOutput {
                    nonce: vec![1],
                    ciphertext: plaintext.to_vec(),
                    tag: vec![2],
                })
            })
        }
    }

    #[derive(Debug)]
    struct MockKey {
        inner: Arc<MockEncryptor>,
    }

    impl AeadEncryptorSelector for MockKey {
        fn select_encryptor(&self) -> MaybeSendBoxFuture<'_, Arc<dyn AeadEncryptor>> {
            let snapshot: Arc<dyn AeadEncryptor> = self.inner.clone();
            Box::pin(async move { snapshot })
        }
    }

    #[tokio::test]
    async fn snapshot_passes_through_metadata_and_output() {
        let selector = MetricsAeadEncryptorSelector::builder()
            .inner(MockKey {
                inner: Arc::new(MockEncryptor),
            })
            .metric_labels(vec![::metrics::Label::new("purpose", "test")])
            .build();

        let snapshot = selector.select_encryptor().await;
        assert_eq!(snapshot.enc_algorithm(), "A256GCM");
        assert_eq!(snapshot.key_id().as_deref(), Some("kid-1"));

        let output = snapshot.encrypt(b"hello", b"aad").await.unwrap();
        assert_eq!(output.ciphertext, b"hello");
        assert_eq!(output.nonce, vec![1]);
        assert_eq!(output.tag, vec![2]);
    }
}
