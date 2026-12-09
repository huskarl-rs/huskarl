use std::sync::Arc;

use huskarl_core::{
    crypto::verifier::{CreateVerifierError, JwsVerifier, JwsVerifierPlatform},
    jwk,
    platform::MaybeSendBoxFuture,
};

use crate::asymmetric::verifier::AsymmetricPublicKey;

/// A verifier platform that takes public JWK material and returns a native-rust
/// [`JwsVerifier`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeVerifierPlatform;

impl JwsVerifierPlatform for NativeVerifierPlatform {
    fn create_verifier_from_jwk(
        &self,
        jwk: jwk::PublicJwk,
    ) -> MaybeSendBoxFuture<'static, Result<Arc<dyn JwsVerifier>, CreateVerifierError>> {
        let key = AsymmetricPublicKey::from_jwk_typed(jwk);

        Box::pin(async {
            key.map(|k| Arc::new(k) as Arc<dyn JwsVerifier>)
                .map_err(CreateVerifierError::from)
        })
    }

    fn supported_signature_algorithms(&self) -> &[&str] {
        crate::asymmetric::verifier::SUPPORTED_SIGNATURE_ALGORITHMS
    }
}

#[cfg(test)]
mod tests {
    use huskarl_core::jwk::{EcPublicKey, KeyUse, OkpPublicKey, PublicJwk, RsaPublicKey};

    use super::*;

    #[tokio::test]
    async fn encryption_key_is_classified_as_unsupported() {
        let jwk = PublicJwk::builder()
            .key(
                EcPublicKey::builder()
                    .crv("P-256")
                    .x(vec![1u8; 32])
                    .y(vec![2u8; 32])
                    .build(),
            )
            .key_use(KeyUse::Encrypt)
            .build();

        let err = NativeVerifierPlatform
            .create_verifier_from_jwk(jwk)
            .await
            .unwrap_err();
        assert!(matches!(err, CreateVerifierError::UnsupportedKey { .. }));
    }

    #[tokio::test]
    async fn unsupported_curve_is_classified_as_unsupported() {
        let jwk = PublicJwk::builder()
            .key(
                OkpPublicKey::builder()
                    .crv("Ed448")
                    .x(vec![0u8; 57])
                    .build(),
            )
            .build();

        let err = NativeVerifierPlatform
            .create_verifier_from_jwk(jwk)
            .await
            .unwrap_err();
        assert!(matches!(err, CreateVerifierError::UnsupportedKey { .. }));
    }

    #[tokio::test]
    async fn malformed_ed25519_key_is_classified_as_invalid() {
        let jwk = PublicJwk::builder()
            .key(
                OkpPublicKey::builder()
                    .crv("Ed25519")
                    .x(vec![0u8; 16])
                    .build(),
            )
            .build();

        let err = NativeVerifierPlatform
            .create_verifier_from_jwk(jwk)
            .await
            .unwrap_err();
        assert!(matches!(err, CreateVerifierError::InvalidKey { .. }));
    }

    #[tokio::test]
    async fn short_rsa_modulus_is_classified_as_unsupported() {
        let mut n = vec![0x01u8; 128];
        n[0] = 0x80; // 1024-bit modulus, well-formed but rejected by policy
        let jwk = PublicJwk::builder()
            .key(
                RsaPublicKey::builder()
                    .n(n)
                    .e(vec![0x01, 0x00, 0x01])
                    .build(),
            )
            .algorithm("RS256")
            .build();

        let err = NativeVerifierPlatform
            .create_verifier_from_jwk(jwk)
            .await
            .unwrap_err();
        assert!(matches!(err, CreateVerifierError::UnsupportedKey { .. }));
    }
}
