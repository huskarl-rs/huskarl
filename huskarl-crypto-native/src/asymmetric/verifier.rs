//! JWS verification with asymmetric public keys (ES256/384, RS/PS 256/384/512,
//! Ed25519, ML-DSA-44/65/87), backing huskarl-core's [`JwsVerifier`] trait.
//!
//! [`AsymmetricPublicKey`] is the entry type; build one with
//! [`AsymmetricPublicKey::from_jwk`].

use std::{array::TryFromSliceError, sync::Arc};

use huskarl_core::{
    Error,
    crypto::{
        KeyMatchStrength,
        verifier::{CreateVerifierError, JwsVerifier, KeyMatch, VerifyError},
    },
    jwk::{self, KeyOperation, KeyUse},
    platform::MaybeSendBoxFuture,
};
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use rsa::{BoxedUint, signature::Verifier};
use snafu::{IntoError as _, ResultExt as _, Snafu};
use strum::VariantNames as _;

use super::RsaAlgorithm;

// RFC 7518 §3.3 minimum RSA modulus. `rsa::PublicKey::new` enforces the
// 8192-bit maximum.
const MIN_RSA_BITS: u32 = 2048;

/// The cause of an asymmetric verification-key failure.
#[derive(Debug, Snafu, huskarl_macros::Classify)]
#[non_exhaustive]
pub(crate) enum VerifierKeyError {
    /// The RSA modulus is below the RFC 7518 §3.3 minimum.
    #[snafu(display(
        "RSA modulus is {bits} bits, below the {MIN_RSA_BITS}-bit minimum (RFC 7518 §3.3)"
    ))]
    #[classify(no)]
    RsaModulusTooSmall {
        /// The modulus size actually presented.
        bits: u32,
    },
    /// The RSA components did not form a valid public key.
    #[snafu(display("invalid RSA public key"))]
    #[classify(no)]
    InvalidRsaPublicKey {
        /// The underlying error.
        source: rsa::Error,
    },
    /// An EC public-key point was rejected.
    #[snafu(display("invalid {curve} public key point"))]
    #[classify(no)]
    InvalidEcPoint {
        /// The curve the point was read against.
        curve: &'static str,
        /// The underlying error.
        source: signature::Error,
    },
    /// An Ed25519 public key was not 32 bytes.
    #[snafu(display("Ed25519 public key must be 32 bytes, got {len}"))]
    #[classify(no)]
    Ed25519WrongLength {
        /// The length actually presented.
        len: usize,
        /// The underlying error.
        source: TryFromSliceError,
    },
    /// The 32 bytes were the right length but not a valid Ed25519 point.
    #[snafu(display("invalid Ed25519 public key"))]
    #[classify(no)]
    InvalidEd25519PublicKey {
        /// The underlying error.
        source: ed25519_dalek::SignatureError,
    },
    /// An ML-DSA public key did not have the expected FIPS 204 byte length.
    #[snafu(display("{alg} public key must be {expected} bytes, got {len}"))]
    #[classify(no)]
    MlDsaWrongLength {
        /// The ML-DSA algorithm name.
        alg: &'static str,
        /// The expected byte length for this parameter set.
        expected: usize,
        /// The length actually presented.
        len: usize,
    },
    /// No verifier supports this key type and algorithm pairing.
    #[snafu(display("unsupported verification key: {key_type}, alg {alg}"))]
    #[classify(no)]
    UnsupportedKey {
        /// The key type and curve, as described by the JWK.
        key_type: String,
        /// The requested algorithm, or `unset`.
        alg: String,
    },
    /// The JWK declares a `use` other than `sig`.
    #[snafu(display("JWK use must be sig for verification, got {key_use:?}"))]
    #[classify(no)]
    KeyUseNotSig {
        /// The declared use.
        key_use: KeyUse,
    },
    /// The JWK's `key_ops` omits `verify`.
    #[snafu(display("JWK key_ops does not include verify"))]
    #[classify(no)]
    KeyOpsMissingVerify,
}

impl From<VerifierKeyError> for CreateVerifierError {
    fn from(err: VerifierKeyError) -> Self {
        match err {
            VerifierKeyError::UnsupportedKey { .. }
            | VerifierKeyError::KeyUseNotSig { .. }
            | VerifierKeyError::KeyOpsMissingVerify
            | VerifierKeyError::RsaModulusTooSmall { .. } => CreateVerifierError::UnsupportedKey {
                source: Error::from(err),
            },
            VerifierKeyError::InvalidRsaPublicKey { .. }
            | VerifierKeyError::InvalidEcPoint { .. }
            | VerifierKeyError::Ed25519WrongLength { .. }
            | VerifierKeyError::InvalidEd25519PublicKey { .. }
            | VerifierKeyError::MlDsaWrongLength { .. } => CreateVerifierError::InvalidKey {
                source: Error::from(err),
            },
        }
    }
}

/// A signature that will not decode as the algorithm it was verified against.
#[derive(Debug, Snafu)]
#[snafu(display("not a well-formed {alg} signature"))]
pub(crate) struct MalformedSignatureError {
    /// The algorithm the signature bytes were read against.
    alg: String,
    /// The underlying error.
    source: signature::Error,
}

/// Converts a decoding failure while preserving the algorithm in its source.
impl From<MalformedSignatureError> for VerifyError {
    fn from(source: MalformedSignatureError) -> Self {
        VerifyError::MalformedSignature {
            source: Box::new(source),
        }
    }
}

#[derive(Debug)]
enum Key {
    Es256(p256::ecdsa::VerifyingKey),
    Es384(p384::ecdsa::VerifyingKey),
    Rsa {
        key: rsa::PublicKey,
        allowed_algorithm: Option<RsaAlgorithm>,
    },
    Ed25519(ed25519_dalek::VerifyingKey),
    MlDsa44(ml_dsa::VerifyingKey<MlDsa44>),
    MlDsa65(ml_dsa::VerifyingKey<MlDsa65>),
    MlDsa87(ml_dsa::VerifyingKey<MlDsa87>),
}

/// All supported signature algorithms.
pub(crate) const SUPPORTED_SIGNATURE_ALGORITHMS: &[&str] = &[
    "ES256",
    "ES384",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "Ed25519",
    "EdDSA",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
];

impl Key {
    pub fn new(jwk_key: jwk::PublicKey, alg: Option<&str>) -> Result<Key, VerifierKeyError> {
        fn rsa_key_from_jwk(
            rsa_jwk: &jwk::RsaPublicKey,
        ) -> Result<rsa::PublicKey, VerifierKeyError> {
            let n_boxed = BoxedUint::from_be_slice_vartime(&rsa_jwk.n);
            let bits = n_boxed.bit_width_vartime();
            if bits < MIN_RSA_BITS {
                return RsaModulusTooSmallSnafu { bits }.fail();
            }
            let e_boxed = BoxedUint::from_be_slice_vartime(&rsa_jwk.e);
            rsa::PublicKey::new(n_boxed, e_boxed).context(InvalidRsaPublicKeySnafu)
        }

        match jwk_key {
            jwk::PublicKey::Rsa(ref rsa_public_key) => {
                let allowed_algorithm = alg
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| unsupported_key(&jwk_key, alg))?;
                Ok(Self::Rsa {
                    key: rsa_key_from_jwk(rsa_public_key)?,
                    allowed_algorithm,
                })
            }
            jwk::PublicKey::Ec(ec_public_key)
                if alg.is_none_or(|a| a == "ES256") && ec_public_key.crv == "P-256" =>
            {
                let mut point =
                    Vec::with_capacity(1 + ec_public_key.x.len() + ec_public_key.y.len());
                point.push(0x04);
                point.extend_from_slice(&ec_public_key.x);
                point.extend_from_slice(&ec_public_key.y);

                p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map(Self::Es256)
                    .context(InvalidEcPointSnafu { curve: "P-256" })
            }
            jwk::PublicKey::Ec(ec_public_key)
                if alg.is_none_or(|a| a == "ES384") && ec_public_key.crv == "P-384" =>
            {
                let mut point =
                    Vec::with_capacity(1 + ec_public_key.x.len() + ec_public_key.y.len());
                point.push(0x04);
                point.extend_from_slice(&ec_public_key.x);
                point.extend_from_slice(&ec_public_key.y);

                p384::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map(Self::Es384)
                    .context(InvalidEcPointSnafu { curve: "P-384" })
            }
            jwk::PublicKey::Okp(okp_public_key)
                if alg.is_none_or(|a| ["Ed25519", "EdDSA"].contains(&a))
                    && okp_public_key.crv == "Ed25519" =>
            {
                let x = okp_public_key.x.as_slice();
                let x: &[u8; 32] = x
                    .try_into()
                    .context(Ed25519WrongLengthSnafu { len: x.len() })?;
                ed25519_dalek::VerifyingKey::from_bytes(x)
                    .map(Self::Ed25519)
                    .context(InvalidEd25519PublicKeySnafu)
            }
            jwk::PublicKey::Akp(ref akp) => match akp.alg.as_str() {
                "ML-DSA-44" => {
                    ml_dsa_verifying_key::<MlDsa44>(&akp.r#pub, "ML-DSA-44").map(Self::MlDsa44)
                }
                "ML-DSA-65" => {
                    ml_dsa_verifying_key::<MlDsa65>(&akp.r#pub, "ML-DSA-65").map(Self::MlDsa65)
                }
                "ML-DSA-87" => {
                    ml_dsa_verifying_key::<MlDsa87>(&akp.r#pub, "ML-DSA-87").map(Self::MlDsa87)
                }
                _ => Err(unsupported_key(&jwk_key, alg)),
            },
            key => Err(unsupported_key(&key, alg)),
        }
    }
}

fn ml_dsa_verifying_key<P: MlDsaParams>(
    bytes: &[u8],
    alg: &'static str,
) -> Result<ml_dsa::VerifyingKey<P>, VerifierKeyError> {
    let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(bytes).map_err(|_| {
        VerifierKeyError::MlDsaWrongLength {
            alg,
            expected: std::mem::size_of::<ml_dsa::EncodedVerifyingKey<P>>(),
            len: bytes.len(),
        }
    })?;
    Ok(ml_dsa::VerifyingKey::<P>::decode(&encoded))
}

fn ml_dsa_decode_signature<P: MlDsaParams>(
    signature: &[u8],
    alg: &str,
) -> Result<ml_dsa::Signature<P>, VerifyError> {
    ml_dsa::Signature::<P>::try_from(signature)
        .inspect_err(|_| crate::diagnostics::failure("malformed_signature"))
        .context(MalformedSignatureSnafu { alg })
        .map_err(Into::into)
}

/// Context line for a key whose `kty`/`crv`/`alg` combination has no
/// supported verification algorithm.
fn unsupported_key(key: &jwk::PublicKey, alg: Option<&str>) -> VerifierKeyError {
    let key_type = match key {
        jwk::PublicKey::Rsa(_) => "kty RSA".to_string(),
        jwk::PublicKey::Ec(ec) => format!("kty EC, crv {}", ec.crv),
        jwk::PublicKey::Okp(okp) => format!("kty OKP, crv {}", okp.crv),
        jwk::PublicKey::Akp(_) => "kty AKP".to_string(),
        _ => "unrecognized kty".to_string(),
    };
    VerifierKeyError::UnsupportedKey {
        key_type,
        alg: alg.unwrap_or("unset").to_string(),
    }
}

#[derive(Debug)]
struct AsymmetricPublicKeyInner {
    verifying_key: Key,
    kid: Option<String>,
}

/// An asymmetric public key for JWS verification (ES256/384, RS/PS 256/384/512,
/// Ed25519, ML-DSA-44/65/87), implementing [`JwsVerifier`].
///
/// Build one with [`from_jwk`](Self::from_jwk); cheap to clone (`Arc`-backed).
#[derive(Debug, Clone)]
pub struct AsymmetricPublicKey {
    inner: Arc<AsymmetricPublicKeyInner>,
}

impl AsymmetricPublicKey {
    /// Creates an asymmetric public key from a public JWK.
    ///
    /// # Errors
    ///
    /// Returns an error if the JWK cannot be used for verification:
    /// its `use` is not `sig`, its `key_ops` excludes `verify`, the algorithm is
    /// unsupported, the key material fails to parse, or — for RSA — the modulus
    /// is outside the 2048–8192 bit range (RFC 7518 §3.3 sets the 2048-bit
    /// minimum).
    ///
    /// # Examples
    ///
    /// ```
    /// use huskarl_crypto_native::asymmetric::{
    ///     signer::{GenerateAlgorithm, PrivateKey},
    ///     verifier::AsymmetricPublicKey,
    /// };
    ///
    /// // In practice the JWK arrives from a JWKS endpoint; here we derive one
    /// // from a freshly generated key.
    /// let public_jwk = PrivateKey::generate(GenerateAlgorithm::Ed25519, Some("key-1".to_string()))?
    ///     .as_private_jwk()
    ///     .public_jwk();
    ///
    /// let verifier = AsymmetricPublicKey::from_jwk(public_jwk)
    ///     .expect("a freshly generated public JWK is verifiable");
    /// # Ok::<(), huskarl_core::error::Error>(())
    /// ```
    pub fn from_jwk(key: jwk::PublicJwk) -> Result<Self, Error> {
        Self::from_jwk_typed(key).map_err(Error::from)
    }

    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "huskarl.native.key.import", level = "trace", skip_all)
    )]
    pub(crate) fn from_jwk_typed(mut key: jwk::PublicJwk) -> Result<Self, VerifierKeyError> {
        let alg = key.algorithm().map(str::to_owned);
        let kid = key.kid.take();

        if let Some(key_use) = key.key_use
            && key_use != KeyUse::Sign
        {
            crate::diagnostics::failure("invalid_key_use");
            return Err(KeyUseNotSigSnafu { key_use }.build());
        }

        if let Some(key_ops) = &key.key_operations
            && !key_ops.contains(&KeyOperation::Verify)
        {
            crate::diagnostics::failure("missing_verify_permission");
            return Err(VerifierKeyError::KeyOpsMissingVerify);
        }

        #[cfg(feature = "tracing")]
        let key_type = match key.key() {
            jwk::PublicKey::Rsa(_) => "RSA",
            jwk::PublicKey::Ec(_) => "EC",
            jwk::PublicKey::Okp(_) => "OKP",
            jwk::PublicKey::Akp(_) => "AKP",
            _ => "unknown",
        };
        let verifying_key = Key::new(key.into_key(), alg.as_deref())
            .inspect_err(|_| crate::diagnostics::failure("invalid_verification_key"))?;

        #[cfg(feature = "tracing")]
        tracing::trace!(key_type, outcome = "success", "Verification key imported");
        Ok(Self {
            inner: Arc::new(AsymmetricPublicKeyInner { verifying_key, kid }),
        })
    }
}

impl JwsVerifier for AsymmetricPublicKey {
    fn key_match(&self, key_match: &KeyMatch<'_>) -> Option<KeyMatchStrength> {
        let kid = self.inner.kid.as_deref();
        match &self.inner.verifying_key {
            Key::Es256(_) => key_match.strength_for(&["ES256"], kid),
            Key::Es384(_) => key_match.strength_for(&["ES384"], kid),
            Key::Rsa {
                allowed_algorithm: Some(algorithm),
                ..
            } => key_match.strength_for(&[(*algorithm).into()], kid),
            Key::Rsa {
                allowed_algorithm: None,
                ..
            } => key_match.strength_for(RsaAlgorithm::VARIANTS, kid),
            Key::Ed25519(_) => key_match.strength_for(&["Ed25519", "EdDSA"], kid),
            Key::MlDsa44(_) => key_match.strength_for(&["ML-DSA-44"], kid),
            Key::MlDsa65(_) => key_match.strength_for(&["ML-DSA-65"], kid),
            Key::MlDsa87(_) => key_match.strength_for(&["ML-DSA-87"], kid),
        }
    }

    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "huskarl.native.jws.verify", level = "trace", skip_all)
    )]
    fn verify<'a>(
        &'a self,
        input: &'a [u8],
        signature: &'a [u8],
        key_match: &'a KeyMatch<'a>,
    ) -> MaybeSendBoxFuture<'a, Result<(), VerifyError>> {
        // Decoding the signature bytes and checking them are different
        // failures: reporting a truncated signature as a mismatch sends an
        // operator looking for a key rotation over a malformed token.
        Box::pin(async move {
            if self.key_match(key_match).is_none() {
                crate::diagnostics::failure("no_matching_key");
                return Err(VerifyError::NoMatchingKey);
            }

            match &self.inner.verifying_key {
                Key::Es256(verifying_key) => verifying_key.verify(
                    input,
                    &p256::ecdsa::Signature::from_slice(signature)
                        .inspect_err(|_| crate::diagnostics::failure("malformed_signature"))
                        .context(MalformedSignatureSnafu { alg: key_match.alg })?,
                ),
                Key::Es384(verifying_key) => verifying_key.verify(
                    input,
                    &p384::ecdsa::Signature::from_slice(signature)
                        .inspect_err(|_| crate::diagnostics::failure("malformed_signature"))
                        .context(MalformedSignatureSnafu { alg: key_match.alg })?,
                ),
                Key::Rsa { key, .. } => {
                    let algorithm = key_match
                        .alg
                        .parse::<RsaAlgorithm>()
                        .map_err(|_| VerifyError::NoMatchingKey)?;
                    let signature = checked_rsa_signature(signature, key_match.alg)?;
                    match algorithm {
                        RsaAlgorithm::Rs256 => {
                            key.pkcs1v15_verify::<sha2::Sha256>(input, signature)
                        }
                        RsaAlgorithm::Rs384 => {
                            key.pkcs1v15_verify::<sha2::Sha384>(input, signature)
                        }
                        RsaAlgorithm::Rs512 => {
                            key.pkcs1v15_verify::<sha2::Sha512>(input, signature)
                        }
                        RsaAlgorithm::Ps256 => key.pss_verify::<sha2::Sha256>(input, signature),
                        RsaAlgorithm::Ps384 => key.pss_verify::<sha2::Sha384>(input, signature),
                        RsaAlgorithm::Ps512 => key.pss_verify::<sha2::Sha512>(input, signature),
                    }
                    .map_err(signature::Error::from)
                }
                Key::Ed25519(verifying_key) => verifying_key.verify_strict(
                    input,
                    &ed25519_dalek::Signature::from_slice(signature)
                        .inspect_err(|_| crate::diagnostics::failure("malformed_signature"))
                        .context(MalformedSignatureSnafu { alg: key_match.alg })?,
                ),
                Key::MlDsa44(verifying_key) => {
                    verifying_key.verify(input, &ml_dsa_decode_signature(signature, key_match.alg)?)
                }
                Key::MlDsa65(verifying_key) => {
                    verifying_key.verify(input, &ml_dsa_decode_signature(signature, key_match.alg)?)
                }
                Key::MlDsa87(verifying_key) => {
                    verifying_key.verify(input, &ml_dsa_decode_signature(signature, key_match.alg)?)
                }
            }
            .map_err(|_| {
                crate::diagnostics::failure("signature_mismatch");
                VerifyError::SignatureMismatch
            })
        })
    }
}

// Preserve the RSA signature wrappers' decoding limit without allocating a
// temporary signature. Other invalid encodings are checked against the key.
fn checked_rsa_signature<'a>(signature: &'a [u8], alg: &str) -> Result<&'a [u8], VerifyError> {
    if signature.len() > rsa::PublicKey::MAX_SIZE.div_ceil(8) {
        crate::diagnostics::failure("malformed_signature");
        return Err(MalformedSignatureSnafu { alg }
            .into_error(signature::Error::new())
            .into());
    }
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use huskarl_core::{
        Error,
        crypto::signer::{
            AsymmetricJwsSigner as _, AsymmetricJwsSignerSelector as _, JwsSigner as _,
            JwsSignerSelector as _,
        },
        jwt::{
            Jwt,
            validator::{ClaimCheck, JwtValidator},
        },
        platform::MaybeSendBoxFuture,
        secrets::{Secret, SecretBytes, SecretOutput, SecretString},
    };
    use serde::{Deserialize, Serialize};

    use crate::asymmetric::{
        signer::{AsymmetricAlgorithm, GenerateAlgorithm, Pkcs8Der, Pkcs8Pem, PrivateKey},
        verifier::AsymmetricPublicKey,
    };

    #[derive(Clone, Serialize, Deserialize)]
    struct Claims {
        sub: String,
    }

    #[derive(Clone)]
    struct StringSecret {
        value: String,
        identity: Option<String>,
    }

    impl Secret for StringSecret {
        type Output = SecretString;

        fn get_secret_value(
            &self,
        ) -> MaybeSendBoxFuture<'_, Result<SecretOutput<Self::Output>, Error>> {
            Box::pin(async move {
                Ok(SecretOutput {
                    value: SecretString::new(&self.value),
                    identity: self.identity.clone(),
                })
            })
        }
    }

    #[derive(Clone)]
    struct ByteSecret {
        bytes: Vec<u8>,
        identity: Option<String>,
    }

    impl Secret for ByteSecret {
        type Output = SecretBytes;

        fn get_secret_value(
            &self,
        ) -> MaybeSendBoxFuture<'_, Result<SecretOutput<Self::Output>, Error>> {
            Box::pin(async move {
                Ok(SecretOutput {
                    value: SecretBytes::new(self.bytes.clone()),
                    identity: self.identity.clone(),
                })
            })
        }
    }

    #[tokio::test]
    async fn verify_access_token() {
        #[derive(Clone, Serialize, Deserialize)]
        struct MyClaims {
            earnest_id: String,
        }

        let signing_key = PrivateKey::generate(GenerateAlgorithm::EdDsa, None).unwrap();
        let selected_key = signing_key.select_asymmetric_signer().await;

        let jwt = Jwt::builder()
            .iss("https://as.example.com")
            .audience("my-api")
            .issued_now_expires_after(std::time::Duration::from_mins(5))
            .claims(MyClaims {
                earnest_id: "abc123".to_string(),
            })
            .build();
        let token = jwt.to_jws_compact(&selected_key).await.unwrap();

        let public_key =
            AsymmetricPublicKey::from_jwk(selected_key.public_key_jwk().into_owned()).unwrap();

        let validator = JwtValidator::builder()
            .verifier(public_key)
            .aud(ClaimCheck::required_value("my-api"))
            .build();

        let validated = validator
            .validate::<serde_json::Value>(token.expose_secret())
            .await
            .unwrap();

        assert_eq!(validated.iss.as_deref(), Some("https://as.example.com"));
        assert_eq!(validated.aud, ["my-api"]);
        assert!(validated.exp.is_some());
    }

    #[test]
    fn from_jwk_rejects_small_rsa_modulus() {
        // 1024-bit: below the RFC 7518 §3.3 minimum of 2048.
        let jwk = huskarl_core::jwk::PublicJwk::builder()
            .algorithm("RS256")
            .key(
                huskarl_core::jwk::RsaPublicKey::builder()
                    .n([0xFF; 128])
                    .e([0x01, 0x00, 0x01])
                    .build(),
            )
            .build();
        let err = AsymmetricPublicKey::from_jwk(jwk).unwrap_err();
        assert!(
            format!("{err:#}").contains("2048"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn from_jwk_rejects_oversized_rsa_modulus() {
        // 16384-bit: above the 8192-bit DoS ceiling.
        let jwk = huskarl_core::jwk::PublicJwk::builder()
            .algorithm("RS256")
            .key(
                huskarl_core::jwk::RsaPublicKey::builder()
                    .n([0xFF; 2048])
                    .e([0x01, 0x00, 0x01])
                    .build(),
            )
            .build();
        let _err = AsymmetricPublicKey::from_jwk(jwk).unwrap_err();
    }

    #[tokio::test]
    async fn roundtrip_jwk_es256() {
        roundtrip_jwk(GenerateAlgorithm::Es256).await;
    }

    #[tokio::test]
    async fn roundtrip_jwk_rs256() {
        roundtrip_jwk(GenerateAlgorithm::Rs256 {
            modulus_length: 2048,
        })
        .await;
    }

    #[tokio::test]
    async fn roundtrip_jwk_ps256() {
        roundtrip_jwk(GenerateAlgorithm::Ps256 {
            modulus_length: 2048,
        })
        .await;
    }

    #[tokio::test]
    async fn roundtrip_jwk_eddsa() {
        roundtrip_jwk(GenerateAlgorithm::EdDsa).await;
    }

    #[tokio::test]
    async fn roundtrip_jwk_ed25519() {
        roundtrip_jwk(GenerateAlgorithm::Ed25519).await;
    }

    #[tokio::test]
    async fn roundtrip_jwk_es384() {
        roundtrip_jwk(GenerateAlgorithm::Es384).await;
    }

    #[tokio::test]
    async fn roundtrip_jwk_rs384() {
        roundtrip_jwk(GenerateAlgorithm::Rs384 {
            modulus_length: 2048,
        })
        .await;
    }

    #[tokio::test]
    async fn roundtrip_jwk_rs512() {
        roundtrip_jwk(GenerateAlgorithm::Rs512 {
            modulus_length: 2048,
        })
        .await;
    }

    #[tokio::test]
    async fn roundtrip_jwk_ps384() {
        roundtrip_jwk(GenerateAlgorithm::Ps384 {
            modulus_length: 2048,
        })
        .await;
    }

    #[tokio::test]
    async fn roundtrip_jwk_ps512() {
        roundtrip_jwk(GenerateAlgorithm::Ps512 {
            modulus_length: 2048,
        })
        .await;
    }

    #[tokio::test]
    async fn roundtrip_load_jwk_es256() {
        roundtrip_load_jwk(GenerateAlgorithm::Es256).await;
    }

    #[tokio::test]
    async fn roundtrip_load_jwk_rs256() {
        roundtrip_load_jwk(GenerateAlgorithm::Rs256 {
            modulus_length: 2048,
        })
        .await;
    }

    #[tokio::test]
    async fn roundtrip_load_jwk_eddsa() {
        roundtrip_load_jwk(GenerateAlgorithm::EdDsa).await;
    }

    async fn roundtrip_load_jwk(algorithm: GenerateAlgorithm) {
        let kid = "load-jwk-key".to_string();
        let original = PrivateKey::generate(algorithm, Some(kid.clone())).unwrap();
        let private_jwk = original.as_private_jwk();

        // Convert to Jwk (which is Serialize) and serialize to JSON
        let jwk: huskarl_core::jwk::Jwk = private_jwk.into();
        let json = serde_json::to_string(&jwk).unwrap();
        let secret = StringSecret {
            value: json,
            identity: None,
        };
        let restored = PrivateKey::from_secret(secret.mapped(huskarl_core::jwk::JwkJson))
            .await
            .unwrap();
        let selected = restored.select_asymmetric_signer().await;

        // Sign with restored key
        let jwt = Jwt::builder()
            .iss("https://test.example.com")
            .audience("test-aud")
            .issued_now_expires_after(std::time::Duration::from_mins(1))
            .claims(Claims {
                sub: "user-99".to_string(),
            })
            .build();
        let token = jwt.to_jws_compact(&selected).await.unwrap();

        // Verify with the original key's public key
        let public_key = AsymmetricPublicKey::from_jwk(
            original
                .select_asymmetric_signer()
                .await
                .public_key_jwk()
                .into_owned(),
        )
        .unwrap();

        let validator = JwtValidator::builder()
            .verifier(public_key)
            .aud(ClaimCheck::required_value("test-aud"))
            .build();

        let validated = validator
            .validate::<serde_json::Value>(token.expose_secret())
            .await
            .unwrap();

        assert_eq!(validated.iss.as_deref(), Some("https://test.example.com"));
    }

    // -- PKCS#8 round-trip tests --

    #[tokio::test]
    async fn roundtrip_pkcs8_der_es256() {
        use p256::elliptic_curve::Generate as _;
        use pkcs8::EncodePrivateKey as _;

        let raw_key = p256::ecdsa::SigningKey::generate();
        let der = raw_key.to_pkcs8_der().unwrap();

        let secret = ByteSecret {
            bytes: der.as_bytes().to_vec(),
            identity: Some("der-es256-key".to_string()),
        };
        let loaded =
            PrivateKey::from_secret(secret.mapped(Pkcs8Der::new(AsymmetricAlgorithm::Es256)))
                .await
                .unwrap();

        sign_and_verify(&loaded).await;
    }

    #[tokio::test]
    async fn roundtrip_pkcs8_pem_es256() {
        use p256::elliptic_curve::Generate as _;
        use pkcs8::EncodePrivateKey as _;

        let raw_key = p256::ecdsa::SigningKey::generate();
        let pem = raw_key.to_pkcs8_pem(pkcs8::LineEnding::LF).unwrap();

        let secret = StringSecret {
            value: pem.as_str().to_string(),
            identity: Some("pem-es256-key".to_string()),
        };
        let loaded =
            PrivateKey::from_secret(secret.mapped(Pkcs8Pem::new(AsymmetricAlgorithm::Es256)))
                .await
                .unwrap();

        sign_and_verify(&loaded).await;
    }

    #[tokio::test]
    async fn roundtrip_pkcs8_der_eddsa() {
        use pkcs8::EncodePrivateKey as _;

        let raw_key = ed25519_dalek::SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand::Rng::fill_bytes(&mut rand::rng(), &mut bytes);
            bytes
        });
        let der = raw_key.to_pkcs8_der().unwrap();

        let secret = ByteSecret {
            bytes: der.as_bytes().to_vec(),
            identity: None,
        };
        let loaded =
            PrivateKey::from_secret(secret.mapped(Pkcs8Der::new(AsymmetricAlgorithm::EdDsa)))
                .await
                .unwrap();

        sign_and_verify(&loaded).await;
    }

    #[tokio::test]
    async fn roundtrip_pkcs8_der_rs256() {
        use pkcs8::EncodePrivateKey as _;

        let rsa_key = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let der = rsa_key.to_pkcs8_der().unwrap();

        let secret = ByteSecret {
            bytes: der.as_bytes().to_vec(),
            identity: None,
        };
        let loaded =
            PrivateKey::from_secret(secret.mapped(Pkcs8Der::new(AsymmetricAlgorithm::Rs256)))
                .await
                .unwrap();

        sign_and_verify(&loaded).await;
    }

    // -- Cross-construction verification --
    // Sign with a PKCS#8-loaded key, verify with a JWK-extracted public key,
    // then round-trip the private key through JWK and confirm identical signatures.

    #[tokio::test]
    async fn cross_verify_pkcs8_and_jwk() {
        use p256::elliptic_curve::Generate as _;
        use pkcs8::EncodePrivateKey as _;

        let raw_key = p256::ecdsa::SigningKey::generate();
        let der = raw_key.to_pkcs8_der().unwrap();

        // Load via PKCS#8
        let secret = ByteSecret {
            bytes: der.as_bytes().to_vec(),
            identity: Some("cross-key".to_string()),
        };
        let pkcs8_key =
            PrivateKey::from_secret(secret.mapped(Pkcs8Der::new(AsymmetricAlgorithm::Es256)))
                .await
                .unwrap();

        // Round-trip through JWK
        let private_jwk = pkcs8_key.as_private_jwk();
        let jwk_key = PrivateKey::from_jwk(private_jwk).unwrap();

        // Both keys should produce identical signatures (ES256 uses RFC 6979)
        let data = b"cross-construction test payload";
        let sig_pkcs8 = pkcs8_key.select_signer().await.sign(data).await.unwrap();
        let sig_jwk = jwk_key.select_signer().await.sign(data).await.unwrap();
        assert_eq!(
            sig_pkcs8, sig_jwk,
            "PKCS#8-loaded and JWK-restored keys must produce identical signatures"
        );

        // Sign with JWK key, verify with PKCS#8 key's public key
        let jwt = Jwt::builder()
            .iss("https://cross.example.com")
            .audience("cross-aud")
            .issued_now_expires_after(std::time::Duration::from_mins(1))
            .claims(Claims {
                sub: "cross-user".to_string(),
            })
            .build();
        let token = jwt
            .to_jws_compact(&jwk_key.select_asymmetric_signer().await)
            .await
            .unwrap();

        let public_key = AsymmetricPublicKey::from_jwk(
            pkcs8_key
                .select_asymmetric_signer()
                .await
                .public_key_jwk()
                .into_owned(),
        )
        .unwrap();

        let validator = JwtValidator::builder()
            .verifier(public_key)
            .aud(ClaimCheck::required_value("cross-aud"))
            .build();

        validator
            .validate::<serde_json::Value>(token.expose_secret())
            .await
            .unwrap();
    }

    // -- Deterministic signature tests --
    // Verify that from_jwk preserves exact key material (not just "some valid key").

    #[tokio::test]
    async fn deterministic_signature_es256() {
        deterministic_signature_roundtrip(GenerateAlgorithm::Es256).await;
    }

    #[tokio::test]
    async fn deterministic_signature_es384() {
        deterministic_signature_roundtrip(GenerateAlgorithm::Es384).await;
    }

    #[tokio::test]
    async fn deterministic_signature_rs256() {
        deterministic_signature_roundtrip(GenerateAlgorithm::Rs256 {
            modulus_length: 2048,
        })
        .await;
    }

    #[tokio::test]
    async fn deterministic_signature_eddsa() {
        deterministic_signature_roundtrip(GenerateAlgorithm::EdDsa).await;
    }

    async fn deterministic_signature_roundtrip(algorithm: GenerateAlgorithm) {
        let original = PrivateKey::generate(algorithm, Some("det-key".to_string())).unwrap();
        let private_jwk = original.as_private_jwk();
        let restored = PrivateKey::from_jwk(private_jwk).unwrap();

        let data = b"deterministic signature test payload";
        let sig_original = original.select_signer().await.sign(data).await.unwrap();
        let sig_restored = restored.select_signer().await.sign(data).await.unwrap();

        assert_eq!(
            sig_original, sig_restored,
            "original and JWK-restored keys must produce identical signatures"
        );
    }

    // -- Helpers --

    async fn sign_and_verify(key: &PrivateKey) {
        let selected = key.select_asymmetric_signer().await;

        let jwt = Jwt::builder()
            .iss("https://test.example.com")
            .audience("test-aud")
            .issued_now_expires_after(std::time::Duration::from_mins(1))
            .claims(Claims {
                sub: "user-1".to_string(),
            })
            .build();
        let token = jwt.to_jws_compact(&selected).await.unwrap();

        let public_key =
            AsymmetricPublicKey::from_jwk(selected.public_key_jwk().into_owned()).unwrap();

        let validator = JwtValidator::builder()
            .verifier(public_key)
            .aud(ClaimCheck::required_value("test-aud"))
            .build();

        validator
            .validate::<serde_json::Value>(token.expose_secret())
            .await
            .unwrap();
    }

    async fn roundtrip_jwk(algorithm: GenerateAlgorithm) {
        let kid = "test-key-1".to_string();
        let original = PrivateKey::generate(algorithm, Some(kid.clone())).unwrap();
        let private_jwk = original.as_private_jwk();

        // Round-trip through from_jwk
        let restored = PrivateKey::from_jwk(private_jwk).unwrap();
        let selected = restored.select_asymmetric_signer().await;

        // Sign with restored key
        let jwt = Jwt::builder()
            .iss("https://test.example.com")
            .audience("test-aud")
            .issued_now_expires_after(std::time::Duration::from_mins(1))
            .claims(Claims {
                sub: "user-42".to_string(),
            })
            .build();
        let token = jwt.to_jws_compact(&selected).await.unwrap();

        // Verify with the original key's public key
        let public_key = AsymmetricPublicKey::from_jwk(
            original
                .select_asymmetric_signer()
                .await
                .public_key_jwk()
                .into_owned(),
        )
        .unwrap();

        let validator = JwtValidator::builder()
            .verifier(public_key)
            .aud(ClaimCheck::required_value("test-aud"))
            .build();

        let validated = validator
            .validate::<serde_json::Value>(token.expose_secret())
            .await
            .unwrap();

        assert_eq!(validated.iss.as_deref(), Some("https://test.example.com"));
    }

    #[test]
    fn rsa_keys_preserve_algorithm_restrictions() {
        use huskarl_core::crypto::verifier::{JwsVerifier as _, KeyMatch};

        let rsa = PrivateKey::generate(
            GenerateAlgorithm::Rs256 {
                modulus_length: 2048,
            },
            None,
        )
        .unwrap();
        let private_jwk = rsa.as_private_jwk();
        for alg in ["HS256", "ES256", "none", "unknown", "rs256", ""] {
            let jwk = huskarl_core::jwk::AsymmetricPrivateJwk::builder()
                .key(private_jwk.key().clone())
                .algorithm(alg)
                .build();
            assert!(AsymmetricPublicKey::from_jwk(jwk.public_jwk()).is_err());
            assert!(PrivateKey::from_jwk(jwk).is_err());
        }
        let unrestricted = huskarl_core::jwk::AsymmetricPrivateJwk::builder()
            .key(private_jwk.key().clone())
            .build();
        assert!(AsymmetricPublicKey::from_jwk(unrestricted.public_jwk()).is_ok());
        assert!(PrivateKey::from_jwk(unrestricted).is_err());

        let verifier = AsymmetricPublicKey::from_jwk(private_jwk.public_jwk()).unwrap();

        // RS256→HS256 confusion is prevented at key selection: an RSA key
        // advertises only RSA algorithms, so a token claiming `alg: HS256` finds
        // no matching key and the RSA modulus is never treated as an HMAC secret.
        assert!(
            verifier
                .key_match(&KeyMatch::builder().alg("HS256").build())
                .is_none()
        );
        // The same key still matches its genuine algorithm.
        assert!(
            verifier
                .key_match(&KeyMatch::builder().alg("RS256").build())
                .is_some()
        );
    }

    #[tokio::test]
    async fn rsa_byte_operations_preserve_algorithm_and_signature_checks() {
        use huskarl_core::crypto::verifier::{JwsVerifier as _, KeyMatch, VerifyError};

        let key = PrivateKey::generate(
            GenerateAlgorithm::Rs256 {
                modulus_length: 2048,
            },
            None,
        )
        .unwrap();
        let private_jwk = key.as_private_jwk();
        let oversized = vec![0; rsa::PublicKey::MAX_SIZE.div_ceil(8) + 1];

        for alg in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"] {
            let jwk = huskarl_core::jwk::AsymmetricPrivateJwk::builder()
                .key(private_jwk.key().clone())
                .algorithm(alg)
                .build();
            let signer = PrivateKey::from_jwk(jwk).unwrap();
            assert_eq!(signer.as_private_jwk().algorithm(), Some(alg));
            let signer = signer.select_asymmetric_signer().await;
            assert_eq!(signer.jws_algorithm().as_ref(), alg);
            assert_eq!(signer.public_key_jwk().algorithm(), Some(alg));
            let signature = signer.sign(b"message").await.unwrap();
            let public_jwk = signer.public_key_jwk().into_owned();

            for restricted in [true, false] {
                let jwk = if restricted {
                    public_jwk.clone()
                } else {
                    huskarl_core::jwk::PublicJwk::builder()
                        .key(public_jwk.key().clone())
                        .maybe_key_use(public_jwk.key_use)
                        .maybe_key_operations(public_jwk.key_operations.clone())
                        .maybe_kid(public_jwk.kid.clone())
                        .build()
                };
                let verifier = AsymmetricPublicKey::from_jwk(jwk).unwrap();
                let key_match = KeyMatch::builder().alg(alg).build();
                verifier
                    .verify(b"message", &signature, &key_match)
                    .await
                    .unwrap();
                assert!(matches!(
                    verifier.verify(b"tampered", &signature, &key_match).await,
                    Err(VerifyError::SignatureMismatch)
                ));
                assert!(matches!(
                    verifier
                        .verify(b"message", &signature[..signature.len() - 1], &key_match)
                        .await,
                    Err(VerifyError::SignatureMismatch)
                ));
                assert!(matches!(
                    verifier.verify(b"message", &oversized, &key_match).await,
                    Err(VerifyError::MalformedSignature { .. })
                ));
                for other_alg in [
                    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "HS256", "none",
                    "unknown",
                ] {
                    let other_match = KeyMatch::builder().alg(other_alg).build();
                    let allowed = if restricted {
                        other_alg == alg
                    } else {
                        ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"].contains(&other_alg)
                    };
                    assert_eq!(
                        verifier.key_match(&other_match).is_some(),
                        allowed,
                        "alg={alg}, restricted={restricted}, requested={other_alg}"
                    );
                    if !allowed {
                        assert!(matches!(
                            verifier.verify(b"message", &signature, &other_match).await,
                            Err(VerifyError::NoMatchingKey)
                        ));
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn ps256_interoperates_with_wrappers_with_jose_salt_length() {
        use huskarl_core::crypto::verifier::{JwsVerifier as _, KeyMatch};
        use pkcs8::EncodePrivateKey as _;
        use rsa::{
            signature::{RandomizedSigner as _, SignatureEncoding as _, Verifier as _},
            traits::PublicKeyParts as _,
        };

        let key = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let der = key.to_pkcs8_der().unwrap();
        let wrapper_verifier =
            rsa::pss::VerifyingKey::<sha2::Sha256>::new_with_salt_len(key.to_public_key(), 32);
        let public = huskarl_core::jwk::RsaPublicKey::builder()
            .n(key.n_bytes())
            .e(key.e_bytes())
            .build();
        let wrapper = rsa::pss::SigningKey::<sha2::Sha256>::new_with_salt_len(key, 32);
        let signature = wrapper
            .try_sign_with_rng(&mut rand::rng(), b"message")
            .unwrap()
            .to_vec();

        let secret = ByteSecret {
            bytes: der.as_bytes().to_vec(),
            identity: None,
        };
        let native =
            PrivateKey::from_secret(secret.mapped(Pkcs8Der::new(AsymmetricAlgorithm::Ps256)))
                .await
                .unwrap();
        let native_signature = native
            .select_asymmetric_signer()
            .await
            .sign(b"message")
            .await
            .unwrap();
        wrapper_verifier
            .verify(
                b"message",
                &rsa::pss::Signature::try_from(native_signature.as_slice()).unwrap(),
            )
            .unwrap();

        for alg in [Some("PS256".to_owned()), None] {
            let jwk = huskarl_core::jwk::PublicJwk::builder()
                .key(public.clone())
                .maybe_algorithm(alg)
                .build();
            let verifier = AsymmetricPublicKey::from_jwk(jwk).unwrap();
            verifier
                .verify(
                    b"message",
                    &signature,
                    &KeyMatch::builder().alg("PS256").build(),
                )
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn rsa_validator_rejects_hs256_key_confusion_token() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use hmac::{Hmac, KeyInit as _, Mac as _};
        use huskarl_core::{crypto::verifier::VerifyError, jwt::validator::JwtValidationError};
        use sha2::Sha256;

        // A validator that trusts only an RSA public key, as if it had been
        // fetched from the authorization server's JWKS.
        let rsa = PrivateKey::generate(
            GenerateAlgorithm::Rs256 {
                modulus_length: 2048,
            },
            None,
        )
        .unwrap();
        let rsa_pub_jwk = rsa.as_private_jwk().public_jwk();
        let verifier = AsymmetricPublicKey::from_jwk(rsa_pub_jwk.clone()).unwrap();
        let validator = JwtValidator::builder().verifier(verifier).build();

        // RS256→HS256 confusion: the attacker forges an `HS256` token whose HMAC
        // secret is the (public) RSA key material. A verifier that selected the
        // key by material rather than algorithm would treat the public modulus as
        // a shared secret and accept this; huskarl rejects it at key selection
        // (`JwsVerifier::verify` returns `NoMatchingKey`).
        let secret = serde_json::to_vec(&rsa_pub_jwk).unwrap();
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        let signing_input = format!(
            "{}.{}",
            b64(br#"{"alg":"HS256","typ":"JWT"}"#),
            b64(br#"{"iss":"attacker"}"#),
        );
        let mut mac = Hmac::<Sha256>::new_from_slice(&secret).unwrap();
        mac.update(signing_input.as_bytes());
        let forged = format!("{signing_input}.{}", b64(&mac.finalize().into_bytes()));

        // Rejected specifically at key selection (proving the token parsed and
        // reached verification): no key matched `alg: HS256`.
        let result = validator.validate::<serde_json::Value>(&forged).await;
        assert!(
            matches!(
                result,
                Err(JwtValidationError::Signature {
                    source: VerifyError::NoMatchingKey
                })
            ),
            "RS256→HS256 confusion token must be rejected at key selection, got {result:?}"
        );
    }

    #[tokio::test]
    async fn mixed_jwks_with_akp_skips_unsupported_akp_and_verifies_supported_keys() {
        use huskarl_core::{
            crypto::{
                signer::JwsSigner as _,
                verifier::{JwsVerifier as _, KeyMatch, MultiKeyVerifier},
            },
            jwk::{AkpKey, AkpPublicKey, AsymmetricPrivateJwk, Jwks, PublicJwk, PublicJwks},
        };

        use crate::NativeVerifierPlatform;

        let unsupported_akp_public = PublicJwk::builder()
            .key(
                AkpPublicKey::builder()
                    .alg("SLH-DSA-SHA2-128s")
                    .r#pub([1, 2, 3, 4])
                    .build(),
            )
            .kid("slh-1")
            .build();

        // Direct import of an unsupported AKP algorithm fails with a clear `kty AKP` diagnostic.
        let err = AsymmetricPublicKey::from_jwk(unsupported_akp_public.clone()).unwrap_err();
        assert!(
            matches!(
                err.cause().downcast_ref::<super::VerifierKeyError>(),
                Some(super::VerifierKeyError::UnsupportedKey { key_type, alg })
                    if key_type == "kty AKP" && alg == "SLH-DSA-SHA2-128s"
            ),
            "unexpected error: {err:#}"
        );

        // Direct import of an unsupported AKP private key is also rejected cleanly.
        let unsupported_akp_private = AsymmetricPrivateJwk::builder()
            .key(
                AkpKey::builder()
                    .public(
                        AkpPublicKey::builder()
                            .alg("SLH-DSA-SHA2-128s")
                            .r#pub([1, 2, 3, 4])
                            .build(),
                    )
                    .r#priv([5, 6, 7, 8])
                    .build()
                    .private_key()
                    .unwrap(),
            )
            .kid("slh-1")
            .build();
        assert!(PrivateKey::from_jwk(unsupported_akp_private).is_err());

        // In a mixed JWKS (parsed from wire JSON like a real IdP response),
        // unsupported AKP entries are silently skipped by `MultiKeyVerifier::from_jwks`,
        // while both supported ML-DSA and classical EC keys remain usable.
        let ec_key = PrivateKey::generate(GenerateAlgorithm::Es256, Some("ec-1".into())).unwrap();
        let ml_dsa_key =
            PrivateKey::generate(GenerateAlgorithm::MlDsa65, Some("pq-1".into())).unwrap();
        let ec_pub_json = serde_json::to_string(&ec_key.as_private_jwk().public_jwk()).unwrap();
        let ml_dsa_pub_json =
            serde_json::to_string(&ml_dsa_key.as_private_jwk().public_jwk()).unwrap();
        let unsupported_json = serde_json::to_string(&unsupported_akp_public).unwrap();
        let jwks_json =
            format!(r#"{{"keys":[{unsupported_json},{ml_dsa_pub_json},{ec_pub_json}]}}"#);

        let jwks: Jwks = serde_json::from_str(&jwks_json).unwrap();
        assert_eq!(jwks.keys.len(), 3);
        let public_jwks: PublicJwks = jwks.into();
        assert_eq!(public_jwks.keys.len(), 3);

        let verifier = MultiKeyVerifier::from_jwks(&public_jwks, &NativeVerifierPlatform)
            .await
            .unwrap();

        let ec_sig = ec_key
            .select_asymmetric_signer()
            .await
            .sign(b"hello")
            .await
            .unwrap();
        verifier
            .verify(
                b"hello",
                &ec_sig,
                &KeyMatch::builder().alg("ES256").kid("ec-1").build(),
            )
            .await
            .unwrap();

        let pq_sig = ml_dsa_key
            .select_asymmetric_signer()
            .await
            .sign(b"hello")
            .await
            .unwrap();
        verifier
            .verify(
                b"hello",
                &pq_sig,
                &KeyMatch::builder().alg("ML-DSA-65").kid("pq-1").build(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn roundtrip_jwk_and_jwt_ml_dsa_all_parameter_sets() {
        use huskarl_core::{
            crypto::verifier::{JwsVerifier as _, KeyMatch, VerifyError},
            jwk::{self, AkpPublicKey, Jwk, PublicJwk},
        };

        for (gen_alg, expected_alg, expected_pub_len, expected_sig_len) in [
            (GenerateAlgorithm::MlDsa44, "ML-DSA-44", 1312, 2420),
            (GenerateAlgorithm::MlDsa65, "ML-DSA-65", 1952, 3309),
            (GenerateAlgorithm::MlDsa87, "ML-DSA-87", 2592, 4627),
        ] {
            let generated = PrivateKey::generate(gen_alg, Some("pq-key".into())).unwrap();

            // Roundtrip private key through wire JWK JSON (verifying 32-byte seed-only `priv`).
            let wire_jwk: Jwk = generated.as_private_jwk().into();
            let json = serde_json::to_string(&wire_jwk).unwrap();
            let reparsed: Jwk = serde_json::from_str(&json).unwrap();
            let jwk::Key::Akp(akp) = reparsed.key() else {
                panic!("expected AKP key for {expected_alg}");
            };
            assert_eq!(akp.public.alg, expected_alg);
            assert_eq!(akp.public.r#pub.len(), expected_pub_len);
            assert_eq!(akp.r#priv.as_ref().map(Vec::len), Some(32));

            let private_jwk: jwk::AsymmetricPrivateJwk =
                reparsed.private_jwk().unwrap().try_into().unwrap();
            let imported = PrivateKey::from_jwk(private_jwk).unwrap();

            let signer = imported.select_asymmetric_signer().await;
            assert_eq!(signer.jws_algorithm().as_ref(), expected_alg);
            assert_eq!(signer.key_id().as_deref(), Some("pq-key"));

            // Hedged (randomized) signing matches FIPS 204's recommended default:
            // two signatures over the same message differ, and both verify.
            let sig1 = signer.sign(b"post-quantum message").await.unwrap();
            let sig2 = signer.sign(b"post-quantum message").await.unwrap();
            assert_eq!(sig1.len(), expected_sig_len);
            assert_eq!(sig2.len(), expected_sig_len);
            assert_ne!(sig1, sig2);

            // End-to-end JWT signing and validation.
            let token = Jwt::builder()
                .claims(serde_json::json!({"role": "admin"}))
                .build()
                .to_jws_compact(&signer)
                .await
                .unwrap();

            let public_jwk = signer.public_key_jwk().into_owned();
            let verifier = AsymmetricPublicKey::from_jwk(public_jwk).unwrap();
            let validator = JwtValidator::builder().verifier(verifier.clone()).build();
            let validated = validator
                .validate::<serde_json::Value>(token.expose_secret())
                .await
                .unwrap();
            assert_eq!(validated.claims["role"], "admin");

            let key_match = KeyMatch::builder().alg(expected_alg).kid("pq-key").build();
            verifier
                .verify(b"post-quantum message", &sig1, &key_match)
                .await
                .unwrap();
            verifier
                .verify(b"post-quantum message", &sig2, &key_match)
                .await
                .unwrap();

            // Wrong message -> SignatureMismatch.
            assert!(matches!(
                verifier
                    .verify(b"different message", &sig1, &key_match)
                    .await,
                Err(VerifyError::SignatureMismatch)
            ));

            // Truncated signature -> MalformedSignature.
            assert!(matches!(
                verifier
                    .verify(b"post-quantum message", &sig1[..sig1.len() - 1], &key_match)
                    .await,
                Err(VerifyError::MalformedSignature { .. })
            ));

            // Wrong algorithm -> NoMatchingKey.
            let wrong_alg = if expected_alg == "ML-DSA-65" {
                "ML-DSA-44"
            } else {
                "ML-DSA-65"
            };
            assert!(matches!(
                verifier
                    .verify(
                        b"post-quantum message",
                        &sig1,
                        &KeyMatch::builder().alg(wrong_alg).kid("pq-key").build(),
                    )
                    .await,
                Err(VerifyError::NoMatchingKey)
            ));

            // Wrong public key length is rejected at import.
            let bad_pub = PublicJwk::builder()
                .key(
                    AkpPublicKey::builder()
                        .alg(expected_alg)
                        .r#pub([0u8; 16])
                        .build(),
                )
                .build();
            let err = AsymmetricPublicKey::from_jwk(bad_pub).unwrap_err();
            assert!(
                matches!(
                    err.cause().downcast_ref::<super::VerifierKeyError>(),
                    Some(super::VerifierKeyError::MlDsaWrongLength { alg, expected, len })
                        if *alg == expected_alg && *expected == expected_pub_len && *len == 16
                ),
                "unexpected error: {err:#}"
            );
        }
    }
}
