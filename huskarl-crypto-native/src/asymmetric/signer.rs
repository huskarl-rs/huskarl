//! JWS signing with asymmetric private keys (ES256/384, RS/PS 256/384/512,
//! Ed25519, ML-DSA-44/65/87), backing huskarl-core's [`JwsSigner`] /
//! [`AsymmetricJwsSigner`] traits.
//!
//! [`PrivateKey`] is the entry type; generate one with [`PrivateKey::generate`]
//! or load one with [`PrivateKey::from_jwk`] or [`PrivateKey::from_secret`]
//! (composing a decoder such as `JwkJson`, [`Pkcs8Der`], or [`Pkcs8Pem`]).

use std::{array::TryFromSliceError, borrow::Cow, sync::Arc};

use huskarl_core::{
    Error, RetryAdvice,
    crypto::signer::{
        AsymmetricJwsSigner, AsymmetricJwsSignerSelector, JwsSigner, JwsSignerSelector,
    },
    error::BoxedSource,
    jwk,
    platform::MaybeSendBoxFuture,
    secrets::{Secret, SecretBytes, SecretMap, SecretString},
};
use ml_dsa::{Generate as _, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use pkcs8::DecodePrivateKey;
use rand::Rng;
use rsa::traits::PublicKeyParts as _;
use signature::Signer as _;
use snafu::{ResultExt as _, Snafu};
use zeroize::Zeroizing;

use super::RsaAlgorithm;

/// The cause of an asymmetric signing-key failure.
#[derive(Debug, Snafu, huskarl_macros::Classify)]
#[non_exhaustive]
pub(crate) enum SignerError {
    /// An EC private-key scalar was rejected by the backend.
    #[snafu(display("invalid {curve} private key"))]
    #[classify(no)]
    InvalidEcPrivateKey {
        /// The curve the scalar was read against.
        curve: &'static str,
        /// The underlying error.
        source: signature::Error,
    },
    /// The RSA components did not form a valid private key.
    #[snafu(display("invalid RSA private key"))]
    #[classify(no)]
    InvalidRsaPrivateKey {
        /// The underlying error.
        source: rsa::Error,
    },
    /// An Ed25519 private key was not 32 bytes.
    #[snafu(display("Ed25519 private key must be 32 bytes, got {len}"))]
    #[classify(no)]
    Ed25519WrongLength {
        /// The length actually presented.
        len: usize,
        /// The underlying error.
        source: TryFromSliceError,
    },
    /// An ML-DSA private key seed (`priv`) was not 32 bytes (RFC 9964).
    #[snafu(display("{alg} private key seed must be 32 bytes, got {len}"))]
    #[classify(no)]
    MlDsaWrongSeedLength {
        /// The ML-DSA algorithm name.
        alg: &'static str,
        /// The length actually presented.
        len: usize,
    },
    /// An ML-DSA JWK's `pub` value did not match the public key derived from `priv`.
    #[snafu(display("{alg} JWK pub does not match the public key derived from priv"))]
    #[classify(no)]
    MlDsaPublicKeyMismatch {
        /// The ML-DSA algorithm name.
        alg: &'static str,
    },
    /// The JWK's key type or curve cannot produce the requested algorithm.
    #[snafu(display("JWK key type does not match the algorithm {alg}"))]
    #[classify(no)]
    JwkAlgorithmMismatch {
        /// The requested JWS algorithm.
        alg: String,
    },
    /// The JWK carries no `alg`, so no signing algorithm can be chosen.
    #[snafu(display("JWK is missing the alg field identifying the signing algorithm"))]
    #[classify(no)]
    MissingJwkAlgorithm,
    /// Generating a fresh RSA key failed.
    #[snafu(display("generating RSA key"))]
    #[classify(no)]
    GeneratingRsaKey {
        /// The underlying error.
        source: rsa::Error,
    },
    /// A PKCS#8 DER private key could not be decoded.
    #[snafu(display("decoding PKCS#8 DER private key"))]
    #[classify(no)]
    DecodingPkcs8Der {
        /// The underlying error.
        source: pkcs8::Error,
    },
    /// An ML-DSA PKCS#8 private key used the RFC 9881 `expandedKey`-only form
    /// without a 32-byte seed.
    #[snafu(display(
        "ML-DSA PKCS#8 private key must include the 32-byte seed (expanded-only format is unsupported)"
    ))]
    #[classify(no)]
    MlDsaPkcs8MissingSeed,
    /// An ML-DSA PKCS#8 `both` private key had an `expandedKey` that did not
    /// match the key derived from `seed` (RFC 9881 §6).
    #[snafu(display("{alg} PKCS#8 expandedKey does not match the key derived from seed"))]
    #[classify(no)]
    MlDsaPkcs8ExpandedKeyMismatch {
        /// The ML-DSA algorithm name.
        alg: &'static str,
    },
    /// A PKCS#8 PEM private key could not be decoded.
    #[snafu(display("decoding PKCS#8 PEM private key"))]
    #[classify(no)]
    DecodingPkcs8Pem {
        /// The underlying error.
        source: pkcs8::der::Error,
    },
    /// Producing the JWS signature failed.
    #[snafu(display("signing JWS input"))]
    #[classify(no)]
    SigningJwsInput {
        /// The erased backend error.
        #[snafu(source(from(signature::Error, Box::new)))]
        source: BoxedSource,
    },
}

/// The shared key material behind a `PrivateKey` — the signer snapshot the
/// selectors hand out.
#[derive(Debug)]
struct PrivateKeyInner {
    signing_key: Key,
    // `jwk` carries the canonical `kid` (baked in at construction); it is the
    // single source of truth, so `key_id()` and the published JWK can't diverge.
    jwk: jwk::PublicJwk,
    thumbprint: String,
}

/// An asymmetric private key for JWS signing (ES256/384, RS/PS 256/384/512,
/// Ed25519, ML-DSA-44/65/87): a [`JwsSignerSelector`] /
/// [`AsymmetricJwsSignerSelector`] whose selection hands out the key's shared
/// inner [`JwsSigner`].
///
/// Generate one with [`generate`](Self::generate), or load one with
/// [`from_jwk`](Self::from_jwk) or [`from_secret`](Self::from_secret) (composing
/// a decoder like `JwkJson`, [`Pkcs8Der`], or [`Pkcs8Pem`]); cheap to clone
/// (`Arc`-backed).
#[derive(Debug, Clone)]
pub struct PrivateKey {
    inner: Arc<PrivateKeyInner>,
}

#[derive(Debug)]
enum Key {
    Es256(p256::ecdsa::SigningKey),
    Es384(p384::ecdsa::SigningKey),
    Rsa {
        key: rsa::PrivateKey,
        algorithm: RsaAlgorithm,
    },
    Ed25519 {
        key: ed25519_dalek::SigningKey,
        use_fully_specified_jws_algorithm: bool,
    },
    MlDsa44(ml_dsa::SigningKey<MlDsa44>),
    MlDsa65(ml_dsa::SigningKey<MlDsa65>),
    MlDsa87(ml_dsa::SigningKey<MlDsa87>),
}

impl Key {
    pub fn jws_algorithm(&self) -> &'static str {
        match self {
            Key::Es256(_) => "ES256",
            Key::Es384(_) => "ES384",
            Key::Rsa { algorithm, .. } => (*algorithm).into(),
            Key::Ed25519 {
                use_fully_specified_jws_algorithm: true,
                ..
            } => "Ed25519",
            Key::Ed25519 {
                use_fully_specified_jws_algorithm: false,
                ..
            } => "EdDSA",
            Key::MlDsa44(_) => "ML-DSA-44",
            Key::MlDsa65(_) => "ML-DSA-65",
            Key::MlDsa87(_) => "ML-DSA-87",
        }
    }

    // The `expect`s below are infallible by construction: an uncompressed SEC1
    // point always carries its x/y coordinates.
    #[allow(clippy::expect_used)]
    pub fn as_public_jwk(&self, kid: Option<&str>) -> jwk::PublicJwk {
        match self {
            Key::Es256(signing_key) => {
                let point = p256::ecdsa::VerifyingKey::from(signing_key).to_sec1_point(false);
                let x = point
                    .x()
                    .expect("uncompressed point always has x coordinate")
                    .to_vec();
                let y = point
                    .y()
                    .expect("uncompressed point always has a y coordinate")
                    .to_vec();

                jwk::PublicJwk::builder()
                    .algorithm(self.jws_algorithm())
                    .maybe_kid(kid)
                    .key_use(jwk::KeyUse::Sign)
                    .key(jwk::EcPublicKey::builder().crv("P-256").x(x).y(y).build())
                    .build()
            }
            Key::Es384(signing_key) => {
                let point = p384::ecdsa::VerifyingKey::from(signing_key).to_sec1_point(false);
                let x = point
                    .x()
                    .expect("uncompressed point always has x coordinate")
                    .to_vec();
                let y = point
                    .y()
                    .expect("uncompressed point always has a y coordinate")
                    .to_vec();

                jwk::PublicJwk::builder()
                    .algorithm(self.jws_algorithm())
                    .maybe_kid(kid)
                    .key_use(jwk::KeyUse::Sign)
                    .key(jwk::EcPublicKey::builder().crv("P-384").x(x).y(y).build())
                    .build()
            }
            Key::Rsa { key, .. } => convert_rsa_public_key_to_jwk(key, kid, self.jws_algorithm()),
            Key::Ed25519 { key, .. } => jwk::PublicJwk::builder()
                .algorithm(self.jws_algorithm())
                .maybe_kid(kid)
                .key_use(jwk::KeyUse::Sign)
                .key(
                    jwk::OkpPublicKey::builder()
                        .crv("Ed25519")
                        .x(*key.verifying_key().as_bytes())
                        .build(),
                )
                .build(),
            Key::MlDsa44(key) => ml_dsa_public_jwk(key, self.jws_algorithm(), kid),
            Key::MlDsa65(key) => ml_dsa_public_jwk(key, self.jws_algorithm(), kid),
            Key::MlDsa87(key) => ml_dsa_public_jwk(key, self.jws_algorithm(), kid),
        }
    }

    /// Returns the full private key in JWK format, including private key material.
    ///
    /// The returned value includes the `d` component (and `dp`, `dq`, `p`, `q`, `qi` for RSA)
    /// and must be treated as sensitive.
    // The `expect`s and `unreachable!`s below are infallible by construction and
    // locally checkable: a freshly derived private key always carries its
    // components, and each arm destructures the public JWK its own `as_public_jwk`
    // arm just built (`Es*` → `Ec`, `Ed25519` → `Okp`). Neither depends on caller
    // input nor on an invariant held at a distance.
    #[allow(clippy::expect_used, clippy::unreachable)]
    pub fn as_private_jwk(&self, kid: Option<&str>) -> jwk::AsymmetricPrivateJwk {
        use p256::elliptic_curve::PrimeField as _;

        match self {
            Key::Es256(signing_key) => {
                let jwk::PublicKey::Ec(public) = self.as_public_jwk(kid).into_key() else {
                    unreachable!("as_public_jwk builds an Ec key for this arm")
                };
                let d = signing_key
                    .as_nonzero_scalar()
                    .to_repr()
                    .as_slice()
                    .to_vec();
                build_private_jwk(
                    jwk::EcKey::builder()
                        .public(public)
                        .d(d)
                        .build()
                        .private_key()
                        .expect("d is set"),
                    self.jws_algorithm(),
                    kid,
                )
            }
            Key::Es384(signing_key) => {
                let jwk::PublicKey::Ec(public) = self.as_public_jwk(kid).into_key() else {
                    unreachable!("as_public_jwk builds an Ec key for this arm")
                };
                let d = signing_key
                    .as_nonzero_scalar()
                    .to_repr()
                    .as_slice()
                    .to_vec();
                build_private_jwk(
                    jwk::EcKey::builder()
                        .public(public)
                        .d(d)
                        .build()
                        .private_key()
                        .expect("d is set"),
                    self.jws_algorithm(),
                    kid,
                )
            }
            Key::Rsa { key, .. } => convert_rsa_to_private_jwk(key, kid, self.jws_algorithm()),
            Key::Ed25519 { key, .. } => {
                let jwk::PublicKey::Okp(public) = self.as_public_jwk(kid).into_key() else {
                    unreachable!("as_public_jwk builds an Okp key for this arm")
                };
                let d = key.as_bytes().to_vec();
                build_private_jwk(
                    jwk::OkpKey::builder()
                        .public(public)
                        .d(d)
                        .build()
                        .private_key()
                        .expect("d is set"),
                    self.jws_algorithm(),
                    kid,
                )
            }
            Key::MlDsa44(key) => ml_dsa_private_jwk(key, self.jws_algorithm(), kid),
            Key::MlDsa65(key) => ml_dsa_private_jwk(key, self.jws_algorithm(), kid),
            Key::MlDsa87(key) => ml_dsa_private_jwk(key, self.jws_algorithm(), kid),
        }
    }

    fn from_jwk(key: jwk::PrivateKey, alg: &str) -> Result<Self, SignerError> {
        match key {
            jwk::PrivateKey::Ec(ec) => match (ec.public.crv.as_str(), alg) {
                ("P-256", "ES256") => p256::ecdsa::SigningKey::from_slice(&ec.d)
                    .map(Key::Es256)
                    .context(InvalidEcPrivateKeySnafu { curve: "P-256" }),
                ("P-384", "ES384") => p384::ecdsa::SigningKey::from_slice(&ec.d)
                    .map(Key::Es384)
                    .context(InvalidEcPrivateKeySnafu { curve: "P-384" }),
                _ => JwkAlgorithmMismatchSnafu { alg }.fail(),
            },
            jwk::PrivateKey::Rsa(rsa_private) => {
                let n = rsa::BoxedUint::from_be_slice_vartime(&rsa_private.public.n);
                let e = rsa::BoxedUint::from_be_slice_vartime(&rsa_private.public.e);
                let d = rsa::BoxedUint::from_be_slice_vartime(&rsa_private.d);
                let mut primes = Vec::new();
                if let Some(ref p) = rsa_private.p {
                    primes.push(rsa::BoxedUint::from_be_slice_vartime(p));
                }
                if let Some(ref q) = rsa_private.q {
                    primes.push(rsa::BoxedUint::from_be_slice_vartime(q));
                }
                let rsa_key = rsa::PrivateKey::from_components(n, e, d, primes)
                    .context(InvalidRsaPrivateKeySnafu)?;
                let algorithm = alg
                    .parse()
                    .map_err(|_| JwkAlgorithmMismatchSnafu { alg }.build())?;
                Ok(Key::Rsa {
                    key: rsa_key,
                    algorithm,
                })
            }
            jwk::PrivateKey::Okp(okp) => match (okp.public.crv.as_str(), alg) {
                ("Ed25519", "EdDSA") => {
                    let d = okp.d.as_slice();
                    let bytes: [u8; 32] = d
                        .try_into()
                        .context(Ed25519WrongLengthSnafu { len: d.len() })?;
                    Ok(Key::Ed25519 {
                        key: ed25519_dalek::SigningKey::from_bytes(&bytes),
                        use_fully_specified_jws_algorithm: false,
                    })
                }
                ("Ed25519", "Ed25519") => {
                    let d = okp.d.as_slice();
                    let bytes: [u8; 32] = d
                        .try_into()
                        .context(Ed25519WrongLengthSnafu { len: d.len() })?;
                    Ok(Key::Ed25519 {
                        key: ed25519_dalek::SigningKey::from_bytes(&bytes),
                        use_fully_specified_jws_algorithm: true,
                    })
                }
                _ => JwkAlgorithmMismatchSnafu { alg }.fail(),
            },
            jwk::PrivateKey::Akp(akp) => match alg {
                "ML-DSA-44" => ml_dsa_from_jwk::<MlDsa44>(&akp, "ML-DSA-44").map(Key::MlDsa44),
                "ML-DSA-65" => ml_dsa_from_jwk::<MlDsa65>(&akp, "ML-DSA-65").map(Key::MlDsa65),
                "ML-DSA-87" => ml_dsa_from_jwk::<MlDsa87>(&akp, "ML-DSA-87").map(Key::MlDsa87),
                _ => JwkAlgorithmMismatchSnafu { alg }.fail(),
            },
            _ => JwkAlgorithmMismatchSnafu { alg }.fail(),
        }
    }
}

fn ml_dsa_public_jwk<P: MlDsaParams>(
    key: &ml_dsa::SigningKey<P>,
    alg: &'static str,
    kid: Option<&str>,
) -> jwk::PublicJwk {
    jwk::PublicJwk::builder()
        .maybe_kid(kid)
        .key_use(jwk::KeyUse::Sign)
        .key(
            jwk::AkpPublicKey::builder()
                .alg(alg)
                .r#pub(key.as_ref().encode().as_slice().iter().copied())
                .build(),
        )
        .build()
}

// `expect` is infallible: `r#priv` was just populated with the 32-byte seed.
#[allow(clippy::expect_used)]
fn ml_dsa_private_jwk<P: MlDsaParams>(
    key: &ml_dsa::SigningKey<P>,
    alg: &'static str,
    kid: Option<&str>,
) -> jwk::AsymmetricPrivateJwk {
    let public = jwk::AkpPublicKey::builder()
        .alg(alg)
        .r#pub(key.as_ref().encode().as_slice().iter().copied())
        .build();
    let akp_private = jwk::AkpKey::builder()
        .public(public)
        .r#priv(key.as_seed().as_slice().iter().copied())
        .build()
        .private_key()
        .expect("priv is set");
    build_private_jwk(akp_private, alg, kid)
}

fn ml_dsa_from_jwk<P: MlDsaParams>(
    akp: &jwk::AkpPrivateKey,
    alg: &'static str,
) -> Result<ml_dsa::SigningKey<P>, SignerError> {
    let seed = Zeroizing::new(ml_dsa::Seed::try_from(akp.r#priv.as_slice()).map_err(|_| {
        SignerError::MlDsaWrongSeedLength {
            alg,
            len: akp.r#priv.len(),
        }
    })?);
    let signing_key = ml_dsa::SigningKey::<P>::from_seed(&seed);
    if signing_key.as_ref().encode().as_slice() != akp.public.r#pub.as_slice() {
        return MlDsaPublicKeyMismatchSnafu { alg }.fail();
    }
    Ok(signing_key)
}

fn ml_dsa_sign<P: MlDsaParams>(
    key: &ml_dsa::SigningKey<P>,
    input: &[u8],
) -> Result<Vec<u8>, Error> {
    use signature::RandomizedSigner as _;

    // FIPS 204 recommends hedged (randomized) signing by default to resist
    // fault and side-channel attacks; RFC 9964 requires an empty context.
    Ok(key
        .expanded_key()
        .try_sign_with_rng(&mut rand::rng(), input)
        .inspect_err(|_| crate::diagnostics::failure("signing_failed"))
        .context(SigningJwsInputSnafu)?
        .encode()
        .to_vec())
}

fn build_private_jwk(
    key: impl Into<jwk::PrivateKey>,
    alg: &str,
    kid: Option<&str>,
) -> jwk::AsymmetricPrivateJwk {
    jwk::AsymmetricPrivateJwk::builder()
        .key(key)
        .key_use(jwk::KeyUse::Sign)
        .algorithm(alg)
        .maybe_kid(kid.map(String::from))
        .build()
}

// `private_key()` is infallible here: `d` is set on a real RSA private key.
#[allow(clippy::expect_used)]
fn convert_rsa_to_private_jwk(
    key: &rsa::PrivateKey,
    kid: Option<&str>,
    alg: &str,
) -> jwk::AsymmetricPrivateJwk {
    use rsa::traits::PrivateKeyParts as _;
    let primes = key.primes();

    let rsa_key = jwk::RsaKey::builder()
        .public(
            jwk::RsaPublicKey::builder()
                .e(key.e_bytes())
                .n(key.n_bytes())
                .build(),
        )
        .d(key.d().to_be_bytes())
        .maybe_p(primes.first().map(|p| p.to_be_bytes()))
        .maybe_q(primes.get(1).map(|q| q.to_be_bytes()))
        .maybe_dp(key.dp().map(rsa::BoxedUint::to_be_bytes))
        .maybe_dq(key.dq().map(rsa::BoxedUint::to_be_bytes))
        .maybe_qi(key.qinv().map(|qi| qi.retrieve().to_be_bytes()))
        .build();

    build_private_jwk(rsa_key.private_key().expect("d is set"), alg, kid)
}

fn convert_rsa_public_key_to_jwk(
    key: &rsa::PrivateKey,
    kid: Option<&str>,
    alg: &str,
) -> jwk::PublicJwk {
    jwk::PublicJwk::builder()
        .algorithm(alg)
        .maybe_kid(kid)
        .key_use(jwk::KeyUse::Sign)
        .key(
            jwk::RsaPublicKey::builder()
                .e(key.e_bytes())
                .n(key.n_bytes())
                .build(),
        )
        .build()
}

/// RSA modulus length of 2048 bits (current minimum).
pub const RSA_MODULUS_2048: u32 = 2048;

/// RSA modulus length of 3072 bits (commonly recommended).
pub const RSA_MODULUS_3072: u32 = 3072;

/// RSA modulus length of 4096 bits.
pub const RSA_MODULUS_4096: u32 = 4096;

/// Asymmetric algorithm for key generation, including RSA key parameters.
///
/// Used with [`PrivateKey::generate`]. For loading existing keys from PKCS#8,
/// use [`AsymmetricAlgorithm`] instead.
///
/// The RSA variants carry a `modulus_length` in bits: traditionally 2048
/// ([`RSA_MODULUS_2048`]), with 3072 ([`RSA_MODULUS_3072`]) a common
/// recommendation and 4096 ([`RSA_MODULUS_4096`]) where required. Cost grows
/// polynomially with modulus length while the security gain is sub-linear.
///
/// The post-quantum ML-DSA variants (FIPS 204, RFC 9964) correspond to NIST
/// security categories 2 (`ML-DSA-44`), 3 (`ML-DSA-65`), and 5 (`ML-DSA-87`) —
/// roughly 128-, 192-, and 256-bit classical equivalents — with larger keys and
/// signatures at higher levels.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateAlgorithm {
    /// ES256
    Es256,
    /// ES384
    Es384,
    /// RS256
    Rs256 {
        /// Modulus length in bits (see the type-level docs for guidance).
        modulus_length: u32,
    },
    /// RS384
    Rs384 {
        /// Modulus length in bits (see the type-level docs for guidance).
        modulus_length: u32,
    },
    /// RS512
    Rs512 {
        /// Modulus length in bits (see the type-level docs for guidance).
        modulus_length: u32,
    },
    /// PS256
    Ps256 {
        /// Modulus length in bits (see the type-level docs for guidance).
        modulus_length: u32,
    },
    /// PS384
    Ps384 {
        /// Modulus length in bits (see the type-level docs for guidance).
        modulus_length: u32,
    },
    /// PS512
    Ps512 {
        /// Modulus length in bits (see the type-level docs for guidance).
        modulus_length: u32,
    },
    /// Ed25519, using the algorithm name `EdDSA`
    EdDsa,
    /// Ed25519, using the algorithm name Ed25519
    Ed25519,
    /// ML-DSA-44 (post-quantum; smallest keys and signatures).
    MlDsa44,
    /// ML-DSA-65 (post-quantum; a common general-purpose choice).
    MlDsa65,
    /// ML-DSA-87 (post-quantum; highest security level, largest keys and signatures).
    MlDsa87,
}

/// Asymmetric algorithm for signing.
///
/// Used with [`Pkcs8Der`] and [`Pkcs8Pem`].
/// For generating new keys, use [`GenerateAlgorithm`] with [`PrivateKey::generate`].
// `UPPERCASE` serialization yields the JWA names (`Es256` -> `ES256`); the two
// non-uppercase names (`EdDSA`, `Ed25519`) are spelled out per variant.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::AsRefStr)]
#[strum(serialize_all = "UPPERCASE")]
pub enum AsymmetricAlgorithm {
    /// ES256
    Es256,
    /// ES384
    Es384,
    /// RS256
    Rs256,
    /// RS384
    Rs384,
    /// RS512
    Rs512,
    /// PS256
    Ps256,
    /// PS384
    Ps384,
    /// PS512
    Ps512,
    /// Ed25519, using the algorithm name `EdDSA`
    #[strum(serialize = "EdDSA")]
    EdDsa,
    /// Ed25519, using the algorithm name Ed25519
    #[strum(serialize = "Ed25519")]
    Ed25519,
    /// ML-DSA-44 (post-quantum; smallest keys and signatures).
    #[strum(serialize = "ML-DSA-44")]
    MlDsa44,
    /// ML-DSA-65 (post-quantum; a common general-purpose choice).
    #[strum(serialize = "ML-DSA-65")]
    MlDsa65,
    /// ML-DSA-87 (post-quantum; highest security level, largest keys and signatures).
    #[strum(serialize = "ML-DSA-87")]
    MlDsa87,
}

/// Internal algorithm families; generation also carries the RSA modulus length.
#[derive(Debug, Clone, Copy)]
enum KeyAlgorithm<RsaOptions = RsaAlgorithm> {
    Es256,
    Es384,
    Rsa(RsaOptions),
    Ed25519 {
        use_fully_specified_jws_algorithm: bool,
    },
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl From<GenerateAlgorithm> for KeyAlgorithm<(RsaAlgorithm, u32)> {
    fn from(algorithm: GenerateAlgorithm) -> Self {
        match algorithm {
            GenerateAlgorithm::Es256 => Self::Es256,
            GenerateAlgorithm::Es384 => Self::Es384,
            GenerateAlgorithm::Rs256 { modulus_length } => {
                Self::Rsa((RsaAlgorithm::Rs256, modulus_length))
            }
            GenerateAlgorithm::Rs384 { modulus_length } => {
                Self::Rsa((RsaAlgorithm::Rs384, modulus_length))
            }
            GenerateAlgorithm::Rs512 { modulus_length } => {
                Self::Rsa((RsaAlgorithm::Rs512, modulus_length))
            }
            GenerateAlgorithm::Ps256 { modulus_length } => {
                Self::Rsa((RsaAlgorithm::Ps256, modulus_length))
            }
            GenerateAlgorithm::Ps384 { modulus_length } => {
                Self::Rsa((RsaAlgorithm::Ps384, modulus_length))
            }
            GenerateAlgorithm::Ps512 { modulus_length } => {
                Self::Rsa((RsaAlgorithm::Ps512, modulus_length))
            }
            GenerateAlgorithm::EdDsa => Self::Ed25519 {
                use_fully_specified_jws_algorithm: false,
            },
            GenerateAlgorithm::Ed25519 => Self::Ed25519 {
                use_fully_specified_jws_algorithm: true,
            },
            GenerateAlgorithm::MlDsa44 => Self::MlDsa44,
            GenerateAlgorithm::MlDsa65 => Self::MlDsa65,
            GenerateAlgorithm::MlDsa87 => Self::MlDsa87,
        }
    }
}

impl From<AsymmetricAlgorithm> for KeyAlgorithm {
    fn from(algorithm: AsymmetricAlgorithm) -> Self {
        match algorithm {
            AsymmetricAlgorithm::Es256 => Self::Es256,
            AsymmetricAlgorithm::Es384 => Self::Es384,
            AsymmetricAlgorithm::Rs256 => Self::Rsa(RsaAlgorithm::Rs256),
            AsymmetricAlgorithm::Rs384 => Self::Rsa(RsaAlgorithm::Rs384),
            AsymmetricAlgorithm::Rs512 => Self::Rsa(RsaAlgorithm::Rs512),
            AsymmetricAlgorithm::Ps256 => Self::Rsa(RsaAlgorithm::Ps256),
            AsymmetricAlgorithm::Ps384 => Self::Rsa(RsaAlgorithm::Ps384),
            AsymmetricAlgorithm::Ps512 => Self::Rsa(RsaAlgorithm::Ps512),
            AsymmetricAlgorithm::EdDsa => Self::Ed25519 {
                use_fully_specified_jws_algorithm: false,
            },
            AsymmetricAlgorithm::Ed25519 => Self::Ed25519 {
                use_fully_specified_jws_algorithm: true,
            },
            AsymmetricAlgorithm::MlDsa44 => Self::MlDsa44,
            AsymmetricAlgorithm::MlDsa65 => Self::MlDsa65,
            AsymmetricAlgorithm::MlDsa87 => Self::MlDsa87,
        }
    }
}

impl PrivateKey {
    /// Generates an asymmetric key in memory.
    ///
    /// # Errors
    ///
    /// Returns an error if an RSA modulus length below 2048 bits is requested, or
    /// if key generation itself fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use huskarl_crypto_native::asymmetric::signer::{GenerateAlgorithm, PrivateKey};
    ///
    /// // Ed25519 takes no parameters; EC and RSA variants are also available
    /// // (RSA carries a modulus length — see `GenerateAlgorithm`).
    /// let signer = PrivateKey::generate(GenerateAlgorithm::Ed25519, Some("key-1".to_string()))?;
    ///
    /// // Publish the public half in a JWKS; the private half stays local and signs.
    /// let public_jwk = signer.as_private_jwk().public_jwk();
    /// # Ok::<(), huskarl_core::error::Error>(())
    /// ```
    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "huskarl.native.key.generate", level = "trace", skip_all)
    )]
    pub fn generate(key_type: GenerateAlgorithm, kid: Option<String>) -> Result<Self, Error> {
        fn rsa_key(modulus_length: u32) -> Result<rsa::PrivateKey, Error> {
            if modulus_length < RSA_MODULUS_2048 {
                crate::diagnostics::failure("rsa_modulus_too_small");

                return Err(Error::new(
                    RetryAdvice::No,
                    format!("RSA modulus length must be at least 2048 bits, got {modulus_length}"),
                ));
            }
            Ok(
                rsa::PrivateKey::new(&mut rand::rng(), modulus_length as usize)
                    .inspect_err(|_| crate::diagnostics::failure("key_generation_failed"))
                    .context(GeneratingRsaKeySnafu)?,
            )
        }

        let signing_key = match KeyAlgorithm::from(key_type) {
            KeyAlgorithm::Es256 => {
                use p256::elliptic_curve::Generate as _;
                Key::Es256(p256::ecdsa::SigningKey::generate())
            }
            KeyAlgorithm::Es384 => {
                use p384::elliptic_curve::Generate as _;
                Key::Es384(p384::ecdsa::SigningKey::generate())
            }
            KeyAlgorithm::Rsa((algorithm, modulus_length)) => Key::Rsa {
                key: rsa_key(modulus_length)?,
                algorithm,
            },
            KeyAlgorithm::Ed25519 {
                use_fully_specified_jws_algorithm,
            } => {
                let mut secret = [0u8; 32];
                rand::rng().fill_bytes(&mut secret);
                Key::Ed25519 {
                    key: ed25519_dalek::SigningKey::from_bytes(&secret),
                    use_fully_specified_jws_algorithm,
                }
            }
            KeyAlgorithm::MlDsa44 => Key::MlDsa44(
                ml_dsa::SigningKey::<MlDsa44>::generate_from_rng(&mut rand::rng()),
            ),
            KeyAlgorithm::MlDsa65 => Key::MlDsa65(
                ml_dsa::SigningKey::<MlDsa65>::generate_from_rng(&mut rand::rng()),
            ),
            KeyAlgorithm::MlDsa87 => Key::MlDsa87(
                ml_dsa::SigningKey::<MlDsa87>::generate_from_rng(&mut rand::rng()),
            ),
        };

        // The thumbprint (RFC 7638) is over the key material only, so setting
        // `kid` after computing it is immaterial — and taking `kid` by value
        // here (rather than borrowing) keeps the signature `Option<String>`.
        let mut jwk = signing_key.as_public_jwk(None);
        #[cfg(feature = "tracing")]
        tracing::trace!(
            algorithm = signing_key.jws_algorithm(),
            outcome = "success",
            "Signing key ready"
        );
        let thumbprint = jwk.thumbprint();
        jwk.kid = kid;

        Ok(Self {
            inner: Arc::new(PrivateKeyInner {
                signing_key,
                jwk,
                thumbprint,
            }),
        })
    }

    /// Returns the full private key in JWK format, including the private key
    /// material — the `d` component, plus `dp`, `dq`, `p`, `q`, `qi` for RSA.
    ///
    /// The JWK carries this key's own `kid` (fixed at construction), so a public
    /// JWK published from it and this key's signatures agree by construction.
    /// The returned value is sensitive and must be handled accordingly.
    #[must_use]
    pub fn as_private_jwk(&self) -> jwk::AsymmetricPrivateJwk {
        self.inner
            .signing_key
            .as_private_jwk(self.inner.jwk.kid.as_deref())
    }

    /// Constructs a private key from a [`jwk::AsymmetricPrivateJwk`].
    ///
    /// The JWK must have an `alg` field identifying the signing algorithm.
    /// The `kid` field, if present, is used as the key ID. Holding a
    /// [`jwk::PrivateJwk`], convert with `try_into()` — the conversion rejects
    /// symmetric keys.
    ///
    /// # Errors
    ///
    /// Returns an error if the JWK is missing its algorithm, uses an
    /// unsupported one, or contains invalid key material.
    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "huskarl.native.key.import", level = "trace", skip_all)
    )]
    pub fn from_jwk(mut private_jwk: jwk::AsymmetricPrivateJwk) -> Result<Self, Error> {
        let alg = private_jwk.algorithm().map(str::to_owned).ok_or_else(|| {
            crate::diagnostics::failure("missing_algorithm");
            Error::from(SignerError::MissingJwkAlgorithm)
        })?;
        let kid = private_jwk.kid.take();
        let signing_key = Key::from_jwk(private_jwk.into_key(), &alg)
            .inspect_err(|_| crate::diagnostics::failure("invalid_signing_key"))?;
        let jwk = signing_key.as_public_jwk(kid.as_deref());
        #[cfg(feature = "tracing")]
        tracing::trace!(
            algorithm = signing_key.jws_algorithm(),
            outcome = "success",
            "Signing key ready"
        );
        let thumbprint = jwk.thumbprint();

        Ok(Self {
            inner: Arc::new(PrivateKeyInner {
                signing_key,
                jwk,
                thumbprint,
            }),
        })
    }

    /// Finalizes a private key from a secret that yields a [`jwk::PrivateJwk`].
    ///
    /// The single loading funnel: compose a decoder onto your secret to reach a
    /// `Secret<Output = PrivateJwk>` — `secret.mapped(Pkcs8Der::new(alg))` for a
    /// PKCS#8 secret, or [`jwk::JwkJson`] for the blessed path — and this
    /// resolves it into a usable signer on any backend supporting the algorithm.
    ///
    /// The key ID follows a clear precedence: an explicit `kid` in the JWK wins;
    /// otherwise the secret's `identity` (e.g. a secret-manager version name)
    /// fills it; otherwise there is none.
    ///
    /// # Errors
    ///
    /// Returns an error if the secret cannot be fetched or decoded,
    /// if the JWK is symmetric (`oct`) rather than an asymmetric private key,
    /// or if it is not a valid signing key.
    pub async fn from_secret<S: Secret<Output = jwk::PrivateJwk>>(
        secret: S,
    ) -> Result<Self, Error> {
        let output = secret.get_secret_value().await?;
        // Explicit JWK kid > secret identity > none.
        let private_jwk = output.value.with_kid_fallback(output.identity);
        Self::from_jwk(private_jwk.try_into()?)
    }
}

/// Parses an ML-DSA PKCS#8 DER private key (RFC 9881).
///
/// Accepts both the `[0] seed` choice and the `both`
/// `SEQUENCE { seed, expandedKey }` choice (written by default by OpenSSL 3.5
/// and later), verifying that `expandedKey` matches `seed` per RFC 9881 §6.
/// Rejects `expandedKey`-only keys because RFC 9964 JWKs require the 32-byte
/// seed.
fn ml_dsa_from_pkcs8_der<P>(
    der: &[u8],
    alg: &'static str,
) -> Result<ml_dsa::SigningKey<P>, SignerError>
where
    P: MlDsaParams
        + ml_dsa::pkcs8::spki::AssociatedAlgorithmIdentifier<Params = pkcs8::der::AnyRef<'static>>,
{
    use pkcs8::der::{
        Decode as _, Reader as _, Tag, TagNumber,
        asn1::{ContextSpecific, OctetStringRef},
    };
    use subtle::ConstantTimeEq as _;

    let pki = pkcs8::PrivateKeyInfoRef::from_der(der)
        .map_err(pkcs8::Error::from)
        .context(DecodingPkcs8DerSnafu)?;
    pki.algorithm
        .assert_algorithm_oid(P::ALGORITHM_IDENTIFIER.oid)
        .map_err(pkcs8::Error::from)
        .context(DecodingPkcs8DerSnafu)?;
    if pki.algorithm.parameters.is_some() {
        return Err(SignerError::DecodingPkcs8Der {
            source: pkcs8::Error::ParametersMalformed,
        });
    }

    let mut outer = pkcs8::der::SliceReader::new(pki.private_key.as_bytes())
        .map_err(pkcs8::Error::from)
        .context(DecodingPkcs8DerSnafu)?;
    let (seed_bytes, expanded_bytes) = match Tag::peek(&outer)
        .map_err(pkcs8::Error::from)
        .context(DecodingPkcs8DerSnafu)?
    {
        Tag::ContextSpecific {
            number: TagNumber(0),
            constructed: false,
        } => {
            let seed_string =
                ContextSpecific::<&OctetStringRef>::decode_implicit(&mut outer, TagNumber(0))
                    .map_err(pkcs8::Error::from)
                    .context(DecodingPkcs8DerSnafu)?
                    .ok_or_else(|| SignerError::DecodingPkcs8Der {
                        source: pkcs8::KeyError::Invalid.into(),
                    })?;
            outer
                .finish()
                .map_err(pkcs8::Error::from)
                .context(DecodingPkcs8DerSnafu)?;
            (seed_string.value.as_bytes(), None)
        }
        Tag::OctetString => return Err(SignerError::MlDsaPkcs8MissingSeed),
        Tag::Sequence => {
            let (seed, expanded) = outer
                .sequence(|seq| {
                    let seed = <&OctetStringRef>::decode(seq)?;
                    let expanded = <&OctetStringRef>::decode(seq)?;
                    Ok::<_, pkcs8::der::Error>((seed.as_bytes(), expanded.as_bytes()))
                })
                .map_err(pkcs8::Error::from)
                .context(DecodingPkcs8DerSnafu)?;
            outer
                .finish()
                .map_err(pkcs8::Error::from)
                .context(DecodingPkcs8DerSnafu)?;
            (seed, Some(expanded))
        }
        _ => {
            return Err(SignerError::DecodingPkcs8Der {
                source: pkcs8::KeyError::Invalid.into(),
            });
        }
    };

    let seed = Zeroizing::new(ml_dsa::Seed::try_from(seed_bytes).map_err(|_| {
        SignerError::MlDsaWrongSeedLength {
            alg,
            len: seed_bytes.len(),
        }
    })?);
    let signing_key = ml_dsa::SigningKey::<P>::from_seed(&seed);

    if let Some(expanded_bytes) = expanded_bytes {
        // `ml-dsa` deprecates `to_expanded()` to discourage serializing keys in the
        // expanded form instead of as a 32-byte seed. We never emit expanded keys;
        // we only encode the derived key here to verify RFC 9881 §6's requirement
        // that `expandedKey` matches `seed` when both are present in PKCS#8.
        #[allow(deprecated)]
        let derived_expanded = Zeroizing::new(signing_key.expanded_key().to_expanded());
        if !bool::from(derived_expanded.as_slice().ct_eq(expanded_bytes)) {
            return MlDsaPkcs8ExpandedKeyMismatchSnafu { alg }.fail();
        }
    }

    Ok(signing_key)
}

/// Parses PKCS#8 DER bytes into a signing key of the given algorithm.
///
/// Backend-internal helper behind the [`pkcs8_der`] conversion, keeping the
/// per-algorithm decoding in one place.
fn key_from_pkcs8_der(der: &[u8], key_type: AsymmetricAlgorithm) -> Result<Key, SignerError> {
    match KeyAlgorithm::from(key_type) {
        KeyAlgorithm::Es256 => p256::ecdsa::SigningKey::from_pkcs8_der(der)
            .map(Key::Es256)
            .context(DecodingPkcs8DerSnafu),
        KeyAlgorithm::Es384 => p384::ecdsa::SigningKey::from_pkcs8_der(der)
            .map(Key::Es384)
            .context(DecodingPkcs8DerSnafu),
        KeyAlgorithm::Rsa(algorithm) => rsa::PrivateKey::from_pkcs8_der(der)
            .map(|key| Key::Rsa { key, algorithm })
            .context(DecodingPkcs8DerSnafu),
        KeyAlgorithm::Ed25519 {
            use_fully_specified_jws_algorithm,
        } => ed25519_dalek::SigningKey::from_pkcs8_der(der)
            .map(|key| Key::Ed25519 {
                key,
                use_fully_specified_jws_algorithm,
            })
            .context(DecodingPkcs8DerSnafu),
        KeyAlgorithm::MlDsa44 => {
            ml_dsa_from_pkcs8_der::<MlDsa44>(der, "ML-DSA-44").map(Key::MlDsa44)
        }
        KeyAlgorithm::MlDsa65 => {
            ml_dsa_from_pkcs8_der::<MlDsa65>(der, "ML-DSA-65").map(Key::MlDsa65)
        }
        KeyAlgorithm::MlDsa87 => {
            ml_dsa_from_pkcs8_der::<MlDsa87>(der, "ML-DSA-87").map(Key::MlDsa87)
        }
    }
}

/// Converts a PKCS#8 DER private key into a complete
/// [`jwk::AsymmetricPrivateJwk`], deriving the public half from the private
/// material and stamping `kid`.
///
/// This is the one crypto-bearing step in loading a non-JWK key: the result is
/// a self-describing JWK (`alg` from `algorithm`, public coordinates recomputed
/// — so Ed25519 seeds and public-less EC keys work too) that
/// [`PrivateKey::from_jwk`] on any backend supporting the algorithm can
/// finalize. PEM input is the same conversion behind a text unwrap; a JWK
/// secret skips it entirely.
///
/// For ML-DSA keys (RFC 9881), this function accepts both the `seed`-only form
/// and the `both` (`seed` and `expandedKey`) form that OpenSSL 3.5 and later
/// produce by default. It rejects the `expandedKey`-only form because RFC 9964
/// requires the 32-byte seed in the resulting JWK.
///
/// # Errors
///
/// Returns an error if `der` is not a valid PKCS#8 DER key for
/// `algorithm`.
pub fn pkcs8_der(
    der: &[u8],
    algorithm: AsymmetricAlgorithm,
    kid: Option<&str>,
) -> Result<jwk::AsymmetricPrivateJwk, Error> {
    let signing_key = key_from_pkcs8_der(der, algorithm)
        .inspect_err(|_| crate::diagnostics::failure("invalid_pkcs8_der"))?;
    Ok(signing_key.as_private_jwk(kid))
}

/// A [`SecretMap`] that decodes a PKCS#8 DER secret into a [`jwk::PrivateJwk`].
///
/// Compose it onto any byte secret — `secret.mapped(Pkcs8Der::new(alg))` — to
/// get a `Secret<Output = PrivateJwk>` for the JWK loading funnel. PKCS#8
/// carries no key ID, so [`with_kid`](Self::with_kid) stamps one onto the
/// produced JWK.
#[derive(Debug, Clone)]
pub struct Pkcs8Der {
    algorithm: AsymmetricAlgorithm,
    kid: Option<String>,
}

impl Pkcs8Der {
    /// Decodes a PKCS#8 DER key of the given algorithm, with no key ID.
    #[must_use]
    pub fn new(algorithm: AsymmetricAlgorithm) -> Self {
        Self {
            algorithm,
            kid: None,
        }
    }

    /// Stamps `kid` onto the produced JWK.
    #[must_use]
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }
}

impl SecretMap for Pkcs8Der {
    type In = SecretBytes;
    type Out = jwk::PrivateJwk;

    fn apply(&self, input: SecretBytes) -> Result<jwk::PrivateJwk, Error> {
        pkcs8_der(input.expose_secret(), self.algorithm, self.kid.as_deref()).map(Into::into)
    }
}

/// Converts a PKCS#8 PEM private key into a complete
/// [`jwk::AsymmetricPrivateJwk`].
///
/// PEM is just armored DER, so this unwraps the text envelope and defers to
/// [`pkcs8_der`] — identical public-key derivation, `kid` stamping, and error
/// folding, no separate per-algorithm decode.
///
/// # Errors
///
/// Returns an error if `pem` is not a valid PKCS#8 PEM key for
/// `algorithm`.
pub fn pkcs8_pem(
    pem: &str,
    algorithm: AsymmetricAlgorithm,
    kid: Option<&str>,
) -> Result<jwk::AsymmetricPrivateJwk, Error> {
    let (_label, document) = pkcs8::SecretDocument::from_pem(pem)
        .inspect_err(|_| crate::diagnostics::failure("invalid_pkcs8_pem"))
        .context(DecodingPkcs8PemSnafu)?;
    pkcs8_der(document.as_bytes(), algorithm, kid)
}

/// A [`SecretMap`] that decodes a PKCS#8 PEM secret into a [`jwk::PrivateJwk`].
///
/// The text counterpart of [`Pkcs8Der`]: `secret.mapped(Pkcs8Pem::new(alg))`.
/// Like the DER form it needs the algorithm (PKCS#8 does not disambiguate the
/// RSA signing schemes) and takes an optional [`with_kid`](Self::with_kid),
/// since PEM carries no key ID.
#[derive(Debug, Clone)]
pub struct Pkcs8Pem {
    algorithm: AsymmetricAlgorithm,
    kid: Option<String>,
}

impl Pkcs8Pem {
    /// Decodes a PKCS#8 PEM key of the given algorithm, with no key ID.
    #[must_use]
    pub fn new(algorithm: AsymmetricAlgorithm) -> Self {
        Self {
            algorithm,
            kid: None,
        }
    }

    /// Stamps `kid` onto the produced JWK.
    #[must_use]
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }
}

impl SecretMap for Pkcs8Pem {
    type In = SecretString;
    type Out = jwk::PrivateJwk;

    fn apply(&self, input: SecretString) -> Result<jwk::PrivateJwk, Error> {
        pkcs8_pem(input.expose_secret(), self.algorithm, self.kid.as_deref()).map(Into::into)
    }
}

impl JwsSignerSelector for PrivateKey {
    fn select_signer(&self) -> MaybeSendBoxFuture<'_, Arc<dyn JwsSigner>> {
        let snapshot: Arc<dyn JwsSigner> = self.inner.clone();
        Box::pin(async move { snapshot })
    }
}

impl AsymmetricJwsSignerSelector for PrivateKey {
    fn select_asymmetric_signer(&self) -> MaybeSendBoxFuture<'_, Arc<dyn AsymmetricJwsSigner>> {
        let snapshot: Arc<dyn AsymmetricJwsSigner> = self.inner.clone();
        Box::pin(async move { snapshot })
    }

    fn select_signer_by_thumbprint<'a>(
        &'a self,
        thumbprint: &'a str,
    ) -> MaybeSendBoxFuture<'a, Option<Arc<dyn AsymmetricJwsSigner>>> {
        let snapshot = (self.inner.thumbprint == thumbprint)
            .then(|| self.inner.clone() as Arc<dyn AsymmetricJwsSigner>);
        Box::pin(async move { snapshot })
    }
}

impl AsymmetricJwsSigner for PrivateKeyInner {
    fn public_key_jwk(&self) -> Cow<'_, jwk::PublicJwk> {
        Cow::Borrowed(&self.jwk)
    }
}

impl JwsSigner for PrivateKeyInner {
    fn jws_algorithm(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.signing_key.jws_algorithm())
    }

    fn key_id(&self) -> Option<Cow<'_, str>> {
        self.jwk.kid.as_deref().map(Cow::Borrowed)
    }

    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "huskarl.native.jws.sign", level = "trace", skip_all)
    )]
    fn sign<'a>(&'a self, input: &'a [u8]) -> MaybeSendBoxFuture<'a, Result<Vec<u8>, Error>> {
        // The panicking `Signer::sign` wrappers are off limits here: the load
        // paths accept keys that `generate` would refuse (e.g. an undersized
        // legacy RSA modulus the PSS/PKCS#1 encoding doesn't fit), so signing
        // can genuinely fail and must surface as an `Err`.
        Box::pin(async move {
            match &self.signing_key {
                Key::Es256(signing_key) => {
                    let signature: p256::ecdsa::Signature = signing_key
                        .try_sign(input)
                        .inspect_err(|_| crate::diagnostics::failure("signing_failed"))
                        .context(SigningJwsInputSnafu)?;
                    Ok(signature.to_vec())
                }
                Key::Es384(signing_key) => {
                    let signature: p384::ecdsa::Signature = signing_key
                        .try_sign(input)
                        .inspect_err(|_| crate::diagnostics::failure("signing_failed"))
                        .context(SigningJwsInputSnafu)?;
                    Ok(signature.to_vec())
                }
                Key::Rsa { key, algorithm } => {
                    let mut rng = rand::rng();
                    Ok(match algorithm {
                        RsaAlgorithm::Rs256 => {
                            key.pkcs1v15_sign_with_rng::<sha2::Sha256, _>(&mut rng, input)
                        }
                        RsaAlgorithm::Rs384 => {
                            key.pkcs1v15_sign_with_rng::<sha2::Sha384, _>(&mut rng, input)
                        }
                        RsaAlgorithm::Rs512 => {
                            key.pkcs1v15_sign_with_rng::<sha2::Sha512, _>(&mut rng, input)
                        }
                        RsaAlgorithm::Ps256 => {
                            key.pss_sign_with_rng::<sha2::Sha256, _>(&mut rng, input)
                        }
                        RsaAlgorithm::Ps384 => {
                            key.pss_sign_with_rng::<sha2::Sha384, _>(&mut rng, input)
                        }
                        RsaAlgorithm::Ps512 => {
                            key.pss_sign_with_rng::<sha2::Sha512, _>(&mut rng, input)
                        }
                    }
                    .map_err(signature::Error::from)
                    .inspect_err(|_| crate::diagnostics::failure("signing_failed"))
                    .context(SigningJwsInputSnafu)?)
                }
                Key::Ed25519 { key, .. } => Ok(key
                    .try_sign(input)
                    .inspect_err(|_| crate::diagnostics::failure("signing_failed"))
                    .context(SigningJwsInputSnafu)?
                    .to_vec()),
                Key::MlDsa44(key) => ml_dsa_sign(key, input),
                Key::MlDsa65(key) => ml_dsa_sign(key, input),
                Key::MlDsa87(key) => ml_dsa_sign(key, input),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pkcs8_rsa_preserves_each_selected_algorithm() {
        use huskarl_core::crypto::verifier::{JwsVerifier as _, KeyMatch};
        use pkcs8::EncodePrivateKey as _;

        use crate::asymmetric::verifier::AsymmetricPublicKey;

        let source = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let der = source.to_pkcs8_der().unwrap();
        for (algorithm, expected) in [
            (AsymmetricAlgorithm::Rs256, "RS256"),
            (AsymmetricAlgorithm::Rs384, "RS384"),
            (AsymmetricAlgorithm::Rs512, "RS512"),
            (AsymmetricAlgorithm::Ps256, "PS256"),
            (AsymmetricAlgorithm::Ps384, "PS384"),
            (AsymmetricAlgorithm::Ps512, "PS512"),
        ] {
            let jwk = pkcs8_der(der.as_bytes(), algorithm, Some("rsa-key")).unwrap();
            assert_eq!(jwk.algorithm(), Some(expected));
            assert_eq!(jwk.kid.as_deref(), Some("rsa-key"));
            let key = PrivateKey::from_jwk(jwk).unwrap();
            assert_eq!(key.as_private_jwk().algorithm(), Some(expected));
            let signer = key.select_asymmetric_signer().await;
            assert_eq!(signer.jws_algorithm().as_ref(), expected);
            let public = signer.public_key_jwk().into_owned();
            assert_eq!(public.algorithm(), Some(expected));
            let verifier = AsymmetricPublicKey::from_jwk(public).unwrap();
            let signature = signer.sign(b"message").await.unwrap();
            verifier
                .verify(
                    b"message",
                    &signature,
                    &KeyMatch::builder().alg(expected).build(),
                )
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn pkcs8_der_yields_a_complete_signing_jwk_with_the_requested_kid() {
        use p256::{ecdsa::signature::Verifier as _, elliptic_curve::Generate as _};
        use pkcs8::EncodePrivateKey as _;

        // A key we control, exported to PKCS#8 DER — the "raw" secret payload.
        let source = p256::ecdsa::SigningKey::generate();
        let der = source.to_pkcs8_der().unwrap();

        // Convert via the new path and stamp a kid (PKCS#8 carries none).
        let private_jwk =
            pkcs8_der(der.as_bytes(), AsymmetricAlgorithm::Es256, Some("key-1")).unwrap();
        assert_eq!(private_jwk.kid.as_deref(), Some("key-1"));
        assert_eq!(private_jwk.algorithm(), Some("ES256"));

        // It finalizes into a usable signer whose published kid can't diverge
        // from key_id() — single source of truth.
        let key = PrivateKey::from_jwk(private_jwk).unwrap();
        let signer = key.select_asymmetric_signer().await;
        assert_eq!(signer.key_id().as_deref(), Some("key-1"));
        assert_eq!(signer.public_key_jwk().kid.as_deref(), Some("key-1"));

        // Gold standard: a signature from the converted key verifies under the
        // ORIGINAL key's public half, proving the DER round-tripped to the same
        // private material.
        let signature_bytes = signer.sign(b"payload").await.unwrap();
        let signature = p256::ecdsa::Signature::from_slice(&signature_bytes).unwrap();
        let verifying_key = p256::ecdsa::VerifyingKey::from(&source);
        verifying_key.verify(b"payload", &signature).unwrap();
    }

    #[tokio::test]
    async fn pkcs8_der_carries_the_fully_specified_ed25519_algorithm_into_the_jwk() {
        use pkcs8::EncodePrivateKey as _;
        use rand::Rng as _;

        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let source = ed25519_dalek::SigningKey::from_bytes(&seed);
        let der = source.to_pkcs8_der().unwrap();

        // `Ed25519` selects the fully-specified JWS name; `EdDsa` would select
        // the classic `EdDSA`. That choice is not separate state — it lands in
        // the JWK's `alg` and round-trips back through the funnel.
        let jwk = pkcs8_der(der.as_bytes(), AsymmetricAlgorithm::Ed25519, Some("ed")).unwrap();
        assert_eq!(jwk.algorithm(), Some("Ed25519"));

        let key = PrivateKey::from_jwk(jwk).unwrap();
        assert_eq!(
            key.select_signer().await.jws_algorithm().as_ref(),
            "Ed25519"
        );

        // And the classic spelling survives the same trip.
        let classic = pkcs8_der(der.as_bytes(), AsymmetricAlgorithm::EdDsa, None).unwrap();
        assert_eq!(classic.algorithm(), Some("EdDSA"));
    }

    #[tokio::test]
    async fn from_secret_fills_kid_from_identity_then_prefers_an_explicit_jwk_kid() {
        use huskarl_core::secrets::{ProvidedSecret, Secret as _, SecretBytes, WithIdentity};
        use p256::elliptic_curve::Generate as _;
        use pkcs8::EncodePrivateKey as _;

        let source = p256::ecdsa::SigningKey::generate();
        let der = source.to_pkcs8_der().unwrap().as_bytes().to_vec();

        // PKCS#8 carries no kid, so the secret's identity fills it.
        let secret = WithIdentity::new(
            ProvidedSecret::new(SecretBytes::new(der.clone())),
            "version-42",
        )
        .mapped(Pkcs8Der::new(AsymmetricAlgorithm::Es256));
        let key = PrivateKey::from_secret(secret).await.unwrap();
        let signer = key.select_signer().await;
        assert_eq!(signer.key_id().as_deref(), Some("version-42"));

        // An explicit kid stamped onto the JWK wins over the identity.
        let secret = WithIdentity::new(ProvidedSecret::new(SecretBytes::new(der)), "version-42")
            .mapped(Pkcs8Der::new(AsymmetricAlgorithm::Es256).with_kid("explicit"));
        let key = PrivateKey::from_secret(secret).await.unwrap();
        let signer = key.select_signer().await;
        assert_eq!(signer.key_id().as_deref(), Some("explicit"));
    }

    #[tokio::test]
    async fn from_secret_loads_a_jwk_json_secret_with_no_alg_or_kid_arguments() {
        use huskarl_core::{
            jwk::JwkJson,
            secrets::{ProvidedSecret, Secret as _, SecretString},
        };

        // A self-describing JWK (its own alg + kid) stored as JSON. Loading
        // needs no algorithm or key-id argument at all.
        const PRIVATE_JWK: &str = r#"{
            "kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "in-the-jwk",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
            "d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE"
        }"#;

        let key = PrivateKey::from_secret(
            ProvidedSecret::new(SecretString::new(PRIVATE_JWK)).mapped(JwkJson),
        )
        .await
        .unwrap();

        let signer = key.select_signer().await;
        assert_eq!(signer.key_id().as_deref(), Some("in-the-jwk"));
        assert_eq!(signer.jws_algorithm().as_ref(), "ES256");
    }

    #[test]
    fn pkcs8_pem_unwraps_to_the_same_jwk_as_the_der_path() {
        use p256::elliptic_curve::Generate as _;
        use pkcs8::{EncodePrivateKey as _, LineEnding};

        let source = p256::ecdsa::SigningKey::generate();
        let pem = source.to_pkcs8_pem(LineEnding::LF).unwrap();
        let der = source.to_pkcs8_der().unwrap();

        let via_pem = pkcs8_pem(&pem, AsymmetricAlgorithm::Es256, Some("pem-key")).unwrap();
        let via_der =
            pkcs8_der(der.as_bytes(), AsymmetricAlgorithm::Es256, Some("pem-key")).unwrap();

        assert_eq!(via_pem.kid.as_deref(), Some("pem-key"));
        assert_eq!(via_pem.algorithm(), Some("ES256"));
        // PEM is just armored DER — both paths produce the identical JWK.
        assert_eq!(via_pem, via_der);
    }

    #[test]
    fn generate_rejects_small_rsa_modulus() {
        let _error = PrivateKey::generate(
            GenerateAlgorithm::Rs256 {
                modulus_length: 1024,
            },
            None,
        )
        .unwrap_err();
    }

    #[tokio::test]
    async fn sign_with_undersized_rsa_key_errors_instead_of_panicking() {
        // The load paths (unlike `generate`) accept legacy RSA keys below
        // 2048 bits, and PS512's PSS encoding (two 64-byte digests + 2) does
        // not fit a 1024-bit modulus — signing must fail as an error.
        let rsa_key = rsa::PrivateKey::new(&mut rand::rng(), 1024).unwrap();
        let signing_key = Key::Rsa {
            key: rsa_key,
            algorithm: RsaAlgorithm::Ps512,
        };
        let jwk = signing_key.as_public_jwk(None);
        let thumbprint = jwk.thumbprint();
        let key = PrivateKey {
            inner: Arc::new(PrivateKeyInner {
                signing_key,
                jwk,
                thumbprint,
            }),
        };

        let _error = key
            .select_signer()
            .await
            .sign(b"payload")
            .await
            .unwrap_err();
    }

    #[test]
    fn from_jwk_missing_algorithm() {
        let key = PrivateKey::generate(GenerateAlgorithm::Es256, None).unwrap();
        let private_jwk = jwk::AsymmetricPrivateJwk::builder()
            .key(key.as_private_jwk().into_key())
            .build();

        let _err = PrivateKey::from_jwk(private_jwk).unwrap_err();
    }

    #[test]
    fn from_jwk_key_type_mismatch() {
        let key = PrivateKey::generate(GenerateAlgorithm::Es256, None).unwrap();
        let private_jwk = jwk::AsymmetricPrivateJwk::builder()
            .key(key.as_private_jwk().into_key())
            .algorithm("RS256")
            .build();

        let _err = PrivateKey::from_jwk(private_jwk).unwrap_err();
    }

    #[test]
    fn ml_dsa_from_jwk_rejects_bad_seed_length_and_mismatched_pub() {
        let valid = PrivateKey::generate(GenerateAlgorithm::MlDsa65, Some("pq-1".into())).unwrap();
        let jwk::PrivateKey::Akp(valid_akp) = valid.as_private_jwk().into_key() else {
            panic!("expected AKP private key");
        };

        // Non-32-byte `priv` violates RFC 9964 seed-only representation.
        let bad_seed = jwk::AsymmetricPrivateJwk::builder()
            .key(
                jwk::AkpKey::builder()
                    .public(valid_akp.public.clone())
                    .r#priv([0u8; 16])
                    .build()
                    .private_key()
                    .unwrap(),
            )
            .build();
        let err = PrivateKey::from_jwk(bad_seed).unwrap_err();
        assert!(
            matches!(
                err.cause().downcast_ref::<SignerError>(),
                Some(SignerError::MlDsaWrongSeedLength {
                    alg: "ML-DSA-65",
                    len: 16,
                })
            ),
            "unexpected error: {err:#}"
        );

        // Mismatched `pub` (corrupted byte) is rejected rather than silently ignored.
        let mut bad_pub_bytes = valid_akp.public.r#pub.clone();
        bad_pub_bytes[0] ^= 0xFF;
        let mismatched_pub = jwk::AsymmetricPrivateJwk::builder()
            .key(
                jwk::AkpKey::builder()
                    .public(
                        jwk::AkpPublicKey::builder()
                            .alg("ML-DSA-65")
                            .r#pub(bad_pub_bytes)
                            .build(),
                    )
                    .r#priv(valid_akp.r#priv.clone())
                    .build()
                    .private_key()
                    .unwrap(),
            )
            .build();
        let err = PrivateKey::from_jwk(mismatched_pub).unwrap_err();
        assert!(
            matches!(
                err.cause().downcast_ref::<SignerError>(),
                Some(SignerError::MlDsaPublicKeyMismatch { alg: "ML-DSA-65" })
            ),
            "unexpected error: {err:#}"
        );
    }

    #[tokio::test]
    async fn pkcs8_der_and_pem_roundtrip_ml_dsa() {
        use huskarl_core::crypto::verifier::{JwsVerifier as _, KeyMatch};
        use pkcs8::EncodePrivateKey as _;

        use crate::asymmetric::verifier::AsymmetricPublicKey;

        async fn check<P>(
            sk: ml_dsa::SigningKey<P>,
            algorithm: AsymmetricAlgorithm,
            expected_alg: &str,
        ) where
            P: MlDsaParams,
            ml_dsa::SigningKey<P>: pkcs8::EncodePrivateKey,
        {
            let der = sk.to_pkcs8_der().unwrap();
            let pem = sk.to_pkcs8_pem(pkcs8::LineEnding::LF).unwrap();

            let from_der = pkcs8_der(der.as_bytes(), algorithm, Some("pq-pkcs8")).unwrap();
            let from_pem = pkcs8_pem(&pem, algorithm, Some("pq-pkcs8")).unwrap();
            assert_eq!(from_der, from_pem);
            assert_eq!(from_der.algorithm(), Some(expected_alg));

            let key = PrivateKey::from_jwk(from_der).unwrap();
            let signer = key.select_asymmetric_signer().await;
            let sig = signer.sign(b"pkcs8 test").await.unwrap();
            let verifier =
                AsymmetricPublicKey::from_jwk(signer.public_key_jwk().into_owned()).unwrap();
            verifier
                .verify(
                    b"pkcs8 test",
                    &sig,
                    &KeyMatch::builder()
                        .alg(expected_alg)
                        .kid("pq-pkcs8")
                        .build(),
                )
                .await
                .unwrap();
        }

        check(
            ml_dsa::SigningKey::<MlDsa44>::generate_from_rng(&mut rand::rng()),
            AsymmetricAlgorithm::MlDsa44,
            "ML-DSA-44",
        )
        .await;
        check(
            ml_dsa::SigningKey::<MlDsa65>::generate_from_rng(&mut rand::rng()),
            AsymmetricAlgorithm::MlDsa65,
            "ML-DSA-65",
        )
        .await;
        check(
            ml_dsa::SigningKey::<MlDsa87>::generate_from_rng(&mut rand::rng()),
            AsymmetricAlgorithm::MlDsa87,
            "ML-DSA-87",
        )
        .await;
    }
}
