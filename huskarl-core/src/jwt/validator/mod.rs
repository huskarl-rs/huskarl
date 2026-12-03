//! Validation infrastructure for JWT tokens.

use std::{collections::HashSet, sync::Arc};

use bon::Builder;
use serde::Deserialize;
use snafu::{ResultExt as _, Snafu, ensure};

use crate::{
    crypto::verifier::{JwsVerifier, KeyMatch, VerifyError},
    jwt::{JtiUniquenessChecker, JwsParseError, ParsedJws, parse_compact_jws},
    platform::{Duration, SystemTime},
    time::{Clock, PlatformClock},
};

mod checks;
mod claim_check;
mod validated_jwt;

use checks::{check_aud, check_str_claim, check_temporal, check_typ};
pub use checks::{within_max_age, within_max_age_secs};
pub use claim_check::ClaimCheck;
pub use validated_jwt::{ValidatedJwt, ValidatedJwtBuilder};

/// Default clock-skew leeway applied to temporal checks (`exp`, `nbf`, `iat`,
/// `DPoP` proof freshness). RFC 9449 §11.1 tells servers to accept proofs in a
/// reasonable window around the current time; the same reasoning applies to
/// access-token validation. Ten seconds absorbs real-world NTP drift without
/// meaningfully weakening proof freshness — override it with the `clock_leeway`
/// builder option on each validator.
pub const DEFAULT_CLOCK_LEEWAY: Duration = Duration::from_secs(10);

/// Validates a JWT: verifies the JWS signature and checks the registered claims
/// (`iss`/`sub`/`aud`/`typ`/`exp`/`iat`/`nbf`, and optionally `jti` uniqueness).
///
/// Build one with [`builder`](Self::builder); call [`validate`](Self::validate)
/// to verify a token and recover its claims.
///
/// # Warning
///
/// The defaults check **nothing beyond the signature and temporal claims**:
///
/// - `aud` and `iss` default to [`ClaimCheck::NoCheck`], so a bare
///   `JwtValidator::builder().verifier(v).build()` accepts a validly-signed
///   token minted for **any audience by any trusted-key issuer** — the classic
///   audience-confusion vulnerability. Set `.aud("your-audience")` and
///   `.iss("https://issuer")` unless cross-audience acceptance is intentional.
/// - `exp` is **not** required: a token with no expiry is accepted. Set
///   `require_exp(true)` unless non-expiring tokens are intentional.
///
/// The bundled profiles (RFC 9068 access tokens, OIDC ID tokens) already
/// require the audience, issuer, and expiry.
#[allow(clippy::struct_excessive_bools)]
#[allow(clippy::should_implement_trait)] // `sub` is the JWT claim name, not arithmetic subtraction
#[derive(Debug, Builder)]
pub struct JwtValidator {
    /// JWS verifier to use for token validation.
    #[builder(with = |verifier: impl JwsVerifier + 'static| Arc::new(verifier) as Arc<dyn JwsVerifier>)]
    verifier: Arc<dyn JwsVerifier>,
    /// Clock used for temporal claims; readings are clamped to `SystemTime`'s range.
    #[builder(
        default = Arc::<PlatformClock>::default(),
        with = |clock: impl Clock + 'static| Arc::new(clock) as Arc<dyn Clock>
    )]
    clock: Arc<dyn Clock>,
    /// Check on the `iss` claim. Defaults to [`ClaimCheck::NoCheck`] — see the
    /// [Warning](Self#warning). A plain string means "present and equal".
    #[builder(default, into)]
    iss: ClaimCheck,
    /// Check on the `sub` claim. A plain string means "present and equal".
    #[builder(default, into)]
    sub: ClaimCheck,
    /// Check on the `aud` claim. Defaults to [`ClaimCheck::NoCheck`] — see the
    /// [Warning](Self#warning). A plain string means "present and equal".
    #[builder(default, into)]
    aud: ClaimCheck,
    /// Type to validate against. A plain string means "present and equal".
    #[builder(default, into)]
    typ: ClaimCheck,
    /// The `exp` claim is required.
    #[builder(default)]
    require_exp: bool,
    /// The `iat` claim is required.
    #[builder(default)]
    require_iat: bool,
    /// The `jti` claim is required.
    #[builder(default)]
    require_jti: bool,
    /// Maximum allowed byte length for the `jti` claim. Defaults to 255.
    #[builder(default = 255)]
    max_jti_len: usize,
    /// Optional checker used to reject replayed `jti` values; see
    /// [`JtiUniquenessChecker`].
    #[builder(
        with = |checker: impl JtiUniquenessChecker + 'static| Arc::new(checker) as Arc<dyn JtiUniquenessChecker>,
        setters(
            some_fn(name = "token_jti_checker"),
            option_fn(name = "maybe_jti_checker_internal", vis = ""),
        ),
    )]
    jti_checker: Option<Arc<dyn JtiUniquenessChecker>>,
    /// Maximum token age to validate against.
    max_token_age: Option<Duration>,
    /// Leeway applied to the time-based checks (`exp`, `nbf`, `iat`, and
    /// `max_token_age`) to tolerate clock skew. Defaults to none.
    #[builder(default)]
    clock_leeway: Duration,
    /// Specifies which `crit` values as allowed.
    ///
    /// By default, no values are understood, and a token
    /// containing any values will be rejected. Values may
    /// be added, where the user of the token is able to
    /// understand and handle the corresponding extension.
    #[builder(default, with = FromIterator::from_iter)]
    allowed_crit: HashSet<String>,
    /// If set, restricts accepted signature algorithms to this set.
    ///
    /// Per OIDC Core §3.1.3.7 step 7, the `alg` value SHOULD be `RS256` or the algorithm
    /// registered during client registration. Use this to enforce an allowlist.
    ///
    /// Regardless of this setting, the algorithm `"none"` is always rejected.
    #[builder(with = FromIterator::from_iter)]
    allowed_algorithms: Option<HashSet<String>>,
}

impl<S: jwt_validator_builder::State> JwtValidatorBuilder<S> {
    /// _**Optional** ([Some](Self::jti_checker()) / [Option](Self::maybe_jti_checker()) setters)._
    /// Optional checker used to reject replayed `jti` values; see
    /// [`JtiUniquenessChecker`].
    #[deprecated(
        since = "0.10.2",
        note = "Use token_jti_checker; scheduled for removal in the next breaking release"
    )]
    pub fn jti_checker(
        self,
        checker: impl JtiUniquenessChecker + 'static,
    ) -> JwtValidatorBuilder<jwt_validator_builder::SetJtiChecker<S>>
    where
        S::JtiChecker: jwt_validator_builder::IsUnset,
    {
        self.token_jti_checker(checker)
    }

    /// _**Optional** ([Some](Self::jti_checker()) / [Option](Self::maybe_jti_checker()) setters)._
    /// Optional checker used to reject replayed `jti` values; see
    /// [`JtiUniquenessChecker`].
    #[deprecated(
        since = "0.10.2",
        note = "Use maybe_token_jti_checker; scheduled for removal in the next breaking release"
    )]
    pub fn maybe_jti_checker(
        self,
        checker: Option<impl JtiUniquenessChecker + 'static>,
    ) -> JwtValidatorBuilder<jwt_validator_builder::SetJtiChecker<S>>
    where
        S::JtiChecker: jwt_validator_builder::IsUnset,
    {
        self.maybe_token_jti_checker(
            checker.map(|checker| Arc::new(checker) as Arc<dyn JtiUniquenessChecker>),
        )
    }

    /// _**Optional** ([Some](Self::token_jti_checker()) / [Option](Self::maybe_token_jti_checker()) setters)._
    /// Optional checker used to reject replayed `jti` values; see
    /// [`JtiUniquenessChecker`].
    pub fn maybe_token_jti_checker(
        self,
        checker: Option<Arc<dyn JtiUniquenessChecker>>,
    ) -> JwtValidatorBuilder<jwt_validator_builder::SetJtiChecker<S>>
    where
        S::JtiChecker: jwt_validator_builder::IsUnset,
    {
        self.maybe_jti_checker_internal(checker)
    }
}

impl JwtValidator {
    fn validate_header(&self, alg: &str, crit: &[String]) -> Result<(), JwtValidationError> {
        ensure!(alg != "none", UnsignedTokenSnafu);

        if let Some(allowed) = &self.allowed_algorithms {
            ensure!(
                allowed.contains(alg),
                DisallowedAlgorithmSnafu {
                    alg: alg.to_string()
                }
            );
        }

        ensure!(
            crit.iter().all(|v| self.allowed_crit.contains(v)),
            UnrecognizedCriticalHeaderSnafu {
                params: crit.to_vec()
            }
        );

        Ok(())
    }

    async fn validate_jti(&self, jti: Option<&str>) -> Result<(), JwtValidationError> {
        if let Some(jti) = jti {
            ensure!(
                jti.len() <= self.max_jti_len,
                JtiTooLongSnafu {
                    len: jti.len(),
                    max_len: self.max_jti_len,
                }
            );
            if let Some(jti_checker) = self.jti_checker.as_ref() {
                ensure!(
                    !jti_checker
                        .check_and_mark_seen(jti)
                        .await
                        .context(JtiCheckSnafu)?,
                    JtiNotUniqueSnafu
                );
            }
        }
        Ok(())
    }

    fn check_required_claims(
        &self,
        exp: Option<SystemTime>,
        iat: Option<SystemTime>,
        jti: Option<&str>,
    ) -> Result<(), JwtValidationError> {
        if self.require_exp {
            ensure!(exp.is_some(), RequiredClaimMissingSnafu { claim: "exp" });
        }
        if self.require_iat {
            ensure!(iat.is_some(), RequiredClaimMissingSnafu { claim: "iat" });
        }
        if self.require_jti {
            ensure!(jti.is_some(), RequiredClaimMissingSnafu { claim: "jti" });
        }
        Ok(())
    }

    /// Validate a pre-parsed JWS, returning a [`ValidatedJwt`] on success.
    ///
    /// # Errors
    ///
    /// Returns a [`JwtValidationError`] if the token is invalid.
    pub async fn validate_parsed_jws<C: for<'de> Deserialize<'de> + Clone + 'static>(
        &self,
        parsed_jwt: ParsedJws<(), C>,
    ) -> Result<ValidatedJwt<C>, JwtValidationError> {
        self.validate_parsed_jws_at(parsed_jwt, self.clock.now())
            .await
    }

    /// Validates a pre-parsed JWS using the supplied timestamp for every temporal check.
    /// The timestamp is clamped to the platform's `SystemTime` range.
    ///
    /// # Errors
    ///
    /// Returns a [`JwtValidationError`] if the token is invalid.
    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "huskarl.jwt.validate", level = "trace", skip_all)
    )]
    pub async fn validate_parsed_jws_at<C: for<'de> Deserialize<'de> + Clone + 'static>(
        &self,
        parsed_jwt: ParsedJws<(), C>,
        now: jiff::Timestamp,
    ) -> Result<ValidatedJwt<C>, JwtValidationError> {
        let result = self.validate_parsed_inner(parsed_jwt, now).await;
        #[cfg(feature = "tracing")]
        match &result {
            Ok(_) => tracing::trace!(
                outcome = "success",
                "JWT signature and registered claims validated"
            ),
            Err(error) => tracing::debug!(
                outcome = "error",
                reason = error.outcome().as_str(),
                "JWT validation failed"
            ),
        }
        result
    }

    async fn validate_parsed_inner<C: for<'de> Deserialize<'de> + Clone + 'static>(
        &self,
        parsed_jwt: ParsedJws<(), C>,
        now: jiff::Timestamp,
    ) -> Result<ValidatedJwt<C>, JwtValidationError> {
        #[cfg(feature = "tracing")]
        tracing::trace!(
            audience_check_enabled = !matches!(self.aud, ClaimCheck::NoCheck),
            token_type_check_enabled = !matches!(self.typ, ClaimCheck::NoCheck),
            issuer_check_enabled = !matches!(self.iss, ClaimCheck::NoCheck),
            subject_check_enabled = !matches!(self.sub, ClaimCheck::NoCheck),
            replay_check_enabled = self.jti_checker.is_some(),
            "JWT validation policy"
        );
        let now = crate::time::system_time_from_timestamp_saturating(now);

        self.validate_header(&parsed_jwt.header.alg, &parsed_jwt.header.crit)?;

        let key_match = KeyMatch {
            alg: &parsed_jwt.header.alg,
            kid: parsed_jwt.header.kid.as_deref(),
        };
        self.verifier
            .verify(&parsed_jwt.signing_input, &parsed_jwt.signature, &key_match)
            .await
            .context(SignatureSnafu)?;

        check_aud(&self.aud, &parsed_jwt.claims.aud)?;
        self.check_required_claims(
            parsed_jwt.claims.exp,
            parsed_jwt.claims.iat,
            parsed_jwt.claims.jti.as_deref(),
        )?;

        if let Some(max_token_age) = self.max_token_age {
            let issued_at = parsed_jwt
                .claims
                .iat
                .ok_or_else(|| RequiredClaimMissingSnafu { claim: "iat" }.build())?;

            ensure!(
                within_max_age(now, issued_at, max_token_age, self.clock_leeway),
                TokenTooOldSnafu {
                    issued_at,
                    max_token_age
                }
            );
        }

        check_typ(&self.typ, parsed_jwt.header.typ.as_deref())?;
        check_str_claim("iss", &self.iss, parsed_jwt.claims.iss.as_deref())?;
        check_str_claim("sub", &self.sub, parsed_jwt.claims.sub.as_deref())?;

        check_temporal(
            now,
            self.clock_leeway,
            parsed_jwt.claims.exp,
            parsed_jwt.claims.nbf,
            parsed_jwt.claims.iat,
        )?;

        // Burn JTI after all other checks have passed.
        self.validate_jti(parsed_jwt.claims.jti.as_deref()).await?;

        Ok(ValidatedJwt {
            iss: parsed_jwt.claims.iss.map(Into::into),
            sub: parsed_jwt.claims.sub.map(Into::into),
            aud: parsed_jwt.claims.aud.iter().map(Into::into).collect(),
            iat: parsed_jwt.claims.iat,
            exp: parsed_jwt.claims.exp,
            jti: parsed_jwt.claims.jti.map(Into::into),
            cnf: parsed_jwt.claims.cnf,
            claims: match parsed_jwt.claims.claims {
                std::borrow::Cow::Borrowed(c) => c.clone(),
                std::borrow::Cow::Owned(c) => c,
            },
        })
    }

    /// Validate a JWT token, returning a [`ValidatedJwt`] on success.
    ///
    /// Uses two-phase parsing: the JWT is first parsed and validated structurally
    /// (signature, standard claims), then the extra claims are deserialized into
    /// the target type `C`. If the token is valid but does not contain the required
    /// extra claims, returns [`JwtValidationError::ExtraClaims`] instead of
    /// [`JwtValidationError::Parse`].
    ///
    /// # Errors
    ///
    /// Returns a [`JwtValidationError`] if the token is invalid.
    pub async fn validate<C: Clone + for<'de> Deserialize<'de> + 'static>(
        &self,
        token: &str,
    ) -> Result<ValidatedJwt<C>, JwtValidationError> {
        self.validate_at(token, self.clock.now()).await
    }

    /// Validates a JWT using the supplied timestamp for every temporal check.
    /// The configured clock is not read.
    ///
    /// # Errors
    ///
    /// Returns a [`JwtValidationError`] if the token is invalid.
    pub async fn validate_at<C: Clone + for<'de> Deserialize<'de> + 'static>(
        &self,
        token: &str,
        now: jiff::Timestamp,
    ) -> Result<ValidatedJwt<C>, JwtValidationError> {
        let parsed_jwt = parse_compact_jws::<(), serde_json::Value>(token)
            .context(ParseSnafu)
            .inspect_err(|_| {
                #[cfg(feature = "tracing")]
                tracing::debug!(
                    outcome = "error",
                    reason = "malformed_jwt",
                    "JWT parsing failed"
                );
            })?;
        let validated = self.validate_parsed_jws_at(parsed_jwt, now).await?;
        validated
            .try_map_claims(|value| {
                if std::any::TypeId::of::<C>() == std::any::TypeId::of::<()>() {
                    serde_json::from_value(serde_json::Value::Null).context(ExtraClaimsSnafu)
                } else {
                    serde_json::from_value(value).context(ExtraClaimsSnafu)
                }
            })
            .inspect_err(|_| {
                #[cfg(feature = "tracing")]
                tracing::debug!(
                    outcome = "error",
                    reason = "invalid_extra_claims",
                    "JWT application claims could not be decoded"
                );
            })
    }
}

// Render times as the NumericDate values found in JWT claims instead of using
// the unrelated `SystemTime` debug representation.
fn epoch_seconds(time: &SystemTime) -> i64 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
        // Negative values are valid NumericDate timestamps before 1970.
        Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

/// Validation errors that can occur while processing a JWT.
///
/// Diagnostic messages include the values used in time and claim comparisons.
#[derive(Debug, Snafu)]
pub enum JwtValidationError {
    /// The token could not be parsed as a compact JWS.
    #[snafu(display("parsing the token as a compact JWS"))]
    Parse {
        /// The underlying error.
        source: JwsParseError,
    },
    /// The token signature is invalid.
    #[snafu(display("verifying the token signature"))]
    Signature {
        /// The underlying error.
        source: VerifyError,
    },
    /// The token is unsigned.
    #[snafu(display("the token is unsigned"))]
    UnsignedToken,
    /// The token uses a disallowed signature algorithm.
    #[snafu(display("the token is signed with the disallowed algorithm '{alg}'"))]
    DisallowedAlgorithm {
        /// The algorithm used by the token.
        alg: String,
    },
    /// The token contains unrecognized critical header parameters.
    #[snafu(display(
        "the token has unrecognised critical header parameters: {}",
        params.join(", ")
    ))]
    UnrecognizedCriticalHeader {
        /// The unrecognized critical header parameters.
        params: Vec<String>,
    },
    /// The token is expired.
    #[snafu(display(
        "the token expired at {} (now {})",
        epoch_seconds(expiration),
        epoch_seconds(now)
    ))]
    Expired {
        /// The expiration timestamp of the JWT.
        expiration: SystemTime,
        /// The current time.
        now: SystemTime,
    },
    /// The token is not yet valid.
    #[snafu(display(
        "the token is not valid before {} (now {})",
        epoch_seconds(not_before),
        epoch_seconds(now)
    ))]
    NotYetValid {
        /// The not-before timestamp of the JWT.
        not_before: SystemTime,
        /// The current time.
        now: SystemTime,
    },
    /// The token is issued in the future.
    #[snafu(display(
        "the token was issued at {}, which is in the future (now {})",
        epoch_seconds(issued_at),
        epoch_seconds(now)
    ))]
    IssuedInFuture {
        /// The issued-at timestamp of the JWT.
        issued_at: SystemTime,
        /// The current time.
        now: SystemTime,
    },
    /// The token is too old.
    #[snafu(display(
        "the token was issued at {}, older than the maximum age of {max_token_age:?}",
        epoch_seconds(issued_at)
    ))]
    TokenTooOld {
        /// The issued-at timestamp of the JWT.
        issued_at: SystemTime,
        /// The maximum age of the token.
        max_token_age: Duration,
    },
    /// The token type claim is invalid.
    #[snafu(display(
        "the token has an invalid 'typ' header: {}",
        typ.as_deref().map_or_else(|| "absent".to_owned(), |typ| format!("'{typ}'"))
    ))]
    InvalidTokenType {
        /// The type of the JWT.
        typ: Option<String>,
    },
    /// A claim did not match the expected value.
    #[snafu(display("the '{claim}' claim is '{actual}', expected '{expected}'"))]
    ClaimMismatch {
        /// The claim name.
        claim: &'static str,
        /// The expected value.
        expected: String,
        /// The actual value.
        actual: String,
    },
    /// A required claim is missing from the JWT.
    #[snafu(display("the token has no '{claim}' claim, which is required"))]
    RequiredClaimMissing {
        /// The missing claim.
        claim: &'static str,
    },
    /// The `jti` claim exceeds the maximum allowed length.
    #[snafu(display("the 'jti' claim is {len} bytes, over the maximum of {max_len}"))]
    JtiTooLong {
        /// The length of the `jti` value in bytes.
        len: usize,
        /// The maximum allowed length in bytes.
        max_len: usize,
    },
    /// The JTI was required to be unique, but was previously marked as seen.
    #[snafu(display("the 'jti' claim was required to be unique but has been seen before"))]
    JtiNotUnique,
    /// There was an internal failure when attempting to check for JTI uniqueness.
    #[snafu(display("checking whether the 'jti' claim is unique"))]
    JtiCheck {
        /// The underlying error.
        source: crate::error::Error,
    },
    /// The token is structurally valid but does not contain the required extra claims.
    #[snafu(display("deserialising the token's application claims"))]
    ExtraClaims {
        /// The underlying deserialization error.
        source: serde_json::Error,
    },
}

impl crate::error::propagation::Cause for JwtValidationError {
    fn origin(&self) -> crate::error::propagation::Origin<'_> {
        use crate::error::propagation::Origin;

        match self {
            Self::Signature {
                source: VerifyError::Other { source },
            }
            | Self::JtiCheck { source } => Origin::Propagates(source),
            Self::Signature { source } => Origin::Establishes(source.retry_advice().into()),
            _ => Origin::Establishes(crate::error::RetryAdvice::No.into()),
        }
    }
}

/// A bounded JWT validation failure classification for metrics and diagnostics.
///
/// Tokens, claim values, and backend messages are never included.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtValidationOutcome {
    /// The token could not be parsed as a compact JWS.
    ///
    /// Label: `"malformed_jwt"`.
    MalformedJwt,
    /// No verification key matched the token.
    ///
    /// Label: `"no_matching_key"`.
    NoMatchingKey,
    /// Verification keys were unavailable.
    ///
    /// Label: `"keys_unavailable"`.
    KeysUnavailable,
    /// Multiple verification keys matched the token.
    ///
    /// Label: `"ambiguous_key"`.
    AmbiguousKey,
    /// The signature encoding was malformed.
    ///
    /// Label: `"malformed_signature"`.
    MalformedSignature,
    /// The signature did not verify.
    ///
    /// Label: `"signature_mismatch"`.
    SignatureMismatch,
    /// The verification backend failed.
    ///
    /// Label: `"error"`.
    Error,
    /// The token was unsigned.
    ///
    /// Label: `"unsigned_token"`.
    UnsignedToken,
    /// The signature algorithm was not permitted.
    ///
    /// Label: `"disallowed_algorithm"`.
    DisallowedAlgorithm,
    /// A critical header parameter was not recognized.
    ///
    /// Label: `"unrecognized_critical_header"`.
    UnrecognizedCriticalHeader,
    /// The token had expired.
    ///
    /// Label: `"expired"`.
    Expired,
    /// The token was not yet valid.
    ///
    /// Label: `"not_yet_valid"`.
    NotYetValid,
    /// The token was issued in the future.
    ///
    /// Label: `"issued_in_future"`.
    IssuedInFuture,
    /// The token exceeded the permitted age.
    ///
    /// Label: `"token_too_old"`.
    TokenTooOld,
    /// The token type was invalid.
    ///
    /// Label: `"invalid_token_type"`.
    InvalidTokenType,
    /// The audience did not match.
    ///
    /// Label: `"audience_mismatch"`.
    AudienceMismatch,
    /// The issuer did not match.
    ///
    /// Label: `"issuer_mismatch"`.
    IssuerMismatch,
    /// The subject did not match.
    ///
    /// Label: `"subject_mismatch"`.
    SubjectMismatch,
    /// Another claim did not match.
    ///
    /// Label: `"claim_mismatch"`.
    ClaimMismatch,
    /// The required audience was absent.
    ///
    /// Label: `"audience_missing"`.
    AudienceMissing,
    /// The required issuer was absent.
    ///
    /// Label: `"issuer_missing"`.
    IssuerMissing,
    /// The required subject was absent.
    ///
    /// Label: `"subject_missing"`.
    SubjectMissing,
    /// Another required claim was absent.
    ///
    /// Label: `"required_claim_missing"`.
    RequiredClaimMissing,
    /// The JTI exceeded the length limit.
    ///
    /// Label: `"jti_too_long"`.
    JtiTooLong,
    /// The JTI had already been used.
    ///
    /// Label: `"jti_not_unique"`.
    JtiNotUnique,
    /// The JTI uniqueness check failed.
    ///
    /// Label: `"jti_backend_error"`.
    JtiBackendError,
    /// Application claims could not be deserialized.
    ///
    /// Label: `"invalid_extra_claims"`.
    InvalidExtraClaims,
}

impl JwtValidationOutcome {
    /// Returns the value emitted in the `outcome` metrics label.
    ///
    /// See each variant for its label. Existing labels remain stable within a
    /// semver-compatible release; new labels may be added. Consumers must
    /// tolerate unknown labels.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MalformedJwt => "malformed_jwt",
            Self::NoMatchingKey => "no_matching_key",
            Self::KeysUnavailable => "keys_unavailable",
            Self::AmbiguousKey => "ambiguous_key",
            Self::MalformedSignature => "malformed_signature",
            Self::SignatureMismatch => "signature_mismatch",
            Self::Error => "error",
            Self::UnsignedToken => "unsigned_token",
            Self::DisallowedAlgorithm => "disallowed_algorithm",
            Self::UnrecognizedCriticalHeader => "unrecognized_critical_header",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::IssuedInFuture => "issued_in_future",
            Self::TokenTooOld => "token_too_old",
            Self::InvalidTokenType => "invalid_token_type",
            Self::AudienceMismatch => "audience_mismatch",
            Self::IssuerMismatch => "issuer_mismatch",
            Self::SubjectMismatch => "subject_mismatch",
            Self::ClaimMismatch => "claim_mismatch",
            Self::AudienceMissing => "audience_missing",
            Self::IssuerMissing => "issuer_missing",
            Self::SubjectMissing => "subject_missing",
            Self::RequiredClaimMissing => "required_claim_missing",
            Self::JtiTooLong => "jti_too_long",
            Self::JtiNotUnique => "jti_not_unique",
            Self::JtiBackendError => "jti_backend_error",
            Self::InvalidExtraClaims => "invalid_extra_claims",
        }
    }
}

impl JwtValidationError {
    /// Classifies the failure without exposing tokens, claim values, or backend messages.
    #[must_use]
    pub fn outcome(&self) -> JwtValidationOutcome {
        match self {
            Self::Parse { .. } => JwtValidationOutcome::MalformedJwt,
            Self::Signature { source } => match source {
                VerifyError::NoMatchingKey => JwtValidationOutcome::NoMatchingKey,
                VerifyError::KeysUnavailable => JwtValidationOutcome::KeysUnavailable,
                VerifyError::AmbiguousKeyMatch => JwtValidationOutcome::AmbiguousKey,
                VerifyError::MalformedSignature { .. } => JwtValidationOutcome::MalformedSignature,
                VerifyError::SignatureMismatch => JwtValidationOutcome::SignatureMismatch,
                VerifyError::Other { .. } => JwtValidationOutcome::Error,
            },
            Self::UnsignedToken => JwtValidationOutcome::UnsignedToken,
            Self::DisallowedAlgorithm { .. } => JwtValidationOutcome::DisallowedAlgorithm,
            Self::UnrecognizedCriticalHeader { .. } => {
                JwtValidationOutcome::UnrecognizedCriticalHeader
            }
            Self::Expired { .. } => JwtValidationOutcome::Expired,
            Self::NotYetValid { .. } => JwtValidationOutcome::NotYetValid,
            Self::IssuedInFuture { .. } => JwtValidationOutcome::IssuedInFuture,
            Self::TokenTooOld { .. } => JwtValidationOutcome::TokenTooOld,
            Self::InvalidTokenType { .. } => JwtValidationOutcome::InvalidTokenType,
            Self::ClaimMismatch { claim, .. } => match *claim {
                "aud" => JwtValidationOutcome::AudienceMismatch,
                "iss" => JwtValidationOutcome::IssuerMismatch,
                "sub" => JwtValidationOutcome::SubjectMismatch,
                _ => JwtValidationOutcome::ClaimMismatch,
            },
            Self::RequiredClaimMissing { claim } => match *claim {
                "aud" => JwtValidationOutcome::AudienceMissing,
                "iss" => JwtValidationOutcome::IssuerMissing,
                "sub" => JwtValidationOutcome::SubjectMissing,
                _ => JwtValidationOutcome::RequiredClaimMissing,
            },
            Self::JtiTooLong { .. } => JwtValidationOutcome::JtiTooLong,
            Self::JtiNotUnique => JwtValidationOutcome::JtiNotUnique,
            Self::JtiCheck { .. } => JwtValidationOutcome::JtiBackendError,
            Self::ExtraClaims { .. } => JwtValidationOutcome::InvalidExtraClaims,
        }
    }
}

#[cfg(test)]
mod tests;
