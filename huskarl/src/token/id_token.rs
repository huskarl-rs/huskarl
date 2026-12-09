//! `OpenID` Connect ID token support.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use bon::Builder;
use serde::{Deserialize, Serialize};
use snafu::{ensure, prelude::*};

use crate::core::{
    crypto::verifier::JwsVerifier,
    jwt::validator::{
        ClaimCheck, JwtValidationError, JwtValidationOutcome, JwtValidator, ValidatedJwt,
        within_max_age_secs,
    },
    platform::{Duration, SystemTime},
    time::{Clock, PlatformClock},
};

/// An `OpenID` Connect ID token: the compact-JWS string exactly as received.
///
/// Obtained from
/// [`TokenResponse::id_token`](crate::grant::core::TokenResponse::id_token). It
/// is unverified — validate it with [`IdTokenValidator`] before trusting any
/// claim. [`token`](Self::token) exposes the raw string, e.g. to pass back as an
/// `id_token_hint`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdToken(String);

impl std::fmt::Debug for IdToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("IdToken").field(&"[REDACTED]").finish()
    }
}

impl IdToken {
    /// Exposes the raw compact-JWS string. Validate with [`IdTokenValidator`]
    /// rather than parsing this directly.
    #[must_use]
    pub fn token(&self) -> &str {
        self.0.as_str()
    }
}

impl From<&str> for IdToken {
    fn from(value: &str) -> Self {
        Self(value.into())
    }
}

impl From<String> for IdToken {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Claims for a standard `OpenID` Connect ID token.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct IdTokenClaims {
    /// The nonce value from the token claims.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// The authentication time from the token claims.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<u64>,
    /// The authentication context class reference from the token claims.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// The authentication methods reference from the token claims.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// The authorized party from the token claims.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub azp: Option<String>,
    /// Session ID — identifies a specific login session at the issuer. Defined
    /// in OIDC Front-Channel Logout 1.0 §3; front-channel and back-channel
    /// logout requests carry it so the RP can scope logout to the session this
    /// token established rather than all of the End-User's sessions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Standard OIDC profile claims (OIDC Core §5.1), flattened into the
    /// token's claim set.
    #[serde(flatten)]
    pub profile: StandardOidcProfileClaims,

    /// Extra claims beyond the standard `OpenID` Connect set.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

/// Standard `OpenID` Connect profile claims as defined in OIDC Core §5.1.
///
/// Shared between [`IdTokenClaims`] and
/// [`UserInfo`](crate::userinfo::UserInfo) — the same claim set may be
/// asserted in either place (OIDC Core §5.4). `sub` is excluded: on the ID
/// token it is the registered JWT claim (see [`ValidatedJwt`]); `UserInfo`
/// carries its own required field.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StandardOidcProfileClaims {
    /// End-User's full name in displayable form.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// End-User's given name(s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    /// End-User's surname(s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    /// End-User's middle name(s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    /// End-User's casual name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    /// End-User's preferred username.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    /// End-User's profile URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// URL of the End-User's profile picture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    /// URL of the End-User's Web page or blog.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// End-User's preferred e-mail address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// `true` if the End-User's e-mail address has been verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    /// End-User's gender.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gender: Option<String>,
    /// End-User's birthday, represented as an ISO 8601:2004 `YYYY-MM-DD` date.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub birthdate: Option<String>,
    /// String from the IANA Time Zone Database representing the End-User's time zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zoneinfo: Option<String>,
    /// End-User's locale, represented as a BCP47 language tag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// End-User's preferred telephone number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_number: Option<String>,
    /// `true` if the End-User's phone number has been verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_number_verified: Option<bool>,
    /// End-User's preferred postal address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<StandardOidcAddressClaims>,
    /// Time the End-User's information was last updated.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::core::serde_utils::time::option_unix_secs"
    )]
    pub updated_at: Option<SystemTime>,
}

/// Standard `OpenID` Connect address claim as defined in OIDC Core §5.1.1.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StandardOidcAddressClaims {
    /// Full mailing address, formatted for display or use on a mailing label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    /// Full street address component, which MAY include house number, street name, P.O. Box.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub street_address: Option<String>,
    /// City or locality component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
    /// State, province, prefecture, or region component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Zip code or postal code component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    /// Country name component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

/// Validates an `OpenID` Connect ID token: signature (via the configured
/// [`JwsVerifier`]), `iss`, and `aud`, plus — when configured — `nonce`,
/// `max_age`, `max_token_age`, `acr`, and the set of permitted signature algorithms.
///
/// With the `metrics` feature, each completed [`validate`](Self::validate) or
/// [`validate_refresh`](Self::validate_refresh) call increments
/// `huskarl.id_token.validate` exactly once. Its bounded `outcome` label comes
/// from [`IdTokenOutcome::as_str`]. No claim values are recorded. Cancelled
/// calls do not emit an outcome.
///
/// Build one with [`builder`](Self::builder); call [`validate`](Self::validate)
/// to check a token and recover its claims.
///
/// This validates an authentication response received from the OP using the
/// initiating client's expectations. For proof-bearing presentations received
/// by another component of the same RP, use
/// `IdTokenPresentationValidator` (requires `experimental-oidc-key-binding`).
/// Accepting an ID token here does not verify possession of its bound key.
#[derive(Debug, Builder)]
#[builder(on(String, into))]
pub struct IdTokenValidator {
    /// The JWS verifier to use for validating the ID token.
    #[builder(with = |verifier: impl JwsVerifier + 'static| Arc::new(verifier) as Arc<dyn JwsVerifier>)]
    verifier: Arc<dyn JwsVerifier>,
    /// Clock used for JWT claims and authentication age.
    #[builder(
        default = Arc::<PlatformClock>::default(),
        with = |clock: impl Clock + 'static| Arc::new(clock) as Arc<dyn Clock>
    )]
    clock: Arc<dyn Clock>,
    /// The issuer to validate against.
    issuer: String,
    /// The audience to validate against — the client ID this token must be
    /// issued to. Required: OIDC Core §3.1.3.7 step 3 makes the `aud` check
    /// mandatory for ID tokens.
    audience: String,
    /// Audiences the client trusts beyond its own `client_id` (OIDC Core
    /// §3.1.3.7 step 3). Empty by default.
    #[builder(default)]
    trusted_audiences: Vec<String>,
    /// Maximum time since the user authenticated, checked against `auth_time`.
    max_age: Option<Duration>,
    /// Maximum time since the ID token was issued, checked against `iat`.
    max_token_age: Option<Duration>,
    /// The clock leeway to use when validating the token.
    #[builder(default = Duration::from_secs(10))]
    clock_leeway: Duration,
    /// If set, verifies that the `acr` (authentication context class reference)
    /// claim matches one of these values. An empty list rejects all tokens.
    required_acr: Option<Vec<String>>,
    /// If set, restricts accepted signature algorithms to this set.
    allowed_algorithms: Option<HashSet<String>>,
    /// Whether `openid bound_key` was requested with a `DPoP` key.
    /// Allows `dpop+id_token` in addition to ordinary ID-token types; the
    /// provider may ignore the scope. Does not verify proof of possession.
    #[builder(default)]
    #[cfg(feature = "experimental-oidc-key-binding")]
    openid_bound_key_requested: bool,
    /// Extra labels applied to this validator's metrics.
    #[cfg(feature = "metrics")]
    #[builder(default)]
    metric_labels: Vec<::metrics::Label>,
}

impl IdTokenValidator {
    #[cfg(any(feature = "metrics", feature = "tracing"))]
    fn observe_validation(
        &self,
        result: &Result<ValidatedJwt<IdTokenClaims>, IdTokenValidationError>,
    ) {
        #[cfg(feature = "metrics")]
        {
            let outcome = match result {
                Ok(_) => IdTokenOutcome::Success,
                Err(error) => error.outcome(),
            };
            if self.metric_labels.is_empty() {
                ::metrics::counter!("huskarl.id_token.validate", "outcome" => outcome.as_str())
                    .increment(1);
            } else {
                let mut labels = Vec::with_capacity(self.metric_labels.len() + 1);
                labels.extend(self.metric_labels.iter().cloned());
                labels.push(::metrics::Label::new("outcome", outcome.as_str()));
                ::metrics::counter!("huskarl.id_token.validate", labels).increment(1);
            }
        }
        #[cfg(not(feature = "metrics"))]
        let _ = self;
        #[cfg(feature = "tracing")]
        match result {
            Ok(_) => tracing::debug!(outcome = "success", "ID-token validation completed"),
            // The JWT validator already emitted its precise reason, including
            // parsing and application-claim failures, in this ID-token span.
            Err(IdTokenValidationError::Jwt { .. }) => {}
            Err(error) => tracing::debug!(
                outcome = "error",
                reason = error.outcome().as_str(),
                "ID-token validation failed"
            ),
        }
    }

    /// Validates a refreshed ID token and checks that it belongs to the same
    /// sign-in as the original ID token (OIDC Core §12.2).
    ///
    /// Pass the validated claims from the initial sign-in as `original`. Keep
    /// using those same claims for every refresh, rather than replacing them
    /// with the result of this method. The original token may have expired;
    /// the refreshed token must still be valid.
    ///
    /// All configured validation checks still apply, including `required_acr`
    /// (the required authentication contexts), `max_age` (how long ago the user
    /// signed in), and `max_token_age` (how recently this token was issued).
    ///
    /// The provider, user identifier, and intended recipients must match the
    /// original token. If the refreshed token includes a nonce (the value used
    /// to link the initial token to the sign-in request), it must also match.
    ///
    /// Providers may include `auth_time`, a timestamp recording when the user
    /// signed in. When both tokens include it, the timestamps must match. If
    /// the original token omitted it, a timestamp in the refreshed token is
    /// accepted because there is no original value to compare. Configuring
    /// `max_age` requires the refreshed token to include this timestamp.
    ///
    /// This method validates one token; the caller retains the original claims
    /// and manages the session. See the
    /// [refresh guide](crate::_docs::guide::refresh#validate-an-id-token-returned-by-refresh)
    /// for usage and [OIDC refresh](crate::_docs::explanation::oidc_refresh)
    /// for authentication-age and session considerations.
    ///
    /// # Errors
    /// Returns an error for an invalid token or changed authentication claims.
    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "huskarl.id_token.validate", level = "debug", skip_all)
    )]
    pub async fn validate_refresh(
        &self,
        id_token: &IdToken,
        original: &ValidatedJwt<IdTokenClaims>,
    ) -> Result<ValidatedJwt<IdTokenClaims>, IdTokenValidationError> {
        let result = self.validate_refresh_inner(id_token, original).await;
        #[cfg(any(feature = "metrics", feature = "tracing"))]
        self.observe_validation(&result);
        result
    }

    async fn validate_refresh_inner(
        &self,
        id_token: &IdToken,
        original: &ValidatedJwt<IdTokenClaims>,
    ) -> Result<ValidatedJwt<IdTokenClaims>, IdTokenValidationError> {
        let refreshed = self
            .validate_inner(id_token, None, self.clock.now())
            .await?;
        let same_audiences = refreshed.aud.iter().collect::<HashSet<_>>()
            == original.aud.iter().collect::<HashSet<_>>();
        for (claim, matches) in [
            ("iss", refreshed.iss == original.iss),
            ("sub", refreshed.sub == original.sub),
            ("aud", same_audiences),
            (
                "nonce",
                refreshed
                    .claims
                    .nonce
                    .as_ref()
                    .is_none_or(|nonce| original.claims.nonce.as_ref() == Some(nonce)),
            ),
            (
                "auth_time",
                refreshed
                    .claims
                    .auth_time
                    .zip(original.claims.auth_time)
                    .is_none_or(|(new, old)| new == old),
            ),
        ] {
            ensure!(matches, RefreshClaimMismatchSnafu { claim });
        }
        Ok(refreshed)
    }

    /// Validates `id_token` against this validator's configuration and returns
    /// its verified claims. JWT claims, token age, and authentication age share one
    /// clock snapshot.
    ///
    /// Pass `expected_nonce` when the authorization request carried a `nonce` —
    /// it is then required to match; otherwise pass `None`.
    ///
    /// # Errors
    ///
    /// Returns an [`IdTokenValidationError`] if any configured check fails —
    /// signature, `iss`, `aud`, `nonce`, `max_age`, `max_token_age`, `acr`, or signature
    /// algorithm.
    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "huskarl.id_token.validate", level = "debug", skip_all)
    )]
    pub async fn validate(
        &self,
        id_token: &IdToken,
        expected_nonce: Option<&str>,
    ) -> Result<ValidatedJwt<IdTokenClaims>, IdTokenValidationError> {
        self.validate_at(id_token, expected_nonce, self.clock.now())
            .await
    }

    /// Validates an ID token using one timestamp for JWT claims, token age, and
    /// authentication age. The configured clock is not read. Pass `expected_nonce`
    /// when the authorization request carried a nonce, as for [`Self::validate`].
    ///
    /// # Errors
    ///
    /// Returns an [`IdTokenValidationError`] if any configured check fails.
    pub async fn validate_at(
        &self,
        id_token: &IdToken,
        expected_nonce: Option<&str>,
        now: jiff::Timestamp,
    ) -> Result<ValidatedJwt<IdTokenClaims>, IdTokenValidationError> {
        let result = self.validate_inner(id_token, expected_nonce, now).await;
        #[cfg(any(feature = "metrics", feature = "tracing"))]
        self.observe_validation(&result);
        result
    }

    async fn validate_inner(
        &self,
        id_token: &IdToken,
        expected_nonce: Option<&str>,
        now: jiff::Timestamp,
    ) -> Result<ValidatedJwt<IdTokenClaims>, IdTokenValidationError> {
        #[cfg(feature = "tracing")]
        tracing::trace!(
            nonce_check_enabled = expected_nonce.is_some(),
            authentication_age_check_enabled = self.max_age.is_some(),
            token_age_check_enabled = self.max_token_age.is_some(),
            acr_check_enabled = self.required_acr.is_some(),
            "ID-token validation policy"
        );
        let typ = ClaimCheck::if_present("JWT");
        #[cfg(feature = "experimental-oidc-key-binding")]
        let typ = if self.openid_bound_key_requested {
            ClaimCheck::if_present_any(["JWT", "dpop+id_token"])
        } else {
            typ
        };
        let jwt_validator = JwtValidator::builder()
            .verifier(self.verifier.clone())
            .iss(ClaimCheck::required_value(self.issuer.clone()))
            .aud(ClaimCheck::required_value(self.audience.clone()))
            .typ(typ)
            .require_exp(true)
            .require_iat(true)
            .maybe_max_token_age(self.max_token_age)
            .clock_leeway(self.clock_leeway)
            .maybe_allowed_algorithms(self.allowed_algorithms.clone())
            .build();

        let validated_jwt = jwt_validator
            .validate_at::<IdTokenClaims>(id_token.token(), now)
            .await
            .context(JwtSnafu)?;

        ensure!(validated_jwt.sub.is_some(), SubjectMissingSnafu);

        // OIDC Core §3.1.3.7 step 11: if nonce was sent, it MUST be present and match.
        ensure!(
            expected_nonce
                .is_none_or(|expected| validated_jwt.claims.nonce.as_deref() == Some(expected)),
            NonceMismatchSnafu
        );

        // OIDC Core §3.1.3.7 step 13: if max_age was sent, auth_time MUST be present and the
        // time since last authentication MUST NOT exceed max_age.
        if let Some(max_age) = self.max_age {
            ensure!(
                validated_jwt.claims.auth_time.is_some(),
                AuthTimeMissingSnafu
            );

            if let Some(auth_time) = validated_jwt.claims.auth_time {
                ensure!(
                    within_max_age_secs(
                        huskarl_core::time::system_time_from_timestamp_saturating(now),
                        auth_time,
                        max_age,
                        self.clock_leeway
                    ),
                    AuthTimeTooOldSnafu {
                        auth_time,
                        max_age_secs: max_age.as_secs(),
                    }
                );
            }
        }

        // OIDC Core §3.1.3.7 step 3: reject any audience beyond our own
        // client_id, the only one we trust. (`azp` is deliberately not
        // validated — OIDC erratum #973 / PR #340 — only surfaced on the claims.)
        let untrusted_audiences: Vec<String> = validated_jwt
            .aud
            .iter()
            .filter(|aud| *aud != &self.audience && !self.trusted_audiences.contains(*aud))
            .cloned()
            .collect();
        ensure!(
            untrusted_audiences.is_empty(),
            UntrustedAudienceSnafu {
                untrusted: untrusted_audiences,
            }
        );

        // OIDC Core §3.1.3.7 step 12: if acr was requested, check the asserted value.
        if let Some(required_acr) = &self.required_acr {
            match validated_jwt.claims.acr.as_ref() {
                Some(acr) => ensure!(
                    required_acr.iter().any(|expected| expected == acr),
                    AcrMismatchSnafu {
                        expected: required_acr.clone(),
                        actual: acr.clone(),
                    }
                ),
                None => return AcrMissingSnafu.fail(),
            }
        }

        Ok(validated_jwt)
    }
}

/// Errors that can occur when validating an ID token.
#[derive(Debug, Snafu)]
#[non_exhaustive]
pub enum IdTokenValidationError {
    /// Base JWT errors.
    #[snafu(display("validating the ID token as a JWT"))]
    Jwt {
        /// The underlying error.
        source: JwtValidationError,
    },
    /// Nonce mismatch between expected and actual nonce.
    #[snafu(display("the 'nonce' claim does not match the one sent with the request"))]
    NonceMismatch,
    /// `max_age` set but `auth_time` absent.
    #[snafu(display(
        "'max_age' was requested but the ID token has no 'auth_time' claim, \
         which OIDC Core 1.0 §2 requires when it was"
    ))]
    AuthTimeMissing,
    /// Subject missing from JWT claims.
    #[snafu(display("the ID token has no 'sub' claim"))]
    SubjectMissing,
    /// Authentication time exceeds `max_age`. OIDC Core §3.1.3.7 step 13.
    #[snafu(display(
        "the end-user authenticated at {auth_time}, longer ago than the requested \
         'max_age' of {max_age_secs}s (OIDC Core 1.0 §3.1.3.7 step 13)"
    ))]
    AuthTimeTooOld {
        /// The authentication time (seconds since Unix epoch).
        auth_time: u64,
        /// The maximum age in seconds.
        max_age_secs: u64,
    },
    /// The token lists one or more audiences the client does not trust.
    /// OIDC Core §3.1.3.7 step 3.
    #[snafu(display("token contains untrusted audience(s): {}", untrusted.join(", ")))]
    UntrustedAudience {
        /// The audiences on the token that are not the client's own.
        untrusted: Vec<String>,
    },
    /// `acr` claim missing but was required.
    #[snafu(display("the ID token has no 'acr' claim, which was required"))]
    AcrMissing,
    /// The `acr` claim does not match any of the required values. OIDC Core §3.1.3.7 step 12.
    #[snafu(display(
        "the 'acr' claim is '{actual}', {} (OIDC Core 1.0 §3.1.3.7 step 12)",
        if expected.is_empty() {
            "no values are allowed".to_string()
        } else {
            format!("expected one of [{}]", expected.join(", "))
        }
    ))]
    AcrMismatch {
        /// The required authentication context class reference values.
        expected: Vec<String>,
        /// The actual authentication context class reference.
        actual: String,
    },
    /// A refreshed ID token changed an original authentication claim.
    #[snafu(display("refreshed ID token '{claim}' does not match the original authentication"))]
    RefreshClaimMismatch {
        /// The mismatching claim name (never its value).
        claim: &'static str,
    },
}

impl crate::core::error::propagation::Cause for IdTokenValidationError {
    fn origin(&self) -> crate::core::error::propagation::Origin<'_> {
        match self {
            Self::Jwt { source } => crate::core::error::propagation::Cause::origin(source),
            _ => crate::core::error::propagation::Origin::Establishes(
                crate::core::RetryAdvice::No.into(),
            ),
        }
    }
}

/// Outcome of ID-token validation, suitable for a low-cardinality metrics label.
///
/// Emitted as `outcome` on `huskarl.id_token.validate` with the `metrics` feature.
/// Claim values, tokens, and backend messages are never included.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdTokenOutcome {
    /// The ID token was valid.
    ///
    /// Label: `"success"`.
    Success,
    /// JWT validation failed. Uses the underlying
    /// [`JwtValidationOutcome::as_str`] label directly, without a prefix.
    Jwt(JwtValidationOutcome),
    /// The expected nonce passed to [`IdTokenValidator::validate`] was absent
    /// from the token or did not match.
    ///
    /// Label: `"nonce_mismatch"`.
    NonceMismatch,
    /// The validator required `max_age`, but the token had no `auth_time` claim.
    ///
    /// Label: `"auth_time_missing"`.
    AuthTimeMissing,
    /// The token had no `sub` claim.
    ///
    /// Label: `"subject_missing"`.
    SubjectMissing,
    /// The authentication age exceeded the configured `max_age`, allowing for
    /// clock leeway. Applies to both [`IdTokenValidator::validate`] and
    /// [`IdTokenValidator::validate_refresh`].
    ///
    /// Label: `"auth_time_too_old"`.
    AuthTimeTooOld,
    /// The token included an audience other than the configured client audience
    /// or an explicitly trusted audience.
    ///
    /// Label: `"untrusted_audience"`.
    UntrustedAudience,
    /// The validator required an authentication context (`acr`), but the claim
    /// was absent.
    ///
    /// Label: `"acr_missing"`.
    AcrMissing,
    /// The token's `acr` claim did not match any of the required authentication contexts.
    ///
    /// Label: `"acr_mismatch"`.
    AcrMismatch,
    /// [`IdTokenValidator::validate_refresh`] found a changed issuer, subject,
    /// audience set, nonce, or authentication time under its continuity checks.
    ///
    /// Label: `"refresh_claim_mismatch"`.
    RefreshClaimMismatch,
}

impl IdTokenOutcome {
    /// Returns the value emitted in the `outcome` metrics label.
    ///
    /// See each variant for its label. Existing labels remain stable within a
    /// semver-compatible release; new labels may be added. Consumers must
    /// tolerate unknown labels.
    /// [`Self::Jwt`] delegates to [`JwtValidationOutcome::as_str`].
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Jwt(outcome) => outcome.as_str(),
            Self::NonceMismatch => "nonce_mismatch",
            Self::AuthTimeMissing => "auth_time_missing",
            Self::SubjectMissing => "subject_missing",
            Self::AuthTimeTooOld => "auth_time_too_old",
            Self::UntrustedAudience => "untrusted_audience",
            Self::AcrMissing => "acr_missing",
            Self::AcrMismatch => "acr_mismatch",
            Self::RefreshClaimMismatch => "refresh_claim_mismatch",
        }
    }
}

impl IdTokenValidationError {
    /// Classifies the failure without exposing claim values, tokens, or backend messages.
    #[must_use]
    pub fn outcome(&self) -> IdTokenOutcome {
        match self {
            Self::Jwt { source } => IdTokenOutcome::Jwt(source.outcome()),
            Self::NonceMismatch => IdTokenOutcome::NonceMismatch,
            Self::AuthTimeMissing => IdTokenOutcome::AuthTimeMissing,
            Self::SubjectMissing => IdTokenOutcome::SubjectMissing,
            Self::AuthTimeTooOld { .. } => IdTokenOutcome::AuthTimeTooOld,
            Self::UntrustedAudience { .. } => IdTokenOutcome::UntrustedAudience,
            Self::AcrMissing => IdTokenOutcome::AcrMissing,
            Self::AcrMismatch { .. } => IdTokenOutcome::AcrMismatch,
            Self::RefreshClaimMismatch { .. } => IdTokenOutcome::RefreshClaimMismatch,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "metrics")]
    mod metrics_tests;

    use huskarl_crypto_native::{
        NativeVerifierPlatform,
        asymmetric::signer::{GenerateAlgorithm, PrivateKey},
    };
    use rstest::rstest;

    use super::*;
    use crate::core::{
        crypto::{signer::JwsSignerSelector, verifier::JwsVerifierPlatform},
        jwt::Jwt,
        platform::Duration,
        time::{ManualTime, Timer},
    };

    const NOW: u64 = 2_000_000;

    fn test_time() -> ManualTime {
        ManualTime::new(jiff::Timestamp::new(2_000_000, 0).unwrap())
    }

    const ISS: &str = "https://issuer.example.com";
    const AUD: &str = "client-123";
    const SUB: &str = "user-abc";

    #[rstest]
    #[case("valid", None)]
    #[case("omitted_optional_claims", None)]
    #[case("issuer", Some("jwt"))]
    #[case("subject", Some("sub"))]
    #[case("audience", Some("aud"))]
    #[case("nonce", Some("nonce"))]
    #[case("auth_time", Some("auth_time"))]
    #[tokio::test]
    async fn refresh_preserves_original_authentication(
        #[case] change: &str,
        #[case] expected_error: Option<&str>,
    ) {
        let (signer, verifier) = signer_and_verifier().await;
        let validator = IdTokenValidator::builder()
            .clock(test_time())
            .verifier(verifier)
            .issuer(ISS)
            .audience(AUD)
            .trusted_audiences(vec!["trusted-extra".into()])
            .build();
        let original_claims = IdTokenClaims {
            nonce: Some("original-nonce".into()),
            auth_time: Some(100),
            ..Default::default()
        };
        let original = validator
            .validate(
                &mint_standard(&signer, original_claims.clone()).await,
                Some("original-nonce"),
            )
            .await
            .unwrap();
        let mut claims = original_claims;
        match change {
            "nonce" => claims.nonce = Some("changed".into()),
            "auth_time" => claims.auth_time = Some(200),
            "omitted_optional_claims" => {
                claims.nonce = None;
                claims.auth_time = None;
            }
            _ => {}
        }
        let token = mint(
            &signer,
            if change == "issuer" {
                "https://wrong.example"
            } else {
                ISS
            },
            if change == "audience" {
                vec![AUD.into(), "trusted-extra".into()]
            } else {
                vec![AUD.into()]
            },
            Some(if change == "subject" {
                "different-user"
            } else {
                SUB
            }),
            claims,
        )
        .await;
        let result = validator.validate_refresh(&token, &original).await;
        match expected_error {
            None => {
                result.unwrap();
            }
            Some("jwt") => assert!(matches!(result, Err(IdTokenValidationError::Jwt { .. }))),
            Some(expected) => assert!(matches!(result,
                Err(IdTokenValidationError::RefreshClaimMismatch { claim }) if claim == expected)),
        }
    }

    #[tokio::test]
    async fn refresh_accepts_an_expired_original_as_reference() {
        let (signer, verifier) = signer_and_verifier().await;
        let now = SystemTime::now();
        let compact_token = Jwt::builder()
            .iss(ISS)
            .aud(vec![AUD.to_owned()])
            .sub(SUB)
            .iat(now - Duration::from_hours(1))
            .exp(now - Duration::from_mins(1))
            .claims(IdTokenClaims::default())
            .build()
            .to_jws_compact(&*signer.select_signer().await)
            .await
            .unwrap();
        let token = IdToken::from(compact_token.expose_secret());
        // Validate within a wider clock allowance to obtain an expired reference
        // without sleeping or changing the verified claims after validation.
        let original = IdTokenValidator::builder()
            .verifier(verifier.clone())
            .issuer(ISS)
            .audience(AUD)
            .clock_leeway(Duration::from_mins(5))
            .build()
            .validate(&token, None)
            .await
            .unwrap();
        let validator = validator(verifier, None, None);
        assert!(validator.validate(&token, None).await.is_err());
        let fresh = mint_standard(&signer, IdTokenClaims::default()).await;
        validator.validate_refresh(&fresh, &original).await.unwrap();
    }

    #[tokio::test]
    async fn refresh_accepts_reordered_audiences() {
        let (signer, verifier) = signer_and_verifier().await;
        let validator = IdTokenValidator::builder()
            .clock(test_time())
            .verifier(verifier)
            .issuer(ISS)
            .audience(AUD)
            .trusted_audiences(vec!["trusted-extra".into()])
            .build();
        let original = mint(
            &signer,
            ISS,
            vec![AUD.into(), "trusted-extra".into()],
            Some(SUB),
            IdTokenClaims::default(),
        )
        .await;
        let original = validator.validate(&original, None).await.unwrap();
        let refreshed = mint(
            &signer,
            ISS,
            vec!["trusted-extra".into(), AUD.into()],
            Some(SUB),
            IdTokenClaims::default(),
        )
        .await;
        validator
            .validate_refresh(&refreshed, &original)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn refresh_keeps_original_nonce_after_an_omission() {
        let (signer, verifier) = signer_and_verifier().await;
        let validator = validator(verifier, None, None);
        let original = mint_standard(
            &signer,
            IdTokenClaims {
                nonce: Some("original-nonce".into()),
                ..Default::default()
            },
        )
        .await;
        let original = validator
            .validate(&original, Some("original-nonce"))
            .await
            .unwrap();
        let omitted = mint_standard(&signer, IdTokenClaims::default()).await;
        let first_refresh = validator
            .validate_refresh(&omitted, &original)
            .await
            .unwrap();
        assert!(first_refresh.claims.nonce.is_none());

        // Subsequent refreshes still use the original, not first_refresh.
        for nonce in ["original-nonce", "changed-nonce"] {
            let token = mint_standard(
                &signer,
                IdTokenClaims {
                    nonce: Some(nonce.into()),
                    ..Default::default()
                },
            )
            .await;
            let result = validator.validate_refresh(&token, &original).await;
            if nonce == "original-nonce" {
                result.unwrap();
            } else {
                assert!(matches!(
                    result,
                    Err(IdTokenValidationError::RefreshClaimMismatch { claim: "nonce" })
                ));
            }
        }
    }

    #[tokio::test]
    async fn refresh_accepts_auth_time_without_an_original_value() {
        let (signer, verifier) = signer_and_verifier().await;
        let validator = validator(verifier, None, None);
        let original = mint_standard(&signer, IdTokenClaims::default()).await;
        let original = validator.validate(&original, None).await.unwrap();
        let refreshed = mint_standard(
            &signer,
            IdTokenClaims {
                auth_time: Some(100),
                ..Default::default()
            },
        )
        .await;
        let refreshed = validator
            .validate_refresh(&refreshed, &original)
            .await
            .unwrap();
        assert_eq!(refreshed.claims.auth_time, Some(100));
    }

    #[tokio::test]
    async fn refresh_applies_configured_authentication_max_age() {
        let (signer, verifier) = signer_and_verifier().await;
        let claims = IdTokenClaims {
            auth_time: Some(NOW - 3600),
            ..Default::default()
        };
        let original = mint_standard(&signer, claims.clone()).await;
        let original = validator(verifier.clone(), None, None)
            .validate(&original, None)
            .await
            .unwrap();
        let refreshed = mint_standard(&signer, claims).await;
        // The freshly issued token is valid, but the authentication is too old
        // for the refresh validator's ongoing policy.
        validator(verifier.clone(), None, None)
            .validate_refresh(&refreshed, &original)
            .await
            .unwrap();
        let result = validator(verifier, Some(Duration::from_mins(5)), None)
            .validate_refresh(&refreshed, &original)
            .await;
        assert!(matches!(
            result,
            Err(IdTokenValidationError::AuthTimeTooOld { .. })
        ));
    }

    /// Mints an ES256 signer paired with a verifier built from its public JWK,
    /// so signed tokens verify end-to-end against the validator.
    async fn signer_and_verifier() -> (PrivateKey, Arc<dyn JwsVerifier>) {
        let signer = PrivateKey::generate(GenerateAlgorithm::Es256, None).unwrap();
        let verifier = NativeVerifierPlatform
            .create_verifier_from_jwk(signer.as_private_jwk().public_jwk())
            .await
            .unwrap();
        (signer, verifier)
    }

    /// Signs an ID token with the given issuer/audiences/subject and claim body.
    async fn mint(
        signer: &PrivateKey,
        iss: &str,
        audiences: Vec<String>,
        sub: Option<&str>,
        claims: IdTokenClaims,
    ) -> IdToken {
        let token = Jwt::builder()
            .typ("JWT")
            .iss(iss.to_string())
            .aud(audiences)
            .maybe_sub(sub.map(str::to_string))
            .iat(SystemTime::UNIX_EPOCH + Duration::from_secs(NOW))
            .exp(SystemTime::UNIX_EPOCH + Duration::from_secs(NOW + 3600))
            .claims(claims)
            .build()
            .to_jws_compact(&*signer.select_signer().await)
            .await
            .unwrap();
        IdToken::from(token.expose_secret())
    }

    /// A well-formed ID token with a single audience and the given claim body.
    async fn mint_standard(signer: &PrivateKey, claims: IdTokenClaims) -> IdToken {
        mint(signer, ISS, vec![AUD.to_string()], Some(SUB), claims).await
    }

    /// Builds a validator with the same shape every time; optional OIDC knobs
    /// are passed as `Some`/`None` through `maybe_` setters.
    fn validator(
        verifier: Arc<dyn JwsVerifier>,
        max_age: Option<Duration>,
        required_acr: Option<&[&str]>,
    ) -> IdTokenValidator {
        IdTokenValidator::builder()
            .verifier(verifier)
            .clock(test_time())
            .issuer(ISS)
            .audience(AUD)
            .maybe_max_age(max_age)
            .maybe_required_acr(
                required_acr.map(|values| values.iter().map(|v| (*v).to_string()).collect()),
            )
            .build()
    }

    #[rstest]
    #[case::unset(None, 71, true)]
    #[case::within_limit(Some(60), 60, true)]
    #[case::leeway_boundary(Some(60), 70, true)]
    #[case::too_old(Some(60), 71, false)]
    #[tokio::test]
    async fn token_age_policy_applies_to_initial_and_refreshed_tokens(
        #[case] limit_secs: Option<u64>,
        #[case] age_secs: u64,
        #[case] accepted: bool,
    ) {
        let (signer, verifier) = signer_and_verifier().await;
        // Old authentication does not make a freshly issued token old.
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                auth_time: Some(NOW - 86_400),
                ..Default::default()
            },
        )
        .await;
        let time = test_time();
        let validator = IdTokenValidator::builder()
            .verifier(verifier)
            .issuer(ISS)
            .audience(AUD)
            .clock(time.clone())
            .maybe_max_token_age(limit_secs.map(Duration::from_secs))
            .build();
        let original = validator.validate(&token, None).await.unwrap();
        time.advance(Duration::from_secs(age_secs)).unwrap();
        for result in [
            validator.validate(&token, None).await,
            validator.validate_refresh(&token, &original).await,
        ] {
            if accepted {
                result.unwrap();
            } else {
                assert!(matches!(
                    result,
                    Err(IdTokenValidationError::Jwt {
                        source: crate::core::jwt::validator::JwtValidationError::TokenTooOld { .. }
                    })
                ));
            }
        }
    }

    #[tokio::test]
    async fn valid_id_token_is_accepted() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint_standard(&signer, IdTokenClaims::default()).await;
        let validated = validator(verifier, None, None)
            .validate(&token, None)
            .await
            .expect("token should validate");
        assert_eq!(validated.sub.as_deref(), Some(SUB));
        assert_eq!(validated.iss.as_deref(), Some(ISS));
    }

    #[rstest]
    #[case::ordinary(false)]
    #[cfg_attr(
        feature = "experimental-oidc-key-binding",
        case::bound_key_requested(true)
    )]
    #[tokio::test]
    async fn absent_type_remains_accepted(#[case] bound_key: bool) {
        use base64::{Engine as _, prelude::BASE64_URL_SAFE_NO_PAD};
        #[cfg(not(feature = "experimental-oidc-key-binding"))]
        assert!(!bound_key);

        let (signer, verifier) = signer_and_verifier().await;
        let token = mint_standard(&signer, IdTokenClaims::default()).await;
        let payload = token.token().split('.').nth(1).unwrap();
        let input = format!(
            "{}.{}",
            BASE64_URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#),
            payload,
        );
        let signature = signer
            .select_signer()
            .await
            .sign(input.as_bytes())
            .await
            .unwrap();
        let token = IdToken::from(format!(
            "{input}.{}",
            BASE64_URL_SAFE_NO_PAD.encode(signature),
        ));
        let validator = validator(verifier, None, None);
        #[cfg(feature = "experimental-oidc-key-binding")]
        let validator = {
            let mut validator = validator;
            validator.openid_bound_key_requested = bound_key;
            validator
        };
        validator.validate(&token, None).await.unwrap();
    }

    #[cfg(feature = "experimental-oidc-key-binding")]
    #[tokio::test]
    async fn bound_type_still_checks_nonce() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = Jwt::builder()
            .typ("dpop+id_token")
            .iss(ISS)
            .aud(vec![AUD.to_owned()])
            .sub(SUB)
            .issued_at_expires_after(
                SystemTime::UNIX_EPOCH + Duration::from_secs(NOW),
                Duration::from_hours(1),
            )
            .claims(IdTokenClaims {
                nonce: Some("actual".to_owned()),
                ..IdTokenClaims::default()
            })
            .build()
            .to_jws_compact(&*signer.select_signer().await)
            .await
            .unwrap();
        let mut validator = validator(verifier, None, None);
        validator.openid_bound_key_requested = true;
        let error = validator
            .validate(&IdToken::from(token.expose_secret()), Some("expected"))
            .await
            .unwrap_err();
        assert!(matches!(error, IdTokenValidationError::NonceMismatch));
    }

    #[tokio::test]
    async fn missing_subject_is_rejected() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint(
            &signer,
            ISS,
            vec![AUD.to_string()],
            None,
            IdTokenClaims::default(),
        )
        .await;
        let err = validator(verifier, None, None)
            .validate(&token, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, IdTokenValidationError::SubjectMissing),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn nonce_mismatch_is_rejected() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                nonce: Some("actual".to_string()),
                ..IdTokenClaims::default()
            },
        )
        .await;
        let err = validator(verifier, None, None)
            .validate(&token, Some("expected"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, IdTokenValidationError::NonceMismatch),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn matching_nonce_is_accepted() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                nonce: Some("the-nonce".to_string()),
                ..IdTokenClaims::default()
            },
        )
        .await;
        validator(verifier, None, None)
            .validate(&token, Some("the-nonce"))
            .await
            .expect("matching nonce should validate");
    }

    /// The aud check is mandatory (OIDC Core §3.1.3.7 step 3): a valid token
    /// the OP issued to a *different* client must be rejected.
    #[tokio::test]
    async fn token_for_other_client_is_rejected() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint(
            &signer,
            ISS,
            vec!["other-client".to_string()],
            Some(SUB),
            IdTokenClaims::default(),
        )
        .await;
        let err = validator(verifier, None, None)
            .validate(&token, None)
            .await
            .unwrap_err();
        assert!(matches!(err, IdTokenValidationError::Jwt { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn max_age_without_auth_time_is_rejected() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint_standard(&signer, IdTokenClaims::default()).await;
        let err = validator(verifier, Some(Duration::from_mins(1)), None)
            .validate(&token, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, IdTokenValidationError::AuthTimeMissing),
            "got {err:?}"
        );
    }

    /// An `auth_time` slightly ahead of the client clock (routine AS skew on a
    /// fresh interactive login) must validate rather than failing
    /// `duration_since` and being rejected as `AuthTimeTooOld`.
    #[tokio::test]
    async fn auth_time_slightly_in_future_is_accepted() {
        let (signer, verifier) = signer_and_verifier().await;
        let now = NOW;
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                auth_time: Some(now + 2),
                ..IdTokenClaims::default()
            },
        )
        .await;
        validator(verifier, Some(Duration::from_mins(1)), None)
            .validate(&token, None)
            .await
            .expect("fresh login with 2s AS clock skew should validate");
    }

    #[tokio::test]
    async fn auth_time_older_than_max_age_is_rejected() {
        let (signer, verifier) = signer_and_verifier().await;
        let now = NOW;
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                auth_time: Some(now - 1000),
                ..IdTokenClaims::default()
            },
        )
        .await;
        let err = validator(verifier, Some(Duration::from_mins(1)), None)
            .validate(&token, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, IdTokenValidationError::AuthTimeTooOld { .. }),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn recent_auth_time_within_max_age_is_accepted() {
        let (signer, verifier) = signer_and_verifier().await;
        let now = NOW;
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                auth_time: Some(now - 10),
                ..IdTokenClaims::default()
            },
        )
        .await;
        validator(verifier, Some(Duration::from_mins(5)), None)
            .validate(&token, None)
            .await
            .expect("recent auth_time should validate");
    }

    #[tokio::test]
    async fn auth_time_at_u64_max_does_not_panic() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                auth_time: Some(u64::MAX),
                ..IdTokenClaims::default()
            },
        )
        .await;
        validator(verifier, Some(Duration::from_mins(1)), None)
            .validate(&token, None)
            .await
            .expect("overflowing auth_time must not panic");
    }

    #[rstest]
    #[case(Duration::ZERO)]
    #[case(Duration::from_secs(10))]
    #[tokio::test]
    async fn authentication_age_boundary_uses_injected_clock(#[case] leeway: Duration) {
        let (signer, verifier) = signer_and_verifier().await;
        let time = test_time();
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                auth_time: Some(NOW),
                ..IdTokenClaims::default()
            },
        )
        .await;
        let validator = IdTokenValidator::builder()
            .verifier(verifier)
            .issuer(ISS)
            .audience(AUD)
            .clock(Arc::new(time.clone()))
            .max_age(Duration::from_secs(60))
            .clock_leeway(leeway)
            .build();
        time.advance(
            (Duration::from_secs(60) + leeway)
                .checked_sub(Duration::from_nanos(1))
                .unwrap(),
        )
        .unwrap();
        assert!(validator.validate(&token, None).await.is_ok());
        time.advance(Duration::from_nanos(1)).unwrap();
        assert!(validator.validate(&token, None).await.is_ok());
        time.advance(Duration::from_nanos(1)).unwrap();
        assert!(matches!(
            validator.validate(&token, None).await,
            Err(IdTokenValidationError::AuthTimeTooOld {
                auth_time: NOW,
                max_age_secs: 60
            })
        ));
    }

    #[derive(Debug)]
    struct AdvancingVerifier {
        inner: Arc<dyn JwsVerifier>,
        time: ManualTime,
    }

    impl JwsVerifier for AdvancingVerifier {
        fn key_match(
            &self,
            key: &crate::core::crypto::verifier::KeyMatch<'_>,
        ) -> Option<crate::core::crypto::KeyMatchStrength> {
            self.inner.key_match(key)
        }

        fn verify<'a>(
            &'a self,
            input: &'a [u8],
            signature: &'a [u8],
            key: &'a crate::core::crypto::verifier::KeyMatch<'a>,
        ) -> crate::core::platform::MaybeSendBoxFuture<
            'a,
            Result<(), crate::core::crypto::verifier::VerifyError>,
        > {
            Box::pin(async move {
                self.inner.verify(input, signature, key).await?;
                self.time.advance(Duration::from_secs(61)).unwrap();
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn authentication_age_uses_snapshot_before_signature_verification() {
        let (signer, verifier) = signer_and_verifier().await;
        let time = test_time();
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                auth_time: Some(NOW),
                ..IdTokenClaims::default()
            },
        )
        .await;
        let validator = IdTokenValidator::builder()
            .verifier(AdvancingVerifier {
                inner: verifier,
                time: time.clone(),
            })
            .issuer(ISS)
            .audience(AUD)
            .clock(time.clone())
            .max_age(Duration::from_secs(60))
            .clock_leeway(Duration::ZERO)
            .build();
        validator.validate(&token, None).await.unwrap();
        assert_eq!(
            Clock::now(&time),
            Clock::now(&test_time())
                .checked_add(Duration::from_secs(61))
                .unwrap()
        );
        assert!(matches!(
            validator.validate(&token, None).await,
            Err(IdTokenValidationError::AuthTimeTooOld { .. })
        ));
    }

    #[tokio::test]
    async fn explicit_snapshot_does_not_read_clock() {
        #[derive(Debug)]
        struct UnreadClock;
        impl Clock for UnreadClock {
            fn now(&self) -> jiff::Timestamp {
                panic!("explicit validation must not read the clock")
            }
        }
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                auth_time: Some(NOW),
                nonce: Some("nonce".into()),
                ..IdTokenClaims::default()
            },
        )
        .await;
        let validator = IdTokenValidator::builder()
            .verifier(verifier)
            .issuer(ISS)
            .audience(AUD)
            .clock(UnreadClock)
            .max_age(Duration::from_secs(60))
            .clock_leeway(Duration::ZERO)
            .build();
        let now = Clock::now(&test_time());
        validator
            .validate_at(&token, Some("nonce"), now)
            .await
            .unwrap();
        assert!(matches!(
            validator
                .validate_at(
                    &token,
                    Some("nonce"),
                    now.checked_add(Duration::from_secs(61)).unwrap()
                )
                .await,
            Err(IdTokenValidationError::AuthTimeTooOld { .. })
        ));
        assert!(matches!(
            validator.validate_at(&token, Some("wrong"), now).await,
            Err(IdTokenValidationError::NonceMismatch)
        ));
    }

    #[tokio::test]
    async fn wall_clock_jumps_affect_jwt_and_authentication_age() {
        let (signer, verifier) = signer_and_verifier().await;
        let time = test_time();
        let initial = Clock::now(&time);
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                auth_time: Some(NOW),
                ..IdTokenClaims::default()
            },
        )
        .await;
        let validator = IdTokenValidator::builder()
            .verifier(verifier)
            .issuer(ISS)
            .audience(AUD)
            .clock(time.clone())
            .max_age(Duration::from_secs(60))
            .clock_leeway(Duration::ZERO)
            .build();
        assert!(validator.validate(&token, None).await.is_ok());
        time.advance_monotonic(Duration::from_hours(24)).unwrap();
        assert!(validator.validate(&token, None).await.is_ok());
        let monotonic = Timer::now(&time);

        time.set_wall_time(initial.checked_add(Duration::from_secs(61)).unwrap());
        assert!(matches!(
            validator.validate(&token, None).await,
            Err(IdTokenValidationError::AuthTimeTooOld { .. })
        ));
        time.set_wall_time(initial.checked_add(Duration::from_secs(3601)).unwrap());
        assert!(matches!(
            validator.validate(&token, None).await,
            Err(IdTokenValidationError::Jwt {
                source: JwtValidationError::Expired { .. }
            })
        ));
        time.set_wall_time(initial);
        assert!(validator.validate(&token, None).await.is_ok());
        time.set_wall_time(initial.checked_sub(Duration::from_secs(1)).unwrap());
        assert!(matches!(
            validator.validate(&token, None).await,
            Err(IdTokenValidationError::Jwt {
                source: JwtValidationError::IssuedInFuture { .. }
            })
        ));
        time.set_wall_time(initial);
        assert!(validator.validate(&token, None).await.is_ok());
        assert_eq!(Timer::now(&time), monotonic);
    }

    /// A non-matching `azp` is surfaced on the claims but never validated, so
    /// it is ignored rather than rejected (OIDC erratum #973 / PR #340).
    #[tokio::test]
    async fn non_matching_azp_is_ignored() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                azp: Some("someone-else".to_string()),
                ..IdTokenClaims::default()
            },
        )
        .await;
        let validated = validator(verifier, None, None)
            .validate(&token, None)
            .await
            .expect("a non-matching azp must be ignored, not rejected");
        assert_eq!(validated.claims.azp.as_deref(), Some("someone-else"));
    }

    #[tokio::test]
    async fn audience_not_trusted_is_rejected() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint(
            &signer,
            ISS,
            vec![AUD.to_string(), "other-aud".to_string()],
            Some(SUB),
            IdTokenClaims::default(),
        )
        .await;
        let err = validator(verifier, None, None)
            .validate(&token, None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                IdTokenValidationError::UntrustedAudience { untrusted }
                    if untrusted == &["other-aud".to_string()]
            ),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn extra_audience_in_trusted_set_is_accepted() {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint(
            &signer,
            ISS,
            vec![AUD.to_string(), "other-aud".to_string()],
            Some(SUB),
            IdTokenClaims::default(),
        )
        .await;
        IdTokenValidator::builder()
            .verifier(verifier)
            .clock(test_time())
            .issuer(ISS)
            .audience(AUD)
            .trusted_audiences(vec!["other-aud".to_string()])
            .build()
            .validate(&token, None)
            .await
            .expect("a listed extra audience should validate");
    }

    #[derive(Clone, Copy)]
    enum ExpectedAcrResult {
        Ok,
        Missing,
        Mismatch,
    }

    /// `required_acr` against the token's asserted `acr` (OIDC Core §3.1.3.7 step 12).
    #[rstest]
    #[case::missing(Some(&["urn:loa:high", "urn:loa:medium"][..]), None, ExpectedAcrResult::Missing)]
    #[case::mismatch(Some(&["urn:loa:high", "urn:loa:medium"][..]), Some("urn:loa:low"), ExpectedAcrResult::Mismatch)]
    #[case::matches_first(Some(&["urn:loa:high", "urn:loa:medium"][..]), Some("urn:loa:high"), ExpectedAcrResult::Ok)]
    #[case::matches_second(Some(&["urn:loa:high", "urn:loa:medium"][..]), Some("urn:loa:medium"), ExpectedAcrResult::Ok)]
    #[case::empty_list_rejects_present(Some(&[][..]), Some("urn:loa:high"), ExpectedAcrResult::Mismatch)]
    #[case::empty_list_rejects_missing(Some(&[][..]), None, ExpectedAcrResult::Missing)]
    #[tokio::test]
    async fn required_acr_is_enforced(
        #[case] required: Option<&[&str]>,
        #[case] token_acr: Option<&str>,
        #[case] expected_result: ExpectedAcrResult,
    ) {
        let (signer, verifier) = signer_and_verifier().await;
        let token = mint_standard(
            &signer,
            IdTokenClaims {
                acr: token_acr.map(str::to_string),
                ..IdTokenClaims::default()
            },
        )
        .await;
        let result = validator(verifier, None, required)
            .validate(&token, None)
            .await;
        match expected_result {
            ExpectedAcrResult::Ok => {
                result.expect("matching acr should validate");
            }
            ExpectedAcrResult::Missing => assert!(
                matches!(result, Err(IdTokenValidationError::AcrMissing)),
                "got {result:?}"
            ),
            ExpectedAcrResult::Mismatch => assert!(
                matches!(
                    result,
                    Err(IdTokenValidationError::AcrMismatch { ref expected, ref actual })
                        if expected == &required.unwrap().iter().map(|s| (*s).to_string()).collect::<Vec<_>>()
                            && actual == token_acr.unwrap()
                ),
                "got {result:?}"
            ),
        }
    }

    #[test]
    fn id_token_debug_redacts_the_raw_jws() {
        let token = IdToken::from("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig");
        let rendered = format!("{token:?}");
        assert!(rendered.contains("[REDACTED]"), "got {rendered}");
        assert!(!rendered.contains("alice"), "got {rendered}");
        assert!(!rendered.contains("eyJ"), "got {rendered}");
    }

    #[test]
    fn updated_at_deserializes_from_unix_seconds() {
        let json = r#"{"sub":"alice","updated_at":1700000000}"#;
        let claims: IdTokenClaims = serde_json::from_str(json).unwrap();
        let expected = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(claims.profile.updated_at, Some(expected));
    }

    #[test]
    fn updated_at_serializes_as_unix_seconds() {
        let claims = IdTokenClaims {
            profile: StandardOidcProfileClaims {
                updated_at: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
                ..StandardOidcProfileClaims::default()
            },
            ..IdTokenClaims::default()
        };
        let value: serde_json::Value = serde_json::to_value(&claims).unwrap();
        assert_eq!(value["updated_at"], serde_json::json!(1_700_000_000));
    }

    #[test]
    fn updated_at_round_trips() {
        let json = r#"{"sub":"alice","updated_at":1700000000}"#;
        let claims: IdTokenClaims = serde_json::from_str(json).unwrap();
        let reserialized = serde_json::to_value(&claims).unwrap();
        assert_eq!(reserialized["updated_at"], serde_json::json!(1_700_000_000));
    }

    #[test]
    fn updated_at_absent_deserializes_to_none_and_is_omitted_on_serialize() {
        let claims: IdTokenClaims = serde_json::from_str(r#"{"sub":"alice"}"#).unwrap();
        assert!(claims.profile.updated_at.is_none());
        let value: serde_json::Value = serde_json::to_value(&claims).unwrap();
        assert!(value.get("updated_at").is_none());
    }

    #[test]
    fn updated_at_null_deserializes_to_none() {
        let claims: IdTokenClaims =
            serde_json::from_str(r#"{"sub":"alice","updated_at":null}"#).unwrap();
        assert!(claims.profile.updated_at.is_none());
    }

    #[test]
    fn sid_deserializes_to_typed_field_not_extra() {
        let json = r#"{"sub":"alice","sid":"sess-123"}"#;
        let claims: IdTokenClaims = serde_json::from_str(json).unwrap();
        assert_eq!(claims.sid.as_deref(), Some("sess-123"));
        assert!(!claims.extra.contains_key("sid"));
    }

    #[test]
    fn unknown_claims_land_in_extra_not_profile() {
        let json = r#"{"sub":"alice","email":"a@example.com","groups":["admin"]}"#;
        let claims: IdTokenClaims = serde_json::from_str(json).unwrap();
        assert_eq!(claims.profile.email.as_deref(), Some("a@example.com"));
        assert_eq!(claims.extra["groups"], serde_json::json!(["admin"]));
        assert!(!claims.extra.contains_key("email"));
    }
}
