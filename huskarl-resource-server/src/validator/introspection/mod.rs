//! RFC 7662 Token Introspection support.
//!
//! [`IntrospectionValidator`] validates access tokens by calling an authorization server's
//! token introspection endpoint, rather than validating JWT signatures locally.
//! This enables validation of opaque tokens and authoritative revocation status checks.
//!
//! Optionally supports RFC 9701 (JWT Response for Introspection) when a
//! `jwks_uri` is configured or a custom `jws_verifier_factory` is supplied.
//! A URI enables the default JWKS source; custom factories may use their own keys.
//!
//! For a step-by-step setup walkthrough (including client authentication) see
//! the [introspection guide](crate::_docs::guide::introspection); for picking
//! between the validators see [choosing a
//! validator](crate::_docs::explanation::choosing_a_validator).

pub mod error;

use std::{marker::PhantomData, sync::Arc};

pub use error::IntrospectionValidateError;
use http::HeaderName;
use serde::Deserialize;
use snafu::ResultExt as _;

use crate::{
    core::{
        EndpointUrl, Error,
        client_auth::ClientAuthentication,
        crypto::verifier::{JwsVerifierFactory, JwsVerifierPlatform},
        dpop::{DpopNonceChecker, DpopProofValidator},
        http::HttpClient,
        jwk::JwksSource,
        jwt::{
            JtiUniquenessChecker,
            validator::{ClaimCheck, DEFAULT_CLOCK_LEEWAY},
        },
        platform::{Duration, MaybeSendSync},
        server_metadata::{AuthorizationServerMetadata, missing_field},
        time::{Clock, PlatformClock},
    },
    introspection::TokenIntrospection,
    validator::{
        AccessTokenValidator, ValidatedRequest, ValidationResult,
        binding::{DpopBindingChecker, check_token_binding},
        extract::extract_token,
        introspection::{
            error::{AudienceSnafu, BindingSnafu, CallSnafu, ExtractSnafu},
            introspection_validator_builder::{
                SetIntrospectionEndpoint, SetIssuer, SetJwksUri, SetTokenEndpoint, State,
            },
        },
        metadata::{ProvideValidatorMetadata, ValidatorMetadata},
    },
};

/// Validates access tokens by calling an authorization server's RFC 7662 token introspection
/// endpoint.
///
/// Supports both opaque tokens and JWT tokens. Optionally supports RFC 9701
/// (JWT Response for Introspection) when configured with a `jwks_uri` or a custom
/// `jws_verifier_factory`. A URI enables the default JWKS source.
///
/// Supports `DPoP` token binding validation when configured with a `jws_verifier_platform`.
///
/// Response JWT, `DPoP` proof, and nonce validation share the response receipt
/// timestamp, including when signature verification awaits key retrieval.
/// Client authentication uses a separate snapshot taken before the HTTP call.
///
/// Use [`IntrospectionValidator::builder`] to construct an instance.
pub struct IntrospectionValidator<Claims = ()> {
    token_introspection: TokenIntrospection,
    http_client: Arc<dyn HttpClient>,
    dpop_binding_checker: DpopBindingChecker,
    token_header: HeaderName,
    issuer: Option<String>,
    realm: Option<String>,
    resource_metadata: Option<String>,
    aud: ClaimCheck,
    require_mtls: bool,
    _phantom: PhantomData<Claims>,
}

impl<Claims: for<'de> Deserialize<'de> + Clone + 'static, S: introspection_validator_builder::State>
    IntrospectionValidatorBuilder<Claims, S>
{
    /// _**Optional** ([Some](Self::jws_verifier_factory()) / [Option](Self::maybe_jws_verifier_factory()) setters)._
    /// JWS verifier factory for RFC 9701 JWT response validation.
    ///
    /// Defaults to a [`JwksSource`] using `http_client` when `jwks_uri` is set.
    /// A custom factory is used even without a URI.
    /// When a factory is available, a [`JwtValidator`] is built that validates
    /// the outer JWT of introspection responses with content type
    /// `application/token-introspection+jwt`. If the AS returns a JWT response without a
    /// validator configured,
    /// [`IntrospectionCallError::UnexpectedJwtResponse`](crate::introspection::IntrospectionCallError::UnexpectedJwtResponse)
    /// is returned.
    ///
    /// [`JwtValidator`]: crate::core::jwt::validator::JwtValidator
    pub fn maybe_jws_verifier_factory(
        self,
        factory: Option<Arc<dyn JwsVerifierFactory>>,
    ) -> IntrospectionValidatorBuilder<
        Claims,
        introspection_validator_builder::SetJwsVerifierFactory<S>,
    >
    where
        S::JwsVerifierFactory: introspection_validator_builder::IsUnset,
    {
        self.maybe_jws_verifier_factory_internal(factory)
    }

    /// _**Optional** ([Some](Self::dpop_jti_checker()) / [Option](Self::maybe_dpop_jti_checker()) setters)._
    /// `DPoP` JTI uniqueness checker.
    pub fn maybe_dpop_jti_checker(
        self,
        checker: Option<Arc<dyn JtiUniquenessChecker>>,
    ) -> IntrospectionValidatorBuilder<Claims, introspection_validator_builder::SetDpopJtiChecker<S>>
    where
        S::DpopJtiChecker: introspection_validator_builder::IsUnset,
    {
        self.maybe_dpop_jti_checker_internal(checker)
    }
}

#[bon::bon]
impl<Claims: for<'de> Deserialize<'de> + Clone + 'static> IntrospectionValidator<Claims> {
    /// Creates a validator using the platform clock.
    ///
    /// Use the builder to configure a custom clock.
    ///
    /// # Errors
    /// Returns an error if the verifier factory cannot build a verifier.
    #[allow(clippy::too_many_arguments)] // Preserve the published positional signature.
    pub async fn new(
        client_id: String,
        issuer: Option<String>,
        introspection_endpoint: EndpointUrl,
        token_endpoint: Option<EndpointUrl>,
        aud: ClaimCheck,
        client_auth: Arc<dyn ClientAuthentication>,
        request_jwt_response: bool,
        http_client: Arc<dyn HttpClient>,
        allowed_dpop_signing_algorithms: Option<Vec<String>>,
        max_dpop_proof_age: Duration,
        clock_leeway: Duration,
        require_dpop: bool,
        require_mtls: bool,
        jwks_uri: Option<EndpointUrl>,
        jws_verifier_platform: Arc<dyn JwsVerifierPlatform>,
        dpop_nonce_checker: Option<Arc<dyn DpopNonceChecker>>,
        dpop_jti_checker: Option<Arc<dyn JtiUniquenessChecker>>,
        jws_verifier_factory: Option<Arc<dyn JwsVerifierFactory>>,
        token_header: HeaderName,
        realm: Option<String>,
        resource_metadata: Option<String>,
    ) -> Result<Self, Error> {
        // TODO(next breaking release): remove this positional compatibility constructor.
        Self::new_with_clock(
            client_id,
            issuer,
            introspection_endpoint,
            token_endpoint,
            aud,
            client_auth,
            request_jwt_response,
            http_client,
            allowed_dpop_signing_algorithms,
            max_dpop_proof_age,
            Arc::new(PlatformClock),
            clock_leeway,
            require_dpop,
            require_mtls,
            jwks_uri,
            jws_verifier_platform,
            dpop_nonce_checker,
            dpop_jti_checker,
            jws_verifier_factory,
            token_header,
            realm,
            resource_metadata,
        )
        .await
    }

    /// Creates a new [`IntrospectionValidator`].
    ///
    /// Construction does not introspect a token. If configured, the verifier
    /// factory builds the verifier for signed responses; the default JWKS source
    /// fetches its initial keys and fails construction on a fetch failure.
    /// Validation calls the introspection endpoint and may also refresh keys.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] if the underlying [`TokenIntrospection`] cannot be
    /// built — for example, when its JWS verifier factory fails to construct a
    /// verifier.
    #[builder(
        start_fn(vis = "", name = "builder_internal"),
        builder_type(name = IntrospectionValidatorBuilder),
        state_mod(name = introspection_validator_builder),
        finish_fn(name = "build"),
        generics(setters(vis = "", name = "with_{}_internal")),
        on(String, into)
    )]
    pub async fn new_with_clock(
        /// The client ID of this resource server, used for authenticating to the introspection
        /// endpoint.
        client_id: String,
        /// The issuer URL of the authorization server.
        ///
        /// Used for client authentication methods that require an audience (e.g.
        /// `private_key_jwt`) and for RFC 9701 JWT response issuer (`iss`) validation.
        issuer: Option<String>,
        /// The URL of the token introspection endpoint.
        introspection_endpoint: EndpointUrl,
        /// The authorization server's token endpoint, as published in metadata.
        ///
        /// Used only as the audience for client assertions configured with
        /// `Audience::TokenEndpoint`. Pre-filled by
        /// [`builder_from_metadata`](Self::builder_from_metadata); leave unset
        /// to make that audience policy fail closed.
        token_endpoint: Option<EndpointUrl>,
        /// Check applied against the audience (`aud`) of introspected tokens.
        ///
        /// RFC 7662 §4 directs resource servers to verify that an introspected
        /// token was intended for them: when one authorization server serves
        /// multiple resources, a token minted for another resource still
        /// introspects as `active`. Pass this resource's identifier as a
        /// plain string (equivalent to [`ClaimCheck::required_value`]; use
        /// [`ClaimCheck::require_any`] for several). Use
        /// [`ClaimCheck::if_present_any`] to accept any of several audiences
        /// while also allowing an absent `aud`, or opt out explicitly
        /// with [`ClaimCheck::NoCheck`] when the authorization server scopes
        /// tokens to a single resource or omits `aud` from its introspection
        /// responses.
        #[builder(into)]
        aud: ClaimCheck,
        /// The client authentication strategy.
        #[builder(with = |auth: impl ClientAuthentication + 'static| Arc::new(auth) as Arc<dyn ClientAuthentication>)]
        client_auth: Arc<dyn ClientAuthentication>,
        /// If `true`, adds `Accept: application/token-introspection+jwt` to introspection
        /// requests, requesting an RFC 9701 JWT response.
        ///
        /// The AS may still respond with JSON even when this is `true`.
        #[builder(default)]
        request_jwt_response: bool,
        /// HTTP client for calling the introspection endpoint (also used by default to get JWKS keys).
        #[builder(with = |client: impl HttpClient + 'static| Arc::new(client) as Arc<dyn HttpClient>)]
        http_client: Arc<dyn HttpClient>,
        /// Allowed algorithms for `DPoP` proof signature verification.
        ///
        /// If `None`, any algorithm supported by the verifier is accepted.
        #[builder(into)]
        allowed_dpop_signing_algorithms: Option<Vec<String>>,
        /// Maximum accepted age of a `DPoP` proof. Defaults to 1 minute.
        #[builder(default = Duration::from_mins(1))]
        max_dpop_proof_age: Duration,
        /// Clock used for introspection response and `DPoP` proof validation.
        #[builder(
            default = Arc::<PlatformClock>::default(),
            with = |clock: impl Clock + 'static| Arc::new(clock) as Arc<dyn Clock>
        )]
        clock: Arc<dyn Clock>,
        /// Clock-skew leeway for the temporal checks on `DPoP` proofs and the
        /// RFC 9701 introspection-response JWT (RFC 9449 §11.1). Defaults to
        /// [`DEFAULT_CLOCK_LEEWAY`].
        #[builder(default = DEFAULT_CLOCK_LEEWAY)]
        clock_leeway: Duration,
        /// If `true`, Bearer tokens are rejected — all tokens must be DPoP-bound.
        ///
        /// Advertised as `dpop_bound_access_tokens_required` in RFC 9728 metadata.
        #[builder(default)]
        require_dpop: bool,
        /// If `true`, tokens without a `cnf.x5t#S256` certificate binding are rejected.
        ///
        /// When `true`, advertised as `tls_client_certificate_bound_access_tokens`
        /// in RFC 9728 metadata.
        #[builder(default)]
        require_mtls: bool,
        /// JWKS URI for RFC 9701 JWT response validation.
        ///
        /// Enables the default JWKS source. Custom factories may supply their
        /// own keys and omit this URI.
        jwks_uri: Option<EndpointUrl>,
        /// Cryptographic platform for JWS verification.
        ///
        /// Used for JWT response (RFC 9701) and `DPoP` proof verification. When the
        /// `default-jws-verifier-platform` feature is enabled, defaults to the platform default.
        #[cfg_attr(feature = "default-jws-verifier-platform", builder(default = crate::DefaultJwsVerifierPlatform::default().into()))]
        jws_verifier_platform: Arc<dyn JwsVerifierPlatform>,
        /// Optional server-side `DPoP` nonce enforcement (RFC 9449 §8). When set,
        /// proofs must carry a nonce this checker accepts; omitting it disables
        /// nonce enforcement.
        #[builder(with = |checker: impl DpopNonceChecker + 'static| Arc::new(checker) as Arc<dyn DpopNonceChecker>)]
        dpop_nonce_checker: Option<Arc<dyn DpopNonceChecker>>,
        /// `DPoP` JTI uniqueness checker.
        #[builder(
            with = |checker: impl JtiUniquenessChecker + 'static| Arc::new(checker) as Arc<dyn JtiUniquenessChecker>,
            setters(option_fn(name = "maybe_dpop_jti_checker_internal", vis = "")),
        )]
        dpop_jti_checker: Option<Arc<dyn JtiUniquenessChecker>>,
        /// JWS verifier factory for RFC 9701 JWT response validation.
        ///
        /// Defaults to a [`JwksSource`] using `http_client` when `jwks_uri` is set.
        /// A custom factory is used even without a URI.
        /// When a factory is available, a [`JwtValidator`] is built that validates
        /// the outer JWT of introspection responses with content type
        /// `application/token-introspection+jwt`. If the AS returns a JWT response without a
        /// validator configured,
        /// [`IntrospectionCallError::UnexpectedJwtResponse`](crate::introspection::IntrospectionCallError::UnexpectedJwtResponse)
        /// is returned.
        ///
        /// [`JwtValidator`]: crate::core::jwt::validator::JwtValidator
        #[builder(
            with = |factory: impl JwsVerifierFactory + 'static| Arc::new(factory) as Arc<dyn JwsVerifierFactory>,
            setters(option_fn(name = "maybe_jws_verifier_factory_internal", vis = "")),
        )]
        jws_verifier_factory: Option<Arc<dyn JwsVerifierFactory>>,
        /// The HTTP header to extract the access token from.
        ///
        /// Defaults to `Authorization`.
        #[builder(default = http::header::AUTHORIZATION)]
        token_header: HeaderName,
        /// The realm identifying the protection space (RFC 6750 §3).
        ///
        /// Included as `realm="..."` in the `WWW-Authenticate` challenges built
        /// from this validator's [metadata](Self::validator_metadata).
        realm: Option<String>,
        /// URL of this resource's Protected Resource Metadata document (RFC 9728).
        ///
        /// Included as `resource_metadata="..."` in the `WWW-Authenticate`
        /// challenges built from this validator's
        /// [metadata](Self::validator_metadata), so clients can discover the
        /// document (RFC 9728 §5.1).
        resource_metadata: Option<String>,
    ) -> Result<Self, Error> {
        let jws_verifier_factory = jws_verifier_factory.or_else(|| {
            jwks_uri.as_ref().map(|_| {
                Arc::new(
                    JwksSource::builder()
                        .clock(clock.clone())
                        .http_client(http_client.clone())
                        .build(),
                ) as Arc<dyn JwsVerifierFactory>
            })
        });
        let token_introspection = TokenIntrospection::builder()
            .client_id(client_id.clone())
            .maybe_issuer(issuer.clone())
            .introspection_endpoint(introspection_endpoint)
            .maybe_token_endpoint(token_endpoint)
            .client_auth(client_auth)
            .request_jwt_response(request_jwt_response)
            .maybe_jwks_uri(jwks_uri)
            .maybe_jws_verifier_factory(jws_verifier_factory)
            .jws_verifier_platform(jws_verifier_platform.clone())
            .clock_leeway(clock_leeway)
            .clock(clock.clone())
            .build()
            .await?;

        Ok(Self {
            token_introspection,
            http_client,
            dpop_binding_checker: DpopBindingChecker {
                dpop_nonce_checker,
                proof_validator: DpopProofValidator::builder()
                    .jws_verifier_platform(jws_verifier_platform)
                    .clock(clock)
                    .max_proof_age(max_dpop_proof_age)
                    .clock_leeway(clock_leeway)
                    .maybe_allowed_signing_algorithms(allowed_dpop_signing_algorithms)
                    .maybe_jti_checker(dpop_jti_checker)
                    .build(),
                required: require_dpop,
            },
            token_header,
            issuer,
            realm,
            resource_metadata,
            aud,
            require_mtls,
            _phantom: PhantomData,
        })
    }
}

/// State of [`IntrospectionValidatorBuilder`] returned by
/// [`IntrospectionValidator::builder_from_metadata`]: `issuer`,
/// `introspection_endpoint`, `jwks_uri`, and `token_endpoint` set.
pub type IntrospectionValidatorBuilderFromMetadataState =
    SetTokenEndpoint<SetJwksUri<SetIntrospectionEndpoint<SetIssuer>>>;

impl IntrospectionValidator<()> {
    /// Creates a builder for [`IntrospectionValidator`].
    ///
    /// Call [`.with_claims::<T>()`][IntrospectionValidatorBuilder::with_claims] on the builder
    /// to specify a custom claims type. The default is `()` (no extra claims).
    pub fn builder() -> IntrospectionValidatorBuilder<()> {
        IntrospectionValidator::builder_internal()
    }

    /// Configures a builder from authorization server metadata without making
    /// HTTP requests. Copies `issuer`, `introspection_endpoint`, `jwks_uri`, and
    /// `token_endpoint`. Call `.with_claims::<MyClaims>()` for custom claims.
    /// `.build().await` may fetch keys for signed introspection responses; it
    /// does not introspect a token.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata has no `introspection_endpoint`.
    pub fn builder_from_metadata(
        metadata: &AuthorizationServerMetadata,
    ) -> Result<
        IntrospectionValidatorBuilder<(), IntrospectionValidatorBuilderFromMetadataState>,
        Error,
    > {
        metadata
            .introspection_endpoint
            .as_ref()
            .map(|introspection_endpoint| {
                Self::builder()
                    .issuer(metadata.issuer.clone())
                    .introspection_endpoint(introspection_endpoint.clone())
                    .maybe_jwks_uri(metadata.jwks_uri.clone())
                    .token_endpoint(metadata.token_endpoint.clone())
            })
            .ok_or_else(|| missing_field("introspection_endpoint"))
    }
}

impl<Claims: for<'de> Deserialize<'de> + Clone + 'static, S: State>
    IntrospectionValidatorBuilder<Claims, S>
{
    /// Sets the claims type for the validator.
    pub fn with_claims<Claims1: for<'de> Deserialize<'de> + Clone + 'static>(
        self,
    ) -> IntrospectionValidatorBuilder<Claims1, S> {
        self.with_claims_internal()
    }
}

impl<Claims: for<'de> Deserialize<'de> + Clone + 'static> IntrospectionValidator<Claims> {
    /// Returns metadata describing how this validator is configured.
    ///
    /// The resource is the URL of the protected resource.
    ///
    /// See [`ProvideValidatorMetadata`] for use in generic contexts.
    pub fn validator_metadata(&self, resource: Option<&str>) -> ValidatorMetadata {
        ValidatorMetadata {
            realm: self.realm.clone(),
            authorization_servers: self.issuer.as_ref().map(|s| vec![s.clone()]),
            dpop_supported: Some(true),
            dpop_signing_alg_values_supported: self
                .dpop_binding_checker
                .proof_validator
                .allowed_signing_algorithms()
                .map(<[_]>::to_vec),
            dpop_bound_access_tokens_required: Some(self.dpop_binding_checker.required),
            // Only a hard mTLS requirement proves support: whether TLS
            // termination presents client certificates is deployment knowledge.
            tls_client_certificate_bound_access_tokens: self.require_mtls.then_some(true),
            resource: resource.map(std::borrow::ToOwned::to_owned),
            bearer_methods_supported: Some(vec!["header"]),
            resource_metadata: self.resource_metadata.clone(),
        }
    }

    /// Validates an access token by calling the introspection endpoint.
    ///
    /// Returns `Ok(None)` if no token was present in the request headers,
    /// `Ok(Some(_))` if the token was successfully validated, or `Err(_)` if
    /// a token was present but invalid.
    ///
    /// `http_uri` must be the absolute external target URI the client
    /// addressed, not a framework request object's origin-form path — see
    /// [`AccessTokenValidator::validate_request`]
    /// for the `DPoP` `htu` contract.
    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(
            name = "huskarl.token.validate",
            level = "debug",
            skip_all,
            fields(validation_strategy = "introspection")
        )
    )]
    pub async fn validate_request(
        &self,
        headers: &http::HeaderMap,
        http_method: &http::Method,
        http_uri: &http::Uri,
        client_cert_der: Option<&[u8]>,
    ) -> ValidationResult<Claims, IntrospectionValidateError> {
        let (dpop_nonce, outcome) = self
            .validate_inner(headers, http_method, http_uri, client_cert_der)
            .await;

        #[cfg(feature = "tracing")]
        super::observe::trace_outcome(&outcome);
        ValidationResult {
            outcome,
            dpop_nonce,
        }
    }

    async fn validate_inner(
        &self,
        headers: &http::HeaderMap,
        http_method: &http::Method,
        http_uri: &http::Uri,
        client_cert_der: Option<&[u8]>,
    ) -> (
        Option<String>,
        Result<Option<ValidatedRequest<Claims>>, IntrospectionValidateError>,
    ) {
        // 1. Extract token
        let (token_type, access_token) =
            match extract_token(headers, &self.token_header).context(ExtractSnafu) {
                Err(e) => return (None, Err(e)),
                Ok(None) => return (None, Ok(None)),
                Ok(Some(v)) => v,
            };

        // 2. Introspect (checks active internally)
        let (validated, received_at) = match self
            .token_introspection
            .introspect_with_receipt::<_, Claims>(&self.http_client, &access_token)
            .await
            .context(CallSnafu { token_type })
        {
            Err(e) => return (None, Err(e)),
            Ok(v) => v,
        };

        // 3. Audience check (RFC 7662 §4): an active token may still have been
        // minted for a different resource served by the same authorization server.
        if let Err(expected) = check_audience(&self.aud, &validated.aud) {
            return (
                None,
                Err(AudienceSnafu {
                    token_type,
                    expected,
                    actual: validated.aud.clone(),
                }
                .build()),
            );
        }

        // 4. Proof and nonce use the same receipt snapshot as the response JWT.
        let (dpop_nonce, binding_result) = check_token_binding(
            token_type,
            validated.cnf.as_ref(),
            &access_token,
            &self.dpop_binding_checker,
            self.require_mtls,
            headers,
            http_method,
            http_uri,
            client_cert_der,
            received_at,
        )
        .await;

        let outcome = binding_result
            .context(BindingSnafu { token_type })
            .map(|()| Some(validated));

        (dpop_nonce, outcome)
    }
}

impl<Claims: for<'de> Deserialize<'de> + Clone + 'static> ProvideValidatorMetadata
    for IntrospectionValidator<Claims>
{
    fn validator_metadata(&self, resource: Option<&str>) -> ValidatorMetadata {
        self.validator_metadata(resource)
    }
}

/// Checks the introspected token's audience values against the configured
/// [`ClaimCheck`], returning a description of the expected audience on mismatch.
///
/// Mirrors the `aud` semantics of [`JwtValidator`](crate::core::jwt::validator::JwtValidator):
/// a token with no `aud` fails `Present`/`RequiredValue`/`RequireAny` but
/// passes `IfPresent`/`IfPresentAny`. Unrecognized future check variants fail closed.
fn check_audience(check: &ClaimCheck, aud: &[String]) -> Result<(), String> {
    let ok = match check {
        ClaimCheck::NoCheck => true,
        ClaimCheck::Present => !aud.is_empty(),
        ClaimCheck::RequiredValue(v) => aud.contains(v),
        ClaimCheck::RequireAny(vs) => vs.iter().any(|v| aud.contains(v)),
        ClaimCheck::IfPresent(v) => aud.is_empty() || aud.contains(v),
        ClaimCheck::IfPresentAny(vs) => aud.is_empty() || vs.iter().any(|v| aud.contains(v)),
        _ => false,
    };
    if ok {
        return Ok(());
    }
    Err(match check {
        ClaimCheck::Present => "any audience".to_owned(),
        ClaimCheck::RequiredValue(v) | ClaimCheck::IfPresent(v) => v.clone(),
        ClaimCheck::RequireAny(vs) | ClaimCheck::IfPresentAny(vs) => vs.join(" or "),
        _ => "a supported audience check".to_owned(),
    })
}

impl<Claims: for<'de> Deserialize<'de> + Clone + MaybeSendSync + 'static> AccessTokenValidator
    for IntrospectionValidator<Claims>
{
    type Claims = Claims;
    type Error = IntrospectionValidateError;

    fn validate_request<'a>(
        &'a self,
        headers: &'a http::HeaderMap,
        method: &'a http::Method,
        uri: &'a http::Uri,
        client_cert_der: Option<&'a [u8]>,
    ) -> crate::core::platform::MaybeSendBoxFuture<'a, ValidationResult<Self::Claims, Self::Error>>
    {
        Box::pin(self.validate_request(headers, method, uri, client_cert_der))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auds(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn audience_no_check_accepts_anything() {
        assert!(check_audience(&ClaimCheck::NoCheck, &[]).is_ok());
        assert!(check_audience(&ClaimCheck::NoCheck, &auds(&["other"])).is_ok());
    }

    #[test]
    fn audience_required_value() {
        let check = ClaimCheck::required_value("api://rs1");
        assert!(check_audience(&check, &auds(&["api://rs1"])).is_ok());
        assert!(check_audience(&check, &auds(&["api://rs2", "api://rs1"])).is_ok());
        // A token for a different resource — or with no audience at all —
        // must be rejected.
        assert!(check_audience(&check, &auds(&["api://rs2"])).is_err());
        assert!(check_audience(&check, &[]).is_err());
    }

    #[test]
    fn audience_require_any() {
        let check = ClaimCheck::require_any(["api://a", "api://b"]);
        assert!(check_audience(&check, &auds(&["api://b"])).is_ok());
        assert!(check_audience(&check, &auds(&["api://c"])).is_err());
        assert!(check_audience(&check, &[]).is_err());
    }

    #[test]
    fn audience_if_present() {
        let check = ClaimCheck::if_present("api://rs1");
        assert!(check_audience(&check, &[]).is_ok());
        assert!(check_audience(&check, &auds(&["api://rs1"])).is_ok());
        assert!(check_audience(&check, &auds(&["api://rs2"])).is_err());
    }

    #[test]
    fn audience_if_present_any() {
        let check = ClaimCheck::if_present_any(["api://a", "api://b"]);
        assert!(check_audience(&check, &[]).is_ok());
        assert!(check_audience(&check, &auds(&["api://a"])).is_ok());
        assert!(check_audience(&check, &auds(&["api://b"])).is_ok());
        assert!(check_audience(&check, &auds(&["api://c", "api://b"])).is_ok());
        assert_eq!(
            check_audience(&check, &auds(&["api://c", "api://d"])),
            Err("api://a or api://b".to_owned()),
        );
    }

    #[test]
    fn audience_empty_if_present_any_accepts_only_absence() {
        let check = ClaimCheck::if_present_any(Vec::<String>::new());
        assert!(check_audience(&check, &[]).is_ok());
        assert!(check_audience(&check, &auds(&["api://a"])).is_err());
    }

    #[test]
    fn audience_present() {
        assert!(check_audience(&ClaimCheck::present(), &auds(&["anything"])).is_ok());
        assert!(check_audience(&ClaimCheck::present(), &[]).is_err());
    }
}
