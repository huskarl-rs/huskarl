//! Demonstrating Proof-of-Possession (`DPoP`) support.
//!
//! Provides traits for creating `DPoP` proofs that bind tokens to a specific
//! client key pair. Separate traits handle the authorization server flow
//! (token acquisition with nonce management) and resource server flow
//! (proof creation bound to an access token). Server-side `DPoP` validation
//! lives here too: [`DpopProofValidator`] verifies proof structure and
//! signatures, [`htu_matches`] compares `htu` claims with RFC 3986
//! normalization, and [`DpopNonceChecker`] issues and validates nonces
//! (RFC 9449 §8).

mod implementation;
mod no_dpop;
mod nonce;
mod proof;
mod sealed;
mod uri;

use std::sync::Arc;

use http::{Method, Uri};
pub use implementation::{
    Dpop, DpopBuilder, ResourceDpop, ResourceDpopBuilder, SessionKeyedDpop,
    hash_access_token_for_dpop, normalize_uri_for_dpop,
};
pub use no_dpop::{DpopNotConfigured, NoDpop};
pub use nonce::{DpopNonceChecker, NonceCheck, SealedTimestampNonce, SealedTimestampNonceBuilder};
pub use proof::{
    DpopProofError, DpopProofValidator, DpopProofValidatorBuilder, ValidatedDpopProof,
};
pub use uri::htu_matches;

use crate::{
    crypto::signer::AsymmetricJwsSignerSelector,
    error::Error,
    platform::{MaybeSendBoxFuture, MaybeSendSync},
    secrets::SecretString,
};

/// Proof implementation for `DPoP`.
///
/// This trait is dyn-capable: grants store it as
/// `Arc<dyn AuthorizationServerDpop>`.
pub trait AuthorizationServerDpop: sealed::Sealed + MaybeSendSync {
    /// Set the current `DPoP` nonce value.
    fn update_nonce(&self, nonce: String);

    /// Returns the thumbprint of the current signing key, to bind to the session.
    ///
    /// This is **async**: for a refreshing signer it selects (and so may reload)
    /// the current key, keeping the bound thumbprint consistent with the key that
    /// will later sign proofs.
    fn get_current_thumbprint(&self) -> MaybeSendBoxFuture<'_, Option<String>>;

    /// Creates a token-endpoint proof using the platform clock.
    fn proof<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        // TODO(next breaking release): require `proof_at`.
        self.proof_at(
            method,
            uri,
            dpop_jkt,
            crate::time::Clock::now(&crate::time::PlatformClock),
        )
    }

    /// Creates a proof using the caller's timestamp.
    /// Capture a fresh timestamp for each request attempt, including nonce retries.
    fn proof_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>>;

    /// Creates a token-endpoint proof with an optional OIDC Key Binding
    /// `c_s256` claim: the base64url-encoded SHA-256 hash of the authorization
    /// `code` or `device_code`, without padding. Pass `None` for ordinary
    /// OAuth requests.
    #[cfg(feature = "experimental-oidc-key-binding")]
    fn proof_with_code_hash<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        code_hash: Option<&'a str>,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        self.proof_with_code_hash_at(
            method,
            uri,
            dpop_jkt,
            code_hash,
            crate::time::Clock::now(&crate::time::PlatformClock),
        )
    }

    /// Creates a key-binding proof using the caller's timestamp.
    #[cfg(feature = "experimental-oidc-key-binding")]
    fn proof_with_code_hash_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        code_hash: Option<&'a str>,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>>;

    /// Returns the corresponding resource server variant.
    fn to_resource_server_dpop(&self) -> Arc<dyn ResourceServerDpop>;

    /// Binds a per-session signing key, sharing this instance's server-scoped
    /// nonce.
    ///
    /// # Errors
    ///
    /// Returns an error unless this is a [`SessionKeyedDpop`]; a fixed-key
    /// [`Dpop`] or [`NoDpop`] rejects the override rather than silently
    /// accepting it.
    fn with_session_key(
        &self,
        signer: Arc<dyn AsymmetricJwsSignerSelector>,
    ) -> Result<Arc<dyn AuthorizationServerDpop>, Error>;
}

/// Proof implementation for `DPoP` when calling resource servers.
///
/// This trait is dyn-capable: authorizers store it as
/// `Arc<dyn ResourceServerDpop>`.
pub trait ResourceServerDpop: sealed::Sealed + MaybeSendSync {
    /// Set the current `DPoP` nonce value.
    fn update_nonce(&self, uri: &Uri, nonce: String);

    /// Creates an access-token-bound proof using the platform clock.
    fn proof<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        access_token: &'a SecretString,
        dpop_jkt: &'a str,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        // TODO(next breaking release): require `proof_at`.
        self.proof_at(
            method,
            uri,
            access_token,
            dpop_jkt,
            crate::time::Clock::now(&crate::time::PlatformClock),
        )
    }

    /// Creates a proof using the caller's timestamp.
    /// Capture a fresh timestamp for each request attempt, including nonce retries.
    fn proof_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        access_token: &'a SecretString,
        dpop_jkt: &'a str,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>>;
}

impl<T: AuthorizationServerDpop + ?Sized> AuthorizationServerDpop for &T {
    fn update_nonce(&self, nonce: String) {
        (**self).update_nonce(nonce);
    }

    fn get_current_thumbprint(&self) -> MaybeSendBoxFuture<'_, Option<String>> {
        (**self).get_current_thumbprint()
    }

    fn proof<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof(method, uri, dpop_jkt)
    }

    #[cfg(feature = "experimental-oidc-key-binding")]
    fn proof_with_code_hash<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        code_hash: Option<&'a str>,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_with_code_hash(method, uri, dpop_jkt, code_hash)
    }

    #[cfg(feature = "experimental-oidc-key-binding")]
    fn proof_with_code_hash_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        code_hash: Option<&'a str>,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_with_code_hash_at(method, uri, dpop_jkt, code_hash, now)
    }

    fn proof_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_at(method, uri, dpop_jkt, now)
    }

    fn to_resource_server_dpop(&self) -> Arc<dyn ResourceServerDpop> {
        (**self).to_resource_server_dpop()
    }

    fn with_session_key(
        &self,
        signer: Arc<dyn AsymmetricJwsSignerSelector>,
    ) -> Result<Arc<dyn AuthorizationServerDpop>, Error> {
        (**self).with_session_key(signer)
    }
}

impl<T: AuthorizationServerDpop + ?Sized> AuthorizationServerDpop for Box<T> {
    fn update_nonce(&self, nonce: String) {
        (**self).update_nonce(nonce);
    }

    fn get_current_thumbprint(&self) -> MaybeSendBoxFuture<'_, Option<String>> {
        (**self).get_current_thumbprint()
    }

    fn proof<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof(method, uri, dpop_jkt)
    }

    #[cfg(feature = "experimental-oidc-key-binding")]
    fn proof_with_code_hash<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        code_hash: Option<&'a str>,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_with_code_hash(method, uri, dpop_jkt, code_hash)
    }

    #[cfg(feature = "experimental-oidc-key-binding")]
    fn proof_with_code_hash_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        code_hash: Option<&'a str>,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_with_code_hash_at(method, uri, dpop_jkt, code_hash, now)
    }

    fn proof_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_at(method, uri, dpop_jkt, now)
    }

    fn to_resource_server_dpop(&self) -> Arc<dyn ResourceServerDpop> {
        (**self).to_resource_server_dpop()
    }

    fn with_session_key(
        &self,
        signer: Arc<dyn AsymmetricJwsSignerSelector>,
    ) -> Result<Arc<dyn AuthorizationServerDpop>, Error> {
        (**self).with_session_key(signer)
    }
}

impl<T: AuthorizationServerDpop + ?Sized> AuthorizationServerDpop for Arc<T> {
    fn update_nonce(&self, nonce: String) {
        (**self).update_nonce(nonce);
    }

    fn get_current_thumbprint(&self) -> MaybeSendBoxFuture<'_, Option<String>> {
        (**self).get_current_thumbprint()
    }

    fn proof<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof(method, uri, dpop_jkt)
    }

    #[cfg(feature = "experimental-oidc-key-binding")]
    fn proof_with_code_hash<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        code_hash: Option<&'a str>,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_with_code_hash(method, uri, dpop_jkt, code_hash)
    }

    #[cfg(feature = "experimental-oidc-key-binding")]
    fn proof_with_code_hash_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        code_hash: Option<&'a str>,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_with_code_hash_at(method, uri, dpop_jkt, code_hash, now)
    }

    fn proof_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_at(method, uri, dpop_jkt, now)
    }

    fn to_resource_server_dpop(&self) -> Arc<dyn ResourceServerDpop> {
        (**self).to_resource_server_dpop()
    }

    fn with_session_key(
        &self,
        signer: Arc<dyn AsymmetricJwsSignerSelector>,
    ) -> Result<Arc<dyn AuthorizationServerDpop>, Error> {
        (**self).with_session_key(signer)
    }
}

impl<T: ResourceServerDpop + ?Sized> ResourceServerDpop for &T {
    fn update_nonce(&self, uri: &Uri, nonce: String) {
        (**self).update_nonce(uri, nonce);
    }

    fn proof<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        access_token: &'a SecretString,
        dpop_jkt: &'a str,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof(method, uri, access_token, dpop_jkt)
    }

    fn proof_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        access_token: &'a SecretString,
        dpop_jkt: &'a str,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_at(method, uri, access_token, dpop_jkt, now)
    }
}

impl<T: ResourceServerDpop + ?Sized> ResourceServerDpop for Box<T> {
    fn update_nonce(&self, uri: &Uri, nonce: String) {
        (**self).update_nonce(uri, nonce);
    }

    fn proof<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        access_token: &'a SecretString,
        dpop_jkt: &'a str,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof(method, uri, access_token, dpop_jkt)
    }

    fn proof_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        access_token: &'a SecretString,
        dpop_jkt: &'a str,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_at(method, uri, access_token, dpop_jkt, now)
    }
}

impl<T: ResourceServerDpop + ?Sized> ResourceServerDpop for Arc<T> {
    fn update_nonce(&self, uri: &Uri, nonce: String) {
        (**self).update_nonce(uri, nonce);
    }

    fn proof<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        access_token: &'a SecretString,
        dpop_jkt: &'a str,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof(method, uri, access_token, dpop_jkt)
    }

    fn proof_at<'a>(
        &'a self,
        method: &'a Method,
        uri: &'a Uri,
        access_token: &'a SecretString,
        dpop_jkt: &'a str,
        now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        (**self).proof_at(method, uri, access_token, dpop_jkt, now)
    }
}
