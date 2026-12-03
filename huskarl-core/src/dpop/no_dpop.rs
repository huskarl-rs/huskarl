use std::sync::Arc;

use http::{Method, Uri};
use snafu::Snafu;

use crate::{
    crypto::signer::AsymmetricJwsSignerSelector,
    dpop::{AuthorizationServerDpop, ResourceServerDpop},
    error::Error,
    platform::MaybeSendBoxFuture,
    secrets::SecretString,
};

/// The no-op `DPoP` implementation, used when `DPoP` is disabled — tokens are
/// not sender-constrained.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoDpop;

impl super::sealed::Sealed for NoDpop {}

/// A `DPoP` proof was required, but `DPoP` is not configured.
#[derive(Debug, Clone, Copy, Default, Snafu)]
pub struct DpopNotConfigured;

impl AuthorizationServerDpop for NoDpop {
    fn update_nonce(&self, _nonce: String) {}

    fn get_current_thumbprint(&self) -> MaybeSendBoxFuture<'_, Option<String>> {
        Box::pin(async { None })
    }

    fn proof_at<'a>(
        &'a self,
        _method: &'a Method,
        _uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        _now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        Box::pin(async move {
            if dpop_jkt.is_some() {
                Err(DpopNotConfiguredSnafu.build().into())
            } else {
                Ok(None)
            }
        })
    }

    #[cfg(feature = "experimental-oidc-key-binding")]
    fn proof_with_code_hash_at<'a>(
        &'a self,
        _method: &'a Method,
        _uri: &'a Uri,
        dpop_jkt: Option<&'a str>,
        code_hash: Option<&'a str>,
        _now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        Box::pin(async move {
            if dpop_jkt.is_some() || code_hash.is_some() {
                Err(DpopNotConfiguredSnafu.build().into())
            } else {
                Ok(None)
            }
        })
    }

    fn to_resource_server_dpop(&self) -> Arc<dyn ResourceServerDpop> {
        Arc::new(NoDpop)
    }

    fn with_session_key(
        &self,
        _signer: Arc<dyn AsymmetricJwsSignerSelector>,
    ) -> Result<Arc<dyn AuthorizationServerDpop>, Error> {
        // DPoP is disabled here; a per-session key needs SessionKeyedDpop.
        Err(super::implementation::DpopKeyError::DpopNotEnabled.into())
    }
}

impl ResourceServerDpop for NoDpop {
    fn update_nonce(&self, _uri: &Uri, _nonce: String) {}

    fn proof_at<'a>(
        &'a self,
        _method: &'a Method,
        _uri: &'a Uri,
        _access_token: &'a SecretString,
        _dpop_jkt: &'a str,
        _now: jiff::Timestamp,
    ) -> MaybeSendBoxFuture<'a, Result<Option<SecretString>, Error>> {
        Box::pin(async { Err(DpopNotConfiguredSnafu.build().into()) })
    }
}

// This single-shape cause always establishes a terminal classification.
impl crate::error::propagation::Cause for DpopNotConfigured {
    fn origin(&self) -> crate::error::propagation::Origin<'_> {
        crate::error::propagation::Origin::Establishes(crate::error::RetryAdvice::No.into())
    }
}

impl From<DpopNotConfigured> for Error {
    #[track_caller]
    fn from(source: DpopNotConfigured) -> Self {
        Self::from_cause(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn erased_no_dpop_dispatches() {
        let dpop: Arc<dyn AuthorizationServerDpop> = Arc::new(NoDpop);
        let uri = Uri::from_static("https://as.example/token");

        let proof = dpop
            .proof_at(&Method::POST, &uri, None, jiff::Timestamp::UNIX_EPOCH)
            .await
            .unwrap();
        assert!(proof.is_none());

        let _err = dpop
            .proof_at(
                &Method::POST,
                &uri,
                Some("jkt"),
                jiff::Timestamp::UNIX_EPOCH,
            )
            .await
            .unwrap_err();

        #[cfg(feature = "experimental-oidc-key-binding")]
        let _err = dpop
            .proof_with_code_hash(&Method::POST, &uri, None, Some("code-hash"))
            .await
            .unwrap_err();

        let resource = dpop.to_resource_server_dpop();
        let _err = resource
            .proof_at(
                &Method::GET,
                &uri,
                &SecretString::new("token"),
                "jkt",
                jiff::Timestamp::UNIX_EPOCH,
            )
            .await
            .unwrap_err();
    }
}
