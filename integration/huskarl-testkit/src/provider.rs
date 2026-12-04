//! The [`TestProvider`] trait over OAuth2/OIDC authorization servers.

use async_trait::async_trait;

use crate::spec::{ClientSpec, Features, MtlsMaterial, ProvisionedClient, Transport};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// `Ok(resp)` if 2xx, else an [`Error`] carrying status and the server's body.
pub(crate) async fn ensure_success(
    resp: reqwest::Response,
    context: &str,
) -> Result<reqwest::Response, Error> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    Err(format!("{context} failed ({status}): {body}").into())
}

/// An authorization server a test suite can provision against.
///
/// Server-side state created for a test is removed by [`teardown`](Self::teardown).
#[async_trait]
pub trait TestProvider: Send + Sync {
    fn name(&self) -> &str;

    fn issuer(&self, transport: Transport) -> String;

    /// Use OIDC discovery for non-interactive flows when RFC 8414 metadata is
    /// unavailable. Authorization-code flows always use OIDC discovery.
    fn uses_oidc_discovery(&self) -> bool {
        false
    }

    fn mtls_material(&self) -> Option<MtlsMaterial> {
        None
    }

    /// Pre-registered loopback redirect URI, or `None` for dynamic providers.
    ///
    /// `features` lets a provider hand out a distinct port per variant.
    fn auth_code_redirect_uri(&self, _features: Features) -> Option<String> {
        None
    }

    /// Fixed client-credentials audience, or `None` to use the suite default.
    ///
    /// `features` lets a static-client provider return a distinct audience per
    /// variant when each variant maps to its own client ID.
    fn client_credentials_audience(&self, _features: Features) -> Option<String> {
        None
    }

    async fn provision_client(&self, spec: ClientSpec) -> Result<ProvisionedClient, Error>;

    /// Tear down server-side state. Awaited by the runner; not a `Drop` impl so
    /// the delete can run in async context.
    async fn teardown(&self) -> Result<(), Error> {
        Ok(())
    }

    /// Access-token type the provider issues alongside a key-bound ID token,
    /// when it is fixed by the provider. `None` skips the check.
    fn bound_key_access_token_type(&self) -> Option<&str> {
        None
    }

    /// Log in and approve a device request using its verification URI and user code.
    async fn approve_device(&self, _verification_uri: &str, _user_code: &str) -> Result<(), Error> {
        Err("approve_device is not implemented for this provider".into())
    }

    /// Drive an interactive auth-code login at `authorize_url` to completion.
    async fn authenticate(&self, _authorize_url: &str) -> Result<(), Error> {
        Err("authenticate is not implemented for this provider".into())
    }
}
