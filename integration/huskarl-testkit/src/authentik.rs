//! Authentik-backed [`TestProvider`], configured by a local blueprint.
//!
//! Tokens use the client ID as their audience. The shared clients are immutable,
//! so independent test processes can safely exercise it concurrently.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use reqwest::cookie::CookieStore;
use serde_json::{Value, json};

use crate::{
    provider::{Error, TestProvider, ensure_success},
    spec::{ClientSpec, Features, ProvisionedClient, Transport},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientSlot {
    ClientCredentials,
    MlDsa,
    MlDsaBoundKey,
    AuthCode,
    BoundKey,
}

impl ClientSlot {
    fn slug(self) -> &'static str {
        match self {
            Self::ClientCredentials => "huskarl",
            Self::MlDsa | Self::MlDsaBoundKey => "huskarl-mldsa",
            Self::AuthCode => "huskarl-authcode",
            Self::BoundKey => "huskarl-bound-key",
        }
    }
}

pub struct AuthentikProvider {
    slot: Mutex<ClientSlot>,
}

impl AuthentikProvider {
    // The generic refresh flow requires refresh tokens from client credentials,
    // which Authentik does not issue.
    pub const FEATURES: Features = Features::CLIENT_CREDENTIALS
        .union(Features::INTROSPECTION)
        .union(Features::AUTH_CODE)
        .union(Features::OPENID_KEY_BINDING)
        .union(Features::DEVICE)
        .union(Features::ML_DSA);
    const CLIENT_ID: &str = "huskarl-rs";
    const ML_DSA_CLIENT_ID: &str = "huskarl-mldsa";

    const REDIRECT_URI: &str = "http://127.0.0.1:9001/callback";
    const BOUND_REDIRECT_URI: &str = "http://127.0.0.1:9002/callback";
    const ML_DSA_REDIRECT_URI: &str = "http://127.0.0.1:9003/callback";
    const ML_DSA_BOUND_REDIRECT_URI: &str = "http://127.0.0.1:9004/callback";
    const BASE: &str = "http://127.0.0.1:9000";

    pub async fn local() -> Result<Self, Error> {
        Ok(Self {
            slot: Mutex::new(ClientSlot::ClientCredentials),
        })
    }

    fn slot(&self) -> ClientSlot {
        *self.slot.lock().expect("client slot mutex poisoned")
    }

    fn set_slot(&self, slot: ClientSlot) {
        *self.slot.lock().expect("client slot mutex poisoned") = slot;
    }
}

#[async_trait]
impl TestProvider for AuthentikProvider {
    fn name(&self) -> &str {
        "authentik"
    }

    fn issuer(&self, _transport: Transport) -> String {
        let slug = self.slot().slug();
        format!("{}/application/o/{slug}/", Self::BASE)
    }

    fn uses_oidc_discovery(&self) -> bool {
        true
    }

    // Authentik binds the ID token but always issues Bearer access tokens:
    // https://docs.goauthentik.io/add-secure-apps/providers/oauth2/key-binding/
    fn bound_key_access_token_type(&self) -> Option<&str> {
        Some("Bearer")
    }

    fn auth_code_redirect_uri(&self, features: Features) -> Option<String> {
        Some(
            match (
                features.contains(Features::OPENID_KEY_BINDING),
                features.contains(Features::ML_DSA),
            ) {
                (true, true) => Self::ML_DSA_BOUND_REDIRECT_URI,
                (true, false) => Self::BOUND_REDIRECT_URI,
                (false, true) => Self::ML_DSA_REDIRECT_URI,
                (false, false) => Self::REDIRECT_URI,
            }
            .to_owned(),
        )
    }

    fn client_credentials_audience(&self, features: Features) -> Option<String> {
        Some(
            if features.contains(Features::ML_DSA) {
                Self::ML_DSA_CLIENT_ID
            } else {
                Self::CLIENT_ID
            }
            .to_owned(),
        )
    }

    async fn provision_client(&self, spec: ClientSpec) -> Result<ProvisionedClient, Error> {
        if !Self::FEATURES.contains(spec.features) {
            return Err(format!(
                "Authentik static client does not support requested features {:?}",
                spec.features
            )
            .into());
        }
        let bound_key = spec.features.contains(Features::OPENID_KEY_BINDING);
        if spec.features == Features::DEVICE.union(Features::OPENID_KEY_BINDING) {
            if !spec.redirect_uris.is_empty()
                || spec.signing_jwk.is_some()
                || spec.audience.is_some()
            {
                return Err("Authentik device client does not support redirects, custom audience or registered keys".into());
            }
            self.set_slot(ClientSlot::BoundKey);
            return Ok(ProvisionedClient {
                client_id: "huskarl-bound-key".into(),
                secret: Some("huskarl-bound-key-secret".into()),
                redirect_uris: vec![],
            });
        }
        if spec.features == Features::AUTH_CODE
            || spec.features == Features::AUTH_CODE.union(Features::OPENID_KEY_BINDING)
            || spec.features == Features::AUTH_CODE.union(Features::ML_DSA)
            || spec.features
                == Features::AUTH_CODE
                    .union(Features::OPENID_KEY_BINDING)
                    .union(Features::ML_DSA)
        {
            let redirect_uri = self.auth_code_redirect_uri(spec.features).unwrap();
            if spec.redirect_uris != [redirect_uri]
                || spec.signing_jwk.is_some()
                || spec.audience.is_some()
            {
                return Err("Authentik auth-code client requires its fixed redirect and no custom audience or key".into());
            }
            let ml_dsa = spec.features.contains(Features::ML_DSA);
            let slot = match (bound_key, ml_dsa) {
                (true, true) => ClientSlot::MlDsaBoundKey,
                (true, false) => ClientSlot::BoundKey,
                (false, true) => ClientSlot::MlDsa,
                (false, false) => ClientSlot::AuthCode,
            };
            self.set_slot(slot);
            let client_id = slot.slug();
            return Ok(ProvisionedClient {
                client_id: client_id.to_owned(),
                secret: Some(format!("{client_id}-secret").into()),
                redirect_uris: spec.redirect_uris,
            });
        }
        if spec.features == Features::CLIENT_CREDENTIALS.union(Features::ML_DSA) {
            if spec
                .audience
                .as_deref()
                .is_some_and(|aud| aud != Self::ML_DSA_CLIENT_ID)
            {
                return Err(
                    "Authentik ML-DSA static client audience must equal huskarl-mldsa".into(),
                );
            }
            if !spec.redirect_uris.is_empty() || spec.signing_jwk.is_some() {
                return Err(
                    "Authentik ML-DSA static client does not support redirects or client keys"
                        .into(),
                );
            }
            self.set_slot(ClientSlot::MlDsa);
            return Ok(ProvisionedClient {
                client_id: Self::ML_DSA_CLIENT_ID.to_owned(),
                secret: Some("huskarl-mldsa-secret".into()),
                redirect_uris: vec![],
            });
        }
        if spec.features.intersects(
            Features::AUTH_CODE
                | Features::OPENID_KEY_BINDING
                | Features::DEVICE
                | Features::ML_DSA,
        ) {
            return Err("Authentik uses separate clients for auth-code, device, ML-DSA, and client-credentials flows".into());
        }
        if spec
            .audience
            .as_deref()
            .is_some_and(|aud| aud != Self::CLIENT_ID)
        {
            return Err("Authentik static client audience must equal huskarl-rs".into());
        }
        if !spec.redirect_uris.is_empty() || spec.signing_jwk.is_some() {
            return Err("Authentik static client does not support redirects or client keys".into());
        }
        self.set_slot(ClientSlot::ClientCredentials);
        Ok(ProvisionedClient {
            client_id: Self::CLIENT_ID.to_owned(),
            secret: Some("huskarl-authentik-secret".into()),
            redirect_uris: vec![],
        })
    }

    async fn authenticate(&self, authorize_url: &str) -> Result<(), Error> {
        self.drive_flow(authorize_url, None).await
    }

    async fn approve_device(&self, verification_uri: &str, user_code: &str) -> Result<(), Error> {
        self.drive_flow(verification_uri, Some(user_code)).await
    }
}

impl AuthentikProvider {
    async fn drive_flow(&self, authorize_url: &str, user_code: Option<&str>) -> Result<(), Error> {
        // Each login gets an isolated session. Drive the same challenge API as
        // Authentik's browser UI, preserving its original query and CSRF cookie.
        let redirect_uri = match self.slot() {
            ClientSlot::BoundKey => Self::BOUND_REDIRECT_URI,
            ClientSlot::MlDsa => Self::ML_DSA_REDIRECT_URI,
            ClientSlot::MlDsaBoundKey => Self::ML_DSA_BOUND_REDIRECT_URI,
            ClientSlot::ClientCredentials | ClientSlot::AuthCode => Self::REDIRECT_URI,
        };
        let cookies = Arc::new(reqwest::cookie::Jar::default());
        let browser = reqwest::Client::builder()
            .cookie_provider(cookies.clone())
            .timeout(std::time::Duration::from_secs(15))
            .build()?;
        let origin = reqwest::Url::parse(Self::BASE)?;
        let mut page = ensure_success(
            browser.get(authorize_url).send().await?,
            "start Authentik login",
        )
        .await?;
        for _ in 0..4 {
            let page_url = page.url().clone();
            if user_code.is_none() && page_url.as_str().split('?').next() == Some(redirect_uri) {
                return Ok(());
            }
            if page_url.origin() != origin.origin() {
                return Err("Authentik login redirected to an unexpected origin".into());
            }
            let slug = page_url
                .path()
                .strip_prefix("/if/flow/")
                .and_then(|path| path.strip_suffix('/'))
                .filter(|slug| !slug.is_empty() && !slug.contains('/'))
                .ok_or("Authentik login did not reach a flow page")?;
            let mut executor = origin.join(&format!("/api/v3/flows/executor/{slug}/"))?;
            executor
                .query_pairs_mut()
                .append_pair("query", page_url.query().unwrap_or_default());
            let mut challenge: Value = ensure_success(
                browser
                    .get(executor.clone())
                    .header("Accept", "application/json")
                    .send()
                    .await?,
                "get Authentik challenge",
            )
            .await?
            .json()
            .await?;
            let mut redirect = None;
            for _ in 0..8 {
                if let Some(errors) = challenge.get("response_errors")
                    && errors.as_object().is_none_or(|errors| !errors.is_empty())
                {
                    return Err(format!("Authentik login challenge rejected: {errors}").into());
                }
                let component = challenge["component"]
                    .as_str()
                    .ok_or("Authentik challenge missing component")?;
                let answer = match component {
                    "ak-stage-identification" => {
                        json!({"component": component, "uid_field": "huskarl-test-user"})
                    }
                    "ak-stage-password" => {
                        json!({"component": component, "password": "huskarl-test-password"})
                    }
                    "ak-provider-oauth2-device-code" if user_code.is_some() => {
                        json!({"component": component, "code": user_code.unwrap()})
                    }
                    "ak-provider-oauth2-device-code-finish" if user_code.is_some() => {
                        return Ok(());
                    }
                    "xak-flow-redirect" => {
                        redirect = Some(
                            origin.join(
                                challenge["to"]
                                    .as_str()
                                    .ok_or("Authentik redirect missing target")?,
                            )?,
                        );
                        break;
                    }
                    _ => {
                        return Err(
                            format!("Unexpected Authentik login challenge: {component}").into()
                        );
                    }
                };
                let mut request = browser
                    .post(executor.clone())
                    .header("Accept", "application/json")
                    .header("Referer", page_url.as_str())
                    .json(&answer);
                // Anonymous challenges may not set a CSRF cookie. Echo it once
                // Authentik supplies one, including after the session logs in.
                if let Some(cookie_header) = cookies.cookies(&executor)
                    && let Some(csrf) = cookie_header
                        .to_str()?
                        .split(';')
                        .find_map(|cookie| cookie.trim().strip_prefix("authentik_csrf="))
                {
                    request = request.header("X-authentik-CSRF", csrf);
                }
                challenge = ensure_success(request.send().await?, "answer Authentik challenge")
                    .await?
                    .json()
                    .await?;
            }
            let redirect = redirect.ok_or("Authentik login exceeded challenge limit")?;
            if redirect.origin() != origin.origin()
                && (user_code.is_some()
                    || redirect.as_str().split('?').next() != Some(redirect_uri))
            {
                return Err("Authentik flow redirected to an unexpected origin".into());
            }
            page = ensure_success(
                browser.get(redirect).send().await?,
                "follow Authentik flow redirect",
            )
            .await?;
        }
        Err("Authentik login exceeded flow limit".into())
    }
}
