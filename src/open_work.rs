//! WeCom service-provider and third-party suite integration.
//!
//! Use [`OpenWork::provider_client`] for provider APIs, [`OpenWork::suite_client`]
//! for suite APIs, and [`AuthorizedCorp::client`] for requests on behalf of an
//! authorized corporation. Reuse these application instances to keep their
//! process-local caches. Supply a [`SuiteTicketStore`] to retain tickets across restarts.
//!
//! ```no_run
//! use wekit::open_work::{OpenWork, OpenWorkConfig, OAuthScope};
//! # async fn example(returned_auth_code: &str) -> Result<(), Box<dyn std::error::Error>> {
//! let app = OpenWork::new(OpenWorkConfig::new(
//!     "provider-corp-id", "provider-secret", "suite-id", "suite-secret",
//! ))?;
//! // First configure app.server(token, aes_key) and accept a verified suite_ticket push.
//! let code = app.pre_auth_code().await?;
//! let install = app.authorization_url(
//!     code.expose_secret(), "https://example.com/install-return", "storedRandomState",
//! )?;
//! // After checking state, pass the returned auth_code (64–512 bytes) and
//! // securely persist the authorized CorpID and permanent code.
//! let authorization = app.exchange_authorization_v2(returned_auth_code).await?;
//! let corp = authorization.authorized_corp(&app)?;
//! let agents: serde_json::Value = corp.client().get("cgi-bin/agent/list", &[]).await?;
//! let login = app.oauth()?.with_current_identity_endpoint().authorization_url(
//!     "https://example.com/login-return", OAuthScope::Base, "anotherStoredRandomState",
//! )?;
//! # let _ = (install, agents, login);
//! # Ok(())
//! # }
//! ```

mod authorization;
mod credentials;
mod js_sdk;
mod oauth;
mod server;

pub use authorization::{Authorization, AuthorizationType, PreAuthCode};
pub use credentials::{
    AuthorizerAccessToken, ProviderAccessToken, SuiteAccessToken, SuiteTicket, SuiteTicketStore,
};
pub use js_sdk::{ticket_signature, AgentConfig, JsApiTicket, JsConfig};
pub use oauth::{OAuth, OAuthScope, OAuthUser};
pub use server::{ContactChange, OpenWorkCallbackError, OpenWorkEvent, OpenWorkServer};

use std::{fmt, sync::Arc};

use crate::{
    callback::CallbackConfig,
    kernel::{ApiClient, ApiError, TokenProvider, Transport},
};

const BASE_URL: &str = "https://qyapi.weixin.qq.com/";

/// Credentials and optional adapters used to construct an OpenWork application.
/// Debug output never includes credentials or adapter internals.
pub struct OpenWorkConfig {
    corp_id: String,
    provider_secret: String,
    suite_id: String,
    suite_secret: String,
    transport: Option<Arc<dyn Transport>>,
    tickets: Arc<dyn SuiteTicketStore>,
}

impl fmt::Debug for OpenWorkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenWorkConfig").finish_non_exhaustive()
    }
}

impl OpenWorkConfig {
    pub fn new(
        corp_id: impl Into<String>,
        provider_secret: impl Into<String>,
        suite_id: impl Into<String>,
        suite_secret: impl Into<String>,
    ) -> Self {
        Self {
            corp_id: corp_id.into(),
            provider_secret: provider_secret.into(),
            suite_id: suite_id.into(),
            suite_secret: suite_secret.into(),
            transport: None,
            tickets: Arc::new(SuiteTicket::default()),
        }
    }

    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// The store must be scoped to this suite, including in a distributed deployment.
    #[must_use]
    pub fn with_suite_tickets(mut self, tickets: Arc<dyn SuiteTicketStore>) -> Self {
        self.tickets = tickets;
        self
    }
}

/// Long-lived application factory with independent provider and suite token sources.
/// Clones share existing providers and stores; an override affects only its clone.
#[derive(Clone)]
pub struct OpenWork {
    corp_id: String,
    suite_id: String,
    provider: Arc<dyn TokenProvider>,
    suite: Arc<dyn TokenProvider>,
    tickets: Arc<dyn SuiteTicketStore>,
    transport: Option<Arc<dyn Transport>>,
}

impl fmt::Debug for OpenWork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenWork").finish_non_exhaustive()
    }
}

impl OpenWork {
    pub fn new(config: OpenWorkConfig) -> Result<Self, ApiError> {
        let provider = ProviderAccessToken::with_client(
            config.corp_id.clone(),
            config.provider_secret,
            api_client(config.transport.as_ref())?,
        )?;
        let suite = SuiteAccessToken::with_client(
            config.suite_id.clone(),
            config.suite_secret,
            config.tickets.clone(),
            api_client(config.transport.as_ref())?,
        )?;
        Ok(Self {
            corp_id: config.corp_id,
            suite_id: config.suite_id,
            provider: Arc::new(provider),
            suite: Arc::new(suite),
            tickets: config.tickets,
            transport: config.transport,
        })
    }

    pub fn corp_id(&self) -> &str {
        &self.corp_id
    }
    pub fn suite_id(&self) -> &str {
        &self.suite_id
    }
    pub fn suite_tickets(&self) -> &Arc<dyn SuiteTicketStore> {
        &self.tickets
    }
    pub fn provider_access_token(&self) -> Arc<dyn TokenProvider> {
        self.provider.clone()
    }
    pub fn suite_access_token(&self) -> Arc<dyn TokenProvider> {
        self.suite.clone()
    }

    /// Override only the provider source, leaving suite/OAuth credentials independent.
    #[must_use]
    pub fn with_provider_token(mut self, provider: Arc<dyn TokenProvider>) -> Self {
        self.provider = provider;
        self
    }

    /// Use another token source for this same SuiteID. Use a separate app
    /// configuration for a different suite identity.
    #[must_use]
    pub fn with_suite_token(mut self, provider: Arc<dyn TokenProvider>) -> Self {
        self.suite = provider;
        self
    }

    /// Generic provider API, authenticated with `provider_access_token`.
    pub fn provider_client(&self) -> Result<ApiClient, ApiError> {
        Ok(api_client(self.transport.as_ref())?
            .with_token("provider_access_token", self.provider.clone()))
    }

    /// Generic suite API, authenticated with `suite_access_token`.
    pub fn suite_client(&self) -> Result<ApiClient, ApiError> {
        Ok(api_client(self.transport.as_ref())?
            .with_token("suite_access_token", self.suite.clone()))
    }

    /// Exchange a permanent authorization code on demand for this corporation.
    pub fn authorizer_access_token(
        &self,
        corp_id: impl Into<String>,
        permanent_code: impl Into<String>,
    ) -> Result<AuthorizerAccessToken, ApiError> {
        AuthorizerAccessToken::with_client(
            corp_id.into(),
            permanent_code.into(),
            self.suite_client()?,
        )
    }

    pub fn authorized_corp(
        &self,
        corp_id: impl Into<String>,
        permanent_code: impl Into<String>,
    ) -> Result<AuthorizedCorp, ApiError> {
        let corp_id = corp_id.into();
        let provider = Arc::new(self.authorizer_access_token(corp_id.clone(), permanent_code)?);
        AuthorizedCorp::with_client(corp_id, provider, api_client(self.transport.as_ref())?)
    }

    /// Suite-ID-based third-party application OAuth.
    pub fn oauth(&self) -> Result<OAuth, ApiError> {
        OAuth::suite(self.suite_id.clone(), self.suite_client()?)
    }

    /// Corp-ID-based OAuth for legacy suite applications; still uses the suite token.
    pub fn corp_oauth(&self, corp_id: impl Into<String>) -> Result<OAuth, ApiError> {
        OAuth::corp(corp_id.into(), self.suite_client()?)
    }

    pub fn server(
        &self,
        token: &str,
        aes_key: &str,
    ) -> Result<OpenWorkServer, OpenWorkCallbackError> {
        OpenWorkServer::new(
            &self.corp_id,
            &self.suite_id,
            token,
            aes_key,
            self.tickets.clone(),
        )
    }

    /// Build the suite callback server with independent encrypted credentials
    /// for the provider challenge and suite POSTs. Uses this app's ticket store.
    pub fn server_with_callback_configs(
        &self,
        provider_challenge: CallbackConfig,
        suite_events: CallbackConfig,
    ) -> Result<OpenWorkServer, OpenWorkCallbackError> {
        OpenWorkServer::from_callback_configs(
            &self.corp_id,
            &self.suite_id,
            provider_challenge,
            suite_events,
            self.tickets.clone(),
        )
    }
}

/// An authorized corporation. Retain this value to reuse its access-token and JS-ticket caches.
#[derive(Clone)]
pub struct AuthorizedCorp {
    corp_id: String,
    provider: Arc<dyn TokenProvider>,
    client: Arc<ApiClient>,
    js_sdk: Arc<JsApiTicket>,
}

impl fmt::Debug for AuthorizedCorp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedCorp").finish_non_exhaustive()
    }
}

impl AuthorizedCorp {
    /// Explicit token-provider mode, including `FixedToken`; never treats a token as a permanent code.
    pub fn from_token_provider(
        corp_id: impl Into<String>,
        provider: Arc<dyn TokenProvider>,
    ) -> Result<Self, ApiError> {
        Self::with_client(corp_id.into(), provider, api_client(None)?)
    }

    pub fn from_token_provider_with_transport(
        corp_id: impl Into<String>,
        provider: Arc<dyn TokenProvider>,
        transport: Arc<dyn Transport>,
    ) -> Result<Self, ApiError> {
        Self::with_client(corp_id.into(), provider, api_client(Some(&transport))?)
    }

    fn with_client(
        corp_id: String,
        provider: Arc<dyn TokenProvider>,
        client: ApiClient,
    ) -> Result<Self, ApiError> {
        require_config(&[&corp_id])?;
        let client = Arc::new(client.with_token("access_token", provider.clone()));
        Ok(Self {
            js_sdk: Arc::new(JsApiTicket::new(corp_id.clone(), client.clone())),
            corp_id,
            provider,
            client,
        })
    }

    pub fn corp_id(&self) -> &str {
        &self.corp_id
    }
    pub fn client(&self) -> &ApiClient {
        &self.client
    }
    pub fn access_token(&self) -> Arc<dyn TokenProvider> {
        self.provider.clone()
    }
    pub fn js_sdk(&self) -> &JsApiTicket {
        &self.js_sdk
    }
}

fn api_client(transport: Option<&Arc<dyn Transport>>) -> Result<ApiClient, ApiError> {
    let client = ApiClient::new(BASE_URL)?;
    Ok(match transport {
        Some(transport) => client.with_transport(transport.clone()),
        None => client,
    })
}

fn require_config(values: &[&str]) -> Result<(), ApiError> {
    if values.iter().any(|value| value.trim().is_empty()) {
        Err(ApiError::InvalidConfiguration)
    } else {
        Ok(())
    }
}

fn require_input(values: &[&str]) -> Result<(), ApiError> {
    if values.iter().any(|value| value.trim().is_empty()) {
        Err(ApiError::InvalidRequest)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
