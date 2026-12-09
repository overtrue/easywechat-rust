//! Official Account application, token providers, OAuth, callbacks and JS-SDK.
//!
//! The generic [`OfficialAccount::client`] covers API endpoints without generated
//! wrappers. Application tokens and OAuth user credentials are kept separate.

mod config;
pub mod js_sdk;
pub mod oauth;
pub(crate) mod token;

pub use crate::kernel::Token as AccessToken;
pub use config::{Config, TokenMode};
pub use token::AccessTokenProvider;

use crate::{
    callback::{CallbackConfig, CallbackFormat, CallbackServer},
    kernel::{ApiClient, ApiError, TokenProvider, Transport},
};
use std::{error::Error, fmt, sync::Arc};
use token::AccountCore;

#[cfg(test)]
const STABLE_TOKEN_URL: &str = "https://api.weixin.qq.com/cgi-bin/stable_token";
#[cfg(test)]
use token::{TokenRequest, TokenResponse};

/// Async Official Account application. Debug output never includes credentials.
pub struct OfficialAccount {
    core: AccountCore,
    ticket: Arc<dyn TokenProvider>,
    direct_ticket: Option<Arc<js_sdk::JsApiTicket>>,
    oauth_component: Option<(String, Arc<dyn TokenProvider>)>,
}

impl fmt::Debug for OfficialAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficialAccount").finish_non_exhaustive()
    }
}

/// Backwards-compatible error type for the initial stable-token API.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenError {
    MissingCredentials,
    ClientInitialization,
    Transport,
    HttpStatus(u16),
    WeChat(i64),
    InvalidResponse,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCredentials => f.write_str("an App ID and App Secret are required"),
            Self::ClientInitialization => f.write_str("could not initialize the HTTP client"),
            Self::Transport => f.write_str("could not reach the WeChat API"),
            Self::HttpStatus(status) => write!(f, "WeChat returned HTTP {status}"),
            Self::WeChat(code) => write!(f, "WeChat returned error code {code}"),
            Self::InvalidResponse => f.write_str("invalid WeChat token response"),
        }
    }
}

impl Error for TokenError {}

impl From<ApiError> for TokenError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::InvalidConfiguration => Self::MissingCredentials,
            ApiError::ClientInitialization => Self::ClientInitialization,
            ApiError::Transport => Self::Transport,
            ApiError::HttpStatus(status) => Self::HttpStatus(status),
            ApiError::WeChat(code) => Self::WeChat(code),
            _ => Self::InvalidResponse,
        }
    }
}

impl OfficialAccount {
    /// Preserve the bootstrap constructor and stable-token methods.
    pub fn new(app_id: impl Into<String>, secret: impl Into<String>) -> Result<Self, TokenError> {
        let config = Config::new(app_id, Some(secret.into()))?.with_token_mode(TokenMode::Stable);
        Self::from_config(config).map_err(Into::into)
    }

    pub fn from_config(config: Config) -> Result<Self, ApiError> {
        Ok(Self::from_core(AccountCore::build(config, None, None)?))
    }

    /// Create an application without inventing or requiring the author's secret.
    /// Direct-token and direct OAuth exchanges remain unavailable without one.
    pub fn from_authorizer(
        app_id: impl Into<String>,
        provider: Arc<dyn TokenProvider>,
    ) -> Result<Self, ApiError> {
        Ok(Self::from_core(AccountCore::build(
            Config::new(app_id, None)?,
            Some(provider),
            None,
        )?))
    }

    fn from_core(core: AccountCore) -> Self {
        let ticket = Arc::new(js_sdk::JsApiTicket::new(core.client.clone()));
        Self {
            core,
            ticket: ticket.clone(),
            direct_ticket: Some(ticket),
            oauth_component: None,
        }
    }

    /// Replace HTTP transport for both API calls and direct credential exchanges.
    /// Configure before use: this starts fresh direct-token and ticket caches.
    pub fn with_transport(self, transport: Arc<dyn Transport>) -> Result<Self, ApiError> {
        let override_ticket = self.direct_ticket.is_none().then_some(self.ticket);
        let mut app = Self::from_core(self.core.with_transport(transport)?);
        app.oauth_component = self.oauth_component;
        if let Some(ticket) = override_ticket {
            app = app.with_ticket_provider(ticket);
        }
        Ok(app)
    }

    /// Replace only the application API token, never the direct/OAuth credentials.
    #[must_use]
    pub fn with_token_provider(self, provider: Arc<dyn TokenProvider>) -> Self {
        let override_ticket = self.direct_ticket.is_none().then_some(self.ticket);
        let mut app = Self::from_core(self.core.with_provider(provider));
        app.oauth_component = self.oauth_component;
        if let Some(ticket) = override_ticket {
            app = app.with_ticket_provider(ticket);
        }
        app
    }

    #[must_use]
    pub fn with_ticket_provider(mut self, provider: Arc<dyn TokenProvider>) -> Self {
        self.ticket = provider;
        self.direct_ticket = None;
        self
    }

    /// Configure delegated web authorization independently of API token overrides.
    pub fn with_oauth_component(
        mut self,
        app_id: impl Into<String>,
        provider: Arc<dyn TokenProvider>,
    ) -> Result<Self, ApiError> {
        let app_id = app_id.into();
        if app_id.trim().is_empty() {
            return Err(ApiError::InvalidConfiguration);
        }
        self.oauth_component = Some((app_id, provider));
        Ok(self)
    }

    /// Set a callback receiver explicitly, including a third-party component ID.
    #[must_use]
    pub fn with_callback_config(
        mut self,
        config: CallbackConfig,
        require_encryption: bool,
    ) -> Self {
        self.core.config = self
            .core
            .config
            .with_callback_config(config)
            .require_encryption(require_encryption);
        self
    }

    pub fn config(&self) -> &Config {
        &self.core.config
    }
    pub fn app_id(&self) -> &str {
        self.core.config.app_id()
    }
    pub fn client(&self) -> &ApiClient {
        &self.core.client
    }
    pub fn token_provider(&self) -> Arc<dyn TokenProvider> {
        self.core.provider.clone()
    }
    pub async fn access_token(&self) -> Result<AccessToken, ApiError> {
        self.core.provider.token().await
    }
    pub async fn refresh_access_token(&self) -> Result<AccessToken, ApiError> {
        self.core.refresh().await
    }

    pub async fn legacy_access_token(&self) -> Result<AccessToken, ApiError> {
        self.core.direct(TokenMode::Legacy)?.token().await
    }

    pub async fn refresh_legacy_access_token(&self) -> Result<AccessToken, ApiError> {
        self.core.direct(TokenMode::Legacy)?.refresh().await
    }

    /// Ask WeChat for a stable token without forcing rotation.
    /// Concurrent requests share the cached token and a single refresh operation.
    pub async fn stable_access_token(&self) -> Result<AccessToken, TokenError> {
        self.core
            .direct(TokenMode::Stable)?
            .token()
            .await
            .map_err(Into::into)
    }

    /// Force WeChat to refresh its stable token. Only call when rotation is intended.
    pub async fn refresh_stable_access_token(&self) -> Result<AccessToken, TokenError> {
        self.core
            .direct(TokenMode::Stable)?
            .force_refresh()
            .await
            .map_err(Into::into)
    }

    /// Framework-neutral callbacks and replies; call `decode` for closure-free use.
    pub fn server(&self) -> Result<CallbackServer, ApiError> {
        self.server_with_format(CallbackFormat::Xml)
    }
    pub fn server_with_format(&self, format: CallbackFormat) -> Result<CallbackServer, ApiError> {
        self.core.config.server(format)
    }

    pub fn oauth(&self) -> Result<oauth::OAuth, ApiError> {
        let oauth = oauth::OAuth::from_client(
            self.app_id().to_owned(),
            self.core.config.secret.clone(),
            self.core.raw.clone(),
        )?;
        match &self.oauth_component {
            Some((id, provider)) => oauth.with_component(id.clone(), provider.clone()),
            None => Ok(oauth),
        }
    }

    pub async fn js_api_ticket(&self) -> Result<AccessToken, ApiError> {
        self.ticket.token().await
    }

    pub async fn refresh_js_api_ticket(&self) -> Result<AccessToken, ApiError> {
        if let Some(ticket) = &self.direct_ticket {
            return ticket.refresh().await;
        }
        let ticket = self.ticket.token().await?;
        self.ticket
            .refresh_after_rejection(ticket.expose_secret())
            .await?
            .ok_or(ApiError::InvalidConfiguration)
    }

    pub async fn js_sdk_config(
        &self,
        url: &str,
        js_api_list: &[&str],
        open_tag_list: &[&str],
        debug: bool,
    ) -> Result<js_sdk::JsSdkConfig, ApiError> {
        let nonce = js_sdk::nonce()?;
        let timestamp = js_sdk::timestamp()?;
        self.js_sdk_config_with_nonce(url, &nonce, timestamp, js_api_list, open_tag_list, debug)
            .await
    }

    /// Deterministic signer for callers supplying their own nonce and clock.
    pub async fn js_sdk_config_with_nonce(
        &self,
        url: &str,
        nonce: &str,
        timestamp: u64,
        js_api_list: &[&str],
        open_tag_list: &[&str],
        debug: bool,
    ) -> Result<js_sdk::JsSdkConfig, ApiError> {
        let ticket = self.js_api_ticket().await?;
        js_sdk::JsSdkConfig::sign(
            self.app_id(),
            ticket.expose_secret(),
            url,
            nonce,
            timestamp,
            js_api_list,
            open_tag_list,
            debug,
        )
    }

    #[cfg(test)]
    fn token_request(&self, force_refresh: bool) -> TokenRequest<'_> {
        TokenRequest {
            grant_type: "client_credential",
            appid: self.app_id(),
            secret: self.core.config.secret.as_deref().unwrap(),
            force_refresh,
        }
    }

    #[cfg(test)]
    fn build_token_request(&self, force_refresh: bool) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .post(STABLE_TOKEN_URL)
            .json(&self.token_request(force_refresh))
    }
}

#[cfg(test)]
pub(crate) mod protocol_tests;

#[cfg(test)]
mod tests {
    use super::{OfficialAccount, TokenError, TokenResponse};
    use std::time::Duration;

    fn parse(json: &str) -> Result<super::AccessToken, TokenError> {
        serde_json::from_str::<TokenResponse>(json)
            .map_err(|_| TokenError::InvalidResponse)?
            .into_token()
    }

    #[test]
    fn stable_request_uses_explicit_rotation() {
        let account = OfficialAccount::new("test-app", "test-secret").unwrap();
        for flag in [false, true] {
            let request = account.build_token_request(flag).build().unwrap();
            assert_eq!(request.method(), reqwest::Method::POST);
            assert_eq!(request.url().as_str(), super::STABLE_TOKEN_URL);
            assert_eq!(
                request.headers()[reqwest::header::CONTENT_TYPE],
                "application/json"
            );
            let body = request.body().and_then(reqwest::Body::as_bytes).unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(body).unwrap(),
                serde_json::json!({
                    "grant_type": "client_credential",
                    "appid": "test-app",
                    "secret": "test-secret",
                    "force_refresh": flag
                })
            );
        }
        assert!(!format!("{account:?}").contains("test-secret"));
    }

    #[test]
    fn parses_and_redacts_the_token() {
        let token = parse(r#"{"access_token":"fixture-token","expires_in":7200}"#).unwrap();
        assert_eq!(token.expose_secret(), "fixture-token");
        assert_eq!(token.expires_in(), Duration::from_secs(7200));
        assert!(!format!("{token:?}").contains("fixture-token"));
    }

    #[test]
    fn reports_wechat_error_codes_without_server_message() {
        let error = parse(r#"{"errcode":40013,"errmsg":"private details"}"#).unwrap_err();
        assert_eq!(error, TokenError::WeChat(40013));
        assert!(!error.to_string().contains("private details"));
    }

    #[test]
    fn rejects_incomplete_or_malformed_success_payloads() {
        for input in [
            r#"{"errcode":0}"#,
            r#"{"access_token":" ","expires_in":1}"#,
            r#"{"access_token":"token","expires_in":0}"#,
            r#"{"access_token":"token","expires_in":"7200"}"#,
            "not json",
        ] {
            assert_eq!(parse(input).unwrap_err(), TokenError::InvalidResponse);
        }
    }

    #[test]
    fn rejects_missing_credentials() {
        assert_eq!(
            OfficialAccount::new("test-app", " ").unwrap_err(),
            TokenError::MissingCredentials
        );
    }
}
