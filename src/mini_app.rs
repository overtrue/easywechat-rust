//! MiniApp application tokens, callbacks, login sessions and phone-number access.

pub mod decrypt;

pub use crate::official_account::{AccessTokenProvider, Config, TokenMode};
pub use decrypt::{DecryptError, Decryptor};

use std::{fmt, sync::Arc};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    callback::{CallbackConfig, CallbackFormat, CallbackServer},
    kernel::{ApiClient, ApiError, Token, TokenProvider, Transport},
    official_account::token::AccountCore,
};

/// An independent MiniApp application. Debug never prints credentials.
pub struct MiniApp {
    core: AccountCore,
    session_component: Option<(String, Arc<dyn TokenProvider>)>,
}

impl fmt::Debug for MiniApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MiniApp").finish_non_exhaustive()
    }
}

/// `jscode2session` result. The session key is a secret, not an API access token.
pub struct Session {
    app_id: String,
    open_id: String,
    session_key: String,
    union_id: Option<String>,
    raw: Value,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

impl Session {
    pub fn open_id(&self) -> &str {
        &self.open_id
    }
    pub fn expose_session_key(&self) -> &str {
        &self.session_key
    }
    pub fn union_id(&self) -> Option<&str> {
        self.union_id.as_deref()
    }
    /// Explicit access to the protocol response, including the session credential.
    pub fn raw(&self) -> &Value {
        &self.raw
    }

    pub fn decrypt(&self, iv: &str, ciphertext: &str) -> Result<Value, DecryptError> {
        Decryptor::decrypt_for_app(&self.app_id, &self.session_key, iv, ciphertext)
    }

    pub fn verify_signature(&self, raw_data: &str, signature: &str) -> Result<(), DecryptError> {
        Decryptor::verify_signature(&self.session_key, raw_data, signature)
    }
}

impl MiniApp {
    /// Legacy application tokens are the upstream 6.x default.
    pub fn new(app_id: impl Into<String>, secret: impl Into<String>) -> Result<Self, ApiError> {
        Self::from_config(Config::new(app_id, Some(secret.into()))?)
    }

    pub fn from_config(config: Config) -> Result<Self, ApiError> {
        Ok(Self::from_core(
            AccountCore::build(config, None, None)?,
            None,
        ))
    }

    pub fn from_authorizer(
        app_id: impl Into<String>,
        provider: Arc<dyn TokenProvider>,
    ) -> Result<Self, ApiError> {
        Ok(Self::from_core(
            AccountCore::build(Config::new(app_id, None)?, Some(provider), None)?,
            None,
        ))
    }

    fn from_core(
        mut core: AccountCore,
        session_component: Option<(String, Arc<dyn TokenProvider>)>,
    ) -> Self {
        core.client = core.client.reject_error_field();
        Self {
            core,
            session_component,
        }
    }

    /// Configure before use; replacing transport starts fresh direct-token caches.
    pub fn with_transport(self, transport: Arc<dyn Transport>) -> Result<Self, ApiError> {
        Ok(Self::from_core(
            self.core.with_transport(transport)?,
            self.session_component,
        ))
    }

    /// Override only API access tokens. Direct login credentials are unchanged.
    #[must_use]
    pub fn with_token_provider(self, provider: Arc<dyn TokenProvider>) -> Self {
        Self {
            core: self.core.with_provider(provider),
            session_component: self.session_component,
        }
    }

    /// Use a third-party component for login code exchanges. Its token is separate from the MiniApp API token.
    pub fn with_session_component(
        mut self,
        app_id: impl Into<String>,
        provider: Arc<dyn TokenProvider>,
    ) -> Result<Self, ApiError> {
        let app_id = app_id.into();
        if app_id.trim().is_empty() {
            return Err(ApiError::InvalidConfiguration);
        }
        self.session_component = Some((app_id, provider));
        Ok(self)
    }

    /// Set an explicit receiver (a component ID for delegated applications).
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
    /// The MiniApp business client. Checked responses reject non-null top-level
    /// `error` fields as well as nonzero WeChat `errcode` values.
    pub fn client(&self) -> &ApiClient {
        &self.core.client
    }
    pub fn token_provider(&self) -> Arc<dyn TokenProvider> {
        self.core.provider.clone()
    }
    pub async fn access_token(&self) -> Result<Token, ApiError> {
        self.core.provider.token().await
    }
    pub async fn refresh_access_token(&self) -> Result<Token, ApiError> {
        self.core.refresh().await
    }

    pub async fn stable_access_token(&self) -> Result<Token, ApiError> {
        self.core.direct(TokenMode::Stable)?.token().await
    }

    pub async fn refresh_stable_access_token(&self) -> Result<Token, ApiError> {
        self.core.direct(TokenMode::Stable)?.force_refresh().await
    }

    pub async fn legacy_access_token(&self) -> Result<Token, ApiError> {
        self.core.direct(TokenMode::Legacy)?.token().await
    }

    pub async fn refresh_legacy_access_token(&self) -> Result<Token, ApiError> {
        self.core.direct(TokenMode::Legacy)?.refresh().await
    }

    pub fn server(&self) -> Result<CallbackServer, ApiError> {
        self.server_with_format(CallbackFormat::Xml)
    }
    pub fn server_with_format(&self, format: CallbackFormat) -> Result<CallbackServer, ApiError> {
        self.core.config.server(format)
    }

    /// Exchange a `wx.login` code using the App Secret or the configured Open Platform component.
    pub async fn code_to_session(&self, code: &str) -> Result<Session, ApiError> {
        if code.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        let raw: Value = if let Some((app_id, component)) = &self.session_component {
            self.core
                .raw
                .as_ref()
                .clone()
                .with_token("component_access_token", component.clone())
                .get(
                    "/sns/component/jscode2session",
                    &[
                        ("appid", self.app_id()),
                        ("component_appid", app_id),
                        ("js_code", code),
                        ("grant_type", "authorization_code"),
                    ],
                )
                .await?
        } else {
            let secret = self
                .core
                .config
                .secret
                .as_deref()
                .ok_or(ApiError::InvalidConfiguration)?;
            self.core
                .raw
                .get(
                    "/sns/jscode2session",
                    &[
                        ("appid", self.app_id()),
                        ("secret", secret),
                        ("js_code", code),
                        ("grant_type", "authorization_code"),
                    ],
                )
                .await?
        };
        #[derive(Deserialize)]
        struct Response {
            openid: String,
            session_key: String,
            unionid: Option<String>,
        }
        let response: Response =
            serde_json::from_value(raw.clone()).map_err(|_| ApiError::InvalidResponse)?;
        if response.openid.trim().is_empty()
            || STANDARD
                .decode(&response.session_key)
                .map_err(|_| ApiError::InvalidResponse)?
                .len()
                != 16
        {
            return Err(ApiError::InvalidResponse);
        }
        Ok(Session {
            app_id: self.app_id().to_owned(),
            open_id: response.openid,
            session_key: response.session_key,
            union_id: response.unionid,
            raw,
        })
    }

    /// AES-128-CBC + PKCS#7, requiring the payload watermark to match this app.
    pub fn decrypt_session(
        &self,
        session_key: &str,
        iv: &str,
        ciphertext: &str,
    ) -> Result<Value, DecryptError> {
        Decryptor::decrypt_for_app(self.app_id(), session_key, iv, ciphertext)
    }

    /// Exchange the one-use phone code using the selected application token source.
    /// Returns the complete response including `phone_info`, as upstream does.
    pub async fn get_phone_number(&self, code: &str) -> Result<Value, ApiError> {
        if code.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        let response: Value = self
            .client()
            .post(
                "/wxa/business/getuserphonenumber",
                &serde_json::json!({ "code": code }),
            )
            .await?;
        if !response
            .get("phone_info")
            .and_then(Value::as_object)
            .is_some_and(|info| !info.is_empty())
        {
            return Err(ApiError::InvalidResponse);
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
