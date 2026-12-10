//! Account configuration shared by Official Accounts and MiniApps.

use std::fmt;

use crate::{
    callback::{CallbackConfig, CallbackError, CallbackFormat, CallbackServer},
    kernel::{ApiError, RetryOptions},
};

use super::token::API_BASE;

/// The two distinct application access-token protocols.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TokenMode {
    #[default]
    Legacy,
    Stable,
}

/// Credentials, retry and callback settings. Debug output deliberately contains no values.
#[derive(Clone)]
pub struct Config {
    pub(crate) app_id: String,
    pub(crate) secret: Option<String>,
    pub(crate) token_mode: TokenMode,
    pub(crate) api_base: String,
    pub(crate) retry: Option<RetryOptions>,
    callback: Option<CallbackConfig>,
    require_encryption: bool,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config").finish_non_exhaustive()
    }
}

impl Config {
    /// Construct a configuration with legacy tokens, matching EasyWeChat 6.x.
    /// A secret can be omitted for callbacks or authorizer-token applications.
    pub fn new(app_id: impl Into<String>, secret: Option<String>) -> Result<Self, ApiError> {
        let app_id = app_id.into();
        if app_id.trim().is_empty() || secret.as_ref().is_some_and(|s| s.trim().is_empty()) {
            return Err(ApiError::InvalidConfiguration);
        }
        Ok(Self {
            app_id,
            secret,
            token_mode: TokenMode::Legacy,
            api_base: API_BASE.into(),
            retry: None,
            callback: None,
            require_encryption: false,
        })
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// Explicit access to the configured application credential.
    pub fn expose_secret(&self) -> Option<&str> {
        self.secret.as_deref()
    }

    pub fn token_mode(&self) -> TokenMode {
        self.token_mode
    }

    #[must_use]
    pub fn with_token_mode(mut self, mode: TokenMode) -> Self {
        self.token_mode = mode;
        self
    }

    /// Use a trusted API base URL for business requests and credential exchanges.
    /// The default is `https://api.weixin.qq.com/`. Application construction
    /// validates the HTTPS URL; a path prefix scopes all requests beneath it.
    /// Browser-facing OAuth URLs still use WeChat's authorization host.
    #[must_use]
    pub fn with_api_base(mut self, base: impl Into<String>) -> Self {
        self.api_base = base.into();
        self
    }

    /// Configure transient retries for the Official Account or MiniApp API
    /// client. Credential and login-code exchanges use separate clients.
    #[must_use]
    pub fn with_retry(mut self, options: RetryOptions) -> Self {
        self.retry = Some(options);
        self
    }

    /// Validate callback credentials immediately. XML is the default wire format.
    pub fn with_callback(
        mut self,
        token: &str,
        aes_key: Option<&str>,
    ) -> Result<Self, CallbackError> {
        self.callback = Some(CallbackConfig::new(token, aes_key, &self.app_id)?);
        Ok(self)
    }

    /// Supply an already validated callback configuration. This also supports
    /// delegated applications whose callback receiver is the component App ID.
    #[must_use]
    pub fn with_callback_config(mut self, config: CallbackConfig) -> Self {
        self.callback = Some(config);
        self
    }

    #[must_use]
    pub fn require_encryption(mut self, required: bool) -> Self {
        self.require_encryption = required;
        self
    }

    pub(crate) fn server(&self, format: CallbackFormat) -> Result<CallbackServer, ApiError> {
        let config = self
            .callback
            .clone()
            .ok_or(ApiError::InvalidConfiguration)?;
        let server = CallbackServer::new(config, format);
        Ok(if self.require_encryption {
            server.encrypted_only()
        } else {
            server
        })
    }
}
