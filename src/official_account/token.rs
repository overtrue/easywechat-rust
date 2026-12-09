//! Cached application tokens (not OAuth user tokens).

use std::{fmt, sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};

use super::{Config, TokenMode};
use crate::kernel::{ApiClient, ApiError, Token, TokenCache, TokenProvider, Transport};

pub(crate) const API_BASE: &str = "https://api.weixin.qq.com/";

/// A cached, single-flight, refreshable direct application-token source.
pub struct AccessTokenProvider {
    app_id: String,
    secret: String,
    mode: TokenMode,
    http: ApiClient,
    cache: TokenCache,
}

impl fmt::Debug for AccessTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenProvider")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
pub(super) struct TokenRequest<'a> {
    pub grant_type: &'static str,
    pub appid: &'a str,
    pub secret: &'a str,
    pub force_refresh: bool,
}

#[derive(Deserialize)]
pub(super) struct TokenResponse {
    errcode: Option<i64>,
    access_token: Option<String>,
    expires_in: Option<u64>,
}

impl TokenResponse {
    #[cfg(test)]
    pub(super) fn into_token(self) -> Result<Token, super::TokenError> {
        self.into_kernel_token().map_err(Into::into)
    }

    fn into_kernel_token(self) -> Result<Token, ApiError> {
        if let Some(code) = self.errcode.filter(|code| *code != 0) {
            return Err(ApiError::WeChat(code));
        }
        match (self.access_token, self.expires_in) {
            (Some(value), Some(seconds)) if !value.trim().is_empty() && seconds > 0 => {
                Token::new(value, Duration::from_secs(seconds))
            }
            _ => Err(ApiError::InvalidResponse),
        }
    }
}

impl AccessTokenProvider {
    pub fn new(
        app_id: impl Into<String>,
        secret: impl Into<String>,
        mode: TokenMode,
    ) -> Result<Self, ApiError> {
        Self::from_client(
            app_id.into(),
            secret.into(),
            mode,
            ApiClient::new(API_BASE)?,
        )
    }

    fn from_client(
        app_id: String,
        secret: String,
        mode: TokenMode,
        http: ApiClient,
    ) -> Result<Self, ApiError> {
        if app_id.trim().is_empty() || secret.trim().is_empty() {
            return Err(ApiError::InvalidConfiguration);
        }
        Ok(Self {
            app_id,
            secret,
            mode,
            http,
            cache: TokenCache::default(),
        })
    }

    /// Install a transport before using the provider. Existing cache is retained.
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.http = self.http.with_transport(transport);
        self
    }

    /// Refresh the local cache. Stable tokens are fetched without invalidating
    /// still-valid tokens held by other applications/processes.
    pub async fn refresh(&self) -> Result<Token, ApiError> {
        self.cache.refresh(|| self.fetch(false)).await
    }

    /// Explicitly rotate a stable token at WeChat (legacy mode simply refetches).
    pub async fn force_refresh(&self) -> Result<Token, ApiError> {
        self.cache.refresh(|| self.fetch(true)).await
    }

    async fn fetch(&self, force_refresh: bool) -> Result<Token, ApiError> {
        let response: TokenResponse = match self.mode {
            TokenMode::Stable => {
                self.http
                    .post(
                        "/cgi-bin/stable_token",
                        &TokenRequest {
                            grant_type: "client_credential",
                            appid: &self.app_id,
                            secret: &self.secret,
                            force_refresh,
                        },
                    )
                    .await?
            }
            TokenMode::Legacy => {
                self.http
                    .get(
                        "/cgi-bin/token",
                        &[
                            ("grant_type", "client_credential"),
                            ("appid", &self.app_id),
                            ("secret", &self.secret),
                        ],
                    )
                    .await?
            }
        };
        response.into_kernel_token()
    }
}

#[async_trait::async_trait]
impl TokenProvider for AccessTokenProvider {
    async fn token(&self) -> Result<Token, ApiError> {
        self.cache.get(|| self.fetch(false)).await
    }

    async fn refresh_after_rejection(&self, rejected: &str) -> Result<Option<Token>, ApiError> {
        self.cache
            .replace_rejected(rejected, || self.fetch(false))
            .await
            .map(Some)
    }
}

/// Shared implementation detail; each application instance owns its own caches.
pub(crate) struct AccountCore {
    pub config: Config,
    pub raw: Arc<ApiClient>,
    pub client: ApiClient,
    pub provider: Arc<dyn TokenProvider>,
    stable: Option<Arc<AccessTokenProvider>>,
    legacy: Option<Arc<AccessTokenProvider>>,
    override_provider: Option<Arc<dyn TokenProvider>>,
}

struct MissingCredentials;

#[async_trait::async_trait]
impl TokenProvider for MissingCredentials {
    async fn token(&self) -> Result<Token, ApiError> {
        Err(ApiError::InvalidConfiguration)
    }
}

impl AccountCore {
    pub fn build(
        config: Config,
        override_provider: Option<Arc<dyn TokenProvider>>,
        transport: Option<Arc<dyn Transport>>,
    ) -> Result<Self, ApiError> {
        let make_client = || {
            let client = ApiClient::new(API_BASE)?;
            Ok::<_, ApiError>(match &transport {
                Some(t) => client.with_transport(t.clone()),
                None => client,
            })
        };
        let raw = Arc::new(make_client()?);
        let direct = |mode| {
            config
                .secret
                .as_ref()
                .map(|secret| {
                    AccessTokenProvider::from_client(
                        config.app_id.clone(),
                        secret.clone(),
                        mode,
                        raw.as_ref().clone(),
                    )
                    .map(Arc::new)
                })
                .transpose()
        };
        let stable = direct(TokenMode::Stable)?;
        let legacy = direct(TokenMode::Legacy)?;
        let provider: Arc<dyn TokenProvider> = override_provider.clone().unwrap_or_else(|| {
            let direct = match config.token_mode {
                TokenMode::Stable => stable.clone(),
                TokenMode::Legacy => legacy.clone(),
            };
            direct.map_or_else(
                || Arc::new(MissingCredentials) as Arc<dyn TokenProvider>,
                |p| p,
            )
        });
        let mut client = raw
            .as_ref()
            .clone()
            .with_token("access_token", provider.clone());
        if let Some(options) = &config.retry {
            client = client.retry(options.clone())?;
        }
        Ok(Self {
            config,
            raw,
            client,
            provider,
            stable,
            legacy,
            override_provider,
        })
    }

    pub fn with_transport(self, transport: Arc<dyn Transport>) -> Result<Self, ApiError> {
        Self::build(self.config, self.override_provider, Some(transport))
    }

    pub fn with_provider(mut self, provider: Arc<dyn TokenProvider>) -> Self {
        self.client = self.client.with_token("access_token", provider.clone());
        self.provider = provider.clone();
        self.override_provider = Some(provider);
        self
    }

    pub fn direct(&self, mode: TokenMode) -> Result<&AccessTokenProvider, ApiError> {
        match mode {
            TokenMode::Stable => self.stable.as_deref(),
            TokenMode::Legacy => self.legacy.as_deref(),
        }
        .ok_or(ApiError::InvalidConfiguration)
    }

    pub async fn refresh(&self) -> Result<Token, ApiError> {
        if self.override_provider.is_none() {
            return self.direct(self.config.token_mode)?.refresh().await;
        }
        let token = self.provider.token().await?;
        self.provider
            .refresh_after_rejection(token.expose_secret())
            .await?
            .ok_or(ApiError::InvalidConfiguration)
    }
}
