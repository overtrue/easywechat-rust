use std::{
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use serde_json::{json, Value};

use super::{api_client, require_config, require_input};
use crate::kernel::{ApiClient, ApiError, Token, TokenCache, TokenProvider, Transport};

/// Storage for pushed suite tickets. Implementations must isolate suites and respect expiry.
/// `get` returns only an unexpired ticket; `set` receives the lifetime from the SDK.
pub trait SuiteTicketStore: Send + Sync {
    fn get(&self) -> Result<Token, ApiError>;
    fn set(&self, ticket: &str, lifetime: Duration) -> Result<(), ApiError>;
}

/// Shared in-process suite ticket, valid for 30 minutes after a push.
/// Uses WeCom's documented lifetime rather than PHP 6.20.0's longer cache TTL.
#[derive(Clone, Default)]
pub struct SuiteTicket {
    inner: Arc<Mutex<Option<(String, Instant)>>>,
}

impl fmt::Debug for SuiteTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuiteTicket").finish_non_exhaustive()
    }
}

impl SuiteTicket {
    pub fn set_ticket(&self, ticket: &str) -> Result<(), ApiError> {
        self.set(ticket, Duration::from_secs(1800))
    }
}

impl SuiteTicketStore for SuiteTicket {
    fn get(&self) -> Result<Token, ApiError> {
        let entry = self
            .inner
            .lock()
            .map_err(|_| ApiError::InvalidConfiguration)?;
        let (value, deadline) = entry.as_ref().ok_or(ApiError::MissingTicket)?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or(ApiError::MissingTicket)?;
        Token::new(value.clone(), remaining)
    }

    fn set(&self, ticket: &str, lifetime: Duration) -> Result<(), ApiError> {
        require_input(&[ticket])?;
        if lifetime.is_zero() {
            return Err(ApiError::InvalidRequest);
        }
        let deadline = Instant::now()
            .checked_add(lifetime)
            .ok_or(ApiError::InvalidRequest)?;
        *self
            .inner
            .lock()
            .map_err(|_| ApiError::InvalidConfiguration)? = Some((ticket.to_owned(), deadline));
        Ok(())
    }
}

/// Cached provider credential, issued using the provider CorpID and provider secret.
pub struct ProviderAccessToken {
    corp_id: String,
    secret: String,
    client: ApiClient,
    cache: TokenCache,
}

impl fmt::Debug for ProviderAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderAccessToken")
            .finish_non_exhaustive()
    }
}

impl ProviderAccessToken {
    pub fn new(corp_id: impl Into<String>, secret: impl Into<String>) -> Result<Self, ApiError> {
        Self::with_client(corp_id.into(), secret.into(), api_client(None)?)
    }

    pub(super) fn with_client(
        corp_id: String,
        secret: String,
        client: ApiClient,
    ) -> Result<Self, ApiError> {
        require_config(&[&corp_id, &secret])?;
        Ok(Self {
            corp_id,
            secret,
            client,
            cache: TokenCache::default(),
        })
    }

    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.client = self.client.with_transport(transport);
        self
    }

    async fn fetch(&self) -> Result<Token, ApiError> {
        let response: Value = self
            .client
            .post(
                "cgi-bin/service/get_provider_token",
                &json!({
                    "corpid": self.corp_id, "provider_secret": self.secret,
                }),
            )
            .await?;
        response_token(response, "provider_access_token")
    }

    pub async fn refresh(&self) -> Result<Token, ApiError> {
        self.cache.refresh(|| self.fetch()).await
    }
}

#[async_trait]
impl TokenProvider for ProviderAccessToken {
    async fn token(&self) -> Result<Token, ApiError> {
        self.cache.get(|| self.fetch()).await
    }

    async fn refresh_after_rejection(&self, rejected: &str) -> Result<Option<Token>, ApiError> {
        self.cache
            .replace_rejected(rejected, || self.fetch())
            .await
            .map(Some)
    }
}

/// Cached suite token. A verified callback must supply a suite ticket before first use.
pub struct SuiteAccessToken {
    suite_id: String,
    secret: String,
    tickets: Arc<dyn SuiteTicketStore>,
    client: ApiClient,
    cache: TokenCache,
}

impl fmt::Debug for SuiteAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuiteAccessToken").finish_non_exhaustive()
    }
}

impl SuiteAccessToken {
    pub fn new(
        suite_id: impl Into<String>,
        secret: impl Into<String>,
        tickets: Arc<dyn SuiteTicketStore>,
    ) -> Result<Self, ApiError> {
        Self::with_client(suite_id.into(), secret.into(), tickets, api_client(None)?)
    }

    pub(super) fn with_client(
        suite_id: String,
        secret: String,
        tickets: Arc<dyn SuiteTicketStore>,
        client: ApiClient,
    ) -> Result<Self, ApiError> {
        require_config(&[&suite_id, &secret])?;
        Ok(Self {
            suite_id,
            secret,
            tickets,
            client,
            cache: TokenCache::default(),
        })
    }

    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.client = self.client.with_transport(transport);
        self
    }

    async fn fetch(&self) -> Result<Token, ApiError> {
        let ticket = self.tickets.get()?;
        let response: Value = self.client.post("cgi-bin/service/get_suite_token", &json!({
            "suite_id": self.suite_id, "suite_secret": self.secret, "suite_ticket": ticket.expose_secret(),
        })).await?;
        response_token(response, "suite_access_token")
    }

    pub async fn refresh(&self) -> Result<Token, ApiError> {
        self.cache.refresh(|| self.fetch()).await
    }
}

#[async_trait]
impl TokenProvider for SuiteAccessToken {
    async fn token(&self) -> Result<Token, ApiError> {
        self.cache.get(|| self.fetch()).await
    }

    async fn refresh_after_rejection(&self, rejected: &str) -> Result<Option<Token>, ApiError> {
        self.cache
            .replace_rejected(rejected, || self.fetch())
            .await
            .map(Some)
    }
}

/// Authorized corporation token obtained with a permanent authorization code.
/// For existing access tokens, use `AuthorizedCorp::from_token_provider` and `FixedToken` instead.
pub struct AuthorizerAccessToken {
    corp_id: String,
    permanent_code: String,
    suite_client: ApiClient,
    cache: TokenCache,
}

impl fmt::Debug for AuthorizerAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizerAccessToken")
            .finish_non_exhaustive()
    }
}

impl AuthorizerAccessToken {
    pub fn new(
        corp_id: impl Into<String>,
        permanent_code: impl Into<String>,
        suite: Arc<dyn TokenProvider>,
    ) -> Result<Self, ApiError> {
        Self::with_client(
            corp_id.into(),
            permanent_code.into(),
            api_client(None)?.with_token("suite_access_token", suite),
        )
    }

    pub(super) fn with_client(
        corp_id: String,
        permanent_code: String,
        suite_client: ApiClient,
    ) -> Result<Self, ApiError> {
        require_config(&[&corp_id, &permanent_code])?;
        Ok(Self {
            corp_id,
            permanent_code,
            suite_client,
            cache: TokenCache::default(),
        })
    }

    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.suite_client = self.suite_client.with_transport(transport);
        self
    }

    pub fn corp_id(&self) -> &str {
        &self.corp_id
    }

    async fn fetch(&self) -> Result<Token, ApiError> {
        let response: Value = self
            .suite_client
            .post(
                "cgi-bin/service/get_corp_token",
                &json!({
                    "auth_corpid": self.corp_id, "permanent_code": self.permanent_code,
                }),
            )
            .await?;
        response_token(response, "access_token")
    }

    pub async fn refresh(&self) -> Result<Token, ApiError> {
        self.cache.refresh(|| self.fetch()).await
    }
}

#[async_trait]
impl TokenProvider for AuthorizerAccessToken {
    async fn token(&self) -> Result<Token, ApiError> {
        self.cache.get(|| self.fetch()).await
    }

    async fn refresh_after_rejection(&self, rejected: &str) -> Result<Option<Token>, ApiError> {
        self.cache
            .replace_rejected(rejected, || self.fetch())
            .await
            .map(Some)
    }
}

pub(super) fn response_token(value: Value, field: &str) -> Result<Token, ApiError> {
    let token = value
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or(ApiError::InvalidResponse)?;
    let expires = value
        .get("expires_in")
        .and_then(Value::as_u64)
        .filter(|v| *v > 0)
        .ok_or(ApiError::InvalidResponse)?;
    Token::new(token.to_owned(), Duration::from_secs(expires))
        .map_err(|_| ApiError::InvalidResponse)
}
