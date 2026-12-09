use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tokio::sync::Mutex;

use super::ApiError;

/// A WeChat credential with a lifetime measured from receipt.
#[derive(Clone)]
pub struct Token {
    value: Arc<str>,
    expires_in: Duration,
    issued_at: Instant,
}

impl Token {
    /// Construct a credential from a successful token or ticket response.
    pub fn new(value: String, expires_in: Duration) -> Result<Self, ApiError> {
        if value.trim().is_empty() || expires_in.is_zero() {
            return Err(ApiError::InvalidResponse);
        }
        Ok(Self {
            value: value.into(),
            expires_in,
            issued_at: Instant::now(),
        })
    }

    /// Obtain the credential for authenticating a request. Avoid logging it.
    pub fn expose_secret(&self) -> &str {
        &self.value
    }

    /// The original lifetime reported by WeChat.
    pub fn expires_in(&self) -> Duration {
        self.expires_in
    }

    fn is_current(&self, now: Instant) -> bool {
        let margin = (self.expires_in / 10).min(Duration::from_secs(60));
        now.saturating_duration_since(self.issued_at) < self.expires_in - margin
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Token")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// An injectable source for one authenticated query parameter.
#[async_trait]
pub trait TokenProvider: Send + Sync {
    async fn token(&self) -> Result<Token, ApiError>;

    /// Return a replacement after WeChat rejects a credential, or `None` to disable retries.
    async fn refresh_after_rejection(&self, _rejected: &str) -> Result<Option<Token>, ApiError> {
        Ok(None)
    }
}

/// Use a credential managed externally to the SDK. Automatic rotation is disabled.
#[derive(Clone, Debug)]
pub struct FixedToken(Token);

impl FixedToken {
    pub fn new(value: impl Into<String>) -> Result<Self, ApiError> {
        Token::new(value.into(), Duration::MAX)
            .map(Self)
            .map_err(|_| ApiError::InvalidConfiguration)
    }
}

#[async_trait]
impl TokenProvider for FixedToken {
    async fn token(&self) -> Result<Token, ApiError> {
        Ok(self.0.clone())
    }
}

/// In-memory credential cache with an expiry margin and serialized refresh.
/// Keep a separate cache for each account and type of credential.
#[derive(Default)]
pub struct TokenCache {
    token: Mutex<Option<Token>>,
}

enum Refresh<'a> {
    WhenStale,
    WhenRejected(&'a str),
}

impl TokenCache {
    /// Return a current cached value or fetch one when it is missing or near expiry.
    pub async fn get<F, Fut>(&self, fetch: F) -> Result<Token, ApiError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Token, ApiError>>,
    {
        self.get_or_fetch(Refresh::WhenStale, fetch).await
    }

    /// Explicitly fetch and cache a fresh value, even when the cache is valid.
    pub async fn refresh<F, Fut>(&self, fetch: F) -> Result<Token, ApiError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Token, ApiError>>,
    {
        let (token, ()) = self
            .refresh_with(|| async { Ok((fetch().await?, ())) })
            .await?;
        Ok(token)
    }

    /// Force a serialized refresh and return metadata from the same response.
    pub(crate) async fn refresh_with<T, F, Fut>(&self, fetch: F) -> Result<(Token, T), ApiError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(Token, T), ApiError>>,
    {
        let mut cached = self.token.lock().await;
        let (token, metadata) = fetch().await?;
        *cached = Some(token.clone());
        Ok((token, metadata))
    }

    /// Renew a rejected credential. A replacement already fetched by another caller is reused.
    pub async fn replace_rejected<F, Fut>(
        &self,
        rejected: &str,
        fetch: F,
    ) -> Result<Token, ApiError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Token, ApiError>>,
    {
        self.get_or_fetch(Refresh::WhenRejected(rejected), fetch)
            .await
    }

    async fn get_or_fetch<F, Fut>(&self, reason: Refresh<'_>, fetch: F) -> Result<Token, ApiError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Token, ApiError>>,
    {
        // The async lock is per credential. Holding it during fetch prevents parallel refreshes.
        let mut cached = self.token.lock().await;
        let rejected = match reason {
            Refresh::WhenRejected(value) => Some(value),
            _ => None,
        };
        if cached
            .as_ref()
            .is_some_and(|token| rejected == Some(token.expose_secret()))
        {
            *cached = None;
        }
        if let Some(token) = cached
            .as_ref()
            .filter(|token| token.is_current(Instant::now()))
        {
            return Ok(token.clone());
        }
        let token = fetch().await?;
        if rejected != Some(token.expose_secret()) {
            *cached = Some(token.clone());
        }
        Ok(token)
    }
}

impl fmt::Debug for TokenCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenCache").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn concurrent_reads_share_one_fetch_and_rejections_share_the_replacement() {
        let cache = TokenCache::default();
        let calls = AtomicUsize::new(0);
        let fetch = || async {
            let generation = calls.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
            Token::new(format!("token-{generation}"), Duration::from_secs(600))
        };
        let (first, second) = tokio::join!(cache.get(fetch), cache.get(fetch));
        assert_eq!(first.unwrap().expose_secret(), "token-0");
        assert_eq!(second.unwrap().expose_secret(), "token-0");
        let (first, second) = tokio::join!(
            cache.replace_rejected("token-0", fetch),
            cache.replace_rejected("token-0", fetch)
        );
        assert_eq!(first.unwrap().expose_secret(), "token-1");
        assert_eq!(second.unwrap().expose_secret(), "token-1");
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn expires_with_safety_margin_and_failed_refresh_keeps_valid_token() {
        let cache = TokenCache::default();
        let fetch = || async { Token::new("current".into(), Duration::from_secs(600)) };
        let old = Token::new("old".into(), Duration::from_secs(600)).unwrap();
        assert!(old.is_current(old.issued_at + Duration::from_secs(539)));
        assert!(!old.is_current(old.issued_at + Duration::from_secs(540)));
        assert_eq!(cache.get(fetch).await.unwrap().expose_secret(), "current");
        assert_eq!(
            cache
                .refresh(|| async { Err(ApiError::Transport) })
                .await
                .unwrap_err(),
            ApiError::Transport
        );
        let token = cache
            .get(|| async { Err(ApiError::Transport) })
            .await
            .unwrap();
        assert_eq!(token.expose_secret(), "current");
        assert!(!format!("{token:?}").contains("current"));
    }

    #[tokio::test]
    async fn failed_replacement_does_not_keep_a_rejected_token() {
        let cache = TokenCache::default();
        let fetch = || async { Token::new("rejected".into(), Duration::from_secs(600)) };
        cache.get(fetch).await.unwrap();
        assert_eq!(
            cache
                .replace_rejected("rejected", || async { Err(ApiError::Transport) })
                .await
                .unwrap_err(),
            ApiError::Transport
        );
        assert_eq!(
            cache
                .get(|| async { Err(ApiError::Transport) })
                .await
                .unwrap_err(),
            ApiError::Transport
        );
    }
}
