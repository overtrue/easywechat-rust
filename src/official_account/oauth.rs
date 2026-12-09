//! WeChat web authorization. User tokens never replace application API tokens.
//!
//! Callers must generate, persist, and compare OAuth state in their own session.
//! The explicit `exchange_callback` helper refuses absent or mismatched state.

use std::{fmt, sync::Arc, time::Duration};

use serde::Deserialize;
use serde_json::Value;
use subtle::ConstantTimeEq;

use super::token::API_BASE;
use crate::kernel::{ApiClient, ApiError, Token, TokenProvider, Transport};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    Base,
    #[default]
    UserInfo,
    Login,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base => "snsapi_base",
            Self::UserInfo => "snsapi_userinfo",
            Self::Login => "snsapi_login",
        }
    }
}

pub struct OAuth {
    app_id: String,
    secret: Option<String>,
    client: Arc<ApiClient>,
    component: Option<(String, Arc<dyn TokenProvider>)>,
}

impl fmt::Debug for OAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth").finish_non_exhaustive()
    }
}

/// User authorization credentials. No credential or user data is printed by Debug.
#[derive(Clone)]
pub struct OAuthToken {
    access_token: Token,
    refresh_token: String,
    open_id: String,
    scope: String,
    union_id: Option<String>,
    raw: Value,
}

impl fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthToken").finish_non_exhaustive()
    }
}

impl OAuthToken {
    pub fn access_token(&self) -> &Token {
        &self.access_token
    }
    pub fn expose_refresh_token(&self) -> &str {
        &self.refresh_token
    }
    pub fn open_id(&self) -> &str {
        &self.open_id
    }
    pub fn scope(&self) -> &str {
        &self.scope
    }
    pub fn union_id(&self) -> Option<&str> {
        self.union_id.as_deref()
    }
    /// Explicit access to the full protocol response, including credentials.
    pub fn raw(&self) -> &Value {
        &self.raw
    }

    fn parse(raw: Value) -> Result<Self, ApiError> {
        #[derive(Deserialize)]
        struct Response {
            access_token: String,
            expires_in: u64,
            refresh_token: String,
            openid: String,
            scope: String,
            unionid: Option<String>,
        }
        let response: Response =
            serde_json::from_value(raw.clone()).map_err(|_| ApiError::InvalidResponse)?;
        if response.access_token.trim().is_empty()
            || response.refresh_token.trim().is_empty()
            || response.openid.trim().is_empty()
            || response.scope.trim().is_empty()
            || response.expires_in == 0
        {
            return Err(ApiError::InvalidResponse);
        }
        Ok(Self {
            access_token: Token::new(
                response.access_token,
                Duration::from_secs(response.expires_in),
            )?,
            refresh_token: response.refresh_token,
            open_id: response.openid,
            scope: response.scope,
            union_id: response.unionid,
            raw,
        })
    }
}

pub struct OAuthUser {
    token: OAuthToken,
    profile: Value,
}

impl fmt::Debug for OAuthUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthUser").finish_non_exhaustive()
    }
}

impl OAuthUser {
    pub fn token(&self) -> &OAuthToken {
        &self.token
    }
    pub fn open_id(&self) -> &str {
        self.token.open_id()
    }
    pub fn profile(&self) -> &Value {
        &self.profile
    }
}

impl OAuth {
    pub fn new(app_id: impl Into<String>, secret: impl Into<String>) -> Result<Self, ApiError> {
        Self::from_client(
            app_id.into(),
            Some(secret.into()),
            Arc::new(ApiClient::new(API_BASE)?),
        )
    }

    pub(crate) fn from_client(
        app_id: String,
        secret: Option<String>,
        client: Arc<ApiClient>,
    ) -> Result<Self, ApiError> {
        if app_id.trim().is_empty() || secret.as_ref().is_some_and(|s| s.trim().is_empty()) {
            return Err(ApiError::InvalidConfiguration);
        }
        Ok(Self {
            app_id,
            secret,
            client,
            component: None,
        })
    }

    /// Set a transport before exchanges. This client has no application token.
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Result<Self, ApiError> {
        self.client = Arc::new(ApiClient::new(API_BASE)?.with_transport(transport));
        Ok(self)
    }

    /// Third-party authorization uses a component token, not an authorizer token.
    pub fn with_component(
        mut self,
        app_id: impl Into<String>,
        provider: Arc<dyn TokenProvider>,
    ) -> Result<Self, ApiError> {
        let app_id = app_id.into();
        if app_id.trim().is_empty() {
            return Err(ApiError::InvalidConfiguration);
        }
        self.component = Some((app_id, provider));
        Ok(self)
    }

    pub fn authorize_url(
        &self,
        redirect_uri: &str,
        scope: Scope,
        state: &str,
    ) -> Result<String, ApiError> {
        let redirect = reqwest::Url::parse(redirect_uri).map_err(|_| ApiError::InvalidRequest)?;
        if !matches!(redirect.scheme(), "https" | "http")
            || redirect.host_str().is_none()
            || !redirect.username().is_empty()
            || redirect.password().is_some()
            || redirect.fragment().is_some()
            || state.is_empty()
            || state.len() > 128
            || (self.component.is_some() && scope == Scope::Login)
        {
            return Err(ApiError::InvalidRequest);
        }
        let path = if scope == Scope::Login {
            "qrconnect"
        } else {
            "oauth2/authorize"
        };
        let mut url = reqwest::Url::parse(&format!("https://open.weixin.qq.com/connect/{path}"))
            .map_err(|_| ApiError::InvalidConfiguration)?;
        url.query_pairs_mut().extend_pairs([
            ("appid", self.app_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("response_type", "code"),
            ("scope", scope.as_str()),
            ("state", state),
            ("connect_redirect", "1"),
        ]);
        if let Some((id, _)) = &self.component {
            url.query_pairs_mut().append_pair("component_appid", id);
        }
        url.set_fragment(Some("wechat_redirect"));
        Ok(url.into())
    }

    pub async fn exchange_callback(
        &self,
        code: &str,
        received_state: Option<&str>,
        expected_state: &str,
    ) -> Result<OAuthToken, ApiError> {
        let received = received_state.ok_or(ApiError::InvalidRequest)?;
        if expected_state.is_empty()
            || !bool::from(received.as_bytes().ct_eq(expected_state.as_bytes()))
        {
            return Err(ApiError::InvalidRequest);
        }
        self.exchange_code(code).await
    }

    pub async fn exchange_code(&self, code: &str) -> Result<OAuthToken, ApiError> {
        if code.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        let raw = if let Some((id, provider)) = &self.component {
            self.client
                .as_ref()
                .clone()
                .with_token("component_access_token", provider.clone())
                .get(
                    "/sns/oauth2/component/access_token",
                    &[
                        ("appid", self.app_id.as_str()),
                        ("component_appid", id),
                        ("code", code),
                        ("grant_type", "authorization_code"),
                    ],
                )
                .await?
        } else {
            let secret = self
                .secret
                .as_deref()
                .ok_or(ApiError::InvalidConfiguration)?;
            self.client
                .get(
                    "/sns/oauth2/access_token",
                    &[
                        ("appid", self.app_id.as_str()),
                        ("secret", secret),
                        ("code", code),
                        ("grant_type", "authorization_code"),
                    ],
                )
                .await?
        };
        OAuthToken::parse(raw)
    }

    pub async fn refresh_token(&self, refresh_token: &str) -> Result<OAuthToken, ApiError> {
        if refresh_token.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        let raw = if let Some((id, provider)) = &self.component {
            self.client
                .as_ref()
                .clone()
                .with_token("component_access_token", provider.clone())
                .get(
                    "/sns/oauth2/component/refresh_token",
                    &[
                        ("appid", self.app_id.as_str()),
                        ("component_appid", id),
                        ("grant_type", "refresh_token"),
                        ("refresh_token", refresh_token),
                    ],
                )
                .await?
        } else {
            self.client
                .get(
                    "/sns/oauth2/refresh_token",
                    &[
                        ("appid", self.app_id.as_str()),
                        ("grant_type", "refresh_token"),
                        ("refresh_token", refresh_token),
                    ],
                )
                .await?
        };
        OAuthToken::parse(raw)
    }

    pub async fn check_token(&self, access_token: &str, open_id: &str) -> Result<(), ApiError> {
        if access_token.is_empty() || open_id.is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        let response: Value = self
            .client
            .get(
                "/sns/auth",
                &[("access_token", access_token), ("openid", open_id)],
            )
            .await?;
        if response.get("errcode").and_then(Value::as_i64) != Some(0) {
            return Err(ApiError::InvalidResponse);
        }
        Ok(())
    }

    /// `language = None` omits `lang`, preserving Socialite's country-code mode.
    pub async fn user_info(
        &self,
        access_token: &str,
        open_id: &str,
        language: Option<&str>,
    ) -> Result<Value, ApiError> {
        if access_token.is_empty() || open_id.is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        let mut query = vec![("access_token", access_token), ("openid", open_id)];
        if let Some(language) = language {
            query.push(("lang", language));
        }
        let response: Value = self.client.get("/sns/userinfo", &query).await?;
        if response.get("openid").and_then(Value::as_str) != Some(open_id) {
            return Err(ApiError::InvalidResponse);
        }
        Ok(response)
    }

    pub async fn user_from_code(&self, code: &str) -> Result<OAuthUser, ApiError> {
        let token = self.exchange_code(code).await?;
        let profile = if token
            .scope
            .split(',')
            .any(|scope| matches!(scope, "snsapi_userinfo" | "snsapi_login"))
        {
            self.user_info(
                token.access_token.expose_secret(),
                token.open_id(),
                Some("zh_CN"),
            )
            .await?
        } else {
            serde_json::json!({"openid": token.open_id()})
        };
        Ok(OAuthUser { token, profile })
    }
}
