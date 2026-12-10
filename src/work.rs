//! Enterprise WeChat (Work) API, web authorization, JS-SDK and callbacks.
//!
//! All HTTP operations use the official HTTPS host, with an injectable transport
//! for tests. Credentials and callback payloads must not be logged.

use std::{collections::HashMap, fmt, future::Future, sync::Arc, time::Duration};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use crate::kernel::js_sdk::ticket_signature;

use crate::callback::{
    CallbackConfig, CallbackError, CallbackFormat, CallbackQuery, CallbackReply, CallbackResponse,
    CallbackServer, Message,
};
use crate::kernel::{
    js_sdk::{nonce, timestamp, validate_signing_input, WorkTickets},
    oauth::{validate_redirect, validate_state, verify_state},
    ApiClient, ApiError, RequestOptions, Token, TokenCache, TokenProvider, Transport,
};

const API_BASE: &str = "https://qyapi.weixin.qq.com/";

fn nonempty(value: &str) -> bool {
    !value.trim().is_empty()
}

fn raw_client(transport: Option<&Arc<dyn Transport>>) -> Result<ApiClient, ApiError> {
    let client = ApiClient::new(API_BASE)?;
    Ok(match transport {
        Some(transport) => client.with_transport(Arc::clone(transport)),
        None => client,
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Seconds {
    Number(u64),
    String(String),
}
impl Seconds {
    fn duration(self) -> Result<Duration, ApiError> {
        let value = match self {
            Self::Number(n) => n,
            Self::String(s) => s.parse().map_err(|_| ApiError::InvalidResponse)?,
        };
        if value == 0 {
            return Err(ApiError::InvalidResponse);
        }
        Ok(Duration::from_secs(value))
    }
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
    expires_in: Seconds,
}

/// A directly managed Work corporate access token, cached per secret.
pub struct AccessTokenProvider {
    corp_id: String,
    secret: String,
    http: ApiClient,
    cache: TokenCache,
}

impl fmt::Debug for AccessTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenProvider")
            .finish_non_exhaustive()
    }
}

impl AccessTokenProvider {
    pub fn new(corp_id: impl Into<String>, secret: impl Into<String>) -> Result<Self, ApiError> {
        Self::create(corp_id.into(), secret.into(), None)
    }

    fn create(
        corp_id: String,
        secret: String,
        transport: Option<&Arc<dyn Transport>>,
    ) -> Result<Self, ApiError> {
        if !nonempty(&corp_id) || !nonempty(&secret) {
            return Err(ApiError::InvalidConfiguration);
        }
        Ok(Self {
            corp_id,
            secret,
            http: raw_client(transport)?,
            cache: TokenCache::default(),
        })
    }

    /// Set the transport before fetching any token.
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.http = self.http.with_transport(transport);
        self.cache = TokenCache::default();
        self
    }

    async fn fetch(&self) -> Result<Token, ApiError> {
        let response: TokenReply = self
            .http
            .get(
                "/cgi-bin/gettoken",
                &[("corpid", &self.corp_id), ("corpsecret", &self.secret)],
            )
            .await?;
        Token::new(response.access_token, response.expires_in.duration()?)
    }

    /// Explicitly fetch a new token.
    pub async fn refresh(&self) -> Result<Token, ApiError> {
        self.cache.refresh(|| self.fetch()).await
    }
}

#[async_trait]
impl TokenProvider for AccessTokenProvider {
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

/// Corporate application settings. Callback credentials are optional until a
/// callback server is requested. Credentials are never included in debug output.
pub struct WorkConfig {
    corp_id: String,
    secret: String,
    callback: Option<(String, String)>,
    agent_id: Option<u64>,
}

impl fmt::Debug for WorkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkConfig").finish_non_exhaustive()
    }
}

impl WorkConfig {
    pub fn new(corp_id: impl Into<String>, secret: impl Into<String>) -> Result<Self, ApiError> {
        let (corp_id, secret) = (corp_id.into(), secret.into());
        if !nonempty(&corp_id) || !nonempty(&secret) {
            return Err(ApiError::InvalidConfiguration);
        }
        Ok(Self {
            corp_id,
            secret,
            callback: None,
            agent_id: None,
        })
    }

    pub fn with_callback(mut self, token: &str, aes_key: &str) -> Result<Self, ApiError> {
        CallbackConfig::new(token, Some(aes_key), &self.corp_id)
            .map_err(|_| ApiError::InvalidConfiguration)?;
        self.callback = Some((token.to_owned(), aes_key.to_owned()));
        Ok(self)
    }

    pub fn with_agent_id(mut self, agent_id: u64) -> Result<Self, ApiError> {
        if agent_id == 0 {
            return Err(ApiError::InvalidConfiguration);
        }
        self.agent_id = Some(agent_id);
        Ok(self)
    }
}

/// Work application. Each instance owns its credential and ticket caches.
pub struct Work {
    corp_id: String,
    secret: Option<String>,
    direct: Option<Arc<AccessTokenProvider>>,
    override_token: Option<Arc<dyn TokenProvider>>,
    transport: Option<Arc<dyn Transport>>,
    tickets: WorkTickets,
    corp_ticket_provider: Option<Arc<dyn TokenProvider>>,
    agent_ticket_providers: HashMap<u64, Arc<dyn TokenProvider>>,
    callback: Option<(String, String)>,
    agent_id: Option<u64>,
}

impl fmt::Debug for Work {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Work").finish_non_exhaustive()
    }
}

impl Work {
    pub fn new(corp_id: impl Into<String>, secret: impl Into<String>) -> Result<Self, ApiError> {
        let (corp_id, secret) = (corp_id.into(), secret.into());
        let direct = Arc::new(AccessTokenProvider::create(
            corp_id.clone(),
            secret.clone(),
            None,
        )?);
        Ok(Self {
            corp_id,
            secret: Some(secret),
            direct: Some(direct),
            override_token: None,
            transport: None,
            tickets: WorkTickets::default(),
            corp_ticket_provider: None,
            agent_ticket_providers: HashMap::new(),
            callback: None,
            agent_id: None,
        })
    }

    pub fn from_config(config: WorkConfig) -> Result<Self, ApiError> {
        let mut work = Self::new(config.corp_id, config.secret)?;
        work.callback = config.callback;
        work.agent_id = config.agent_id;
        Ok(work)
    }

    /// Use an externally managed token; no corporate secret is required.
    pub fn from_token(
        corp_id: impl Into<String>,
        token: Arc<dyn TokenProvider>,
    ) -> Result<Self, ApiError> {
        let corp_id = corp_id.into();
        if !nonempty(&corp_id) {
            return Err(ApiError::InvalidConfiguration);
        }
        Ok(Self {
            corp_id,
            secret: None,
            direct: None,
            override_token: Some(token),
            transport: None,
            tickets: WorkTickets::default(),
            corp_ticket_provider: None,
            agent_ticket_providers: HashMap::new(),
            callback: None,
            agent_id: None,
        })
    }

    /// Inject a transport for all requests, including token requests.
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Result<Self, ApiError> {
        if let Some(secret) = &self.secret {
            self.direct = Some(Arc::new(AccessTokenProvider::create(
                self.corp_id.clone(),
                secret.clone(),
                Some(&transport),
            )?));
        }
        self.transport = Some(transport);
        self.tickets = WorkTickets::default();
        Ok(self)
    }

    /// Override the API token without replacing direct credentials or callback configuration.
    pub fn with_token_provider(mut self, provider: Arc<dyn TokenProvider>) -> Self {
        self.override_token = Some(provider);
        self.tickets = WorkTickets::default();
        self
    }

    /// Supply a corporate JS-SDK ticket source independently of API tokens.
    #[must_use]
    pub fn with_corp_ticket_provider(mut self, provider: Arc<dyn TokenProvider>) -> Self {
        self.corp_ticket_provider = Some(provider);
        self
    }

    /// Supply a JS-SDK ticket source for one agent. Other agents keep their
    /// existing providers or fetch tickets using the API token.
    pub fn with_agent_ticket_provider(
        mut self,
        agent_id: u64,
        provider: Arc<dyn TokenProvider>,
    ) -> Result<Self, ApiError> {
        if agent_id == 0 {
            return Err(ApiError::InvalidConfiguration);
        }
        self.agent_ticket_providers.insert(agent_id, provider);
        Ok(self)
    }

    pub fn corp_id(&self) -> &str {
        &self.corp_id
    }

    pub fn agent_id(&self) -> Option<u64> {
        self.agent_id
    }

    /// Direct provider, if corporate credentials were supplied; unaffected by token overrides.
    pub fn direct_token_provider(&self) -> Option<&Arc<AccessTokenProvider>> {
        self.direct.as_ref()
    }

    fn provider(&self) -> Result<Arc<dyn TokenProvider>, ApiError> {
        if let Some(provider) = &self.override_token {
            return Ok(Arc::clone(provider));
        }
        self.direct
            .as_ref()
            .map(|p| Arc::clone(p) as Arc<dyn TokenProvider>)
            .ok_or(ApiError::InvalidConfiguration)
    }

    pub async fn access_token(&self) -> Result<Token, ApiError> {
        self.provider()?.token().await
    }

    /// Generic authenticated API client, including arbitrary methods and binary requests.
    pub fn client(&self) -> Result<ApiClient, ApiError> {
        Ok(raw_client(self.transport.as_ref())?.with_token("access_token", self.provider()?))
    }

    /// Create an encrypted-only XML or JSON Work callback server.
    pub fn server(
        &self,
        token: &str,
        aes_key: &str,
        format: CallbackFormat,
    ) -> Result<WorkServer, CallbackError> {
        let config = CallbackConfig::new(token, Some(aes_key), &self.corp_id)?;
        Ok(WorkServer::new(CallbackServer::work(config, format)))
    }

    /// Use callback credentials supplied via [`WorkConfig`].
    pub fn configured_server(&self, format: CallbackFormat) -> Result<WorkServer, CallbackError> {
        let (token, aes_key) = self
            .callback
            .as_ref()
            .ok_or(CallbackError::InvalidConfiguration)?;
        self.server(token, aes_key, format)
    }

    /// Use the configured agent ID when constructing an OAuth URL.
    pub fn configured_authorization_url(
        &self,
        redirect_uri: &str,
        scope: OAuthScope,
        state: &str,
        qr_login: bool,
    ) -> Result<String, ApiError> {
        self.authorization_url(redirect_uri, scope, state, self.agent_id, qr_login)
    }

    /// Create the intelligent-bot JSON endpoint, whose encrypted receiver is empty.
    pub fn bot_server(&self, token: &str, aes_key: &str) -> Result<WorkServer, CallbackError> {
        let config = CallbackConfig::new(token, Some(aes_key), "")?;
        Ok(WorkServer::new(CallbackServer::work(
            config,
            CallbackFormat::Json,
        )))
    }

    pub async fn corp_ticket(&self) -> Result<Token, ApiError> {
        match &self.corp_ticket_provider {
            Some(provider) => provider.token().await,
            None => self.tickets.corp(&self.client()?).await,
        }
    }

    /// The agent ID selects an injected ticket provider or partitions the local
    /// cache. With the default fetcher, WeCom selects the agent from the API token.
    pub async fn agent_ticket(&self, agent_id: u64) -> Result<Token, ApiError> {
        match self.agent_ticket_providers.get(&agent_id) {
            Some(provider) => provider.token().await,
            None => self.tickets.agent(&self.client()?, agent_id).await,
        }
    }

    pub async fn config_signature(
        &self,
        url: &str,
        nonce: &str,
        timestamp: u64,
    ) -> Result<CorpSignature, ApiError> {
        let url = validate_signing_input(nonce, timestamp, url)?;
        let ticket = self.corp_ticket().await?;
        Ok(CorpSignature {
            app_id: self.corp_id.clone(),
            nonce_str: nonce.to_owned(),
            timestamp,
            url: url.to_owned(),
            signature: ticket_signature(ticket.expose_secret(), nonce, timestamp, url)?,
        })
    }

    pub async fn agent_config_signature(
        &self,
        agent_id: u64,
        url: &str,
        nonce: &str,
        timestamp: u64,
    ) -> Result<AgentSignature, ApiError> {
        let url = validate_signing_input(nonce, timestamp, url)?;
        let ticket = self.agent_ticket(agent_id).await?;
        Ok(AgentSignature {
            corp_id: self.corp_id.clone(),
            agent_id,
            nonce_str: nonce.to_owned(),
            timestamp,
            url: url.to_owned(),
            signature: ticket_signature(ticket.expose_secret(), nonce, timestamp, url)?,
        })
    }

    pub async fn build_js_sdk_config(
        &self,
        url: &str,
        js_api_list: Vec<String>,
        open_tag_list: Vec<String>,
        debug: bool,
        beta: bool,
    ) -> Result<CorpJsConfig, ApiError> {
        let (nonce, timestamp) = (nonce()?, timestamp()?);
        Ok(CorpJsConfig {
            signature: self.config_signature(url, &nonce, timestamp).await?,
            js_api_list,
            open_tag_list,
            debug,
            beta,
        })
    }

    pub async fn build_js_sdk_agent_config(
        &self,
        agent_id: u64,
        url: &str,
        js_api_list: Vec<String>,
        open_tag_list: Vec<String>,
        debug: bool,
    ) -> Result<AgentJsConfig, ApiError> {
        let (nonce, timestamp) = (nonce()?, timestamp()?);
        Ok(AgentJsConfig {
            signature: self
                .agent_config_signature(agent_id, url, &nonce, timestamp)
                .await?,
            js_api_list,
            open_tag_list,
            debug,
        })
    }
}

#[derive(Serialize)]
pub struct CorpSignature {
    #[serde(rename = "appId")]
    pub app_id: String,
    #[serde(rename = "nonceStr")]
    pub nonce_str: String,
    pub timestamp: u64,
    pub url: String,
    pub signature: String,
}
#[derive(Serialize)]
pub struct AgentSignature {
    #[serde(rename = "corpid")]
    pub corp_id: String,
    #[serde(rename = "agentid")]
    pub agent_id: u64,
    #[serde(rename = "nonceStr")]
    pub nonce_str: String,
    pub timestamp: u64,
    pub url: String,
    pub signature: String,
}
#[derive(Serialize)]
pub struct CorpJsConfig {
    #[serde(flatten)]
    pub signature: CorpSignature,
    #[serde(rename = "jsApiList")]
    pub js_api_list: Vec<String>,
    #[serde(rename = "openTagList")]
    pub open_tag_list: Vec<String>,
    pub debug: bool,
    pub beta: bool,
}
#[derive(Serialize)]
pub struct AgentJsConfig {
    #[serde(flatten)]
    pub signature: AgentSignature,
    #[serde(rename = "jsApiList")]
    pub js_api_list: Vec<String>,
    #[serde(rename = "openTagList")]
    pub open_tag_list: Vec<String>,
    pub debug: bool,
}

/// Work web authorization scope. Private information and QR login require an agent ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthScope {
    Base,
    UserInfo,
    PrivateInfo,
}
impl OAuthScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::Base => "snsapi_base",
            Self::UserInfo => "snsapi_userinfo",
            Self::PrivateInfo => "snsapi_privateinfo",
        }
    }
}

/// Results from the Work authorization code exchange and optional detail calls.
/// These payloads may contain personal data and a user ticket; debug output is redacted.
pub struct OAuthUser {
    pub identity: Value,
    pub profile: Option<Value>,
    pub detail: Option<Value>,
}
impl fmt::Debug for OAuthUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthUser").finish_non_exhaustive()
    }
}
impl OAuthUser {
    pub fn id(&self) -> Option<&str> {
        self.identity
            .get("UserId")
            .and_then(Value::as_str)
            .filter(|id| nonempty(id))
            .or_else(|| {
                self.identity
                    .get("OpenId")
                    .and_then(Value::as_str)
                    .filter(|id| nonempty(id))
            })
    }
}

impl Work {
    /// Build a browser authorization URL. The caller must generate, store and
    /// validate `state` on the callback to protect against CSRF.
    pub fn authorization_url(
        &self,
        redirect_uri: &str,
        scope: OAuthScope,
        state: &str,
        agent_id: Option<u64>,
        qr_login: bool,
    ) -> Result<String, ApiError> {
        validate_redirect(redirect_uri)?;
        validate_state(state)?;
        if agent_id == Some(0) {
            return Err(ApiError::InvalidRequest);
        }
        if (qr_login || scope == OAuthScope::PrivateInfo) && agent_id.is_none() {
            return Err(ApiError::InvalidRequest);
        }
        let base = if qr_login {
            "https://login.work.weixin.qq.com/wwlogin/sso/login"
        } else {
            "https://open.weixin.qq.com/connect/oauth2/authorize"
        };
        let mut url = reqwest::Url::parse(base).map_err(|_| ApiError::InvalidConfiguration)?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("appid", &self.corp_id);
            if let Some(agent_id) = agent_id {
                query.append_pair("agentid", &agent_id.to_string());
            }
            query.append_pair("redirect_uri", redirect_uri);
            if qr_login {
                query.append_pair("login_type", "CorpApp");
            } else {
                query.append_pair("response_type", "code");
                query.append_pair("scope", scope.as_str());
            }
            query.append_pair("state", state);
        }
        if !qr_login {
            url.set_fragment(Some("wechat_redirect"));
        }
        Ok(url.into())
    }

    /// Exchange a single-use code using the application's active API token.
    /// This low-level method does not validate OAuth state; prefer
    /// [`Work::user_from_callback`] for browser redirects.
    /// For internal users, `detailed` requests the directory profile and, if
    /// present, the private information authorized by `user_ticket`.
    pub async fn user_from_code(&self, code: &str, detailed: bool) -> Result<OAuthUser, ApiError> {
        if !nonempty(code) {
            return Err(ApiError::InvalidRequest);
        }
        let client = self.client()?;
        let identity: Value = client
            .get("/cgi-bin/user/getuserinfo", &[("code", code)])
            .await?;
        let user_id = identity
            .get("UserId")
            .and_then(Value::as_str)
            .filter(|s| nonempty(s));
        let open_id = identity
            .get("OpenId")
            .and_then(Value::as_str)
            .filter(|s| nonempty(s));
        if user_id.is_none() && open_id.is_none() {
            return Err(ApiError::InvalidResponse);
        }
        let mut profile = None;
        let mut detail = None;
        if let (true, Some(user_id)) = (detailed, user_id) {
            let data: Value = client
                .get("/cgi-bin/user/get", &[("userid", user_id)])
                .await?;
            if data.get("userid").and_then(Value::as_str) != Some(user_id) {
                return Err(ApiError::InvalidResponse);
            }
            profile = Some(data);
            if let Some(ticket) = identity
                .get("user_ticket")
                .and_then(Value::as_str)
                .filter(|s| nonempty(s))
            {
                let options =
                    RequestOptions::default().json(&serde_json::json!({"user_ticket": ticket}))?;
                let data: Value = client
                    .execute(
                        reqwest::Method::POST,
                        "/cgi-bin/auth/getuserdetail",
                        options,
                    )
                    .await?
                    .json()?;
                if data
                    .get("userid")
                    .or_else(|| data.get("UserId"))
                    .and_then(Value::as_str)
                    .is_some_and(|id| id != user_id)
                {
                    return Err(ApiError::InvalidResponse);
                }
                detail = Some(data);
            }
        }
        Ok(OAuthUser {
            identity,
            profile,
            detail,
        })
    }

    /// Validate the callback state against the value stored for this session,
    /// then exchange the code. Consume stored state to prevent replay.
    pub async fn user_from_callback(
        &self,
        code: &str,
        received_state: Option<&str>,
        expected_state: &str,
        detailed: bool,
    ) -> Result<OAuthUser, ApiError> {
        verify_state(received_state, expected_state)?;
        self.user_from_code(code, detailed).await
    }
}

/// Work-specific event filters. Contact changes match both Event and ChangeType.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkEvent {
    ContactChanged,
    UserCreated,
    UserUpdated,
    UserDeleted,
    PartyCreated,
    PartyUpdated,
    PartyDeleted,
    UserTagUpdated,
    BatchJobsFinished,
}
impl WorkEvent {
    pub fn matches(self, message: &Message) -> bool {
        let event = message.get("Event");
        let change = message.get("ChangeType");
        match self {
            Self::ContactChanged => event == Some("change_contact"),
            Self::BatchJobsFinished => event == Some("batch_job_result"),
            _ => {
                event == Some("change_contact")
                    && change
                        == Some(match self {
                            Self::UserCreated => "create_user",
                            Self::UserUpdated => "update_user",
                            Self::UserDeleted => "delete_user",
                            Self::PartyCreated => "create_party",
                            Self::PartyUpdated => "update_party",
                            Self::PartyDeleted => "delete_party",
                            Self::UserTagUpdated => "update_tag",
                            Self::ContactChanged | Self::BatchJobsFinished => unreachable!(),
                        })
            }
        }
    }
}

/// Work event handlers run only after callback signature and encryption checks.
/// Matching handlers can reply or continue to the next registered handler.
pub struct WorkServer {
    callback: CallbackServer,
}
impl WorkServer {
    fn new(callback: CallbackServer) -> Self {
        Self { callback }
    }

    pub fn on_event<F>(&mut self, event: WorkEvent, handler: F) -> &mut Self
    where
        F: Fn(&Message) -> Result<CallbackReply, CallbackError> + Send + Sync + 'static,
    {
        self.callback
            .on_matching(move |message| event.matches(message), handler);
        self
    }

    /// Register arbitrary callback message/event reply handlers on the shared server.
    pub fn callbacks_mut(&mut self) -> &mut CallbackServer {
        &mut self.callback
    }

    pub fn verify_url(&self, query: &CallbackQuery) -> Result<String, CallbackError> {
        self.callback.verify_url(query)
    }

    pub fn decode(&self, query: &CallbackQuery, body: &[u8]) -> Result<Message, CallbackError> {
        self.callback.decode(query, body)
    }

    /// Verify a challenge or dispatch authenticated events and prepare a reply.
    pub fn serve(
        &self,
        query: &CallbackQuery,
        body: &[u8],
    ) -> Result<CallbackResponse, CallbackError> {
        self.callback.serve(query, body)
    }

    /// Serve a bounded HTTP callback and preserve Work's challenge and acknowledgement semantics.
    pub async fn serve_http<B>(
        &self,
        request: http::Request<B>,
    ) -> Result<crate::webhook::HttpReply, crate::webhook::WebhookError<CallbackError>>
    where
        B: http_body::Body<Data = bytes::Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        self.callback.serve_http(request).await
    }

    /// Like [`CallbackServer::serve_http_with`], with Work's challenge and reply rules.
    pub async fn serve_http_with<B, Fut>(
        &self,
        request: http::Request<B>,
        handle: impl FnOnce(Message) -> Fut,
    ) -> Result<crate::webhook::HttpReply, crate::webhook::WebhookError<CallbackError>>
    where
        B: http_body::Body<Data = bytes::Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        Fut: Future<Output = Result<CallbackReply, CallbackError>>,
    {
        self.callback.serve_http_with(request, handle).await
    }
}

#[cfg(test)]
#[path = "work/tests.rs"]
mod tests;
