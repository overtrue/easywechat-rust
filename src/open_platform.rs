//! WeChat Open Platform (third-party component) protocol.
//!
//! The verify ticket is supplied by an authenticated encrypted callback, not by
//! the component token endpoint. Supply a persistent [`TicketStore`] and
//! [`AuthorizerStore`] when running multiple processes.

pub use crate::official_account::oauth::{OAuth, OAuthToken, OAuthUser, Scope};

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    callback::{
        CallbackConfig, CallbackError, CallbackFormat, CallbackQuery, CallbackReply,
        CallbackServer, Message,
    },
    kernel::{
        oauth::validate_redirect, ApiClient, ApiError, ApiResponse, FixedToken, Method,
        RequestOptions, Token, TokenCache, TokenProvider, Transport,
    },
    mini_app::MiniApp,
    official_account::OfficialAccount,
};

const API_HOST: &str = "https://api.weixin.qq.com/";
const TICKET_LIFETIME: Duration = Duration::from_secs(6000);

/// Storage for the latest platform verify ticket; the key is the component app ID.
pub trait TicketStore: Send + Sync {
    fn get(&self, app_id: &str) -> Result<Option<String>, ApiError>;
    fn set(&self, app_id: &str, ticket: &str, ttl: Duration) -> Result<(), ApiError>;
}

/// In-process ticket store. Use a shared persistent implementation in production
/// if callbacks and API requests can be handled by different processes.
#[derive(Default)]
pub struct MemoryTicketStore(Mutex<HashMap<String, (String, Instant)>>);

impl fmt::Debug for MemoryTicketStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemoryTicketStore([redacted])")
    }
}

impl TicketStore for MemoryTicketStore {
    fn get(&self, app_id: &str) -> Result<Option<String>, ApiError> {
        let mut entries = self.0.lock().map_err(|_| ApiError::InvalidResponse)?;
        if let Some((ticket, expiry)) = entries.get(app_id) {
            if *expiry > Instant::now() {
                return Ok(Some(ticket.clone()));
            }
        }
        entries.remove(app_id);
        Ok(None)
    }

    fn set(&self, app_id: &str, ticket: &str, ttl: Duration) -> Result<(), ApiError> {
        if ticket.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        let expires = Instant::now()
            .checked_add(ttl)
            .ok_or(ApiError::InvalidRequest)?;
        self.0
            .lock()
            .map_err(|_| ApiError::InvalidResponse)?
            .insert(app_id.to_owned(), (ticket.to_owned(), expires));
        Ok(())
    }
}

/// Storage for refresh credentials, keyed by `(component_app_id, authorizer_app_id)`.
/// Persistent implementations must update the revision and the secret atomically.
/// Assign a new revision on every write, including when the secret is unchanged.
pub trait AuthorizerStore: Send + Sync {
    fn get(
        &self,
        component: &str,
        authorizer: &str,
    ) -> Result<Option<AuthorizerCredential>, ApiError>;
    fn set(&self, component: &str, authorizer: &str, refresh_token: &str) -> Result<(), ApiError>;

    /// Write only if `expected` is still the current revision (`None` means absent).
    fn compare_and_set(
        &self,
        component: &str,
        authorizer: &str,
        expected: Option<u64>,
        refresh_token: &str,
    ) -> Result<bool, ApiError>;
}

/// A stored refresh token and its version within one component and authorizer.
#[derive(Clone)]
pub struct AuthorizerCredential {
    refresh_token: String,
    revision: u64,
}

impl AuthorizerCredential {
    pub fn new(refresh_token: impl Into<String>, revision: u64) -> Result<Self, ApiError> {
        let refresh_token = refresh_token.into();
        if refresh_token.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        Ok(Self {
            refresh_token,
            revision,
        })
    }

    pub fn expose_refresh_token(&self) -> &str {
        &self.refresh_token
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }
}

impl fmt::Debug for AuthorizerCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizerCredential")
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
pub struct MemoryAuthorizerStore(Mutex<HashMap<(String, String), AuthorizerCredential>>);

impl fmt::Debug for MemoryAuthorizerStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemoryAuthorizerStore([redacted])")
    }
}

impl AuthorizerStore for MemoryAuthorizerStore {
    fn get(
        &self,
        component: &str,
        authorizer: &str,
    ) -> Result<Option<AuthorizerCredential>, ApiError> {
        Ok(self
            .0
            .lock()
            .map_err(|_| ApiError::InvalidResponse)?
            .get(&(component.to_owned(), authorizer.to_owned()))
            .cloned())
    }

    fn set(&self, component: &str, authorizer: &str, refresh_token: &str) -> Result<(), ApiError> {
        self.update(component, authorizer, refresh_token, |_| true)?;
        Ok(())
    }

    fn compare_and_set(
        &self,
        component: &str,
        authorizer: &str,
        expected: Option<u64>,
        refresh_token: &str,
    ) -> Result<bool, ApiError> {
        self.update(component, authorizer, refresh_token, |current| {
            current == expected
        })
    }
}

impl MemoryAuthorizerStore {
    fn update(
        &self,
        component: &str,
        authorizer: &str,
        refresh_token: &str,
        matches: impl FnOnce(Option<u64>) -> bool,
    ) -> Result<bool, ApiError> {
        let mut entries = self.0.lock().map_err(|_| ApiError::InvalidResponse)?;
        let key = (component.to_owned(), authorizer.to_owned());
        let revision = entries.get(&key).map(AuthorizerCredential::revision);
        if !matches(revision) {
            return Ok(false);
        }
        let next = revision
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(ApiError::InvalidResponse)?;
        entries.insert(key, AuthorizerCredential::new(refresh_token, next)?);
        Ok(true)
    }
}

/// The component token endpoint is deliberately called without an API token.
pub struct ComponentAccessToken {
    app_id: String,
    secret: String,
    tickets: Arc<dyn TicketStore>,
    transport: Option<Arc<dyn Transport>>,
    cache: TokenCache,
}

impl fmt::Debug for ComponentAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComponentAccessToken([redacted])")
    }
}

impl ComponentAccessToken {
    fn new(
        app_id: String,
        secret: String,
        tickets: Arc<dyn TicketStore>,
        transport: Option<Arc<dyn Transport>>,
    ) -> Self {
        Self {
            app_id,
            secret,
            tickets,
            transport,
            cache: TokenCache::default(),
        }
    }

    async fn fetch(&self) -> Result<Token, ApiError> {
        let ticket = self
            .tickets
            .get(&self.app_id)?
            .filter(|ticket| !ticket.trim().is_empty())
            .ok_or(ApiError::MissingTicket)?;
        let api = raw_client(self.transport.clone())?;
        let response: AccessTokenResponse = api
            .post(
                "cgi-bin/component/api_component_token",
                &serde_json::json!({
                    "component_appid": self.app_id,
                    "component_appsecret": self.secret,
                    "component_verify_ticket": ticket,
                }),
            )
            .await?;
        response.into_token()
    }
}

#[async_trait]
impl TokenProvider for ComponentAccessToken {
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

/// Cached, refreshable access token for one authorized account. Its refresh
/// credential is read from [`AuthorizerStore`] on each refresh, so rotation is
/// propagated to the next refresh. It is *not* an OAuth user token.
pub struct AuthorizerAccessToken {
    app_id: String,
    component_app_id: String,
    component: Arc<dyn TokenProvider>,
    transport: Option<Arc<dyn Transport>>,
    store: Arc<dyn AuthorizerStore>,
    cache: TokenCache,
    superseded: Mutex<bool>,
}

impl fmt::Debug for AuthorizerAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizerAccessToken([redacted])")
    }
}

impl AuthorizerAccessToken {
    fn new(
        app_id: String,
        component_app_id: String,
        component: Arc<dyn TokenProvider>,
        transport: Option<Arc<dyn Transport>>,
        store: Arc<dyn AuthorizerStore>,
    ) -> Self {
        Self {
            app_id,
            component_app_id,
            component,
            transport,
            store,
            cache: TokenCache::default(),
            superseded: Mutex::default(),
        }
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    fn ensure_current(&self) -> Result<(), ApiError> {
        if *self
            .superseded
            .lock()
            .map_err(|_| ApiError::InvalidResponse)?
        {
            return Err(ApiError::AuthorizationChanged);
        }
        Ok(())
    }

    fn refresh_credential(&self) -> Result<AuthorizerCredential, ApiError> {
        let superseded = self
            .superseded
            .lock()
            .map_err(|_| ApiError::InvalidResponse)?;
        if *superseded {
            return Err(ApiError::AuthorizationChanged);
        }
        self.store
            .get(&self.component_app_id, &self.app_id)?
            .ok_or(ApiError::InvalidConfiguration)
    }

    async fn fetch(&self) -> Result<(Token, ApiResponse), ApiError> {
        let credential = self.refresh_credential()?;
        let api = component_client(self.transport.clone(), self.component.clone())?;
        let raw = api
            .execute(
                Method::POST,
                "cgi-bin/component/api_authorizer_token",
                RequestOptions::default().json(&serde_json::json!({
                    "component_appid": self.component_app_id,
                    "authorizer_appid": self.app_id,
                    "authorizer_refresh_token": credential.expose_refresh_token(),
                }))?,
            )
            .await?;
        let response: AuthorizerTokenResponse = raw.json()?;
        let token = Token::new(
            response
                .authorizer_access_token
                .filter(|s| !s.trim().is_empty())
                .ok_or(ApiError::InvalidResponse)?,
            Duration::from_secs(
                response
                    .expires_in
                    .filter(|n| *n > 0)
                    .ok_or(ApiError::InvalidResponse)?,
            ),
        )?;
        self.ensure_current()?;
        let still_current = match response.authorizer_refresh_token.as_deref() {
            Some(rotated) if rotated.trim().is_empty() => return Err(ApiError::InvalidResponse),
            Some(rotated) if rotated != credential.expose_refresh_token() => {
                self.store.compare_and_set(
                    &self.component_app_id,
                    &self.app_id,
                    Some(credential.revision()),
                    rotated,
                )?
            }
            _ => self
                .store
                .get(&self.component_app_id, &self.app_id)?
                .is_some_and(|current| current.revision() == credential.revision()),
        };
        if !still_current {
            return Err(ApiError::AuthorizationChanged);
        }
        Ok((token, raw))
    }

    async fn refresh_with_response(&self) -> Result<ApiResponse, ApiError> {
        let (_, response) = self.cache.refresh_with(|| self.fetch()).await?;
        self.ensure_current()?;
        Ok(response)
    }
}

#[async_trait]
impl TokenProvider for AuthorizerAccessToken {
    async fn token(&self) -> Result<Token, ApiError> {
        self.ensure_current()?;
        let token = self
            .cache
            .get(|| async { self.fetch().await.map(|(token, _)| token) })
            .await?;
        self.ensure_current()?;
        Ok(token)
    }

    async fn refresh_after_rejection(&self, rejected: &str) -> Result<Option<Token>, ApiError> {
        self.ensure_current()?;
        let token = self
            .cache
            .replace_rejected(rejected, || async {
                self.fetch().await.map(|(token, _)| token)
            })
            .await?;
        self.ensure_current()?;
        Ok(Some(token))
    }
}

#[derive(Deserialize)]
struct AccessTokenResponse {
    component_access_token: Option<String>,
    expires_in: Option<u64>,
}

impl AccessTokenResponse {
    fn into_token(self) -> Result<Token, ApiError> {
        Token::new(
            self.component_access_token
                .filter(|s| !s.trim().is_empty())
                .ok_or(ApiError::InvalidResponse)?,
            Duration::from_secs(
                self.expires_in
                    .filter(|n| *n > 0)
                    .ok_or(ApiError::InvalidResponse)?,
            ),
        )
    }
}

#[derive(Deserialize)]
struct AuthorizerTokenResponse {
    authorizer_access_token: Option<String>,
    authorizer_refresh_token: Option<String>,
    expires_in: Option<u64>,
}

/// Results of exchanging an authorization code with api_query_auth.
pub struct Authorization {
    app_id: String,
    access_token: Token,
    refresh_token: String,
    func_info: Vec<Value>,
    raw: Value,
}

impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Authorization([redacted])")
    }
}

impl Authorization {
    pub fn app_id(&self) -> &str {
        &self.app_id
    }
    pub fn access_token(&self) -> &Token {
        &self.access_token
    }
    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }
    pub fn func_info(&self) -> &[Value] {
        &self.func_info
    }

    /// Complete checked response, including additional fields and credentials.
    pub fn value(&self) -> &Value {
        &self.raw
    }
}

#[derive(Deserialize)]
struct AuthorizationResponse {
    authorization_info: Option<AuthorizationInfo>,
}

#[derive(Deserialize)]
struct AuthorizationInfo {
    authorizer_appid: Option<String>,
    authorizer_access_token: Option<String>,
    authorizer_refresh_token: Option<String>,
    expires_in: Option<u64>,
    #[serde(default)]
    func_info: Vec<Value>,
}

impl AuthorizationResponse {
    fn parse(raw: Value) -> Result<Authorization, ApiError> {
        let response = Self::deserialize(&raw).map_err(|_| ApiError::InvalidResponse)?;
        let info = response
            .authorization_info
            .ok_or(ApiError::InvalidResponse)?;
        Ok(Authorization {
            app_id: nonempty(info.authorizer_appid)?,
            access_token: Token::new(
                nonempty(info.authorizer_access_token)?,
                Duration::from_secs(
                    info.expires_in
                        .filter(|n| *n > 0)
                        .ok_or(ApiError::InvalidResponse)?,
                ),
            )?,
            refresh_token: nonempty(info.authorizer_refresh_token)?,
            func_info: info.func_info,
            raw,
        })
    }
}

fn nonempty(value: Option<String>) -> Result<String, ApiError> {
    value
        .filter(|s| !s.trim().is_empty())
        .ok_or(ApiError::InvalidResponse)
}

fn raw_client(transport: Option<Arc<dyn Transport>>) -> Result<ApiClient, ApiError> {
    let api = ApiClient::new(API_HOST)?;
    Ok(if let Some(t) = transport {
        api.with_transport(t)
    } else {
        api
    })
}

fn component_client(
    transport: Option<Arc<dyn Transport>>,
    component: Arc<dyn TokenProvider>,
) -> Result<ApiClient, ApiError> {
    Ok(raw_client(transport)?.with_token("component_access_token", component))
}

/// Notification kind; unknown events retain the decrypted message for callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    VerifyTicket,
    Authorized,
    AuthorizeUpdated,
    Unauthorized,
    Other,
}

pub struct PlatformEvent {
    kind: EventKind,
    message: Message,
}

impl fmt::Debug for PlatformEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformEvent")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl PlatformEvent {
    pub fn kind(&self) -> EventKind {
        self.kind
    }
    pub fn message(&self) -> &Message {
        &self.message
    }
    pub fn authorizer_app_id(&self) -> Option<&str> {
        self.message.get("AuthorizerAppid")
    }
    pub fn authorization_code(&self) -> Option<&str> {
        self.message.get("AuthorizationCode")
    }
}

/// Callback errors contain no ciphertext, query strings, or credentials.
pub enum PlatformCallbackError {
    Signature(CallbackError),
    InvalidMessage,
    Store(ApiError),
}

impl fmt::Debug for PlatformCallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(_) => f.write_str("PlatformCallbackError::Signature([redacted])"),
            Self::InvalidMessage => f.write_str("PlatformCallbackError::InvalidMessage"),
            Self::Store(_) => f.write_str("PlatformCallbackError::Store([redacted])"),
        }
    }
}

impl fmt::Display for PlatformCallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(_) => f.write_str("invalid platform callback"),
            Self::InvalidMessage => f.write_str("invalid platform event"),
            Self::Store(_) => f.write_str("platform ticket storage failed"),
        }
    }
}

impl std::error::Error for PlatformCallbackError {}

/// Third-party platform. Construct separate instances for different components.
pub struct OpenPlatform {
    app_id: String,
    secret: String,
    callback: CallbackConfig,
    transport: Option<Arc<dyn Transport>>,
    tickets: Arc<dyn TicketStore>,
    authorizers: Arc<dyn AuthorizerStore>,
    component: ComponentProvider,
    providers: Mutex<HashMap<String, Arc<AuthorizerAccessToken>>>,
}

enum ComponentProvider {
    BuiltIn(Arc<ComponentAccessToken>),
    Custom(Arc<dyn TokenProvider>),
}

impl fmt::Debug for OpenPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenPlatform([redacted])")
    }
}

impl OpenPlatform {
    pub fn new(
        app_id: impl Into<String>,
        secret: impl Into<String>,
        callback_token: impl Into<String>,
        aes_key: impl Into<String>,
    ) -> Result<Self, ApiError> {
        let (app_id, secret, callback_token, aes_key) = (
            app_id.into(),
            secret.into(),
            callback_token.into(),
            aes_key.into(),
        );
        if app_id.trim().is_empty() || secret.trim().is_empty() {
            return Err(ApiError::InvalidConfiguration);
        }
        let callback = CallbackConfig::new(&callback_token, Some(&aes_key), &app_id)
            .map_err(|_| ApiError::InvalidConfiguration)?;
        let tickets: Arc<dyn TicketStore> = Arc::new(MemoryTicketStore::default());
        let component = Arc::new(ComponentAccessToken::new(
            app_id.clone(),
            secret.clone(),
            tickets.clone(),
            None,
        ));
        Ok(Self {
            app_id,
            secret,
            callback,
            transport: None,
            tickets,
            authorizers: Arc::new(MemoryAuthorizerStore::default()),
            component: ComponentProvider::BuiltIn(component),
            providers: Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.transport = Some(transport);
        self.rebuild_component();
        self
    }

    #[must_use]
    pub fn with_ticket_store(mut self, store: Arc<dyn TicketStore>) -> Self {
        self.tickets = store;
        self.rebuild_component();
        self
    }

    #[must_use]
    pub fn with_authorizer_store(mut self, store: Arc<dyn AuthorizerStore>) -> Self {
        self.authorizers = store;
        self.providers = Mutex::new(HashMap::new());
        self
    }

    #[must_use]
    pub fn with_component_provider(mut self, provider: Arc<dyn TokenProvider>) -> Self {
        self.component = ComponentProvider::Custom(provider);
        self.providers = Mutex::new(HashMap::new());
        self
    }

    fn rebuild_component(&mut self) {
        if matches!(self.component, ComponentProvider::BuiltIn(_)) {
            self.component = ComponentProvider::BuiltIn(Arc::new(ComponentAccessToken::new(
                self.app_id.clone(),
                self.secret.clone(),
                self.tickets.clone(),
                self.transport.clone(),
            )));
        }
        self.providers = Mutex::new(HashMap::new());
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    pub fn verify_ticket(&self) -> Result<String, ApiError> {
        self.tickets
            .get(&self.app_id)?
            .ok_or(ApiError::MissingTicket)
    }

    pub fn component_access_token(&self) -> Arc<dyn TokenProvider> {
        match &self.component {
            ComponentProvider::BuiltIn(provider) => provider.clone(),
            ComponentProvider::Custom(provider) => provider.clone(),
        }
    }

    /// Fetch and cache a component token using the latest stored verify ticket,
    /// even if a cached token is still valid. Custom providers manage refresh
    /// themselves; this method returns `InvalidConfiguration` for them.
    pub async fn refresh_component_access_token(&self) -> Result<Token, ApiError> {
        let ComponentProvider::BuiltIn(provider) = &self.component else {
            return Err(ApiError::InvalidConfiguration);
        };
        provider.cache.refresh(|| provider.fetch()).await
    }

    pub fn client(&self) -> Result<ApiClient, ApiError> {
        component_client(self.transport.clone(), self.component_access_token())
    }

    /// The platform callback receiver must use the component app ID, never an
    /// authorized OA/MiniApp ID. Only encrypted messages are accepted. The
    /// default handler saves verified component tickets before user handlers.
    /// Use `server_with_format` to decode/reply to forwarded authorizer messages.
    pub fn server(&self) -> CallbackServer {
        self.server_with_format(CallbackFormat::Xml)
    }

    pub fn server_with_format(&self, format: CallbackFormat) -> CallbackServer {
        let mut server = CallbackServer::new(self.callback.clone(), format).encrypted_only();
        let tickets = self.tickets.clone();
        let app_id = self.app_id.clone();
        server.on_matching(
            |message| message.get("InfoType") == Some("component_verify_ticket"),
            move |message| {
                if message
                    .get("AppId")
                    .is_some_and(|received| received != app_id)
                {
                    return Err(CallbackError::ReceiverMismatch);
                }
                let ticket = message
                    .get("ComponentVerifyTicket")
                    .filter(|ticket| !ticket.trim().is_empty())
                    .ok_or(CallbackError::InvalidMessage)?;
                tickets
                    .set(&app_id, ticket, TICKET_LIFETIME)
                    .map_err(|_| CallbackError::InvalidMessage)?;
                Ok(CallbackReply::Continue)
            },
        );
        server
    }

    pub fn verify_callback_url(&self, query: &CallbackQuery) -> Result<String, CallbackError> {
        self.server().verify_url(query)
    }

    /// Decode, authenticate and dispatch an encrypted authorization callback.
    /// Ticket storage happens only after the signature and receiver have been
    /// verified. The host application should acknowledge success only on Ok.
    pub fn handle_callback(
        &self,
        query: &CallbackQuery,
        body: &[u8],
    ) -> Result<PlatformEvent, PlatformCallbackError> {
        let message = self
            .server()
            .decode(query, body)
            .map_err(PlatformCallbackError::Signature)?;
        if let Some(app_id) = message.get("AppId") {
            if app_id != self.app_id {
                return Err(PlatformCallbackError::InvalidMessage);
            }
        }
        let kind = match message.get("InfoType") {
            Some("component_verify_ticket") => EventKind::VerifyTicket,
            Some("authorized") => EventKind::Authorized,
            Some("updateauthorized") => EventKind::AuthorizeUpdated,
            Some("unauthorized") => EventKind::Unauthorized,
            Some(_) => EventKind::Other,
            None => return Err(PlatformCallbackError::InvalidMessage),
        };
        if matches!(
            kind,
            EventKind::Authorized | EventKind::AuthorizeUpdated | EventKind::Unauthorized
        ) && message
            .get("AuthorizerAppid")
            .is_none_or(|id| id.trim().is_empty())
        {
            return Err(PlatformCallbackError::InvalidMessage);
        }
        if matches!(kind, EventKind::Authorized | EventKind::AuthorizeUpdated)
            && message
                .get("AuthorizationCode")
                .is_none_or(|code| code.trim().is_empty())
        {
            return Err(PlatformCallbackError::InvalidMessage);
        }
        if kind == EventKind::VerifyTicket {
            let ticket = message
                .get("ComponentVerifyTicket")
                .filter(|t| !t.trim().is_empty())
                .ok_or(PlatformCallbackError::InvalidMessage)?;
            self.tickets
                .set(&self.app_id, ticket, TICKET_LIFETIME)
                .map_err(PlatformCallbackError::Store)?;
        }
        Ok(PlatformEvent { kind, message })
    }

    /// The generic component client is available for all other endpoints.
    pub async fn authorization(&self, code: &str) -> Result<Authorization, ApiError> {
        if code.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        let response: Value = self
            .client()?
            .post(
                "cgi-bin/component/api_query_auth",
                &serde_json::json!({
                    "component_appid": self.app_id,
                    "authorization_code": code,
                }),
            )
            .await?;
        let auth = AuthorizationResponse::parse(response)?;
        self.replace_authorizer_refresh_token(&auth.app_id, &auth.refresh_token)?;
        Ok(auth)
    }

    pub async fn pre_authorization_code(&self) -> Result<PreAuthorizationCode, ApiError> {
        let raw: Value = self
            .client()?
            .post(
                "cgi-bin/component/api_create_preauthcode",
                &serde_json::json!({"component_appid": self.app_id}),
            )
            .await?;
        let response =
            PreAuthorizationResponse::deserialize(&raw).map_err(|_| ApiError::InvalidResponse)?;
        Ok(PreAuthorizationCode {
            code: nonempty(response.pre_auth_code)?,
            expires_in: Duration::from_secs(
                response
                    .expires_in
                    .filter(|n| *n > 0)
                    .ok_or(ApiError::InvalidResponse)?,
            ),
            raw,
        })
    }

    /// Build a PC/MP authorization page link. Pass auth_type/category_id_list
    /// as optional values when needed. The callback URL must be absolute.
    pub fn pre_authorization_url(
        &self,
        callback: &str,
        code: &str,
        options: &PreAuthorizationOptions,
    ) -> Result<String, ApiError> {
        self.pre_authorization_url_with_query(callback, code, options, &[])
    }

    /// Build the same URL with additional WeChat authorization parameters
    /// (e.g. `biz_appid`). Fixed and typed parameters cannot be overridden.
    pub fn pre_authorization_url_with_query(
        &self,
        callback: &str,
        code: &str,
        options: &PreAuthorizationOptions,
        query: &[(&str, &str)],
    ) -> Result<String, ApiError> {
        let mut url = reqwest::Url::parse("https://mp.weixin.qq.com/cgi-bin/componentloginpage")
            .map_err(|_| ApiError::InvalidConfiguration)?;
        validate_redirect(callback)?;
        if code.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("component_appid", &self.app_id)
                .append_pair("pre_auth_code", code)
                .append_pair("redirect_uri", callback);
            if let Some(auth_type) = options.auth_type {
                if !(1..=3).contains(&auth_type) {
                    return Err(ApiError::InvalidRequest);
                }
                q.append_pair("auth_type", &auth_type.to_string());
            }
            if let Some(categories) = &options.category_id_list {
                if categories.is_empty()
                    || !categories.chars().all(|c| c.is_ascii_digit() || c == ',')
                {
                    return Err(ApiError::InvalidRequest);
                }
                q.append_pair("category_id_list", categories);
            }
            for &(key, value) in query {
                if key.is_empty()
                    || matches!(
                        key,
                        "component_appid"
                            | "pre_auth_code"
                            | "redirect_uri"
                            | "auth_type"
                            | "category_id_list"
                    )
                {
                    return Err(ApiError::InvalidRequest);
                }
                q.append_pair(key, value);
            }
        }
        Ok(url.into())
    }

    pub async fn create_pre_authorization_url(
        &self,
        callback: &str,
        options: &PreAuthorizationOptions,
    ) -> Result<String, ApiError> {
        let code = self.pre_authorization_code().await?;
        self.pre_authorization_url(callback, code.code(), options)
    }

    /// Explicit refresh, bypassing a cached authorizer token.
    pub async fn refresh_authorizer_token(
        &self,
        app_id: &str,
        refresh_token: &str,
    ) -> Result<Arc<AuthorizerAccessToken>, ApiError> {
        let provider = self.authorizer_provider(app_id, refresh_token)?;
        provider.refresh_with_response().await?;
        Ok(provider)
    }

    /// Force a refresh and return the complete, checked response from WeChat.
    /// The supplied refresh token seeds the store only when there is no stored
    /// credential. The response may contain credentials; access them explicitly
    /// through [`ApiResponse::json`] or [`ApiResponse::bytes`].
    pub async fn refresh_authorizer_token_with_response(
        &self,
        app_id: &str,
        refresh_token: &str,
    ) -> Result<ApiResponse, ApiError> {
        self.authorizer_provider(app_id, refresh_token)?
            .refresh_with_response()
            .await
    }

    pub fn authorizer_provider(
        &self,
        app_id: &str,
        refresh_token: &str,
    ) -> Result<Arc<AuthorizerAccessToken>, ApiError> {
        if app_id.trim().is_empty() || refresh_token.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        let mut providers = self
            .providers
            .lock()
            .map_err(|_| ApiError::InvalidResponse)?;
        if let Some(provider) = providers.get(app_id) {
            return Ok(provider.clone());
        }
        self.authorizers
            .compare_and_set(&self.app_id, app_id, None, refresh_token)?;
        let provider = Arc::new(AuthorizerAccessToken::new(
            app_id.to_owned(),
            self.app_id.clone(),
            self.component_access_token(),
            self.transport.clone(),
            self.authorizers.clone(),
        ));
        providers.insert(app_id.to_owned(), provider.clone());
        Ok(provider)
    }

    /// Explicitly replace the stored refresh credential after a new
    /// authorization. This invalidates providers already issued by this instance.
    pub fn replace_authorizer_refresh_token(
        &self,
        app_id: &str,
        refresh_token: &str,
    ) -> Result<(), ApiError> {
        if app_id.trim().is_empty() || refresh_token.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        let mut providers = self
            .providers
            .lock()
            .map_err(|_| ApiError::InvalidResponse)?;
        if let Some(provider) = providers.get(app_id) {
            let mut superseded = provider
                .superseded
                .lock()
                .map_err(|_| ApiError::InvalidResponse)?;
            self.authorizers.set(&self.app_id, app_id, refresh_token)?;
            *superseded = true;
        } else {
            self.authorizers.set(&self.app_id, app_id, refresh_token)?;
        }
        providers.remove(app_id);
        Ok(())
    }

    pub fn official_account_with_refresh_token(
        &self,
        app_id: &str,
        refresh_token: &str,
    ) -> Result<OfficialAccount, ApiError> {
        self.official_account(app_id, self.authorizer_provider(app_id, refresh_token)?)
    }

    pub fn mini_app_with_refresh_token(
        &self,
        app_id: &str,
        refresh_token: &str,
    ) -> Result<MiniApp, ApiError> {
        self.mini_app(app_id, self.authorizer_provider(app_id, refresh_token)?)
    }

    pub fn official_account_with_access_token(
        &self,
        app_id: &str,
        token: &str,
    ) -> Result<OfficialAccount, ApiError> {
        self.official_account(app_id, Arc::new(FixedToken::new(token)?))
    }

    pub fn mini_app_with_access_token(
        &self,
        app_id: &str,
        token: &str,
    ) -> Result<MiniApp, ApiError> {
        self.mini_app(app_id, Arc::new(FixedToken::new(token)?))
    }

    /// Build a delegated Official Account using an external authorization provider.
    pub fn official_account(
        &self,
        app_id: &str,
        provider: Arc<dyn TokenProvider>,
    ) -> Result<OfficialAccount, ApiError> {
        let app = OfficialAccount::from_authorizer(app_id, provider)?
            .with_oauth_component(&self.app_id, self.component_access_token())?
            .with_callback_config(self.callback.clone(), true);
        if let Some(transport) = &self.transport {
            app.with_transport(transport.clone())
        } else {
            Ok(app)
        }
    }

    /// Build a delegated Mini Program using an external authorization provider.
    pub fn mini_app(
        &self,
        app_id: &str,
        provider: Arc<dyn TokenProvider>,
    ) -> Result<MiniApp, ApiError> {
        let app = MiniApp::from_authorizer(app_id, provider)?
            .with_session_component(&self.app_id, self.component_access_token())?
            .with_callback_config(self.callback.clone(), true);
        if let Some(transport) = &self.transport {
            app.with_transport(transport.clone())
        } else {
            Ok(app)
        }
    }

    /// OAuth for the configured app itself. Use [`Scope::Login`] for website QR login.
    pub fn oauth(&self) -> Result<OAuth, ApiError> {
        OAuth::from_client(
            self.app_id.clone(),
            Some(self.secret.clone()),
            Arc::new(raw_client(self.transport.clone())?),
        )
    }

    /// Delegated Official Account web OAuth. This does not use or replace its
    /// authorizer API token; WeChat requires a component token at exchange time.
    pub fn authorizer_oauth(&self, app_id: &str) -> Result<OAuth, ApiError> {
        if app_id.trim().is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        OAuth::from_client(
            app_id.to_owned(),
            None,
            Arc::new(raw_client(self.transport.clone())?),
        )?
        .with_component(&self.app_id, self.component_access_token())
    }
}

#[derive(Default, Debug, Clone)]
pub struct PreAuthorizationOptions {
    pub auth_type: Option<u8>,
    pub category_id_list: Option<String>,
}

pub struct PreAuthorizationCode {
    code: String,
    expires_in: Duration,
    raw: Value,
}

impl fmt::Debug for PreAuthorizationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreAuthorizationCode")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

impl PreAuthorizationCode {
    pub fn code(&self) -> &str {
        &self.code
    }
    pub fn expires_in(&self) -> Duration {
        self.expires_in
    }

    /// Complete checked response, including the short-lived code.
    pub fn value(&self) -> &Value {
        &self.raw
    }
}

#[derive(Deserialize)]
struct PreAuthorizationResponse {
    pre_auth_code: Option<String>,
    expires_in: Option<u64>,
}

#[cfg(test)]
mod tests;
