use std::{error::Error, fmt, future::Future, sync::Arc, time::Duration};

use super::{AuthorizedCorp, SuiteTicketStore};
use crate::{
    callback::{
        CallbackConfig, CallbackError, CallbackFormat, CallbackQuery, CallbackReply,
        CallbackResponse, CallbackServer, Message,
    },
    kernel::ApiError,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContactChange {
    UserCreated,
    UserUpdated,
    UserDeleted,
    PartyCreated,
    PartyUpdated,
    PartyDeleted,
    UserTagUpdated,
    Unknown,
}

/// Dispatch keys preserve the distinction between `InfoType`, `ChangeType` and `Event`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenWorkEvent {
    SuiteTicket,
    AuthCreated,
    AuthChanged,
    AuthCancelled,
    ContactChanged(ContactChange),
    ShareAgentChanged,
    ResetPermanentCode,
    ChangeAppAdmin,
    Unknown,
}

impl OpenWorkEvent {
    pub fn from_message(message: &Message) -> Self {
        match message.get("InfoType") {
            Some("suite_ticket") => Self::SuiteTicket,
            Some("create_auth") => Self::AuthCreated,
            Some("change_auth") => Self::AuthChanged,
            Some("cancel_auth") => Self::AuthCancelled,
            Some("share_agent_change") => Self::ShareAgentChanged,
            Some("reset_permanent_code") => Self::ResetPermanentCode,
            Some("change_contact") => Self::ContactChanged(match message.get("ChangeType") {
                Some("create_user") => ContactChange::UserCreated,
                Some("update_user") => ContactChange::UserUpdated,
                Some("delete_user") => ContactChange::UserDeleted,
                Some("create_party") => ContactChange::PartyCreated,
                Some("update_party") => ContactChange::PartyUpdated,
                Some("delete_party") => ContactChange::PartyDeleted,
                Some("update_tag") => ContactChange::UserTagUpdated,
                _ => ContactChange::Unknown,
            }),
            _ if message.get("MsgType") == Some("event")
                && message.get("Event") == Some("change_app_admin") =>
            {
                Self::ChangeAppAdmin
            }
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum OpenWorkCallbackError {
    Callback(CallbackError),
    Api(ApiError),
    InvalidMessage,
    SuiteMismatch,
}

impl fmt::Display for OpenWorkCallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Callback(error) => write!(f, "{error}"),
            Self::Api(error) => write!(f, "{error}"),
            Self::InvalidMessage => f.write_str("invalid OpenWork event"),
            Self::SuiteMismatch => f.write_str("OpenWork suite mismatch"),
        }
    }
}

impl Error for OpenWorkCallbackError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Callback(e) => Some(e),
            Self::Api(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CallbackError> for OpenWorkCallbackError {
    fn from(error: CallbackError) -> Self {
        Self::Callback(error)
    }
}
impl From<ApiError> for OpenWorkCallbackError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

type EventHandler =
    Box<dyn Fn(&Message) -> Result<CallbackReply, OpenWorkCallbackError> + Send + Sync>;

/// Suite authorization callbacks with a separate provider-CorpID verification receiver.
/// Both paths require encrypted payloads and valid signatures. There is no receiver fallback.
pub struct OpenWorkServer {
    suite_id: String,
    suite: CallbackServer,
    tickets: Arc<dyn SuiteTicketStore>,
    handlers: Vec<(OpenWorkEvent, EventHandler)>,
}

impl fmt::Debug for OpenWorkServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenWorkServer").finish_non_exhaustive()
    }
}

impl OpenWorkServer {
    pub fn new(
        provider_corp_id: &str,
        suite_id: &str,
        token: &str,
        aes_key: &str,
        tickets: Arc<dyn SuiteTicketStore>,
    ) -> Result<Self, OpenWorkCallbackError> {
        Self::from_callback_configs(
            provider_corp_id,
            suite_id,
            CallbackConfig::new(token, Some(aes_key), provider_corp_id)?,
            CallbackConfig::new(token, Some(aes_key), suite_id)?,
            tickets,
        )
    }

    /// Use separate encrypted callback credentials. The challenge config must
    /// use the provider CorpID; the POST config must use the SuiteID.
    pub fn from_callback_configs(
        provider_corp_id: &str,
        suite_id: &str,
        provider_challenge: CallbackConfig,
        suite_events: CallbackConfig,
        tickets: Arc<dyn SuiteTicketStore>,
    ) -> Result<Self, OpenWorkCallbackError> {
        super::require_config(&[provider_corp_id, suite_id])?;
        if !provider_challenge.uses_receiver(provider_corp_id)
            || !suite_events.uses_receiver(suite_id)
        {
            return Err(CallbackError::InvalidConfiguration.into());
        }
        Ok(Self {
            suite_id: suite_id.to_owned(),
            suite: CallbackServer::new(suite_events, CallbackFormat::Xml)
                .encrypted_only()
                .with_challenge_config(provider_challenge)?,
            tickets,
            handlers: Vec::new(),
        })
    }

    /// WeCom's suite callback URL challenge uses the provider CorpID, not the SuiteID.
    pub fn verify_url(&self, query: &CallbackQuery) -> Result<String, OpenWorkCallbackError> {
        Ok(self.suite.verify_url(query)?)
    }

    /// Verify/decrypt a suite event and store a pushed ticket only after validating its SuiteID.
    /// Other events are returned intact for caller-managed authorization persistence/revocation.
    pub fn decode(
        &self,
        query: &CallbackQuery,
        body: &[u8],
    ) -> Result<Message, OpenWorkCallbackError> {
        let message = self.suite.decode(query, body)?;
        if let Some(suite_id) = message.get("SuiteId") {
            if suite_id != self.suite_id {
                return Err(OpenWorkCallbackError::SuiteMismatch);
            }
        }
        if OpenWorkEvent::from_message(&message) == OpenWorkEvent::SuiteTicket {
            if message.get("SuiteId") != Some(self.suite_id.as_str()) {
                return Err(OpenWorkCallbackError::SuiteMismatch);
            }
            let ticket = message
                .get("SuiteTicket")
                .filter(|ticket| !ticket.trim().is_empty())
                .ok_or(OpenWorkCallbackError::InvalidMessage)?;
            self.tickets.set(ticket, Duration::from_secs(1800))?;
        }
        Ok(message)
    }

    /// Observe verified events. Failure prevents acknowledgement so WeCom can retry.
    /// Callers should make their persistence handlers idempotent.
    pub fn on_event<F>(&mut self, event: OpenWorkEvent, handler: F) -> &mut Self
    where
        F: Fn(&Message) -> Result<(), ApiError> + Send + Sync + 'static,
    {
        self.on_event_reply(event, move |message| {
            handler(message)?;
            Ok(CallbackReply::Continue)
        })
    }

    /// Reply to a verified suite event. The first terminal reply stops dispatch;
    /// text and structured replies are encrypted for the suite receiver.
    pub fn on_event_reply<F>(&mut self, event: OpenWorkEvent, handler: F) -> &mut Self
    where
        F: Fn(&Message) -> Result<CallbackReply, OpenWorkCallbackError> + Send + Sync + 'static,
    {
        self.handlers.push((event, Box::new(handler)));
        self
    }

    /// Dispatch a verified suite callback, acknowledging with `success` when
    /// all matching handlers continue without a reply. Authorized corp data
    /// callbacks still use `AuthorizedCorp::callback_server`.
    pub fn serve(
        &self,
        query: &CallbackQuery,
        body: &[u8],
    ) -> Result<CallbackResponse, OpenWorkCallbackError> {
        if query.echostr.is_some() {
            return Ok(self.suite.serve(query, body)?);
        }
        let message = self.decode(query, body)?;
        Ok(self.suite.reply(&message, self.dispatch(&message)?)?)
    }

    fn dispatch(&self, message: &Message) -> Result<CallbackReply, OpenWorkCallbackError> {
        let event = OpenWorkEvent::from_message(message);
        for (kind, handler) in &self.handlers {
            if *kind == event {
                let reply = handler(message)?;
                if !matches!(reply, CallbackReply::Continue) {
                    return Ok(reply);
                }
            }
        }
        Ok(CallbackReply::Continue)
    }

    /// Serve a bounded HTTP callback, including verified suite-ticket updates.
    pub async fn serve_http<B>(
        &self,
        request: http::Request<B>,
    ) -> Result<crate::webhook::HttpReply, crate::webhook::WebhookError<OpenWorkCallbackError>>
    where
        B: http_body::Body<Data = bytes::Bytes>,
        B::Error: Into<Box<dyn Error + Send + Sync>>,
    {
        self.serve_http_with(request, |_| async { Ok(CallbackReply::Continue) })
            .await
    }

    /// Process a verified suite POST asynchronously before replying. Ticket
    /// storage and registered handlers run first. Challenges, verification
    /// failures and terminal handler replies skip the async handler.
    pub async fn serve_http_with<B, Fut>(
        &self,
        request: http::Request<B>,
        handle: impl FnOnce(Message) -> Fut,
    ) -> Result<crate::webhook::HttpReply, crate::webhook::WebhookError<OpenWorkCallbackError>>
    where
        B: http_body::Body<Data = bytes::Bytes>,
        B::Error: Into<Box<dyn Error + Send + Sync>>,
        Fut: Future<Output = Result<CallbackReply, OpenWorkCallbackError>>,
    {
        crate::webhook::serve_callback(
            request,
            |query| self.verify_url(query),
            |query, body| async move {
                let message = self.decode(&query, &body)?;
                let mut reply = self.dispatch(&message)?;
                if matches!(reply, CallbackReply::Continue) {
                    reply = handle(message.clone()).await?;
                }
                self.suite.reply(&message, reply).map_err(Into::into)
            },
        )
        .await
    }
}

impl AuthorizedCorp {
    /// Application messages use the authorized corporation as receiver, not the provider or suite.
    pub fn callback_server(
        &self,
        token: &str,
        aes_key: &str,
    ) -> Result<CallbackServer, CallbackError> {
        Ok(CallbackServer::work(
            CallbackConfig::new(token, Some(aes_key), self.corp_id())?,
            CallbackFormat::Xml,
        ))
    }
}
