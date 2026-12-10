//! WeChat and WeCom webhook verification, decoding and passive replies.
//!
//! Frameworks can deserialize their query parameters into [`CallbackQuery`], then
//! pass the raw body to [`CallbackServer::serve`]. Separate GET and POST routes can
//! use [`CallbackServer::verify_url`] and [`CallbackServer::decode`] directly.

mod crypto;
mod wire;

#[cfg(test)]
mod tests;

use std::{error::Error, fmt, future::Future, sync::Arc};

use serde::Deserialize;
use serde_json::{json, Value};

pub use crypto::{sorted_sha1, CallbackConfig, EncryptedPayload, Encryptor};

/// A callback failure. Errors never contain credentials, query values or payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallbackError {
    InvalidConfiguration,
    InvalidQuery,
    InvalidSignature,
    EncryptionRequired,
    InvalidCiphertext,
    ReceiverMismatch,
    InvalidMessage,
    InvalidReply,
    RandomnessUnavailable,
    ClockUnavailable,
    /// The application could not process a decoded callback.
    HandlerFailed,
}

impl fmt::Display for CallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfiguration => "invalid callback configuration",
            Self::InvalidQuery => "missing or invalid callback query parameter",
            Self::InvalidSignature => "invalid callback signature",
            Self::EncryptionRequired => "encrypted callback required",
            Self::InvalidCiphertext => "invalid callback ciphertext",
            Self::ReceiverMismatch => "callback receiver does not match",
            Self::InvalidMessage => "invalid callback message",
            Self::InvalidReply => "invalid callback reply",
            Self::RandomnessUnavailable => "callback randomness unavailable",
            Self::ClockUnavailable => "callback clock unavailable",
            Self::HandlerFailed => "callback handler failed",
        })
    }
}

impl Error for CallbackError {}

/// Output format for structured replies. Incoming messages can be XML or JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackFormat {
    Xml,
    Json,
}

impl CallbackFormat {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Xml => "application/xml",
            Self::Json => "application/json",
        }
    }
}

/// URL-decoded query values. Decode percent escapes once, before verification.
#[derive(Clone, Default, Deserialize)]
pub struct CallbackQuery {
    pub signature: Option<String>,
    pub msg_signature: Option<String>,
    pub timestamp: Option<String>,
    pub nonce: Option<String>,
    pub echostr: Option<String>,
    pub encrypt_type: Option<String>,
}

impl fmt::Debug for CallbackQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackQuery").finish_non_exhaustive()
    }
}

impl CallbackQuery {
    /// Parse a raw URL query, decoding percent escapes and rejecting duplicate signed fields.
    pub fn from_query_string(query: &str) -> Result<Self, CallbackError> {
        serde_urlencoded::from_str(query).map_err(|_| CallbackError::InvalidQuery)
    }

    fn signing_fields(&self, encrypted: bool) -> Result<(&str, &str, &str), CallbackError> {
        let signature = if encrypted {
            self.msg_signature.as_deref()
        } else {
            self.signature.as_deref()
        };
        Ok((
            signature.ok_or(CallbackError::InvalidSignature)?,
            self.nonce.as_deref().ok_or(CallbackError::InvalidQuery)?,
            self.timestamp
                .as_deref()
                .ok_or(CallbackError::InvalidQuery)?,
        ))
    }
}

/// A decoded payload from a signature-verified request. Only encrypted requests
/// authenticate the body; their unsigned outer-envelope fields are discarded.
#[derive(Clone)]
pub struct Message {
    value: Arc<Value>,
    format: CallbackFormat,
    encrypted: bool,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("format", &self.format)
            .field("encrypted", &self.encrypted)
            .finish_non_exhaustive()
    }
}

impl Message {
    /// A top-level string field, using its exact wire name.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.value.get(key)?.as_str()
    }

    /// Full decoded data, including nested objects, repeated XML elements and JSON numbers.
    pub fn value(&self) -> &Value {
        &self.value
    }

    pub fn format(&self) -> CallbackFormat {
        self.format
    }

    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    pub fn message_type(&self) -> Option<&str> {
        self.get("MsgType").or_else(|| self.get("msgtype"))
    }

    /// Event name, including OpenPlatform/OpenWork `InfoType` notifications
    /// and Work bot JSON events.
    pub fn event(&self) -> Option<&str> {
        self.get("InfoType")
            .or_else(|| self.get("Event"))
            .or_else(|| self.get("event_type"))
            .or_else(|| self.value.get("event")?.get("eventtype")?.as_str())
    }
}

/// Framework-neutral HTTP response. Adapt these fields to the host framework.
#[derive(Clone, PartialEq, Eq)]
pub struct CallbackResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

impl fmt::Debug for CallbackResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackResponse")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl CallbackResponse {
    pub(crate) fn ok(content_type: &'static str, body: impl Into<String>) -> Self {
        Self {
            status: 200,
            content_type,
            body: body.into(),
        }
    }

    /// Convert a passive reply to a response usable by Hyper or any `http-body` server.
    pub fn into_http(self) -> Result<crate::webhook::HttpReply, CallbackError> {
        http::Response::builder()
            .status(self.status)
            .header(http::header::CONTENT_TYPE, self.content_type)
            .body(http_body_util::Full::new(self.body.into()))
            .map_err(|_| CallbackError::InvalidReply)
    }
}

/// Handler result. The first matching handler that returns a reply stops dispatch.
#[derive(Clone, PartialEq, Eq)]
pub enum CallbackReply {
    Continue,
    Acknowledge,
    Text(String),
    /// A passive reply with its protocol field names. Repeated XML siblings are
    /// expressed as arrays, e.g. `{"Articles": {"item": [...]}}`.
    Structured(Value),
    /// Return an already constructed HTTP response as-is.
    Response(CallbackResponse),
}

impl fmt::Debug for CallbackReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Continue => "Continue",
            Self::Acknowledge => "Acknowledge",
            Self::Text(_) => "Text(..)",
            Self::Structured(_) => "Structured(..)",
            Self::Response(_) => "Response(..)",
        })
    }
}

type Handler = Arc<dyn Fn(&Message) -> Result<CallbackReply, CallbackError> + Send + Sync>;

#[derive(Clone)]
enum Challenge {
    Plain,
    Encrypted,
    Separate(CallbackConfig),
}

/// Reusable callback endpoint with ordered, synchronous handlers.
#[derive(Clone)]
pub struct CallbackServer {
    config: CallbackConfig,
    format: CallbackFormat,
    encrypted_only: bool,
    challenge: Challenge,
    acknowledgement: &'static str,
    handlers: Vec<Handler>,
}

impl fmt::Debug for CallbackServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackServer")
            .field("format", &self.format)
            .field("encrypted_only", &self.encrypted_only)
            .finish_non_exhaustive()
    }
}

impl CallbackServer {
    /// Serve a Hyper/Axum-style request with a bounded body and method-aware challenge routing.
    pub async fn serve_http<B>(
        &self,
        request: http::Request<B>,
    ) -> Result<crate::webhook::HttpReply, crate::webhook::WebhookError<CallbackError>>
    where
        B: http_body::Body<Data = bytes::Bytes>,
        B::Error: Into<Box<dyn Error + Send + Sync>>,
    {
        self.serve_http_with(request, |_| async { Ok(CallbackReply::Continue) })
            .await
    }

    /// Process a decoded POST with an async handler before replying. Existing
    /// registered handlers run first; the async handler runs if they all continue.
    /// The handler is skipped for GET challenges and verification failures.
    /// Return [`CallbackError::HandlerFailed`] if application processing fails.
    pub async fn serve_http_with<B, Fut>(
        &self,
        request: http::Request<B>,
        handle: impl FnOnce(Message) -> Fut,
    ) -> Result<crate::webhook::HttpReply, crate::webhook::WebhookError<CallbackError>>
    where
        B: http_body::Body<Data = bytes::Bytes>,
        B::Error: Into<Box<dyn Error + Send + Sync>>,
        Fut: Future<Output = Result<CallbackReply, CallbackError>>,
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
                self.reply(&message, reply)
            },
        )
        .await
    }

    /// Official Account and MiniApp defaults: signed plaintext URL challenge,
    /// plaintext/compatible POSTs and a `success` acknowledgement.
    pub fn new(config: CallbackConfig, format: CallbackFormat) -> Self {
        Self {
            config,
            format,
            encrypted_only: false,
            challenge: Challenge::Plain,
            acknowledgement: "success",
            handlers: Vec::new(),
        }
    }

    /// Work endpoint: encrypted challenge and POSTs, `SUCCESS` acknowledgement.
    /// Select the corporation ID for app callbacks, or the empty receiver ID
    /// for intelligent-bot callbacks whose protocol requires it.
    pub fn work(config: CallbackConfig, format: CallbackFormat) -> Self {
        Self {
            challenge: Challenge::Encrypted,
            acknowledgement: "SUCCESS",
            ..Self::new(config, format).encrypted_only()
        }
    }

    /// Require authenticated ciphertext on POST; leaves the URL challenge mode
    /// unchanged. Use with OpenPlatform and with OA/MiniApp in secure mode.
    #[must_use]
    pub fn encrypted_only(mut self) -> Self {
        self.encrypted_only = true;
        self
    }

    /// OpenWork: use separate provider credentials and receiver policy for the
    /// encrypted URL challenge while retaining this server's POST credentials.
    pub fn with_challenge_config(mut self, config: CallbackConfig) -> Result<Self, CallbackError> {
        if !config.has_aes_key() {
            return Err(CallbackError::InvalidConfiguration);
        }
        self.challenge = Challenge::Separate(config);
        Ok(self)
    }

    /// Verify the configured GET challenge. The returned string must be sent
    /// verbatim, without JSON quoting, whitespace or a trailing newline.
    pub fn verify_url(&self, query: &CallbackQuery) -> Result<String, CallbackError> {
        let echo = query
            .echostr
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(CallbackError::InvalidQuery)?;
        let decrypt = |config: &CallbackConfig| {
            let (signature, nonce, timestamp) = query.signing_fields(true)?;
            config.decrypt(echo, signature, nonce, timestamp)
        };
        match &self.challenge {
            Challenge::Plain => {
                let (signature, nonce, timestamp) = query.signing_fields(false)?;
                self.config.verify_plain(signature, nonce, timestamp)?;
                Ok(echo.to_owned())
            }
            Challenge::Encrypted => decrypt(&self.config),
            Challenge::Separate(config) => decrypt(config),
        }
    }

    /// Verify and decode a POST. The plaintext signature does not cover the
    /// body; require encryption if the body itself needs authentication.
    pub fn decode(&self, query: &CallbackQuery, body: &[u8]) -> Result<Message, CallbackError> {
        let (format, value) = wire::parse(body)?;
        let ciphertext = match (value.get("Encrypt"), value.get("encrypt")) {
            (Some(_), Some(_)) => return Err(CallbackError::InvalidMessage),
            (Some(value), None) | (None, Some(value)) => Some(
                value
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or(CallbackError::InvalidMessage)?,
            ),
            (None, None) => None,
        };
        if let Some(ciphertext) = ciphertext {
            let (signature, nonce, timestamp) = query.signing_fields(true)?;
            let plaintext = self
                .config
                .decrypt(ciphertext, signature, nonce, timestamp)?;
            let (format, value) = wire::parse(plaintext.as_bytes())?;
            return Ok(Message {
                value: Arc::new(value),
                format,
                encrypted: true,
            });
        }
        if self.encrypted_only
            || query.encrypt_type.as_deref() == Some("aes")
            || query.msg_signature.is_some()
        {
            return Err(CallbackError::EncryptionRequired);
        }
        let (signature, nonce, timestamp) = query.signing_fields(false)?;
        self.config.verify_plain(signature, nonce, timestamp)?;
        Ok(Message {
            value: Arc::new(value),
            format,
            encrypted: false,
        })
    }

    /// Register a handler for any decoded message.
    pub fn on(
        &mut self,
        handler: impl Fn(&Message) -> Result<CallbackReply, CallbackError> + Send + Sync + 'static,
    ) -> &mut Self {
        self.handlers.push(Arc::new(handler));
        self
    }

    /// Register a handler for a wire `MsgType` / `msgtype` value.
    pub fn on_message(
        &mut self,
        kind: impl Into<String>,
        handler: impl Fn(&Message) -> Result<CallbackReply, CallbackError> + Send + Sync + 'static,
    ) -> &mut Self {
        let kind = kind.into();
        self.on_matching(
            move |message| message.message_type() == Some(kind.as_str()),
            handler,
        )
    }

    /// Register a handler for an event or authorization notification name.
    pub fn on_event(
        &mut self,
        event: impl Into<String>,
        handler: impl Fn(&Message) -> Result<CallbackReply, CallbackError> + Send + Sync + 'static,
    ) -> &mut Self {
        let event = event.into();
        self.on_matching(
            move |message| message.event() == Some(event.as_str()),
            handler,
        )
    }

    /// Register a handler with a predicate, such as an event plus its `ChangeType`.
    pub fn on_matching(
        &mut self,
        matches: impl Fn(&Message) -> bool + Send + Sync + 'static,
        handler: impl Fn(&Message) -> Result<CallbackReply, CallbackError> + Send + Sync + 'static,
    ) -> &mut Self {
        self.on(move |message| {
            if matches(message) {
                handler(message)
            } else {
                Ok(CallbackReply::Continue)
            }
        })
    }

    /// Serve a URL challenge (`echostr` present) or dispatch a decoded POST.
    pub fn serve(
        &self,
        query: &CallbackQuery,
        body: &[u8],
    ) -> Result<CallbackResponse, CallbackError> {
        if query.echostr.is_some() {
            return Ok(CallbackResponse::ok(
                "text/plain; charset=utf-8",
                self.verify_url(query)?,
            ));
        }
        let message = self.decode(query, body)?;
        self.reply(&message, self.dispatch(&message)?)
    }

    fn dispatch(&self, message: &Message) -> Result<CallbackReply, CallbackError> {
        for handler in &self.handlers {
            let reply = handler(message)?;
            if !matches!(reply, CallbackReply::Continue) {
                return Ok(reply);
            }
        }
        Ok(CallbackReply::Continue)
    }

    /// The endpoint's unencrypted success acknowledgement.
    pub fn acknowledge(&self) -> CallbackResponse {
        CallbackResponse::ok("text/plain; charset=utf-8", self.acknowledgement)
    }

    /// Build a passive reply after manual decoding. XML fills in the addressing
    /// and creation time when omitted; JSON uses the fields supplied by the caller.
    /// With an AES key configured, structured and text replies are encrypted.
    pub fn reply(
        &self,
        message: &Message,
        reply: CallbackReply,
    ) -> Result<CallbackResponse, CallbackError> {
        let value = match reply {
            CallbackReply::Continue | CallbackReply::Acknowledge => return Ok(self.acknowledge()),
            CallbackReply::Response(response) => return Ok(response),
            CallbackReply::Text(text) => match self.format {
                CallbackFormat::Xml => json!({"MsgType": "text", "Content": text}),
                CallbackFormat::Json => json!({"msgtype": "text", "text": {"content": text}}),
            },
            CallbackReply::Structured(value) => value,
        };
        let Value::Object(mut fields) = value else {
            return Err(CallbackError::InvalidReply);
        };
        let kind = match self.format {
            CallbackFormat::Xml => "MsgType",
            CallbackFormat::Json => "msgtype",
        };
        if fields
            .get(kind)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .is_none()
        {
            return Err(CallbackError::InvalidReply);
        }
        if self.format == CallbackFormat::Xml {
            for (reply_field, incoming_field) in [
                ("ToUserName", "FromUserName"),
                ("FromUserName", "ToUserName"),
            ] {
                if let Some(value) = message.get(incoming_field) {
                    fields
                        .entry(reply_field)
                        .or_insert_with(|| Value::from(value));
                }
            }
            if !fields.contains_key("CreateTime") {
                fields.insert("CreateTime".into(), Value::from(crypto::timestamp()?));
            }
        }
        let plaintext = wire::serialize(self.format, &fields)?;
        let body = if self.config.has_aes_key() {
            self.config.encrypt(&plaintext, self.format)?
        } else {
            plaintext
        };
        Ok(CallbackResponse::ok(self.format.content_type(), body))
    }
}
