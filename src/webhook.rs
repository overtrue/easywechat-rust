//! Adapters for Rust HTTP frameworks that use the `http` and `http-body` crates.
//!
//! Route the original request to the callback server for your product. Use
//! [`CallbackServer::serve_http_with`](crate::callback::CallbackServer::serve_http_with)
//! to await application work before acknowledging a POST, or
//! [`Merchant::serve_v3_http`](crate::pay::Merchant::serve_v3_http) for Pay v3
//! notifications. Return the adapter's HTTP response on success.
//!
//! ```no_run
//! use bytes::Bytes;
//! use wekit::{callback::{CallbackError, CallbackServer}, webhook::{HttpReply, WebhookError}};
//! use http::Request;
//! use http_body_util::Full;
//!
//! async fn webhook(
//!     server: &CallbackServer,
//!     request: Request<Full<Bytes>>,
//! ) -> Result<HttpReply, WebhookError<CallbackError>> {
//!     server.serve_http(request).await
//! }
//! ```

use std::future::Future;

use bytes::Bytes;
use http::{Method, Request, Response};
use http_body::Body;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use thiserror::Error;

use crate::callback::{CallbackError, CallbackQuery, CallbackResponse};

/// A complete callback response suitable for an `http-body` server.
pub type HttpReply = Response<Full<Bytes>>;

/// Transport and protocol errors remain distinguishable for the framework to map.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebhookError<E> {
    #[error("unsupported webhook method")]
    MethodNotAllowed,
    #[error("webhook body exceeds the size limit")]
    BodyTooLarge,
    #[error("could not read the webhook body")]
    BodyRead,
    #[error(transparent)]
    Protocol(E),
}

pub(crate) const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Read a POST without altering its bytes, for use with a product's callback decoder.
pub async fn read_post<B>(
    request: Request<B>,
) -> Result<Request<Bytes>, WebhookError<std::convert::Infallible>>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    read_post_with_error(request).await
}

pub(crate) async fn read_post_with_error<B, E>(
    request: Request<B>,
) -> Result<Request<Bytes>, WebhookError<E>>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if request.method() != Method::POST {
        return Err(WebhookError::MethodNotAllowed);
    }
    let (parts, body) = request.into_parts();
    let body = Limited::new(body, MAX_BODY_BYTES)
        .collect()
        .await
        .map_err(|error| {
            if error.is::<LengthLimitError>() {
                WebhookError::BodyTooLarge
            } else {
                WebhookError::BodyRead
            }
        })?;
    Ok(Request::from_parts(parts, body.to_bytes()))
}

pub(crate) async fn serve_callback<B, E, Fut>(
    request: Request<B>,
    verify_url: impl FnOnce(&CallbackQuery) -> Result<String, E>,
    handle: impl FnOnce(CallbackQuery, Bytes) -> Fut,
) -> Result<HttpReply, WebhookError<E>>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    E: From<CallbackError>,
    Fut: Future<Output = Result<CallbackResponse, E>>,
{
    if !matches!(*request.method(), Method::GET | Method::POST) {
        return Err(WebhookError::MethodNotAllowed);
    }
    let invalid_query = || WebhookError::Protocol(E::from(CallbackError::InvalidQuery));
    let query = CallbackQuery::from_query_string(request.uri().query().unwrap_or_default())
        .map_err(|_| invalid_query())?;
    let is_get = request.method() == Method::GET;
    if is_get != query.echostr.is_some() {
        return Err(invalid_query());
    }
    let reply = if is_get {
        verify_url(&query).map(|echo| CallbackResponse::ok("text/plain; charset=utf-8", echo))
    } else {
        let request = read_post_with_error(request).await?;
        handle(query, request.into_body()).await
    };
    reply
        .map_err(WebhookError::Protocol)?
        .into_http()
        .map_err(|error| WebhookError::Protocol(E::from(error)))
}
