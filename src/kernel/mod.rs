//! Shared HTTP, token, and response primitives for WeChat applications.

mod client;
pub(crate) mod js_sdk;
mod multipart;
pub(crate) mod oauth;
mod retry;
mod stream;
mod token;

pub use client::{
    ApiClient, ApiResponse, HttpRequest, HttpResponse, RequestOptions, Transport, UploadBody,
};
pub use multipart::Multipart;
pub use reqwest::{header, Method, StatusCode, Url};
pub use retry::{RetryAttempt, RetryOptions, RetryResponse, RetryTransport};
pub use stream::{StreamingBody, StreamingResponse};
pub use token::{FixedToken, Token, TokenCache, TokenProvider};

pub(crate) use client::ReqwestTransport;

/// Errors from HTTP, credential acquisition, and upstream API envelopes.
/// URLs, credential values, and server-supplied messages are deliberately omitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiError {
    InvalidConfiguration,
    InvalidRequest,
    ClientInitialization,
    Transport,
    UploadUnsupported,
    HttpStatus(u16),
    WeChat(i64),
    /// WeChat reported a failure without a nonzero numeric error code.
    WeChatFailure,
    InvalidResponse,
    MissingTicket,
    AuthorizationChanged,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration => f.write_str("invalid WeChat configuration"),
            Self::InvalidRequest => f.write_str("invalid WeChat request"),
            Self::ClientInitialization => f.write_str("could not initialize the HTTP client"),
            Self::Transport => f.write_str("could not reach the WeChat API"),
            Self::UploadUnsupported => {
                f.write_str("the HTTP transport does not support streaming uploads")
            }
            Self::HttpStatus(status) => write!(f, "WeChat returned HTTP {status}"),
            Self::WeChat(code) => write!(f, "WeChat returned error code {code}"),
            Self::WeChatFailure => f.write_str("WeChat reported a failure without an error code"),
            Self::InvalidResponse => f.write_str("invalid WeChat response"),
            Self::MissingTicket => f.write_str("no WeChat verification ticket is available"),
            Self::AuthorizationChanged => f.write_str("the WeChat authorization has changed"),
        }
    }
}

impl std::error::Error for ApiError {}
