use std::{
    collections::BTreeMap,
    future::Future,
    sync::Arc,
    time::{Duration, SystemTime},
};

use async_trait::async_trait;
use http::{HeaderMap, Method, StatusCode};

use super::{ApiError, HttpRequest, HttpResponse, StreamingResponse, Transport, UploadBody};

/// Options for [`ApiClient::retry`](super::ApiClient::retry). The defaults mirror
/// EasyWeChat's HTTP status, transport error, and backoff rules for replayable requests.
#[derive(Clone, Debug)]
pub struct RetryOptions {
    /// Retries after the initial attempt, excluding a credential refresh.
    pub max_retries: u32,
    /// HTTP statuses eligible for retry, subject to method and request restrictions.
    pub status_codes: Vec<StatusCode>,
    /// Allowed methods for a status in [`Self::status_codes`]. A missing entry
    /// allows any otherwise eligible method; an empty list matches no method.
    /// Non-read methods still require a per-request opt-in on buffered requests.
    pub status_methods: BTreeMap<StatusCode, Vec<Method>>,
    /// Enable retries for [`ApiError::Transport`] before a response is returned.
    pub retry_transport_errors: bool,
    /// Allowed methods for transport errors (Symfony's status `0` rule).
    /// Defaults to GET, HEAD, PUT, DELETE, OPTIONS, and TRACE. `None` allows
    /// any otherwise eligible method; `Some(vec![])` matches no method.
    /// [`Self::retry_transport_errors`] and per-request replay limits still apply.
    pub transport_error_methods: Option<Vec<Method>>,
    pub initial_delay: Duration,
    /// Each retry multiplies the delay by this factor. Must be finite and at least 1.
    pub multiplier: f64,
    /// Caps calculated backoff. A valid `Retry-After` takes precedence.
    pub max_delay: Option<Duration>,
    /// Fraction of the calculated delay to randomly add or subtract, in `0..=1`.
    pub jitter: f64,
}

impl Default for RetryOptions {
    fn default() -> Self {
        const IDEMPOTENT_METHODS: [Method; 6] = [
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
            Method::TRACE,
        ];
        Self {
            max_retries: 3,
            status_codes: vec![
                StatusCode::LOCKED,
                StatusCode::TOO_EARLY,
                StatusCode::TOO_MANY_REQUESTS,
                StatusCode::INTERNAL_SERVER_ERROR,
                StatusCode::BAD_GATEWAY,
                StatusCode::SERVICE_UNAVAILABLE,
                StatusCode::GATEWAY_TIMEOUT,
                StatusCode::INSUFFICIENT_STORAGE,
                StatusCode::NOT_EXTENDED,
            ],
            status_methods: [
                StatusCode::INTERNAL_SERVER_ERROR,
                StatusCode::GATEWAY_TIMEOUT,
                StatusCode::INSUFFICIENT_STORAGE,
                StatusCode::NOT_EXTENDED,
            ]
            .into_iter()
            .map(|status| (status, IDEMPOTENT_METHODS.to_vec()))
            .collect(),
            retry_transport_errors: true,
            transport_error_methods: Some(IDEMPOTENT_METHODS.to_vec()),
            initial_delay: Duration::from_secs(1),
            multiplier: 2.0,
            max_delay: None,
            jitter: 0.1,
        }
    }
}

/// A potentially retryable attempt offered to a custom policy. The path
/// excludes the origin and query string, including SDK-injected credentials.
pub struct RetryAttempt<'a> {
    /// Zero on the first attempt, counting transient retries only.
    pub index: u32,
    pub method: &'a Method,
    pub path: &'a str,
    pub outcome: Result<RetryResponse<'a>, ApiError>,
}

/// Response information available before the client returns a result.
pub struct RetryResponse<'a> {
    pub status: StatusCode,
    pub headers: &'a HeaderMap,
    /// Present for buffered requests only. May contain sensitive data.
    pub body: Option<&'a [u8]>,
}

type Strategy = dyn Fn(RetryAttempt<'_>) -> Option<Duration> + Send + Sync;

pub(super) struct RetryPolicy {
    max_retries: u32,
    strategy: Box<Strategy>,
}

impl RetryPolicy {
    pub(super) fn new(
        max_retries: u32,
        strategy: impl Fn(RetryAttempt<'_>) -> Option<Duration> + Send + Sync + 'static,
    ) -> Self {
        Self {
            max_retries,
            strategy: Box::new(strategy),
        }
    }

    pub(super) fn configured(options: RetryOptions) -> Result<Self, ApiError> {
        if !options.multiplier.is_finite()
            || options.multiplier < 1.0
            || !(0.0..=1.0).contains(&options.jitter)
        {
            return Err(ApiError::InvalidConfiguration);
        }
        Ok(Self::new(options.max_retries, move |attempt| {
            match attempt.outcome {
                Ok(response) if options.matches_status(response.status, attempt.method) => {
                    if let Some(delay) = retry_after(response.headers, SystemTime::now()) {
                        return Some(delay);
                    }
                }
                Err(ApiError::Transport) if options.matches_transport_error(attempt.method) => (),
                _ => return None,
            }
            Some(options.backoff(attempt.index))
        }))
    }

    pub(super) fn custom(
        max_retries: u32,
        strategy: impl Fn(RetryAttempt<'_>) -> Option<Duration> + Send + Sync + 'static,
    ) -> Self {
        Self::new(max_retries, move |attempt| {
            let headers = attempt
                .outcome
                .as_ref()
                .ok()
                .map(|response| response.headers);
            let delay = strategy(attempt)?;
            Some(
                headers
                    .and_then(|headers| retry_after(headers, SystemTime::now()))
                    .unwrap_or(delay),
            )
        })
    }

    pub(super) fn delay(
        &self,
        index: u32,
        request: &HttpRequest,
        outcome: Result<RetryResponse<'_>, ApiError>,
    ) -> Option<Duration> {
        if index >= self.max_retries {
            return None;
        }
        (self.strategy)(RetryAttempt {
            index,
            method: &request.method,
            path: request.url.path(),
            outcome,
        })
    }

    pub(super) fn reads(max_retries: u32) -> Self {
        Self::new(max_retries, |attempt| {
            let retry_after = match attempt.outcome {
                Ok(RetryResponse {
                    status:
                        StatusCode::TOO_MANY_REQUESTS
                        | StatusCode::BAD_GATEWAY
                        | StatusCode::SERVICE_UNAVAILABLE
                        | StatusCode::GATEWAY_TIMEOUT,
                    headers,
                    ..
                }) => retry_after(headers, SystemTime::now()).unwrap_or_default(),
                Err(ApiError::Transport) => Duration::ZERO,
                _ => return None,
            };
            let backoff = Duration::from_secs((1_u64 << attempt.index.min(5)).min(30));
            (retry_after <= Duration::from_secs(60)).then(|| backoff.max(retry_after))
        })
    }
}

impl RetryOptions {
    fn matches_status(&self, status: StatusCode, method: &Method) -> bool {
        self.status_codes.contains(&status)
            && self
                .status_methods
                .get(&status)
                .is_none_or(|methods| methods.contains(method))
    }

    fn matches_transport_error(&self, method: &Method) -> bool {
        self.retry_transport_errors
            && self
                .transport_error_methods
                .as_ref()
                .is_none_or(|methods| methods.contains(method))
    }

    fn backoff(&self, index: u32) -> Duration {
        if self.initial_delay.is_zero() {
            return Duration::ZERO;
        }
        let mut seconds = self.initial_delay.as_secs_f64() * self.multiplier.powf(f64::from(index));
        if self.jitter > 0.0 && seconds.is_finite() {
            let mut random = [0; 4];
            if getrandom::getrandom(&mut random).is_ok() {
                let unit = f64::from(u32::from_le_bytes(random)) / f64::from(u32::MAX);
                seconds *= 1.0 + (2.0 * unit - 1.0) * self.jitter;
            }
        }
        Duration::try_from_secs_f64(seconds)
            .unwrap_or(Duration::MAX)
            .min(self.max_delay.unwrap_or(Duration::MAX))
    }
}

fn retry_after(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    let value = headers
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or_default())
}

pub(super) fn is_read(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
}

/// Opt-in HTTP retries for read requests. Does not retry uploads, writes or
/// errors reported while reading an already-returned streaming body.
pub struct RetryTransport {
    inner: Arc<dyn Transport>,
    policy: RetryPolicy,
}

impl RetryTransport {
    /// Retry GET and HEAD on 429, 502, 503, 504, or a transport error. Wait one
    /// second before the first retry, doubling to a maximum of thirty seconds.
    /// A Retry-After header can extend the delay up to one minute;
    /// longer waits are left to the caller.
    pub fn reads(inner: Arc<dyn Transport>, max_retries: u32) -> Self {
        Self {
            inner,
            policy: RetryPolicy::reads(max_retries),
        }
    }

    /// Choose the delay or decline a GET/HEAD retry after each attempt. The
    /// first failed attempt has index 0. Status and headers are available
    /// without reading a streaming response body.
    pub fn with_policy(
        inner: Arc<dyn Transport>,
        max_retries: u32,
        delay: impl Fn(u32, Result<(StatusCode, &HeaderMap), ApiError>) -> Option<Duration>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Self {
            inner,
            policy: RetryPolicy::new(max_retries, move |attempt| {
                delay(
                    attempt.index,
                    attempt
                        .outcome
                        .map(|response| (response.status, response.headers)),
                )
            }),
        }
    }

    async fn send_with<T, Fut: Future<Output = Result<T, ApiError>>>(
        &self,
        request: HttpRequest,
        send: impl Fn(HttpRequest) -> Fut,
        describe: impl Fn(&T) -> (StatusCode, &HeaderMap),
    ) -> Result<T, ApiError> {
        if is_read(&request.method) {
            for attempt in 0..self.policy.max_retries {
                let response = send(request.clone()).await;
                let Some(delay) = self.policy.delay(
                    attempt,
                    &request,
                    response
                        .as_ref()
                        .map(|response| {
                            let (status, headers) = describe(response);
                            RetryResponse {
                                status,
                                headers,
                                body: None,
                            }
                        })
                        .map_err(|error| *error),
                ) else {
                    return response;
                };
                drop(response);
                tokio::time::sleep(delay).await;
            }
        }
        send(request).await
    }
}

#[async_trait]
impl Transport for RetryTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        self.send_with(
            request,
            |request| self.inner.send(request),
            |response| (response.status, &response.headers),
        )
        .await
    }

    async fn send_stream(&self, request: HttpRequest) -> Result<StreamingResponse, ApiError> {
        self.send_with(
            request,
            |request| self.inner.send_stream(request),
            |response| (response.status(), response.headers()),
        )
        .await
    }

    async fn send_upload(
        &self,
        request: HttpRequest<UploadBody>,
    ) -> Result<HttpResponse, ApiError> {
        self.inner.send_upload(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn default_http_status_rules_match_symfony_methods() {
        let options = RetryOptions::default();
        for status in [423, 425, 429, 500, 502, 503, 504, 507, 510] {
            let idempotent_only = matches!(status, 500 | 504 | 507 | 510);
            let status = StatusCode::from_u16(status).unwrap();
            for method in [
                Method::GET,
                Method::HEAD,
                Method::PUT,
                Method::DELETE,
                Method::OPTIONS,
                Method::TRACE,
            ] {
                assert!(options.matches_status(status, &method), "{method} {status}");
            }
            for method in [Method::POST, Method::PATCH, Method::CONNECT] {
                assert_eq!(
                    options.matches_status(status, &method),
                    !idempotent_only,
                    "{method} {status}"
                );
            }
        }
        assert!(!options.matches_status(StatusCode::BAD_REQUEST, &Method::GET));
    }

    #[test]
    fn transport_error_method_rules_match_symfony_status_zero() {
        let mut options = RetryOptions::default();
        for method in [
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
            Method::TRACE,
        ] {
            assert!(options.matches_transport_error(&method), "{method}");
        }
        for method in [Method::POST, Method::PATCH, Method::CONNECT] {
            assert!(!options.matches_transport_error(&method), "{method}");
        }
        options.transport_error_methods = Some(vec![]);
        assert!(!options.matches_transport_error(&Method::GET));
        options.transport_error_methods = None;
        assert!(options.matches_transport_error(&Method::POST));
        options.retry_transport_errors = false;
        assert!(!options.matches_transport_error(&Method::POST));
    }

    #[test]
    fn retry_after_accepts_delta_seconds_and_http_dates() {
        let now = httpdate::parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
        for (value, expected) in [
            ("12", Some(Duration::from_secs(12))),
            (
                "Sun, 06 Nov 1994 08:49:40 GMT",
                Some(Duration::from_secs(3)),
            ),
            ("Sun, 06 Nov 1994 08:49:36 GMT", Some(Duration::ZERO)),
            ("invalid", None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(http::header::RETRY_AFTER, HeaderValue::from_static(value));
            assert_eq!(retry_after(&headers, now), expected);
        }
    }

    #[test]
    fn configured_backoff_uses_multiplier_jitter_and_cap() {
        let mut options = RetryOptions {
            initial_delay: Duration::from_secs(2),
            multiplier: 3.0,
            max_delay: Some(Duration::from_secs(10)),
            jitter: 0.0,
            ..RetryOptions::default()
        };
        assert_eq!(options.backoff(1), Duration::from_secs(6));
        assert_eq!(options.backoff(2), Duration::from_secs(10));
        assert_eq!(options.backoff(u32::MAX), Duration::from_secs(10));
        options.jitter = 0.5;
        assert!((Duration::from_secs(3)..=Duration::from_secs(9)).contains(&options.backoff(1)));
        options.multiplier = f64::INFINITY;
        assert!(matches!(
            RetryPolicy::configured(options),
            Err(ApiError::InvalidConfiguration)
        ));
    }
}
