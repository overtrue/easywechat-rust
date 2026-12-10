use std::{
    fmt,
    sync::{Arc, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, HOST},
    redirect::Policy,
    Method, StatusCode, Url,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::{
    retry::{is_read, RetryPolicy},
    ApiError, Multipart, RetryAttempt, RetryOptions, RetryResponse, StreamingResponse,
    TokenProvider,
};

/// An outbound request. Implementors must keep its contents confidential.
#[derive(Clone)]
pub struct HttpRequest<B = Vec<u8>> {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: B,
}

impl<B> fmt::Debug for HttpRequest<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl<B> HttpRequest<B> {
    pub(crate) fn with_body<T>(self, body: T) -> HttpRequest<T> {
        HttpRequest {
            method: self.method,
            url: self.url,
            headers: self.headers,
            body,
        }
    }
}

/// A request body read by the transport as the upload progresses.
pub enum UploadBody {
    Raw(reqwest::Body),
    Multipart(reqwest::multipart::Form),
}

/// A buffered response from a transport. Body and headers can contain credentials.
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn new(status: StatusCode, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            body: body.into(),
        }
    }

    /// Convert to a framework response, preserving the status, all header
    /// values and the original body bytes.
    pub fn into_http(self) -> http::Response<Full<Bytes>> {
        let mut response = http::Response::new(Full::new(Bytes::from(self.body)));
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers;
        response
    }
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Send an HTTP request without changing its URL or following redirects.
#[async_trait]
pub trait Transport: Send + Sync {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError>;

    /// Return a response before its body has been read. Existing buffered transports
    /// can use the default implementation.
    async fn send_stream(&self, request: HttpRequest) -> Result<StreamingResponse, ApiError> {
        self.send(request).await.map(StreamingResponse::from)
    }

    /// Send a one-shot upload and buffer its response. Custom transports may opt in.
    async fn send_upload(
        &self,
        _request: HttpRequest<UploadBody>,
    ) -> Result<HttpResponse, ApiError> {
        Err(ApiError::UploadUnsupported)
    }
}

pub(crate) struct ReqwestTransport(pub(crate) reqwest::Client);

fn default_transport() -> Result<Arc<dyn Transport>, ApiError> {
    static TRANSPORT: OnceLock<Result<Arc<dyn Transport>, ApiError>> = OnceLock::new();
    TRANSPORT
        .get_or_init(|| {
            let client = reqwest::Client::builder()
                .https_only(true)
                .redirect(Policy::none())
                .retry(reqwest::retry::never())
                .user_agent(concat!(
                    env!("CARGO_PKG_NAME"),
                    "/",
                    env!("CARGO_PKG_VERSION")
                ))
                .timeout(Duration::from_secs(15))
                .build()
                .map_err(|_| ApiError::ClientInitialization)?;
            Ok(Arc::new(ReqwestTransport(client)))
        })
        .clone()
}

#[async_trait]
impl Transport for ReqwestTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        self.send_stream(request).await?.collect().await
    }

    async fn send_stream(&self, request: HttpRequest) -> Result<StreamingResponse, ApiError> {
        let mut builder = self
            .0
            .request(request.method, request.url)
            .headers(request.headers);
        if !request.body.is_empty() {
            builder = builder.body(request.body);
        }
        send_reqwest(builder).await
    }

    async fn send_upload(
        &self,
        request: HttpRequest<UploadBody>,
    ) -> Result<HttpResponse, ApiError> {
        let builder = self
            .0
            .request(request.method, request.url)
            .headers(request.headers);
        let builder = match request.body {
            UploadBody::Raw(body) => builder.body(body),
            UploadBody::Multipart(form) => builder.multipart(form),
        };
        send_reqwest(builder).await?.collect().await
    }
}

async fn send_reqwest(builder: reqwest::RequestBuilder) -> Result<StreamingResponse, ApiError> {
    let response = builder.send().await.map_err(|_| ApiError::Transport)?;
    let response: http::Response<reqwest::Body> = response.into();
    Ok(StreamingResponse::new(
        response.map(|body| body.map_err(|_| ApiError::Transport)),
    ))
}

/// Per-request query parameters, headers, and body, including upload and raw data.
#[derive(Default)]
pub struct RequestOptions {
    query: Vec<(String, String)>,
    headers: HeaderMap,
    body: Vec<u8>,
    retry: RequestRetry,
}

#[derive(Default)]
enum RequestRetry {
    #[default]
    Reads,
    Buffered,
    Disabled,
}

impl RequestOptions {
    /// Append a query parameter. Use repeated keys for APIs that accept lists.
    pub fn query(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.push((key.into(), value.into()));
        self
    }

    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn json(self, body: &impl Serialize) -> Result<Self, ApiError> {
        let bytes = serde_json::to_vec(body).map_err(|_| ApiError::InvalidRequest)?;
        Ok(self
            .body(bytes)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json")))
    }

    pub fn xml(self, root: &str, body: &impl Serialize) -> Result<Self, ApiError> {
        let xml =
            quick_xml::se::to_string_with_root(root, body).map_err(|_| ApiError::InvalidRequest)?;
        Ok(self.body(xml).header(
            CONTENT_TYPE,
            HeaderValue::from_static("text/xml; charset=utf-8"),
        ))
    }

    pub fn form(self, fields: &[(&str, &str)]) -> Self {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(fields.iter().copied());
        self.body(form.finish()).header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
    }

    pub fn multipart(self, multipart: Multipart) -> Self {
        let (content_type, body) = multipart.into_parts();
        self.body(body).header(CONTENT_TYPE, content_type)
    }

    /// Allow a configured transient policy to replay this buffered request even
    /// for a non-read method. Use only if the endpoint and payload are safe to
    /// send again, for example with a verified idempotency key.
    pub fn allow_buffered_retry(mut self) -> Self {
        self.retry = RequestRetry::Buffered;
        self
    }

    /// Disable the client's optional transient policy for this request. This
    /// does not turn off credential refresh or policies in a custom transport.
    pub fn without_retries(mut self) -> Self {
        self.retry = RequestRetry::Disabled;
        self
    }
}

impl fmt::Debug for RequestOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestOptions").finish_non_exhaustive()
    }
}

/// A response with helpers to inspect an HTTP result and decode its data.
pub struct ApiResponse {
    response: HttpResponse,
    reject_error_field: bool,
    wechat_error: OnceLock<Option<ApiError>>,
}

impl ApiResponse {
    fn new(response: HttpResponse, reject_error_field: bool) -> Self {
        Self {
            response,
            reject_error_field,
            wechat_error: OnceLock::new(),
        }
    }

    pub fn status(&self) -> StatusCode {
        self.response.status
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.response.headers
    }

    pub fn bytes(&self) -> &[u8] {
        &self.response.body
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.response.body
    }

    /// Convert the buffered result into a framework response, preserving its
    /// status, all header values and the original body bytes.
    pub fn into_http(self) -> http::Response<Full<Bytes>> {
        self.response.into_http()
    }

    pub fn json<T: DeserializeOwned>(&self) -> Result<T, ApiError> {
        serde_json::from_slice(self.bytes()).map_err(|_| ApiError::InvalidResponse)
    }

    pub fn xml<T: DeserializeOwned>(&self) -> Result<T, ApiError> {
        quick_xml::de::from_reader(self.bytes()).map_err(|_| ApiError::InvalidResponse)
    }

    pub fn text(&self) -> Result<&str, ApiError> {
        std::str::from_utf8(self.bytes()).map_err(|_| ApiError::InvalidResponse)
    }

    pub fn data_url(&self) -> Result<String, ApiError> {
        let content_type = self
            .headers()
            .get(CONTENT_TYPE)
            .map_or(Ok("application/octet-stream"), HeaderValue::to_str)
            .map_err(|_| ApiError::InvalidResponse)?;
        Ok(format!(
            "data:{content_type};base64,{}",
            STANDARD.encode(self.bytes())
        ))
    }

    /// Validate HTTP status and a WeChat JSON or XML error envelope.
    pub fn ensure_success(&self) -> Result<(), ApiError> {
        if !self.status().is_success() {
            return Err(ApiError::HttpStatus(self.status().as_u16()));
        }
        self.wechat_error().map_or(Ok(()), Err)
    }

    fn wechat_error(&self) -> Option<ApiError> {
        *self
            .wechat_error
            .get_or_init(|| parse_wechat_error(self.bytes(), self.reject_error_field))
    }
}

pub(super) fn parse_wechat_error(bytes: &[u8], reject_error_field: bool) -> Option<ApiError> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Code {
        Integer(i64),
        String(String),
    }
    #[derive(Deserialize)]
    struct CodeEnvelope {
        errcode: Option<Code>,
    }
    #[derive(Deserialize)]
    struct FailureEnvelope {
        error: Option<serde::de::IgnoredAny>,
    }

    let first = bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace());
    let (code, has_error) = match first {
        Some(b'{') => {
            let code = match serde_json::from_slice::<CodeEnvelope>(bytes)
                .ok()
                .and_then(|envelope| envelope.errcode)
            {
                Some(Code::Integer(code)) => Some(code),
                Some(Code::String(code)) => code.parse().ok(),
                None => None,
            };
            let has_error = reject_error_field
                && code.unwrap_or(0) == 0
                && serde_json::from_slice::<FailureEnvelope>(bytes)
                    .is_ok_and(|envelope| envelope.error.is_some());
            (code, has_error)
        }
        Some(b'<') => {
            let doc = roxmltree::Document::parse(std::str::from_utf8(bytes).ok()?).ok()?;
            let root = doc.root_element();
            let mut codes = root.children().filter(|node| node.has_tag_name("errcode"));
            let code = codes.next().and_then(|code| {
                if codes.next().is_some() || code.children().any(|node| node.is_element()) {
                    return None;
                }
                code.children()
                    .filter(|node| node.is_text())
                    .filter_map(|node| node.text())
                    .collect::<String>()
                    .trim()
                    .parse()
                    .ok()
            });
            (
                code,
                reject_error_field && root.children().any(|node| node.has_tag_name("error")),
            )
        }
        _ => return None,
    };
    code.filter(|code| *code != 0)
        .map(ApiError::WeChat)
        .or(has_error.then_some(ApiError::WeChatFailure))
}

impl fmt::Debug for ApiResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ApiResponse").field(&self.response).finish()
    }
}

/// Cloneable HTTP client scoped to one HTTPS host and optional token source.
#[derive(Clone)]
pub struct ApiClient {
    base: Url,
    transport: Arc<dyn Transport>,
    token: Option<(&'static str, Arc<dyn TokenProvider>)>,
    presets: Vec<(String, String)>,
    retry: Option<Arc<RetryPolicy>>,
    reject_error_field: bool,
}

impl ApiClient {
    pub fn new(base: &str) -> Result<Self, ApiError> {
        let mut base = Url::parse(base).map_err(|_| ApiError::InvalidConfiguration)?;
        if base.scheme() != "https"
            || base.host().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(ApiError::InvalidConfiguration);
        }
        if !base.path().ends_with('/') {
            base.path_segments_mut()
                .map_err(|_| ApiError::InvalidConfiguration)?
                .push("");
        }
        Ok(Self {
            base,
            transport: default_transport()?,
            token: None,
            presets: Vec::new(),
            retry: None,
            reject_error_field: false,
        })
    }

    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.transport = transport;
        self
    }

    /// Opt in to the compact transient policy from [`super::RetryTransport::reads`].
    pub fn with_read_retries(mut self, max_retries: u32) -> Self {
        if max_retries > 0 {
            self.retry = Some(Arc::new(RetryPolicy::reads(max_retries)));
        }
        self
    }

    /// Replace the client retry policy with configurable transient retries.
    /// GET and HEAD are eligible by default; other methods need an explicit
    /// opt-in on a buffered request. For a response to be retried, its status
    /// must be in [`RetryOptions::status_codes`] and its method must satisfy
    /// any restriction in [`RetryOptions::status_methods`]. Transport failures
    /// use [`RetryOptions::transport_error_methods`]. Zero retries disables the policy.
    ///
    /// Returns [`ApiError::InvalidConfiguration`] for invalid backoff settings.
    pub fn retry(mut self, options: RetryOptions) -> Result<Self, ApiError> {
        let enabled = options.max_retries > 0;
        let policy = RetryPolicy::configured(options)?;
        self.retry = enabled.then(|| Arc::new(policy));
        Ok(self)
    }

    /// Replace the client retry policy with a custom decision. Return `None` to
    /// keep the result or `Some(delay)` to retry. A valid `Retry-After` takes
    /// precedence on a selected response. Streaming responses expose only the
    /// status and headers. The policy never sees an authenticated request's
    /// explicit token rejection, which is handled by the token provider.
    pub fn retry_using(
        mut self,
        max_retries: u32,
        strategy: impl Fn(RetryAttempt<'_>) -> Option<Duration> + Send + Sync + 'static,
    ) -> Self {
        self.retry =
            (max_retries > 0).then(|| Arc::new(RetryPolicy::custom(max_retries, strategy)));
        self
    }

    pub fn with_token(mut self, query_key: &'static str, provider: Arc<dyn TokenProvider>) -> Self {
        self.token = Some((query_key, provider));
        self
    }

    pub(crate) fn reject_error_field(mut self) -> Self {
        self.reject_error_field = true;
        self
    }

    /// Add a default query parameter that an individual request can override.
    pub fn with_preset(mut self, key: &str, value: &str) -> Self {
        self.presets.retain(|(name, _)| name != key);
        self.presets.push((key.into(), value.into()));
        self
    }

    pub async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<T, ApiError> {
        let options = query
            .iter()
            .fold(RequestOptions::default(), |options, &(key, value)| {
                options.query(key, value)
            });
        self.execute(Method::GET, path, options).await?.json()
    }

    pub async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, ApiError> {
        self.execute(Method::POST, path, RequestOptions::default().json(body)?)
            .await?
            .json()
    }

    /// Send a request and check the HTTP and WeChat status before returning its body.
    pub async fn execute(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions,
    ) -> Result<ApiResponse, ApiError> {
        let response = self.execute_unchecked(method, path, options).await?;
        response.ensure_success()?;
        Ok(response)
    }

    /// Keep the final response even when the HTTP or WeChat status indicates failure.
    /// A rejected access token is refreshed and replayed at most once when supported.
    pub async fn execute_unchecked(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions,
    ) -> Result<ApiResponse, ApiError> {
        let retry = self.retry_for(&method, &options, true);
        let request = self.request(method, path, options)?;
        let (response, _) = self
            .send_authenticated(
                request,
                retry,
                |response: &ApiResponse| RetryResponse {
                    status: response.status(),
                    headers: response.headers(),
                    body: Some(response.bytes()),
                },
                |request| async move {
                    let response = ApiResponse::new(
                        self.transport.send(request).await?,
                        self.reject_error_field,
                    );
                    let error = response
                        .status()
                        .is_success()
                        .then(|| response.wechat_error())
                        .flatten();
                    Ok((response, error))
                },
            )
            .await?;
        Ok(response)
    }

    /// Download a response incrementally. Checks status and WeChat error envelopes
    /// up to 64 KiB, including a single credential retry when supported.
    pub async fn execute_stream(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions,
    ) -> Result<StreamingResponse, ApiError> {
        let retry = self.retry_for(&method, &options, false);
        let request = self.request(method, path, options)?;
        let (response, error) = self
            .send_authenticated(request, retry, describe_stream, |request| async move {
                let mut response = self.transport.send_stream(request).await?;
                let error = if response.status().is_success() {
                    response.wechat_error(self.reject_error_field).await?
                } else {
                    None
                };
                Ok((response, error))
            })
            .await?;
        if !response.status().is_success() {
            return Err(ApiError::HttpStatus(response.status().as_u16()));
        }
        if let Some(error) = error {
            return Err(error);
        }
        Ok(response)
    }

    /// Stream the raw HTTP result without inspecting its body or retrying rejected credentials.
    pub async fn execute_stream_unchecked(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions,
    ) -> Result<StreamingResponse, ApiError> {
        let retry = self.retry_for(&method, &options, false);
        let request = self.request(method, path, options)?;
        let (response, _) = self
            .send_authenticated(request, retry, describe_stream, |request| async move {
                self.transport
                    .send_stream(request)
                    .await
                    .map(|response| (response, None))
            })
            .await?;
        Ok(response)
    }

    /// Stream a raw or multipart upload and check the buffered response. Because
    /// the input is one-shot, this method does not replay it on token rejection.
    /// Pass query parameters and headers in `options`, leaving its body unset.
    pub async fn upload(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions,
        body: UploadBody,
    ) -> Result<ApiResponse, ApiError> {
        if !options.body.is_empty()
            || options
                .headers
                .contains_key(reqwest::header::CONTENT_LENGTH)
            || options
                .headers
                .contains_key(reqwest::header::TRANSFER_ENCODING)
            || (matches!(&body, UploadBody::Multipart(_))
                && options.headers.contains_key(CONTENT_TYPE))
        {
            return Err(ApiError::InvalidRequest);
        }
        let mut request = self.request(method, path, options)?;
        self.attach_token(&mut request).await?;
        let response = ApiResponse::new(
            self.transport.send_upload(request.with_body(body)).await?,
            self.reject_error_field,
        );
        response.ensure_success()?;
        Ok(response)
    }

    async fn attach_token(&self, request: &mut HttpRequest) -> Result<(), ApiError> {
        if let Some((key, provider)) = &self.token {
            let token = provider.token().await?;
            replace_query(&mut request.url, key, token.expose_secret());
        }
        Ok(())
    }

    fn request(
        &self,
        method: Method,
        path: &str,
        options: RequestOptions,
    ) -> Result<HttpRequest, ApiError> {
        if options.headers.contains_key(HOST) {
            return Err(ApiError::InvalidRequest);
        }
        Ok(HttpRequest {
            method,
            url: self.request_url(path, options.query)?,
            headers: options.headers,
            body: options.body,
        })
    }

    fn retry_for(
        &self,
        method: &Method,
        options: &RequestOptions,
        buffered: bool,
    ) -> Option<&RetryPolicy> {
        let eligible = match options.retry {
            RequestRetry::Reads => is_read(method),
            RequestRetry::Buffered => buffered || is_read(method),
            RequestRetry::Disabled => false,
        };
        self.retry.as_deref().filter(|_| eligible)
    }

    async fn send_authenticated<R, F, Fut>(
        &self,
        mut request: HttpRequest,
        retry: Option<&RetryPolicy>,
        describe: impl Fn(&R) -> RetryResponse<'_>,
        send: F,
    ) -> Result<(R, Option<ApiError>), ApiError>
    where
        F: Fn(HttpRequest) -> Fut,
        Fut: std::future::Future<Output = Result<(R, Option<ApiError>), ApiError>>,
    {
        if self.token.is_none() && retry.is_none() {
            return send(request).await;
        }

        let mut token = None;
        if let Some((key, provider)) = &self.token {
            let issued = provider.token().await?;
            replace_query(&mut request.url, key, issued.expose_secret());
            token = Some(issued);
        }

        let mut transient_attempt = 0;
        loop {
            let result = send(request.clone()).await;
            if let (Some((key, provider)), Ok((_, Some(ApiError::WeChat(40014 | 42001))))) =
                (&self.token, &result)
            {
                // An explicit credential rejection is handled at most once
                // and never passed to the transient policy.
                if let Some(rejected) = token.take() {
                    if let Some(replacement) = provider
                        .refresh_after_rejection(rejected.expose_secret())
                        .await?
                        .filter(|token| token.expose_secret() != rejected.expose_secret())
                    {
                        replace_query(&mut request.url, key, replacement.expose_secret());
                        continue;
                    }
                }
                return result;
            }
            let Some(delay) = retry.and_then(|policy| {
                policy.delay(
                    transient_attempt,
                    &request,
                    result
                        .as_ref()
                        .map(|(response, _)| describe(response))
                        .map_err(|error| *error),
                )
            }) else {
                return result;
            };
            drop(result);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            transient_attempt += 1;
        }
    }

    fn request_url(&self, path: &str, query: Vec<(String, String)>) -> Result<Url, ApiError> {
        let path = path.strip_prefix('/').unwrap_or(path);
        if path.starts_with('/') || path.contains(['\\', '#']) || path.chars().any(char::is_control)
        {
            return Err(ApiError::InvalidRequest);
        }
        let mut url = self.base.join(path).map_err(|_| ApiError::InvalidRequest)?;
        if url.origin() != self.base.origin()
            || !url.path().starts_with(self.base.path())
            || !url.username().is_empty()
            || url.password().is_some()
            || Url::parse(path).is_ok()
        {
            return Err(ApiError::InvalidRequest);
        }
        let defaults = self
            .presets
            .iter()
            .filter(|(key, _)| {
                !query.iter().any(|(name, _)| name == key)
                    && !url.query_pairs().any(|(name, _)| name == key.as_str())
            })
            .collect::<Vec<_>>();
        if !query.is_empty() || !defaults.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(query)
                .extend_pairs(defaults.into_iter().map(|(key, value)| (key, value)));
        }
        Ok(url)
    }
}

fn describe_stream(response: &StreamingResponse) -> RetryResponse<'_> {
    RetryResponse {
        status: response.status(),
        headers: response.headers(),
        body: None,
    }
}

fn replace_query(url: &mut Url, key: &str, value: &str) {
    let query = url
        .query_pairs()
        .into_owned()
        .filter(|(name, _)| name != key)
        .collect::<Vec<_>>();
    url.set_query(None);
    url.query_pairs_mut()
        .extend_pairs(query)
        .append_pair(key, value);
}

impl fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiClient").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, VecDeque},
        sync::Mutex,
    };

    use serde_json::{json, Value};

    use super::*;
    use crate::kernel::{FixedToken, RetryTransport, Token};

    #[derive(Default)]
    struct MockTransport {
        requests: Mutex<Vec<HttpRequest>>,
        responses: Mutex<VecDeque<Result<HttpResponse, ApiError>>>,
    }

    #[async_trait]
    impl Transport for MockTransport {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
            self.requests.lock().unwrap().push(request);
            self.responses.lock().unwrap().pop_front().unwrap()
        }
    }

    fn mock_with(
        responses: impl IntoIterator<Item = Result<HttpResponse, ApiError>>,
    ) -> Arc<MockTransport> {
        Arc::new(MockTransport {
            responses: Mutex::new(responses.into_iter().collect()),
            ..MockTransport::default()
        })
    }

    #[tokio::test]
    async fn generic_requests_send_the_selected_method_and_body_encoding() {
        let transport = mock_with((0..5).map(|_| Ok(HttpResponse::new(StatusCode::OK, b""))));
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(transport.clone());
        let form = || RequestOptions::default().form(&[("name", "A+B & C")]);
        for (method, options, content_type, expected) in [
            (
                Method::POST,
                form(),
                Some("application/x-www-form-urlencoded"),
                "name=A%2BB+%26+C",
            ),
            (
                Method::PATCH,
                form(),
                Some("application/x-www-form-urlencoded"),
                "name=A%2BB+%26+C",
            ),
            (
                Method::POST,
                RequestOptions::default()
                    .xml("xml", &BTreeMap::from([("name", "A & B")]))
                    .unwrap(),
                Some("text/xml; charset=utf-8"),
                "<xml><name>A &amp; B</name></xml>",
            ),
            (
                Method::PATCH,
                RequestOptions::default()
                    .json(&json!({"sub_appid":"wx-fixture"}))
                    .unwrap(),
                Some("application/json"),
                r#"{"sub_appid":"wx-fixture"}"#,
            ),
            (
                Method::DELETE,
                RequestOptions::default().query("id", "example"),
                None,
                "",
            ),
        ] {
            client
                .execute(method.clone(), "generic", options)
                .await
                .unwrap();
            let requests = transport.requests.lock().unwrap();
            let request = requests.last().unwrap();
            assert_eq!(request.method, method);
            assert_eq!(request.body, expected.as_bytes());
            assert_eq!(
                request
                    .headers
                    .get(CONTENT_TYPE)
                    .map(|value| value.to_str().unwrap()),
                content_type
            );
            if method == Method::DELETE {
                assert_eq!(request.url.query(), Some("id=example"));
            }
        }
        assert_eq!(transport.requests.lock().unwrap().len(), 5);
    }

    struct RotatesToken;

    #[async_trait]
    impl TokenProvider for RotatesToken {
        async fn token(&self) -> Result<Token, ApiError> {
            Token::new("private-rejected".into(), Duration::from_secs(600))
        }

        async fn refresh_after_rejection(&self, rejected: &str) -> Result<Option<Token>, ApiError> {
            assert_eq!(rejected, "private-rejected");
            Token::new("private-replacement".into(), Duration::from_secs(600)).map(Some)
        }
    }

    #[tokio::test]
    async fn streaming_download_checks_expired_tokens_without_losing_binary_bytes() {
        let transport = mock_with([
            Ok(HttpResponse::new(
                StatusCode::OK,
                "<xml><errcode>42001</errcode></xml>",
            )),
            Ok(HttpResponse::new(StatusCode::OK, b"\x89PNG\0")),
        ]);
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(transport.clone())
            .with_token("access_token", Arc::new(RotatesToken));
        let mut response = client
            .execute_stream(Method::GET, "/download", RequestOptions::default())
            .await
            .unwrap();
        let mut destination = Vec::new();
        response.write_to(&mut destination).await.unwrap();
        assert_eq!(destination, b"\x89PNG\0");
        let requests = transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[1].url.query(),
            Some("access_token=private-replacement")
        );
    }

    #[tokio::test]
    async fn opt_in_retries_cover_buffered_and_streaming_reads_but_never_post() {
        let unavailable = || {
            Ok(HttpResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                b"offline",
            ))
        };
        let streamed = || Ok(HttpResponse::new(StatusCode::OK, b"download"));
        let transport = mock_with([
            unavailable(),
            streamed(),
            unavailable(),
            streamed(),
            unavailable(),
        ]);
        let policy = RetryTransport::with_policy(transport.clone(), 1, |attempt, response| {
            assert_eq!(attempt, 0);
            assert_eq!(response.unwrap().0, StatusCode::SERVICE_UNAVAILABLE);
            Some(Duration::ZERO)
        });
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(Arc::new(policy));
        let options = RequestOptions::default;
        assert_eq!(
            client
                .execute(Method::GET, "read", options())
                .await
                .unwrap()
                .bytes(),
            b"download"
        );
        let mut response = client
            .execute_stream(Method::GET, "download", options())
            .await
            .unwrap();
        assert_eq!(response.next_chunk().await.unwrap().unwrap(), "download");
        assert_eq!(
            client
                .execute(Method::POST, "send", options())
                .await
                .unwrap_err(),
            ApiError::HttpStatus(503)
        );
        let requests = transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 5);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.method == Method::POST)
                .count(),
            1
        );
    }

    #[tokio::test(start_paused = true)]
    async fn configured_retry_matches_upstream_get_500_and_stops_at_the_budget() {
        let failure = || {
            Ok(HttpResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                b"down",
            ))
        };
        let transport = mock_with([
            failure(),
            failure(),
            failure(),
            failure(),
            Ok(HttpResponse::new(StatusCode::OK, b"up")),
            failure(),
            failure(),
            failure(),
            failure(),
        ]);
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(transport.clone());
        assert_eq!(
            client
                .execute(Method::GET, "/users", RequestOptions::default())
                .await
                .unwrap_err(),
            ApiError::HttpStatus(500)
        );

        let client = client
            .retry(RetryOptions {
                jitter: 0.0,
                ..RetryOptions::default()
            })
            .unwrap();
        let start = tokio::time::Instant::now();
        assert_eq!(
            client
                .execute(Method::GET, "/users", RequestOptions::default())
                .await
                .unwrap()
                .bytes(),
            b"up"
        );
        assert_eq!(start.elapsed(), Duration::from_secs(7));
        let response = client
            .execute_unchecked(Method::GET, "/users", RequestOptions::default())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(response.bytes(), b"down");
        assert_eq!(transport.requests.lock().unwrap().len(), 9);
    }

    #[tokio::test]
    async fn status_method_rules_require_both_a_match_and_write_opt_in() {
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let throttled = StatusCode::TOO_MANY_REQUESTS;
        let bad_gateway = StatusCode::BAD_GATEWAY;
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .retry(RetryOptions {
                status_codes: vec![unavailable, throttled],
                status_methods: BTreeMap::from([
                    (unavailable, vec![Method::GET, Method::POST]),
                    (throttled, vec![]),
                    (bad_gateway, vec![Method::GET]),
                ]),
                max_retries: 1,
                initial_delay: Duration::ZERO,
                ..RetryOptions::default()
            })
            .unwrap();
        let defaults = RequestOptions::default;
        let allow = || defaults().allow_buffered_retry().body(b"buffered payload");
        for (method, status, options, should_retry) in [
            (Method::GET, unavailable, defaults(), true),
            (Method::HEAD, unavailable, defaults(), false),
            (Method::POST, unavailable, defaults(), false),
            (Method::POST, unavailable, allow(), true),
            (Method::PUT, unavailable, allow(), false),
            (
                Method::GET,
                unavailable,
                defaults().without_retries(),
                false,
            ),
            (Method::GET, throttled, defaults(), false),
            (Method::GET, bad_gateway, defaults(), false),
        ] {
            let transport = mock_with(
                [Ok(HttpResponse::new(status, b"failed"))]
                    .into_iter()
                    .chain(should_retry.then(|| Ok(HttpResponse::new(StatusCode::OK, b"retried")))),
            );
            let response = client
                .clone()
                .with_transport(transport.clone())
                .execute_unchecked(method.clone(), "/example", options)
                .await
                .unwrap();
            let requests = transport.requests.lock().unwrap();
            assert_eq!(
                requests.len(),
                if should_retry { 2 } else { 1 },
                "{method} {status}"
            );
            if should_retry {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.bytes(), b"retried");
                assert_eq!(requests[1].method, requests[0].method);
                assert_eq!(requests[1].body, requests[0].body);
            } else {
                assert_eq!(response.status(), status);
            }
        }
    }

    #[tokio::test]
    async fn transport_error_rules_filter_methods_and_require_write_opt_in() {
        let options = RetryOptions {
            max_retries: 1,
            initial_delay: Duration::ZERO,
            ..RetryOptions::default()
        };
        let client = ApiClient::new("https://api.weixin.qq.com").unwrap();
        let default_policy = client.clone().retry(options.clone()).unwrap();
        let post_only = client
            .retry(RetryOptions {
                transport_error_methods: Some(vec![Method::POST]),
                ..options
            })
            .unwrap();
        let defaults = RequestOptions::default;
        let allow_write = || defaults().allow_buffered_retry().body(b"payload");
        for (policy, method, request, should_retry) in [
            (&default_policy, Method::GET, defaults(), true),
            (&default_policy, Method::HEAD, defaults(), true),
            (&default_policy, Method::PUT, defaults(), false),
            (&default_policy, Method::PUT, allow_write(), true),
            (&default_policy, Method::POST, allow_write(), false),
            (&post_only, Method::GET, defaults(), false),
            (&post_only, Method::POST, defaults(), false),
            (&post_only, Method::POST, allow_write(), true),
        ] {
            let transport =
                mock_with([Err(ApiError::Transport)].into_iter().chain(
                    should_retry.then(|| Ok(HttpResponse::new(StatusCode::OK, b"retried"))),
                ));
            let response = policy
                .clone()
                .with_transport(transport.clone())
                .execute(method.clone(), "/example", request)
                .await;
            let requests = transport.requests.lock().unwrap();
            assert_eq!(requests.len(), if should_retry { 2 } else { 1 }, "{method}");
            if should_retry {
                assert_eq!(response.unwrap().bytes(), b"retried");
                assert_eq!(requests[1].method, requests[0].method);
                assert_eq!(requests[1].body, requests[0].body);
            } else {
                assert_eq!(response.unwrap_err(), ApiError::Transport);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn body_policy_preserves_its_budget_across_credential_replacement() {
        let busy = || Ok(HttpResponse::new(StatusCode::OK, r#"{"errcode":-1}"#));
        let transport = mock_with([
            busy(),
            Ok(HttpResponse::new(StatusCode::OK, r#"{"errcode":42001}"#)),
            busy(),
        ]);
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .retry_using(1, |attempt| {
                assert_eq!(attempt.index, 0);
                assert_eq!(attempt.method, Method::GET);
                assert_eq!(attempt.path, "/users");
                assert_eq!(
                    attempt.outcome.unwrap().body,
                    Some(br#"{"errcode":-1}"#.as_slice())
                );
                Some(Duration::ZERO)
            })
            .with_transport(transport.clone())
            .with_token("access_token", Arc::new(RotatesToken));
        assert_eq!(
            client
                .execute(
                    Method::GET,
                    "/users?cursor=internal",
                    RequestOptions::default()
                )
                .await
                .unwrap_err(),
            ApiError::WeChat(-1)
        );
        let requests = transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        for (request, expected) in requests.iter().zip([
            "private-rejected",
            "private-rejected",
            "private-replacement",
        ]) {
            assert!(request
                .url
                .query_pairs()
                .any(|(key, value)| key == "access_token" && value == expected));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn buffered_writes_require_opt_in_and_one_shot_uploads_never_replay() {
        struct UploadFixture(Mutex<u32>);

        #[async_trait]
        impl Transport for UploadFixture {
            async fn send(&self, _request: HttpRequest) -> Result<HttpResponse, ApiError> {
                unreachable!("an upload must not be converted to a buffered request");
            }

            async fn send_upload(
                &self,
                _request: HttpRequest<UploadBody>,
            ) -> Result<HttpResponse, ApiError> {
                *self.0.lock().unwrap() += 1;
                Ok(HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE, b"down"))
            }
        }

        let failure = || Ok(HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE, b"down"));
        let transport = mock_with([
            failure(),
            failure(),
            Ok(HttpResponse::new(StatusCode::OK, b"up")),
            failure(),
        ]);
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(transport.clone())
            .retry_using(1, |attempt| {
                assert_eq!(attempt.method, Method::POST);
                Some(Duration::ZERO)
            });

        assert_eq!(
            client
                .execute(Method::POST, "/send", RequestOptions::default())
                .await
                .unwrap_err(),
            ApiError::HttpStatus(503)
        );
        let options = RequestOptions::default()
            .allow_buffered_retry()
            .body(b"identical");
        assert!(client
            .execute(Method::POST, "/idempotent-write", options)
            .await
            .is_ok());
        assert_eq!(
            client
                .execute(
                    Method::GET,
                    "/no-retry",
                    RequestOptions::default().without_retries()
                )
                .await
                .unwrap_err(),
            ApiError::HttpStatus(503)
        );

        let fixture = Arc::new(UploadFixture(Mutex::new(0)));
        let client = client.with_transport(fixture.clone());
        let body = UploadBody::Raw(reqwest::Body::from("one-shot"));
        assert_eq!(
            client
                .upload(
                    Method::POST,
                    "/upload",
                    RequestOptions::default().allow_buffered_retry(),
                    body
                )
                .await
                .unwrap_err(),
            ApiError::HttpStatus(503)
        );
        assert_eq!(*fixture.0.lock().unwrap(), 1);
        let sent = transport.requests.lock().unwrap();
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[1].body, b"identical");
        assert_eq!(sent[1].body, sent[2].body);
    }

    #[tokio::test(start_paused = true)]
    async fn streaming_policy_uses_headers_and_honors_retry_after_before_exposure() {
        let mut unavailable = HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE, b"not-a-file");
        unavailable
            .headers
            .insert(reqwest::header::RETRY_AFTER, HeaderValue::from_static("2"));
        let transport = mock_with([
            Ok(unavailable),
            Ok(HttpResponse::new(StatusCode::OK, b"file")),
        ]);
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(transport.clone())
            .retry_using(1, |attempt| {
                let response = attempt.outcome.unwrap();
                assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
                assert!(response.body.is_none());
                Some(Duration::ZERO)
            });
        let start = tokio::time::Instant::now();
        let mut stream = client
            .execute_stream_unchecked(Method::GET, "/download", RequestOptions::default())
            .await
            .unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        assert_eq!(stream.next_chunk().await.unwrap().unwrap(), "file");
        assert_eq!(transport.requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn default_http_transport_yields_download_chunks_before_eof() {
        use http::header::USER_AGENT;
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            net::TcpListener,
            sync::oneshot,
            time::timeout,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (send_rest, wait_for_reader) = oneshot::channel();
        let peer = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            let mut user_agent = None;
            loop {
                line.clear();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case(USER_AGENT.as_str()) {
                        assert!(user_agent.replace(value.trim().to_owned()).is_none());
                    }
                }
            }
            assert_eq!(user_agent.as_deref(), Some("fixture-client/1.0"));
            stream
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nABC")
                .await
                .unwrap();
            wait_for_reader.await.unwrap();
            stream.get_mut().write_all(b"DEF").await.unwrap();
        };
        let sdk = async {
            let client = ApiClient {
                base: Url::parse(&format!("http://{address}")).unwrap(),
                transport: Arc::new(ReqwestTransport(
                    reqwest::Client::builder().no_proxy().build().unwrap(),
                )),
                token: None,
                presets: Vec::new(),
                retry: None,
                reject_error_field: false,
            };
            let mut response = client
                .execute_stream(
                    Method::GET,
                    "download",
                    RequestOptions::default()
                        .header(USER_AGENT, HeaderValue::from_static("fixture-client/1.0")),
                )
                .await
                .unwrap();
            let mut received = Vec::new();
            while received.len() < 3 {
                received.extend_from_slice(&response.next_chunk().await.unwrap().unwrap());
            }
            assert_eq!(received, b"ABC");
            send_rest.send(()).unwrap();
            response.write_to(&mut received).await.unwrap();
            assert_eq!(received, b"ABCDEF");
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(peer, sdk);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn streaming_multipart_upload_sends_two_binary_files_and_token_via_http() {
        use reqwest::multipart::Form;
        use tokio::{
            io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
            net::TcpListener,
            time::timeout,
        };

        const MEDIA: &[u8] = b"\x89PNG\r\n\x1a\n\x00\xff";
        const THUMBNAIL: &[u8] = b"\x00preview\x80\r\n";
        let files = tempfile::tempdir().unwrap();
        let media = files.path().join("upload.png");
        let thumbnail = files.path().join("preview.bin");
        tokio::fs::write(&media, MEDIA).await.unwrap();
        tokio::fs::write(&thumbnail, THUMBNAIL).await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(line, "POST /upload?access_token=fixture HTTP/1.1\r\n");
            let mut content_length = None;
            let mut boundary = None;
            loop {
                line.clear();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.strip_prefix("content-length: ") {
                    content_length = Some(value.trim().parse().unwrap());
                }
                if let Some(value) =
                    line.strip_prefix("content-type: multipart/form-data; boundary=")
                {
                    boundary = Some(value.trim().to_owned());
                }
            }
            let mut bytes = vec![0; content_length.unwrap()];
            stream.read_exact(&mut bytes).await.unwrap();
            let boundary = boundary.unwrap();
            let expected = [
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"media\"; filename=\"upload.png\"\r\nContent-Type: image/png\r\n\r\n").as_bytes(),
                MEDIA,
                format!("\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"thumb\"; filename=\"preview.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
                THUMBNAIL,
                format!("\r\n--{boundary}--\r\n").as_bytes(),
            ].concat();
            assert_eq!(bytes, expected);
            stream
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .unwrap();
        };
        let sdk = async {
            let client = ApiClient {
                base: Url::parse(&format!("http://{address}")).unwrap(),
                transport: Arc::new(ReqwestTransport(
                    reqwest::Client::builder().no_proxy().build().unwrap(),
                )),
                token: None,
                presets: Vec::new(),
                retry: None,
                reject_error_field: false,
            }
            .with_token(
                "access_token",
                Arc::new(super::super::FixedToken::new("fixture").unwrap()),
            );
            let form = Form::new()
                .file("media", &media)
                .await
                .unwrap()
                .file("thumb", &thumbnail)
                .await
                .unwrap();
            let response = client
                .upload(
                    Method::POST,
                    "upload",
                    RequestOptions::default(),
                    UploadBody::Multipart(form),
                )
                .await
                .unwrap();
            assert_eq!(response.bytes(), b"{}");
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(peer, sdk);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn replaces_caller_tokens_and_replays_post_at_most_once_after_wechat_rejects_token() {
        let transport = mock_with([
            Ok(HttpResponse::new(StatusCode::OK, r#"{"errcode":"42001"}"#)),
            Ok(HttpResponse::new(
                StatusCode::OK,
                r#"{"errcode":42001,"errmsg":"private details"}"#,
            )),
        ]);
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(transport.clone())
            .with_token("access_token", Arc::new(RotatesToken))
            .with_preset("lang", "zh_CN");
        let options = RequestOptions::default()
            .query("access_token", "caller-two")
            .query("lang", "en_US")
            .json(&json!({"remark": "private body"}))
            .unwrap();
        let error = client
            .execute(
                Method::POST,
                "/cgi-bin/user/info?access_token=caller-one",
                options,
            )
            .await
            .unwrap_err();
        assert_eq!(error, ApiError::WeChat(42001));
        assert!(!error.to_string().contains("private details"));

        let requests = transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        for (request, token) in requests
            .iter()
            .zip(["private-rejected", "private-replacement"])
        {
            assert_eq!(
                request.url.query_pairs().into_owned().collect::<Vec<_>>(),
                [
                    ("lang".into(), "en_US".into()),
                    ("access_token".into(), token.into())
                ]
            );
            assert_eq!(request.method, Method::POST);
            assert_eq!(request.headers[CONTENT_TYPE], "application/json");
            assert_eq!(&request.body, br#"{"remark":"private body"}"#);
            assert!(!format!("{request:?}").contains("private"));
        }
    }

    #[tokio::test]
    async fn rebuilding_client_uses_new_transport_without_inheriting_presets() {
        const ORIGIN: &str = "https://api.weixin.qq.com";
        const PATH: &str = "/example";
        let query = [("id", "42")];
        let old_transport =
            mock_with([Ok(HttpResponse::new(StatusCode::OK, r#"{"source":"old"}"#))]);
        let old_client = ApiClient::new(ORIGIN)
            .unwrap()
            .with_transport(old_transport.clone())
            .with_preset("lang", "zh_CN");
        assert_eq!(
            old_client.get::<Value>(PATH, &query).await.unwrap(),
            json!({"source":"old"})
        );
        drop(old_client);

        let new_transport =
            mock_with([Ok(HttpResponse::new(StatusCode::OK, r#"{"source":"new"}"#))]);
        let new_client = ApiClient::new(ORIGIN)
            .unwrap()
            .with_transport(new_transport.clone());
        assert_eq!(
            new_client.get::<Value>(PATH, &query).await.unwrap(),
            json!({"source":"new"})
        );

        let old_requests = old_transport.requests.lock().unwrap();
        assert_eq!(old_requests.len(), 1);
        assert_eq!(
            old_requests[0]
                .url
                .query_pairs()
                .into_owned()
                .collect::<BTreeMap<_, _>>(),
            BTreeMap::from([("id".into(), "42".into()), ("lang".into(), "zh_CN".into())])
        );
        let new_requests = new_transport.requests.lock().unwrap();
        assert_eq!(new_requests.len(), 1);
        assert_eq!(new_requests[0].url.query(), Some("id=42"));
    }

    #[tokio::test]
    async fn transport_errors_and_non_token_api_errors_do_not_replay_requests() {
        let transport = mock_with([
            Err(ApiError::Transport),
            Ok(HttpResponse::new(
                StatusCode::OK,
                r#"{"errcode":-1,"errmsg":"42001 is not the actual error code"}"#,
            )),
            Ok(HttpResponse::new(
                StatusCode::TEMPORARY_REDIRECT,
                r#"{"errcode":42001}"#,
            )),
        ]);
        let client = ApiClient::new("https://api.weixin.qq.com/")
            .unwrap()
            .with_transport(transport.clone())
            .with_token("access_token", Arc::new(RotatesToken));
        for expected in [
            ApiError::Transport,
            ApiError::WeChat(-1),
            ApiError::HttpStatus(307),
        ] {
            assert_eq!(
                client.get::<Value>("/test", &[]).await.unwrap_err(),
                expected
            );
        }
        assert_eq!(transport.requests.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn refuses_authority_changes_before_calling_transport() {
        let transport = mock_with([]);
        let client = ApiClient::new("https://api.weixin.qq.com/proxy")
            .unwrap()
            .with_transport(transport.clone())
            .with_token(
                "access_token",
                Arc::new(FixedToken::new("private").unwrap()),
            );
        for path in [
            "https://elsewhere.invalid/",
            "//elsewhere.invalid/",
            "/\\elsewhere.invalid/",
            "../outside",
            "%2e%2e/outside",
            "ok#fragment",
        ] {
            assert_eq!(
                client.get::<Value>(path, &[]).await.unwrap_err(),
                ApiError::InvalidRequest
            );
        }
        let options =
            RequestOptions::default().header(HOST, HeaderValue::from_static("elsewhere.invalid"));
        assert_eq!(
            client
                .execute(Method::GET, "endpoint", options)
                .await
                .unwrap_err(),
            ApiError::InvalidRequest
        );
        assert!(transport.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn keeps_unchecked_error_envelopes_and_binary_downloads_available() {
        let transport = mock_with([
            Ok(HttpResponse::new(StatusCode::OK, r#"{"errcode":42001}"#)),
            Ok(HttpResponse::new(StatusCode::OK, b"\x00\xff".to_vec())),
        ]);
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(transport.clone())
            .with_token(
                "access_token",
                Arc::new(FixedToken::new("private").unwrap()),
            );
        let response = client
            .execute_unchecked(Method::GET, "endpoint", RequestOptions::default())
            .await
            .unwrap();
        assert_eq!(response.json::<Value>().unwrap(), json!({"errcode": 42001}));
        assert_eq!(response.ensure_success(), Err(ApiError::WeChat(42001)));
        let response = client
            .execute(Method::GET, "endpoint", RequestOptions::default())
            .await
            .unwrap();
        assert_eq!(response.bytes(), b"\x00\xff");
        assert_eq!(response.text(), Err(ApiError::InvalidResponse));
        assert_eq!(
            response.data_url().unwrap(),
            "data:application/octet-stream;base64,AP8="
        );
        assert_eq!(transport.requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn unchecked_responses_support_caller_defined_failure_judgment() {
        #[derive(Deserialize)]
        struct BusinessResult {
            outcome: String,
        }

        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(mock_with([
                Ok(HttpResponse::new(
                    StatusCode::OK,
                    r#"{"errcode":0,"outcome":"rejected"}"#,
                )),
                Ok(HttpResponse::new(
                    StatusCode::OK,
                    r#"{"errcode":0,"outcome":"accepted"}"#,
                )),
            ]));
        let judge_failure = |response: &ApiResponse| -> Result<bool, ApiError> {
            Ok(response.json::<BusinessResult>()?.outcome == "rejected")
        };

        for expected_failure in [true, false] {
            let response = client
                .execute_unchecked(Method::GET, "/example", RequestOptions::default())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.ensure_success(), Ok(()));
            assert_eq!(judge_failure(&response).unwrap(), expected_failure);
        }
    }

    #[tokio::test]
    async fn injected_transport_exposes_metadata_and_writes_caller_logs() {
        struct RecordingTransport {
            inner: Arc<MockTransport>,
            exchanges: Mutex<Vec<(Method, StatusCode)>>,
            log: Arc<Mutex<Vec<String>>>,
        }

        #[async_trait]
        impl Transport for RecordingTransport {
            async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
                let method = request.method.clone();
                let response = self.inner.send(request).await?;
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("{method} {}", response.status.as_u16()));
                self.exchanges
                    .lock()
                    .unwrap()
                    .push((method, response.status));
                Ok(response)
            }
        }

        let caller_log = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(RecordingTransport {
            inner: mock_with([
                Ok(HttpResponse::new(StatusCode::ACCEPTED, b"")),
                Ok(HttpResponse::new(StatusCode::NOT_FOUND, b"")),
            ]),
            exchanges: Mutex::new(Vec::new()),
            log: caller_log.clone(),
        });
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(transport.clone());

        let exchanges = [
            (Method::POST, StatusCode::ACCEPTED),
            (Method::GET, StatusCode::NOT_FOUND),
        ];
        for (method, status) in &exchanges {
            let response = client
                .execute_unchecked(
                    method.clone(),
                    "/example",
                    RequestOptions::default().query("access_token", "fixture-secret"),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), *status);
        }
        assert_eq!(transport.exchanges.lock().unwrap().as_slice(), &exchanges);
        assert_eq!(
            caller_log.lock().unwrap().as_slice(),
            ["POST 202", "GET 404"]
        );
    }

    #[tokio::test]
    async fn buffered_response_can_be_decoded_without_changing_its_wire_text() {
        const JSON: &str = "{\n  \"label\": \"微信\", \"optional\": null\n}\n";
        const XML: &str = "<xml><label>微信 &amp; WeChat</label></xml>";

        #[derive(Deserialize, Serialize)]
        struct Record {
            label: String,
        }

        let response = |body, content_type| {
            let mut raw = HttpResponse::new(StatusCode::OK, body);
            raw.headers
                .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
            Ok(raw)
        };
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(mock_with([
                response(JSON, "application/json; charset=utf-8"),
                response(XML, "text/xml; charset=utf-8"),
            ]));

        let json_response = client
            .execute(Method::GET, "/json", RequestOptions::default())
            .await
            .unwrap();
        let media_type: mime::Mime = json_response.headers()[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(media_type.essence_str(), "application/json");
        assert_eq!(json_response.text().unwrap(), JSON);
        let mut decoded: Value = json_response.json().unwrap();
        assert_eq!(decoded.get("optional"), Some(&Value::Null));
        assert_eq!(decoded.get("missing"), None);
        assert_eq!(
            serde_json::to_string(&decoded).unwrap(),
            r#"{"label":"微信","optional":null}"#
        );
        decoded["label"] = json!("local edit");
        decoded.as_object_mut().unwrap().remove("optional");
        assert_eq!(decoded, json!({"label": "local edit"}));
        assert_eq!(json_response.text().unwrap(), JSON);

        let xml_response = client
            .execute(Method::GET, "/xml", RequestOptions::default())
            .await
            .unwrap();
        let media_type: mime::Mime = xml_response.headers()[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(media_type.essence_str(), "text/xml");
        assert_eq!(xml_response.text().unwrap(), XML);
        let decoded: Record = xml_response.xml().unwrap();
        assert_eq!(
            serde_json::to_string(&decoded).unwrap(),
            r#"{"label":"微信 & WeChat"}"#
        );
    }

    #[tokio::test]
    async fn buffered_http_response_preserves_status_repeated_headers_and_binary_body() {
        let original_body = b"\x00\xff";
        let replacement_body = b"\x80new\r\n\x00";
        let mut raw = HttpResponse::new(StatusCode::NOT_FOUND, original_body);
        let header = HeaderName::from_static("x-example");
        raw.headers
            .append(&header, HeaderValue::from_static("first"));
        raw.headers
            .append(&header, HeaderValue::from_static("second"));
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(mock_with([Ok(raw)]));
        let response = client
            .execute_unchecked(Method::GET, "/example", RequestOptions::default())
            .await
            .unwrap()
            .into_http();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response
                .headers()
                .get_all(&header)
                .iter()
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        assert_eq!(
            response.body().clone().collect().await.unwrap().to_bytes(),
            original_body.as_slice()
        );

        let original_headers = response.headers().clone();
        let mut response = response.map(|_| Full::new(Bytes::from_static(replacement_body)));
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers(), &original_headers);

        *response.version_mut() = http::Version::HTTP_2;
        assert_eq!(response.version(), http::Version::HTTP_2);
        *response.status_mut() = StatusCode::GONE;
        assert_eq!(response.status(), StatusCode::GONE);
        assert_eq!(response.status().canonical_reason(), Some("Gone"));
        response
            .headers_mut()
            .insert(&header, HeaderValue::from_static("replacement"));
        assert_eq!(response.headers().get_all(&header).iter().count(), 1);
        response
            .headers_mut()
            .append(&header, HeaderValue::from_static("additional"));
        assert_eq!(response.headers().get_all(&header).iter().count(), 2);
        response.headers_mut().remove(&header);
        assert!(!response.headers().contains_key(&header));
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            replacement_body.as_slice()
        );
    }

    #[tokio::test]
    async fn multipart_upload_preserves_multiple_binary_files_and_uses_the_declared_boundary() {
        let transport = mock_with([Ok(HttpResponse::new(
            StatusCode::OK,
            r#"{"media_id":"demo"}"#,
        ))]);
        let client = ApiClient::new("https://api.weixin.qq.com")
            .unwrap()
            .with_transport(transport.clone());
        let image = b"binary\x00\xff\r\ndata";
        let thumbnail = b"\x89PNG\r\n\x1a\n\x00\x80\r\n";
        let multipart = Multipart::new()
            .unwrap()
            .text("description", "demo")
            .unwrap()
            .file("media", "demo.png", "image/png", image)
            .unwrap()
            .file(
                "thumb",
                "preview.bin",
                "application/octet-stream",
                thumbnail,
            )
            .unwrap();
        let response = client
            .execute(
                Method::POST,
                "/cgi-bin/media/upload",
                RequestOptions::default()
                    .query("type", "image")
                    .multipart(multipart),
            )
            .await
            .unwrap();
        assert_eq!(response.json::<Value>().unwrap()["media_id"], "demo");
        let requests = transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.method, Method::POST);
        assert_eq!(request.url.path(), "/cgi-bin/media/upload");
        let boundary = request.headers[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .strip_prefix("multipart/form-data; boundary=")
            .unwrap();
        let expected = [
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"description\"\r\n\r\ndemo\r\n").into_bytes(),
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"media\"; filename=\"demo.png\"\r\nContent-Type: image/png\r\n\r\n").into_bytes(),
            image.to_vec(),
            format!("\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"thumb\"; filename=\"preview.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n").into_bytes(),
            thumbnail.to_vec(),
            format!("\r\n--{boundary}--\r\n").into_bytes(),
        ].concat();
        assert_eq!(request.body, expected);
        assert!(matches!(
            Multipart::new()
                .unwrap()
                .file("media", "evil\r\nheader", "image/png", b""),
            Err(ApiError::InvalidRequest)
        ));
    }
}
