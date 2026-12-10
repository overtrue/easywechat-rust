use std::{fmt, io, path::Path, sync::Arc, time::Duration};

use async_compression::tokio::bufread::GzipDecoder;
use futures_util::TryStreamExt;
use http_body_util::BodyExt;
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT},
    multipart::{Form, Part},
    Method, Url,
};
use ring::digest;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt},
};
use tokio_util::io::StreamReader;

use super::{
    legacy::{check_success, parse_xml, xml},
    nonce, now, Merchant, PayError, PlatformCertificate, V2Algorithm, V2ErrorCode, V2Fields,
};
use crate::kernel::{
    HttpRequest, HttpResponse, ReqwestTransport, StreamingResponse, Transport, UploadBody,
};

const API: &str = "https://api.mch.weixin.qq.com/";
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const APP_AUTH: &str = "/appauth/getaccesstoken";
const SIGNED_WEB_PATHS: &[&str] = &[
    "/papay/entrustweb",
    "/papay/h5entrustweb",
    "/papay/partner/entrustweb",
    "/papay/partner/h5entrustweb",
];

/// Defaults to requiring a signature. Some APIv2 endpoints (e.g. enterprise
/// transfers) specify an unsigned XML response over authenticated TLS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum V2ResponseSignature {
    #[default]
    Required,
    EndpointOmitsSignature,
}

enum V3Authorization<'a> {
    SignBody,
    SignMetadata(&'a [u8]),
    Provided(HeaderValue),
}

/// Async WeChat Pay client. The default transport uses HTTPS, disables redirects
/// and automatic retries, and configures a merchant TLS identity for v2 calls.
#[derive(Clone)]
pub struct Pay {
    merchant: Arc<Merchant>,
    base: Url,
    v3: Arc<dyn Transport>,
    v2: Arc<dyn Transport>,
    v3_files: Arc<dyn Transport>,
    serial: Option<String>,
    headers: HeaderMap,
}

impl fmt::Debug for Pay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pay").finish_non_exhaustive()
    }
}

fn pay_transport(
    builder: reqwest::ClientBuilder,
    identity: Option<reqwest::Identity>,
) -> Result<ReqwestTransport, PayError> {
    let mut builder = builder
        .use_rustls_tls()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never());
    if let Some(identity) = identity {
        builder = builder.identity(identity);
    }
    Ok(ReqwestTransport(
        builder
            .build()
            .map_err(|_| PayError::InvalidConfiguration)?,
    ))
}

impl Pay {
    pub fn new(merchant: Merchant) -> Result<Self, PayError> {
        Self::at_origin(merchant, API)
    }

    /// Select a trusted alternate API origin (e.g. `https://api2.mch.weixin.qq.com`).
    /// Individual request URLs cannot change this origin, including for v2 mTLS.
    pub fn at_origin(merchant: Merchant, origin: &str) -> Result<Self, PayError> {
        Self::from_builder(merchant, origin, reqwest::Client::builder)
    }

    pub(super) fn from_builder(
        merchant: Merchant,
        origin: &str,
        builder: impl Fn() -> reqwest::ClientBuilder,
    ) -> Result<Self, PayError> {
        let base = Url::parse(origin).map_err(|_| PayError::InvalidConfiguration)?;
        if base.scheme() != "https"
            || base.host().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || base.path() != "/"
        {
            return Err(PayError::InvalidConfiguration);
        }
        let v2 = Arc::new(pay_transport(
            builder().timeout(HTTP_TIMEOUT),
            Some(merchant.identity.clone()),
        )?);
        let v3 = Arc::new(pay_transport(builder().timeout(HTTP_TIMEOUT), None)?);
        let v3_files = Arc::new(pay_transport(
            builder()
                .connect_timeout(HTTP_TIMEOUT)
                .read_timeout(HTTP_TIMEOUT),
            None,
        )?);
        Ok(Self {
            base,
            merchant: Arc::new(merchant),
            v2,
            v3,
            v3_files,
            serial: None,
            headers: HeaderMap::new(),
        })
    }

    pub fn merchant(&self) -> &Merchant {
        &self.merchant
    }

    /// Supply an offline fixture transport or a trusted custom transport. A
    /// production replacement must enforce HTTPS/no redirects and v2 mTLS.
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.v2 = Arc::clone(&transport);
        self.v3_files = Arc::clone(&transport);
        self.v3 = transport;
        self
    }

    /// Attach `Wechatpay-Serial` to v3 requests; `None` selects the first
    /// configured platform key (the same default as `encrypt_sensitive`).
    pub fn with_serial_header(mut self, serial: Option<&str>) -> Result<Self, PayError> {
        self.serial = Some(self.merchant.platform_id(serial)?.into());
        Ok(self)
    }

    /// Add endpoint-specific request headers, such as `Accept-Language`.
    /// Routing, framing, signing, and the payload content type are managed by Pay.
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Result<Self, PayError> {
        if matches!(
            name.as_str(),
            "authorization"
                | "host"
                | "content-length"
                | "content-type"
                | "transfer-encoding"
                | "connection"
                | "trailer"
                | "upgrade"
                | "wechatpay-serial"
        ) {
            return Err(PayError::InvalidRequest);
        }
        self.headers.insert(name, value);
        Ok(self)
    }

    fn url(&self, path: &str, query: &[(&str, &str)]) -> Result<Url, PayError> {
        if path.is_empty()
            || path.starts_with("//")
            || path.contains(['\\', '#'])
            || path.chars().any(char::is_control)
        {
            return Err(PayError::InvalidRequest);
        }
        let mut url = self.base.join(path).map_err(|_| PayError::InvalidRequest)?;
        if url.scheme() != "https"
            || url.origin() != self.base.origin()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(PayError::InvalidRequest);
        }
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        Ok(url)
    }

    /// Send a v3 request with the supplied JSON/raw body bytes. The signed
    /// path and query come from the final URL, including existing percent escapes.
    pub async fn request_v3(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: impl Into<Vec<u8>>,
    ) -> Result<HttpResponse, PayError> {
        require_success(self.request_v3_verified(method, path, query, body).await?)
    }

    /// Keep signed API error responses so callers can inspect a business error
    /// code. An unsigned HTTP error yields only its status, never a response body.
    pub async fn request_v3_verified(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: impl Into<Vec<u8>>,
    ) -> Result<HttpResponse, PayError> {
        let url = self.url(path, query)?;
        self.send_v3(
            method,
            url,
            body.into(),
            V3Authorization::SignBody,
            Some(HeaderValue::from_static("application/json")),
        )
        .await
    }

    /// Send an already signed v3 JSON request. The caller signs the final
    /// method, encoded path and query, and the exact body bytes. The supplied
    /// authorization is used only for this call, with the same origin and
    /// response verification rules as [`Self::request_v3_verified`].
    pub async fn request_v3_with_authorization(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: impl Into<Vec<u8>>,
        authorization: HeaderValue,
    ) -> Result<HttpResponse, PayError> {
        let url = self.url(path, query)?;
        self.send_v3(
            method,
            url,
            body.into(),
            V3Authorization::Provided(authorization),
            Some(HeaderValue::from_static("application/json")),
        )
        .await
    }

    pub async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<T, PayError> {
        let response = self
            .request_v3(Method::GET, path, query, Vec::new())
            .await?;
        serde_json::from_slice(&response.body).map_err(|_| PayError::InvalidMessage)
    }

    pub async fn post_json<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, PayError> {
        let bytes = serde_json::to_vec(body).map_err(|_| PayError::InvalidRequest)?;
        let response = self.request_v3(Method::POST, path, &[], bytes).await?;
        serde_json::from_slice(&response.body).map_err(|_| PayError::InvalidMessage)
    }

    /// Fetch and decrypt the current platform certificate list. Requires an
    /// existing trusted key to authenticate the response. Deploy the resulting
    /// certificates with [`Merchant::with_platform_certificate`].
    pub async fn fetch_platform_certificates(&self) -> Result<Vec<PlatformCertificate>, PayError> {
        let response = self
            .request_v3(Method::GET, "/v3/certificates", &[], Vec::new())
            .await?;
        self.merchant.parse_platform_certificates(&response.body)
    }

    async fn send_v3(
        &self,
        method: Method,
        url: Url,
        body: Vec<u8>,
        authorization: V3Authorization<'_>,
        content_type: Option<HeaderValue>,
    ) -> Result<HttpResponse, PayError> {
        let request = self.v3_request(method, url, body, authorization, content_type)?;
        let response = send(self.v3.as_ref(), request).await?;
        self.verify_v3_response(response)
    }

    fn v3_request(
        &self,
        method: Method,
        url: Url,
        body: Vec<u8>,
        authorization: V3Authorization<'_>,
        content_type: Option<HeaderValue>,
    ) -> Result<HttpRequest, PayError> {
        if !is_v3(&url) {
            return Err(PayError::InvalidRequest);
        }
        let serial = self
            .merchant
            .request_serial(self.serial.as_deref(), now()?)?;
        let mut auth = match authorization {
            V3Authorization::SignBody => self.merchant.authorization(&method, &url, &body)?,
            V3Authorization::SignMetadata(metadata) => {
                self.merchant.authorization(&method, &url, metadata)?
            }
            V3Authorization::Provided(value) => {
                if !value.to_str().is_ok_and(|text| !text.trim().is_empty()) {
                    return Err(PayError::InvalidRequest);
                }
                value
            }
        };
        auth.set_sensitive(true);
        let mut headers = headers(content_type);
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.extend(self.headers.clone());
        headers.insert(AUTHORIZATION, auth);
        if let Some(serial) = serial {
            headers.insert(
                "wechatpay-serial",
                HeaderValue::from_str(serial).map_err(|_| PayError::InvalidConfiguration)?,
            );
        }
        Ok(HttpRequest {
            method,
            url,
            body,
            headers,
        })
    }

    fn verify_v3_response(&self, response: HttpResponse) -> Result<HttpResponse, PayError> {
        if !response.status.is_success() && !response.headers.contains_key("wechatpay-signature") {
            return Err(PayError::HttpStatus(response.status.as_u16()));
        }
        self.merchant.verify_v3(&response.headers, &response.body)?;
        Ok(response)
    }

    /// Request a WeChat Pay complaint image using its encoded path or complete
    /// same-origin URL. Most file responses are authenticated by TLS alone;
    /// if WeChat sends an RSA signature, it is verified before exposing the body.
    pub async fn v3_complaint_image(&self, media_url: &str) -> Result<StreamingResponse, PayError> {
        let url = self.url(media_url, &[])?;
        if !url
            .path()
            .strip_prefix("/v3/merchant-service/images/")
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
        {
            return Err(PayError::InvalidRequest);
        }
        self.v3_download(url, HeaderValue::from_static("*/*")).await
    }

    /// Send a signed GET for a v3 file endpoint that documents unsigned responses.
    /// Unsigned bytes are authenticated by TLS only; validate any endpoint-specific
    /// digest or encryption envelope before using the file. For ordinary bills use
    /// [`Self::v3_bill_to`], which applies their digest check.
    pub async fn v3_download_file(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<StreamingResponse, PayError> {
        self.v3_download(
            self.url(path, query)?,
            HeaderValue::from_static("application/json"),
        )
        .await
    }

    async fn v3_download(
        &self,
        url: Url,
        accept: HeaderValue,
    ) -> Result<StreamingResponse, PayError> {
        let response = self.v3_file_response(url, accept).await?;
        if response.headers().contains_key("wechatpay-signature") {
            let buffered = response.collect().await.map_err(|_| PayError::Transport)?;
            return self
                .verify_v3_response(buffered)
                .map(StreamingResponse::from);
        }
        Ok(response)
    }

    pub(super) async fn v3_file_response(
        &self,
        url: Url,
        accept: HeaderValue,
    ) -> Result<StreamingResponse, PayError> {
        let mut request = self.v3_request(
            Method::GET,
            url,
            Vec::new(),
            V3Authorization::SignBody,
            None,
        )?;
        request.headers.insert(ACCEPT, accept);
        let response = self
            .v3_files
            .send_stream(request)
            .await
            .map_err(|_| PayError::Transport)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(PayError::HttpStatus(response.status().as_u16()));
        }
        Ok(response)
    }

    pub(super) fn bill_download_url(&self, url: &str) -> Result<Url, PayError> {
        let download = self.url(url, &[])?;
        if !matches!(
            download.path(),
            "/v3/billdownload/file" | "/v3/bill/downloadurl"
        ) {
            return Err(PayError::InvalidMessage);
        }
        Ok(download)
    }

    /// Request a bill at a v3 application endpoint and download it to `writer`.
    /// The file endpoint has no RSA response signature. Instead, this checks
    /// the SHA-1 of the CSV against the signed metadata, decompressing `GZIP`
    /// when requested via `tar_type`. Use a staging writer: on any error its
    /// contents may be partial or unverified. The caller owns flushing it.
    pub async fn v3_bill_to(
        &self,
        path: &str,
        query: &[(&str, &str)],
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), PayError> {
        #[derive(Deserialize)]
        struct Bill {
            download_url: String,
            hash_type: String,
            hash_value: String,
        }

        let url = self.url(path, query)?;
        let mut gzip = false;
        for (_, value) in url.query_pairs().filter(|(key, _)| key == "tar_type") {
            if gzip || value != "GZIP" {
                return Err(PayError::InvalidRequest);
            }
            gzip = true;
        }
        let bill: Bill = self.get(url.as_str(), &[]).await?;
        let expected = bill_digest(&bill.hash_type, &bill.hash_value)?;
        let download = self.bill_download_url(&bill.download_url)?;
        let response = self
            .v3_download(download, HeaderValue::from_static("application/json"))
            .await?;
        let reader = file_reader(response);
        if gzip {
            let mut decoder = GzipDecoder::new(reader);
            decoder.multiple_members(true);
            copy_bill(decoder, writer, expected).await
        } else {
            copy_bill(reader, writer, expected).await
        }
    }

    /// Upload a media file's bytes. Custom JSON metadata is supported for
    /// endpoints requiring extra fields. Only the exact `meta` part is signed.
    pub async fn upload_media(
        &self,
        path: &str,
        filename: &str,
        media_type: &str,
        bytes: &[u8],
        meta: Option<&Value>,
    ) -> Result<HttpResponse, PayError> {
        if filename.is_empty() || filename.chars().any(char::is_control) {
            return Err(PayError::InvalidRequest);
        }
        let media_type: mime::Mime = media_type.parse().map_err(|_| PayError::InvalidRequest)?;
        let meta = match meta {
            Some(meta) if meta.is_object() => serde_json::to_vec(meta),
            Some(_) => return Err(PayError::InvalidRequest),
            None => {
                let hash = hex::encode(digest::digest(&digest::SHA256, bytes));
                serde_json::to_vec(&json!({ "filename": filename, "sha256": hash }))
            }
        }
        .map_err(|_| PayError::InvalidRequest)?;
        let boundary = format!("wechatpay-{}", nonce()?);
        let filename = filename.replace('\\', "\\\\").replace('"', "\\\"");
        let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"meta\"\r\nContent-Type: application/json\r\n\r\n").into_bytes();
        body.extend_from_slice(&meta);
        body.extend_from_slice(format!("\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {media_type}\r\n\r\n").as_bytes());
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let content_type =
            HeaderValue::from_str(&format!("multipart/form-data; boundary={boundary}"))
                .map_err(|_| PayError::InvalidRequest)?;
        require_success(
            self.send_v3(
                Method::POST,
                self.url(path, &[])?,
                body,
                V3Authorization::SignMetadata(&meta),
                Some(content_type),
            )
            .await?,
        )
    }

    /// Stream a local media file while signing only the JSON `meta` part.
    /// Without custom metadata, the file is read once to compute SHA-256 and
    /// rewound before upload. Keep the file unchanged until the request completes.
    pub async fn upload_media_file(
        &self,
        path: &str,
        file: impl AsRef<Path>,
        filename: &str,
        media_type: &str,
        meta: Option<&Value>,
    ) -> Result<HttpResponse, PayError> {
        if filename.is_empty() || filename.chars().any(char::is_control) {
            return Err(PayError::InvalidRequest);
        }
        let url = self.url(path, &[])?;
        if !is_v3(&url) {
            return Err(PayError::InvalidRequest);
        }
        let mut file = File::open(file).await.map_err(|_| PayError::FileIo)?;
        let info = file.metadata().await.map_err(|_| PayError::FileIo)?;
        if !info.is_file() {
            return Err(PayError::InvalidRequest);
        }
        let meta = match meta {
            Some(meta) if meta.is_object() => serde_json::to_vec(meta),
            Some(_) => return Err(PayError::InvalidRequest),
            None => {
                let mut hash = digest::Context::new(&digest::SHA256);
                let mut buffer = vec![0; 16 * 1024];
                loop {
                    let n = file.read(&mut buffer).await.map_err(|_| PayError::FileIo)?;
                    if n == 0 {
                        break;
                    }
                    hash.update(&buffer[..n]);
                }
                file.rewind().await.map_err(|_| PayError::FileIo)?;
                serde_json::to_vec(
                    &json!({ "filename": filename, "sha256": hex::encode(hash.finish()) }),
                )
            }
        }
        .map_err(|_| PayError::InvalidRequest)?;
        let file = Part::stream_with_length(file, info.len())
            .file_name(filename.to_owned())
            .mime_str(media_type)
            .map_err(|_| PayError::InvalidRequest)?;
        let form = Form::new()
            .part(
                "meta",
                Part::bytes(meta.clone())
                    .mime_str("application/json")
                    .map_err(|_| PayError::InvalidRequest)?,
            )
            .part("file", file);
        let request = self.v3_request(
            Method::POST,
            url,
            Vec::new(),
            V3Authorization::SignMetadata(&meta),
            None,
        )?;
        let response = self
            .v3
            .send_upload(request.with_body(UploadBody::Multipart(form)))
            .await
            .map_err(|_| PayError::Transport)?;
        require_success(self.verify_v3_response(response)?)
    }

    /// Signed XML request with a signed successful XML response, using mTLS.
    pub async fn v2_post(&self, path: &str, fields: V2Fields) -> Result<V2Fields, PayError> {
        self.v2_post_with_policy(path, fields, V2ResponseSignature::Required)
            .await
    }

    /// APIv2 XML-over-GET. Entrustweb query fields are signed; other legacy
    /// GET endpoints receive the query as supplied. For appauth use [`Self::v2_app_auth`].
    pub async fn v2_get(
        &self,
        path: &str,
        fields: V2Fields,
        policy: V2ResponseSignature,
    ) -> Result<V2Fields, PayError> {
        let algorithm = V2Algorithm::from_fields(&fields)?;
        let mut url = self.url(path, &[])?;
        if url.path() == APP_AUTH {
            return Err(PayError::InvalidRequest);
        }
        if SIGNED_WEB_PATHS.contains(&url.path()) {
            url = self.v2_signed_url(path, fields)?;
        } else if !fields.is_empty() {
            url.query_pairs_mut().extend_pairs(fields);
        }
        let response = self.send_v2(Method::GET, url, Vec::new()).await?;
        self.v2_response(&response.body, algorithm, policy)
    }

    pub async fn v2_post_with_policy(
        &self,
        path: &str,
        fields: V2Fields,
        policy: V2ResponseSignature,
    ) -> Result<V2Fields, PayError> {
        let fields = self.merchant.sign_v2(fields)?;
        let algorithm = V2Algorithm::from_fields(&fields)?;
        let response = self
            .send_v2(Method::POST, self.url(path, &[])?, xml(&fields)?)
            .await?;
        self.v2_response(&response.body, algorithm, policy)
    }

    /// Send a pre-signed XML request verbatim. Validate its signature first.
    pub async fn v2_post_xml(
        &self,
        path: &str,
        body: Vec<u8>,
        policy: V2ResponseSignature,
    ) -> Result<V2Fields, PayError> {
        let fields = parse_xml(&body, &["xml"])?;
        let algorithm = V2Algorithm::from_fields(&fields)?;
        self.merchant.verify_v2(&fields, algorithm)?;
        let response = self
            .send_v2(Method::POST, self.url(path, &[])?, body)
            .await?;
        self.v2_response(&response.body, algorithm, policy)
    }

    fn v2_response(
        &self,
        bytes: &[u8],
        algorithm: V2Algorithm,
        policy: V2ResponseSignature,
    ) -> Result<V2Fields, PayError> {
        let fields = parse_xml(bytes, &["xml"])?;
        let signed = fields.contains_key("sign");
        if signed {
            self.merchant.verify_v2(&fields, algorithm)?;
            if fields.get("return_code").map(String::as_str) == Some("SUCCESS")
                && fields.get("result_code").map(String::as_str) == Some("FAIL")
            {
                return Err(fields
                    .get("err_code")
                    .and_then(|code| V2ErrorCode::parse(code))
                    .map_or(PayError::Rejected, |code| PayError::V2Business { code }));
            }
        }
        // Protocol failures can be unsigned. No response fields are returned
        // in that case, and unsigned successes still fail closed by default.
        check_success(&fields)?;
        if !signed && policy == V2ResponseSignature::Required {
            return Err(PayError::InvalidSignature);
        }
        Ok(fields)
    }

    /// Download a v2 trade/fund-flow bill. A successful bill is CSV or gzip,
    /// authenticated by TLS; XML is the endpoint's error envelope.
    pub async fn v2_bill(&self, path: &str, fields: V2Fields) -> Result<HttpResponse, PayError> {
        self.v2_bill_stream(path, fields)
            .await?
            .collect()
            .await
            .map_err(|_| PayError::Transport)
    }

    /// Stream a v2 trade/fund-flow file after rejecting the endpoint's XML error format.
    pub async fn v2_bill_stream(
        &self,
        path: &str,
        fields: V2Fields,
    ) -> Result<StreamingResponse, PayError> {
        let url = self.url(path, &[])?;
        if !matches!(url.path(), "/pay/downloadbill" | "/pay/downloadfundflow") {
            return Err(PayError::InvalidRequest);
        }
        let request = self.v2_request(Method::POST, url, xml(&self.merchant.sign_v2(fields)?)?)?;
        let mut response = self
            .v2
            .send_stream(request)
            .await
            .map_err(|_| PayError::Transport)?;
        if !response.status().is_success() {
            return Err(PayError::HttpStatus(response.status().as_u16()));
        }
        if matches!(
            response
                .first_non_whitespace()
                .await
                .map_err(|_| PayError::Transport)?,
            None | Some(b'<')
        ) {
            return Err(PayError::Rejected);
        }
        Ok(response)
    }

    /// Build the signed GET URL used by the v2 appauth and entrustweb endpoints.
    /// Hand entrustweb URLs to the browser; these endpoints can redirect users.
    pub fn v2_signed_url(&self, path: &str, fields: V2Fields) -> Result<Url, PayError> {
        let mut url = self.url(path, &[])?;
        if url.query().is_some()
            || (url.path() != APP_AUTH && !SIGNED_WEB_PATHS.contains(&url.path()))
        {
            return Err(PayError::InvalidRequest);
        }
        url.query_pairs_mut()
            .extend_pairs(self.merchant.sign_v2(fields)?);
        Ok(url)
    }

    /// APIv2 appauth returns a TLS-authenticated JSON envelope (`retcode: 0`).
    pub async fn v2_app_auth<T: DeserializeOwned>(&self, fields: V2Fields) -> Result<T, PayError> {
        let url = self.v2_signed_url(APP_AUTH, fields)?;
        let response = self.send_v2(Method::GET, url, Vec::new()).await?;
        let value: Value =
            serde_json::from_slice(&response.body).map_err(|_| PayError::InvalidMessage)?;
        if value["retcode"].as_i64() != Some(0) {
            return Err(PayError::Rejected);
        }
        serde_json::from_value(value).map_err(|_| PayError::InvalidMessage)
    }

    async fn send_v2(
        &self,
        method: Method,
        url: Url,
        body: Vec<u8>,
    ) -> Result<HttpResponse, PayError> {
        require_success(send(self.v2.as_ref(), self.v2_request(method, url, body)?).await?)
    }

    fn v2_request(&self, method: Method, url: Url, body: Vec<u8>) -> Result<HttpRequest, PayError> {
        if is_v3(&url) {
            return Err(PayError::InvalidRequest);
        }
        let mut headers = headers(Some(HeaderValue::from_static("text/xml; charset=utf-8")));
        headers.extend(self.headers.clone());
        Ok(HttpRequest {
            method,
            url,
            body,
            headers,
        })
    }
}

pub(super) fn bill_digest(hash_type: &str, value: &str) -> Result<[u8; 20], PayError> {
    let mut expected = [0; 20];
    if hash_type != "SHA1" || hex::decode_to_slice(value, &mut expected).is_err() {
        return Err(PayError::InvalidMessage);
    }
    Ok(expected)
}

pub(super) fn file_reader(response: StreamingResponse) -> impl tokio::io::AsyncBufRead + Unpin {
    let stream = response
        .into_http()
        .into_body()
        .into_data_stream()
        .map_err(io::Error::other);
    StreamReader::new(Box::pin(stream))
}

pub(super) async fn copy_bill(
    mut reader: impl AsyncRead + Unpin,
    writer: &mut (impl AsyncWrite + Unpin),
    expected: [u8; 20],
) -> Result<(), PayError> {
    let mut hash = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    let mut buf = vec![0; 16 * 1024];
    loop {
        let n = reader.read(&mut buf).await.map_err(|_| PayError::FileIo)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        writer
            .write_all(&buf[..n])
            .await
            .map_err(|_| PayError::FileIo)?;
    }
    if hash.finish().as_ref() != expected {
        return Err(PayError::BillDigestMismatch);
    }
    Ok(())
}

fn is_v3(url: &Url) -> bool {
    ["/v3/", "/hk/v3/", "/global/v3/"]
        .iter()
        .any(|prefix| url.path().starts_with(prefix))
}

fn headers(content_type: Option<HeaderValue>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(content_type) = content_type {
        headers.insert(CONTENT_TYPE, content_type);
    }
    headers.insert(
        USER_AGENT,
        HeaderValue::from_static(concat!(
            env!("CARGO_PKG_NAME"),
            "/",
            env!("CARGO_PKG_VERSION")
        )),
    );
    headers
}

async fn send(transport: &dyn Transport, request: HttpRequest) -> Result<HttpResponse, PayError> {
    transport
        .send(request)
        .await
        .map_err(|_| PayError::Transport)
}

fn require_success(response: HttpResponse) -> Result<HttpResponse, PayError> {
    if !response.status.is_success() {
        return Err(PayError::HttpStatus(response.status.as_u16()));
    }
    Ok(response)
}
