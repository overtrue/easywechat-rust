use std::fmt;

use aes::Aes256;
use base64::{engine::general_purpose::STANDARD, Engine};
use cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyInit};
use md5::{Digest, Md5};
use reqwest::header::HeaderMap;
use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    legacy::{check_success, parse_xml},
    Merchant, PayError, V2Algorithm, V2Fields,
};
use crate::{
    callback::CallbackResponse,
    webhook::{read_post_with_error, HttpReply, WebhookError},
};

/// Return only after successfully processing (or recognizing a duplicate) notification.
pub const V3_SUCCESS_ACK: &str = r#"{"code":"SUCCESS","message":"成功"}"#;
pub const V2_SUCCESS_ACK: &str =
    "<xml><return_code>SUCCESS</return_code><return_msg>OK</return_msg></xml>";

/// An RSA-verified v3 envelope and its authenticated, decrypted JSON resource.
pub struct Notification {
    envelope: Value,
    resource: Value,
}

impl Notification {
    pub fn envelope(&self) -> &Value {
        &self.envelope
    }
    pub fn resource(&self) -> &Value {
        &self.resource
    }
    pub fn event_type(&self) -> &str {
        self.envelope["event_type"]
            .as_str()
            .expect("validated event_type")
    }
    pub fn is_paid(&self) -> bool {
        self.event_type() == "TRANSACTION.SUCCESS" && self.resource["trade_state"] == "SUCCESS"
    }
    /// Whether this is a refund notification, including closed and abnormal refunds.
    pub fn is_refunded(&self) -> bool {
        matches!(
            self.event_type(),
            "REFUND.SUCCESS" | "REFUND.ABNORMAL" | "REFUND.CLOSED"
        )
    }
}

impl fmt::Debug for Notification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Notification").finish_non_exhaustive()
    }
}

/// Legacy ECB refund notifications have neither a signature nor an authentication
/// tag. Treat these fields as lookup hints; confirm the refund with the API.
pub struct UnverifiedRefund(V2Fields);

impl UnverifiedRefund {
    pub fn unverified_fields(&self) -> &V2Fields {
        &self.0
    }
}

impl Merchant {
    /// Verify and decrypt an HTTP v3 notification, then acknowledge only after the handler succeeds.
    pub async fn serve_v3_http<B, F, Fut>(
        &self,
        request: http::Request<B>,
        handle: F,
    ) -> Result<HttpReply, WebhookError<PayError>>
    where
        B: http_body::Body<Data = bytes::Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        F: FnOnce(Notification) -> Fut,
        Fut: std::future::Future<Output = Result<(), PayError>>,
    {
        let request = read_post_with_error(request).await?;
        let event = self
            .notification(request.headers(), request.body())
            .map_err(WebhookError::Protocol)?;
        handle(event).await.map_err(WebhookError::Protocol)?;
        acknowledgement("application/json", V3_SUCCESS_ACK)
    }

    /// Serve a classic signed v2 callback. Unauthenticated ECB refunds have a separate decoder.
    pub async fn serve_v2_http<B, F, Fut>(
        &self,
        request: http::Request<B>,
        algorithm: V2Algorithm,
        handle: F,
    ) -> Result<HttpReply, WebhookError<PayError>>
    where
        B: http_body::Body<Data = bytes::Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        F: FnOnce(V2Fields) -> Fut,
        Fut: std::future::Future<Output = Result<(), PayError>>,
    {
        let request = read_post_with_error(request).await?;
        let event = self
            .v2_notification(request.body(), algorithm)
            .map_err(WebhookError::Protocol)?;
        handle(event).await.map_err(WebhookError::Protocol)?;
        acknowledgement("application/xml", V2_SUCCESS_ACK)
    }

    /// Serve a legacy XML-GCM callback on an explicitly configured route.
    /// Only authenticated inner fields reach the handler; any supplied v3
    /// signature headers must also verify. A successful handler gets a v3 ACK.
    pub async fn serve_xml_event_http<B, F, Fut>(
        &self,
        request: http::Request<B>,
        handle: F,
    ) -> Result<HttpReply, WebhookError<PayError>>
    where
        B: http_body::Body<Data = bytes::Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        F: FnOnce(V2Fields) -> Fut,
        Fut: std::future::Future<Output = Result<(), PayError>>,
    {
        let request = read_post_with_error(request).await?;
        let headers = request.headers();
        if [
            "wechatpay-signature",
            "wechatpay-timestamp",
            "wechatpay-nonce",
            "wechatpay-serial",
        ]
        .iter()
        .any(|name| headers.contains_key(*name))
        {
            self.verify_v3(headers, request.body())
                .map_err(WebhookError::Protocol)?;
        }
        let event = self
            .decrypt_xml_event(request.body())
            .map_err(WebhookError::Protocol)?;
        handle(event).await.map_err(WebhookError::Protocol)?;
        acknowledgement("application/json", V3_SUCCESS_ACK)
    }

    /// Authenticate the original wire bytes before decoding or dispatching an event.
    /// Use the envelope `id` for application-level idempotency across retries.
    pub fn notification(&self, headers: &HeaderMap, body: &[u8]) -> Result<Notification, PayError> {
        self.verify_v3(headers, body)?;
        let envelope: Value = serde_json::from_slice(body).map_err(|_| PayError::InvalidMessage)?;
        let encrypted = &envelope["resource"];
        let string = |name: &str| encrypted[name].as_str().ok_or(PayError::InvalidMessage);
        if envelope["event_type"].as_str().is_none_or(str::is_empty)
            || string("algorithm")? != "AEAD_AES_256_GCM"
        {
            return Err(PayError::InvalidMessage);
        }
        // Some resources omit associated_data when the AAD is empty.
        let aad = encrypted
            .get("associated_data")
            .map(|v| v.as_str().ok_or(PayError::InvalidMessage))
            .transpose()?
            .unwrap_or("");
        let plaintext = self.decrypt_resource(string("ciphertext")?, string("nonce")?, aad)?;
        let resource: Value =
            serde_json::from_slice(&plaintext).map_err(|_| PayError::InvalidMessage)?;
        if !resource.is_object() {
            return Err(PayError::InvalidMessage);
        }
        Ok(Notification { envelope, resource })
    }

    /// Verify a classic signed v2 payment notification.
    pub fn v2_notification(
        &self,
        body: &[u8],
        expected: V2Algorithm,
    ) -> Result<V2Fields, PayError> {
        let fields = self.verify_v2_xml(body, expected)?;
        check_success(&fields)?;
        Ok(fields)
    }

    /// Legacy XML GCM events authenticate only the encrypted XML. Outer fields
    /// such as `event_type` are not covered by the tag and are not returned.
    pub fn decrypt_xml_event(&self, body: &[u8]) -> Result<V2Fields, PayError> {
        let fields = parse_xml(body, &["xml"])?;
        let get = |key: &str| {
            fields
                .get(key)
                .map(String::as_str)
                .ok_or(PayError::InvalidMessage)
        };
        if get("event_algorithm")? != "AEAD_AES_256_GCM" {
            return Err(PayError::InvalidMessage);
        }
        let plaintext = self.decrypt_resource(
            get("event_ciphertext")?,
            get("event_nonce")?,
            get("event_associated_data")?,
        )?;
        parse_xml(&plaintext, &["xml", "root"])
    }

    /// Decode v2 `req_info` with AES-256-ECB / PKCS#7 and the lowercase MD5
    /// hex of the v2 API key. This format cannot authenticate a refund.
    pub fn decrypt_legacy_refund(&self, body: &[u8]) -> Result<UnverifiedRefund, PayError> {
        let outer = parse_xml(body, &["xml"])?;
        check_success(&outer)?;
        let encoded = outer.get("req_info").ok_or(PayError::InvalidMessage)?;
        let mut buf = STANDARD
            .decode(encoded)
            .map_err(|_| PayError::InvalidMessage)?;
        let key = Zeroizing::new(hex::encode(Md5::digest(self.v2_key()?.as_bytes())));
        let cipher = Aes256::new_from_slice(key.as_bytes()).map_err(|_| PayError::Crypto)?;
        let plaintext = cipher
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|_| PayError::InvalidMessage)?;
        Ok(UnverifiedRefund(parse_xml(plaintext, &["root", "xml"])?))
    }
}

fn acknowledgement(
    content_type: &'static str,
    body: &'static str,
) -> Result<HttpReply, WebhookError<PayError>> {
    CallbackResponse::ok(content_type, body)
        .into_http()
        .map_err(|_| WebhookError::Protocol(PayError::InvalidMessage))
}
