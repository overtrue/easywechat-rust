//! JS API tickets and the canonical WeChat SHA-1 configuration signature.

use std::{
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};

use crate::kernel::{ApiClient, ApiError, Token, TokenCache, TokenProvider};

/// Ticket provider using an application-token-aware API client.
pub struct JsApiTicket {
    client: ApiClient,
    cache: TokenCache,
}

impl fmt::Debug for JsApiTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsApiTicket").finish_non_exhaustive()
    }
}

impl JsApiTicket {
    pub fn new(client: ApiClient) -> Self {
        Self {
            client,
            cache: TokenCache::default(),
        }
    }

    pub async fn refresh(&self) -> Result<Token, ApiError> {
        self.cache.refresh(|| self.fetch()).await
    }

    async fn fetch(&self) -> Result<Token, ApiError> {
        #[derive(Deserialize)]
        struct Response {
            ticket: Option<String>,
            expires_in: Option<u64>,
        }
        let response: Response = self
            .client
            .get("/cgi-bin/ticket/getticket", &[("type", "jsapi")])
            .await?;
        match (response.ticket, response.expires_in) {
            (Some(ticket), Some(seconds)) if !ticket.trim().is_empty() && seconds > 0 => {
                Token::new(ticket, Duration::from_secs(seconds))
            }
            _ => Err(ApiError::MissingTicket),
        }
    }
}

#[async_trait::async_trait]
impl TokenProvider for JsApiTicket {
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

/// Wire-ready `wx.config` parameters (also includes the URL that was signed).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JsSdkConfig {
    pub app_id: String,
    pub nonce_str: String,
    pub timestamp: u64,
    pub signature: String,
    pub url: String,
    pub js_api_list: Vec<String>,
    pub open_tag_list: Vec<String>,
    pub debug: bool,
}

impl JsSdkConfig {
    /// Sign the exact URL bytes before `#`, without URL reserialization.
    /// The nonce and timestamp must be reused unchanged in `wx.config`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        app_id: &str,
        ticket: &str,
        url: &str,
        nonce: &str,
        timestamp: u64,
        js_api_list: &[&str],
        open_tag_list: &[&str],
        debug: bool,
    ) -> Result<Self, ApiError> {
        let parsed = reqwest::Url::parse(url).map_err(|_| ApiError::InvalidRequest)?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || app_id.trim().is_empty()
            || ticket.trim().is_empty()
            || nonce.is_empty()
            || timestamp == 0
        {
            return Err(ApiError::InvalidRequest);
        }
        let url = url.split('#').next().ok_or(ApiError::InvalidRequest)?;
        let signature = sha1_hex(
            format!("jsapi_ticket={ticket}&noncestr={nonce}&timestamp={timestamp}&url={url}")
                .as_bytes(),
        );
        Ok(Self {
            app_id: app_id.to_owned(),
            nonce_str: nonce.to_owned(),
            timestamp,
            signature,
            url: url.to_owned(),
            js_api_list: js_api_list.iter().map(|s| (*s).to_owned()).collect(),
            open_tag_list: open_tag_list.iter().map(|s| (*s).to_owned()).collect(),
            debug,
        })
    }
}

pub(crate) fn sha1_hex(input: &[u8]) -> String {
    format!("{:x}", Sha1::digest(input))
}

pub(crate) fn nonce() -> Result<String, ApiError> {
    let mut bytes = [0_u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| ApiError::InvalidConfiguration)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut nonce = String::with_capacity(32);
    for byte in bytes {
        nonce.push(char::from(HEX[usize::from(byte >> 4)]));
        nonce.push(char::from(HEX[usize::from(byte & 15)]));
    }
    Ok(nonce)
}

pub(crate) fn timestamp() -> Result<u64, ApiError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| ApiError::InvalidConfiguration)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_upstream_fixture_and_wire_names() {
        let config = JsSdkConfig::sign(
            "mock-appid",
            "mock-ticket",
            "https://www.easywechat.com/#ignored",
            "mock-nonce",
            1601234567,
            &["api1"],
            &["wx-open-launch-weapp"],
            true,
        )
        .unwrap();
        assert_eq!(config.signature, "22772d2fb393ab9f7f6a5a54168a566fbf1ab767");
        let json = serde_json::to_value(config).unwrap();
        assert_eq!(json["appId"], "mock-appid");
        assert_eq!(json["nonceStr"], "mock-nonce");
        assert_eq!(json["openTagList"][0], "wx-open-launch-weapp");
    }

    #[test]
    fn does_not_normalize_signed_url() {
        let url = "https://EXAMPLE.com:443/a%2fb?b=2&a=%20";
        let config = JsSdkConfig::sign("app", "ticket", url, "nonce", 1, &[], &[], false).unwrap();
        assert_eq!(config.url, url);
        assert_eq!(
            config.signature,
            sha1_hex(
                format!("jsapi_ticket=ticket&noncestr=nonce&timestamp=1&url={url}").as_bytes()
            )
        );
    }
}
