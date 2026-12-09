//! WeChat Official Account stable access tokens.

use std::{error::Error, fmt, time::Duration};

use reqwest::{redirect::Policy, Client};
use serde::{Deserialize, Serialize};

const STABLE_TOKEN_URL: &str = "https://api.weixin.qq.com/cgi-bin/stable_token";

/// An async Official Account client. Credentials are not included in debug output.
pub struct OfficialAccount {
    app_id: String,
    secret: String,
    http: Client,
}

impl fmt::Debug for OfficialAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficialAccount").finish_non_exhaustive()
    }
}

/// Successful token response. Store the value as a credential and don't log it.
pub struct AccessToken {
    value: String,
    expires_in: Duration,
}

impl AccessToken {
    pub fn expose_secret(&self) -> &str {
        &self.value
    }

    /// The lifetime reported by WeChat, measured from issuance.
    pub fn expires_in(&self) -> Duration {
        self.expires_in
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenError {
    MissingCredentials,
    ClientInitialization,
    Transport,
    HttpStatus(u16),
    WeChat(i64),
    InvalidResponse,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCredentials => f.write_str("an App ID and App Secret are required"),
            Self::ClientInitialization => f.write_str("could not initialize the HTTP client"),
            Self::Transport => f.write_str("could not reach the WeChat API"),
            Self::HttpStatus(status) => write!(f, "WeChat returned HTTP {status}"),
            Self::WeChat(code) => write!(f, "WeChat returned error code {code}"),
            Self::InvalidResponse => f.write_str("invalid WeChat token response"),
        }
    }
}

impl Error for TokenError {}

#[derive(Serialize)]
struct TokenRequest<'a> {
    grant_type: &'static str,
    appid: &'a str,
    secret: &'a str,
    force_refresh: bool,
}

#[derive(Deserialize)]
struct TokenResponse {
    errcode: Option<i64>,
    access_token: Option<String>,
    expires_in: Option<u64>,
}

impl TokenResponse {
    fn into_token(self) -> Result<AccessToken, TokenError> {
        if let Some(code) = self.errcode.filter(|code| *code != 0) {
            return Err(TokenError::WeChat(code));
        }

        match (self.access_token, self.expires_in) {
            (Some(value), Some(seconds)) if !value.trim().is_empty() && seconds > 0 => {
                Ok(AccessToken {
                    value,
                    expires_in: Duration::from_secs(seconds),
                })
            }
            _ => Err(TokenError::InvalidResponse),
        }
    }
}

impl OfficialAccount {
    pub fn new(app_id: impl Into<String>, secret: impl Into<String>) -> Result<Self, TokenError> {
        let (app_id, secret) = (app_id.into(), secret.into());
        if app_id.trim().is_empty() || secret.trim().is_empty() {
            return Err(TokenError::MissingCredentials);
        }

        // Never forward the JSON credentials to a redirect target.
        let http = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| TokenError::ClientInitialization)?;

        Ok(Self {
            app_id,
            secret,
            http,
        })
    }

    /// Ask WeChat for a stable token without forcing rotation.
    ///
    /// The SDK does not cache tokens yet.
    pub async fn stable_access_token(&self) -> Result<AccessToken, TokenError> {
        self.send_token_request(false).await
    }

    /// Force WeChat to refresh its stable token. Only call when rotation is intended.
    pub async fn refresh_stable_access_token(&self) -> Result<AccessToken, TokenError> {
        self.send_token_request(true).await
    }

    fn token_request(&self, force_refresh: bool) -> TokenRequest<'_> {
        TokenRequest {
            grant_type: "client_credential",
            appid: &self.app_id,
            secret: &self.secret,
            force_refresh,
        }
    }

    fn build_token_request(&self, force_refresh: bool) -> reqwest::RequestBuilder {
        self.http
            .post(STABLE_TOKEN_URL)
            .json(&self.token_request(force_refresh))
    }

    async fn send_token_request(&self, force_refresh: bool) -> Result<AccessToken, TokenError> {
        let response = self
            .build_token_request(force_refresh)
            .send()
            .await
            .map_err(|_| TokenError::Transport)?;

        if !response.status().is_success() {
            return Err(TokenError::HttpStatus(response.status().as_u16()));
        }

        response
            .json::<TokenResponse>()
            .await
            .map_err(|error| {
                if error.is_decode() {
                    TokenError::InvalidResponse
                } else {
                    TokenError::Transport
                }
            })?
            .into_token()
    }
}

#[cfg(test)]
mod tests {
    use super::{OfficialAccount, TokenError, TokenResponse};
    use std::time::Duration;

    fn parse(json: &str) -> Result<super::AccessToken, TokenError> {
        serde_json::from_str::<TokenResponse>(json)
            .map_err(|_| TokenError::InvalidResponse)?
            .into_token()
    }

    #[test]
    fn stable_request_uses_explicit_rotation() {
        let account = OfficialAccount::new("test-app", "test-secret").unwrap();
        for flag in [false, true] {
            let request = account.build_token_request(flag).build().unwrap();
            assert_eq!(request.method(), reqwest::Method::POST);
            assert_eq!(request.url().as_str(), super::STABLE_TOKEN_URL);
            assert_eq!(
                request.headers()[reqwest::header::CONTENT_TYPE],
                "application/json"
            );
            let body = request.body().and_then(reqwest::Body::as_bytes).unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(body).unwrap(),
                serde_json::json!({
                    "grant_type": "client_credential",
                    "appid": "test-app",
                    "secret": "test-secret",
                    "force_refresh": flag
                })
            );
        }
        assert!(!format!("{account:?}").contains("test-secret"));
    }

    #[test]
    fn parses_and_redacts_the_token() {
        let token = parse(r#"{"access_token":"fixture-token","expires_in":7200}"#).unwrap();
        assert_eq!(token.expose_secret(), "fixture-token");
        assert_eq!(token.expires_in(), Duration::from_secs(7200));
        assert!(!format!("{token:?}").contains("fixture-token"));
    }

    #[test]
    fn reports_wechat_error_codes_without_server_message() {
        let error = parse(r#"{"errcode":40013,"errmsg":"private details"}"#).unwrap_err();
        assert_eq!(error, TokenError::WeChat(40013));
        assert!(!error.to_string().contains("private details"));
    }

    #[test]
    fn rejects_incomplete_or_malformed_success_payloads() {
        for input in [
            r#"{"errcode":0}"#,
            r#"{"access_token":" ","expires_in":1}"#,
            r#"{"access_token":"token","expires_in":0}"#,
            r#"{"access_token":"token","expires_in":"7200"}"#,
            "not json",
        ] {
            assert_eq!(parse(input).unwrap_err(), TokenError::InvalidResponse);
        }
    }

    #[test]
    fn rejects_missing_credentials() {
        assert_eq!(
            OfficialAccount::new("test-app", " ").unwrap_err(),
            TokenError::MissingCredentials
        );
    }
}
