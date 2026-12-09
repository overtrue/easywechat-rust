use std::{fmt, time::Duration};

use serde::Serialize;
use serde_json::{json, Value};

use super::{credentials::response_token, require_input, AuthorizedCorp, OpenWork};
use crate::kernel::{ApiError, Token};

/// Short-lived pre-authorization code. Debug output is redacted.
#[derive(Clone, Debug)]
pub struct PreAuthCode(Token);

impl PreAuthCode {
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
    pub fn expires_in(&self) -> Duration {
        self.0.expires_in()
    }
}

/// Authorization mode accepted by `set_session_info`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationType {
    Test,
    Permanent,
}

/// Complete authorization response, including agent privileges and optional permanent code.
/// Access to the raw response is explicit because it can contain credentials and personal data.
#[derive(Clone)]
pub struct Authorization {
    corp_id: String,
    raw: Value,
}

impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorization").finish_non_exhaustive()
    }
}

impl Authorization {
    fn from_response(raw: Value, permanent: bool) -> Result<Self, ApiError> {
        let corp_id = raw
            .pointer("/auth_corp_info/corpid")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(ApiError::InvalidResponse)?
            .to_owned();
        if permanent
            && raw
                .get("permanent_code")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .is_none()
        {
            return Err(ApiError::InvalidResponse);
        }
        Ok(Self { corp_id, raw })
    }

    pub fn corp_id(&self) -> &str {
        &self.corp_id
    }
    pub fn value(&self) -> &Value {
        &self.raw
    }
    pub fn into_value(self) -> Value {
        self.raw
    }
    pub fn expose_permanent_code(&self) -> Option<&str> {
        self.raw.get("permanent_code").and_then(Value::as_str)
    }

    /// Build a refreshable authorized application from a permanent-code exchange result.
    pub fn authorized_corp(&self, application: &OpenWork) -> Result<AuthorizedCorp, ApiError> {
        application.authorized_corp(
            &self.corp_id,
            self.expose_permanent_code()
                .ok_or(ApiError::InvalidRequest)?,
        )
    }
}

impl OpenWork {
    /// Obtain a short-lived code for the installation/authorization page.
    pub async fn pre_auth_code(&self) -> Result<PreAuthCode, ApiError> {
        let response = self
            .suite_client()?
            .get("cgi-bin/service/get_pre_auth_code", &[])
            .await?;
        response_token(response, "pre_auth_code").map(PreAuthCode)
    }

    /// Build the third-party suite installation URL. `state` must be checked on return.
    pub fn authorization_url(
        &self,
        pre_auth_code: &str,
        redirect_uri: &str,
        state: &str,
    ) -> Result<String, ApiError> {
        require_input(&[pre_auth_code])?;
        crate::kernel::oauth::validate_redirect(redirect_uri)?;
        crate::kernel::oauth::validate_state(state)?;
        let mut url = reqwest::Url::parse("https://open.work.weixin.qq.com/3rdapp/install")
            .map_err(|_| ApiError::InvalidConfiguration)?;
        url.query_pairs_mut().extend_pairs([
            ("suite_id", self.suite_id()),
            ("pre_auth_code", pre_auth_code),
            ("redirect_uri", redirect_uri),
            ("state", state),
        ]);
        Ok(url.into())
    }

    /// Configure a pre-authorization session, preserving additional official fields.
    pub async fn set_session_info(
        &self,
        pre_auth_code: &str,
        session_info: &impl Serialize,
    ) -> Result<Value, ApiError> {
        require_input(&[pre_auth_code])?;
        let info = serde_json::to_value(session_info).map_err(|_| ApiError::InvalidRequest)?;
        if !info.is_object() {
            return Err(ApiError::InvalidRequest);
        }
        self.suite_client()?
            .post(
                "cgi-bin/service/set_session_info",
                &json!({
                    "pre_auth_code": pre_auth_code, "session_info": info,
                }),
            )
            .await
    }

    pub async fn set_authorization_type(
        &self,
        pre_auth_code: &str,
        kind: AuthorizationType,
    ) -> Result<Value, ApiError> {
        let auth_type = match kind {
            AuthorizationType::Test => 1,
            AuthorizationType::Permanent => 0,
        };
        self.set_session_info(pre_auth_code, &json!({"auth_type": auth_type}))
            .await
    }

    /// Exchange a single-use `auth_code` from `create_auth` or the installation redirect.
    /// Persist the returned permanent code securely; it is needed for subsequent corp tokens.
    pub async fn exchange_authorization(&self, auth_code: &str) -> Result<Authorization, ApiError> {
        self.exchange_authorization_at("cgi-bin/service/get_permanent_code", auth_code)
            .await
    }

    /// Exchange an authorization code using WeCom's v2 permanent-code endpoint.
    /// Unlike the legacy endpoint, v2 does not return an access token or agent privileges.
    pub async fn exchange_authorization_v2(
        &self,
        auth_code: &str,
    ) -> Result<Authorization, ApiError> {
        if !(64..=512).contains(&auth_code.len()) {
            return Err(ApiError::InvalidRequest);
        }
        self.exchange_authorization_at("cgi-bin/service/v2/get_permanent_code", auth_code)
            .await
    }

    async fn exchange_authorization_at(
        &self,
        path: &str,
        auth_code: &str,
    ) -> Result<Authorization, ApiError> {
        require_input(&[auth_code])?;
        let response = self
            .suite_client()?
            .post(path, &json!({"auth_code": auth_code}))
            .await?;
        Authorization::from_response(response, true)
    }

    pub async fn authorization(
        &self,
        corp_id: &str,
        permanent_code: &str,
    ) -> Result<Authorization, ApiError> {
        self.authorization_at("cgi-bin/service/get_auth_info", corp_id, permanent_code)
            .await
    }

    /// Get authorization information using WeCom's v2 endpoint, which omits
    /// the legacy plugin QR code. The returned corp ID must match the request.
    pub async fn authorization_v2(
        &self,
        corp_id: &str,
        permanent_code: &str,
    ) -> Result<Authorization, ApiError> {
        self.authorization_at("cgi-bin/service/v2/get_auth_info", corp_id, permanent_code)
            .await
    }

    async fn authorization_at(
        &self,
        path: &str,
        corp_id: &str,
        permanent_code: &str,
    ) -> Result<Authorization, ApiError> {
        require_input(&[corp_id, permanent_code])?;
        let response = self
            .suite_client()?
            .post(
                path,
                &json!({
                    "auth_corpid": corp_id, "permanent_code": permanent_code,
                }),
            )
            .await?;
        let authorization = Authorization::from_response(response, false)?;
        if authorization.corp_id() != corp_id {
            return Err(ApiError::InvalidResponse);
        }
        Ok(authorization)
    }
}
