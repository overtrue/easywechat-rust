use std::fmt;

use serde_json::{json, Value};

use super::{require_config, require_input};
use crate::kernel::{
    oauth::{validate_redirect, validate_state, verify_state},
    ApiClient, ApiError,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OAuthScope {
    Base,
    /// Legacy scope; current applications generally use `PrivateInfo` instead.
    UserInfo,
    PrivateInfo,
}

impl OAuthScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::Base => "snsapi_base",
            Self::UserInfo => "snsapi_userinfo",
            Self::PrivateInfo => "snsapi_privateinfo",
        }
    }
}

/// Third-party or legacy corporate OAuth. Both exchange codes with the suite credential.
pub struct OAuth {
    app_id: String,
    corporate: bool,
    agent_id: Option<u64>,
    client: ApiClient,
    identity_path: &'static str,
}

impl fmt::Debug for OAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth").finish_non_exhaustive()
    }
}

/// Raw OAuth data with redacted Debug. Unknown fields are retained for forward compatibility.
#[derive(Clone)]
pub struct OAuthUser {
    raw: Value,
}

impl fmt::Debug for OAuthUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthUser").finish_non_exhaustive()
    }
}

impl OAuthUser {
    pub fn value(&self) -> &Value {
        &self.raw
    }
    pub fn into_value(self) -> Value {
        self.raw
    }
    pub fn user_id(&self) -> Option<&str> {
        field(&self.raw, &["userid", "UserId"])
    }
    pub fn open_user_id(&self) -> Option<&str> {
        field(&self.raw, &["open_userid"])
    }
    pub fn open_id(&self) -> Option<&str> {
        field(&self.raw, &["openid", "OpenId"])
    }
    pub fn corp_id(&self) -> Option<&str> {
        field(&self.raw, &["corpid", "CorpId"])
    }
    pub fn expose_user_ticket(&self) -> Option<&str> {
        field(&self.raw, &["user_ticket"])
    }
}

impl OAuth {
    pub(super) fn suite(app_id: String, client: ApiClient) -> Result<Self, ApiError> {
        require_config(&[&app_id])?;
        Ok(Self {
            app_id,
            corporate: false,
            agent_id: None,
            client,
            identity_path: "cgi-bin/service/getuserinfo3rd",
        })
    }

    pub(super) fn corp(app_id: String, client: ApiClient) -> Result<Self, ApiError> {
        let mut oauth = Self::suite(app_id, client)?;
        oauth.corporate = true;
        Ok(oauth)
    }

    #[must_use]
    pub fn with_agent_id(mut self, agent_id: u64) -> Self {
        self.agent_id = Some(agent_id);
        self
    }

    /// Use the currently documented third-party identity endpoint for the
    /// single-use OAuth code. The default retains the legacy Socialite path.
    #[must_use]
    pub fn with_current_identity_endpoint(mut self) -> Self {
        self.identity_path = "cgi-bin/service/auth/getuserinfo3rd";
        self
    }

    /// Encode the redirect URI exactly once. The caller must store and verify `state`.
    /// Detailed legacy corp authorization requires an agent ID; it is optional for
    /// legacy `snsapi_base` and suite-ID-based authorization.
    pub fn authorization_url(
        &self,
        redirect_uri: &str,
        scope: OAuthScope,
        state: &str,
    ) -> Result<String, ApiError> {
        validate_redirect(redirect_uri)?;
        validate_state(state)?;
        if self.agent_id == Some(0)
            || (self.corporate && scope != OAuthScope::Base && self.agent_id.is_none())
        {
            return Err(ApiError::InvalidRequest);
        }
        let mut url = reqwest::Url::parse("https://open.weixin.qq.com/connect/oauth2/authorize")
            .map_err(|_| ApiError::InvalidConfiguration)?;
        url.query_pairs_mut().extend_pairs([
            ("appid", self.app_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("response_type", "code"),
            ("scope", scope.as_str()),
            ("state", state),
        ]);
        if let Some(agent_id) = self.agent_id {
            url.query_pairs_mut()
                .append_pair("agentid", &agent_id.to_string());
        }
        url.set_fragment(Some("wechat_redirect"));
        Ok(url.into())
    }

    /// Validate callback state before making the single-use code exchange.
    pub async fn user_from_callback(
        &self,
        code: &str,
        returned_state: &str,
        expected_state: &str,
        detailed: bool,
    ) -> Result<OAuthUser, ApiError> {
        verify_state(Some(returned_state), expected_state)?;
        self.user_from_code(code, detailed).await
    }

    /// Lower-level exchange for callers that have already verified their OAuth state.
    /// Detailed data requires a `user_ticket`; it never silently downgrades to basic data.
    pub async fn user_from_code(&self, code: &str, detailed: bool) -> Result<OAuthUser, ApiError> {
        require_input(&[code])?;
        if code.len() > 512 {
            return Err(ApiError::InvalidRequest);
        }
        let mut raw: Value = self
            .client
            .get(self.identity_path, &[("code", code)])
            .await?;
        if field(
            &raw,
            &["UserId", "userid", "open_userid", "openid", "OpenId"],
        )
        .is_none()
        {
            return Err(ApiError::InvalidResponse);
        }
        if let Some(corp_id) = field(&raw, &["CorpId", "corpid"]) {
            if self.corporate && corp_id != self.app_id {
                return Err(ApiError::InvalidResponse);
            }
        }
        if detailed {
            let ticket = field(&raw, &["user_ticket"]).ok_or(ApiError::MissingTicket)?;
            let details = self.user_details(ticket).await?;
            for keys in [
                &["userid", "UserId"][..],
                &["corpid", "CorpId"][..],
                &["open_userid"][..],
            ] {
                if let (Some(identity), Some(detail_identity)) =
                    (field(&raw, keys), field(&details.raw, keys))
                {
                    if identity != detail_identity {
                        return Err(ApiError::InvalidResponse);
                    }
                }
            }
            let object = raw.as_object_mut().ok_or(ApiError::InvalidResponse)?;
            object.extend(
                details
                    .raw
                    .as_object()
                    .ok_or(ApiError::InvalidResponse)?
                    .clone(),
            );
        }
        Ok(OAuthUser { raw })
    }

    /// `user_ticket` is sent in a JSON body, not in a URL or a corporation-token request.
    pub async fn user_details(&self, user_ticket: &str) -> Result<OAuthUser, ApiError> {
        require_input(&[user_ticket])?;
        let raw: Value = self
            .client
            .post(
                "cgi-bin/service/auth/getuserdetail3rd",
                &json!({"user_ticket": user_ticket}),
            )
            .await?;
        if field(&raw, &["userid", "open_userid"]).is_none() {
            return Err(ApiError::InvalidResponse);
        }
        if let Some(corp_id) = field(&raw, &["corpid", "CorpId"]) {
            if self.corporate && corp_id != self.app_id {
                return Err(ApiError::InvalidResponse);
            }
        }
        Ok(OAuthUser { raw })
    }
}

fn field<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| {
        value
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
    })
}
