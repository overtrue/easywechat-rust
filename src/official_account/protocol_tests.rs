use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
};

use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

use super::{
    js_sdk::JsApiTicket,
    oauth::{OAuth, Scope},
    AccessTokenProvider, Config, OfficialAccount, TokenMode,
};
use crate::kernel::{
    ApiClient, ApiError, FixedToken, HttpRequest, HttpResponse, RetryOptions, TokenProvider,
    Transport,
};

/// Offline transport: exhausting fixtures is an error, never a network fallback.
pub(crate) struct FixtureTransport {
    responses: Mutex<VecDeque<HttpResponse>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl FixtureTransport {
    pub(crate) fn new(responses: &[&str]) -> Arc<Self> {
        Self::with_responses(
            responses
                .iter()
                .map(|body| HttpResponse::new(StatusCode::OK, body.as_bytes())),
        )
    }

    pub(crate) fn with_responses(responses: impl IntoIterator<Item = HttpResponse>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses.into_iter().collect()),
            requests: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn requests(&self) -> MutexGuard<'_, Vec<HttpRequest>> {
        self.requests.lock().unwrap()
    }
}

#[tokio::test]
async fn global_retry_applies_to_business_calls_but_not_credential_or_login_exchanges() {
    use crate::mini_app::MiniApp;
    use std::time::Duration;

    let config = Config::new("app", Some("secret".into()))
        .unwrap()
        .with_retry(RetryOptions {
            max_retries: 1,
            initial_delay: Duration::ZERO,
            ..RetryOptions::default()
        });
    for (is_mini_app, exchange) in [(true, "/sns/jscode2session"), (false, "/cgi-bin/token")] {
        let unavailable = || HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE, b"down");
        let transport = FixtureTransport::with_responses([
            unavailable(),
            unavailable(),
            HttpResponse::new(StatusCode::OK, b"{}"),
        ]);
        let token = Arc::new(FixedToken::new("api-token").unwrap());
        let client = if is_mini_app {
            let app = MiniApp::from_config(config.clone())
                .unwrap()
                .with_token_provider(token)
                .with_transport(transport.clone())
                .unwrap();
            assert!(matches!(
                app.code_to_session("once").await,
                Err(ApiError::HttpStatus(503))
            ));
            app.client().clone()
        } else {
            let app = OfficialAccount::from_config(config.clone())
                .unwrap()
                .with_token_provider(token)
                .with_transport(transport.clone())
                .unwrap();
            assert!(matches!(
                app.legacy_access_token().await,
                Err(ApiError::HttpStatus(503))
            ));
            app.client().clone()
        };
        assert_eq!(
            client.get::<Value>("/business", &[]).await.unwrap(),
            json!({})
        );
        let requests = transport.requests();
        assert_eq!(
            requests
                .iter()
                .map(|request| request.url.path())
                .collect::<Vec<_>>(),
            [exchange, "/business", "/business"]
        );
    }
}

#[tokio::test]
async fn configured_api_base_scopes_account_credentials_login_and_business_requests() {
    use crate::mini_app::MiniApp;

    let transport = FixtureTransport::new(&[
        r#"{"access_token":"oa-token","expires_in":7200}"#,
        r#"{"errcode":0}"#,
        r#"{"openid":"open","session_key":"tiihtNczf5v6AKRyjwEUhQ=="}"#,
        r#"{"access_token":"mini-token","expires_in":7200}"#,
        r#"{"phone_info":{"phoneNumber":"012345"}}"#,
    ]);
    let config = Config::new("oa", Some("oa-secret".into()))
        .unwrap()
        .with_api_base("https://wechat-gateway.example/proxy");
    let official = OfficialAccount::from_config(config)
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();
    let mini_app = MiniApp::from_config(
        Config::new("mini", Some("mini-secret".into()))
            .unwrap()
            .with_api_base("https://wechat-gateway.example/proxy"),
    )
    .unwrap()
    .with_transport(transport.clone())
    .unwrap();

    assert_eq!(
        official.client().get::<Value>("/../outside", &[]).await,
        Err(ApiError::InvalidRequest)
    );
    official
        .client()
        .get::<Value>("/cgi-bin/user/get", &[])
        .await
        .unwrap();
    mini_app.code_to_session("login-code").await.unwrap();
    mini_app.get_phone_number("phone-code").await.unwrap();

    let requests = transport.requests();
    assert_eq!(requests.len(), 5);
    for (request, path) in requests.iter().zip([
        "/proxy/cgi-bin/token",
        "/proxy/cgi-bin/user/get",
        "/proxy/sns/jscode2session",
        "/proxy/cgi-bin/token",
        "/proxy/wxa/business/getuserphonenumber",
    ]) {
        assert_eq!(request.url.scheme(), "https");
        assert_eq!(request.url.host_str(), Some("wechat-gateway.example"));
        assert_eq!(request.url.path(), path);
    }
    assert_eq!(query(&requests[0])["secret"], "oa-secret");
    assert_eq!(query(&requests[1])["access_token"], "oa-token");
    assert_eq!(query(&requests[2])["secret"], "mini-secret");
    assert!(!query(&requests[2]).contains_key("access_token"));
    assert_eq!(query(&requests[3])["secret"], "mini-secret");
    assert_eq!(query(&requests[4])["access_token"], "mini-token");

    for invalid_url in [
        "http://wechat-gateway.example/",
        "https://private-user@wechat-gateway.example/",
        "https://wechat-gateway.example/?token=private",
    ] {
        let config = Config::new("app", Some("secret".into()))
            .unwrap()
            .with_api_base(invalid_url);
        assert_eq!(
            OfficialAccount::from_config(config.clone()).unwrap_err(),
            ApiError::InvalidConfiguration
        );
        assert!(matches!(
            MiniApp::from_config(config),
            Err(ApiError::InvalidConfiguration)
        ));
    }
}

#[async_trait::async_trait]
impl Transport for FixtureTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        self.requests.lock().unwrap().push(request);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(ApiError::Transport)
    }
}

pub(crate) fn query(request: &HttpRequest) -> BTreeMap<String, String> {
    request.url.query_pairs().into_owned().collect()
}

#[tokio::test]
async fn standalone_stable_token_provider_caches_and_refreshes_without_forcing_rotation() {
    const SECRET: &str = r#"fixture-secret+\""#;

    let transport = FixtureTransport::new(&[
        r#"{"access_token":"standalone-stable","expires_in":7200}"#,
        r#"{"access_token":"refreshed-stable","expires_in":7200}"#,
    ]);
    let provider = AccessTokenProvider::new("standalone-app", SECRET, TokenMode::Stable)
        .unwrap()
        .with_transport(transport.clone());
    assert!(transport.requests().is_empty());

    for _ in 0..2 {
        assert_eq!(
            provider.token().await.unwrap().expose_secret(),
            "standalone-stable"
        );
    }

    assert_eq!(transport.requests().len(), 1);
    assert_eq!(
        provider.refresh().await.unwrap().expose_secret(),
        "refreshed-stable"
    );
    assert_eq!(transport.requests().len(), 2);
    assert_eq!(
        provider.token().await.unwrap().expose_secret(),
        "refreshed-stable"
    );

    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    let expected_body = json!({
        "appid": "standalone-app",
        "secret": SECRET,
        "grant_type": "client_credential",
        "force_refresh": false,
    });
    for request in requests.iter() {
        assert_eq!(request.method, Method::POST);
        assert_eq!(
            request.url.as_str(),
            "https://api.weixin.qq.com/cgi-bin/stable_token"
        );
        assert_eq!(
            request.headers[reqwest::header::CONTENT_TYPE],
            "application/json"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            expected_body
        );
    }
}

#[tokio::test]
async fn stable_tokens_cache_and_explicit_rotation_use_real_wire_shape() {
    let transport = FixtureTransport::new(&[
        r#"{"access_token":"stable-1","expires_in":7200}"#,
        r#"{"access_token":"stable-2","expires_in":7200}"#,
    ]);
    let app = OfficialAccount::new("app", "secret")
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();
    let (a, b) = tokio::join!(app.stable_access_token(), app.stable_access_token());
    assert_eq!(a.unwrap().expose_secret(), b.unwrap().expose_secret());
    assert_eq!(
        app.refresh_stable_access_token()
            .await
            .unwrap()
            .expose_secret(),
        "stable-2"
    );
    assert_eq!(
        app.stable_access_token().await.unwrap().expose_secret(),
        "stable-2"
    );
    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    for (request, flag) in requests.iter().zip([false, true]) {
        assert_eq!(request.method, Method::POST);
        assert_eq!(
            request.url.as_str(),
            "https://api.weixin.qq.com/cgi-bin/stable_token"
        );
        assert_eq!(
            request.headers[reqwest::header::CONTENT_TYPE],
            "application/json"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            json!({
                "appid": "app", "secret": "secret", "grant_type": "client_credential", "force_refresh": flag,
            })
        );
    }
}

#[tokio::test]
async fn rebuilding_account_with_rotated_secret_does_not_inherit_token_cache() {
    const APP_ID: &str = "fixture-app";
    const OLD_SECRET: &str = "old-fixture-secret";
    const NEW_SECRET: &str = "new-fixture-secret";

    let transport = FixtureTransport::new(&[
        r#"{"access_token":"old-token","expires_in":7200}"#,
        r#"{"access_token":"new-token","expires_in":7200}"#,
    ]);
    let build = |secret: &str| {
        let config = Config::new(APP_ID, Some(secret.into()))
            .unwrap()
            .with_token_mode(TokenMode::Stable);
        OfficialAccount::from_config(config)
            .unwrap()
            .with_transport(transport.clone())
            .unwrap()
    };

    let old_account = build(OLD_SECRET);
    assert_eq!(
        old_account.access_token().await.unwrap().expose_secret(),
        "old-token"
    );
    assert_eq!(transport.requests().len(), 1);
    let new_account = build(NEW_SECRET);
    for (account, token) in [
        (&new_account, "new-token"),
        (&old_account, "old-token"),
        (&new_account, "new-token"),
    ] {
        assert_eq!(account.access_token().await.unwrap().expose_secret(), token);
    }

    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    for (request, secret) in requests.iter().zip([OLD_SECRET, NEW_SECRET]) {
        assert_eq!(request.method, Method::POST);
        assert_eq!(
            request.url.as_str(),
            "https://api.weixin.qq.com/cgi-bin/stable_token"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            json!({
                "appid": APP_ID,
                "secret": secret,
                "grant_type": "client_credential",
                "force_refresh": false,
            })
        );
    }
}

#[tokio::test]
async fn legacy_cache_and_stable_cache_are_separate() {
    let transport = FixtureTransport::new(&[
        r#"{"access_token":"legacy","expires_in":7200}"#,
        r#"{"access_token":"stable","expires_in":7200}"#,
    ]);
    let app = OfficialAccount::from_config(Config::new("app", Some("secret".into())).unwrap())
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();
    assert_eq!(app.access_token().await.unwrap().expose_secret(), "legacy");
    assert_eq!(
        app.stable_access_token().await.unwrap().expose_secret(),
        "stable"
    );
    assert_eq!(
        app.legacy_access_token().await.unwrap().expose_secret(),
        "legacy"
    );
    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, Method::GET);
    assert_eq!(requests[0].url.path(), "/cgi-bin/token");
    assert_eq!(
        query(&requests[0]),
        BTreeMap::from([
            ("appid".into(), "app".into()),
            ("secret".into(), "secret".into()),
            ("grant_type".into(), "client_credential".into()),
        ])
    );
    assert!(requests[0].body.is_empty());
}

#[tokio::test]
async fn standalone_legacy_token_provider_fetches_with_supplied_credentials_and_caches() {
    const APP_ID: &str = "legacy-app";
    const SECRET: &str = "fixture-secret+A/B=&";

    let transport =
        FixtureTransport::new(&[r#"{"access_token":"legacy-token","expires_in":7200}"#]);
    let provider = AccessTokenProvider::new(APP_ID, SECRET, TokenMode::Legacy)
        .unwrap()
        .with_transport(transport.clone());
    assert!(transport.requests().is_empty());

    for _ in 0..2 {
        assert_eq!(
            provider.token().await.unwrap().expose_secret(),
            "legacy-token"
        );
    }

    let requests = transport.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, Method::GET);
    assert_eq!(request.url.scheme(), "https");
    assert_eq!(request.url.host_str(), Some("api.weixin.qq.com"));
    assert_eq!(request.url.path(), "/cgi-bin/token");
    assert_eq!(request.url.query_pairs().count(), 3);
    assert_eq!(
        query(request),
        BTreeMap::from([
            ("appid".into(), APP_ID.into()),
            ("secret".into(), SECRET.into()),
            ("grant_type".into(), "client_credential".into()),
        ])
    );
    assert!(request.body.is_empty());
}

#[tokio::test]
async fn explicit_legacy_refresh_replaces_a_still_valid_cached_token() {
    let transport = FixtureTransport::new(&[
        r#"{"access_token":"legacy-1","expires_in":7200}"#,
        r#"{"access_token":"legacy-2","expires_in":7200}"#,
    ]);
    let config = Config::new("fixture-app", Some("fixture-secret".into()))
        .unwrap()
        .with_token_mode(TokenMode::Legacy);
    let app = OfficialAccount::from_config(config)
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();

    for _ in 0..2 {
        assert_eq!(
            app.legacy_access_token().await.unwrap().expose_secret(),
            "legacy-1"
        );
    }
    assert_eq!(transport.requests().len(), 1);

    assert_eq!(
        app.refresh_legacy_access_token()
            .await
            .unwrap()
            .expose_secret(),
        "legacy-2"
    );
    assert_eq!(transport.requests().len(), 2);

    assert_eq!(
        app.legacy_access_token().await.unwrap().expose_secret(),
        "legacy-2"
    );
    assert_eq!(
        app.access_token().await.unwrap().expose_secret(),
        "legacy-2"
    );
    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    let refresh = &requests[1];
    assert_eq!(refresh.method, Method::GET);
    assert_eq!(refresh.url.scheme(), "https");
    assert_eq!(refresh.url.host_str(), Some("api.weixin.qq.com"));
    assert_eq!(refresh.url.path(), "/cgi-bin/token");
    assert_eq!(refresh.url.query_pairs().count(), 3);
    assert_eq!(
        query(refresh),
        BTreeMap::from([
            ("appid".into(), "fixture-app".into()),
            ("secret".into(), "fixture-secret".into()),
            ("grant_type".into(), "client_credential".into()),
        ])
    );
    assert!(refresh.body.is_empty());
}

#[tokio::test]
async fn expired_application_token_is_rotated_and_replayed_once() {
    let transport = FixtureTransport::new(&[
        r#"{"access_token":"old-token","expires_in":7200}"#,
        r#"{"errcode":42001,"errmsg":"access_token expired private details"}"#,
        r#"{"access_token":"new-token","expires_in":7200}"#,
        r#"{"errcode":0,"ok":true}"#,
    ]);
    let app = OfficialAccount::new("app", "secret")
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();
    let result: Value = app
        .client()
        .post("/cgi-bin/menu/create", &json!({"button": []}))
        .await
        .unwrap();
    assert_eq!(result["ok"], true);
    let requests = transport.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(query(&requests[1])["access_token"], "old-token");
    assert_eq!(query(&requests[3])["access_token"], "new-token");
    assert_eq!(requests[1].body, requests[3].body);
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[2].body).unwrap()["force_refresh"],
        false
    );
}

#[tokio::test]
async fn rejected_tokens_share_replacement_and_failures_are_not_cached() {
    let transport = FixtureTransport::new(&[
        r#"{"errcode":40013,"errmsg":"private-secret"}"#,
        r#"{"access_token":"old","expires_in":7200}"#,
        r#"{"access_token":"new","expires_in":7200}"#,
    ]);
    let provider = super::AccessTokenProvider::new("app", "secret", TokenMode::Stable)
        .unwrap()
        .with_transport(transport.clone());
    assert_eq!(provider.token().await.unwrap_err(), ApiError::WeChat(40013));
    assert_eq!(provider.token().await.unwrap().expose_secret(), "old");
    let (a, b) = tokio::join!(
        provider.refresh_after_rejection("old"),
        provider.refresh_after_rejection("old")
    );
    assert_eq!(a.unwrap().unwrap().expose_secret(), "new");
    assert_eq!(b.unwrap().unwrap().expose_secret(), "new");
    assert_eq!(transport.requests().len(), 3);
    assert!(!format!("{provider:?}").contains("secret"));
}

#[tokio::test]
async fn token_override_does_not_replace_direct_credentials_or_oauth() {
    let transport = FixtureTransport::new(&[
        r#"{"ok":true}"#,
        r#"{"access_token":"direct-token","expires_in":7200}"#,
        r#"{"access_token":"user-token","refresh_token":"refresh","expires_in":7200,"openid":"user","scope":"snsapi_base"}"#,
    ]);
    let app = OfficialAccount::new("app", "secret")
        .unwrap()
        .with_token_provider(Arc::new(FixedToken::new("override-token").unwrap()))
        .with_transport(transport.clone())
        .unwrap();
    let _: Value = app
        .client()
        .get("/cgi-bin/user/get", &[("openid", "user")])
        .await
        .unwrap();
    assert_eq!(
        app.stable_access_token().await.unwrap().expose_secret(),
        "direct-token"
    );
    let user = app.oauth().unwrap().user_from_code("code").await.unwrap();
    assert_eq!(user.open_id(), "user");
    assert_eq!(user.token().access_token().expose_secret(), "user-token");
    let requests = transport.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(query(&requests[0])["access_token"], "override-token");
    assert!(query(&requests[1]).is_empty());
    assert_eq!(query(&requests[2])["secret"], "secret");
    assert!(!query(&requests[2]).contains_key("access_token"));
}

#[tokio::test]
async fn authorizer_app_supports_api_and_tickets_but_not_direct_exchange() {
    let transport = FixtureTransport::new(&[r#"{"ticket":"mock-ticket","expires_in":7200}"#]);
    let app = OfficialAccount::from_authorizer(
        "mock-appid",
        Arc::new(FixedToken::new("authorizer-token").unwrap()),
    )
    .unwrap()
    .with_transport(transport.clone())
    .unwrap();
    let config = app
        .js_sdk_config_with_nonce(
            "https://www.easywechat.com/",
            "mock-nonce",
            1601234567,
            &["api"],
            &[],
            false,
        )
        .await
        .unwrap();
    assert_eq!(config.signature, "22772d2fb393ab9f7f6a5a54168a566fbf1ab767");
    app.js_api_ticket().await.unwrap();
    assert!(app.stable_access_token().await.is_err());
    assert_eq!(
        app.oauth()
            .unwrap()
            .exchange_code("code")
            .await
            .unwrap_err(),
        ApiError::InvalidConfiguration
    );
    let requests = transport.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/cgi-bin/ticket/getticket");
    assert_eq!(query(&requests[0])["type"], "jsapi");
    assert_eq!(query(&requests[0])["access_token"], "authorizer-token");
}

#[tokio::test]
async fn standalone_js_api_tickets_cache_and_refresh_independently() {
    let transport = FixtureTransport::new(&[
        r#"{"ticket":"first-ticket","expires_in":7200}"#,
        r#"{"ticket":"second-ticket","expires_in":7200}"#,
        r#"{"ticket":"refreshed-ticket","expires_in":7200}"#,
    ]);
    let client = ApiClient::new("https://api.weixin.qq.com")
        .unwrap()
        .with_transport(transport.clone())
        .with_token(
            "access_token",
            Arc::new(FixedToken::new("api-token").unwrap()),
        );
    let first = JsApiTicket::new(client.clone());
    let second = JsApiTicket::new(client);

    assert_eq!(first.token().await.unwrap().expose_secret(), "first-ticket");
    assert_eq!(transport.requests().len(), 1);
    assert_eq!(
        second.token().await.unwrap().expose_secret(),
        "second-ticket"
    );
    assert_eq!(transport.requests().len(), 2);
    assert_eq!(first.token().await.unwrap().expose_secret(), "first-ticket");
    assert_eq!(
        second.token().await.unwrap().expose_secret(),
        "second-ticket"
    );
    assert_eq!(transport.requests().len(), 2);

    assert_eq!(
        first.refresh().await.unwrap().expose_secret(),
        "refreshed-ticket"
    );
    assert_eq!(transport.requests().len(), 3);
    assert_eq!(
        first.token().await.unwrap().expose_secret(),
        "refreshed-ticket"
    );
    assert_eq!(
        second.token().await.unwrap().expose_secret(),
        "second-ticket"
    );

    let requests = transport.requests();
    assert_eq!(requests.len(), 3);
    let expected_query = BTreeMap::from([
        ("access_token".into(), "api-token".into()),
        ("type".into(), "jsapi".into()),
    ]);
    for request in requests.iter() {
        assert_eq!(request.method, Method::GET);
        assert_eq!(request.url.path(), "/cgi-bin/ticket/getticket");
        assert_eq!(query(request), expected_query);
    }
}

#[tokio::test]
async fn explicit_ticket_refresh_fetches_once_and_missing_ticket_is_redacted() {
    let transport = FixtureTransport::new(&[
        r#"{"ticket":"one","expires_in":7200}"#,
        r#"{"ticket":"two","expires_in":7200}"#,
        r#"{"errcode":0,"private":"do-not-log"}"#,
    ]);
    let app = OfficialAccount::from_authorizer("app", Arc::new(FixedToken::new("token").unwrap()))
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();
    assert_eq!(
        app.refresh_js_api_ticket().await.unwrap().expose_secret(),
        "one"
    );
    assert_eq!(app.js_api_ticket().await.unwrap().expose_secret(), "one");
    assert_eq!(
        app.refresh_js_api_ticket().await.unwrap().expose_secret(),
        "two"
    );
    assert_eq!(
        app.refresh_js_api_ticket().await.unwrap_err(),
        ApiError::MissingTicket
    );
    assert_eq!(transport.requests().len(), 3);
}

#[tokio::test]
async fn js_sdk_config_signs_with_its_generated_nonce_and_timestamp() {
    use ring::digest;
    use std::time::{SystemTime, UNIX_EPOCH};

    const TICKET: &str = "fixed-js-sdk-ticket";
    const URL: &str = "https://EXAMPLE.com:443/a%2fb?b=2&a=%20";

    let transport = FixtureTransport::new(&[]);
    let app = OfficialAccount::new("mock-appid", "secret")
        .unwrap()
        .with_transport(transport.clone())
        .unwrap()
        .with_ticket_provider(Arc::new(FixedToken::new(TICKET).unwrap()));
    let unix_seconds = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let before = unix_seconds();
    let config = app
        .js_sdk_config(
            &format!("{URL}#ignored"),
            &["scanQRCode"],
            &["wx-open-launch-weapp"],
            true,
        )
        .await
        .unwrap();
    let after = unix_seconds();

    assert!((before..=after).contains(&config.timestamp));
    assert_eq!(config.nonce_str.len(), 32);
    assert!(config
        .nonce_str
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit()));
    let canonical = format!(
        "jsapi_ticket={TICKET}&noncestr={}&timestamp={}&url={URL}",
        config.nonce_str, config.timestamp,
    );
    let signature = hex::encode(digest::digest(
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        canonical.as_bytes(),
    ));
    let wire = serde_json::to_value(&config).unwrap();
    assert_eq!(
        wire,
        json!({
            "appId": "mock-appid",
            "nonceStr": config.nonce_str,
            "timestamp": config.timestamp,
            "signature": signature,
            "url": URL,
            "jsApiList": ["scanQRCode"],
            "openTagList": ["wx-open-launch-weapp"],
            "debug": true,
        })
    );
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn custom_ticket_source_survives_transport_and_application_token_replacement() {
    let transport = FixtureTransport::new(&[]);
    let app = OfficialAccount::new("mock-appid", "secret")
        .unwrap()
        .with_ticket_provider(Arc::new(FixedToken::new("mock-ticket").unwrap()))
        .with_token_provider(Arc::new(FixedToken::new("api-token").unwrap()))
        .with_transport(transport.clone())
        .unwrap();
    let config = app
        .js_sdk_config_with_nonce(
            "https://www.easywechat.com/",
            "mock-nonce",
            1601234567,
            &[],
            &[],
            false,
        )
        .await
        .unwrap();
    assert_eq!(config.signature, "22772d2fb393ab9f7f6a5a54168a566fbf1ab767");
    // A fixed source cannot honestly promise rotation.
    assert_eq!(
        app.refresh_access_token().await.unwrap_err(),
        ApiError::InvalidConfiguration
    );
    assert!(transport.requests().is_empty());
}

#[test]
fn authorization_urls_encode_redirects_and_require_explicit_state() {
    let oauth = OAuth::new("app", "secret").unwrap();
    for (scope, path) in [
        (Scope::Base, "/connect/oauth2/authorize"),
        (Scope::UserInfo, "/connect/oauth2/authorize"),
        (Scope::Login, "/connect/qrconnect"),
    ] {
        let redirect = "https://example.test/cb?target=/用户&x=a b";
        let url =
            reqwest::Url::parse(&oauth.authorize_url(redirect, scope, "state").unwrap()).unwrap();
        assert_eq!(url.path(), path);
        assert_eq!(url.fragment(), Some("wechat_redirect"));
        let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query["redirect_uri"], redirect);
        assert_eq!(query["scope"], scope.as_str());
        assert_eq!(query["connect_redirect"], "1");
        assert!(!query.contains_key("secret"));
    }
    assert!(oauth
        .authorize_url("https://example.test/cb", Scope::Base, "")
        .is_err());
    assert!(oauth
        .authorize_url("javascript:alert(1)", Scope::Base, "state")
        .is_err());
}

#[tokio::test]
async fn oauth_exchange_refresh_userinfo_and_validation_use_user_tokens() {
    const TOKEN: &str = r#"{"access_token":"user-token","expires_in":7200,"refresh_token":"user-refresh","openid":"open","scope":"snsapi_userinfo","unionid":"union","extra":true}"#;
    let transport = FixtureTransport::new(&[
        TOKEN,
        r#"{"openid":"open","nickname":"名字","headimgurl":"https://example.test/a"}"#,
        TOKEN,
        r#"{"errcode":0,"errmsg":"ok"}"#,
    ]);
    let oauth = OAuth::new("app", "secret")
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();
    assert_eq!(
        oauth
            .exchange_callback("code", None, "state")
            .await
            .unwrap_err(),
        ApiError::InvalidRequest
    );
    assert_eq!(
        oauth
            .exchange_callback("code", Some("wrong"), "state")
            .await
            .unwrap_err(),
        ApiError::InvalidRequest
    );
    let user = oauth.user_from_code("code").await.unwrap();
    assert_eq!(user.profile()["nickname"], "名字");
    assert_eq!(user.token().union_id(), Some("union"));
    assert_eq!(user.token().raw()["extra"], true);
    assert!(!format!("{user:?} {:?}", user.token()).contains("user-token"));
    let token = oauth
        .refresh_token(user.token().expose_refresh_token())
        .await
        .unwrap();
    oauth
        .check_token(token.access_token().expose_secret(), token.open_id())
        .await
        .unwrap();
    let requests = transport.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[0].method, Method::GET);
    assert_eq!(requests[0].url.path(), "/sns/oauth2/access_token");
    assert_eq!(query(&requests[0])["grant_type"], "authorization_code");
    assert_eq!(query(&requests[0])["secret"], "secret");
    assert_eq!(requests[1].url.path(), "/sns/userinfo");
    assert_eq!(query(&requests[1])["lang"], "zh_CN");
    assert_eq!(query(&requests[1])["access_token"], "user-token");
    assert_eq!(requests[2].url.path(), "/sns/oauth2/refresh_token");
    assert_eq!(query(&requests[2])["refresh_token"], "user-refresh");
    assert_eq!(requests[3].url.path(), "/sns/auth");
    assert!(!query(&requests[3]).contains_key("secret"));
}

#[tokio::test]
async fn component_oauth_is_a_distinct_protocol_and_checks_state() {
    const TOKEN: &str = r#"{"access_token":"user","refresh_token":"refresh","expires_in":7200,"openid":"open","scope":"snsapi_base"}"#;
    let transport = FixtureTransport::new(&[TOKEN, TOKEN]);
    let app = OfficialAccount::from_authorizer(
        "authorizer",
        Arc::new(FixedToken::new("authorizer-token").unwrap()),
    )
    .unwrap()
    .with_oauth_component(
        "component",
        Arc::new(FixedToken::new("component-token").unwrap()),
    )
    .unwrap()
    .with_transport(transport.clone())
    .unwrap();
    let oauth = app.oauth().unwrap();
    let url = oauth
        .authorize_url("https://example.test/cb", Scope::Base, "state")
        .unwrap();
    assert!(url.contains("component_appid=component"));
    assert!(oauth
        .authorize_url("https://example.test/cb", Scope::Login, "state")
        .is_err());
    oauth
        .exchange_callback("code", Some("state"), "state")
        .await
        .unwrap();
    oauth.refresh_token("refresh").await.unwrap();
    let requests = transport.requests();
    assert_eq!(requests[0].url.path(), "/sns/oauth2/component/access_token");
    assert_eq!(
        requests[1].url.path(),
        "/sns/oauth2/component/refresh_token"
    );
    for request in requests.iter() {
        let query = query(request);
        assert_eq!(query["component_access_token"], "component-token");
        assert_eq!(query["appid"], "authorizer");
        assert!(!query.contains_key("access_token"));
        assert!(!query.contains_key("secret"));
    }
}

#[tokio::test]
async fn component_oauth_retries_rejected_component_tokens_without_using_authorizer_credentials() {
    use crate::kernel::Token;
    use std::time::Duration;
    struct ComponentToken;
    #[async_trait::async_trait]
    impl TokenProvider for ComponentToken {
        async fn token(&self) -> Result<Token, ApiError> {
            Token::new("old-component".into(), Duration::from_secs(7200))
        }
        async fn refresh_after_rejection(&self, rejected: &str) -> Result<Option<Token>, ApiError> {
            assert_eq!(rejected, "old-component");
            Token::new("new-component".into(), Duration::from_secs(7200)).map(Some)
        }
    }
    let transport = FixtureTransport::new(&[
        r#"{"errcode":42001,"errmsg":"expired"}"#,
        r#"{"access_token":"user","refresh_token":"refresh","expires_in":7200,"openid":"open","scope":"snsapi_base"}"#,
    ]);
    let oauth = OAuth::new("app", "direct-secret")
        .unwrap()
        .with_component("component", Arc::new(ComponentToken))
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();
    oauth.exchange_code("code").await.unwrap();
    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        query(&requests[0])["component_access_token"],
        "old-component"
    );
    assert_eq!(
        query(&requests[1])["component_access_token"],
        "new-component"
    );
    for request in requests.iter() {
        assert!(!query(request).contains_key("secret"));
    }
}

#[tokio::test]
async fn oauth_rejects_error_envelopes_and_malformed_success_without_leaking() {
    let transport = FixtureTransport::new(&[
        r#"{"errcode":40029,"errmsg":"private-code-and-secret"}"#,
        r#"{"openid":"user"}"#,
    ]);
    let oauth = OAuth::new("app", "secret")
        .unwrap()
        .with_transport(transport)
        .unwrap();
    let error = oauth.exchange_code("code").await.unwrap_err();
    assert_eq!(error, ApiError::WeChat(40029));
    assert!(!error.to_string().contains("private"));
    assert_eq!(
        oauth.exchange_code("code").await.unwrap_err(),
        ApiError::InvalidResponse
    );
}

#[test]
fn application_callback_access_requires_signatures_and_can_reply_without_closures() {
    use crate::callback::{sorted_sha1, CallbackError, CallbackQuery, CallbackReply};
    let config = Config::new("app", None)
        .unwrap()
        .with_callback("callback-token", None)
        .unwrap();
    let app = OfficialAccount::from_config(config.clone()).unwrap();
    let server = app.server().unwrap();
    let body = b"<xml><ToUserName>account</ToUserName><FromUserName>sender</FromUserName><MsgType>text</MsgType><Content>hello</Content></xml>";
    assert_eq!(
        server.decode(&CallbackQuery::default(), body).unwrap_err(),
        CallbackError::InvalidSignature
    );
    let mut query = CallbackQuery {
        signature: Some(sorted_sha1(&["callback-token", "1601234567", "nonce"])),
        timestamp: Some("1601234567".into()),
        nonce: Some("nonce".into()),
        ..Default::default()
    };
    let message = server.decode(&query, body).unwrap();
    assert_eq!(message.get("Content"), Some("hello"));
    let reply = server
        .reply(&message, CallbackReply::Text("reply <&>".into()))
        .unwrap();
    assert!(reply.body.contains("sender"));
    assert!(reply.body.contains("account"));
    assert_eq!(reply.status, 200);
    query.echostr = Some("challenge".into());
    assert_eq!(server.verify_url(&query).unwrap(), "challenge");
    query.echostr = None;
    let secure = OfficialAccount::from_config(config.require_encryption(true))
        .unwrap()
        .server()
        .unwrap();
    assert_eq!(
        secure.decode(&query, body).unwrap_err(),
        CallbackError::EncryptionRequired
    );
}

#[test]
fn configuration_validates_credentials_without_debug_disclosure() {
    assert_eq!(
        Config::new(" ", None).unwrap_err(),
        ApiError::InvalidConfiguration
    );
    assert_eq!(
        Config::new("app", Some(" ".into())).unwrap_err(),
        ApiError::InvalidConfiguration
    );
    let config = Config::new("app", Some("private-secret".into())).unwrap();
    assert_eq!(config.app_id(), "app");
    assert_eq!(config.expose_secret(), Some("private-secret"));
    assert_eq!(config.token_mode(), TokenMode::Legacy);
    assert!(!format!("{config:?}").contains("private-secret"));
    assert!(OfficialAccount::from_config(config)
        .unwrap()
        .server()
        .is_err());
}

#[tokio::test]
async fn delegated_callback_receiver_can_differ_from_application_id() {
    use bytes::Bytes;
    use http_body_util::Full;

    use crate::callback::{CallbackConfig, CallbackError, CallbackQuery};

    const KEY: &str = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
    // Pinned upstream tests/Kernel/EncryptorTest.php, not a round-trip fixture.
    let body = include_bytes!("fixtures/callback.xml");
    let request = http::Request::post(
        "/wechat/authorizer?msg_signature=4f3ad57b6989f09f4eb392acce4f9e93942ed890&nonce=260774613&timestamp=1458300676",
    )
    .body(Full::new(Bytes::from_static(body)))
    .unwrap();
    let request = crate::webhook::read_post(request).await.unwrap();
    assert_eq!(request.body().as_ref(), body);
    let mut query = CallbackQuery::from_query_string(request.uri().query().unwrap()).unwrap();
    let app = OfficialAccount::from_authorizer(
        "authorizer",
        Arc::new(FixedToken::new("api-token").unwrap()),
    )
    .unwrap()
    .with_callback_config(
        CallbackConfig::new("pamtest", Some(KEY), "wxb11529c136998cb6").unwrap(),
        true,
    );
    let server = app.server().unwrap();
    let message = server.decode(&query, request.body()).unwrap();
    assert!(message.is_encrypted());
    assert_eq!(message.get("Content"), Some("hello"));
    let wrong = crate::mini_app::MiniApp::from_config(
        Config::new("authorizer", None)
            .unwrap()
            .with_callback("pamtest", Some(KEY))
            .unwrap(),
    )
    .unwrap()
    .server()
    .unwrap();
    assert_eq!(
        wrong.decode(&query, request.body()).unwrap_err(),
        CallbackError::ReceiverMismatch
    );
    query.msg_signature = None;
    assert_eq!(
        server.decode(&query, request.body()).unwrap_err(),
        CallbackError::InvalidSignature
    );
}
