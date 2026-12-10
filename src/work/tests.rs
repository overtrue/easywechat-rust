use super::*;
use crate::kernel::{FixedToken, HttpRequest, HttpResponse};
use reqwest::{Method, StatusCode};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

#[derive(Default)]
struct MockTransport {
    replies: Mutex<VecDeque<(StatusCode, String)>>,
    requests: Mutex<Vec<HttpRequest>>,
}
impl MockTransport {
    fn with_replies(replies: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            replies: Mutex::new(
                replies
                    .iter()
                    .map(|s| (StatusCode::OK, (*s).to_string()))
                    .collect(),
            ),
            requests: Mutex::new(Vec::new()),
        })
    }
}
#[async_trait]
impl Transport for MockTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        self.requests.lock().unwrap().push(request);
        let (status, body) = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(ApiError::Transport)?;
        Ok(HttpResponse::new(status, body))
    }
}
fn fixed_app(mock: Arc<MockTransport>) -> Work {
    Work::from_token("corp-id", Arc::new(FixedToken::new("fixed-token").unwrap()))
        .unwrap()
        .with_transport(mock)
        .unwrap()
}
fn query_value(request: &HttpRequest, key: &str) -> Option<String> {
    request
        .url
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn token_and_generic_client_use_work_host_and_cache() {
    let mock = MockTransport::with_replies(&[
        r#"{"access_token":"corp-token","expires_in":"7200"}"#,
        r#"{"errcode":0,"department":[]}"#,
        r#"{"errcode":0}"#,
    ]);
    let work = Work::new("corp-id", "secret-123")
        .unwrap()
        .with_transport(mock.clone())
        .unwrap();
    assert!(!format!("{work:?}").contains("secret-123"));
    assert_eq!(
        work.access_token().await.unwrap().expose_secret(),
        "corp-token"
    );
    let client = work.client().unwrap();
    let _: Value = client
        .get("/cgi-bin/department/list", &[("id", "1")])
        .await
        .unwrap();
    let _: Value = client
        .post(
            "/cgi-bin/message/send",
            &serde_json::json!({"msgtype":"text"}),
        )
        .await
        .unwrap();
    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].url.host_str(), Some("qyapi.weixin.qq.com"));
    assert_eq!(requests[0].method, Method::GET);
    assert_eq!(requests[0].url.path(), "/cgi-bin/gettoken");
    assert_eq!(
        query_value(&requests[0], "corpid").as_deref(),
        Some("corp-id")
    );
    assert_eq!(
        query_value(&requests[0], "corpsecret").as_deref(),
        Some("secret-123")
    );
    assert_eq!(
        query_value(&requests[1], "access_token").as_deref(),
        Some("corp-token")
    );
    assert_eq!(requests[2].method, Method::POST);
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[2].body).unwrap()["msgtype"],
        "text"
    );
}

#[tokio::test]
async fn standalone_corp_token_provider_fetches_and_caches_with_supplied_credentials() {
    let mock = MockTransport::with_replies(&[
        r#"{"errcode":0,"access_token":"standalone-token","expires_in":7200}"#,
    ]);
    let provider = AccessTokenProvider::new("standalone-corp", "fixture-secret+A/B=&")
        .unwrap()
        .with_transport(mock.clone());
    assert!(mock.requests.lock().unwrap().is_empty());

    for _ in 0..2 {
        assert_eq!(
            provider.token().await.unwrap().expose_secret(),
            "standalone-token"
        );
    }

    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, Method::GET);
    assert_eq!(request.url.scheme(), "https");
    assert_eq!(request.url.host_str(), Some("qyapi.weixin.qq.com"));
    assert_eq!(request.url.path(), "/cgi-bin/gettoken");
    assert_eq!(request.url.query_pairs().count(), 2);
    assert_eq!(
        query_value(request, "corpid").as_deref(),
        Some("standalone-corp")
    );
    assert_eq!(
        query_value(request, "corpsecret").as_deref(),
        Some("fixture-secret+A/B=&")
    );
    assert!(request.body.is_empty());
}

#[tokio::test]
async fn explicit_corp_token_refresh_replaces_a_still_valid_cached_token() {
    let mock = MockTransport::with_replies(&[
        r#"{"errcode":0,"access_token":"corp-token-1","expires_in":7200}"#,
        r#"{"errcode":0,"access_token":"corp-token-2","expires_in":7200}"#,
    ]);
    let work = Work::new("corp-id", "fixture-corp-secret")
        .unwrap()
        .with_transport(mock.clone())
        .unwrap();
    let provider = work.direct_token_provider().unwrap();

    for _ in 0..2 {
        assert_eq!(
            provider.token().await.unwrap().expose_secret(),
            "corp-token-1"
        );
    }
    assert_eq!(mock.requests.lock().unwrap().len(), 1);

    assert_eq!(
        provider.refresh().await.unwrap().expose_secret(),
        "corp-token-2"
    );
    assert_eq!(mock.requests.lock().unwrap().len(), 2);

    assert_eq!(
        provider.token().await.unwrap().expose_secret(),
        "corp-token-2"
    );
    assert_eq!(
        work.access_token().await.unwrap().expose_secret(),
        "corp-token-2"
    );
    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    let refresh = &requests[1];
    assert_eq!(refresh.method, Method::GET);
    assert_eq!(refresh.url.scheme(), "https");
    assert_eq!(refresh.url.host_str(), Some("qyapi.weixin.qq.com"));
    assert_eq!(refresh.url.path(), "/cgi-bin/gettoken");
    assert_eq!(refresh.url.query_pairs().count(), 2);
    assert_eq!(query_value(refresh, "corpid").as_deref(), Some("corp-id"));
    assert_eq!(
        query_value(refresh, "corpsecret").as_deref(),
        Some("fixture-corp-secret")
    );
    assert!(refresh.body.is_empty());
}

#[tokio::test]
async fn rejected_token_refreshes_and_replays_once() {
    let mock = MockTransport::with_replies(&[
        r#"{"access_token":"old","expires_in":7200}"#,
        r#"{"errcode":40014,"errmsg":"secret details"}"#,
        r#"{"access_token":"new","expires_in":7200}"#,
        r#"{"errcode":0,"result":"ok"}"#,
    ]);
    let work = Work::new("corp", "secret")
        .unwrap()
        .with_transport(mock.clone())
        .unwrap();
    let response: Value = work
        .client()
        .unwrap()
        .get("/cgi-bin/department/list", &[])
        .await
        .unwrap();
    assert_eq!(response["result"], "ok");
    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 4);
    assert_eq!(
        query_value(&requests[1], "access_token").as_deref(),
        Some("old")
    );
    assert_eq!(
        query_value(&requests[3], "access_token").as_deref(),
        Some("new")
    );
}

#[test]
fn ticket_signature_matches_known_vector_with_or_without_fragment() {
    for url in [
        "https://www.easywechat.com/",
        "https://www.easywechat.com/#fragment",
    ] {
        assert_eq!(
            crate::work::ticket_signature("mock-ticket", "mock-nonce", 1601234567, url).unwrap(),
            "22772d2fb393ab9f7f6a5a54168a566fbf1ab767"
        );
    }
}

#[tokio::test]
async fn corp_and_agent_ticket_caches_and_signatures_are_distinct() {
    let mock = MockTransport::with_replies(&[
        r#"{"errcode":0,"ticket":"mock-ticket","expires_in":7200}"#,
        r#"{"errcode":0,"ticket":"agent-one","expires_in":7200}"#,
        r#"{"errcode":0,"ticket":"agent-two","expires_in":7200}"#,
    ]);
    let work = fixed_app(mock.clone());
    let corp = work
        .config_signature(
            "https://www.easywechat.com/#fragment",
            "mock-nonce",
            1601234567,
        )
        .await
        .unwrap();
    assert_eq!(corp.signature, "22772d2fb393ab9f7f6a5a54168a566fbf1ab767");
    assert_eq!(corp.url, "https://www.easywechat.com/");
    for (agent_id, expected_ticket, request_count) in [
        (100001, "agent-one", 2),
        (100002, "agent-two", 3),
        (100001, "agent-one", 3),
        (100002, "agent-two", 3),
    ] {
        assert_eq!(
            work.agent_ticket(agent_id).await.unwrap().expose_secret(),
            expected_ticket
        );
        assert_eq!(mock.requests.lock().unwrap().len(), request_count);
    }
    let first = work
        .agent_config_signature(
            100001,
            "https://www.easywechat.com/",
            "mock-nonce",
            1601234567,
        )
        .await
        .unwrap();
    let again = work
        .agent_config_signature(
            100001,
            "https://www.easywechat.com/",
            "mock-nonce",
            1601234567,
        )
        .await
        .unwrap();
    let other = work
        .agent_config_signature(
            100002,
            "https://www.easywechat.com/",
            "mock-nonce",
            1601234567,
        )
        .await
        .unwrap();
    assert_eq!(first.signature, again.signature);
    assert_ne!(first.signature, other.signature);
    assert_eq!(serde_json::to_value(first).unwrap()["agentid"], 100001);
    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].url.path(), "/cgi-bin/get_jsapi_ticket");
    for request in &requests[1..] {
        assert_eq!(request.method, Method::GET);
        assert_eq!(request.url.path(), "/cgi-bin/ticket/get");
        assert_eq!(request.url.query_pairs().count(), 2);
        assert_eq!(
            query_value(request, "type").as_deref(),
            Some("agent_config")
        );
        assert_eq!(
            query_value(request, "access_token").as_deref(),
            Some("fixed-token")
        );
    }
}

#[tokio::test]
async fn work_instances_keep_separate_corp_ticket_caches_with_a_shared_transport() {
    let mock = MockTransport::with_replies(&[
        r#"{"errcode":0,"ticket":"first-corp-ticket","expires_in":7200}"#,
        r#"{"errcode":0,"ticket":"second-corp-ticket","expires_in":7200}"#,
    ]);
    let app = |token| {
        Work::from_token("corp-id", Arc::new(FixedToken::new(token).unwrap()))
            .unwrap()
            .with_transport(mock.clone())
            .unwrap()
    };
    let first = app("first-api-token");
    let second = app("second-api-token");

    assert_eq!(
        first.corp_ticket().await.unwrap().expose_secret(),
        "first-corp-ticket"
    );
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
    assert_eq!(
        second.corp_ticket().await.unwrap().expose_secret(),
        "second-corp-ticket"
    );
    assert_eq!(mock.requests.lock().unwrap().len(), 2);

    for (work, expected) in [
        (&first, "first-corp-ticket"),
        (&second, "second-corp-ticket"),
    ] {
        assert_eq!(work.corp_ticket().await.unwrap().expose_secret(), expected);
    }
    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    for (request, token) in requests.iter().zip(["first-api-token", "second-api-token"]) {
        assert_eq!(request.method, Method::GET);
        assert_eq!(request.url.host_str(), Some("qyapi.weixin.qq.com"));
        assert_eq!(request.url.path(), "/cgi-bin/get_jsapi_ticket");
        assert_eq!(request.url.query_pairs().count(), 1);
        assert_eq!(query_value(request, "access_token").as_deref(), Some(token));
    }
}

#[tokio::test]
async fn injected_tickets_are_scoped_and_survive_transport_and_token_changes() {
    let mock = MockTransport::with_replies(&[r#"{"ticket":"fetched-ticket","expires_in":7200}"#]);
    let fixed = |value| Arc::new(FixedToken::new(value).unwrap());
    let work = Work::from_token("corp-id", fixed("old-api-token"))
        .unwrap()
        .with_corp_ticket_provider(fixed("mock-ticket"))
        .with_agent_ticket_provider(100001, fixed("agent-ticket"))
        .unwrap()
        .with_transport(mock.clone())
        .unwrap()
        .with_token_provider(fixed("new-api-token"));
    let url = "https://www.easywechat.com/";
    let nonce = "mock-nonce";
    let timestamp = 1601234567;

    let corp = work.config_signature(url, nonce, timestamp).await.unwrap();
    assert_eq!(corp.signature, "22772d2fb393ab9f7f6a5a54168a566fbf1ab767");
    let agent = work
        .agent_config_signature(100001, url, nonce, timestamp)
        .await
        .unwrap();
    assert_eq!(agent.agent_id, 100001);
    assert_eq!(
        agent.signature,
        ticket_signature("agent-ticket", nonce, timestamp, url).unwrap()
    );
    assert!(mock.requests.lock().unwrap().is_empty());

    assert_eq!(
        work.agent_ticket(0).await.unwrap_err(),
        ApiError::InvalidRequest
    );
    assert_eq!(
        work.agent_ticket(100002).await.unwrap().expose_secret(),
        "fetched-ticket"
    );
    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/cgi-bin/ticket/get");
    assert_eq!(
        query_value(&requests[0], "access_token").as_deref(),
        Some("new-api-token")
    );
}

#[tokio::test]
async fn malformed_and_error_responses_do_not_leak_payloads() {
    for response in [
        r#"{"errcode":0}"#,
        r#"{"ticket":"","expires_in":7200}"#,
        r#"{"ticket":"secret-ticket","expires_in":0}"#,
    ] {
        let work = fixed_app(MockTransport::with_replies(&[response]));
        assert!(matches!(
            work.corp_ticket().await,
            Err(ApiError::InvalidResponse)
        ));
    }
    let work = fixed_app(MockTransport::with_replies(&[
        r#"{"errcode":40013,"errmsg":"confidential payload"}"#,
    ]));
    let error = work.corp_ticket().await.unwrap_err();
    assert!(matches!(error, ApiError::WeChat(40013)));
    assert!(!format!("{error:?} {error}").contains("confidential"));
}

#[test]
fn oauth_redirect_variants_encode_parameters_and_require_agent() {
    let work = fixed_app(MockTransport::default().into());
    let link = work
        .authorization_url(
            "https://example.org/cb?a=1&b=2",
            OAuthScope::Base,
            "s+&",
            None,
            false,
        )
        .unwrap();
    let url = reqwest::Url::parse(&link).unwrap();
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(query["appid"], "corp-id");
    assert_eq!(query["redirect_uri"], "https://example.org/cb?a=1&b=2");
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["scope"], "snsapi_base");
    assert_eq!(query["state"], "s+&");
    assert_eq!(url.fragment(), Some("wechat_redirect"));
    assert!(work
        .authorization_url(
            "https://example.org/",
            OAuthScope::PrivateInfo,
            "state",
            None,
            false
        )
        .is_err());
    let qr = work
        .authorization_url(
            "https://example.org/",
            OAuthScope::Base,
            "state",
            Some(123),
            true,
        )
        .unwrap();
    let url = reqwest::Url::parse(&qr).unwrap();
    assert_eq!(url.host_str(), Some("login.work.weixin.qq.com"));
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(query["agentid"], "123");
    assert_eq!(query["login_type"], "CorpApp");
    assert!(!query.contains_key("scope"));
}

#[test]
fn settings_configure_callback_and_oauth_without_exposing_secrets() {
    let config = WorkConfig::new("corp", "corp-secret")
        .unwrap()
        .with_callback(
            "callback-secret",
            "jWmYm7qr5nMoAUwZRjGtBxmz3KA1tkAj3ykkR6q2B2C",
        )
        .unwrap()
        .with_agent_id(101)
        .unwrap();
    let debug = format!("{config:?}");
    assert!(!debug.contains("corp-secret"));
    assert!(!debug.contains("callback-secret"));
    let work = Work::from_config(config).unwrap();
    assert_eq!(work.agent_id(), Some(101));
    assert!(work.configured_server(CallbackFormat::Xml).is_ok());
    let url = work
        .configured_authorization_url(
            "https://example.org/cb",
            OAuthScope::PrivateInfo,
            "state",
            false,
        )
        .unwrap();
    assert!(reqwest::Url::parse(&url)
        .unwrap()
        .query_pairs()
        .any(|(key, value)| key == "agentid" && value == "101"));
    assert!(WorkConfig::new("corp", "secret")
        .unwrap()
        .with_callback("token", "short")
        .is_err());
}

#[tokio::test]
async fn oauth_exchange_fetches_user_and_private_details() {
    let mock = MockTransport::with_replies(&[
        r#"{"errcode":0,"UserId":"alice","user_ticket":"sensitive-ticket"}"#,
        r#"{"errcode":0,"userid":"alice","name":"Alice"}"#,
        r#"{"errcode":0,"mobile":"123"}"#,
    ]);
    let work = fixed_app(mock.clone());
    let user = work.user_from_code("single-use-code", true).await.unwrap();
    assert_eq!(user.id(), Some("alice"));
    assert_eq!(user.profile.as_ref().unwrap()["name"], "Alice");
    assert_eq!(user.detail.as_ref().unwrap()["mobile"], "123");
    assert!(!format!("{user:?}").contains("sensitive-ticket"));
    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests[0].url.path(), "/cgi-bin/user/getuserinfo");
    assert_eq!(
        query_value(&requests[0], "code").as_deref(),
        Some("single-use-code")
    );
    assert_eq!(requests[1].method, Method::GET);
    assert_eq!(requests[1].url.path(), "/cgi-bin/user/get");
    assert_eq!(
        query_value(&requests[1], "userid").as_deref(),
        Some("alice")
    );
    assert_eq!(requests[2].method, Method::POST);
    assert_eq!(requests[2].url.path(), "/cgi-bin/auth/getuserdetail");
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[2].body).unwrap()["user_ticket"],
        "sensitive-ticket"
    );
}

#[tokio::test]
async fn oauth_external_user_skips_detail_calls() {
    let mock = MockTransport::with_replies(&[r#"{"errcode":0,"OpenId":"external"}"#]);
    let work = fixed_app(mock.clone());
    let user = work.user_from_code("code", true).await.unwrap();
    assert_eq!(user.id(), Some("external"));
    assert!(user.profile.is_none());
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn oauth_callback_rejects_wrong_state_before_any_http_request() {
    let mock = MockTransport::with_replies(&[r#"{"errcode":0,"UserId":"alice"}"#]);
    let work = fixed_app(mock.clone());
    assert!(work
        .user_from_callback("code", Some("wrong"), "state", false)
        .await
        .is_err());
    assert!(work
        .user_from_callback("code", None, "state", false)
        .await
        .is_err());
    assert_eq!(mock.requests.lock().unwrap().len(), 0);
    let user = work
        .user_from_callback("code", Some("state"), "state", false)
        .await
        .unwrap();
    assert_eq!(user.id(), Some("alice"));
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn overrides_do_not_replace_direct_credentials() {
    let mock = MockTransport::with_replies(&[
        r#"{"errcode":0}"#,
        r#"{"access_token":"direct-token","expires_in":7200}"#,
    ]);
    let work = Work::new("corp", "private-secret")
        .unwrap()
        .with_transport(mock.clone())
        .unwrap()
        .with_token_provider(Arc::new(FixedToken::new("external-token").unwrap()));
    let _: Value = work
        .client()
        .unwrap()
        .get("/cgi-bin/department/list", &[])
        .await
        .unwrap();
    assert_eq!(
        work.direct_token_provider()
            .unwrap()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "direct-token"
    );
    let requests = mock.requests.lock().unwrap();
    assert_eq!(
        query_value(&requests[0], "access_token").as_deref(),
        Some("external-token")
    );
    assert_eq!(
        query_value(&requests[1], "corpsecret").as_deref(),
        Some("private-secret")
    );
}

fn expected_js_sdk_signature(ticket: &str, nonce: &str, timestamp: u64, url: &str) -> String {
    use ring::digest;

    let canonical =
        format!("jsapi_ticket={ticket}&noncestr={nonce}&timestamp={timestamp}&url={url}");
    hex::encode(digest::digest(
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        canonical.as_bytes(),
    ))
}

#[tokio::test]
async fn concurrently_requested_tickets_are_reused_to_sign_generated_js_sdk_config() {
    let mock = MockTransport::with_replies(&[r#"{"ticket":"ticket","expires_in":7200}"#]);
    let work = fixed_app(mock.clone());
    let (a, b) = tokio::join!(work.corp_ticket(), work.corp_ticket());
    assert_eq!(a.unwrap().expose_secret(), b.unwrap().expose_secret());
    let config = work
        .build_js_sdk_config(
            "https://example.org/path?q=1#frag",
            vec!["scanQRCode".into()],
            vec!["tag".into()],
            false,
            true,
        )
        .await
        .unwrap();
    let wire = serde_json::to_value(config).unwrap();
    let nonce = wire["nonceStr"].as_str().unwrap();
    let timestamp = wire["timestamp"].as_u64().unwrap();
    let url = wire["url"].as_str().unwrap();
    assert_eq!(nonce.len(), 32);
    assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(timestamp > 0);
    let signature = expected_js_sdk_signature("ticket", nonce, timestamp, url);
    assert_eq!(
        wire,
        serde_json::json!({
            "appId": "corp-id",
            "nonceStr": nonce,
            "timestamp": timestamp,
            "url": "https://example.org/path?q=1",
            "signature": signature,
            "jsApiList": ["scanQRCode"],
            "openTagList": ["tag"],
            "debug": false,
            "beta": true,
        })
    );
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn generated_agent_js_sdk_config_matches_independent_signature_and_wire_fields() {
    const AGENT_ID: u64 = 100001;
    const TICKET: &str = "fixed-agent-ticket";
    const URL: &str = "https://EXAMPLE.org:443/a%2fb?b=2&a=%20";

    let mock = MockTransport::with_replies(&[]);
    let work = fixed_app(mock.clone())
        .with_agent_ticket_provider(AGENT_ID, Arc::new(FixedToken::new(TICKET).unwrap()))
        .unwrap();
    let config = work
        .build_js_sdk_agent_config(
            AGENT_ID,
            &format!("{URL}#fragment"),
            vec!["getContext".into()],
            vec!["wx-open-launch-weapp".into()],
            true,
        )
        .await
        .unwrap();

    let wire = serde_json::to_value(config).unwrap();
    let nonce = wire["nonceStr"].as_str().unwrap();
    let timestamp = wire["timestamp"].as_u64().unwrap();
    let url = wire["url"].as_str().unwrap();
    assert_eq!(nonce.len(), 32);
    assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(timestamp > 0);
    let signature = expected_js_sdk_signature(TICKET, nonce, timestamp, url);
    assert_eq!(
        wire,
        serde_json::json!({
            "corpid": "corp-id",
            "agentid": AGENT_ID,
            "nonceStr": nonce,
            "timestamp": timestamp,
            "url": URL,
            "signature": signature,
            "jsApiList": ["getContext"],
            "openTagList": ["wx-open-launch-weapp"],
            "debug": true,
        })
    );
    assert!(mock.requests.lock().unwrap().is_empty());
}

fn callback_query(sig: &str, echo: Option<&str>) -> CallbackQuery {
    serde_json::from_value(serde_json::json!({"msg_signature":sig,"timestamp":"1409659813","nonce":"1372623149","echostr":echo})).unwrap()
}

#[tokio::test]
async fn work_callback_verifies_upstream_url_fixture() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    let work = fixed_app(Arc::new(MockTransport::default()));
    let work = Work::from_token("wx5823bf96d3bd56c7", work.provider().unwrap()).unwrap();
    let server = work
        .server(
            "QDG6eK",
            "jWmYm7qr5nMoAUwZRjGtBxmz3KA1tkAj3ykkR6q2B2C",
            CallbackFormat::Xml,
        )
        .unwrap();
    let query: CallbackQuery = serde_json::from_value(serde_json::json!({
        "msg_signature":"5c45ff5e21c57e6ad56bac8758b79b1d9ac89fd3", "timestamp":"1409659589", "nonce":"263014780",
        "echostr":"P9nAzCzyDtyTWESHep1vC5X9xho/qYX3Zpb4yKa9SKld1DsH3Iyt3tP3zNdtp+4RPcs8TgAE7OaBO+FZXvnaqQ=="
    })).unwrap();
    assert_eq!(server.verify_url(&query).unwrap(), "1616140317555161061");
    let params = serde_urlencoded::to_string([
        ("msg_signature", query.msg_signature.as_deref().unwrap()),
        ("timestamp", query.timestamp.as_deref().unwrap()),
        ("nonce", query.nonce.as_deref().unwrap()),
        ("echostr", query.echostr.as_deref().unwrap()),
    ])
    .unwrap();
    let response = server
        .serve_http(
            http::Request::get(format!("/wecom?{params}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[http::header::CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "1616140317555161061"
    );
    let mut bad = query;
    bad.msg_signature = Some("0".repeat(40));
    assert!(server.verify_url(&bad).is_err());
}

#[tokio::test]
async fn upstream_encrypted_xml_request_preserves_bytes_and_verifies_signature() {
    use std::convert::Infallible;

    use bytes::Bytes;
    use http_body::Frame;
    use http_body_util::StreamBody;

    let work = Work::from_token(
        "wx5823bf96d3bd56c7",
        Arc::new(FixedToken::new("token").unwrap()),
    )
    .unwrap();
    let server = work
        .server(
            "QDG6eK",
            "jWmYm7qr5nMoAUwZRjGtBxmz3KA1tkAj3ykkR6q2B2C",
            CallbackFormat::Xml,
        )
        .unwrap();
    let body = br#"<xml><ToUserName><![CDATA[wx5823bf96d3bd56c7]]></ToUserName><Encrypt><![CDATA[RypEvHKD8QQKFhvQ6QleEB4J58tiPdvo+rtK1I9qca6aM/wvqnLSV5zEPeusUiX5L5X/0lWfrf0QADHHhGd3QczcdCUpj911L3vg3W/sYYvuJTs3TUUkSUXxaccAS0qhxchrRYt66wiSpGLYL42aM6A8dTT+6k4aSknmPj48kzJs8qLjvd4Xgpue06DOdnLxAUHzM6+kDZ+HMZfJYuR+LtwGc2hgf5gsijff0ekUNXZiqATP7PF5mZxZ3Izoun1s4zG4LUMnvw2r+KqCKIw+3IQH03v+BCA9nMELNqbSf6tiWSrXJB3LAVGUcallcrw8V2t9EL4EhzJWrQUax5wLVMNS0+rUPA3k22Ncx4XXZS9o0MBH27Bo6BpNelZpS+/uh9KsNlY6bHCmJU9p8g7m3fVKn28H3KDYA5Pl/T8Z1ptDAVe0lXdQ2YoyyH2uyPIGHBZZIs2pDBS8R07+qN+E7Q==]]></Encrypt><AgentID>218</AgentID></xml>"#;
    let (head, tail) = body.split_at(96);
    let frames =
        [head, tail].map(|chunk| Ok::<_, Infallible>(Frame::data(Bytes::from_static(chunk))));
    let uri = "/wecom?msg_signature=477715d11cdb4164915debcba66cb864d751f3e6&timestamp=1409659813&nonce=1372623149";
    let request = http::Request::post(uri)
        .header(http::header::CONTENT_TYPE, "application/xml")
        .body(StreamBody::new(futures_util::stream::iter(frames)))
        .unwrap();
    let request = crate::webhook::read_post(request).await.unwrap();
    assert_eq!(request.body().as_ref(), body);
    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(request.uri(), uri);
    assert_eq!(
        request.headers()[http::header::CONTENT_TYPE],
        "application/xml"
    );

    let good = CallbackQuery::from_query_string(request.uri().query().unwrap()).unwrap();
    let message = server.decode(&good, request.body()).unwrap();
    assert!(message.is_encrypted());
    assert_eq!(message.get("Content"), Some("hello"));
    assert!(server
        .decode(&callback_query("0", None), request.body())
        .is_err());
    assert!(server
        .decode(
            &good,
            b"<xml><MsgType>text</MsgType><Content>hello</Content></xml>"
        )
        .is_err());
}

#[tokio::test]
async fn encrypted_json_contact_callbacks_dispatch_only_matching_handlers() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    let work = Work::from_token(
        "wx5823bf96d3bd56c7",
        Arc::new(FixedToken::new("token").unwrap()),
    )
    .unwrap();
    let mut server = work
        .server(
            "QDG6eK",
            "jWmYm7qr5nMoAUwZRjGtBxmz3KA1tkAj3ykkR6q2B2C",
            CallbackFormat::Json,
        )
        .unwrap();
    let updates = Arc::new(AtomicUsize::new(0));
    let creations = Arc::new(AtomicUsize::new(0));
    let count = updates.clone();
    server.on_event(WorkEvent::UserUpdated, move |msg| {
        assert_eq!(msg.get("UserID"), Some("alice"));
        count.fetch_add(1, Ordering::SeqCst);
        Ok(CallbackReply::Continue)
    });
    let count = creations.clone();
    server.on_event(WorkEvent::UserCreated, move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(CallbackReply::Continue)
    });
    let body = br#"{"Encrypt":"sKqRbbiSUnDhFHOvPjtUMWID9N/ZqcTMErZ+/+x8l0l0a6BmEpiFhPA0UA+nqimwoWLrk3d6S8JRJX7QLHJbqGwYrlxtZEFGBjTXvc/FRhw6xGwYrQzg3p+YCUw9xt0D18NkwxEMXGCqZp1xSeQ2IEMguNr1Jbpgp8MdUQ/xfeI="}"#;
    let request = |signature, body: &'static [u8]| {
        http::Request::post(format!(
            "/wecom?msg_signature={signature}&timestamp=1409659813&nonce=1372623149"
        ))
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(body)))
        .unwrap()
    };
    let good_signature = "66760c4a1cbe5dd21718f62db9baf72bea4084c7";
    let bad_signature = "0000000000000000000000000000000000000000";
    assert_eq!(
        server
            .serve_http(request(bad_signature, body))
            .await
            .unwrap_err(),
        crate::webhook::WebhookError::Protocol(CallbackError::InvalidSignature)
    );
    assert!(server
        .serve_http(request(
            good_signature,
            br#"{"Event":"change_contact","ChangeType":"update_user"}"#,
        ))
        .await
        .is_err());
    assert_eq!(updates.load(Ordering::SeqCst), 0);
    assert_eq!(creations.load(Ordering::SeqCst), 0);

    let response = server
        .serve_http(request(good_signature, body))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[http::header::CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "SUCCESS"
    );
    assert_eq!(updates.load(Ordering::SeqCst), 1);
    assert_eq!(creations.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn http_dispatches_all_named_work_event_handlers() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    let work = Work::from_token("corp", Arc::new(FixedToken::new("token").unwrap())).unwrap();
    let mut server = work
        .server(
            "callback-token",
            "jWmYm7qr5nMoAUwZRjGtBxmz3KA1tkAj3ykkR6q2B2C",
            CallbackFormat::Json,
        )
        .unwrap();
    let encryptor = crate::callback::Encryptor::new(
        "callback-token",
        "jWmYm7qr5nMoAUwZRjGtBxmz3KA1tkAj3ykkR6q2B2C",
        "corp",
    )
    .unwrap();
    let changes = [
        ("create_user", WorkEvent::UserCreated),
        ("update_user", WorkEvent::UserUpdated),
        ("delete_user", WorkEvent::UserDeleted),
        ("create_party", WorkEvent::PartyCreated),
        ("update_party", WorkEvent::PartyUpdated),
        ("delete_party", WorkEvent::PartyDeleted),
        ("update_tag", WorkEvent::UserTagUpdated),
    ];
    let calls = Arc::new(Mutex::new(Vec::new()));
    for event in changes
        .iter()
        .map(|(_, event)| *event)
        .chain([WorkEvent::ContactChanged, WorkEvent::BatchJobsFinished])
    {
        let calls = calls.clone();
        server.on_event(event, move |message| {
            assert_eq!(message.get("ToUserName"), Some("corp"));
            calls.lock().unwrap().push(event);
            Ok(CallbackReply::Continue)
        });
    }
    let batches = Arc::new(AtomicUsize::new(0));
    let batch_listener = batches.clone();
    server.callbacks_mut().on_matching(
        |message| message.get("Event") == Some("batch_job_result"),
        move |_| {
            batch_listener.fetch_add(1, Ordering::Relaxed);
            Ok(CallbackReply::Continue)
        },
    );

    let cases = changes
        .into_iter()
        .map(|(change, kind)| {
            (
                "change_contact",
                change,
                vec![kind, WorkEvent::ContactChanged],
            )
        })
        .chain([
            (
                "change_contact",
                "future_type",
                vec![WorkEvent::ContactChanged],
            ),
            (
                "batch_job_result",
                "update_user",
                vec![WorkEvent::BatchJobsFinished],
            ),
            ("irrelevant_event", "update_user", Vec::new()),
        ]);
    for (event, change, expected) in cases {
        let plaintext = serde_json::json!({
            "ToUserName":"corp", "MsgType":"event", "Event":event, "ChangeType":change,
            "InfoType":"ignored-for-work-events",
        })
        .to_string();
        let envelope = encryptor.encrypt_payload(&plaintext, "nonce", 123).unwrap();
        let request = http::Request::post(format!(
            "/wecom?msg_signature={}&timestamp=123&nonce=nonce",
            envelope.signature
        ))
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(
            envelope.serialize(CallbackFormat::Json).unwrap(),
        )))
        .unwrap();
        let response = server
            .serve_http_with(request, |message| async move {
                assert_eq!(message.get("Event"), Some(event));
                Ok(CallbackReply::Acknowledge)
            })
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "SUCCESS"
        );
        assert_eq!(
            std::mem::take(&mut *calls.lock().unwrap()),
            expected,
            "{event}/{change}"
        );
        assert_eq!(
            batches.swap(0, Ordering::Relaxed),
            usize::from(event == "batch_job_result")
        );
    }
}

#[tokio::test]
async fn bot_http_accepts_empty_receiver_and_returns_encrypted_stream_reply() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    use crate::webhook::WebhookError;

    const TOKEN: &str = "QDG6eK";
    const KEY: &str = "jWmYm7qr5nMoAUwZRjGtBxmz3KA1tkAj3ykkR6q2B2C";
    const SIGNATURE: &str = "49e35a9727dc07cecef6b303eb407e96219fea67";
    const BODY: &[u8] = br#"{"encrypt":"sKqRbbiSUnDhFHOvPjtUMTi3GzFfektFKvBUNOExSve1xPfcG17FcdPFbWD6lMvhXtsbEYHcgcFv+1lKg/ZwPQDMzTDy9+AzPm2Vu98WnuNA++V2A1hRbGhADO24sHEC"}"#;

    let work = Work::from_token(
        "wx5823bf96d3bd56c7",
        Arc::new(FixedToken::new("token").unwrap()),
    )
    .unwrap();
    let mut server = work.bot_server(TOKEN, KEY).unwrap();
    let expected = serde_json::json!({
        "msgtype": "stream",
        "stream": {"id": "id00001", "finish": true, "content": "accepted"}
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = calls.clone();
    let handler_reply = expected.clone();
    server.callbacks_mut().on_message("text", move |message| {
        assert!(message.is_encrypted());
        handler_calls.fetch_add(1, Ordering::Relaxed);
        Ok(CallbackReply::Structured(handler_reply.clone()))
    });
    let request = |signature| {
        http::Request::post(format!(
            "/wecom/bot?msg_signature={signature}&timestamp=1409659813&nonce=1372623149"
        ))
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(BODY)))
        .unwrap()
    };
    assert_eq!(
        server
            .serve_http(request("0000000000000000000000000000000000000000"))
            .await
            .unwrap_err(),
        WebhookError::Protocol(CallbackError::InvalidSignature)
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    let response = server.serve_http(request(SIGNATURE)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[http::header::CONTENT_TYPE],
        "application/json"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert!(value.get("stream").is_none());
    let encryptor = crate::callback::Encryptor::new(TOKEN, KEY, "").unwrap();
    let reply = encryptor
        .decrypt(
            value["encrypt"].as_str().unwrap(),
            value["msgsignature"].as_str().unwrap(),
            value["nonce"].as_str().unwrap(),
            &value["timestamp"].to_string(),
        )
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&reply).unwrap(), expected);
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    let corporate_server = work.server(TOKEN, KEY, CallbackFormat::Json).unwrap();
    assert_eq!(
        corporate_server
            .serve_http(request(SIGNATURE))
            .await
            .unwrap_err(),
        WebhookError::Protocol(CallbackError::ReceiverMismatch)
    );
}
