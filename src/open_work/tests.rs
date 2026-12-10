use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};

use super::*;
use crate::{
    callback::{CallbackConfig, CallbackFormat, CallbackQuery, CallbackServer, Message},
    kernel::{ApiError, FixedToken, HttpRequest, HttpResponse, TokenProvider, Transport},
};

#[derive(Default)]
struct FixtureTransport {
    responses: Mutex<VecDeque<HttpResponse>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl FixtureTransport {
    fn new(responses: impl IntoIterator<Item = Value>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(
                responses
                    .into_iter()
                    .map(|value| {
                        HttpResponse::new(StatusCode::OK, serde_json::to_vec(&value).unwrap())
                    })
                    .collect(),
            ),
            requests: Mutex::new(Vec::new()),
        })
    }
    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
    fn done(&self) {
        assert!(self.responses.lock().unwrap().is_empty());
    }
}

#[async_trait]
impl Transport for FixtureTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        tokio::task::yield_now().await;
        self.requests.lock().unwrap().push(request);
        Ok(self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected offline request"))
    }
}

fn fixture(name: &str) -> Value {
    serde_json::from_str::<Value>(include_str!("fixtures/api.json")).unwrap()[name].clone()
}

fn app(transport: Arc<FixtureTransport>) -> OpenWork {
    OpenWork::new(
        OpenWorkConfig::new(
            "provider-corp",
            "provider-secret",
            "suite-fixture",
            "suite-secret",
        )
        .with_transport(transport),
    )
    .unwrap()
}

fn fixed(value: &str) -> Arc<dyn TokenProvider> {
    Arc::new(FixedToken::new(value).unwrap())
}

fn suite_app(transport: Arc<FixtureTransport>) -> OpenWork {
    app(transport).with_suite_token(fixed("suite-token-fixture"))
}

fn request(
    transport: &FixtureTransport,
    index: usize,
    method: Method,
    path: &str,
    query: &[(&str, &str)],
    body: Option<Value>,
) {
    let requests = transport.requests.lock().unwrap();
    let request = &requests[index];
    assert_eq!(request.method, method);
    assert_eq!(request.url.scheme(), "https");
    assert_eq!(request.url.host_str(), Some("qyapi.weixin.qq.com"));
    assert_eq!(request.url.path(), path);
    assert_eq!(
        request.url.query_pairs().count(),
        query.len(),
        "duplicate or unexpected credential"
    );
    let actual: BTreeMap<_, _> = request
        .url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let expected: BTreeMap<_, _> = query
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(actual, expected);
    match body {
        Some(body) => {
            assert_eq!(
                request.headers[reqwest::header::CONTENT_TYPE],
                "application/json"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&request.body).unwrap(),
                body
            );
        }
        None => assert!(request.body.is_empty()),
    }
}

#[tokio::test]
async fn credentials_use_distinct_endpoints_bodies_and_query_keys() {
    let transport = FixtureTransport::new([
        fixture("provider"),
        json!({"errcode":0}),
        fixture("suite"),
        json!({"errcode":0}),
        fixture("corp"),
        json!({"errcode":0}),
    ]);
    let application = app(transport.clone());
    application
        .suite_tickets()
        .set("pushed-ticket", Duration::from_secs(6000))
        .unwrap();
    let provider_client = application.provider_client().unwrap();
    provider_client
        .post::<Value>(
            "cgi-bin/service/get_login_info",
            &json!({"auth_code":"login-code"}),
        )
        .await
        .unwrap();
    application
        .suite_client()
        .unwrap()
        .get::<Value>("cgi-bin/service/get_pre_auth_code", &[])
        .await
        .unwrap();
    let corp = application
        .authorized_corp("authorized-corp", "permanent-code")
        .unwrap();
    corp.client()
        .get::<Value>("cgi-bin/agent/get", &[("agentid", "1000001")])
        .await
        .unwrap();
    request(
        &transport,
        0,
        Method::POST,
        "/cgi-bin/service/get_provider_token",
        &[],
        Some(json!({"corpid":"provider-corp", "provider_secret":"provider-secret"})),
    );
    request(
        &transport,
        1,
        Method::POST,
        "/cgi-bin/service/get_login_info",
        &[("provider_access_token", "provider-token-fixture")],
        Some(json!({"auth_code":"login-code"})),
    );
    request(
        &transport,
        2,
        Method::POST,
        "/cgi-bin/service/get_suite_token",
        &[],
        Some(
            json!({"suite_id":"suite-fixture", "suite_secret":"suite-secret", "suite_ticket":"pushed-ticket"}),
        ),
    );
    request(
        &transport,
        3,
        Method::GET,
        "/cgi-bin/service/get_pre_auth_code",
        &[("suite_access_token", "suite-token-fixture")],
        None,
    );
    request(
        &transport,
        4,
        Method::POST,
        "/cgi-bin/service/get_corp_token",
        &[("suite_access_token", "suite-token-fixture")],
        Some(json!({"auth_corpid":"authorized-corp", "permanent_code":"permanent-code"})),
    );
    request(
        &transport,
        5,
        Method::GET,
        "/cgi-bin/agent/get",
        &[
            ("access_token", "corp-token-fixture"),
            ("agentid", "1000001"),
        ],
        None,
    );
    assert_eq!(
        application
            .provider_access_token()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "provider-token-fixture"
    );
    assert_eq!(
        application
            .suite_access_token()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "suite-token-fixture"
    );
    assert_eq!(
        corp.access_token().token().await.unwrap().expose_secret(),
        "corp-token-fixture"
    );
    assert_eq!(transport.count(), 6);
    transport.done();
}

#[tokio::test]
async fn missing_ticket_does_not_send_credentials_and_push_enables_suite_fetch() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    #[derive(Default)]
    struct InjectedTicketStore(SuiteTicket);

    impl SuiteTicketStore for InjectedTicketStore {
        fn get(&self) -> Result<crate::kernel::Token, ApiError> {
            self.0.get()
        }

        fn set(&self, ticket: &str, lifetime: Duration) -> Result<(), ApiError> {
            assert_eq!(lifetime, Duration::from_secs(1800));
            self.0.set(ticket, lifetime)
        }
    }

    let transport = FixtureTransport::new([fixture("suite")]);
    let tickets = Arc::new(InjectedTicketStore::default());
    let application = OpenWork::new(
        OpenWorkConfig::new(
            "provider-corp",
            "provider-secret",
            "suite-fixture",
            "suite-secret",
        )
        .with_transport(transport.clone())
        .with_suite_tickets(tickets.clone()),
    )
    .unwrap();
    let provider = application.suite_access_token();
    assert_eq!(provider.token().await.unwrap_err(), ApiError::MissingTicket);
    assert_eq!(transport.count(), 0);

    let mut server = application.server(CALLBACK_TOKEN, AES_KEY).unwrap();
    let handler_store = tickets.clone();
    server.on_event(OpenWorkEvent::SuiteTicket, move |message| {
        assert_eq!(
            message.get("SuiteTicket"),
            Some(handler_store.get()?.expose_secret())
        );
        Ok(())
    });
    let (query, body) = callback("suite_ticket");
    let webhook = |signature: &str| {
        let params = serde_urlencoded::to_string([
            ("msg_signature", signature),
            ("timestamp", query.timestamp.as_deref().unwrap()),
            ("nonce", query.nonce.as_deref().unwrap()),
        ])
        .unwrap();
        http::Request::post(format!("/wecom/suite?{params}"))
            .header(http::header::CONTENT_TYPE, "application/xml")
            .body(Full::new(Bytes::copy_from_slice(&body)))
            .unwrap()
    };
    assert!(matches!(
        server
            .serve_http(webhook("0000000000000000000000000000000000000000"))
            .await,
        Err(crate::webhook::WebhookError::Protocol(
            OpenWorkCallbackError::Callback(crate::callback::CallbackError::InvalidSignature)
        ))
    ));
    assert_eq!(tickets.get().unwrap_err(), ApiError::MissingTicket);
    assert_eq!(provider.token().await.unwrap_err(), ApiError::MissingTicket);
    assert_eq!(transport.count(), 0);

    let callback_provider = &provider;
    let response = server
        .serve_http_with(
            webhook(query.msg_signature.as_deref().unwrap()),
            |message| async move {
                assert_eq!(
                    OpenWorkEvent::from_message(&message),
                    OpenWorkEvent::SuiteTicket
                );
                assert_eq!(
                    callback_provider.token().await?.expose_secret(),
                    "suite-token-fixture"
                );
                Ok(crate::callback::CallbackReply::Acknowledge)
            },
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "success"
    );
    assert_eq!(
        application.suite_tickets().get().unwrap().expose_secret(),
        "pushed-ticket-fixture"
    );
    assert_eq!(
        provider.token().await.unwrap().expose_secret(),
        "suite-token-fixture"
    );
    assert_eq!(transport.count(), 1);
    request(
        &transport,
        0,
        Method::POST,
        "/cgi-bin/service/get_suite_token",
        &[],
        Some(
            json!({"suite_id":"suite-fixture","suite_secret":"suite-secret","suite_ticket":"pushed-ticket-fixture"}),
        ),
    );
    transport.done();
}

#[tokio::test]
async fn provider_refresh_is_single_flight_and_rejected_tokens_do_not_refresh_twice() {
    let transport = FixtureTransport::new([
        fixture("provider"),
        json!({"provider_access_token":"rotated-provider","expires_in":7200}),
    ]);
    let provider = ProviderAccessToken::new("provider-corp", "provider-secret")
        .unwrap()
        .with_transport(transport.clone());
    let (a, b, c) = tokio::join!(provider.token(), provider.token(), provider.token());
    for value in [a, b, c] {
        assert_eq!(value.unwrap().expose_secret(), "provider-token-fixture");
    }
    assert_eq!(transport.count(), 1);
    let (a, b) = tokio::join!(
        provider.refresh_after_rejection("provider-token-fixture"),
        provider.refresh_after_rejection("provider-token-fixture")
    );
    for value in [a, b] {
        assert_eq!(value.unwrap().unwrap().expose_secret(), "rotated-provider");
    }
    assert_eq!(transport.count(), 2);
}

#[tokio::test]
async fn explicit_provider_refresh_replaces_a_still_valid_cached_token() {
    let transport = FixtureTransport::new([
        fixture("provider"),
        json!({"provider_access_token":"refreshed-provider-token","expires_in":7200}),
    ]);
    let provider = ProviderAccessToken::new("provider-corp", "provider-secret")
        .unwrap()
        .with_transport(transport.clone());

    for _ in 0..2 {
        assert_eq!(
            provider.token().await.unwrap().expose_secret(),
            "provider-token-fixture"
        );
    }
    assert_eq!(transport.count(), 1);

    assert_eq!(
        provider.refresh().await.unwrap().expose_secret(),
        "refreshed-provider-token"
    );
    assert_eq!(transport.count(), 2);
    request(
        &transport,
        1,
        Method::POST,
        "/cgi-bin/service/get_provider_token",
        &[],
        Some(json!({"corpid":"provider-corp", "provider_secret":"provider-secret"})),
    );

    assert_eq!(
        provider.token().await.unwrap().expose_secret(),
        "refreshed-provider-token"
    );
    assert_eq!(transport.count(), 2);
    transport.done();
}

#[tokio::test]
async fn suite_refresh_reads_latest_pushed_ticket() {
    let transport = FixtureTransport::new([
        fixture("suite"),
        json!({"suite_access_token":"rotated-suite","expires_in":7200}),
    ]);
    let tickets = Arc::new(SuiteTicket::default());
    tickets.set_ticket("ticket-one").unwrap();
    let provider = SuiteAccessToken::new("suite-fixture", "suite-secret", tickets.clone())
        .unwrap()
        .with_transport(transport.clone());
    provider.token().await.unwrap();
    tickets.set_ticket("ticket-two").unwrap();
    assert_eq!(
        provider.token().await.unwrap().expose_secret(),
        "suite-token-fixture"
    );
    assert_eq!(
        provider.refresh().await.unwrap().expose_secret(),
        "rotated-suite"
    );
    request(
        &transport,
        1,
        Method::POST,
        "/cgi-bin/service/get_suite_token",
        &[],
        Some(
            json!({"suite_id":"suite-fixture","suite_secret":"suite-secret","suite_ticket":"ticket-two"}),
        ),
    );
}

#[tokio::test]
async fn explicit_authorizer_refresh_replaces_a_still_valid_cached_corp_token() {
    let transport = FixtureTransport::new([
        fixture("corp"),
        json!({"access_token":"refreshed-corp-token","expires_in":7200}),
    ]);
    let provider = AuthorizerAccessToken::new(
        "authorized-corp",
        "permanent-code-fixture",
        fixed("suite-token-fixture"),
    )
    .unwrap()
    .with_transport(transport.clone());

    for _ in 0..2 {
        assert_eq!(
            provider.token().await.unwrap().expose_secret(),
            "corp-token-fixture"
        );
    }
    assert_eq!(transport.count(), 1);

    assert_eq!(
        provider.refresh().await.unwrap().expose_secret(),
        "refreshed-corp-token"
    );
    assert_eq!(transport.count(), 2);
    request(
        &transport,
        1,
        Method::POST,
        "/cgi-bin/service/get_corp_token",
        &[("suite_access_token", "suite-token-fixture")],
        Some(json!({"auth_corpid":"authorized-corp", "permanent_code":"permanent-code-fixture"})),
    );

    assert_eq!(
        provider.token().await.unwrap().expose_secret(),
        "refreshed-corp-token"
    );
    assert_eq!(transport.count(), 2);
    transport.done();
}

#[tokio::test]
async fn authorizer_rejection_rotates_only_its_corp_credential() {
    let transport = FixtureTransport::new([
        fixture("corp"),
        json!({"errcode":42001,"errmsg":"expired SECRET"}),
        json!({"access_token":"corp-replacement","expires_in":7200}),
        json!({"errcode":0}),
    ]);
    let application = suite_app(transport.clone());
    let corp = application
        .authorized_corp("authorized-corp", "permanent-code")
        .unwrap();
    corp.client()
        .get::<Value>("cgi-bin/user/get", &[("userid", "member")])
        .await
        .unwrap();
    request(
        &transport,
        2,
        Method::POST,
        "/cgi-bin/service/get_corp_token",
        &[("suite_access_token", "suite-token-fixture")],
        Some(json!({"auth_corpid":"authorized-corp","permanent_code":"permanent-code"})),
    );
    request(
        &transport,
        3,
        Method::GET,
        "/cgi-bin/user/get",
        &[("access_token", "corp-replacement"), ("userid", "member")],
        None,
    );
    transport.done();
}

#[tokio::test]
async fn fixed_provider_mode_does_not_exchange_tokens_or_permanent_codes() {
    let transport = FixtureTransport::new([json!({"errcode":0}), json!({"errcode":0})]);
    let application = suite_app(transport.clone()).with_provider_token(fixed("custom-provider"));
    application
        .provider_client()
        .unwrap()
        .get::<Value>("cgi-bin/service/example", &[])
        .await
        .unwrap();
    let corp = AuthorizedCorp::from_token_provider_with_transport(
        "authorized-corp",
        fixed("custom-corp"),
        transport.clone(),
    )
    .unwrap();
    corp.client()
        .get::<Value>("cgi-bin/agent/list", &[])
        .await
        .unwrap();
    request(
        &transport,
        0,
        Method::GET,
        "/cgi-bin/service/example",
        &[("provider_access_token", "custom-provider")],
        None,
    );
    request(
        &transport,
        1,
        Method::GET,
        "/cgi-bin/agent/list",
        &[("access_token", "custom-corp")],
        None,
    );
}

#[tokio::test]
async fn scoped_suite_provider_override_keeps_the_original_app_and_provider_token() {
    let transport = FixtureTransport::new([
        fixture("authorization"),
        fixture("authorization"),
        json!({"errcode":0}),
    ]);
    let original = suite_app(transport.clone()).with_provider_token(fixed("provider-token"));
    let alternate = original
        .clone()
        .with_suite_token(fixed("alternate-suite-token"));
    for app in [&original, &alternate] {
        let authorization = app
            .authorization("authorized-corp", "permanent-code")
            .await
            .unwrap();
        assert_eq!(authorization.corp_id(), "authorized-corp");
    }
    alternate
        .provider_client()
        .unwrap()
        .get::<Value>("cgi-bin/service/example", &[])
        .await
        .unwrap();
    for (index, token) in ["suite-token-fixture", "alternate-suite-token"]
        .into_iter()
        .enumerate()
    {
        request(
            &transport,
            index,
            Method::POST,
            "/cgi-bin/service/get_auth_info",
            &[("suite_access_token", token)],
            Some(json!({"auth_corpid":"authorized-corp","permanent_code":"permanent-code"})),
        );
    }
    request(
        &transport,
        2,
        Method::GET,
        "/cgi-bin/service/example",
        &[("provider_access_token", "provider-token")],
        None,
    );
    transport.done();
}

#[tokio::test]
async fn independent_apps_with_the_same_ids_do_not_share_credential_caches() {
    let sources = ["first", "second"];
    let transport = FixtureTransport::new(sources.into_iter().flat_map(|source| {
        [
            json!({"provider_access_token": format!("{source}-provider"), "expires_in":7200}),
            json!({"suite_access_token": format!("{source}-suite"), "expires_in":7200}),
            json!({"access_token": format!("{source}-corp"), "expires_in":7200}),
        ]
    }));
    let apps = sources.map(|source| {
        let application = app(transport.clone());
        application
            .suite_tickets()
            .set(source, Duration::from_secs(1800))
            .unwrap();
        let corp = application
            .authorized_corp("authorized-corp", "permanent-code")
            .unwrap();
        (source, application, corp)
    });

    for _ in 0..2 {
        for (source, app, corp) in &apps {
            for (provider, name) in [
                (app.provider_access_token(), "provider"),
                (app.suite_access_token(), "suite"),
                (corp.access_token(), "corp"),
            ] {
                assert_eq!(
                    provider.token().await.unwrap().expose_secret(),
                    format!("{source}-{name}")
                );
            }
        }
    }
    for (index, source) in sources.into_iter().enumerate() {
        request(
            &transport,
            3 * index + 1,
            Method::POST,
            "/cgi-bin/service/get_suite_token",
            &[],
            Some(
                json!({"suite_id":"suite-fixture","suite_secret":"suite-secret","suite_ticket":source}),
            ),
        );
        let token = format!("{source}-suite");
        request(
            &transport,
            3 * index + 2,
            Method::POST,
            "/cgi-bin/service/get_corp_token",
            &[("suite_access_token", &token)],
            Some(json!({"auth_corpid":"authorized-corp","permanent_code":"permanent-code"})),
        );
    }
    assert_eq!(transport.count(), 6);
    transport.done();
}

#[tokio::test]
async fn authorization_installation_and_permanent_exchange_keep_all_response_fields() {
    let transport = FixtureTransport::new([
        fixture("pre_auth"),
        json!({"errcode":0}),
        fixture("permanent"),
        fixture("authorization"),
    ]);
    let application = suite_app(transport.clone());
    let pre = application.pre_auth_code().await.unwrap();
    assert_eq!(pre.expose_secret(), "pre-auth-fixture");
    assert_eq!(pre.expires_in(), Duration::from_secs(1200));
    let redirect = "https://example.invalid/callback?foo=a%2Bb&bar=中文";
    let url = reqwest::Url::parse(
        &application
            .authorization_url(pre.expose_secret(), redirect, "state123")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(url.host_str(), Some("open.work.weixin.qq.com"));
    assert_eq!(url.path(), "/3rdapp/install");
    let query: BTreeMap<_, _> = url.query_pairs().collect();
    assert_eq!(query["redirect_uri"], redirect);
    assert_eq!(query["suite_id"], "suite-fixture");
    application
        .set_session_info(
            pre.expose_secret(),
            &json!({"auth_type":1,"appid":[1000001]}),
        )
        .await
        .unwrap();
    let authorization = application
        .exchange_authorization("single-use-code")
        .await
        .unwrap();
    assert_eq!(authorization.corp_id(), "authorized-corp");
    assert_eq!(
        authorization.expose_permanent_code(),
        Some("permanent-code-fixture")
    );
    assert_eq!(
        authorization.value()["auth_info"]["agent"][0]["privilege"]["allow_party"],
        json!([1])
    );
    assert_eq!(
        authorization
            .authorized_corp(&application)
            .unwrap()
            .corp_id(),
        "authorized-corp"
    );
    let info = application
        .authorization("authorized-corp", "permanent-code-fixture")
        .await
        .unwrap();
    assert_eq!(
        info.value()["auth_info"]["agent"][0]["shared_from"]["corpid"],
        "shared-corp"
    );
    assert!(info.expose_permanent_code().is_none());
    request(
        &transport,
        0,
        Method::GET,
        "/cgi-bin/service/get_pre_auth_code",
        &[("suite_access_token", "suite-token-fixture")],
        None,
    );
    request(
        &transport,
        1,
        Method::POST,
        "/cgi-bin/service/set_session_info",
        &[("suite_access_token", "suite-token-fixture")],
        Some(
            json!({"pre_auth_code":"pre-auth-fixture","session_info":{"auth_type":1,"appid":[1000001]}}),
        ),
    );
    request(
        &transport,
        2,
        Method::POST,
        "/cgi-bin/service/get_permanent_code",
        &[("suite_access_token", "suite-token-fixture")],
        Some(json!({"auth_code":"single-use-code"})),
    );
    request(
        &transport,
        3,
        Method::POST,
        "/cgi-bin/service/get_auth_info",
        &[("suite_access_token", "suite-token-fixture")],
        Some(json!({"auth_corpid":"authorized-corp","permanent_code":"permanent-code-fixture"})),
    );
    assert!(!format!("{authorization:?}{pre:?}").contains("permanent-code-fixture"));
    assert!(!format!("{pre:?}").contains("pre-auth-fixture"));
}

#[tokio::test]
async fn v2_authorization_exchanges_once_and_fetches_info_with_the_suite_token() {
    let permanent = json!({
        "errcode": 0,
        "permanent_code": "permanent-code-fixture",
        "auth_corp_info": {"corpid": "authorized-corp", "corp_name": "Fixture Corp"}
    });
    let info = fixture("authorization");
    let transport = FixtureTransport::new([permanent.clone(), info.clone(), info.clone()]);
    let application = suite_app(transport.clone());
    let code = "a".repeat(64);
    assert_eq!(
        application.exchange_authorization_v2("").await.unwrap_err(),
        ApiError::InvalidRequest
    );
    assert_eq!(transport.count(), 0);
    let result = application.exchange_authorization_v2(&code).await.unwrap();
    assert_eq!(result.corp_id(), "authorized-corp");
    assert_eq!(result.value(), &permanent);
    let permanent_code = result.expose_permanent_code().unwrap();
    assert_eq!(permanent_code, "permanent-code-fixture");
    assert_eq!(
        application
            .authorization_v2(result.corp_id(), permanent_code)
            .await
            .unwrap()
            .value(),
        &info
    );
    assert_eq!(
        application
            .authorization_v2("other-corp", permanent_code)
            .await
            .unwrap_err(),
        ApiError::InvalidResponse
    );
    assert_eq!(transport.count(), 3);
    request(
        &transport,
        0,
        Method::POST,
        "/cgi-bin/service/v2/get_permanent_code",
        &[("suite_access_token", "suite-token-fixture")],
        Some(json!({"auth_code":code})),
    );
    request(
        &transport,
        1,
        Method::POST,
        "/cgi-bin/service/v2/get_auth_info",
        &[("suite_access_token", "suite-token-fixture")],
        Some(json!({"auth_corpid":"authorized-corp","permanent_code":permanent_code})),
    );
}

#[tokio::test]
async fn authorization_rejects_incomplete_or_cross_corp_success() {
    let transport = FixtureTransport::new([
        json!({"permanent_code":"secret"}),
        json!({"auth_corp_info":{"corpid":"authorized-corp"}}),
        fixture("authorization"),
    ]);
    let application = suite_app(transport.clone());
    assert_eq!(
        application
            .exchange_authorization("code")
            .await
            .unwrap_err(),
        ApiError::InvalidResponse
    );
    assert_eq!(
        application
            .exchange_authorization("code")
            .await
            .unwrap_err(),
        ApiError::InvalidResponse
    );
    assert_eq!(
        application
            .authorization("other-corp", "secret")
            .await
            .unwrap_err(),
        ApiError::InvalidResponse
    );
}

#[tokio::test]
async fn authorization_type_matches_official_zero_permanent_one_test_values() {
    let transport = FixtureTransport::new([json!({"errcode":0}), json!({"errcode":0})]);
    let application = suite_app(transport.clone());
    for (index, kind, wire) in [
        (0, AuthorizationType::Permanent, 0),
        (1, AuthorizationType::Test, 1),
    ] {
        application
            .set_authorization_type("pre-code", kind)
            .await
            .unwrap();
        request(
            &transport,
            index,
            Method::POST,
            "/cgi-bin/service/set_session_info",
            &[("suite_access_token", "suite-token-fixture")],
            Some(json!({"pre_auth_code":"pre-code", "session_info":{"auth_type":wire}})),
        );
    }
}

#[test]
fn both_oauth_urls_use_correct_application_identity_and_exact_redirect_encoding() {
    let application = suite_app(FixtureTransport::new([]));
    let redirect = "https://example.invalid/callback?a=one%2Btwo&b=x y";
    let suite = application.oauth().unwrap();
    let url = reqwest::Url::parse(
        &suite
            .authorization_url(redirect, OAuthScope::PrivateInfo, "state123")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(url.host_str(), Some("open.weixin.qq.com"));
    assert_eq!(url.fragment(), Some("wechat_redirect"));
    let query: BTreeMap<_, _> = url.query_pairs().collect();
    assert_eq!(query["appid"], "suite-fixture");
    assert_eq!(query["redirect_uri"], redirect);
    assert_eq!(query["scope"], "snsapi_privateinfo");
    assert_eq!(query["response_type"], "code");
    assert!(!query.contains_key("agentid"));
    let corp = application.corp_oauth("authorized-corp").unwrap();
    assert!(corp
        .authorization_url(redirect, OAuthScope::Base, "state123")
        .is_ok());
    assert_eq!(
        corp.authorization_url(redirect, OAuthScope::PrivateInfo, "state123")
            .unwrap_err(),
        ApiError::InvalidRequest
    );
    let url = reqwest::Url::parse(
        &corp
            .with_agent_id(1000001)
            .authorization_url(redirect, OAuthScope::Base, "state123")
            .unwrap(),
    )
    .unwrap();
    let query: BTreeMap<_, _> = url.query_pairs().collect();
    assert_eq!(query["appid"], "authorized-corp");
    assert_eq!(query["agentid"], "1000001");
    assert!(!query.contains_key("suite_access_token"));
    for redirect in [
        "javascript:alert(1)",
        "https://user:secret@example.invalid/",
        "https://example.invalid/#fragment",
    ] {
        assert!(suite
            .authorization_url(redirect, OAuthScope::Base, "state123")
            .is_err());
    }
    assert!(suite
        .authorization_url("https://example.invalid/", OAuthScope::Base, "")
        .is_err());
}

#[tokio::test]
async fn both_oauth_types_exchange_with_suite_token_and_fetch_real_detail_endpoint() {
    let transport = FixtureTransport::new([
        fixture("oauth_member"),
        fixture("oauth_details"),
        fixture("oauth_member"),
        fixture("oauth_external"),
    ]);
    let application = suite_app(transport.clone());
    let oauth = application.oauth().unwrap();
    let user = oauth
        .user_from_callback("code+&/?", "state123", "state123", true)
        .await
        .unwrap();
    assert_eq!(user.user_id(), Some("fixture-member"));
    assert_eq!(user.corp_id(), Some("authorized-corp"));
    assert_eq!(user.open_user_id(), Some("open-member-fixture"));
    assert_eq!(user.value()["name"], "Fixture Member");
    assert_eq!(user.value()["DeviceId"], "device-fixture");
    assert!(!format!("{user:?}").contains("user-ticket-fixture"));
    application
        .corp_oauth("authorized-corp")
        .unwrap()
        .with_agent_id(1000001)
        .user_from_code("corp-code", false)
        .await
        .unwrap();
    let external = oauth.user_from_code("external-code", false).await.unwrap();
    assert_eq!(external.open_id(), Some("external-openid-fixture"));
    assert_eq!(external.user_id(), None);
    request(
        &transport,
        0,
        Method::GET,
        "/cgi-bin/service/getuserinfo3rd",
        &[
            ("suite_access_token", "suite-token-fixture"),
            ("code", "code+&/?"),
        ],
        None,
    );
    request(
        &transport,
        1,
        Method::POST,
        "/cgi-bin/service/auth/getuserdetail3rd",
        &[("suite_access_token", "suite-token-fixture")],
        Some(json!({"user_ticket":"user-ticket-fixture"})),
    );
    request(
        &transport,
        2,
        Method::GET,
        "/cgi-bin/service/getuserinfo3rd",
        &[
            ("suite_access_token", "suite-token-fixture"),
            ("code", "corp-code"),
        ],
        None,
    );
}

#[tokio::test]
async fn oauth_current_identity_endpoint_preserves_state_and_suite_token_checks() {
    let transport = FixtureTransport::new([fixture("oauth_member")]);
    let oauth = suite_app(transport.clone())
        .oauth()
        .unwrap()
        .with_current_identity_endpoint();
    assert_eq!(
        oauth
            .user_from_callback("current-code", "wrong", "expected", false)
            .await
            .unwrap_err(),
        ApiError::InvalidRequest
    );
    assert_eq!(transport.count(), 0);
    let user = oauth
        .user_from_callback("current-code", "expected", "expected", false)
        .await
        .unwrap();
    assert_eq!(user.open_user_id(), Some("open-member-fixture"));
    assert_eq!(transport.count(), 1);
    request(
        &transport,
        0,
        Method::GET,
        "/cgi-bin/service/auth/getuserinfo3rd",
        &[
            ("suite_access_token", "suite-token-fixture"),
            ("code", "current-code"),
        ],
        None,
    );
}

#[tokio::test]
async fn oauth_rejects_bad_state_before_io_and_missing_identity_or_ticket() {
    let transport = FixtureTransport::new([
        json!({"errcode":0}),
        fixture("oauth_external"),
        fixture("oauth_member"),
    ]);
    let application = suite_app(transport.clone());
    let oauth = application.oauth().unwrap();
    assert_eq!(
        oauth
            .user_from_callback("code", "wrong", "expected", false)
            .await
            .unwrap_err(),
        ApiError::InvalidRequest
    );
    assert_eq!(transport.count(), 0);
    assert_eq!(
        oauth.user_from_code("code", false).await.unwrap_err(),
        ApiError::InvalidResponse
    );
    assert_eq!(
        oauth.user_from_code("code", true).await.unwrap_err(),
        ApiError::MissingTicket
    );
    assert_eq!(
        application
            .corp_oauth("other-corp")
            .unwrap()
            .user_from_code("code", false)
            .await
            .unwrap_err(),
        ApiError::InvalidResponse
    );
    assert_eq!(transport.count(), 3);
}

#[tokio::test]
async fn corp_and_agent_js_tickets_are_separate_and_signature_matches_upstream_vector() {
    let transport = FixtureTransport::new([
        fixture("corp_ticket"),
        fixture("agent_ticket"),
        fixture("agent_ticket"),
    ]);
    let corp = AuthorizedCorp::from_token_provider_with_transport(
        "authorized-corp",
        fixed("corp-token"),
        transport.clone(),
    )
    .unwrap();
    let config = corp
        .js_sdk()
        .config(
            "mock-nonce",
            1601234567,
            "https://www.easywechat.com/#ignored",
            &["scanQRCode"],
        )
        .await
        .unwrap();
    assert_eq!(config.signature, "22772d2fb393ab9f7f6a5a54168a566fbf1ab767");
    let serialized = serde_json::to_value(&config).unwrap();
    assert_eq!(
        serialized,
        json!({"appId":"authorized-corp","nonceStr":"mock-nonce","timestamp":1601234567u64,"url":"https://www.easywechat.com/","signature":"22772d2fb393ab9f7f6a5a54168a566fbf1ab767","jsApiList":["scanQRCode"],"debug":false,"beta":true})
    );
    let agent = corp
        .js_sdk()
        .agent_config(
            1000001,
            "mock-nonce",
            1601234567,
            "https://www.easywechat.com/",
            &["getCurExternalContact"],
        )
        .await
        .unwrap();
    assert_ne!(agent.signature, config.signature);
    assert_eq!(serde_json::to_value(agent).unwrap()["agentid"], 1000001);
    corp.js_sdk().ticket().await.unwrap();
    corp.js_sdk().agent_ticket(1000001).await.unwrap();
    corp.js_sdk().agent_ticket(1000002).await.unwrap();
    request(
        &transport,
        0,
        Method::GET,
        "/cgi-bin/get_jsapi_ticket",
        &[("access_token", "corp-token")],
        None,
    );
    for index in 1..=2 {
        request(
            &transport,
            index,
            Method::GET,
            "/cgi-bin/ticket/get",
            &[("access_token", "corp-token"), ("type", "agent_config")],
            None,
        );
    }
    assert_eq!(transport.count(), 3);
}

#[tokio::test]
async fn oauth_details_cannot_silently_change_the_authorized_identity() {
    let mut changed = fixture("oauth_details");
    changed["corpid"] = json!("different-corp");
    let transport = FixtureTransport::new([fixture("oauth_member"), changed]);
    let oauth = suite_app(transport).oauth().unwrap();
    assert_eq!(
        oauth.user_from_code("code", true).await.unwrap_err(),
        ApiError::InvalidResponse
    );
}

#[test]
fn js_signatures_preserve_url_bytes_and_strip_only_fragments() {
    // Independent SHA-1 over a fixed literal, protecting against URL normalization/encoding.
    let expected = hex::encode(Sha1::digest(b"jsapi_ticket=ticket&noncestr=nonce&timestamp=123&url=https://example.invalid:443/a%2fb?z=1&x=a+b"));
    assert_eq!(
        ticket_signature(
            "ticket",
            "nonce",
            123,
            "https://example.invalid:443/a%2fb?z=1&x=a+b#hash"
        )
        .unwrap(),
        expected
    );
}

#[tokio::test]
async fn credential_errors_are_redacted_and_malformed_successes_are_rejected() {
    for response in [
        fixture("error"),
        json!({"provider_access_token":"secret"}),
        json!({"provider_access_token":" ","expires_in":7200}),
        json!({"provider_access_token":"secret","expires_in":0}),
        json!({"provider_access_token":"secret","expires_in":-1}),
        json!({"provider_access_token":"secret","expires_in":"7200"}),
    ] {
        let transport = FixtureTransport::new([response.clone()]);
        let provider = ProviderAccessToken::new("provider-corp", "provider-secret")
            .unwrap()
            .with_transport(transport);
        let error = provider.token().await.unwrap_err();
        assert_eq!(
            error,
            if response.get("errcode").is_some() {
                ApiError::WeChat(40013)
            } else {
                ApiError::InvalidResponse
            }
        );
        assert!(!format!("{error:?} {error}").contains("SECRET"));
        assert!(!format!("{provider:?}").contains("provider-secret"));
    }
    let transport = FixtureTransport::new([fixture("error")]);
    transport
        .responses
        .lock()
        .unwrap()
        .front_mut()
        .unwrap()
        .status = StatusCode::BAD_GATEWAY;
    assert_eq!(
        app(transport)
            .provider_access_token()
            .token()
            .await
            .unwrap_err(),
        ApiError::HttpStatus(502)
    );
}

#[test]
fn configuration_tickets_and_application_debug_do_not_expose_credentials() {
    assert_eq!(
        OpenWork::new(OpenWorkConfig::new("corp", " ", "suite", "secret")).unwrap_err(),
        ApiError::InvalidConfiguration
    );
    let ticket = SuiteTicket::default();
    assert_eq!(ticket.get().unwrap_err(), ApiError::MissingTicket);
    assert_eq!(
        ticket.set_ticket(" ").unwrap_err(),
        ApiError::InvalidRequest
    );
    assert_eq!(
        ticket.set("ticket", Duration::ZERO).unwrap_err(),
        ApiError::InvalidRequest
    );
    ticket.set_ticket("sensitive-ticket").unwrap();
    let token = ticket.get().unwrap();
    assert!(token.expires_in() <= Duration::from_secs(1800));
    assert_eq!(token.expose_secret(), "sensitive-ticket");
    assert!(!format!("{ticket:?} {token:?}").contains("sensitive-ticket"));
    let application = app(FixtureTransport::new([]));
    let corp = application
        .authorized_corp("corp", "permanent-secret")
        .unwrap();
    let provider = application
        .authorizer_access_token("corp", "permanent-secret")
        .unwrap();
    assert!(!format!("{application:?} {corp:?} {provider:?}").contains("secret"));
}

const CALLBACK_TOKEN: &str = "QDG6eK";
const AES_KEY: &str = "jWmYm7qr5nMoAUwZRjGtBxmz3KA1tkAj3ykkR6q2B2C";

fn callback(name: &str) -> (CallbackQuery, Vec<u8>) {
    let fixtures: Value = serde_json::from_str(include_str!("fixtures/callbacks.json")).unwrap();
    let vector = fixtures["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap();
    let query = serde_json::from_value(json!({"timestamp":fixtures["timestamp"],"nonce":fixtures["nonce"],"msg_signature":vector["msg_signature"]})).unwrap();
    let body = format!(
        "<xml><Encrypt><![CDATA[{}]]></Encrypt></xml>",
        vector["encrypted"].as_str().unwrap()
    )
    .into_bytes();
    (query, body)
}

fn callback_server(tickets: Arc<SuiteTicket>) -> OpenWorkServer {
    OpenWorkServer::new(
        "wx5823bf96d3bd56c7",
        "suite-fixture",
        CALLBACK_TOKEN,
        AES_KEY,
        tickets,
    )
    .unwrap()
}

#[test]
fn distinct_callback_credentials_keep_suite_handlers_and_ticket_storage() {
    use crate::callback::{CallbackError, Encryptor};

    let application = app(FixtureTransport::new([]));
    let provider_key = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
    let provider =
        CallbackConfig::new("provider-token", Some(provider_key), "provider-corp").unwrap();
    let suite = CallbackConfig::new(CALLBACK_TOKEN, Some(AES_KEY), "suite-fixture").unwrap();
    let wrong_receiver = suite.clone().with_incoming_receiver("wrong").unwrap();
    assert!(matches!(
        application.server_with_callback_configs(provider.clone(), wrong_receiver),
        Err(OpenWorkCallbackError::Callback(
            CallbackError::InvalidConfiguration
        ))
    ));
    assert!(matches!(
        application.server_with_callback_configs(suite.clone(), provider.clone()),
        Err(OpenWorkCallbackError::Callback(
            CallbackError::InvalidConfiguration
        ))
    ));

    let mut server = application
        .server_with_callback_configs(provider.clone(), suite)
        .unwrap();
    let challenge = Encryptor::from_config(provider)
        .unwrap()
        .encrypt_payload("verify +/=", "fixture-nonce", 1_700_000_000)
        .unwrap();
    let query = CallbackQuery {
        echostr: Some(challenge.ciphertext),
        msg_signature: Some(challenge.signature),
        timestamp: Some(challenge.timestamp.to_string()),
        nonce: Some(challenge.nonce),
        ..CallbackQuery::default()
    };
    assert_eq!(server.serve(&query, &[]).unwrap().body, "verify +/=");

    let store = application.suite_tickets().clone();
    server.on_event_reply(OpenWorkEvent::SuiteTicket, move |message| {
        assert_eq!(
            message.get("SuiteTicket"),
            Some(store.get()?.expose_secret())
        );
        Ok(crate::callback::CallbackReply::Response(
            crate::callback::CallbackResponse {
                status: 202,
                content_type: "text/plain",
                body: "ticket-handler".into(),
            },
        ))
    });
    let (query, body) = callback("suite_ticket");
    let reply = server.serve(&query, &body).unwrap();
    assert_eq!(reply.status, 202);
    assert_eq!(reply.body, "ticket-handler");
    assert_eq!(
        application.suite_tickets().get().unwrap().expose_secret(),
        "pushed-ticket-fixture"
    );
}

#[tokio::test]
async fn suite_callback_preserves_raw_request_and_stores_verified_ticket() {
    use bytes::Bytes;
    use http_body_util::Full;

    let tickets = Arc::new(SuiteTicket::default());
    let server = callback_server(tickets.clone());
    let (fixture_query, body) = callback("suite_ticket");
    let params = serde_urlencoded::to_string([
        ("msg_signature", fixture_query.msg_signature.unwrap()),
        ("timestamp", fixture_query.timestamp.unwrap()),
        ("nonce", fixture_query.nonce.unwrap()),
    ])
    .unwrap();
    let request = http::Request::post(format!("/wecom/suite?{params}"))
        .header(http::header::CONTENT_TYPE, "application/xml")
        .body(Full::new(Bytes::copy_from_slice(&body)))
        .unwrap();
    let request = crate::webhook::read_post(request).await.unwrap();
    assert_eq!(request.body().as_ref(), body.as_slice());
    assert_eq!(tickets.get().unwrap_err(), ApiError::MissingTicket);

    let query = CallbackQuery::from_query_string(request.uri().query().unwrap()).unwrap();
    let message = server.decode(&query, request.body()).unwrap();
    assert!(message.is_encrypted());
    assert_eq!(
        OpenWorkEvent::from_message(&message),
        OpenWorkEvent::SuiteTicket
    );
    assert_eq!(message.get("SuiteId"), Some("suite-fixture"));
    assert_eq!(message.get("SuiteTicket"), Some("pushed-ticket-fixture"));
    assert_eq!(
        tickets.get().unwrap().expose_secret(),
        "pushed-ticket-fixture"
    );
    let (query, body) = callback("create_auth");
    let message = server.decode(&query, &body).unwrap();
    assert_eq!(
        OpenWorkEvent::from_message(&message),
        OpenWorkEvent::AuthCreated
    );
    assert_eq!(message.get("AuthCode"), Some("auth-code-fixture"));
}

#[tokio::test]
async fn callback_challenge_uses_provider_receiver_not_suite_receiver() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    let request = |query: &CallbackQuery| {
        let params = serde_urlencoded::to_string([
            ("msg_signature", query.msg_signature.as_deref().unwrap()),
            ("timestamp", query.timestamp.as_deref().unwrap()),
            ("nonce", query.nonce.as_deref().unwrap()),
            ("echostr", query.echostr.as_deref().unwrap()),
        ])
        .unwrap();
        http::Request::get(format!("/wecom/suite?{params}"))
            .body(Full::new(Bytes::new()))
            .unwrap()
    };

    // Exact published WeCom vector also exercised by upstream tests/Work/ServerTest.php.
    let query: CallbackQuery = serde_json::from_value(json!({"msg_signature":"5c45ff5e21c57e6ad56bac8758b79b1d9ac89fd3","timestamp":"1409659589","nonce":"263014780","echostr":"P9nAzCzyDtyTWESHep1vC5X9xho/qYX3Zpb4yKa9SKld1DsH3Iyt3tP3zNdtp+4RPcs8TgAE7OaBO+FZXvnaqQ=="})).unwrap();
    let server = callback_server(Arc::new(SuiteTicket::default()));
    assert_eq!(server.verify_url(&query).unwrap(), "1616140317555161061");
    let response = server.serve_http(request(&query)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "1616140317555161061"
    );
    let fixture: Value = serde_json::from_str(include_str!("fixtures/callbacks.json")).unwrap();
    let vector = fixture["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "suite_echo")
        .unwrap();
    let query = serde_json::from_value(json!({"msg_signature":vector["msg_signature"],"timestamp":fixture["timestamp"],"nonce":fixture["nonce"],"echostr":vector["encrypted"]})).unwrap();
    assert!(matches!(
        server.serve_http(request(&query)).await,
        Err(crate::webhook::WebhookError::Protocol(
            OpenWorkCallbackError::Callback(crate::callback::CallbackError::ReceiverMismatch)
        ))
    ));
}

#[test]
fn invalid_callbacks_cannot_overwrite_ticket_or_cross_receiver_boundaries() {
    let tickets = Arc::new(SuiteTicket::default());
    tickets.set_ticket("original-ticket").unwrap();
    let server = callback_server(tickets.clone());
    for name in [
        "wrong_receiver",
        "wrong_suite_field",
        "missing_suite_field",
        "empty_ticket",
        "corp_message",
    ] {
        let (query, body) = callback(name);
        assert!(server.decode(&query, &body).is_err(), "{name}");
        assert_eq!(tickets.get().unwrap().expose_secret(), "original-ticket");
    }
    let (mut query, body) = callback("suite_ticket");
    query.msg_signature = Some("0000000000000000000000000000000000000000".into());
    assert!(server.decode(&query, &body).is_err());
    query.msg_signature = None;
    assert!(server.decode(&query, &body).is_err());
    let (query, _) = callback("suite_ticket");
    assert!(server
        .decode(
            &query,
            b"<xml><InfoType>suite_ticket</InfoType><SuiteTicket>injected</SuiteTicket></xml>"
        )
        .is_err());
    assert_eq!(tickets.get().unwrap().expose_secret(), "original-ticket");
}

#[test]
fn authorized_app_callbacks_use_corp_receiver() {
    use crate::callback::{CallbackReply, CallbackResponse, Encryptor};

    let corp = AuthorizedCorp::from_token_provider("authorized-corp", fixed("token")).unwrap();
    let mut server = corp.callback_server(CALLBACK_TOKEN, AES_KEY).unwrap();
    let (query, body) = callback("corp_message");
    assert_eq!(
        server.decode(&query, &body).unwrap().get("Content"),
        Some("hello")
    );
    let (query, body) = callback("suite_ticket");
    assert!(server.decode(&query, &body).is_err());

    server.on_matching(
        |message| OpenWorkEvent::from_message(message) == OpenWorkEvent::ChangeAppAdmin,
        |message| {
            assert_eq!(message.get("ToUserName"), Some("authorized-corp"));
            Ok(CallbackReply::Response(CallbackResponse::ok(
                "text/plain",
                "handled",
            )))
        },
    );
    let payload = Encryptor::new(CALLBACK_TOKEN, AES_KEY, "authorized-corp")
        .unwrap()
        .encrypt_payload(
            "<xml><MsgType>event</MsgType><Event>change_app_admin</Event><ToUserName>authorized-corp</ToUserName></xml>",
            "test-nonce", 1700000000,
        )
        .unwrap();
    let body = payload.serialize(CallbackFormat::Xml).unwrap();
    let query = CallbackQuery {
        timestamp: Some(payload.timestamp.to_string()),
        nonce: Some(payload.nonce),
        msg_signature: Some(payload.signature),
        ..CallbackQuery::default()
    };
    assert_eq!(
        server.serve(&query, body.as_bytes()).unwrap().body,
        "handled"
    );
    let suite = callback_server(Arc::new(SuiteTicket::default()));
    assert!(suite.serve(&query, body.as_bytes()).is_err());
}

#[test]
fn event_handlers_run_only_for_verified_matching_events_and_failures_are_not_acknowledged() {
    let mut server = callback_server(Arc::new(SuiteTicket::default()));
    let calls = Arc::new(Mutex::new(0));
    let observed = calls.clone();
    server.on_event(OpenWorkEvent::AuthCreated, move |message| {
        assert_eq!(message.get("AuthCode"), Some("auth-code-fixture"));
        *observed.lock().unwrap() += 1;
        Ok(())
    });
    let (query, body) = callback("suite_ticket");
    assert_eq!(server.serve(&query, &body).unwrap().body, "success");
    assert_eq!(*calls.lock().unwrap(), 0);
    let (mut query, body) = callback("create_auth");
    server.serve(&query, &body).unwrap();
    assert_eq!(*calls.lock().unwrap(), 1);
    query.msg_signature = None;
    assert!(server.serve(&query, &body).is_err());
    assert_eq!(*calls.lock().unwrap(), 1);
    server.on_event(OpenWorkEvent::AuthCreated, |_| {
        Err(ApiError::InvalidResponse)
    });
    let (query, body) = callback("create_auth");
    assert!(server.serve(&query, &body).is_err());
}

#[tokio::test]
async fn suite_http_dispatches_each_verified_authorization_and_contact_change() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use bytes::Bytes;
    use http::Request;
    use http_body_util::{BodyExt, Full};

    use crate::{callback::CallbackError, webhook::WebhookError};
    use ContactChange::*;
    use OpenWorkEvent::{
        AuthCancelled, AuthChanged, ContactChanged, ResetPermanentCode, ShareAgentChanged,
    };

    // These fixed AES-CBC and SHA-1 vectors were generated independently with Python cryptography.
    let cases = [
        (
            "change_auth",
            AuthChanged,
            ("AuthCorpId", "authorized-corp"),
        ),
        (
            "cancel_auth",
            AuthCancelled,
            ("AuthCorpId", "authorized-corp"),
        ),
        (
            "create_user",
            ContactChanged(UserCreated),
            ("UserID", "new-member"),
        ),
        (
            "update_user",
            ContactChanged(UserUpdated),
            ("UserID", "updated-member"),
        ),
        (
            "delete_user",
            ContactChanged(UserDeleted),
            ("UserID", "deleted-member"),
        ),
        ("create_party", ContactChanged(PartyCreated), ("Id", "101")),
        ("update_party", ContactChanged(PartyUpdated), ("Id", "102")),
        ("delete_party", ContactChanged(PartyDeleted), ("Id", "103")),
        (
            "update_tag",
            ContactChanged(UserTagUpdated),
            ("TagId", "44"),
        ),
        (
            "share_agent_change",
            ShareAgentChanged,
            ("AuthCorpId", "authorized-corp"),
        ),
        (
            "reset_permanent_code",
            ResetPermanentCode,
            ("PermanentCode", "rotated-code-fixture"),
        ),
    ];
    let mut server = callback_server(Arc::new(SuiteTicket::default()));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let reject = Arc::new(AtomicBool::new(false));
    for (name, event, (field, value)) in cases {
        let calls = calls.clone();
        let reject = reject.clone();
        server.on_event(event, move |message| {
            assert!(message.is_encrypted(), "{name}");
            assert_eq!(message.get("SuiteId"), Some("suite-fixture"), "{name}");
            assert_eq!(message.get(field), Some(value), "{name}: {field}");
            if matches!(event, ContactChanged(_)) {
                assert_eq!(message.get("InfoType"), Some("change_contact"), "{name}");
                assert_eq!(message.get("ChangeType"), Some(name), "{name}");
            } else {
                assert_eq!(message.get("InfoType"), Some(name), "{name}");
            }
            calls.lock().unwrap().push(event);
            if reject.load(Ordering::Relaxed) {
                Err(ApiError::Transport)
            } else {
                Ok(())
            }
        });
    }

    for (name, event, _) in cases {
        let (query, body) = callback(name);
        let body = Bytes::from(body);
        let request = |signature: &str| {
            let timestamp = query.timestamp.as_deref().unwrap();
            let nonce = query.nonce.as_deref().unwrap();
            Request::post(format!(
                "/callback?msg_signature={signature}&timestamp={timestamp}&nonce={nonce}"
            ))
            .header("content-type", "application/xml")
            .body(Full::new(body.clone()))
            .unwrap()
        };
        let invalid = server
            .serve_http(request("0000000000000000000000000000000000000000"))
            .await;
        assert!(
            matches!(
                invalid,
                Err(WebhookError::Protocol(OpenWorkCallbackError::Callback(
                    CallbackError::InvalidSignature
                )))
            ),
            "{name}: {invalid:?}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "{name}: invalid signature dispatched"
        );

        let signature = query.msg_signature.as_deref().unwrap();
        reject.store(true, Ordering::Relaxed);
        let failed = server.serve_http(request(signature)).await;
        assert!(
            matches!(
                failed,
                Err(WebhookError::Protocol(OpenWorkCallbackError::Api(
                    ApiError::Transport
                )))
            ),
            "{name}: {failed:?}"
        );
        assert_eq!(
            std::mem::take(&mut *calls.lock().unwrap()),
            [event],
            "{name}: failed dispatch"
        );

        reject.store(false, Ordering::Relaxed);
        let reply = server
            .serve_http(request(signature))
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            std::mem::take(&mut *calls.lock().unwrap()),
            [event],
            "{name}: successful dispatch"
        );
        assert_eq!(reply.status(), StatusCode::OK, "{name}");
        assert_eq!(
            reply.into_body().collect().await.unwrap().to_bytes(),
            "success",
            "{name}"
        );
    }
}

#[test]
fn suite_event_can_return_an_encrypted_reply_or_custom_response() {
    use crate::callback::{CallbackReply, CallbackResponse};

    let mut server = callback_server(Arc::new(SuiteTicket::default()));
    server.on_event_reply(OpenWorkEvent::AuthCreated, |event| {
        assert_eq!(event.get("AuthCode"), Some("auth-code-fixture"));
        Ok(CallbackReply::Text("suite reply".into()))
    });
    server.on_event(OpenWorkEvent::AuthCreated, |_| {
        unreachable!("terminal replies stop later handlers")
    });
    server.on_event_reply(OpenWorkEvent::SuiteTicket, |_| {
        Ok(CallbackReply::Response(CallbackResponse {
            status: 202,
            content_type: "text/plain",
            body: "accepted".into(),
        }))
    });

    let (query, body) = callback("create_auth");
    let reply = server.serve(&query, &body).unwrap();
    assert!(!reply.body.contains("suite reply"));
    let envelope = roxmltree::Document::parse(&reply.body).unwrap();
    let field = |name| {
        envelope
            .root_element()
            .children()
            .find(|node| node.has_tag_name(name))
            .unwrap()
            .text()
            .unwrap()
    };
    let query = CallbackQuery {
        timestamp: Some(field("TimeStamp").into()),
        nonce: Some(field("Nonce").into()),
        msg_signature: Some(field("MsgSignature").into()),
        ..CallbackQuery::default()
    };
    let verifier = CallbackServer::new(
        CallbackConfig::new(CALLBACK_TOKEN, Some(AES_KEY), "suite-fixture").unwrap(),
        CallbackFormat::Xml,
    )
    .encrypted_only();
    let message = verifier.decode(&query, reply.body.as_bytes()).unwrap();
    assert_eq!(message.get("Content"), Some("suite reply"));

    let (query, body) = callback("suite_ticket");
    let reply = server.serve(&query, &body).unwrap();
    assert_eq!((reply.status, reply.body.as_str()), (202, "accepted"));
}

fn parsed_message(xml: &str) -> Message {
    // Parser-only event-dispatch test. Production OpenWork callbacks reject plaintext.
    let mut components = [CALLBACK_TOKEN, "1409659589", "263014780"];
    components.sort_unstable();
    let signature = hex::encode(Sha1::digest(components.concat().as_bytes()));
    let query: CallbackQuery = serde_json::from_value(
        json!({"signature":signature,"timestamp":"1409659589","nonce":"263014780"}),
    )
    .unwrap();
    let server = CallbackServer::new(
        CallbackConfig::new(CALLBACK_TOKEN, None, "suite-fixture").unwrap(),
        CallbackFormat::Xml,
    );
    server.decode(&query, xml.as_bytes()).unwrap()
}

#[test]
fn ticket_storage_failure_is_not_acknowledged() {
    struct UnavailableStore;
    impl SuiteTicketStore for UnavailableStore {
        fn get(&self) -> Result<crate::kernel::Token, ApiError> {
            Err(ApiError::MissingTicket)
        }
        fn set(&self, _ticket: &str, lifetime: Duration) -> Result<(), ApiError> {
            assert_eq!(lifetime, Duration::from_secs(1800));
            Err(ApiError::Transport)
        }
    }
    let server = OpenWorkServer::new(
        "provider-corp",
        "suite-fixture",
        CALLBACK_TOKEN,
        AES_KEY,
        Arc::new(UnavailableStore),
    )
    .unwrap();
    let (query, body) = callback("suite_ticket");
    assert!(matches!(
        server.serve(&query, &body),
        Err(OpenWorkCallbackError::Api(ApiError::Transport))
    ));
}

#[test]
fn classifies_each_upstream_info_and_contact_event_without_conflating_fields() {
    for (info, expected) in [
        ("suite_ticket", OpenWorkEvent::SuiteTicket),
        ("create_auth", OpenWorkEvent::AuthCreated),
        ("change_auth", OpenWorkEvent::AuthChanged),
        ("cancel_auth", OpenWorkEvent::AuthCancelled),
        ("share_agent_change", OpenWorkEvent::ShareAgentChanged),
        ("reset_permanent_code", OpenWorkEvent::ResetPermanentCode),
        ("unknown_future_event", OpenWorkEvent::Unknown),
    ] {
        let message = parsed_message(&format!(
            "<xml><InfoType>{info}</InfoType><Extra>preserved</Extra></xml>"
        ));
        assert_eq!(OpenWorkEvent::from_message(&message), expected);
        assert_eq!(message.get("Extra"), Some("preserved"));
    }
    for (change, expected) in [
        ("create_user", ContactChange::UserCreated),
        ("update_user", ContactChange::UserUpdated),
        ("delete_user", ContactChange::UserDeleted),
        ("create_party", ContactChange::PartyCreated),
        ("update_party", ContactChange::PartyUpdated),
        ("delete_party", ContactChange::PartyDeleted),
        ("update_tag", ContactChange::UserTagUpdated),
        ("future_change", ContactChange::Unknown),
    ] {
        let message = parsed_message(&format!(
            "<xml><InfoType>change_contact</InfoType><ChangeType>{change}</ChangeType></xml>"
        ));
        assert_eq!(
            OpenWorkEvent::from_message(&message),
            OpenWorkEvent::ContactChanged(expected)
        );
    }
    assert_eq!(
        OpenWorkEvent::from_message(&parsed_message(
            "<xml><MsgType>event</MsgType><Event>change_app_admin</Event></xml>"
        )),
        OpenWorkEvent::ChangeAppAdmin
    );
    assert_eq!(
        OpenWorkEvent::from_message(&parsed_message(
            "<xml><MsgType>text</MsgType><Event>change_app_admin</Event></xml>"
        )),
        OpenWorkEvent::Unknown
    );
    assert_eq!(
        OpenWorkEvent::from_message(&parsed_message(
            "<xml><InfoType>create_user</InfoType></xml>"
        )),
        OpenWorkEvent::Unknown
    );
}
