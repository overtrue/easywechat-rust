use super::*;
use crate::kernel::{HttpRequest, HttpResponse};
use reqwest::StatusCode;
use serde_json::json;
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicUsize, Ordering},
};

#[derive(Default)]
struct MockTransport {
    sent: Mutex<Vec<HttpRequest>>,
    responses: Mutex<VecDeque<HttpResponse>>,
}

impl MockTransport {
    fn reply(&self, body: Value) {
        self.responses
            .lock()
            .unwrap()
            .push_back(HttpResponse::new(StatusCode::OK, body.to_string()));
    }

    fn sent(&self) -> Vec<HttpRequest> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
}

#[async_trait]
impl Transport for MockTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        self.sent.lock().unwrap().push(request);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(ApiError::InvalidResponse)
    }
}

fn platform() -> OpenPlatform {
    OpenPlatform::new(
        "wx_component_fixture",
        "component-secret",
        "fixture-token",
        "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
    )
    .unwrap()
}

fn ticket_callback() -> (CallbackQuery, Vec<u8>) {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/verify_ticket.json")).unwrap();
    let query = serde_json::from_value(fixture["query"].clone()).unwrap();
    (query, fixture["body"].as_str().unwrap().as_bytes().to_vec())
}

fn assert_request(
    request: &HttpRequest,
    path: &str,
    body: Option<Value>,
    token: Option<(&str, &str)>,
) {
    assert_eq!(request.url.path(), path);
    let query: HashMap<String, String> = request
        .url
        .query_pairs()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
    if let Some((key, value)) = token {
        assert_eq!(query.get(key).map(String::as_str), Some(value));
    }
    if let Some(body) = body {
        assert_eq!(request.method, reqwest::Method::POST);
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            body
        );
    }
}

#[tokio::test]
async fn preserves_raw_ticket_request_and_decrypts_only_after_verification() {
    use bytes::Bytes;
    use http_body_util::Full;

    let app = platform();
    let (fixture_query, body) = ticket_callback();
    let params = serde_urlencoded::to_string([
        ("msg_signature", fixture_query.msg_signature.unwrap()),
        ("timestamp", fixture_query.timestamp.unwrap()),
        ("nonce", fixture_query.nonce.unwrap()),
    ])
    .unwrap();
    let request = http::Request::post(format!("/wechat/component?{params}"))
        .header(http::header::CONTENT_TYPE, "application/xml")
        .body(Full::new(Bytes::copy_from_slice(&body)))
        .unwrap();
    let request = crate::webhook::read_post(request).await.unwrap();
    assert_eq!(request.body().as_ref(), body.as_slice());

    let query = CallbackQuery::from_query_string(request.uri().query().unwrap()).unwrap();
    assert_eq!(app.verify_ticket().unwrap_err(), ApiError::MissingTicket);
    let mut bad_query = query.clone();
    bad_query.msg_signature = Some("bad-signature".to_owned());
    assert!(app.handle_callback(&bad_query, request.body()).is_err());
    assert_eq!(app.verify_ticket().unwrap_err(), ApiError::MissingTicket);
    let event = app.handle_callback(&query, request.body()).unwrap();
    assert_eq!(event.kind(), EventKind::VerifyTicket);
    assert_eq!(app.verify_ticket().unwrap(), "ticket-fixture-123");
    assert!(!format!("{app:?} {event:?}").contains("ticket-fixture-123"));

    let other = OpenPlatform::new(
        "another-component",
        "secret",
        "fixture-token",
        "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
    )
    .unwrap();
    assert!(other.handle_callback(&query, request.body()).is_err());
    assert_eq!(other.verify_ticket().unwrap_err(), ApiError::MissingTicket);
    assert!(app
        .handle_callback(
            &query,
            b"<xml><InfoType>component_verify_ticket</InfoType></xml>"
        )
        .is_err());
}

#[test]
fn ticket_store_namespaces_isolate_the_same_app_id_on_a_shared_backend() {
    struct NamespacedTickets {
        namespace: &'static str,
        backend: Arc<MemoryTicketStore>,
    }

    impl TicketStore for NamespacedTickets {
        fn get(&self, app_id: &str) -> Result<Option<String>, ApiError> {
            self.backend.get(&format!("{}:{app_id}", self.namespace))
        }

        fn set(&self, app_id: &str, ticket: &str, ttl: Duration) -> Result<(), ApiError> {
            self.backend
                .set(&format!("{}:{app_id}", self.namespace), ticket, ttl)
        }
    }

    let backend = Arc::new(MemoryTicketStore::default());
    let store = |namespace| {
        Arc::new(NamespacedTickets {
            namespace,
            backend: backend.clone(),
        })
    };
    let first = platform().with_ticket_store(store("first"));
    let second_store = store("second");
    let second = platform().with_ticket_store(second_store.clone());
    assert_eq!(first.app_id(), second.app_id());

    let (query, body) = ticket_callback();
    first.handle_callback(&query, &body).unwrap();
    assert_eq!(second.verify_ticket().unwrap_err(), ApiError::MissingTicket);

    second_store
        .set(second.app_id(), "second-ticket", TICKET_LIFETIME)
        .unwrap();
    for (namespace, app, ticket) in [
        ("first", &first, "ticket-fixture-123"),
        ("second", &second, "second-ticket"),
    ] {
        assert_eq!(app.verify_ticket().unwrap(), ticket);
        assert_eq!(
            backend
                .get(&format!("{namespace}:{}", app.app_id()))
                .unwrap()
                .as_deref(),
            Some(ticket)
        );
    }
    assert_eq!(backend.get(first.app_id()).unwrap(), None);
}

#[tokio::test]
async fn server_persists_ticket_before_user_handlers() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    let tickets: Arc<dyn TicketStore> = Arc::new(MemoryTicketStore::default());
    let app = platform().with_ticket_store(tickets.clone());
    let (query, body) = ticket_callback();
    let handled = Arc::new(AtomicUsize::new(0));
    let mut server = app.server();
    let handled_by_user = handled.clone();
    let handler_tickets = tickets.clone();
    let app_id = app.app_id().to_owned();
    server.on_event("component_verify_ticket", move |_| {
        assert_eq!(
            handler_tickets.get(&app_id).unwrap().as_deref(),
            Some("ticket-fixture-123")
        );
        handled_by_user.fetch_add(1, Ordering::Relaxed);
        Ok(CallbackReply::Continue)
    });

    let request = |signature: &str| {
        let params = serde_urlencoded::to_string([
            ("msg_signature", signature),
            ("timestamp", query.timestamp.as_deref().unwrap()),
            ("nonce", query.nonce.as_deref().unwrap()),
        ])
        .unwrap();
        http::Request::post(format!("/wechat/component?{params}"))
            .header(http::header::CONTENT_TYPE, "application/xml")
            .body(Full::new(Bytes::copy_from_slice(&body)))
            .unwrap()
    };
    assert_eq!(
        server
            .serve_http(request("0000000000000000000000000000000000000000"))
            .await
            .unwrap_err(),
        crate::webhook::WebhookError::Protocol(CallbackError::InvalidSignature)
    );
    assert_eq!(app.verify_ticket().unwrap_err(), ApiError::MissingTicket);
    assert_eq!(tickets.get(app.app_id()).unwrap(), None);
    assert_eq!(handled.load(Ordering::Relaxed), 0);

    let response = server
        .serve_http(request(query.msg_signature.as_deref().unwrap()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[http::header::CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "success"
    );
    assert_eq!(handled.load(Ordering::Relaxed), 1);
    let stored_ticket = tickets.get(app.app_id()).unwrap().unwrap();
    assert_eq!(stored_ticket, "ticket-fixture-123");
    assert_eq!(app.verify_ticket().unwrap(), stored_ticket);
}

#[test]
fn json_platform_server_only_persists_tickets_with_the_ticket_info_type() {
    use crate::callback::Encryptor;

    let app = platform();
    let mut server = app.server_with_format(CallbackFormat::Json);
    let calls = Arc::new(AtomicUsize::new(0));
    let listener_calls = Arc::clone(&calls);
    server.on_matching(
        |message| message.get("InfoType") == Some("component_verify_ticket"),
        move |_| {
            listener_calls.fetch_add(1, Ordering::Relaxed);
            Ok(crate::callback::CallbackReply::Continue)
        },
    );
    let encryptor = Encryptor::from_config(app.callback.clone()).unwrap();
    for (event_field, expected) in [("Event", None), ("InfoType", Some("json-ticket"))] {
        let plaintext = json!({
            (event_field): "component_verify_ticket", "AppId": app.app_id(),
            "ComponentVerifyTicket": "json-ticket"
        });
        let payload = encryptor
            .encrypt_payload(&plaintext.to_string(), "fixture-nonce", 1700000000)
            .unwrap();
        let body = payload.serialize(CallbackFormat::Json).unwrap();
        let query = CallbackQuery {
            timestamp: Some(payload.timestamp.to_string()),
            nonce: Some(payload.nonce),
            msg_signature: Some(payload.signature),
            ..CallbackQuery::default()
        };
        assert_eq!(
            server.serve(&query, body.as_bytes()).unwrap().body,
            "success"
        );
        assert_eq!(app.tickets.get(app.app_id()).unwrap().as_deref(), expected);
        assert_eq!(
            calls.load(Ordering::Relaxed),
            usize::from(expected.is_some())
        );
    }
}

#[tokio::test]
async fn dispatches_all_special_authorization_events() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/authorization_events.json")).unwrap();
    let app = platform();
    let mut server = app.server();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let events = [
        ("authorized", EventKind::Authorized, Some("auth-code")),
        (
            "updateauthorized",
            EventKind::AuthorizeUpdated,
            Some("auth-code"),
        ),
        ("unauthorized", EventKind::Unauthorized, None),
    ];
    for (info_type, kind, _) in events {
        let calls = calls.clone();
        server.on_matching(
            move |message| message.get("InfoType") == Some(info_type),
            move |message| {
                assert_eq!(message.get("AuthorizerAppid"), Some("wx_authorizer"));
                calls.lock().unwrap().push(kind);
                Ok(CallbackReply::Continue)
            },
        );
    }
    server.on(|_| {
        Ok(CallbackReply::Response(
            crate::callback::CallbackResponse::ok("text/plain", "handled"),
        ))
    });

    for (info_type, kind, authorization_code) in events {
        let item = fixture
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["kind"] == info_type)
            .unwrap();
        let signature = item["signature"].as_str().unwrap();
        let query: CallbackQuery = serde_json::from_value(json!({
            "msg_signature": signature, "timestamp": "1700000000", "nonce": "fixture-nonce"
        }))
        .unwrap();
        let body = format!(
            "<xml><Encrypt><![CDATA[{}]]></Encrypt></xml>",
            item["ciphertext"].as_str().unwrap()
        );
        let event = app.handle_callback(&query, body.as_bytes()).unwrap();
        assert_eq!(event.kind(), kind);
        assert_eq!(event.authorizer_app_id(), Some("wx_authorizer"));
        assert_eq!(event.authorization_code(), authorization_code);

        let request = http::Request::post(format!(
            "/wechat/component?msg_signature={signature}&timestamp=1700000000&nonce=fixture-nonce"
        ))
        .header(http::header::CONTENT_TYPE, "application/xml")
        .body(Full::new(Bytes::from(body)))
        .unwrap();
        let response = server.serve_http(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "handled"
        );
        assert_eq!(std::mem::take(&mut *calls.lock().unwrap()), [kind]);
        assert_eq!(app.verify_ticket().unwrap_err(), ApiError::MissingTicket);
    }
}

#[tokio::test]
async fn url_challenge_requires_a_valid_plain_signature() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    let app = platform();
    let mut query: CallbackQuery = serde_json::from_value(json!({
        "signature":"e71021073b5dba74ebe8641c0eb73c24b25d9270",
        "timestamp":"1700000000", "nonce":"fixture-nonce", "echostr":"challenge"
    }))
    .unwrap();
    assert_eq!(app.verify_callback_url(&query).unwrap(), "challenge");
    query.signature = Some("invalid".to_owned());
    assert!(app.verify_callback_url(&query).is_err());

    let response = app
        .server()
        .serve_http(
            http::Request::get(concat!(
                "/wechat/component?signature=e71021073b5dba74ebe8641c0eb73c24b25d9270",
                "&timestamp=1700000000&nonce=fixture-nonce&echostr=challenge%2B%2F%3D",
            ))
            .body(Full::new(Bytes::new()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "challenge+/="
    );
    assert_eq!(app.verify_ticket().unwrap_err(), ApiError::MissingTicket);
}

#[tokio::test]
async fn uses_ticket_to_get_component_token_then_exchanges_authorization() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"component_access_token":"component-123","expires_in":7200}));
    let auth_response = json!({"authorization_info":{
        "authorizer_appid":"wx_authorizer", "authorizer_access_token":"authorizer-123",
        "authorizer_refresh_token":"refresh-123", "expires_in":7200,
        "func_info":[{"funcscope_category":{"id":1}}], "extra":"private-inner-field"
    }, "extra":"private-outer-field"});
    transport.reply(auth_response.clone());
    let app = platform().with_transport(transport.clone());
    assert_eq!(
        app.component_access_token().token().await.unwrap_err(),
        ApiError::MissingTicket
    );
    let (query, body) = ticket_callback();
    app.handle_callback(&query, &body).unwrap();
    let authorization = app.authorization("auth-code").await.unwrap();
    assert_eq!(authorization.app_id(), "wx_authorizer");
    assert_eq!(
        authorization.access_token().expose_secret(),
        "authorizer-123"
    );
    assert_eq!(authorization.refresh_token(), "refresh-123");
    assert_eq!(authorization.func_info().len(), 1);
    assert_eq!(authorization.value(), &auth_response);
    assert!(!format!("{authorization:?}").contains("refresh-123"));
    assert!(!format!("{authorization:?}").contains("private-"));
    let requests = transport.sent();
    assert_eq!(requests.len(), 2);
    assert_request(
        &requests[0],
        "/cgi-bin/component/api_component_token",
        Some(json!({
            "component_appid":"wx_component_fixture", "component_appsecret":"component-secret", "component_verify_ticket":"ticket-fixture-123"
        })),
        None,
    );
    assert_eq!(requests[0].url.query(), None);
    assert_request(
        &requests[1],
        "/cgi-bin/component/api_query_auth",
        Some(json!({
            "component_appid":"wx_component_fixture", "authorization_code":"auth-code"
        })),
        Some(("component_access_token", "component-123")),
    );
}

#[tokio::test]
async fn rejected_component_token_replays_once_with_a_fresh_token() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"component_access_token":"component-old","expires_in":7200}));
    transport.reply(json!({"errcode":40014,"errmsg":"invalid component token"}));
    transport.reply(json!({"component_access_token":"component-new","expires_in":7200}));
    transport.reply(json!({"pre_auth_code":"pre-1","expires_in":600}));
    let tickets = Arc::new(MemoryTicketStore::default());
    tickets
        .set("wx_component_fixture", "ticket", TICKET_LIFETIME)
        .unwrap();
    let app = platform()
        .with_ticket_store(tickets)
        .with_transport(transport.clone());
    assert_eq!(app.pre_authorization_code().await.unwrap().code(), "pre-1");
    let requests = transport.sent();
    assert_eq!(requests.len(), 4);
    assert_request(
        &requests[0],
        "/cgi-bin/component/api_component_token",
        None,
        None,
    );
    assert_request(
        &requests[1],
        "/cgi-bin/component/api_create_preauthcode",
        None,
        Some(("component_access_token", "component-old")),
    );
    assert_request(
        &requests[2],
        "/cgi-bin/component/api_component_token",
        None,
        None,
    );
    assert_request(
        &requests[3],
        "/cgi-bin/component/api_create_preauthcode",
        None,
        Some(("component_access_token", "component-new")),
    );
}

#[tokio::test]
async fn forced_component_refresh_uses_latest_ticket_for_existing_clients() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"component_access_token":"component-old","expires_in":7200}));
    transport.reply(json!({"component_access_token":"component-new","expires_in":7200}));
    transport.reply(json!({}));
    let tickets = Arc::new(MemoryTicketStore::default());
    let app = platform()
        .with_ticket_store(tickets.clone())
        .with_transport(transport.clone());
    let client = app.client().unwrap();
    assert_eq!(
        app.refresh_component_access_token().await.unwrap_err(),
        ApiError::MissingTicket
    );
    tickets
        .set(app.app_id(), "first-ticket", TICKET_LIFETIME)
        .unwrap();
    assert_eq!(
        app.component_access_token()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "component-old"
    );
    tickets
        .set(app.app_id(), "next-ticket", TICKET_LIFETIME)
        .unwrap();
    assert_eq!(
        app.refresh_component_access_token()
            .await
            .unwrap()
            .expose_secret(),
        "component-new"
    );
    client.get::<Value>("/example", &[]).await.unwrap();

    let requests = transport.sent();
    assert_eq!(requests.len(), 3);
    for (request, ticket) in requests[..2].iter().zip(["first-ticket", "next-ticket"]) {
        assert_request(
            request,
            "/cgi-bin/component/api_component_token",
            Some(json!({
                "component_appid": app.app_id(), "component_appsecret": "component-secret", "component_verify_ticket": ticket,
            })),
            None,
        );
    }
    assert_request(
        &requests[2],
        "/example",
        None,
        Some(("component_access_token", "component-new")),
    );
}

#[tokio::test]
async fn refreshes_rotated_authorizer_credentials_and_reuses_cached_provider() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"authorizer_access_token":"access-1", "authorizer_refresh_token":"refresh-2", "expires_in":7200}));
    transport.reply(json!({"authorizer_access_token":"access-2", "authorizer_refresh_token":"refresh-3", "expires_in":7200}));
    let store = Arc::new(MemoryAuthorizerStore::default());
    let app = platform()
        .with_transport(transport.clone())
        .with_authorizer_store(store.clone())
        .with_component_provider(Arc::new(FixedToken::new("component-123").unwrap()));
    let provider = app
        .authorizer_provider("wx_authorizer", "refresh-1")
        .unwrap();
    let again = app
        .authorizer_provider("wx_authorizer", "refresh-1")
        .unwrap();
    assert!(Arc::ptr_eq(&provider, &again));
    assert_eq!(provider.token().await.unwrap().expose_secret(), "access-1");
    assert_eq!(
        store
            .get(app.app_id(), "wx_authorizer")
            .unwrap()
            .unwrap()
            .expose_refresh_token(),
        "refresh-2"
    );
    assert_eq!(provider.token().await.unwrap().expose_secret(), "access-1");
    assert_eq!(
        provider
            .refresh_after_rejection("access-1")
            .await
            .unwrap()
            .unwrap()
            .expose_secret(),
        "access-2"
    );
    assert_eq!(
        store
            .get(app.app_id(), "wx_authorizer")
            .unwrap()
            .unwrap()
            .expose_refresh_token(),
        "refresh-3"
    );
    assert_eq!(
        provider
            .refresh_after_rejection("access-1")
            .await
            .unwrap()
            .unwrap()
            .expose_secret(),
        "access-2"
    );
    let requests = transport.sent();
    assert_eq!(requests.len(), 2);
    assert_request(
        &requests[0],
        "/cgi-bin/component/api_authorizer_token",
        Some(json!({
            "component_appid":"wx_component_fixture", "authorizer_appid":"wx_authorizer", "authorizer_refresh_token":"refresh-1"
        })),
        Some(("component_access_token", "component-123")),
    );
    assert_request(
        &requests[1],
        "/cgi-bin/component/api_authorizer_token",
        Some(json!({
            "component_appid":"wx_component_fixture", "authorizer_appid":"wx_authorizer", "authorizer_refresh_token":"refresh-2"
        })),
        Some(("component_access_token", "component-123")),
    );
    assert!(!format!("{provider:?} {store:?}").contains("refresh-3"));
}

#[tokio::test]
async fn explicit_authorizer_refresh_returns_the_full_response_after_caching() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"authorizer_access_token":"access-1","expires_in":7200}));
    let raw = json!({
        "authorizer_access_token":"access-2",
        "authorizer_refresh_token":"new-refresh",
        "expires_in":3600,
        "extra":{"issued_by":"fixture"}
    });
    transport.reply(raw.clone());
    transport.reply(json!({"authorizer_access_token":"invalid-access","authorizer_refresh_token":"  ","expires_in":7200}));
    let store = Arc::new(MemoryAuthorizerStore::default());
    let app = platform()
        .with_transport(transport.clone())
        .with_authorizer_store(store.clone())
        .with_component_provider(Arc::new(FixedToken::new("component-123").unwrap()));
    let authorizer = "wx_authorizer";
    let provider = app
        .refresh_authorizer_token(authorizer, "old-refresh")
        .await
        .unwrap();
    assert_eq!(provider.token().await.unwrap().expose_secret(), "access-1");

    let response = app
        .refresh_authorizer_token_with_response(authorizer, "stale-seed")
        .await
        .unwrap();
    assert_eq!(response.json::<Value>().unwrap(), raw);
    assert!(!format!("{response:?}").contains("access-2"));
    assert!(!format!("{response:?}").contains("new-refresh"));
    assert_eq!(
        app.refresh_authorizer_token_with_response(authorizer, "stale-seed")
            .await
            .unwrap_err(),
        ApiError::InvalidResponse
    );

    let cached = provider.token().await.unwrap();
    assert_eq!(cached.expose_secret(), "access-2");
    assert_eq!(cached.expires_in(), Duration::from_secs(3600));
    assert_eq!(
        store
            .get(app.app_id(), authorizer)
            .unwrap()
            .unwrap()
            .expose_refresh_token(),
        "new-refresh"
    );
    let requests = transport.sent();
    assert_eq!(requests.len(), 3);
    for (request, expected) in requests
        .iter()
        .zip(["old-refresh", "old-refresh", "new-refresh"])
    {
        assert_request(
            request,
            "/cgi-bin/component/api_authorizer_token",
            Some(json!({
                "component_appid": app.app_id(), "authorizer_appid": authorizer, "authorizer_refresh_token": expected,
            })),
            Some(("component_access_token", "component-123")),
        );
    }
}

#[tokio::test]
async fn new_authorization_replaces_stale_refresh_credential() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"authorizer_access_token":"old-access","expires_in":7200}));
    transport.reply(json!({"authorizer_access_token":"new-access","expires_in":7200}));
    let app = platform()
        .with_transport(transport.clone())
        .with_component_provider(Arc::new(FixedToken::new("component-123").unwrap()));
    let old = app
        .authorizer_provider("wx_authorizer", "old-refresh")
        .unwrap();
    old.token().await.unwrap();
    app.replace_authorizer_refresh_token("wx_authorizer", "new-refresh")
        .unwrap();
    let new = app
        .authorizer_provider("wx_authorizer", "old-refresh")
        .unwrap();
    assert!(!Arc::ptr_eq(&old, &new));
    assert_eq!(
        old.token().await.unwrap_err(),
        ApiError::AuthorizationChanged
    );
    assert_eq!(new.token().await.unwrap().expose_secret(), "new-access");
    let sent = transport.sent();
    assert_request(
        &sent[1],
        "/cgi-bin/component/api_authorizer_token",
        Some(json!({
            "component_appid":"wx_component_fixture", "authorizer_appid":"wx_authorizer", "authorizer_refresh_token":"new-refresh"
        })),
        Some(("component_access_token", "component-123")),
    );
}

#[tokio::test]
async fn in_flight_rotation_cannot_overwrite_reauthorization_in_a_shared_store() {
    use tokio::sync::Notify;

    #[derive(Default)]
    struct DelayedRefresh {
        received: Notify,
        release: Notify,
    }

    #[async_trait]
    impl Transport for DelayedRefresh {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
            assert_eq!(
                serde_json::from_slice::<Value>(&request.body).unwrap()["authorizer_refresh_token"],
                "previous-refresh"
            );
            self.received.notify_one();
            self.release.notified().await;
            Ok(HttpResponse::new(
                StatusCode::OK,
                r#"{"authorizer_access_token":"old-access","authorizer_refresh_token":"stale-rotation","expires_in":7200}"#,
            ))
        }
    }

    let transport = Arc::new(DelayedRefresh::default());
    let store = Arc::new(MemoryAuthorizerStore::default());
    let app = platform()
        .with_authorizer_store(store.clone())
        .with_transport(transport.clone())
        .with_component_provider(Arc::new(FixedToken::new("component-token").unwrap()));
    let second = platform().with_authorizer_store(store.clone());
    let other = OpenPlatform::new(
        "wx_other_component",
        "secret",
        "fixture-token",
        "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
    )
    .unwrap()
    .with_authorizer_store(store.clone());
    let authorizer = "wx_authorizer";
    other
        .authorizer_provider(authorizer, "other-refresh")
        .unwrap();
    let provider = app
        .authorizer_provider(authorizer, "previous-refresh")
        .unwrap();
    let (result, ()) = tokio::join!(provider.token(), async {
        transport.received.notified().await;
        // A new authorization may return the same refresh token. Its revision still changes.
        second
            .replace_authorizer_refresh_token(authorizer, "previous-refresh")
            .unwrap();
        transport.release.notify_one();
    });
    assert_eq!(result.unwrap_err(), ApiError::AuthorizationChanged);
    let credential = store.get(app.app_id(), authorizer).unwrap().unwrap();
    assert_eq!(credential.revision(), 2);
    assert_eq!(credential.expose_refresh_token(), "previous-refresh");
    assert_eq!(
        store
            .get(other.app_id(), authorizer)
            .unwrap()
            .unwrap()
            .expose_refresh_token(),
        "other-refresh"
    );
}

#[tokio::test]
async fn delegated_mini_app_login_and_callbacks_use_the_component_identity() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"openid":"open-mini","session_key":"3rdOoqmNsBc9kh4k1ZmbgA=="}));
    let app = platform()
        .with_transport(transport.clone())
        .with_component_provider(Arc::new(FixedToken::new("component-login-token").unwrap()));
    let mini = app
        .mini_app_with_access_token("wx_authorized_mini", "authorizer-api-token")
        .unwrap();
    let session = mini.code_to_session("once").await.unwrap();
    assert_eq!(session.open_id(), "open-mini");
    assert_eq!(
        mini.access_token().await.unwrap().expose_secret(),
        "authorizer-api-token"
    );
    let sent = transport.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, reqwest::Method::GET);
    assert_eq!(sent[0].url.path(), "/sns/component/jscode2session");
    let query: HashMap<_, _> = sent[0].url.query_pairs().collect();
    assert_eq!(query.len(), 5);
    for (key, value) in [
        ("appid", "wx_authorized_mini"),
        ("component_appid", app.app_id()),
        ("component_access_token", "component-login-token"),
        ("js_code", "once"),
        ("grant_type", "authorization_code"),
    ] {
        assert_eq!(query.get(key).map(|v| v.as_ref()), Some(value));
    }
    let (query, body) = ticket_callback();
    let oa = app
        .official_account_with_access_token("wx_authorized_oa", "oa-token")
        .unwrap();
    for server in [mini.server().unwrap(), oa.server().unwrap()] {
        assert!(server.decode(&query, &body).unwrap().is_encrypted());
    }
}

#[tokio::test]
async fn create_pre_authorization_url_fetches_code_with_component_token_and_preserves_redirect() {
    let transport = Arc::new(MockTransport::default());
    let code = "pre-auth+fixture/42=&";
    transport.reply(json!({"component_access_token":"component-123", "expires_in":7200}));
    transport.reply(json!({"pre_auth_code":code, "expires_in":600}));
    let app = platform().with_transport(transport.clone());
    let (query, body) = ticket_callback();
    app.handle_callback(&query, &body).unwrap();

    let redirect = "https://example.test/authorized?next=%2Fdashboard%3Ftab%3Dapps&label=微信+授权";
    let link = app
        .create_pre_authorization_url(
            redirect,
            &PreAuthorizationOptions {
                auth_type: Some(2),
                category_id_list: Some("1,2".to_owned()),
            },
        )
        .await
        .unwrap();

    let requests = transport.sent();
    assert_eq!(requests.len(), 2);
    assert_request(
        &requests[0],
        "/cgi-bin/component/api_component_token",
        Some(json!({
            "component_appid": app.app_id(),
            "component_appsecret": "component-secret",
            "component_verify_ticket": "ticket-fixture-123",
        })),
        None,
    );
    assert_request(
        &requests[1],
        "/cgi-bin/component/api_create_preauthcode",
        Some(json!({"component_appid": app.app_id()})),
        Some(("component_access_token", "component-123")),
    );
    assert_eq!(requests[1].url.query_pairs().count(), 1);

    let url = reqwest::Url::parse(&link).unwrap();
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("mp.weixin.qq.com"));
    assert_eq!(url.path(), "/cgi-bin/componentloginpage");
    assert!(url.fragment().is_none());
    assert_eq!(url.query_pairs().count(), 5);
    let params: HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(params["component_appid"], app.app_id());
    assert_eq!(params["pre_auth_code"], code);
    assert_eq!(params["redirect_uri"], redirect);
    assert_eq!(params["auth_type"], "2");
    assert_eq!(params["category_id_list"], "1,2");
}

#[tokio::test]
async fn preauthorization_and_oauth_use_distinct_urls_and_token_sources() {
    let transport = Arc::new(MockTransport::default());
    let pre_response = json!({"pre_auth_code":"pre-1", "expires_in":600, "extra":"private-field"});
    transport.reply(pre_response.clone());
    transport.reply(
        json!({"access_token":"web-token", "refresh_token":"web-refresh", "expires_in":7200,
        "openid":"open-1", "scope":"snsapi_login"}),
    );
    transport.reply(
        json!({"openid":"open-1", "nickname":"Someone", "headimgurl":"https://example.test/a", "sex":1}),
    );
    transport.reply(
        json!({"access_token":"oa-web-token", "refresh_token":"oa-web-refresh", "expires_in":7200,
        "openid":"oa-open-1", "scope":"snsapi_base"}),
    );
    transport.reply(
        json!({"access_token":"web-token-2", "refresh_token":"web-refresh-2",
        "expires_in":7200, "openid":"open-1", "scope":"snsapi_login"}),
    );
    transport.reply(
        json!({"access_token":"oa-web-token-2", "refresh_token":"oa-web-refresh-2",
        "expires_in":7200, "openid":"oa-open-1", "scope":"snsapi_base"}),
    );
    let app = platform()
        .with_component_provider(Arc::new(FixedToken::new("component-123").unwrap()))
        .with_transport(transport.clone());
    let pre = app.pre_authorization_code().await.unwrap();
    assert_eq!(pre.expires_in().as_secs(), 600);
    assert_eq!(pre.value(), &pre_response);
    assert!(!format!("{pre:?}").contains("pre-1"));
    assert!(!format!("{pre:?}").contains("private-field"));
    let link = app
        .pre_authorization_url_with_query(
            "https://example.test/authorized?x=1&y=2",
            pre.code(),
            &PreAuthorizationOptions {
                auth_type: Some(2),
                category_id_list: Some("1,2".to_owned()),
            },
            &[("biz_appid", "wx_authorizer")],
        )
        .unwrap();
    let url = reqwest::Url::parse(&link).unwrap();
    assert_eq!(url.host_str(), Some("mp.weixin.qq.com"));
    assert!(url
        .query_pairs()
        .any(|(k, v)| k == "biz_appid" && v == "wx_authorizer"));
    assert_eq!(
        app.pre_authorization_url_with_query(
            "https://example.test/authorized",
            pre.code(),
            &PreAuthorizationOptions::default(),
            &[("redirect_uri", "https://unexpected.test/")],
        ),
        Err(ApiError::InvalidRequest)
    );
    assert!(url
        .query_pairs()
        .any(|(k, v)| k == "redirect_uri" && v == "https://example.test/authorized?x=1&y=2"));
    let oauth = app.oauth().unwrap();
    let login_url = reqwest::Url::parse(
        &oauth
            .authorize_url("https://example.test/callback", Scope::Login, "csrf-123")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(login_url.path(), "/connect/qrconnect");
    assert_eq!(login_url.fragment(), Some("wechat_redirect"));
    let web_user = oauth.user_from_code("code").await.unwrap();
    let web_token = web_user.token();
    assert_eq!(web_token.access_token().expose_secret(), "web-token");
    assert_eq!(web_user.profile()["nickname"], "Someone");
    assert_eq!(web_user.profile()["sex"], 1);
    let oa = app
        .official_account_with_access_token("wx_authorizer", "unrelated-api-token")
        .unwrap();
    let delegated = oa.oauth().unwrap();
    let delegated_url = reqwest::Url::parse(
        &delegated
            .authorize_url("https://example.test/cb", Scope::Base, "csrf-321")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(delegated_url.path(), "/connect/oauth2/authorize");
    assert!(delegated_url
        .query_pairs()
        .any(|(k, v)| k == "component_appid" && v == "wx_component_fixture"));
    let user = delegated.user_from_code("oa-code").await.unwrap();
    assert_eq!(user.open_id(), "oa-open-1");
    assert_eq!(user.profile()["openid"], "oa-open-1");
    assert!(user.profile().get("nickname").is_none());
    assert_eq!(
        oauth
            .refresh_token(web_token.expose_refresh_token())
            .await
            .unwrap()
            .access_token()
            .expose_secret(),
        "web-token-2"
    );
    assert_eq!(
        delegated
            .refresh_token("oa-web-refresh")
            .await
            .unwrap()
            .access_token()
            .expose_secret(),
        "oa-web-token-2"
    );
    let requests = transport.sent();
    assert_eq!(requests.len(), 6);
    assert_request(
        &requests[0],
        "/cgi-bin/component/api_create_preauthcode",
        Some(json!({"component_appid":"wx_component_fixture"})),
        Some(("component_access_token", "component-123")),
    );
    assert_request(&requests[1], "/sns/oauth2/access_token", None, None);
    assert!(requests[1]
        .url
        .query_pairs()
        .any(|(k, v)| k == "secret" && v == "component-secret"));
    assert_request(
        &requests[2],
        "/sns/userinfo",
        None,
        Some(("access_token", "web-token")),
    );
    assert_request(
        &requests[3],
        "/sns/oauth2/component/access_token",
        None,
        Some(("component_access_token", "component-123")),
    );
    assert_request(
        &requests[4],
        "/sns/oauth2/refresh_token",
        None,
        Some(("refresh_token", "web-refresh")),
    );
    assert_request(
        &requests[5],
        "/sns/oauth2/component/refresh_token",
        None,
        Some(("component_access_token", "component-123")),
    );
}

#[tokio::test]
async fn rejects_wechat_errors_incomplete_tokens_and_wrong_oauth_user() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"errcode":61007,"errmsg":"private server details"}));
    transport.reply(json!({"pre_auth_code":"","expires_in":600}));
    transport.reply(
        json!({"access_token":"oauth", "refresh_token":"refresh", "expires_in":7200,
        "openid":"openid", "scope":"snsapi_login"}),
    );
    transport.reply(json!({"openid":"someone-else","nickname":"Not the user"}));
    let app = platform()
        .with_transport(transport.clone())
        .with_component_provider(Arc::new(FixedToken::new("component-token").unwrap()));
    let error = app.pre_authorization_code().await.unwrap_err();
    assert_eq!(error, ApiError::WeChat(61007));
    assert!(!format!("{error:?}").contains("private server details"));
    assert_eq!(
        app.pre_authorization_code().await.unwrap_err(),
        ApiError::InvalidResponse
    );
    assert_eq!(
        app.oauth()
            .unwrap()
            .user_from_code("code")
            .await
            .unwrap_err(),
        ApiError::InvalidResponse
    );
    assert_eq!(transport.sent().len(), 4);
}

#[tokio::test]
async fn generic_component_client_preserves_endpoint_access() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"authorizer_info":{"nick_name":"fixture"}}));
    let app = platform()
        .with_transport(transport.clone())
        .with_component_provider(Arc::new(FixedToken::new("component-123").unwrap()));
    let response: Value = app
        .client()
        .unwrap()
        .post(
            "cgi-bin/component/api_get_authorizer_info",
            &json!({
                "component_appid": "wx_component_fixture", "authorizer_appid": "wx_authorizer"
            }),
        )
        .await
        .unwrap();
    assert_eq!(response["authorizer_info"]["nick_name"], "fixture");
    let sent = transport.sent();
    assert_request(
        &sent[0],
        "/cgi-bin/component/api_get_authorizer_info",
        Some(json!({
            "component_appid": "wx_component_fixture", "authorizer_appid": "wx_authorizer"
        })),
        Some(("component_access_token", "component-123")),
    );
}

#[test]
fn rejects_invalid_redirects_and_redacts_secrets() {
    let app = platform();
    assert!(app
        .pre_authorization_url(
            "javascript:alert(1)",
            "pre",
            &PreAuthorizationOptions::default()
        )
        .is_err());
    assert!(app
        .oauth()
        .unwrap()
        .authorize_url("https://example.test/cb", Scope::Login, "")
        .is_err());
    assert!(app
        .authorizer_oauth("oa")
        .unwrap()
        .authorize_url("https://example.test/cb", Scope::Login, "state")
        .is_err());
    assert!(!format!("{app:?} {:?}", app.oauth()).contains("component-secret"));
}

#[test]
fn constructs_both_delegated_apps_without_a_direct_app_secret() {
    let app = platform();
    app.official_account_with_access_token("wx_oa", "oa-token")
        .unwrap();
    app.mini_app_with_access_token("wx_mini", "mini-token")
        .unwrap();
    app.official_account_with_refresh_token("wx_oa", "oa-refresh")
        .unwrap();
    app.mini_app_with_refresh_token("wx_mini", "mini-refresh")
        .unwrap();
    assert!(app
        .official_account_with_access_token("wx_oa", " ")
        .is_err());
    assert!(app.mini_app_with_refresh_token("", "refresh").is_err());
}

#[derive(Default)]
struct ExternalAuthorizer {
    reads: AtomicUsize,
}

#[async_trait]
impl TokenProvider for ExternalAuthorizer {
    async fn token(&self) -> Result<Token, ApiError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        Token::new(
            "external-authorizer-token".into(),
            Duration::from_secs(7200),
        )
    }
}

#[tokio::test]
async fn direct_official_account_factory_keeps_authorizer_and_oauth_tokens_separate() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"total":1,"data":{"openid":["open-1"]}}));
    transport.reply(json!({
        "access_token":"oauth-user-token", "refresh_token":"oauth-refresh", "expires_in":7200,
        "openid":"open-1", "scope":"snsapi_base"
    }));
    let platform = platform()
        .with_transport(transport.clone())
        .with_component_provider(Arc::new(FixedToken::new("component-token").unwrap()));
    let provider = Arc::new(ExternalAuthorizer::default());
    let account = platform
        .official_account("wx_external_oa", provider.clone())
        .unwrap();
    assert_eq!(provider.reads.load(Ordering::Relaxed), 0);

    let users: Value = account
        .client()
        .get("/cgi-bin/user/get", &[])
        .await
        .unwrap();
    assert_eq!(users["total"], 1);
    assert_eq!(provider.reads.load(Ordering::Relaxed), 1);

    let oauth = account.oauth().unwrap();
    let token = oauth.exchange_code("oauth-code").await.unwrap();
    assert_eq!(token.access_token().expose_secret(), "oauth-user-token");
    assert_eq!(provider.reads.load(Ordering::Relaxed), 1);

    let requests = transport.sent();
    assert_eq!(requests.len(), 2);
    let business = &requests[0];
    assert_request(
        business,
        "/cgi-bin/user/get",
        None,
        Some(("access_token", "external-authorizer-token")),
    );
    assert_eq!(business.method, reqwest::Method::GET);
    assert_eq!(business.url.query_pairs().count(), 1);

    let exchange = &requests[1];
    assert_request(
        exchange,
        "/sns/oauth2/component/access_token",
        None,
        Some(("component_access_token", "component-token")),
    );
    assert_eq!(exchange.method, reqwest::Method::GET);
    assert_eq!(exchange.url.query_pairs().count(), 5);
    let query: HashMap<_, _> = exchange.url.query_pairs().collect();
    assert_eq!(query["appid"], "wx_external_oa");
    assert_eq!(query["component_appid"], platform.app_id());
    assert_eq!(query["code"], "oauth-code");
    assert_eq!(query["grant_type"], "authorization_code");
}

#[tokio::test]
async fn direct_mini_app_factory_keeps_authorizer_and_login_tokens_separate() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"openid":"open-mini","session_key":"3rdOoqmNsBc9kh4k1ZmbgA=="}));
    transport.reply(json!({"phone_info":{"phoneNumber":"123456"}}));
    let app = platform()
        .with_transport(transport.clone())
        .with_component_provider(Arc::new(FixedToken::new("component-login-token").unwrap()));
    let provider = Arc::new(ExternalAuthorizer::default());
    let mini = app.mini_app("wx_external_mini", provider.clone()).unwrap();

    let session = mini.code_to_session("login-code").await.unwrap();
    assert_eq!(session.open_id(), "open-mini");
    assert_eq!(provider.reads.load(Ordering::Relaxed), 0);

    let phone = mini.get_phone_number("phone-code").await.unwrap();
    assert_eq!(phone["phone_info"]["phoneNumber"], "123456");
    assert_eq!(provider.reads.load(Ordering::Relaxed), 1);

    let requests = transport.sent();
    assert_eq!(requests.len(), 2);
    let login = &requests[0];
    assert_request(
        login,
        "/sns/component/jscode2session",
        None,
        Some(("component_access_token", "component-login-token")),
    );
    assert_eq!(login.method, reqwest::Method::GET);
    assert_eq!(login.url.query_pairs().count(), 5);
    let query: HashMap<_, _> = login.url.query_pairs().collect();
    assert_eq!(query["appid"], "wx_external_mini");
    assert_eq!(query["component_appid"], app.app_id());
    assert_eq!(query["js_code"], "login-code");
    assert_eq!(query["grant_type"], "authorization_code");

    let business = &requests[1];
    assert_request(
        business,
        "/wxa/business/getuserphonenumber",
        Some(json!({"code":"phone-code"})),
        Some(("access_token", "external-authorizer-token")),
    );
    assert_eq!(business.url.query_pairs().count(), 1);
}

#[tokio::test]
async fn delegated_oa_and_mini_app_share_the_authorizer_token() {
    let transport = Arc::new(MockTransport::default());
    transport.reply(json!({"authorizer_access_token":"delegated-token","expires_in":7200}));
    transport.reply(json!({"total":1,"data":{"openid":["open-1"]}}));
    transport.reply(json!({"phone_info":{"phoneNumber":"123456"}}));
    let app = platform()
        .with_transport(transport.clone())
        .with_component_provider(Arc::new(FixedToken::new("component-123").unwrap()));
    let oa = app
        .official_account_with_refresh_token("wx_authorizer", "refresh-token")
        .unwrap();
    let mini = app
        .mini_app_with_refresh_token("wx_authorizer", "refresh-token")
        .unwrap();
    let users: Value = oa
        .client()
        .get("cgi-bin/user/get", &[("next_openid", "")])
        .await
        .unwrap();
    assert_eq!(users["total"], 1);
    let phone: Value = mini
        .client()
        .post(
            "wxa/business/getuserphonenumber",
            &json!({"code":"phone-code"}),
        )
        .await
        .unwrap();
    assert_eq!(phone["phone_info"]["phoneNumber"], "123456");
    let requests = transport.sent();
    assert_eq!(requests.len(), 3);
    assert_request(
        &requests[0],
        "/cgi-bin/component/api_authorizer_token",
        None,
        Some(("component_access_token", "component-123")),
    );
    assert_request(
        &requests[1],
        "/cgi-bin/user/get",
        None,
        Some(("access_token", "delegated-token")),
    );
    assert_request(
        &requests[2],
        "/wxa/business/getuserphonenumber",
        Some(json!({"code":"phone-code"})),
        Some(("access_token", "delegated-token")),
    );
}
