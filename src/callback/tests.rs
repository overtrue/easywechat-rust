use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const TOKEN: &str = "fixture-token";
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const TIME: &str = "1700000000";
const NONCE: &str = "fixture-nonce";
const PLAIN_SIGNATURE: &str = "e71021073b5dba74ebe8641c0eb73c24b25d9270";
const PLAIN_XML: &[u8] = b"<xml><ToUserName>account</ToUserName><FromUserName>sender</FromUserName><MsgType>text</MsgType><Content>hello</Content></xml>";

// Pinned PHP EncryptorTest/Work ServerTest and separate OpenSSL AES-256-CBC
// vectors with SHA-1 computed independently from the Rust implementation.
#[derive(Deserialize)]
struct Vector {
    ciphertext: String,
    signature: String,
    nonce: Option<String>,
    timestamp: Option<String>,
}

impl Vector {
    fn load(name: &str) -> Self {
        let mut fixtures: serde_json::Map<String, Value> =
            serde_json::from_str(include_str!("fixtures/vectors.json")).unwrap();
        serde_json::from_value(fixtures.remove(name).unwrap()).unwrap()
    }

    fn query(&self) -> CallbackQuery {
        CallbackQuery {
            msg_signature: Some(self.signature.clone()),
            nonce: self.nonce.clone().or_else(|| Some(NONCE.into())),
            timestamp: self.timestamp.clone().or_else(|| Some(TIME.into())),
            ..CallbackQuery::default()
        }
    }

    fn challenge(&self) -> CallbackQuery {
        CallbackQuery {
            echostr: Some(self.ciphertext.clone()),
            ..self.query()
        }
    }

    fn decrypt(&self, encryptor: &Encryptor) -> Result<String, CallbackError> {
        encryptor.decrypt(
            &self.ciphertext,
            &self.signature,
            self.nonce.as_deref().unwrap_or(NONCE),
            self.timestamp.as_deref().unwrap_or(TIME),
        )
    }

    fn xml(&self) -> String {
        format!(
            "<xml><Encrypt><![CDATA[{}]]></Encrypt></xml>",
            self.ciphertext
        )
    }
}

fn plain_query() -> CallbackQuery {
    serde_json::from_value(
        json!({ "signature": PLAIN_SIGNATURE, "timestamp": TIME, "nonce": NONCE }),
    )
    .unwrap()
}

fn config(receiver: &str) -> CallbackConfig {
    CallbackConfig::new(TOKEN, Some(KEY), receiver).unwrap()
}

#[tokio::test]
async fn http_adapter_routes_only_get_to_the_challenge_and_bounds_posts() {
    use bytes::Bytes;
    use http::{header::CONTENT_TYPE, Request, StatusCode};
    use http_body_util::{BodyExt, Full};

    let mut server = CallbackServer::new(
        CallbackConfig::new(TOKEN, None, "app-id").unwrap(),
        CallbackFormat::Xml,
    );
    server.on_message("text", |message| {
        Ok(CallbackReply::Text(message.get("Content").unwrap().into()))
    });
    let signed = format!("/wechat?signature={PLAIN_SIGNATURE}&timestamp={TIME}&nonce={NONCE}");
    let challenge = format!("{signed}&echostr=hello%2B%2F%3D");
    let http_request = |method, uri: &str, body| {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Full::new(body))
            .unwrap()
    };
    let response = server
        .serve_http_with(
            http_request(http::Method::GET, &challenge, Bytes::new()),
            |_| async { unreachable!() },
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "hello+/="
    );
    let response = server
        .serve_http(http_request(
            http::Method::POST,
            &signed,
            Bytes::from_static(PLAIN_XML),
        ))
        .await
        .unwrap();
    assert_eq!(response.headers()[CONTENT_TYPE], "application/xml");
    let reply = response.into_body().collect().await.unwrap().to_bytes();
    let (_, value) = wire::parse(&reply).unwrap();
    assert_eq!(value["Content"], "hello");
    for (method, uri) in [
        (http::Method::POST, challenge),
        (
            http::Method::GET,
            format!("{signed}&echostr=one&echostr=two"),
        ),
    ] {
        assert_eq!(
            server
                .serve_http(http_request(method, &uri, Bytes::new()))
                .await
                .unwrap_err(),
            crate::webhook::WebhookError::Protocol(CallbackError::InvalidQuery)
        );
    }
    assert_eq!(
        server
            .serve_http(http_request(
                http::Method::POST,
                &signed,
                Bytes::from(vec![0; crate::webhook::MAX_BODY_BYTES + 1])
            ))
            .await
            .unwrap_err(),
        crate::webhook::WebhookError::BodyTooLarge
    );
}

#[tokio::test]
async fn http_async_handler_runs_after_verification_and_controls_the_reply() {
    use bytes::Bytes;
    use http::{Request, StatusCode};
    use http_body_util::{BodyExt, Full};

    let vector = Vector::load("upstream_encryptor");
    let query = vector.query();
    let body = Bytes::from(vector.xml());
    let config = CallbackConfig::new(
        "pamtest",
        Some("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"),
        "wxb11529c136998cb6",
    )
    .unwrap();
    let request = |signature| {
        let params = serde_urlencoded::to_string([
            ("msg_signature", signature),
            ("timestamp", query.timestamp.as_deref().unwrap()),
            ("nonce", query.nonce.as_deref().unwrap()),
        ])
        .unwrap();
        Request::post(format!("/wechat?{params}"))
            .body(Full::new(body.clone()))
            .unwrap()
    };
    let signature = query.msg_signature.as_deref().unwrap();
    let mut server = CallbackServer::new(config.clone(), CallbackFormat::Xml).encrypted_only();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    server.on(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
        Ok(CallbackReply::Continue)
    });

    let invalid = request("0000000000000000000000000000000000000000");
    assert_eq!(
        server
            .serve_http_with(invalid, |_| async { unreachable!() })
            .await
            .unwrap_err(),
        crate::webhook::WebhookError::Protocol(CallbackError::InvalidSignature)
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    let post = request(signature);
    let response = tokio::spawn(async move {
        server
            .serve_http_with(post, |message| async move {
                tokio::task::yield_now().await;
                assert_eq!(calls.load(Ordering::Relaxed), 1);
                assert!(message.is_encrypted());
                assert_eq!(message.get("Content"), Some("hello"));
                Ok(CallbackReply::Text("stored".into()))
            })
            .await
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let (_, envelope) = wire::parse(&body).unwrap();
    let plaintext = Encryptor::from_config(config.clone())
        .unwrap()
        .decrypt(
            envelope["Encrypt"].as_str().unwrap(),
            envelope["MsgSignature"].as_str().unwrap(),
            envelope["Nonce"].as_str().unwrap(),
            envelope["TimeStamp"].as_str().unwrap(),
        )
        .unwrap();
    let (_, reply) = wire::parse(plaintext.as_bytes()).unwrap();
    assert_eq!(reply["Content"], "stored");

    let mut server = CallbackServer::new(config, CallbackFormat::Xml).encrypted_only();
    assert_eq!(
        server
            .serve_http_with(request(signature), |_| async {
                Err(CallbackError::HandlerFailed)
            })
            .await
            .unwrap_err(),
        crate::webhook::WebhookError::Protocol(CallbackError::HandlerFailed)
    );
    server.on(|_| Ok(CallbackReply::Acknowledge));
    let response = server
        .serve_http_with(request(signature), |_| async { unreachable!() })
        .await
        .unwrap();
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "success"
    );
}

#[test]
fn plain_mode_requires_signature_and_returns_echo_verbatim() {
    let server = CallbackServer::new(
        CallbackConfig::new(TOKEN, None, "app-id").unwrap(),
        CallbackFormat::Xml,
    );
    assert_eq!(sorted_sha1(&[NONCE, TOKEN, TIME]), PLAIN_SIGNATURE);
    assert_eq!(
        server
            .decode(&CallbackQuery::default(), PLAIN_XML)
            .unwrap_err(),
        CallbackError::InvalidSignature
    );

    let query = CallbackQuery {
        echostr: Some("challenge +/=".into()),
        ..plain_query()
    };
    let reply = server.serve(&query, b"").unwrap();
    assert_eq!(reply.status, 200);
    assert_eq!(reply.content_type, "text/plain; charset=utf-8");
    assert_eq!(reply.body, "challenge +/=");
    let bad = CallbackQuery {
        nonce: Some("other".into()),
        ..query.clone()
    };
    assert_eq!(
        server.verify_url(&bad),
        Err(CallbackError::InvalidSignature)
    );
    let bad = CallbackQuery {
        timestamp: Some("".into()),
        ..query
    };
    assert_eq!(server.verify_url(&bad), Err(CallbackError::InvalidQuery));
    assert_eq!(
        server
            .decode(&plain_query(), PLAIN_XML)
            .unwrap()
            .get("Content"),
        Some("hello")
    );
}

#[test]
fn compatible_mode_uses_only_signed_inner_fields_and_never_falls_back() {
    let vector = Vector::load("upstream_encryptor");
    let upstream_config = CallbackConfig::new(
        "pamtest",
        Some("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"),
        "wxb11529c136998cb6",
    )
    .unwrap();
    let server = CallbackServer::new(upstream_config, CallbackFormat::Xml);
    let query = CallbackQuery {
        signature: Some("ignored in compatible mode".into()),
        encrypt_type: Some("aes".into()),
        ..vector.query()
    };
    let body = format!("<xml><Content>outer text</Content><SuiteTicket>unsigned</SuiteTicket><Encrypt>{}</Encrypt></xml>", vector.ciphertext);
    let message = server.decode(&query, body.as_bytes()).unwrap();
    assert!(message.is_encrypted());
    assert_eq!(message.get("Content"), Some("hello"));
    assert_eq!(message.get("FromUserName"), Some("asdasdasdsadasd"));
    assert_eq!(message.get("SuiteTicket"), None);

    let tampered = body.replacen("rTNF", "sTNF", 1);
    assert_eq!(
        server.decode(&query, tampered.as_bytes()).unwrap_err(),
        CallbackError::InvalidSignature
    );
    let unsigned = CallbackQuery {
        msg_signature: None,
        ..query
    };
    assert_eq!(
        server.decode(&unsigned, body.as_bytes()).unwrap_err(),
        CallbackError::InvalidSignature
    );

    let server = CallbackServer::new(config("app-id"), CallbackFormat::Xml);
    let marked = CallbackQuery {
        encrypt_type: Some("aes".into()),
        ..plain_query()
    };
    assert_eq!(
        server.decode(&marked, PLAIN_XML).unwrap_err(),
        CallbackError::EncryptionRequired
    );
    let server = server.encrypted_only();
    assert_eq!(
        server.decode(&plain_query(), PLAIN_XML).unwrap_err(),
        CallbackError::EncryptionRequired
    );
    // OpenPlatform and secure OA/MiniApp still challenge with the plaintext signature.
    assert_eq!(
        server
            .verify_url(&CallbackQuery {
                echostr: Some("echo".into()),
                ..plain_query()
            })
            .unwrap(),
        "echo"
    );
}

#[test]
fn work_challenge_and_post_use_signed_ciphertext_and_exact_corp_id() {
    let vector = Vector::load("upstream_work_challenge");
    let work = |receiver| {
        CallbackServer::work(
            CallbackConfig::new(
                "QDG6eK",
                Some("jWmYm7qr5nMoAUwZRjGtBxmz3KA1tkAj3ykkR6q2B2C"),
                receiver,
            )
            .unwrap(),
            CallbackFormat::Xml,
        )
    };
    let server = work("wx5823bf96d3bd56c7");
    let query = vector.challenge();
    assert_eq!(
        server.serve(&query, b"").unwrap().body,
        "1616140317555161061"
    );
    assert_eq!(
        work("unrelated-corp").verify_url(&query),
        Err(CallbackError::ReceiverMismatch)
    );
    let plain_only = CallbackQuery {
        signature: Some(sorted_sha1(&[
            "QDG6eK",
            query.timestamp.as_deref().unwrap(),
            query.nonce.as_deref().unwrap(),
        ])),
        msg_signature: None,
        ..query
    };
    assert_eq!(
        server.verify_url(&plain_only),
        Err(CallbackError::InvalidSignature)
    );
    let vector = Vector::load("upstream_work_message");
    let query = vector.query();
    let body = vector.xml();
    let message = server.decode(&query, body.as_bytes()).unwrap();
    assert_eq!(message.get("Content"), Some("hello"));
    assert_eq!(message.get("AgentID"), Some("218"));
    assert_eq!(
        server.serve(&query, body.as_bytes()).unwrap().body,
        "SUCCESS"
    );
}

#[test]
fn work_bot_json_requires_empty_receiver_and_encrypts_stream_replies() {
    let vector = Vector::load("bot");
    let query = vector.query();
    let body = json!({ "encrypt": vector.ciphertext }).to_string();
    let mut server = CallbackServer::work(config(""), CallbackFormat::Json);
    let corp_server = CallbackServer::work(config("corp-id"), CallbackFormat::Json);
    assert_eq!(
        corp_server.decode(&query, body.as_bytes()).unwrap_err(),
        CallbackError::ReceiverMismatch
    );
    assert_eq!(
        server.serve(&query, body.as_bytes()).unwrap().body,
        "SUCCESS"
    );

    server.on_event("enter_chat", |message| {
        assert_eq!(message.format(), CallbackFormat::Json);
        Ok(CallbackReply::Structured(
            json!({ "msgtype": "stream", "stream": {
                "id": "fixture-stream", "finish": false, "content": "你好"
            }}),
        ))
    });
    let reply = server.serve(&query, body.as_bytes()).unwrap();
    assert_eq!(reply.content_type, "application/json");
    let envelope: Value = serde_json::from_str(&reply.body).unwrap();
    let encryptor = Encryptor::new(TOKEN, KEY, "").unwrap();
    let plaintext = encryptor
        .decrypt(
            envelope["encrypt"].as_str().unwrap(),
            envelope["msgsignature"].as_str().unwrap(),
            envelope["nonce"].as_str().unwrap(),
            &envelope["timestamp"].as_u64().unwrap().to_string(),
        )
        .unwrap();
    let value: Value = serde_json::from_str(&plaintext).unwrap();
    assert_eq!(value["stream"]["finish"], false);
    assert_eq!(value["stream"]["content"], "你好");
}

#[test]
fn open_work_suite_post_and_provider_challenge_use_separate_credentials() {
    let provider_key = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA";
    let provider =
        CallbackConfig::new("provider-callback-token", Some(provider_key), "provider-id").unwrap();
    let mut server = CallbackServer::new(config("suite-id"), CallbackFormat::Xml)
        .encrypted_only()
        .with_challenge_config(provider)
        .unwrap();
    let challenge = Vector::load("provider_challenge");
    assert_eq!(
        server.verify_url(&challenge.challenge()).unwrap(),
        "123456789012"
    );
    assert_eq!(
        server
            .decode(&challenge.query(), challenge.xml().as_bytes())
            .unwrap_err(),
        CallbackError::InvalidSignature
    );
    let suite = Vector::load("suite");
    assert_eq!(
        server.verify_url(&suite.challenge()),
        Err(CallbackError::InvalidSignature)
    );

    let handler_calls = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&handler_calls);
    server.on_event("suite_ticket", move |message| {
        assert_eq!(message.get("SuiteId"), Some("suite-id"));
        assert_eq!(message.get("SuiteTicket"), Some("opaque-ticket"));
        calls.fetch_add(1, Ordering::Relaxed);
        Ok(CallbackReply::Continue)
    });
    let body = suite.xml();
    assert!(server.serve(&plain_query(), body.as_bytes()).is_err());
    assert_eq!(handler_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        server.serve(&suite.query(), body.as_bytes()).unwrap().body,
        "success"
    );
    assert_eq!(handler_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn signed_malformed_frames_fail_and_full_block_padding_is_valid() {
    let encryptor = Encryptor::new(TOKEN, KEY, "").unwrap();
    assert_eq!(
        Vector::load("full_block_padding")
            .decrypt(&encryptor)
            .unwrap(),
        "123456789012"
    );
    for name in [
        "corrupt_padding",
        "no_padding",
        "aes_padding_only",
        "corrupt_length",
        "invalid_utf8",
    ] {
        assert_eq!(
            Vector::load(name).decrypt(&encryptor),
            Err(CallbackError::InvalidCiphertext),
            "{name}"
        );
    }
    let invalid = "!";
    assert_eq!(
        encryptor.decrypt(invalid, PLAIN_SIGNATURE, NONCE, TIME),
        Err(CallbackError::InvalidSignature)
    );
    let encrypted_sig = sorted_sha1(&[TOKEN, NONCE, TIME, invalid]);
    assert_eq!(
        encryptor.decrypt(invalid, &encrypted_sig, NONCE, TIME),
        Err(CallbackError::InvalidCiphertext)
    );
}

#[test]
fn incoming_receiver_override_is_exact_and_does_not_change_reply_receiver() {
    let encryptor =
        Encryptor::from_config(config("reply-id").with_incoming_receiver("").unwrap()).unwrap();
    assert!(Vector::load("bot").decrypt(&encryptor).is_ok());
    let encrypted = encryptor
        .encrypt_payload("plaintext", NONCE, 1_700_000_000)
        .unwrap();
    let as_vector = Vector {
        ciphertext: encrypted.ciphertext,
        signature: encrypted.signature,
        nonce: None,
        timestamp: None,
    };
    assert_eq!(
        as_vector.decrypt(&encryptor),
        Err(CallbackError::ReceiverMismatch)
    );
    let reply_receiver = Encryptor::new(TOKEN, KEY, "reply-id").unwrap();
    assert_eq!(as_vector.decrypt(&reply_receiver).unwrap(), "plaintext");
}

#[test]
fn handler_order_and_xml_reply_support_repeated_elements_and_escaping() {
    let mut server = CallbackServer::new(
        CallbackConfig::new(TOKEN, None, "app-id").unwrap(),
        CallbackFormat::Xml,
    );
    let called = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&called);
    server.on_event("subscribe", |_| panic!("unrelated event handler ran"));
    server.on_message("text", move |_| {
        assert_eq!(counter.fetch_add(1, Ordering::Relaxed), 0);
        Ok(CallbackReply::Continue)
    });
    server.on_matching(|message| message.get("Content") == Some("hello"), |_| Ok(CallbackReply::Structured(json!({
        "MsgType": "news", "ArticleCount": 2, "Articles": {
            "item": [{"Title": "a<&]]>\r", "Description": ""}, {"Title": "你好", "Description": "0"}]
        }
    }))));
    server.on(|_| panic!("handler ran after reply"));
    let reply = server.serve(&plain_query(), PLAIN_XML).unwrap();
    assert_eq!(called.load(Ordering::Relaxed), 1);
    assert_eq!(reply.content_type, "application/xml");
    let (_, xml) = wire::parse(reply.body.as_bytes()).unwrap();
    assert_eq!(xml["ToUserName"], "sender");
    assert_eq!(xml["FromUserName"], "account");
    assert!(xml["CreateTime"].as_str().unwrap().parse::<u64>().is_ok());
    assert_eq!(xml["ArticleCount"], "2");
    assert_eq!(xml["Articles"]["item"][0]["Title"], "a<&]]>\r");
    assert_eq!(xml["Articles"]["item"][0]["Description"], "");
    assert_eq!(xml["Articles"]["item"][1]["Description"], "0");
}

#[test]
fn rebuilding_callback_chain_omits_the_selected_handler() {
    use std::sync::Mutex;

    let vector = Vector::load("upstream_encryptor");
    let config = CallbackConfig::new(
        "pamtest",
        Some("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"),
        "wxb11529c136998cb6",
    )
    .unwrap();
    let query = vector.query();
    let body = vector.xml();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let handlers = ["first", "optional", "last"].map(|name| {
        let calls = Arc::clone(&calls);
        let handler = move |message: &Message| {
            assert_eq!(message.get("Content"), Some("hello"));
            calls.lock().unwrap().push(name);
            Ok(CallbackReply::Continue)
        };
        (name, handler)
    });

    for (omitted, expected, expected_optional_index) in [
        (None, ["first", "optional", "last"].as_slice(), Some(1)),
        (Some("optional"), ["first", "last"].as_slice(), None),
    ] {
        let registry: Vec<_> = handlers
            .iter()
            .filter(|(name, _)| Some(*name) != omitted)
            .collect();
        let has_optional = registry.iter().any(|(name, _)| *name == "optional");
        assert_eq!(has_optional, omitted.is_none());
        let optional_index = registry.iter().position(|(name, _)| *name == "optional");
        assert_eq!(optional_index, expected_optional_index);

        let mut server = CallbackServer::new(config.clone(), CallbackFormat::Xml).encrypted_only();
        for (_, handler) in &registry {
            server.on(handler.clone());
        }

        let reply = server.serve(&query, body.as_bytes()).unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, "success");
        let registered_order: Vec<_> = registry.iter().map(|(name, _)| *name).collect();
        let dispatched_order = std::mem::take(&mut *calls.lock().unwrap());
        assert_eq!(registered_order, expected);
        assert_eq!(dispatched_order.contains(&"optional"), has_optional);
        assert_eq!(
            dispatched_order.iter().position(|name| *name == "optional"),
            optional_index
        );
        assert_eq!(dispatched_order, registered_order);
    }
}

#[test]
fn xml_replies_use_signed_xml_envelope_and_keep_plain_ack() {
    let config = config("app-id");
    let encryptor = Encryptor::from_config(config.clone()).unwrap();
    let mut server = CallbackServer::new(config, CallbackFormat::Xml);
    assert_eq!(
        server.serve(&plain_query(), PLAIN_XML).unwrap().body,
        "success"
    );
    server.on_message("text", |_| Ok(CallbackReply::Text("reply <&>".into())));
    let reply = server.serve(&plain_query(), PLAIN_XML).unwrap();
    let (_, outer) = wire::parse(reply.body.as_bytes()).unwrap();
    let plaintext = encryptor
        .decrypt(
            outer["Encrypt"].as_str().unwrap(),
            outer["MsgSignature"].as_str().unwrap(),
            outer["Nonce"].as_str().unwrap(),
            outer["TimeStamp"].as_str().unwrap(),
        )
        .unwrap();
    let (_, inner) = wire::parse(plaintext.as_bytes()).unwrap();
    assert_eq!(inner["Content"], "reply <&>");
    assert_eq!(inner["MsgType"], "text");
}

#[test]
fn parses_entities_cdata_and_json_types_but_rejects_ambiguous_envelopes() {
    let server = CallbackServer::new(config("app-id"), CallbackFormat::Xml);
    let body = b"\xef\xbb\xbf<?xml version='1.0' encoding='UTF-8'?><xml><Content> a &amp; <![CDATA[<x>]]>&#x21; </Content><Empty/><List><Item>a</Item><Item>b</Item></List></xml>";
    let message = server.decode(&plain_query(), body).unwrap();
    assert_eq!(message.get("Content"), Some(" a & <x>! "));
    assert_eq!(message.get("Empty"), Some(""));
    assert_eq!(message.value()["List"]["Item"], json!(["a", "b"]));
    let body =
        br#"{"MsgType":"event","Event":"order","Code":123,"Data":[false,null],"Optional":null}"#;
    let message = server.decode(&plain_query(), body).unwrap();
    assert_eq!(message.event(), Some("order"));
    assert_eq!(message.value().get("Code"), Some(&json!(123)));
    assert_eq!(message.value()["Data"], json!([false, null]));
    assert_eq!(message.value().get("Optional"), Some(&Value::Null));
    assert_eq!(message.value().get("Missing"), None);

    let original: Value = serde_json::from_slice(body).unwrap();
    let serialized = serde_json::to_string(message.value()).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&serialized).unwrap(),
        original
    );

    let mut attributes = message.value().as_object().unwrap().clone();
    attributes.extend([("Code".into(), json!(456))]);
    attributes.insert("Extra".into(), json!(true));
    attributes.remove("Optional");
    assert_eq!(
        Value::Object(attributes),
        json!({"MsgType":"event","Event":"order","Code":456,"Data":[false,null],"Extra":true})
    );
    assert_eq!(message.value(), &original);

    for body in [
        "<xml><Encrypt>a</Encrypt><Encrypt>b</Encrypt></xml>",
        "<xml><Encrypt>a</Encrypt><encrypt>b</encrypt></xml>",
        "<xml><Encrypt/></xml>",
        r#"{"encrypt":"a","encrypt":"b"}"#,
        r#"{"encrypt":"a","Encrypt":"b"}"#,
        r#"{"encrypt":null}"#,
    ] {
        assert_eq!(
            server.decode(&plain_query(), body.as_bytes()).unwrap_err(),
            CallbackError::InvalidMessage,
            "{body}"
        );
    }
}

#[test]
fn malformed_xml_is_rejected_without_exposing_payload() {
    for body in [
        "<!DOCTYPE xml><xml><X>a</X></xml>",
        "<!DOCTYPE xml [<!ENTITY x SYSTEM 'file:///secret'>]><xml><X>&x;</X></xml>",
        "<xml><X>&unknown;</X></xml>",
        "<xml><X>&#0;</X></xml>",
        "<xml><X></Y></xml>",
        "<xml><X/></xml><xml><Y/></xml>",
        "<xml><X>secret<Y/></X></xml>",
        "<xml><X/></xml>secret",
        "<xml><X/>",
        "<other><X/></other>",
        "<xml/>",
    ] {
        assert_eq!(
            wire::parse(body.as_bytes()),
            Err(CallbackError::InvalidMessage),
            "{body}"
        );
    }
    let deep = format!("<xml>{}{}</xml>", "<tag>".repeat(70), "</tag>".repeat(70));
    assert_eq!(
        wire::parse(deep.as_bytes()),
        Err(CallbackError::InvalidMessage)
    );
    assert_eq!(wire::parse(&[0xFF]), Err(CallbackError::InvalidMessage));
}

#[test]
fn invalid_configuration_and_reply_return_redacted_errors() {
    assert_eq!(
        CallbackConfig::new("", Some(KEY), "").unwrap_err(),
        CallbackError::InvalidConfiguration
    );
    assert!(CallbackConfig::new(TOKEN, Some("invalid private config"), "").is_err());
    let server = CallbackServer::new(config("private-id"), CallbackFormat::Xml);
    let message = server.decode(&plain_query(), PLAIN_XML).unwrap();
    for reply in [
        json!({"Content":"secret"}),
        json!({"MsgType":"text","X></xml>":"secret"}),
        json!({"MsgType":"text","Content":"\0secret"}),
    ] {
        assert_eq!(
            server.reply(&message, CallbackReply::Structured(reply)),
            Err(CallbackError::InvalidReply)
        );
    }
    assert!(!format!(
        "{server:?} {:?} {message:?} {:?}",
        plain_query(),
        CallbackReply::Text("secret".into())
    )
    .contains("secret"));
    let credentials = config("private-id");
    let encryptor = Encryptor::from_config(credentials.clone()).unwrap();
    for sensitive in ["private-id", KEY, TOKEN] {
        assert!(!format!("{credentials:?} {encryptor:?}").contains(sensitive));
    }
}
