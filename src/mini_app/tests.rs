use std::sync::Arc;

use aes::Aes128;
use base64::{engine::general_purpose::STANDARD, Engine};
use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use reqwest::Method;
use serde_json::{json, Value};

use super::{Config, DecryptError, Decryptor, MiniApp, TokenMode};
use crate::{
    kernel::{ApiError, FixedToken, RequestOptions},
    official_account::protocol_tests::{query, FixtureTransport},
};

const KEY: &str = "tiihtNczf5v6AKRyjwEUhQ==";
const IV: &str = "r7BXXKkLb8qrSNn05n0qiA==";
const APP_ID: &str = "wx4f4bc4dec97d474b";
// Published upstream PHP fixture, preserved as line-wrapped base64 offline.
const CIPHERTEXT: &str = include_str!("fixtures/session.b64");

fn encrypt(plaintext: &[u8]) -> String {
    let key = STANDARD.decode(KEY).unwrap();
    let iv = STANDARD.decode(IV).unwrap();
    let cipher = cbc::Encryptor::<Aes128>::new_from_slices(&key, &iv).unwrap();
    let mut buffer = vec![0_u8; plaintext.len() + 16];
    buffer[..plaintext.len()].copy_from_slice(plaintext);
    STANDARD.encode(
        cipher
            .encrypt_padded_mut::<Pkcs7>(&mut buffer, plaintext.len())
            .unwrap(),
    )
}

#[test]
fn decrypts_the_published_wechat_session_vector() {
    let value = Decryptor::decrypt_for_app(APP_ID, KEY, IV, CIPHERTEXT).unwrap();
    assert_eq!(value["openId"], "oGZUI0egBJY1zhBYw2KhdUfwVJJE");
    assert_eq!(value["nickName"], "Band");
    assert_eq!(
        value["watermark"],
        json!({"timestamp":1477314187,"appid":APP_ID})
    );
    let app = MiniApp::new(APP_ID, "secret").unwrap();
    assert_eq!(app.decrypt_session(KEY, IV, CIPHERTEXT).unwrap(), value);
    assert_eq!(
        MiniApp::new("other-app", "secret")
            .unwrap()
            .decrypt_session(KEY, IV, CIPHERTEXT)
            .unwrap_err(),
        DecryptError::WrongAppId
    );
}

#[test]
fn rejects_bad_base64_key_iv_ciphertext_padding_json_and_watermark() {
    for (key, iv, ciphertext) in [
        ("invalid", IV, CIPHERTEXT),
        (KEY, "short", CIPHERTEXT),
        (KEY, IV, "@@@@"),
        (KEY, IV, ""),
        (KEY, IV, "YWJjZA=="),
    ] {
        assert_eq!(
            Decryptor::decrypt(key, iv, ciphertext).unwrap_err(),
            DecryptError::InvalidPayload
        );
    }
    for plaintext in [b"not json".as_slice(), b"null", b"[]", b"{}"] {
        assert_eq!(
            Decryptor::decrypt(KEY, IV, &encrypt(plaintext)).unwrap_err(),
            DecryptError::InvalidPayload
        );
    }
    let no_watermark = encrypt(br#"{"phoneNumber":"123"}"#);
    assert_eq!(
        Decryptor::decrypt_for_app(APP_ID, KEY, IV, &no_watermark).unwrap_err(),
        DecryptError::WrongAppId
    );
    let bad_watermark = encrypt(br#"{"watermark":{"appid":"another-app"}}"#);
    assert_eq!(
        Decryptor::decrypt_for_app(APP_ID, KEY, IV, &bad_watermark).unwrap_err(),
        DecryptError::WrongAppId
    );
    let mut cipher = STANDARD.decode(encrypt(b"1234567890123456")).unwrap();
    // Corrupt the preceding CBC block so that the final padding byte is zero.
    cipher[15] ^= 16;
    assert_eq!(
        Decryptor::decrypt(KEY, IV, &STANDARD.encode(cipher)).unwrap_err(),
        DecryptError::InvalidPayload
    );
}

#[test]
fn low_level_decrypt_accepts_nonempty_arrays_but_app_decrypt_requires_a_watermark() {
    let ciphertext = encrypt(br#"[{"name":"fixture"}]"#);
    assert_eq!(
        Decryptor::decrypt(KEY, IV, &ciphertext).unwrap(),
        json!([{"name":"fixture"}])
    );
    let app = MiniApp::new(APP_ID, "secret").unwrap();
    assert_eq!(
        app.decrypt_session(KEY, IV, &ciphertext).unwrap_err(),
        DecryptError::WrongAppId
    );
}

#[test]
fn validates_raw_data_signature_and_rejects_tampering() {
    let raw = r#"{"nickName":"Band"}"#;
    let signature = crate::official_account::js_sdk::sha1_hex(format!("{raw}{KEY}").as_bytes());
    Decryptor::verify_signature(KEY, raw, &signature).unwrap();
    assert_eq!(
        Decryptor::verify_signature(KEY, "tampered", &signature).unwrap_err(),
        DecryptError::InvalidSignature
    );
    assert_eq!(
        Decryptor::verify_signature(KEY, raw, "").unwrap_err(),
        DecryptError::InvalidSignature
    );
}

#[tokio::test]
async fn code_to_session_is_unauthenticated_direct_exchange_with_redacted_session() {
    let fixture =
        json!({"openid":"open","session_key":KEY,"unionid":"union","errcode":0,"extra":true})
            .to_string();
    let transport = FixtureTransport::new(&[&fixture]);
    let app = MiniApp::new(APP_ID, "secret")
        .unwrap()
        .with_token_provider(Arc::new(FixedToken::new("api-token").unwrap()))
        .with_transport(transport.clone())
        .unwrap();
    let session = app.code_to_session("code +&").await.unwrap();
    assert_eq!(session.open_id(), "open");
    assert_eq!(session.expose_session_key(), KEY);
    assert_eq!(session.union_id(), Some("union"));
    assert_eq!(session.raw()["extra"], true);
    assert_eq!(session.decrypt(IV, CIPHERTEXT).unwrap()["nickName"], "Band");
    assert!(!format!("{session:?}").contains(KEY));
    assert!(!format!("{app:?} {:?}", app.config()).contains("secret"));
    let requests = transport.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, Method::GET);
    assert_eq!(requests[0].url.path(), "/sns/jscode2session");
    let query = query(&requests[0]);
    assert_eq!(query["appid"], APP_ID);
    assert_eq!(query["secret"], "secret");
    assert_eq!(query["js_code"], "code +&");
    assert_eq!(query["grant_type"], "authorization_code");
    assert!(!query.contains_key("access_token"));
}

#[tokio::test]
async fn phone_codes_use_authorizer_token_and_preserve_full_response() {
    let fixture = json!({"errcode":0,"errmsg":"ok","phone_info":{"phoneNumber":"13800138000","purePhoneNumber":"13800138000","countryCode":"86","watermark":{"appid":APP_ID,"timestamp":1637744274}}});
    let transport = FixtureTransport::new(&[&fixture.to_string()]);
    let app = MiniApp::from_authorizer(
        APP_ID,
        Arc::new(FixedToken::new("authorizer-token").unwrap()),
    )
    .unwrap()
    .with_transport(transport.clone())
    .unwrap();
    assert_eq!(app.get_phone_number("phone-code").await.unwrap(), fixture);
    assert_eq!(
        app.code_to_session("login-code").await.unwrap_err(),
        ApiError::InvalidConfiguration
    );
    assert_eq!(
        app.stable_access_token().await.unwrap_err(),
        ApiError::InvalidConfiguration
    );
    let requests = transport.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/wxa/business/getuserphonenumber");
    assert_eq!(requests[0].method, Method::POST);
    assert_eq!(query(&requests[0])["access_token"], "authorizer-token");
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[0].body).unwrap(),
        json!({"code":"phone-code"})
    );
}

#[tokio::test]
async fn miniapp_stable_mode_and_legacy_mode_have_distinct_caches() {
    let transport = FixtureTransport::new(&[
        r#"{"access_token":"stable","expires_in":7200}"#,
        r#"{"access_token":"legacy","expires_in":7200}"#,
        r#"{"access_token":"refreshed","expires_in":7200}"#,
    ]);
    let config = Config::new("app", Some("secret".into()))
        .unwrap()
        .with_token_mode(TokenMode::Stable);
    let app = MiniApp::from_config(config)
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();
    assert_eq!(app.access_token().await.unwrap().expose_secret(), "stable");
    assert_eq!(
        app.legacy_access_token().await.unwrap().expose_secret(),
        "legacy"
    );
    assert_eq!(
        app.refresh_access_token().await.unwrap().expose_secret(),
        "refreshed"
    );
    assert_eq!(
        app.stable_access_token().await.unwrap().expose_secret(),
        "refreshed"
    );
    let requests = transport.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[2].body).unwrap()["force_refresh"],
        false
    );
}

#[tokio::test]
async fn business_client_checks_top_level_errors_in_buffered_and_streaming_responses() {
    let cases = [
        (
            r#"{"error":"private detail"}"#,
            Err(ApiError::WeChatFailure),
        ),
        (
            r#"{"errcode":0,"error":false}"#,
            Err(ApiError::WeChatFailure),
        ),
        (r#"{"error":null,"value":1}"#, Ok(())),
        (r#"{"data":{"error":"nested"}}"#, Ok(())),
        (
            r#"{"errcode":"40029","error":{}}"#,
            Err(ApiError::WeChat(40029)),
        ),
        (
            r#"{"errcode":40029,"error":null}"#,
            Err(ApiError::WeChat(40029)),
        ),
        (
            "<xml><error>failed</error></xml>",
            Err(ApiError::WeChatFailure),
        ),
    ];
    let bodies: Vec<_> = cases.iter().flat_map(|(body, _)| [*body; 3]).collect();
    let transport = FixtureTransport::new(&bodies);
    let app = MiniApp::from_authorizer(APP_ID, Arc::new(FixedToken::new("fixture").unwrap()))
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();
    let client = app.client();
    for (body, expected) in cases {
        let checked = client
            .execute(Method::GET, "/fixture", RequestOptions::default())
            .await;
        assert_eq!(
            checked.map(|response| assert_eq!(response.bytes(), body.as_bytes())),
            expected
        );
        let unchecked = client
            .execute_unchecked(Method::GET, "/fixture", RequestOptions::default())
            .await
            .unwrap();
        assert_eq!(unchecked.bytes(), body.as_bytes());
        assert_eq!(unchecked.ensure_success(), expected);
        let stream = client
            .execute_stream(Method::GET, "/fixture", RequestOptions::default())
            .await;
        match expected {
            Ok(()) => assert_eq!(stream.unwrap().next_chunk().await.unwrap().unwrap(), body),
            Err(error) => {
                let actual = stream.unwrap_err();
                assert_eq!(actual, error);
                assert!(!actual.to_string().contains("private detail"));
            }
        }
    }
    assert_eq!(transport.requests().len(), bodies.len());
}

#[tokio::test]
async fn top_level_error_rule_is_scoped_to_the_miniapp_business_client() {
    use crate::official_account::OfficialAccount;

    let body = r#"{"errcode":0,"error":"extension field"}"#;
    let transport = FixtureTransport::new(&[body]);
    let account =
        OfficialAccount::from_authorizer(APP_ID, Arc::new(FixedToken::new("fixture").unwrap()))
            .unwrap()
            .with_transport(transport)
            .unwrap();
    assert_eq!(
        account
            .client()
            .get::<Value>("/fixture", &[])
            .await
            .unwrap()["error"],
        "extension field"
    );
}

#[tokio::test]
async fn miniapp_error_envelope_only_refreshes_credentials_for_explicit_token_rejection() {
    let transport = FixtureTransport::new(&[
        r#"{"access_token":"old-token","expires_in":7200}"#,
        r#"{"error":{"errcode":42001}}"#,
        r#"{"errcode":42001,"error":"expired"}"#,
        r#"{"access_token":"fresh-token","expires_in":7200}"#,
        r#"{"error":null,"value":1}"#,
    ]);
    let app = MiniApp::new(APP_ID, "secret")
        .unwrap()
        .with_transport(transport.clone())
        .unwrap();
    let client = app.client();
    assert_eq!(
        client.get::<Value>("/fixture", &[]).await.unwrap_err(),
        ApiError::WeChatFailure
    );
    assert_eq!(
        client.get::<Value>("/fixture", &[]).await.unwrap()["value"],
        1
    );
    let requests = transport.requests();
    assert_eq!(requests.len(), 5);
    assert_eq!(requests[3].url.path(), "/cgi-bin/token");
    assert_eq!(query(&requests[2])["access_token"], "old-token");
    assert_eq!(query(&requests[4])["access_token"], "fresh-token");
}

#[tokio::test]
async fn session_and_phone_errors_are_strict_and_do_not_leak_upstream_data() {
    let transport = FixtureTransport::new(&[
        r#"{"errcode":40029,"errmsg":"private login code"}"#,
        r#"{"openid":"open"}"#,
        r#"{"openid":"open","session_key":"not-a-key"}"#,
        r#"{"errcode":40029,"errmsg":"private phone code"}"#,
        r#"{"errcode":0}"#,
    ]);
    let app = MiniApp::new(APP_ID, "secret")
        .unwrap()
        .with_token_provider(Arc::new(FixedToken::new("api-token").unwrap()))
        .with_transport(transport.clone())
        .unwrap();
    assert_eq!(
        app.code_to_session("code").await.unwrap_err(),
        ApiError::WeChat(40029)
    );
    assert_eq!(
        app.code_to_session("code").await.unwrap_err(),
        ApiError::InvalidResponse
    );
    assert_eq!(
        app.code_to_session("code").await.unwrap_err(),
        ApiError::InvalidResponse
    );
    let error = app.get_phone_number("code").await.unwrap_err();
    assert_eq!(error, ApiError::WeChat(40029));
    assert!(!error.to_string().contains("private"));
    assert_eq!(
        app.get_phone_number("code").await.unwrap_err(),
        ApiError::InvalidResponse
    );
    assert_eq!(
        app.get_phone_number("").await.unwrap_err(),
        ApiError::InvalidRequest
    );
    assert_eq!(
        app.code_to_session(" ").await.unwrap_err(),
        ApiError::InvalidRequest
    );
    assert_eq!(transport.requests().len(), 5);
}

#[test]
fn miniapp_callbacks_share_strict_verification_and_json_support() {
    use crate::callback::{sorted_sha1, CallbackError, CallbackFormat, CallbackQuery};
    let config = Config::new("app", None)
        .unwrap()
        .with_callback("token", None)
        .unwrap();
    let app = MiniApp::from_config(config).unwrap();
    let server = app.server_with_format(CallbackFormat::Json).unwrap();
    let body = br#"{"ToUserName":"account","FromUserName":"sender","MsgType":"event","Event":"user_enter_tempsession"}"#;
    assert_eq!(
        server.decode(&CallbackQuery::default(), body).unwrap_err(),
        CallbackError::InvalidSignature
    );
    let query = CallbackQuery {
        signature: Some(sorted_sha1(&["token", "1601234567", "nonce"])),
        timestamp: Some("1601234567".into()),
        nonce: Some("nonce".into()),
        ..Default::default()
    };
    assert_eq!(
        server.decode(&query, body).unwrap().get("Event"),
        Some("user_enter_tempsession")
    );
    assert_eq!(server.serve(&query, body).unwrap().body, "success");
}
