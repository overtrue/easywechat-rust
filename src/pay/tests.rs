//! All PEMs are synthetic test identities. The fixed RSA signature, AEAD
//! and ECB payloads were generated independently with Python cryptography.
use std::{collections::BTreeMap, sync::Arc};

use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{
    header::{HeaderMap, HeaderValue},
    Method, StatusCode, Url,
};
use ring::signature;
use rsa::{pkcs8::DecodePrivateKey, PrivateKey};
use serde_json::{json, Value};
use x509_cert::{der::DecodePem, Certificate};

use super::*;
use crate::kernel::{ApiError, HttpRequest, HttpResponse, Transport};

const MCH: &str = "1900000001";
const KEY: &str = include_str!("fixtures/merchant-test-key.pem");
const CERT: &str = include_str!("fixtures/merchant-test-cert.pem");
const PLATFORM_CERT: &str = include_str!("fixtures/platform-test-cert.pem");
const PLATFORM_KEY: &str = include_str!("fixtures/platform-test-key.pem");
const PLATFORM_PUBLIC: &str = include_str!("fixtures/platform-test-pub.pem");
const ID: &str = "PUB_KEY_ID_TEST";
const V3_KEY: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const V2_KEY: &str = "mock-v2-secret-key";
const BODY: &[u8] = include_bytes!("fixtures/notification.json");
const LEGACY_RESPONSE: &[u8] = include_bytes!("fixtures/v2-response.xml");
// These orderquery responses were signed independently with Python hashlib.
const V2_ORDER_NOT_FOUND: &str = include_str!("fixtures/v2-order-not-found.xml");
const V2_SYSTEM_ERROR: &str = include_str!("fixtures/v2-system-error.xml");

fn merchant() -> Merchant {
    Merchant::from_pem(MCH, KEY, CERT, V3_KEY)
        .unwrap()
        .with_v2_key(V2_KEY)
        .unwrap()
        .with_platform_public_key(ID, PLATFORM_PUBLIC)
        .unwrap()
        .with_platform_certificate(PLATFORM_CERT)
        .unwrap()
}

fn fields(entries: &[(&str, &str)]) -> V2Fields {
    entries.iter().map(|&(k, v)| (k.into(), v.into())).collect()
}

fn platform_headers(time: u64, serial: &str, signature: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (k, v) in [
        ("wechatpay-timestamp", time.to_string().as_str()),
        ("wechatpay-nonce", "test-nonce-0123"),
        ("wechatpay-serial", serial),
        ("wechatpay-signature", signature),
    ] {
        headers.insert(k, HeaderValue::from_str(v).unwrap());
    }
    headers
}

fn signed_response(body: &[u8]) -> HttpResponse {
    let time = now().unwrap();
    let signer = Merchant::from_pem("1", PLATFORM_KEY, PLATFORM_CERT, V3_KEY).unwrap();
    let msg = [format!("{time}\ntest-nonce-0123\n").as_bytes(), body, b"\n"].concat();
    HttpResponse {
        status: StatusCode::OK,
        headers: platform_headers(time, ID, &signer.sign(&msg).unwrap()),
        body: body.to_vec(),
    }
}

/// The fixture checks the actual outgoing transport request before replying.
struct Fixture<F>(F);
#[async_trait::async_trait]
impl<F: Fn(HttpRequest) -> HttpResponse + Send + Sync> Transport for Fixture<F> {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        Ok((self.0)(request))
    }
}
fn pay_with(f: impl Fn(HttpRequest) -> HttpResponse + Send + Sync + 'static) -> Pay {
    Pay::new(merchant())
        .unwrap()
        .with_transport(Arc::new(Fixture(f)))
}

fn verify_merchant_signature(bytes: &[u8], sig: &str) {
    let cert = Certificate::from_pem(CERT).unwrap();
    let pubkey = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .unwrap();
    signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, pubkey)
        .verify(bytes, &STANDARD.decode(sig).unwrap())
        .unwrap();
}

fn check_authorization<B>(request: &HttpRequest<B>, target: &str, payload: &[u8]) {
    let auth = &request.headers["authorization"];
    assert!(auth.is_sensitive());
    let mut params = BTreeMap::new();
    for pair in auth
        .to_str()
        .unwrap()
        .strip_prefix("WECHATPAY2-SHA256-RSA2048 ")
        .unwrap()
        .split(',')
    {
        let (k, v) = pair.split_once('=').unwrap();
        params.insert(k, v.strip_prefix('"').unwrap().strip_suffix('"').unwrap());
    }
    assert_eq!(params["mchid"], MCH);
    assert_eq!(params["serial_no"], "F0123456");
    assert_eq!(params["nonce_str"].len(), 32);
    let message = [
        format!(
            "{}\n{}\n{}\n{}\n",
            request.method, target, params["timestamp"], params["nonce_str"]
        )
        .as_bytes(),
        payload,
        b"\n",
    ]
    .concat();
    verify_merchant_signature(&message, params["signature"]);
}

#[test]
fn key_formats_serials_and_credential_redaction() {
    let m = merchant();
    assert_eq!(m.certificate_serial(), "F0123456");
    assert_eq!(m.platform_id(None).unwrap(), ID);
    assert_eq!(m.platform_id(Some("D1234567")).unwrap(), "D1234567");
    assert_eq!(format!("{m:?}"), "Merchant { .. }");
    assert_eq!(format!("{:?}", Pay::new(m).unwrap()), "Pay { .. }");
    assert!(Merchant::from_pem(MCH, PLATFORM_KEY, CERT, V3_KEY).is_err());
    assert!(Merchant::from_pem(MCH, KEY, CERT, b"short").is_err());
    assert!(Merchant::from_pem("123\"", KEY, CERT, V3_KEY).is_err());
    assert!(merchant()
        .with_platform_public_key(ID, PLATFORM_PUBLIC)
        .is_err());
    assert!(merchant()
        .with_platform_public_key("PUB_KEY_ID_\r", PLATFORM_PUBLIC)
        .is_err());
    assert!(merchant().with_platform_certificate(PLATFORM_CERT).is_err());
}

#[test]
fn unwraps_an_independent_oaep_bill_key_with_both_merchant_pem_formats() {
    use rsa::{
        pkcs1::DecodeRsaPrivateKey,
        pkcs8::{EncodePrivateKey, LineEnding},
    };

    // OpenSSL pkeyutl -encrypt with the fixture certificate, OAEP-SHA1 and MGF1-SHA1.
    const WRAPPED: &str = concat!(
        "kKJeKyL/OA9AP6G1UUQWbzXb6jCPxlDUGUw0KX+ccfz1KvQtCOp2KLyWWR+PhmgFAa+AJGJml9BhYp67J/uzm",
        "KYgm7HwklEdihZ/zawEmGtQZA4nDMvNXHf0COeSveCXr/waq2ZVC8OuJcJ0vCdIL/LQObiMJJe4tYTwWg5Ak",
        "FoD2D6yLJr8/a5xNjqrSRg/sFhTsgygDLW0JypdcxWvHptPAfVFHp8WE6QZMC1jyPMxssCzr13rkJ36gbFb",
        "6USrDGgZjAsYTXIQ/nGtiMYvfuOEneWZBnBlBs4UO/kPI1NXlriOCSTDEMWijzpr2nWIbP1ozh9HsCNg9N6b",
        "GVX0yA==",
    );
    let pkcs8 = PrivateKey::from_pkcs1_pem(KEY)
        .unwrap()
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap();

    for pem in [KEY, pkcs8.as_str()] {
        let merchant = Merchant::from_pem(MCH, pem, CERT, V3_KEY).unwrap();
        let key = merchant.unwrap_bill_key(WRAPPED).unwrap();
        assert_eq!(key.as_slice(), b"0123456789abcdef0123456789abcdef");
    }
}

#[test]
fn verifies_independent_raw_rsa_fixture_with_cert_and_public_key_and_bounded_skew() {
    let m = merchant();
    let time = 1_700_000_000;
    let signature = include_str!("fixtures/notification.sig").trim_end();
    let mut headers = platform_headers(time, "D1234567", signature);
    m.verify_at(&headers, BODY, time - 300).unwrap();
    headers.insert("wechatpay-serial", HeaderValue::from_static(ID));
    m.verify_at(&headers, BODY, time + 300).unwrap();
    assert_eq!(
        m.verify_at(&headers, BODY, time + 301),
        Err(PayError::ClockSkew)
    );
    assert_eq!(
        m.verify_at(&headers, BODY, time - 301),
        Err(PayError::ClockSkew)
    );
    assert_eq!(
        m.verify_at(&headers, BODY.trim_ascii_end(), time),
        Err(PayError::InvalidSignature)
    );
    for name in [
        "wechatpay-signature",
        "wechatpay-timestamp",
        "wechatpay-serial",
        "wechatpay-nonce",
    ] {
        let mut missing = headers.clone();
        missing.remove(name);
        assert_eq!(
            m.verify_at(&missing, BODY, time),
            Err(PayError::InvalidSignature)
        );
        let mut duplicate = headers.clone();
        duplicate.append(name, headers[name].clone());
        assert_eq!(
            m.verify_at(&duplicate, BODY, time),
            Err(PayError::InvalidSignature)
        );
    }
    let mut wrong = headers.clone();
    wrong.insert(
        "wechatpay-signature",
        HeaderValue::from_static("WECHATPAY/SIGNTEST/not-base64"),
    );
    assert_eq!(
        m.verify_at(&wrong, BODY, time),
        Err(PayError::InvalidSignature)
    );
    headers.insert(
        "wechatpay-serial",
        HeaderValue::from_static("PUB_KEY_ID_UNTRUSTED"),
    );
    assert_eq!(
        m.verify_at(&headers, BODY, time),
        Err(PayError::UntrustedKey)
    );
}

#[test]
fn verifies_webhook_before_exposing_decrypted_event() {
    let m = merchant();
    let response = signed_response(BODY);
    let notice = m.notification(&response.headers, BODY).unwrap();
    let original: Value = serde_json::from_slice(BODY).unwrap();
    assert_eq!(notice.envelope(), &original);
    assert_eq!(notice.event_type(), "TRANSACTION.SUCCESS");
    assert_eq!(notice.resource()["out_trade_no"], "offline123");
    assert!(notice.is_paid());
    assert!(!notice.is_refunded());
    assert_eq!(format!("{notice:?}"), "Notification { .. }");
    assert_eq!(
        m.notification(&HeaderMap::new(), b"not json").unwrap_err(),
        PayError::InvalidSignature
    );
    let mut doc = original;
    doc["resource"]["associated_data"] = json!("wrong");
    let body = serde_json::to_vec(&doc).unwrap();
    assert_eq!(
        m.notification(&response.headers, &body).unwrap_err(),
        PayError::InvalidSignature
    );
    assert_eq!(
        m.notification(&signed_response(&body).headers, &body)
            .unwrap_err(),
        PayError::Crypto
    );
    doc["resource"]["algorithm"] = json!("AES-ECB");
    let body = serde_json::to_vec(&doc).unwrap();
    assert_eq!(
        m.notification(&signed_response(&body).headers, &body)
            .unwrap_err(),
        PayError::InvalidMessage
    );
    assert!(m.decrypt_resource("AQI=", "000000000001", "").is_err());
    assert!(m.decrypt_resource("AQI=", "bad nonce", "").is_err());
}

#[tokio::test]
async fn dispatches_signed_refund_notifications_for_all_upstream_event_types() {
    use bytes::Bytes;
    use http::Request;
    use http_body_util::{BodyExt, Full};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};

    let merchant = merchant();
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, V3_KEY).unwrap());
    for (refund_status, nonce) in [
        ("SUCCESS", "000000000001"),
        ("ABNORMAL", "000000000002"),
        ("CLOSED", "000000000003"),
    ] {
        let mut ciphertext = serde_json::to_vec(&json!({
            "out_refund_no": "offline-refund", "refund_status": refund_status
        }))
        .unwrap();
        key.seal_in_place_append_tag(
            Nonce::try_assume_unique_for_key(nonce.as_bytes()).unwrap(),
            Aad::from("refund"),
            &mut ciphertext,
        )
        .unwrap();
        let event_type = format!("REFUND.{refund_status}");
        let body = serde_json::to_vec(&json!({
            "event_type": &event_type,
            "resource": {
                "algorithm": "AEAD_AES_256_GCM", "associated_data": "refund",
                "nonce": nonce, "ciphertext": STANDARD.encode(ciphertext)
            }
        }))
        .unwrap();
        let headers = signed_response(&body).headers;
        let request = Request::post("/")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let (mut parts, body) = request.into_parts();
        parts.headers = headers;
        let response = merchant
            .serve_v3_http(Request::from_parts(parts, body), |event| async move {
                assert!(event.is_refunded());
                assert!(!event.is_paid());
                assert_eq!(event.event_type(), event_type);
                assert_eq!(event.resource()["out_refund_no"], "offline-refund");
                assert_eq!(event.resource()["refund_status"], refund_status);
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            V3_SUCCESS_ACK
        );
    }
}

#[tokio::test]
async fn pay_http_adapter_only_acknowledges_verified_and_processed_events() {
    use bytes::Bytes;
    use http::Request;
    use http_body_util::{BodyExt, Full};

    use crate::webhook::WebhookError;

    let merchant = merchant();
    let request = |body: &'static [u8]| {
        let mut request = Request::new(Full::new(Bytes::from_static(body)));
        *request.method_mut() = Method::POST;
        *request.headers_mut() = signed_response(BODY).headers;
        request
    };
    let response = merchant
        .serve_v3_http(request(BODY), |event| async move {
            assert!(event.is_paid());
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        V3_SUCCESS_ACK
    );
    let tampered = merchant
        .serve_v3_http(request(b"{}"), |_| async { unreachable!() })
        .await;
    assert_eq!(
        tampered.unwrap_err(),
        WebhookError::Protocol(PayError::InvalidSignature)
    );
    let rejected = merchant
        .serve_v3_http(request(BODY), |_| async { Err(PayError::Rejected) })
        .await;
    assert_eq!(
        rejected.unwrap_err(),
        WebhookError::Protocol(PayError::Rejected)
    );

    let response = merchant
        .serve_v2_http(
            request(LEGACY_RESPONSE),
            V2Algorithm::HmacSha256,
            |fields| async move {
                assert_eq!(fields["transaction_id"], "order1");
                Ok(())
            },
        )
        .await
        .unwrap();
    assert_eq!(response.headers()["content-type"], "application/xml");
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        V2_SUCCESS_ACK
    );
}

#[test]
fn verifies_v2_notifications_and_distinguishes_legacy_encryption_formats() {
    let m = merchant();
    let fields = m
        .v2_notification(LEGACY_RESPONSE, V2Algorithm::HmacSha256)
        .unwrap();
    assert_eq!(fields["transaction_id"], "order1");
    assert_eq!(
        m.v2_notification(LEGACY_RESPONSE, V2Algorithm::Md5),
        Err(PayError::InvalidSignature)
    );
    let refund = include_bytes!("fixtures/legacy-refund.xml");
    assert_eq!(
        m.v2_notification(refund, V2Algorithm::Md5),
        Err(PayError::InvalidSignature)
    );
    assert_eq!(
        m.decrypt_legacy_refund(refund).unwrap().unverified_fields()["refund_id"],
        "offline-refund"
    );
    let xml = include_str!("fixtures/legacy-event.xml");
    let decrypted = m.decrypt_xml_event(xml.as_bytes()).unwrap();
    assert_eq!(decrypted["state"], "USER_PAID");
    assert!(!decrypted.contains_key("event_type"));
    assert!(m
        .decrypt_xml_event(xml.replace("000000000002", "000000000003").as_bytes())
        .is_err());
}

#[tokio::test]
async fn xml_gcm_http_adapter_dispatches_only_authenticated_fields_and_never_falls_back() {
    use bytes::Bytes;
    use http::{HeaderMap, Request};
    use http_body_util::{BodyExt, Full};

    use crate::webhook::WebhookError;

    const EVENT: &str = include_str!("fixtures/legacy-event.xml");
    const REFUND: &str = include_str!("fixtures/legacy-refund.xml");
    let merchant = merchant();
    let request = |body: &str, headers: HeaderMap| {
        let mut request = Request::new(Full::new(Bytes::copy_from_slice(body.as_bytes())));
        *request.method_mut() = Method::POST;
        *request.headers_mut() = headers;
        request
    };
    for headers in [HeaderMap::new(), signed_response(EVENT.as_bytes()).headers] {
        let response = merchant
            .serve_xml_event_http(request(EVENT, headers), |event| async move {
                assert_eq!(event["state"], "USER_PAID");
                assert!(!event.contains_key("event_type"));
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(response.headers()["content-type"], "application/json");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            V3_SUCCESS_ACK
        );
    }
    let tampered = EVENT.replace("000000000002", "000000000003");
    for (body, headers, expected) in [
        (tampered.as_str(), HeaderMap::new(), PayError::Crypto),
        (
            EVENT,
            signed_response(b"different-body").headers,
            PayError::InvalidSignature,
        ),
        (REFUND, HeaderMap::new(), PayError::InvalidMessage),
    ] {
        assert_eq!(
            merchant
                .serve_xml_event_http(request(body, headers), |_| async { unreachable!() })
                .await
                .unwrap_err(),
            WebhookError::Protocol(expected)
        );
    }
    assert_eq!(
        merchant
            .serve_xml_event_http(request(EVENT, HeaderMap::new()), |_| async {
                Err(PayError::Rejected)
            })
            .await
            .unwrap_err(),
        WebhookError::Protocol(PayError::Rejected)
    );
}

#[test]
fn sensitive_fields_use_oaep_sha1_with_random_padding() {
    let m = merchant();
    let first = m.encrypt_sensitive("张三".as_bytes(), None).unwrap();
    let second = m
        .encrypt_sensitive("张三".as_bytes(), Some("D1234567"))
        .unwrap();
    assert_ne!(first, second);
    let private = PrivateKey::from_pkcs8_pem(PLATFORM_KEY).unwrap();
    for ciphertext in [first, second] {
        assert_eq!(
            private
                .oaep_decrypt::<sha1::Sha1>(&STANDARD.decode(ciphertext).unwrap())
                .unwrap(),
            "张三".as_bytes()
        );
    }
    assert_eq!(
        m.encrypt_sensitive(b"abc", Some("unknown")),
        Err(PayError::UntrustedKey)
    );
    assert!(m.encrypt_sensitive(&[b'x'; 215], None).is_err());
}

#[tokio::test]
async fn v3_signs_the_exact_transport_target_and_body_then_checks_the_response() {
    let client = pay_with(|request| {
        let expected = "/global/v3/test/a%2Fb?x=1%20x&x=a%2Bb&y=a+b";
        assert_eq!(
            request.url.as_str(),
            format!("https://api.mch.weixin.qq.com{expected}")
        );
        assert_eq!(request.method, Method::PATCH);
        assert_eq!(request.headers["wechatpay-serial"], ID);
        assert_eq!(request.body, b" {\"price\":1}\r\n");
        check_authorization(&request, expected, &request.body);
        signed_response(br#"{"accepted":true}"#)
    })
    .with_serial_header(None)
    .unwrap();
    let response = client
        .request_v3(
            Method::PATCH,
            "global/v3/test/a%2Fb?x=1%20x",
            &[("x", "a+b"), ("y", "a b")],
            b" {\"price\":1}\r\n".as_slice(),
        )
        .await
        .unwrap();
    assert_eq!(response.body, br#"{"accepted":true}"#);
    let unsigned =
        pay_with(|_| HttpResponse::new(StatusCode::OK, br#"{"prepay_id":"spoof"}"#.to_vec()));
    assert_eq!(
        unsigned.post_json::<Value>("/hk/v3/test", &json!({})).await,
        Err(PayError::InvalidSignature)
    );
    let failed = pay_with(|_| {
        HttpResponse::new(StatusCode::UNAUTHORIZED, b"private upstream data".to_vec())
    });
    assert_eq!(
        failed.get::<Value>("/v3/certificates", &[]).await,
        Err(PayError::HttpStatus(401))
    );
    let empty = pay_with(|_| {
        let mut r = signed_response(&[]);
        r.status = StatusCode::NO_CONTENT;
        r
    });
    assert!(empty
        .request_v3(Method::POST, "/v3/dummy/close", &[], vec![])
        .await
        .unwrap()
        .body
        .is_empty());
}

#[tokio::test]
async fn rebuilding_pay_client_uses_the_replacement_merchant_configuration() {
    let fixture = Arc::new(Fixture(|request: HttpRequest| {
        assert_eq!(request.method, Method::GET);
        assert_eq!(request.url.path(), "/v3/example");
        let origin = request.url.host_str().unwrap();
        let merchant_id = match origin {
            "api.mch.weixin.qq.com" => MCH,
            "api2.mch.weixin.qq.com" => "1900000002",
            _ => panic!("unexpected Pay origin"),
        };
        let auth = request.headers["authorization"].to_str().unwrap();
        assert!(auth.contains(&format!("mchid=\"{merchant_id}\",")));
        signed_response(
            serde_json::to_string(&json!({"merchant_id":merchant_id}))
                .unwrap()
                .as_bytes(),
        )
    }));
    let original = Pay::new(merchant())
        .unwrap()
        .with_transport(fixture.clone());
    let merchant_id = "1900000002";
    let replacement = Pay::at_origin(
        Merchant::from_pem(merchant_id, KEY, CERT, V3_KEY)
            .unwrap()
            .with_platform_public_key(ID, PLATFORM_PUBLIC)
            .unwrap(),
        "https://api2.mch.weixin.qq.com",
    )
    .unwrap()
    .with_transport(fixture);
    for (client, merchant_id) in [
        (&original, MCH),
        (&replacement, merchant_id),
        (&original, MCH),
    ] {
        assert_eq!(client.merchant().merchant_id(), merchant_id);
        assert_eq!(
            client.get::<Value>("/v3/example", &[]).await.unwrap(),
            json!({"merchant_id":merchant_id})
        );
    }
}

#[tokio::test]
async fn explicit_serial_header_sends_the_trusted_serial_and_rejects_unknown_keys() {
    const CERT_SERIAL: &str = "D1234567";

    // The fixture's default is a public-key ID; explicitly select its platform certificate.
    let client = pay_with(|request| {
        assert_eq!(request.headers["wechatpay-serial"], CERT_SERIAL);
        assert_eq!(
            request.headers.get_all("wechatpay-serial").iter().count(),
            1
        );
        let mut response = signed_response(br#"{"accepted":true}"#);
        response
            .headers
            .insert("wechatpay-serial", HeaderValue::from_static(CERT_SERIAL));
        response
    })
    .with_serial_header(Some(CERT_SERIAL))
    .unwrap();
    assert_eq!(
        client.get::<Value>("/v3/test", &[]).await.unwrap(),
        json!({"accepted":true})
    );

    let blocked = pay_with(|_| panic!("untrusted serial reached transport"));
    assert_eq!(
        blocked.with_serial_header(Some("D0000000")).unwrap_err(),
        PayError::UntrustedKey
    );
}

#[tokio::test]
async fn pre_signed_v3_requests_keep_their_authorization_and_verify_the_response() {
    let target = "https://api.mch.weixin.qq.com/hk/v3/test?param=a%2Bb";
    let body = br#"{"amount":1}"#;
    let auth = merchant()
        .authorization(&Method::POST, &Url::parse(target).unwrap(), body)
        .unwrap();
    let expected = auth.clone();
    let client = pay_with(move |request| {
        assert_eq!(request.url.as_str(), target);
        assert_eq!(request.body, body);
        assert_eq!(request.headers["authorization"], expected);
        assert!(request.headers["authorization"].is_sensitive());
        check_authorization(&request, "/hk/v3/test?param=a%2Bb", body);
        signed_response(br#"{"accepted":true}"#)
    });
    assert_eq!(
        client
            .request_v3_with_authorization(
                Method::POST,
                "/hk/v3/test",
                &[("param", "a+b")],
                body.as_slice(),
                auth.clone()
            )
            .await
            .unwrap()
            .body,
        br#"{"accepted":true}"#
    );

    let unsigned = pay_with(|_| HttpResponse::new(StatusCode::OK, b"unsigned"));
    assert_eq!(
        unsigned
            .request_v3_with_authorization(Method::POST, target, &[], body.as_slice(), auth.clone())
            .await
            .unwrap_err(),
        PayError::InvalidSignature
    );
    let blocked = pay_with(|_| panic!("invalid request reached transport"));
    for path in ["https://example.org/v3/test", "/v2/test"] {
        assert_eq!(
            blocked
                .request_v3_with_authorization(
                    Method::POST,
                    path,
                    &[],
                    body.as_slice(),
                    auth.clone()
                )
                .await
                .unwrap_err(),
            PayError::InvalidRequest
        );
    }
    assert_eq!(
        blocked
            .request_v3_with_authorization(
                Method::POST,
                target,
                &[],
                body.as_slice(),
                HeaderValue::from_static("")
            )
            .await
            .unwrap_err(),
        PayError::InvalidRequest
    );
}

#[tokio::test]
async fn raw_v3_errors_are_available_only_after_signature_verification() {
    let client = pay_with(|request| {
        assert_eq!(request.headers["accept-language"], "en");
        assert_eq!(request.headers["wechatpay-serial"], ID);
        let mut r = signed_response(br#"{"code":"ORDER_NOT_EXIST"}"#);
        r.status = StatusCode::NOT_FOUND;
        r
    })
    .with_header(
        reqwest::header::ACCEPT_LANGUAGE,
        HeaderValue::from_static("en"),
    )
    .unwrap();
    let raw = client
        .request_v3_verified(Method::GET, "/v3/test", &[], vec![])
        .await
        .unwrap();
    assert_eq!(raw.status, StatusCode::NOT_FOUND);
    assert_eq!(raw.body, br#"{"code":"ORDER_NOT_EXIST"}"#);
    assert_eq!(
        client.get::<Value>("/v3/test", &[]).await,
        Err(PayError::HttpStatus(404))
    );
    let forged = pay_with(|_| {
        let mut r = signed_response(b"signed body");
        r.status = StatusCode::BAD_REQUEST;
        r.body = b"forged".to_vec();
        r
    });
    assert_eq!(
        forged
            .request_v3_verified(Method::GET, "/v3/test", &[], vec![])
            .await
            .unwrap_err(),
        PayError::InvalidSignature
    );
}

#[tokio::test]
async fn refuses_wrong_origin_protocol_and_missing_trust_before_transport() {
    let client = pay_with(|_| panic!("invalid request reached transport"));
    for path in [
        "//example.org/v3/pay",
        "https://example.org/v3/pay",
        "https://user@api.mch.weixin.qq.com/v3/test",
        "/v3/a#b",
        "/v3/a\r",
        "/v2/pay",
    ] {
        assert_eq!(
            client.get::<Value>(path, &[]).await,
            Err(PayError::InvalidRequest)
        );
    }
    let client = Pay::new(Merchant::from_pem(MCH, KEY, CERT, V3_KEY).unwrap())
        .unwrap()
        .with_transport(Arc::new(Fixture(|_| {
            panic!("no trusted verifier configured")
        })));
    assert_eq!(
        client.post_json::<Value>("/v3/test", &json!({})).await,
        Err(PayError::UntrustedKey)
    );
}

#[tokio::test]
async fn multipart_signs_only_meta_and_sends_binary_file_unmodified() {
    for custom in [
        None,
        Some(json!({"filename":"photo.jpg","bank_type":"CFT"})),
    ] {
        let expected = custom.clone().unwrap_or_else(|| json!({"filename":"photo.jpg", "sha256":hex::encode(ring::digest::digest(&ring::digest::SHA256, &[0,255,13,10]))}));
        let client = pay_with(move |request| {
            let mime = request.headers["content-type"].to_str().unwrap();
            let boundary = mime.strip_prefix("multipart/form-data; boundary=").unwrap();
            let meta = serde_json::to_vec(&expected).unwrap();
            let expected_body = [format!("--{boundary}\r\nContent-Disposition: form-data; name=\"meta\"\r\nContent-Type: application/json\r\n\r\n").as_bytes(), &meta, format!("\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"photo.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n").as_bytes(), &[0,255,13,10], format!("\r\n--{boundary}--\r\n").as_bytes()].concat();
            assert_eq!(request.body, expected_body);
            check_authorization(&request, "/v3/merchant/media/upload", &meta);
            signed_response(br#"{"media_id":"test"}"#)
        });
        client
            .upload_media(
                "/v3/merchant/media/upload",
                "photo.jpg",
                "image/jpeg",
                &[0, 255, 13, 10],
                custom.as_ref(),
            )
            .await
            .unwrap();
    }
}

#[test]
fn v2_matches_upstream_bridge_vectors_and_preserves_nonempty_values_exactly() {
    let m = merchant();
    let mut input = fields(&[
        ("appId", "mock-appid"),
        ("timeStamp", "1601234567"),
        ("nonceStr", "mock-nonce"),
        ("package", "prepay_id=mock-prepay-id"),
        ("signType", "MD5"),
    ]);
    assert_eq!(
        m.v2_signature(&input, V2Algorithm::Md5).unwrap(),
        "C52D6B09E8A039D6E8696A014BB37160"
    );
    input.insert("signType".into(), "HMAC-SHA256".into());
    assert_eq!(
        m.v2_signature(&input, V2Algorithm::HmacSha256).unwrap(),
        "BAC9240577E86EDC7753264E502196C61F78F24777E9E7CCE82A7BD97F906EED"
    );
    let input = fields(&[
        ("total_fee", "0"),
        ("empty", ""),
        ("sign", "old"),
        ("body", "A+B & 茶=1"),
        ("sign_type", "HMAC-SHA256"),
        ("nonce_str", "001"),
    ]);
    let signed = m.sign_v2(input).unwrap();
    assert_eq!(
        signed["sign"],
        "66F246EB16D0CC8F543A5ED9D1A4D740E3AF3420D44249CCCC05FF8EFAE9BFA2"
    );
    assert!(!signed.contains_key("empty"));
    assert_eq!(
        legacy::parse_xml(&legacy::xml(&signed).unwrap(), &["xml"]).unwrap(),
        signed
    );
    assert!(m.sign_v2(fields(&[("sign_type", "OTHER")])).is_err());
}

#[tokio::test]
async fn v2_request_response_algorithms_and_explicit_unsigned_endpoints() {
    let client = pay_with(|r| {
        assert_eq!(r.method, Method::POST);
        assert!(!r.headers.contains_key("authorization"));
        assert_eq!(r.headers["content-type"], "text/xml; charset=utf-8");
        let sent = legacy::parse_xml(&r.body, &["xml"]).unwrap();
        assert_eq!(
            sent["sign"],
            "66F246EB16D0CC8F543A5ED9D1A4D740E3AF3420D44249CCCC05FF8EFAE9BFA2"
        );
        HttpResponse::new(StatusCode::OK, LEGACY_RESPONSE)
    });
    let fields_in = fields(&[
        ("total_fee", "0"),
        ("sign_type", "HMAC-SHA256"),
        ("body", "A+B & 茶=1"),
        ("nonce_str", "001"),
    ]);
    assert_eq!(
        client
            .v2_post("/secapi/pay/refund", fields_in)
            .await
            .unwrap()["transaction_id"],
        "order1"
    );
    let unsigned = pay_with(|_| {
        HttpResponse::new(
            StatusCode::OK,
            b"<xml><return_code>SUCCESS</return_code></xml>".as_slice(),
        )
    });
    assert_eq!(
        unsigned.v2_post("/pay/orderquery", V2Fields::new()).await,
        Err(PayError::InvalidSignature)
    );
    unsigned
        .v2_post_with_policy(
            "/mmpaymkttransfers/promotion/transfers",
            V2Fields::new(),
            V2ResponseSignature::EndpointOmitsSignature,
        )
        .await
        .unwrap();
    let forged = pay_with(|_| {
        HttpResponse::new(
            StatusCode::OK,
            b"<xml><return_code>SUCCESS</return_code><sign>BAD</sign></xml>".as_slice(),
        )
    });
    assert_eq!(
        forged
            .v2_post_with_policy(
                "/test",
                V2Fields::new(),
                V2ResponseSignature::EndpointOmitsSignature
            )
            .await,
        Err(PayError::InvalidSignature)
    );
    let rejected = pay_with(|_| {
        HttpResponse::new(
            StatusCode::OK,
            b"<xml><return_code>SUCCESS</return_code><result_code>FAIL</result_code></xml>"
                .as_slice(),
        )
    });
    assert_eq!(
        rejected.v2_post("/pay/orderquery", V2Fields::new()).await,
        Err(PayError::Rejected)
    );
}

#[tokio::test]
async fn v2_orderquery_preserves_distinct_verified_business_codes_without_retrying() {
    use std::sync::atomic::{AtomicBool, Ordering};

    for (response, expected_code) in [
        (V2_ORDER_NOT_FOUND, "ORDERNOTEXIST"),
        (V2_SYSTEM_ERROR, "SYSTEMERROR"),
    ] {
        let called = AtomicBool::new(false);
        let client = pay_with(move |request| {
            assert!(!called.swap(true, Ordering::Relaxed));
            assert_eq!(request.method, Method::POST);
            assert_eq!(request.url.path(), "/pay/orderquery");
            assert_eq!(
                request.body.as_slice(),
                b"<xml><appid>wx-fixture</appid><mch_id>1900000001</mch_id><nonce_str>query-nonce</nonce_str><out_trade_no>fixture-order</out_trade_no><sign>09B7564F58141732F3BD23DE34CAD53F</sign></xml>"
            );
            HttpResponse::new(StatusCode::OK, response.as_bytes())
        });
        let error = client
            .v2_post(
                "/pay/orderquery",
                fields(&[
                    ("appid", "wx-fixture"),
                    ("mch_id", MCH),
                    ("nonce_str", "query-nonce"),
                    ("out_trade_no", "fixture-order"),
                ]),
            )
            .await
            .unwrap_err();
        let PayError::V2Business { ref code, .. } = error else {
            panic!("expected a verified business error, got {error:?}");
        };
        assert_eq!(code.as_str(), expected_code);
        assert_eq!(
            format!("{error:?}"),
            "V2Business { code: V2ErrorCode([redacted]) }"
        );
        assert_eq!(error.to_string(), "WeChat Pay rejected the APIv2 request");
    }
}

#[tokio::test]
async fn v2_checked_xml_get_and_presigned_post_preserve_verified_business_codes() {
    let get = pay_with(|request| {
        assert_eq!(request.method, Method::GET);
        assert_eq!(request.url.path(), "/papay/entrustweb");
        assert!(request.body.is_empty());
        let query = request.url.query_pairs().into_owned().collect();
        merchant().verify_v2(&query, V2Algorithm::Md5).unwrap();
        HttpResponse::new(StatusCode::OK, V2_ORDER_NOT_FOUND.as_bytes())
    });
    let error = get
        .v2_get(
            "/papay/entrustweb",
            fields(&[("nonce_str", "query-nonce")]),
            V2ResponseSignature::EndpointOmitsSignature,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, PayError::V2Business { code, .. } if code.as_str() == "ORDERNOTEXIST"));

    let body = b"<xml>\n<appid>wx-fixture</appid><mch_id>1900000001</mch_id><nonce_str>query-nonce</nonce_str><out_trade_no>fixture-order</out_trade_no><sign>09B7564F58141732F3BD23DE34CAD53F</sign>\n</xml>";
    let post = pay_with(move |request| {
        assert_eq!(request.method, Method::POST);
        assert_eq!(request.url.path(), "/pay/orderquery");
        assert_eq!(request.body.as_slice(), body);
        HttpResponse::new(StatusCode::OK, V2_SYSTEM_ERROR.as_bytes())
    });
    let error = post
        .v2_post_xml(
            "/pay/orderquery",
            body.to_vec(),
            V2ResponseSignature::Required,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, PayError::V2Business { code, .. } if code.as_str() == "SYSTEMERROR"));
}

#[tokio::test]
async fn v2_unsigned_tampered_or_malformed_failures_do_not_expose_codes() {
    let unsigned = V2_ORDER_NOT_FOUND.replace("<sign>4A6ABD47D8A5E36C92FE40C269F44386</sign>", "");
    let cases = [
        (unsigned.clone(), StatusCode::OK, PayError::Rejected),
        (
            unsigned.replace("<![CDATA[SUCCESS]]>", "FAIL"),
            StatusCode::OK,
            PayError::Rejected,
        ),
        (
            V2_ORDER_NOT_FOUND.replace("ORDERNOTEXIST", "SYSTEMERROR"),
            StatusCode::OK,
            PayError::InvalidSignature,
        ),
        (
            V2_ORDER_NOT_FOUND.replace("4A6ABD47D8A5E36C92FE40C269F44386", ""),
            StatusCode::OK,
            PayError::InvalidSignature,
        ),
        (
            V2_ORDER_NOT_FOUND.replace("</xml>", "<err_code>SYSTEMERROR</err_code></xml>"),
            StatusCode::OK,
            PayError::InvalidMessage,
        ),
        (
            V2_ORDER_NOT_FOUND.to_owned(),
            StatusCode::BAD_REQUEST,
            PayError::HttpStatus(400),
        ),
    ];
    for (body, status, expected) in cases {
        let client = pay_with(move |_| HttpResponse::new(status, body.as_bytes()));
        for policy in [
            V2ResponseSignature::Required,
            V2ResponseSignature::EndpointOmitsSignature,
        ] {
            assert_eq!(
                client
                    .v2_post_with_policy("/pay/orderquery", V2Fields::new(), policy)
                    .await
                    .unwrap_err(),
                expected
            );
        }
    }
}

#[tokio::test]
async fn v2_verified_unusable_codes_and_unrecognized_failure_statuses_remain_rejected() {
    let merchant = merchant();
    for (return_code, result_code, code) in [
        ("SUCCESS", "FAIL", None),
        ("SUCCESS", "FAIL", Some("")),
        ("SUCCESS", "FAIL", Some(" SYSTEMERROR")),
        ("SUCCESS", "FAIL", Some("SYSTEM\nERROR")),
        ("SUCCESS", "FAIL", Some("ERROR: merchant-private-473")),
        ("SUCCESS", "FAIL", Some("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567")),
        ("FAIL", "FAIL", Some("ORDERNOTEXIST")),
        ("", "FAIL", Some("ORDERNOTEXIST")),
        ("SUCCESS", "OTHER", Some("ORDERNOTEXIST")),
    ] {
        let mut response = fields(&[("return_code", return_code), ("result_code", result_code)]);
        if let Some(code) = code {
            response.insert("err_code".into(), code.into());
        }
        let sign = merchant.v2_signature(&response, V2Algorithm::Md5).unwrap();
        response.insert("sign".into(), sign);
        let body = legacy::xml(&response).unwrap();
        let client = pay_with(move |_| HttpResponse::new(StatusCode::OK, body.as_slice()));
        assert_eq!(
            client.v2_post("/pay/orderquery", V2Fields::new()).await,
            Err(PayError::Rejected)
        );
    }
}

#[test]
fn v2_business_code_accepts_documented_formats_and_length_boundary() {
    for value in [
        "SIGN_ERROR",
        "PARAMETER FAIL",
        "-25",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
    ] {
        assert_eq!(V2ErrorCode::parse(value).unwrap().as_str(), value);
    }
}

#[tokio::test]
async fn v2_presigned_xml_is_preserved_and_special_gets_use_signed_query() {
    let request = merchant()
        .sign_v2(fields(&[("test", "A<&"), ("nonce_str", "123")]))
        .unwrap();
    let body = format!(
        "<xml>\n<nonce_str>123</nonce_str><test><![CDATA[A<&]]></test><sign>{}</sign>\n</xml>",
        request["sign"]
    )
    .into_bytes();
    let original = body.clone();
    let client = pay_with(move |r| {
        assert_eq!(r.body, original);
        HttpResponse::new(
            StatusCode::OK,
            b"<xml><return_code>SUCCESS</return_code></xml>".as_slice(),
        )
    });
    client
        .v2_post_xml("/test", body, V2ResponseSignature::EndpointOmitsSignature)
        .await
        .unwrap();
    let client = pay_with(|r| {
        assert!(r.body.is_empty());
        assert_eq!(r.method, Method::GET);
        assert_eq!(r.url.path(), "/appauth/getaccesstoken");
        let query = r.url.query_pairs().into_owned().collect();
        merchant().verify_v2(&query, V2Algorithm::Md5).unwrap();
        HttpResponse::new(
            StatusCode::OK,
            br#"{"retcode":0,"access_token":"test"}"#.as_slice(),
        )
    });
    assert_eq!(
        client.v2_app_auth::<Value>(V2Fields::new()).await.unwrap()["access_token"],
        "test"
    );
    for path in [
        "/papay/entrustweb",
        "/papay/h5entrustweb",
        "/papay/partner/entrustweb",
        "/papay/partner/h5entrustweb",
    ] {
        let url = client
            .v2_signed_url(path, fields(&[("field", "abc+?=1")]))
            .unwrap();
        let fields = url.query_pairs().into_owned().collect();
        merchant().verify_v2(&fields, V2Algorithm::Md5).unwrap();
    }
    assert!(client.v2_signed_url("/v3/pay", V2Fields::new()).is_err());
    assert!(client
        .v2_signed_url("/papay/entrustweb?x=1", V2Fields::new())
        .is_err());
    let rejected = pay_with(|_| HttpResponse::new(StatusCode::OK, br#"{"retcode":-1}"#.as_slice()));
    assert_eq!(
        rejected.v2_app_auth::<Value>(V2Fields::new()).await,
        Err(PayError::Rejected)
    );
}

#[test]
fn ambiguous_legacy_xml_is_never_used_as_a_signed_field_map() {
    for invalid in [
        "<xml><x>1</x><x>2</x></xml>",
        "<xml><x><y/></x></xml>",
        "<xml><x type='1'>0</x></xml>",
        "<!DOCTYPE xml [<!ENTITY foo 'bar'>]><xml><x>&foo;</x></xml>",
        "<xml><x xmlns='urn:x'>value</x></xml>",
    ] {
        assert_eq!(
            legacy::parse_xml(invalid.as_bytes(), &["xml"]),
            Err(PayError::InvalidMessage)
        );
    }
    let values = fields(&[("field", "line\r\n<>&0")]);
    assert_eq!(
        legacy::parse_xml(&legacy::xml(&values).unwrap(), &["xml"]).unwrap(),
        values
    );
}

#[test]
fn invocation_configs_and_qr_schemes_sign_their_distinct_wire_fields() {
    use md5::{Digest, Md5};

    let m = merchant();
    let bridge = m.bridge_config("p", "wxid", PaySignType::Rsa).unwrap();
    let sdk = m.sdk_config("p", "wxid", PaySignType::Rsa).unwrap();
    let mini = m.mini_app_config("p", "wxid", PaySignType::Rsa).unwrap();
    for (value, time_field) in [
        (&bridge, "timeStamp"),
        (&mini, "timeStamp"),
        (&sdk, "timestamp"),
    ] {
        let time = value[time_field].as_str().unwrap();
        let nonce = value["nonceStr"].as_str().unwrap();
        verify_merchant_signature(
            format!("wxid\n{time}\n{nonce}\nprepay_id=p\n").as_bytes(),
            value["paySign"].as_str().unwrap(),
        );
    }
    assert!(sdk.get("timeStamp").is_none());
    assert_ne!(bridge["nonceStr"], mini["nonceStr"]);
    let app = m.app_config("p", "wxid").unwrap();
    let timestamp = app["timestamp"].as_u64().unwrap();
    let nonce = app["noncestr"].as_str().unwrap();
    let signature = app["sign"].as_str().unwrap();
    assert!(timestamp > 0);
    assert_eq!(nonce.len(), 32);
    assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(
        app,
        json!({
            "appid": "wxid",
            "partnerid": MCH,
            "prepayid": "p",
            "noncestr": nonce,
            "timestamp": timestamp,
            "package": "Sign=WXPay",
            "sign": signature,
        })
    );
    verify_merchant_signature(
        format!("wxid\n{timestamp}\n{nonce}\np\n").as_bytes(),
        signature,
    );
    let product_id = "产品 & 42";
    let url = m.native_product_url(product_id, "wxid").unwrap();
    assert_eq!(url.scheme(), "weixin");
    assert_eq!(url.host_str(), Some("wxpay"));
    assert_eq!(url.path(), "/bizpayurl");
    assert_eq!(url.query_pairs().count(), 6);
    let params: V2Fields = url.query_pairs().into_owned().collect();
    let nonce = &params["nonce_str"];
    let timestamp = &params["time_stamp"];
    assert!(!nonce.is_empty());
    assert!(timestamp.parse::<u64>().unwrap() > 0);
    let message = format!(
        "appid={}&mch_id={}&nonce_str={nonce}&product_id={}&time_stamp={timestamp}&key={V2_KEY}",
        params["appid"], params["mch_id"], params["product_id"]
    );
    let signature = hex::encode_upper(Md5::digest(message.as_bytes()));
    assert_eq!(
        params,
        fields(&[
            ("appid", "wxid"),
            ("mch_id", MCH),
            ("nonce_str", nonce),
            ("product_id", product_id),
            ("time_stamp", timestamp),
            ("sign", &signature),
        ])
    );
    let code = "weixin://wxpay/bizpayurl?pr=A+B&x=1";
    let params: V2Fields = Merchant::native_code_url(code)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    assert_eq!(params, fields(&[("sr", code)]));
}

#[test]
fn v2_invocation_configs_sign_time_stamp_and_emit_distinct_fields() {
    use md5::{Digest, Md5};
    use ring::hmac;

    let merchant = merchant();
    for (algorithm, sign_type) in [
        (PaySignType::Md5, "MD5"),
        (PaySignType::HmacSha256, "HMAC-SHA256"),
    ] {
        let bridge = merchant
            .bridge_config("wx-prepay-fixture", "wx-test-app", algorithm)
            .unwrap();
        let mini_app = merchant
            .mini_app_config("wx-prepay-fixture", "wx-test-app", algorithm)
            .unwrap();
        let sdk = merchant
            .sdk_config("wx-prepay-fixture", "wx-test-app", algorithm)
            .unwrap();
        for (config, timestamp_field) in [
            (bridge, "timeStamp"),
            (mini_app, "timeStamp"),
            (sdk, "timestamp"),
        ] {
            let timestamp = config[timestamp_field].as_str().unwrap();
            assert!(timestamp.parse::<u64>().unwrap() > 0);
            let nonce = config["nonceStr"].as_str().unwrap();
            assert_eq!(nonce.len(), 32);
            assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));

            // The signed field is timeStamp even when the JS-SDK returns timestamp.
            let app_id = config["appId"].as_str().unwrap();
            let package = config["package"].as_str().unwrap();
            let returned_sign_type = config["signType"].as_str().unwrap();
            let message = format!(
                "appId={app_id}&nonceStr={nonce}&package={package}\
                 &signType={returned_sign_type}&timeStamp={timestamp}&key={V2_KEY}"
            );
            let signature = match algorithm {
                PaySignType::Md5 => hex::encode_upper(Md5::digest(message.as_bytes())),
                PaySignType::HmacSha256 => {
                    let key = hmac::Key::new(hmac::HMAC_SHA256, V2_KEY.as_bytes());
                    hex::encode_upper(hmac::sign(&key, message.as_bytes()).as_ref())
                }
                PaySignType::Rsa => unreachable!("only v2 algorithms are tested here"),
            };
            assert_eq!(
                config,
                json!({
                    "appId": "wx-test-app",
                    (timestamp_field): timestamp,
                    "nonceStr": nonce,
                    "package": "prepay_id=wx-prepay-fixture",
                    "signType": sign_type,
                    "paySign": signature,
                })
            );
        }
    }
}

#[tokio::test]
async fn production_v2_transport_presents_the_merchant_identity_to_a_loopback_peer() {
    use rustls::{
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        server::WebPkiClientVerifier,
    };
    use std::{
        io::{BufRead, BufReader, Read, Write},
        time::Duration,
    };

    // Only the local fixture CA is trusted by this simulated WeChat Pay server.
    let ca_pem = include_str!("fixtures/loopback-ca.pem");
    let der = |pem: &str| CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der(ca_pem)).unwrap();
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();
    let tls = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![der(PLATFORM_CERT)],
            PrivateKeyDer::from_pem_slice(PLATFORM_KEY.as_bytes()).unwrap(),
        )
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let root = reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap();
    let client = Pay::from_builder(merchant(), &origin, || {
        reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(root.clone())
    })
    .unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        tokio::task::spawn_blocking(move || {
            let socket = socket.into_std().unwrap();
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            socket.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            let conn = rustls::ServerConnection::new(Arc::new(tls)).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, socket);
            {
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line, "POST /fixture/v2 HTTP/1.1\r\n");
                let mut length = None;
                loop {
                    line.clear();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" { break; }
                    let (name, value) = line.split_once(':').unwrap();
                    if name.eq_ignore_ascii_case("content-length") { length = Some(value.trim().parse::<usize>().unwrap()); }
                }
                let mut body = vec![0; length.unwrap()]; reader.read_exact(&mut body).unwrap();
                merchant().verify_v2(&legacy::parse_xml(&body, &["xml"]).unwrap(), V2Algorithm::HmacSha256).unwrap();
            }
            assert_eq!(stream.conn.peer_certificates().unwrap()[0], der(CERT));
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/xml\r\nConnection: close\r\n\r\n", LEGACY_RESPONSE.len()).unwrap();
            stream.write_all(LEGACY_RESPONSE).unwrap(); stream.flush().unwrap();
        }).await.unwrap();
    });
    let response = client
        .v2_post("/fixture/v2", fields(&[("sign_type", "HMAC-SHA256")]))
        .await;
    server.await.unwrap();
    assert_eq!(response.unwrap()["transaction_id"], "order1");
}

#[tokio::test]
async fn v2_get_and_bill_preserve_the_endpoint_response_format() {
    let client = pay_with(|r| {
        assert_eq!(r.method, Method::GET);
        let query = r.url.query_pairs().into_owned().collect();
        merchant()
            .verify_v2(&query, V2Algorithm::HmacSha256)
            .unwrap();
        HttpResponse::new(StatusCode::OK, LEGACY_RESPONSE)
    });
    let result = client
        .v2_get(
            "/papay/entrustweb",
            fields(&[("sign_type", "HMAC-SHA256")]),
            V2ResponseSignature::Required,
        )
        .await
        .unwrap();
    assert_eq!(result["transaction_id"], "order1");
    let client = pay_with(|r| {
        assert_eq!(r.url.path(), "/pay/downloadbill");
        merchant()
            .verify_v2(
                &legacy::parse_xml(&r.body, &["xml"]).unwrap(),
                V2Algorithm::Md5,
            )
            .unwrap();
        HttpResponse::new(StatusCode::OK, b"csv-header\nvalue\n".as_slice())
    });
    assert_eq!(
        client
            .v2_bill("/pay/downloadbill", V2Fields::new())
            .await
            .unwrap()
            .body,
        b"csv-header\nvalue\n"
    );
}

#[tokio::test]
async fn v3_bill_checks_signed_metadata_and_the_uncompressed_csv_digest() {
    use async_compression::tokio::write::GzipEncoder;
    use ring::digest;
    use tokio::io::AsyncWriteExt;

    const CSV: &[u8] = b"csv-header\nvalue\n";
    const APPLICATION: &str = "/v3/bill/tradebill";
    const DOWNLOAD: &str = "/v3/billdownload/file?token=one%2Btwo%3D";

    for compressed in [false, true] {
        let query = if compressed {
            &[("tar_type", "GZIP")][..]
        } else {
            &[]
        };
        let mut encoder = GzipEncoder::new(Vec::new());
        encoder.write_all(CSV).await.unwrap();
        encoder.shutdown().await.unwrap();
        let wire = if compressed {
            encoder.into_inner()
        } else {
            CSV.to_vec()
        };
        let client = pay_with(move |request| {
            assert_eq!(request.method, Method::GET);
            if request.url.path() == APPLICATION {
                let target = if compressed {
                    "/v3/bill/tradebill?tar_type=GZIP"
                } else {
                    APPLICATION
                };
                check_authorization(&request, target, b"");
                signed_response(&serde_json::to_vec(&json!({
                    "hash_type": "SHA1",
                    "hash_value": hex::encode(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, CSV)),
                    "download_url": format!("https://api.mch.weixin.qq.com{DOWNLOAD}"),
                })).unwrap())
            } else {
                check_authorization(&request, DOWNLOAD, b"");
                HttpResponse::new(StatusCode::OK, wire.clone())
            }
        });
        let mut file = Vec::new();
        client
            .v3_bill_to(APPLICATION, query, &mut file)
            .await
            .unwrap();
        assert_eq!(file, CSV);
    }

    let metadata = |url: &str| {
        serde_json::to_vec(&json!({
        "hash_type": "SHA1", "hash_value": "0000000000000000000000000000000000000000", "download_url": url,
    })).unwrap()
    };
    let client = pay_with(move |request| {
        assert_eq!(request.url.path(), APPLICATION);
        signed_response(&metadata(
            "https://elsewhere.invalid/v3/billdownload/file?token=one",
        ))
    });
    assert_eq!(
        client.v3_bill_to(APPLICATION, &[], &mut Vec::new()).await,
        Err(PayError::InvalidRequest)
    );
    let client = pay_with(move |request| {
        if request.url.path() == APPLICATION {
            signed_response(&metadata(DOWNLOAD))
        } else {
            HttpResponse::new(StatusCode::OK, CSV)
        }
    });
    assert_eq!(
        client.v3_bill_to(APPLICATION, &[], &mut Vec::new()).await,
        Err(PayError::BillDigestMismatch)
    );
    let client = pay_with(move |request| {
        assert_eq!(request.url.path(), APPLICATION);
        HttpResponse::new(StatusCode::OK, metadata(DOWNLOAD))
    });
    assert_eq!(
        client.v3_bill_to(APPLICATION, &[], &mut Vec::new()).await,
        Err(PayError::InvalidSignature)
    );
}

#[tokio::test]
async fn platform_certificate_download_authenticates_response_and_matches_serial() {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};

    // Canonical serial from `openssl x509 -noout -serial`, without ASN.1 padding.
    let serial = "D1234567";
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, V3_KEY).unwrap());
    let mut ciphertext = PLATFORM_CERT.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*b"fixture-cert"),
        Aad::from(b"certificate"),
        &mut ciphertext,
    )
    .unwrap();
    let payload = json!({"data": [{
        "serial_no": serial,
        "encrypt_certificate": {
            "algorithm": "AEAD_AES_256_GCM", "associated_data": "certificate",
            "nonce": "fixture-cert", "ciphertext": STANDARD.encode(ciphertext),
        }
    }]});

    for (wrong_serial, signed, expected) in [
        (false, true, Ok(())),
        (true, true, Err(PayError::InvalidMessage)),
        (false, false, Err(PayError::InvalidSignature)),
    ] {
        let mut payload = payload.clone();
        if wrong_serial {
            payload["data"][0]["serial_no"] = json!("BEEF");
        }
        let client = pay_with(move |request| {
            check_authorization(&request, "/v3/certificates", b"");
            let body = serde_json::to_vec(&payload).unwrap();
            if signed {
                signed_response(&body)
            } else {
                HttpResponse::new(StatusCode::OK, body)
            }
        });
        assert_eq!(
            client.fetch_platform_certificates().await.map(|certs| {
                assert_eq!(certs.len(), 1);
                assert_eq!(certs[0].serial, serial);
                assert_eq!(certs[0].pem, PLATFORM_CERT);
            }),
            expected,
        );
    }
}

fn encrypted_bill_part(sequence: usize, url: &str, key: &[u8], nonce: &str, digest: &str) -> Value {
    use rsa::{pkcs8::DecodePublicKey, PublicKey};
    use x509_cert::der::Encode;

    let cert = Certificate::from_pem(CERT).unwrap();
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();
    let wrapped = PublicKey::from_public_key_der(&spki)
        .unwrap()
        .oaep_encrypt::<sha1::Sha1>(key)
        .unwrap();
    json!({
        "bill_sequence": sequence,
        "download_url": url,
        "encrypt_key": STANDARD.encode(wrapped),
        "nonce": nonce,
        "hash_type": "SHA1",
        "hash_value": digest,
    })
}

#[tokio::test]
async fn encrypted_ecommerce_bill_downloads_in_parallel_and_merges_verified_parts_in_order() {
    use bytes::Bytes;
    use http_body::Frame;
    use http_body_util::StreamBody;
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    use std::time::Duration;
    use tokio::sync::Barrier;

    use crate::kernel::StreamingResponse;

    const APPLY: &str = "/v3/ecommerce/bill/fundflowbill?bill_date=2025-01-02&account_type=ALL&algorithm=AEAD_AES_256_GCM";
    const FIRST: &str = "/v3/bill/downloadurl?token=first%2B%3D";
    const SECOND: &str = "/v3/billdownload/file?token=second%2F";
    const NONCE: &str = "billnonce123";

    struct SplitBill {
        manifest: Vec<u8>,
        second: Vec<u8>,
        started: Barrier,
    }

    #[async_trait::async_trait]
    impl Transport for SplitBill {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
            assert_eq!(request.method, Method::GET);
            check_authorization(&request, APPLY, b"");
            Ok(signed_response(&self.manifest))
        }

        async fn send_stream(&self, request: HttpRequest) -> Result<StreamingResponse, ApiError> {
            assert_eq!(request.method, Method::GET);
            assert_eq!(request.headers["accept"], "application/json");
            let (target, data) = match request.url.path() {
                "/v3/bill/downloadurl" => (
                    FIRST,
                    hex::decode("710790e47790c932260c2341e114f4e12fdb1cfda349").unwrap(),
                ),
                "/v3/billdownload/file" => (SECOND, self.second.clone()),
                path => panic!("unexpected download path {path}"),
            };
            check_authorization(&request, target, b"");
            self.started.wait().await;
            let frames = data
                .chunks(8193)
                .map(|chunk| Ok(Frame::data(Bytes::copy_from_slice(chunk))))
                .collect::<Vec<Result<_, ApiError>>>();
            Ok(StreamingResponse::new(http::Response::new(
                StreamBody::new(futures_util::stream::iter(frames)),
            )))
        }
    }

    let plaintext: Vec<u8> = (0..65539).map(|i| (i % 251) as u8).collect();
    // A different key for each part; compare the multichunk tag with OpenSSL.
    let aes_key = b"1123456789abcdef0123456789abcdef";
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, aes_key).unwrap());
    let mut second = plaintext.clone();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*b"billnonce123"),
        Aad::empty(),
        &mut second,
    )
    .unwrap();
    assert_eq!(
        hex::encode(&second[plaintext.len()..]),
        "29be57edeebc07ec0f550b562dc90866"
    );
    let manifest = json!({
        "download_bill_count": 2,
        "download_bill_list": [
            encrypted_bill_part(2, SECOND, aes_key, NONCE, "1ffeb515f7b2e0b60fbbc28ab24961d6589ec3da"),
            encrypted_bill_part(1, &format!("https://api.mch.weixin.qq.com{FIRST}"), V3_KEY, NONCE, "271ac93c44ac198d92e706c6d6f1d84aefcfa337"),
        ],
    });
    let client = Pay::new(merchant())
        .unwrap()
        .with_transport(Arc::new(SplitBill {
            manifest: serde_json::to_vec(&manifest).unwrap(),
            second,
            started: Barrier::new(2),
        }));
    let mut out = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        client.v3_ecommerce_bill_to("2025-01-02", EncryptedBillOptions::default(), &mut out),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(out, [b"first\n".as_slice(), &plaintext].concat());
}

#[tokio::test]
async fn encrypted_sub_merchant_bill_checks_sm4_tag_and_gzip_plaintext_digest() {
    const APPLY: &str = "/v3/bill/sub-merchant-fundflowbill?sub_mchid=1900012345&bill_date=2025-01-02&account_type=FEES&algorithm=SM4_GCM&tar_type=GZIP";
    const FILE: &str = "/v3/billdownload/file?token=abc";
    let part = encrypted_bill_part(
        1,
        FILE,
        b"cbf063b0b33781c3",
        "a8607ef79034c49c",
        "be584ced321a5d6e2e3d033d99cdcd6e2c292eb4",
    );
    // OpenSSL SM4-GCM vector with a 16-byte text nonce, empty AAD and a gzip payload.
    let sealed = hex::decode(concat!(
        "c252f9a3cb6b05a3bad3586a561d141dc8e2e893a5b75032671a8b972485256b2b298be993c69b6ea7768c9d6211",
        "34fc8646f10981750b"
    )).unwrap();
    for (case, expected) in [
        ("valid", Ok(())),
        ("bad tag", Err(PayError::Crypto)),
        ("bad digest", Err(PayError::BillDigestMismatch)),
        ("unsigned manifest", Err(PayError::InvalidSignature)),
        ("cross-origin download", Err(PayError::InvalidRequest)),
        ("duplicate sequence", Err(PayError::InvalidMessage)),
        ("part count mismatch", Err(PayError::InvalidMessage)),
    ] {
        let mut part = part.clone();
        let mut sealed = sealed.clone();
        match case {
            "bad tag" => *sealed.last_mut().unwrap() ^= 1,
            "bad digest" => part["hash_value"] = json!("00".repeat(20)),
            "cross-origin download" => {
                part["download_url"] = json!(format!("https://other.test{FILE}"))
            }
            _ => (),
        }
        let manifest = json!({
            "download_bill_count": if matches!(case, "duplicate sequence" | "part count mismatch") { 2 } else { 1 },
            "download_bill_list": if case == "duplicate sequence" { vec![part.clone(), part] } else { vec![part] },
        });
        let client = pay_with(move |request| {
            assert_eq!(request.method, Method::GET);
            if request.url.path() == "/v3/bill/sub-merchant-fundflowbill" {
                check_authorization(&request, APPLY, b"");
                let body = serde_json::to_vec(&manifest).unwrap();
                return if case == "unsigned manifest" {
                    HttpResponse::new(StatusCode::OK, body)
                } else {
                    signed_response(&body)
                };
            }
            assert!(matches!(case, "valid" | "bad tag" | "bad digest"));
            check_authorization(&request, FILE, b"");
            HttpResponse::new(StatusCode::OK, sealed.clone())
        });
        let mut out = Vec::new();
        let options = EncryptedBillOptions {
            encryption: BillEncryption::Sm4Gcm,
            gzip: true,
        };
        let result = client
            .v3_sub_merchant_bill_to(
                "1900012345",
                "2025-01-02",
                FundFlowAccount::Fees,
                options,
                &mut out,
            )
            .await;
        assert_eq!(result, expected, "{case}");
        if expected.is_ok() {
            assert_eq!(out, b"col1,col2\nalpha,42\n");
        } else {
            assert!(out.is_empty(), "{case} wrote output");
        }
    }
}

#[tokio::test]
async fn complaint_image_preserves_encoded_path_and_requires_valid_signatures_if_present() {
    const TARGET: &str = "/v3/merchant-service/images/one%2Btwo%3D";
    const IMAGE: &[u8] = b"\x89PNG\x00";
    let client = pay_with(|request| {
        check_authorization(&request, TARGET, b"");
        assert_eq!(request.headers["accept"], "*/*");
        HttpResponse::new(StatusCode::OK, IMAGE)
    });
    let mut response = client.v3_complaint_image(TARGET).await.unwrap();
    assert_eq!(response.next_chunk().await.unwrap().unwrap(), IMAGE);

    let client = pay_with(|request| {
        check_authorization(&request, TARGET, b"");
        let mut response = signed_response(IMAGE);
        response.body[0] = 0;
        response
    });
    assert_eq!(
        client.v3_complaint_image(TARGET).await.unwrap_err(),
        PayError::InvalidSignature
    );
}

#[tokio::test]
async fn file_upload_signs_the_exact_metadata_in_the_streamed_multipart() {
    use futures_util::TryStreamExt;
    use ring::digest;

    use crate::kernel::UploadBody;

    const TARGET: &str = "/v3/merchant/media/upload";
    const FILENAME: &str = "bill-fixture.xml";
    struct FileFixture;
    #[async_trait::async_trait]
    impl Transport for FileFixture {
        async fn send(&self, _: HttpRequest) -> Result<HttpResponse, ApiError> {
            unreachable!("local files must use the streaming transport")
        }

        async fn send_upload(
            &self,
            request: HttpRequest<UploadBody>,
        ) -> Result<HttpResponse, ApiError> {
            let metadata = serde_json::to_vec(&json!({
                "filename": FILENAME,
                "sha256": hex::encode(digest::digest(&digest::SHA256, LEGACY_RESPONSE)),
            }))
            .unwrap();
            assert_eq!(request.method, Method::POST);
            check_authorization(&request, TARGET, &metadata);
            let UploadBody::Multipart(form) = request.body else {
                unreachable!()
            };
            let body = form
                .into_stream()
                .try_fold(Vec::new(), |mut bytes, chunk| async move {
                    bytes.extend_from_slice(&chunk);
                    Ok(bytes)
                })
                .await
                .unwrap();
            assert!(body
                .windows(metadata.len())
                .any(|window| window == metadata));
            assert!(body
                .windows(LEGACY_RESPONSE.len())
                .any(|window| window == LEGACY_RESPONSE));
            Ok(signed_response(br#"{"media_id":"offline-media"}"#))
        }
    }

    let client = Pay::new(merchant())
        .unwrap()
        .with_transport(Arc::new(FileFixture));
    let file =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/pay/fixtures/v2-response.xml");
    let uploaded = client
        .upload_media_file(TARGET, file, FILENAME, "application/xml", None)
        .await
        .unwrap();
    assert_eq!(uploaded.body, br#"{"media_id":"offline-media"}"#);
}
