# Integrate wekit into a Rust service

Start with the [product selector and installation example](../README.md#choose-the-product).
This guide shows which credentials to supply, which client to call, and where
your application handles state. For PHP method equivalents, see the
[EasyWeChat migration notes](upstream.md).

## Match the guide to your version

This guide follows the repository's `main` branch. Check the
[versioned Rust API docs](https://docs.rs/wekit) for the crate in your lockfile.
The [0.1.0 release](https://docs.rs/wekit/0.1.0/wekit/) supports the README
quickstart and `serve_http`. These APIs require newer source than 0.1.0:

| API on `main` | When to use it |
| --- | --- |
| `serve_http_with` on `CallbackServer`, `WorkServer`, and `OpenWorkServer` | Await asynchronous callback handling before acknowledging. Pay's existing HTTP adapters already take an async handler. |
| `official_account::Config::with_api_base`, also re-exported by `mini_app` | Select a trusted alternate HTTPS API base for direct Official Account or Mini Program integrations. |
| `OpenWork::server_with_callback_configs` | Use different callback tokens or AES keys for the provider URL challenge and suite events. |
| `PayError::V2Business` | Read the business error code from a verified Pay v2 XML failure. |

If you need an API from `main` before a crate release, use a Git dependency
pinned to a reviewed revision.

## Official Account

Create one `OfficialAccount` per AppID and reuse it. `OfficialAccount::new`
selects stable application tokens. For legacy tokens, call
`OfficialAccount::from_config` with a `Config::new(app_id, Some(secret))?`;
`Config::new` defaults to `TokenMode::Legacy`. Stable-token refresh normally
happens on demand. Use `refresh_stable_access_token` when you intend to force
rotation.

- **Business APIs:** Start with `account.client()`. The [README example](../README.md#example-call-an-official-account-endpoint)
  calls the follower-list endpoint using the application token.
- **Web OAuth:** Use `account.oauth()?.authorize_url` with the appropriate
  scope. Generate and bind a fresh `state` to the browser session. On redirect,
  pass the returned code and state and your stored state to `exchange_callback`.
  Use that user's OAuth token for `user_info`, if the scope allows it.
- **JS-SDK:** Call `account.js_sdk_config` with the browser page URL, excluding
  its fragment. Call it separately for pages with different path or query values.

For a trusted alternate API host, set `Config::with_api_base` before calling
`from_config` on Official Account or Mini Program. It changes the host for API
requests and credential exchanges. Browser OAuth keeps its WeChat URL.

## Mini Program

Use `MiniApp::new(app_id, secret)` for direct integration. It defaults to
legacy application tokens for business APIs. On your server, exchange
[`wx.login` codes](https://developers.weixin.qq.com/miniprogram/dev/server/API/user-login/api_code2session)
and [phone-number codes](https://developers.weixin.qq.com/miniprogram/dev/server/API/user-info/phone-number/api_getphonenumber)
through separate handlers:

```rust
use wekit::{kernel::ApiError, mini_app::MiniApp};

async fn login(app: &MiniApp, login_code: &str) -> Result<String, ApiError> {
    let session = app.code_to_session(login_code).await?;
    Ok(session.open_id().to_owned())
}

async fn phone(app: &MiniApp, phone_code: &str) -> Result<serde_json::Value, ApiError> {
    app.get_phone_number(phone_code).await
}
```

Bind the returned OpenID to your own application session. Keep the WeChat
session key on the server; `Session::decrypt` uses it with the configured AppID
to validate legacy encrypted data. For a delegated Mini Program, build the app
through `OpenPlatform` so code exchange uses the component credentials and
business requests use the authorizer credentials.

## WeCom

Use the corporation ID and the self-built application's secret with
`Work::new`, or use `Work::from_config` with `WorkConfig` to also configure the
agent ID and app callback credentials. The token's application and its
permissions determine which data the client can read. For example, list
[visible department IDs](https://developer.work.weixin.qq.com/document/path/95406):

```rust
use wekit::{kernel::ApiError, work::Work};

async fn departments(work: &Work) -> Result<serde_json::Value, ApiError> {
    work.client()?
        .get("/cgi-bin/department/simplelist", &[])
        .await
}
```

Use `Work::configured_server` for the app callback or `Work::bot_server` for
an intelligent bot's JSON route. WeCom app callbacks use the CorpID as the
encrypted receiver; intelligent bots use an empty receiver. For agent JS-SDK
signing, supply the agent ID matching the application secret. With the default
ticket fetcher, WeCom selects the agent from the API token.

## WeChat Open Platform

1. Construct `OpenPlatform` with the component AppID, secret, callback token,
   and AES key. For persistence across restarts, supply `with_ticket_store`
   and `with_authorizer_store`; the default stores are in memory.
2. Mount `platform.server().serve_http` on the authorization callback route.
   It stores verified `component_verify_ticket` pushes. Receive a ticket
   before requesting a component token or a pre-authorization URL.
3. Use `create_pre_authorization_url` to start authorization. On return,
   correlate the redirect with your installation session, or use the code
   from a verified authorization event. Exchange the
   [authorization code](https://developers.weixin.qq.com/doc/oplatform/openApi/ticket-token/api_getauthorizerrefreshtoken)
   with `platform.authorization`. It installs the refresh credential in the
   configured `AuthorizerStore`.
4. Build the delegated Official Account or Mini Program with its authorized
   AppID. Reuse the resulting product instance for business calls.

```rust
use wekit::{kernel::ApiError, official_account::OfficialAccount, open_platform::OpenPlatform};

async fn connect_official_account(
    platform: &OpenPlatform,
    verified_authorization_code: &str,
) -> Result<OfficialAccount, ApiError> {
    let authorization = platform.authorization(verified_authorization_code).await?;
    platform.official_account_with_refresh_token(
        authorization.app_id(),
        authorization.refresh_token(),
    )
}
```

`platform.client()` is for component endpoints. If you obtain a new refresh
credential outside `authorization`, use `replace_authorizer_refresh_token`
and rebuild the delegated app: an earlier token argument is only a seed for
an empty store. Your service handles revocation and coordinates refreshes or
cache invalidation across processes when needed.

## WeCom service provider

1. Make a separate `OpenWork` from `OpenWorkConfig` for each SuiteID. Pass a
   suite-scoped `SuiteTicketStore` through `with_suite_tickets` to survive restarts.
2. Mount `OpenWork::server` to receive a verified `suite_ticket`. If the portal
   configures different challenge and event credentials, use
   `server_with_callback_configs`: the GET challenge receiver is the provider
   CorpID and the POST receiver is the SuiteID.
3. Get a `pre_auth_code` and generate an installation URL with
   `authorization_url`. Check the browser redirect's `state` before exchanging
   its `auth_code`, or take `auth_code` from the verified `create_auth` event.
   Coordinate both routes if enabled: the code is single-use.
4. Use `exchange_authorization_v2` for the [current permanent-code endpoint](https://developer.work.weixin.qq.com/document/path/100776).
   Store the authorized CorpID and permanent code securely. Use
   `authorized_corp` to restore the authorized client after a restart.

```rust
use wekit::{kernel::ApiError, open_work::OpenWork};

async fn read_authorized_departments(
    app: &OpenWork,
    corp_id: &str,
    permanent_code: &str,
) -> Result<serde_json::Value, ApiError> {
    let corp = app.authorized_corp(corp_id, permanent_code)?;
    corp.client()
        .get("/cgi-bin/department/simplelist", &[])
        .await
}
```

Reuse `AuthorizedCorp` to keep its token and JS-SDK ticket caches.
Use `provider_client()` for provider APIs and `suite_client()` for suite APIs.
Use the authorized corporation's client for business APIs on its behalf.

## WeChat Pay

Configure `Merchant::from_pem` with the merchant ID, merchant RSA private key
and certificate PEM contents, and API v3 key bytes. Add WeChat Pay's trusted
public key and key ID with `with_platform_public_key`, or add a trusted
platform certificate with `with_platform_certificate`. Use `Pay::new(merchant)`
for signed requests. A [direct merchant order query](https://pay.weixin.qq.com/doc/v3/merchant/4012791900)
looks like this:

```rust
use wekit::pay::{Pay, PayError};

async fn example_order(pay: &Pay, merchant_id: &str) -> Result<serde_json::Value, PayError> {
    pay.get(
        "/v3/pay/transactions/out-trade-no/order-123",
        &[("mchid", merchant_id)],
    )
    .await
}
```

- **Notifications:** Pass the original HTTP request to `Merchant::serve_v3_http`
  or pass the original headers and body bytes to `Merchant::notification` in a
  manual adapter. Verify the event matches the expected merchant, order, amount, and
  state before updating your own records. Deduplicate v3 deliveries by the
  envelope `id`. Acknowledge only after a durable write or a known duplicate.
  For classic signed v2 and legacy XML-GCM, use their respective adapters:
  `serve_v2_http` and `serve_xml_event_http`. Query the API to confirm an old
  ECB refund notification; its decoded fields are unauthenticated.
- **Bills:** Use `v3_bill_to` for regular v3 bills and `v3_ecommerce_bill_to`
  or `v3_sub_merchant_bill_to` for encrypted fund-flow bills. Write to a
  temporary destination, flush it, and publish it only after success.
- **Failures:** The SDK does not retry Pay calls automatically. After an
  ambiguous order or refund request failure, query its status before repeating
  the write. On `main`, `PayError::V2Business { code, .. }` exposes
  `code.as_str()` for signed v2 business failures with a supported `err_code`.

## Serve callbacks

Mount the callback server for your product, passing it the original query,
headers, and body via `http::Request<B>` with an `http-body` 1.x body. Return
the adapter's status, headers, and body. The adapter handles the configured
GET challenge and POST callbacks. For a manual route, use `webhook::read_post`
to collect the original POST bytes and pass them to the product verifier.

Configure the callback's wire format explicitly where it differs from the
default. For encrypted Official Account or Mini Program callbacks, supply the
AES key with `Config::with_callback` and set `require_encryption(true)`. The
plaintext signature authenticates the query without binding the POST body.

On `main`, `serve_http_with` runs the async handler only for an accepted
POST whose registered handlers all continue. Where the server manages
tickets, it stores them before calling your handler. For example, pass a
persistence function that commits or recognizes a duplicate before returning
`Ok(())`:

```rust
use std::future::Future;
use wekit::{
    callback::{CallbackError, CallbackReply, CallbackServer, Message},
    webhook::{HttpReply, WebhookError},
};

async fn callback<B, F>(
    server: &CallbackServer,
    request: http::Request<B>,
    persist: impl FnOnce(Message) -> F,
) -> Result<HttpReply, WebhookError<CallbackError>>
where
    B: http_body::Body<Data = bytes::Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    F: Future<Output = Result<(), CallbackError>>,
{
    server
        .serve_http_with(request, |message| async move {
            persist(message).await?;
            Ok(CallbackReply::Continue)
        })
        .await
}
```

Map storage failures to `CallbackError::HandlerFailed` and return a failed
HTTP response. This example needs direct dependencies on `http` 1,
`http-body` 1, and `bytes` 1. Pay handlers take the verified event and return
`Result<(), PayError>` to their adapter.

## Test without credentials

Inject a `Transport` to test the full product client against fixtures. This
example uses a fixed test token to isolate the business request; omit the
fixed provider and add a token-response fixture to test credential acquisition
too. Put the example in `tests/followers.rs` and add `async-trait`, `serde_json`,
and Tokio with `macros,rt-multi-thread` as development dependencies.

```rust
use std::sync::Arc;
use wekit::{
    kernel::{ApiError, FixedToken, HttpRequest, HttpResponse, Method, StatusCode, Transport},
    official_account::OfficialAccount,
};

struct FollowersFixture;

#[async_trait::async_trait]
impl Transport for FollowersFixture {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        assert_eq!(request.method, Method::GET);
        assert_eq!(request.url.path(), "/cgi-bin/user/get");
        assert_eq!(request.url.query(), Some("access_token=fixture-token"));
        Ok(HttpResponse::new(
            StatusCode::OK,
            br#"{"total":0,"count":0}"#.to_vec(),
        ))
    }
}

#[tokio::test]
async fn lists_followers_offline() -> Result<(), Box<dyn std::error::Error>> {
    let provider = Arc::new(FixedToken::new("fixture-token")?);
    let account = OfficialAccount::new("fixture-app", "fixture-secret")?
        .with_transport(Arc::new(FollowersFixture))?
        .with_token_provider(provider);
    let page: serde_json::Value = account.client().get("/cgi-bin/user/get", &[]).await?;
    assert_eq!(page["count"], 0);
    Ok(())
}
```

For API errors, match `ApiError::WeChat(code)` and consult the product's
documented codes. Use `ApiClient::execute_unchecked` when you need to inspect
the final non-Pay response; treat the headers and body as potentially sensitive.
See the [retry reference](upstream.md#retry-behavior) before enabling retries,
especially for writes or one-use codes. For more test cases, see the
[offline fixture inventory](upstream-methods.md).
