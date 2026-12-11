# Migrate from EasyWeChat to wekit

Use the [integration guide](integration.md) to set up a new Rust integration.
Use this page for behavior differences and the [method inventory](upstream-methods.md)
to look up a specific PHP method. Both migration references describe `main`.

Reference: [w7corp/easywechat 6.20.0](https://github.com/w7corp/easywechat/tree/6.20.0), commit
[`314b4f5`](https://github.com/w7corp/easywechat/commit/314b4f5b4b32f95b0ebd8beef4fa82cd20658910).
The upstream SDK is [MIT-licensed](https://github.com/w7corp/easywechat/blob/6.20.0/LICENSE).

| Upstream | Rust entry points | Protocol coverage |
| --- | --- | --- |
| [Kernel](https://github.com/w7corp/easywechat/tree/6.20.0/src/Kernel) | `kernel::{ApiClient, RequestOptions, RetryOptions, Multipart, TokenProvider, TokenCache, Transport}`, `callback::{CallbackConfig, CallbackServer}`, `webhook` | Origin-scoped HTTP, request defaults and overrides, JSON/XML/form/multipart, streaming uploads/downloads, data URLs and configurable retries; signature verification, AES framing, XML/JSON replies and ordered handlers. |
| [OfficialAccount](https://github.com/w7corp/easywechat/tree/6.20.0/src/OfficialAccount) | `official_account::{OfficialAccount, Config, TokenMode}`, `official_account::oauth::OAuth` | Legacy and stable application tokens, direct and delegated OAuth code exchange, refresh and user info, JS tickets and signing, plaintext and encrypted callbacks. |
| [MiniApp](https://github.com/w7corp/easywechat/tree/6.20.0/src/MiniApp) | `mini_app::{MiniApp, Session, Decryptor}` | Direct and component login exchange, application tokens, session-data signature and watermark validation, phone codes, XML/JSON callbacks. |
| [Work](https://github.com/w7corp/easywechat/tree/6.20.0/src/Work) | `work::{Work, WorkConfig, WorkServer}` | Corp tokens, agent and corp tickets, WeCom OAuth and QR login, verified corp and bot callbacks, contact and batch-job hooks. |
| [OpenPlatform](https://github.com/w7corp/easywechat/tree/6.20.0/src/OpenPlatform) | `open_platform::{OpenPlatform, TicketStore, AuthorizerStore}` | Encrypted authorization events, component ticket and token, pre-authorization URL and code, authorization exchange and refresh credential rotation, delegated OA/MiniApp factories and OAuth. |
| [OpenWork](https://github.com/w7corp/easywechat/tree/6.20.0/src/OpenWork) | `open_work::{OpenWork, OpenWorkConfig, SuiteTicketStore, AuthorizedCorp}` | Separate provider, suite and authorized-corp clients; installation and permanent code exchange; suite/corp OAuth, callbacks with different receiver rules, and corp/agent JS-SDK signing. |
| [Pay](https://github.com/w7corp/easywechat/tree/6.20.0/src/Pay) | `pay::{Pay, Merchant, Notification}` | API v3 RSA signing, certificate or public-key-ID verification, AES-GCM, signed multipart and verified certificate retrieval; v2 MD5/HMAC, signed XML and GETs, mTLS and legacy notifications; streamed bills and media; RSA-OAEP, Bridge/JS-SDK/MiniApp/App configuration and native payment URLs. |

## Retry behavior

| EasyWeChat 6.20.0 | Rust equivalent and differences |
| --- | --- |
| [`RetryableClient::retry`](https://github.com/w7corp/easywechat/blob/6.20.0/src/Kernel/HttpClient/RetryableClient.php#L15) with [`RequestUtil` defaults](https://github.com/w7corp/easywechat/blob/6.20.0/src/Kernel/HttpClient/RequestUtil.php#L37) | `ApiClient::retry(RetryOptions)` defaults to three retries and 1 s backoff with multiplier 2 and ±10% jitter. A valid `Retry-After` in seconds or HTTP-date form takes precedence over calculated backoff. |
| [Symfony `status_codes`](https://github.com/symfony/http-client/blob/6.4/Retry/GenericRetryStrategy.php) | `RetryOptions::status_codes` selects responses; `status_methods` restricts individual statuses to an allowlist of methods. The defaults allow any otherwise eligible method for 423, 425, 429, 502, 503; 500, 504, 507 and 510 allow only GET, HEAD, PUT, DELETE, OPTIONS and TRACE. |
| Symfony transport error rule (`0`) | `RetryOptions::transport_error_methods` defaults to the same six idempotent methods and is evaluated only when `retry_transport_errors` is enabled. Use `None` for any otherwise eligible method, or `Some(methods)` for an allowlist. Rust applies the method rule and per-request replay limits to all `ApiError::Transport` values, including DNS failures that Symfony's wrapper handles separately. |
| [`RetryableClient::retryUsing`](https://github.com/w7corp/easywechat/blob/6.20.0/src/Kernel/HttpClient/RetryableClient.php#L36) | `ApiClient::retry_using` lets a closure choose a delay or decline a retry. It receives the method, path, retry index, and either the error or response status and headers. It can inspect the full buffered body; streaming policies receive no body and cannot replay a stream already returned to the caller. |
| `http.retry` and `http.max_retries` in [OfficialAccount](https://github.com/w7corp/easywechat/blob/6.20.0/src/OfficialAccount/Application.php#L216) and [MiniApp](https://github.com/w7corp/easywechat/blob/6.20.0/src/MiniApp/Application.php#L151) | `Config::with_retry` configures each product's API client. Transient retries are off unless enabled; OAuth, login-code and credential exchanges use a separate client. With an authenticated client, `40014` and `42001` are handled before the transient strategy. A fresh, different token permits one replay and does not reset the transient retry budget. |
| Symfony method filters and rewindable bodies | Rust opts GET and HEAD in when a policy is enabled; other methods require `RequestOptions::allow_buffered_retry()` on the individual buffered request. Use `without_retries()` for one-use GETs. Uploads and built-in payment requests stay one-shot for transient failures. `with_read_retries` and the lower-level `RetryTransport` provide the earlier lightweight policy. |

For example, set `status_methods` to `BTreeMap::from([(StatusCode::SERVICE_UNAVAILABLE,
vec![Method::GET])])` with `status_codes: vec![StatusCode::SERVICE_UNAVAILABLE]`
to retry HTTP 503 on GET only. Omitting a status from `status_methods` removes
its method restriction; omitting it from `status_codes` disables its retries.

The [upstream retry fixtures](https://github.com/w7corp/easywechat/blob/6.20.0/tests/Kernel/HttpClient/RetryableClientTest.php)
exercise GET 500 and exhaustion. The Rust tests check the [default HTTP and
transport error method rules](../src/kernel/retry.rs) and [method filtering, write
opt-in, body-based retry, streaming headers, and replay boundaries](../src/kernel/client.rs).
[The shared product test](../src/official_account/protocol_tests.rs) checks retry scope.

## Public product methods reviewed

The [public-method inventory](upstream-methods.md) records Rust entry points,
offline evidence, and differences for individual EasyWeChat methods. The table
below summarizes product behavior and does not establish per-method coverage.

| Product | Upstream behaviors reviewed | Remaining differences or gaps |
| --- | --- | --- |
| Official Account | `getToken`, `getStableAccessToken`, `refresh`, `buildJsSdkConfig`, OAuth code/refresh/user info, message/event listeners, passive replies | Cache is in-process by default; providers can use shared storage. |
| MiniApp | `codeToSession`, `decryptSession`, `getPhoneNumber`, inherited access token and server, [business response failure checks](../src/mini_app/tests.rs) | Checked business responses prefer a nonzero `errcode`; a non-null top-level `error` without a code returns `ApiError::WeChatFailure`. The raw response remains available through `execute_unchecked`. |
| Work | Access-token refresh, `getTicket` and `getAgentTicket`, OAuth and QR login, `handle*` contact and batch filters, encrypted passive replies | Named callback helpers map to `WorkEvent` and callback predicates. |
| Open Platform | Verify ticket, component token and [forced refresh](../src/open_platform.rs), `getAuthorization`, `createPreAuthorizationCode`/`Url`, `refreshAuthorizerToken`, delegated `getOfficialAccount`/`getMiniApp` | Authorization and pre-authorization codes expose the full checked response. `refresh_authorizer_token_with_response` returns the full response and installs rotated credentials; `refresh_authorizer_token` returns the cached provider. A stored refresh token takes precedence over the seed. Custom component providers manage their own forced refresh. |
| OpenWork | Provider/suite/corp credentials, installation and permanent code, OAuth, all named suite `handle*` filters, challenge reply, [custom and encrypted suite replies](../src/open_work/server.rs) | Legacy paths remain available. For the current APIs, use `exchange_authorization_v2`, `authorization_v2`, and `OAuth::with_current_identity_endpoint`. `on_event_reply` supports an HTTP response or passive reply; ordinary observers keep the default acknowledgement. |
| Pay | v2/v3 request/signature, `uploadMedia`, `encrypt`/`decrypt`, payment invocation helpers, `handlePaid`/`handleRefunded`, [legacy XML-GCM HTTP adapter](../src/pay/notification.rs) | `request_v3_with_authorization` accepts a pre-signed JSON request and still verifies the response. Use an explicit `serve_xml_event_http` route for XML-GCM; it dispatches only authenticated inner fields. App `partnerid` remains a string, matching [WeChat OpenSDK's `partnerId` type](https://pay.weixin.qq.com/doc/v3/merchant/4013070351). |

### Offline evidence by product

| Product | Regression coverage |
| --- | --- |
| Official Account | [Token request shapes, JS-SDK signing, OAuth and callbacks](../src/official_account/protocol_tests.rs) |
| MiniApp | [Published session-decryption vector, login and phone code exchanges, and `error`/`errcode` precedence](../src/mini_app/tests.rs) |
| Work | [Corporate and agent tickets, OAuth, callback routing and encryption](../src/work/tests.rs) |
| Open Platform | [Component and authorizer token scopes, full refresh response, reauthorization races, and delegated login and OAuth](../src/open_platform/tests.rs) |
| OpenWork | [Provider, suite and corp credential scopes; installation and OAuth; challenge verification and encrypted replies](../src/open_work/tests.rs) |
| Pay | [Signature and encryption vectors, pre-signed requests, merchant mTLS, verified acknowledgements, and bill downloads](../src/pay/tests.rs) |

## Differences when migrating

- **Requests.** Use the product client with an endpoint path. The upstream
  product clients are generic; this crate likewise uses arbitrary paths and
  caller-selected response structs rather than a catalog of endpoint wrappers.
  Use `execute_unchecked` to inspect the final response from a non-Pay client
  if WeChat reports an error. Pay has separate v2 and v3 request methods.
- **Transport.** The default client requires HTTPS and declines redirects.
  For Official Account or MiniApp, `Config::with_api_base` selects a trusted
  HTTPS API base, such as [WeChat's disaster-recovery domain](https://developers.weixin.qq.com/doc/oplatform/developers/dev/api/).
  Business requests and credential exchanges use that base; OAuth browser URLs
  keep WeChat's authorization host.
  Buffered requests and checked downloads can replay once when WeChat explicitly
  rejects the token and the provider returns a different one. One-shot uploads
  are never replayed. See [retry behavior](#retry-behavior) for transient retry
  policies and write opt-in. Existing custom transports still work
  with buffered requests; override `send_stream` and `send_upload` to stream.
  Streamed downloads expose an `http-body` body, chunks, or `write_to` for an
  async writer. PHP-specific Symfony/PSR request, logging, and middleware APIs
  are replaced by Rust framework adapters and `Transport` implementations.
- **Storage.** The built-in cache is in-process; EasyWeChat's defaults use the
  filesystem. Keep custom token providers or persistent ticket stores when
  multiple processes share credentials. Open Platform `AuthorizerStore` keys
  refresh credentials by component and authorizer. It uses revision-based
  compare-and-set to keep a late refresh from overwriting a newer authorization.
  A distributed deployment that requires exactly one refresh request at a time
  should coordinate that request across processes. Revocation and callback
  deduplication are application policy, as is permanent-code persistence for OpenWork.
- **Callbacks and OAuth.** Frameworks that use `http` and `http-body` can pass
  the request directly to `serve_http`. Use `serve_http_with` for async
  application work after verification and registered handlers, such as
  persisting an authorization before acknowledging. Pay's notification
  adapters take the async handler directly. Manual integrations can parse into
  `CallbackQuery` and pass the original body to the verified decoder. Work and OpenWork
  challenges use encrypted `echostr`; Official Account and Mini Program
  challenges use a plaintext signature. That signature does not authenticate
  the POST body; require encryption when the endpoint is configured for it.
  The host application generates and stores OAuth `state` and passes it to the
  state-checking callback method.
  `OpenWork::server_with_callback_configs` accepts separate provider challenge
  and suite POST credentials while retaining automatic ticket persistence.
- **Pay.** Provision an initial trusted certificate or public key. The SDK can
  fetch and decrypt a verified certificate list for rotation; scheduling and
  deploying new trust anchors remain application responsibilities. The [ordinary
  v3 bill workflow](https://pay.weixin.qq.com/doc/v3/merchant/4013071238) checks
  the SHA-1 of the uncompressed bill against signed metadata. Use a temporary
  destination and publish the file only after `v3_bill_to` succeeds.
  `v3_ecommerce_bill_to` and `v3_sub_merchant_bill_to` implement the [encrypted
  fund-flow bill workflow](https://pay.weixin.qq.com/doc/v3/partner/4014314390):
  signed metadata, same-origin file requests, RSA-OAEP key unwrapping, AES-256-GCM
  or SM4-GCM, and SHA-1 on each uncompressed part. The SDK stages parts in the
  system temp directory and writes them in order after all parts pass verification.
  Allow temporary disk space for the verified bill and any compressed parts in
  flight. The Pay client uses RSA merchant credentials; SM2 authorization is
  outside this workflow. The default v3 file transport times out after 30 seconds
  connecting or waiting for data, allowing downloads to run longer while active.
  For other file endpoints with unsigned responses, `v3_download_file` makes the
  signed GET. Preserve original notification headers and body bytes.
  Checked v2 XML requests expose `PayError::V2Business { code, .. }` only for a
  verified `return_code=SUCCESS`, `result_code=FAIL` reply with a supported
  `err_code`. Read it explicitly with `code.as_str()`; for example, the
  [order-query API](https://pay.weixin.qq.com/wiki/doc/api/jsapi.php?chapter=9_2)
  distinguishes `ORDERNOTEXIST` from `SYSTEMERROR`. Unsigned failures remain
  `PayError::Rejected` and the SDK does not retry payment calls.
  Unauthenticated legacy ECB refund data is returned as `UnverifiedRefund`;
  confirm it via an authenticated query before using it.

Verification is offline: upstream and independent protocol vectors, mocked
request/response fixtures, loopback multipart upload and incremental download,
and a loopback merchant mTLS handshake. Live account, authorization and payment
flows have not been tested against WeChat.
