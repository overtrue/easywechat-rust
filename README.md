# easywechat

An async Rust SDK for WeChat and WeCom, based on the protocols and application
features in [EasyWeChat 6.20.0](https://github.com/w7corp/easywechat/releases/tag/6.20.0).

## Quick start

After release, install with `cargo add easywechat`.

Use the product's authenticated client for endpoints that take standard WeChat
application credentials. Here is an Official Account request; `client()`
obtains and caches the stable access token for you.

```rust
use easywechat::official_account::OfficialAccount;

let account = OfficialAccount::new(
    std::env::var("WECHAT_APP_ID")?,
    std::env::var("WECHAT_APP_SECRET")?,
)?;
let followers: serde_json::Value = account.client().get("/cgi-bin/user/get", &[]).await?;
```

`stable_access_token()` also exposes the cached token directly, and
`refresh_stable_access_token()` asks WeChat to rotate it. For the legacy token
endpoint, use `OfficialAccount::from_config` with `TokenMode::Legacy`.

## Product modules

| Rust module | Capabilities |
| --- | --- |
| `official_account` | Stable and legacy tokens, browser and QR OAuth, callbacks, JS-SDK tickets and signatures |
| `mini_app` | Login code exchange, session decryption, phone-number codes, callbacks |
| `work` | WeCom application tokens, OAuth and SSO, corp and agent JS-SDK signatures, app and bot callbacks |
| `open_platform` | Component tickets and tokens, pre-authorization, authorizer refresh, and delegated Official Account and Mini Program clients |
| `open_work` | WeCom provider, suite, and authorized corporation credentials, authorization, OAuth, callbacks, and JS-SDK |
| `pay` | Signed API v3 and v2 requests, notification verification and decryption, streamed bills and media, platform certificate downloads, and client-side payment configuration |

The generic `kernel::ApiClient` accepts typed JSON, XML, form and multipart
requests, and returns typed data or raw bytes. Inject a `Transport` to test
requests offline, or a `TokenProvider` to share credentials across processes.
Keep application instances alive to reuse their in-process caches.
Use `ApiClient::retry` or `retry_using` to opt into transient retries. Official
Account and MiniApp also accept `Config::with_retry` for their API clients.

For large files, `ApiClient::execute_stream` reads downloads incrementally and
`ApiClient::upload` accepts a streaming body or multipart form. For WeChat Pay,
use `v2_bill_stream` or `v3_bill_to` for ordinary bills. For encrypted fund-flow
bills, `v3_ecommerce_bill_to` and `v3_sub_merchant_bill_to` decrypt and verify each
part before writing the assembled bill. `upload_media_file` signs the metadata
and streams the file.

Use `server.serve_http(request)` to connect a callback server to an HTTP
framework using `http` and `http-body`, such as Hyper or Axum. It handles
GET challenges and verifies POST callbacks before dispatching them. For Pay,
`Merchant::serve_v3_http` and `serve_v2_http` acknowledge a notification only
after verification and successful processing by your handler.

See the [upstream migration map](docs/upstream.md) for implementation details,
storage responsibilities and compatibility limits. Run `cargo test --locked`
to check the offline fixtures, doctests, streaming over loopback, and Pay mTLS. For a
live stable-token request, set `WECHAT_APP_ID` and `WECHAT_APP_SECRET` and run
`cargo run --example official_account_token`.

## License

[MIT](LICENSE).
