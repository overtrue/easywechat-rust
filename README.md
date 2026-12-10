# wekit

An async Rust SDK for WeChat, WeCom, and WeChat Pay.

## Start here

Install with `cargo add wekit`. If a project already depends on `weixin`, it
re-exports the same SDK; use one crate name consistently.

1. Identify the product, account type, and operation. Use the table below to find
   the Rust entry point.
2. Check the [Rust API docs](https://docs.rs/wekit) for the version in your
   `Cargo.lock`, and use the product's official API docs for paths, fields, and
   permissions. Use a dedicated SDK method when one exists; otherwise call
   the documented endpoint through the product's authenticated client.
3. Keep credentials in the host application's secret store or environment.
   Exercise the integration offline with an injected `Transport` before making
   requests with real credentials.

## Choose the product

| If the task involves… | Start with |
| --- | --- |
| Official Account tokens, OAuth, callbacks, or JS-SDK signatures | `official_account::OfficialAccount` |
| Mini Program login, session decryption, phone-number codes, or callbacks | `mini_app::MiniApp` |
| A WeCom organization's own applications, agent tickets, or bot callbacks | `work::Work` and `work::WorkConfig` |
| A WeChat third-party platform managing authorized Official Accounts or Mini Programs | `open_platform::OpenPlatform` |
| A WeCom third-party provider managing suites or authorized corporations | `open_work::OpenWork` and `open_work::OpenWorkConfig` |
| WeChat Pay requests, notifications, certificates, bills, or invocation signatures | `pay::Pay` for requests; `pay::Merchant` for signing, verification, and notifications |

## Example: call an Official Account endpoint

For a standalone Tokio binary, add `serde_json` and Tokio with the
`macros,rt-multi-thread` features. Read `WECHAT_APP_ID` and `WECHAT_APP_SECRET`
from the environment. `OfficialAccount::new` selects the stable token protocol;
the authenticated client fetches the token on demand and reuses it.

```rust
use wekit::official_account::OfficialAccount;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let account = OfficialAccount::new(
        std::env::var("WECHAT_APP_ID")?,
        std::env::var("WECHAT_APP_SECRET")?,
    )?;
    let _followers: serde_json::Value = account.client().get("/cgi-bin/user/get", &[]).await?;
    Ok(())
}
```

Use `OfficialAccount::from_config` with `TokenMode::Legacy` when you need the
legacy token protocol. Call `refresh_stable_access_token` only when you intend
to ask WeChat to rotate a stable token.

## Integration rules

- **Clients and retries:** Reuse product instances to retain their in-process
  caches. Inject a `TokenProvider` or the applicable store for shared credentials.
  The default transport requires HTTPS and rejects redirects. Transient retries
  are opt-in, and buffered writes require explicit permission to replay. Use
  `kernel::ApiClient` and `RequestOptions` for JSON, XML, form and multipart
  business requests; use `pay::Pay` for signed payment requests.
- **Callbacks and OAuth:** Pass the original `http::Request` to the product's
  `serve_http` adapter. Use `serve_http_with(request, |message| async move { ... })`
  to await application work before acknowledging; Pay's notification adapters
  take an async handler directly. If the application needs to keep the raw body,
  use `webhook::read_post` and pass the retained query and body to the product's
  verifier. The host owns OAuth `state`, callback deduplication, and persistent
  credential storage when needed.
- **Payments and large files:** Configure trusted verification keys for Pay v3.
  Choose `Merchant::serve_v3_http`, `serve_v2_http`, or `serve_xml_event_http`
  for the configured notification protocol. Use `ApiClient::execute_stream`
  and `upload` for general downloads and uploads. For Pay, use `v2_bill_stream`
  or `v3_bill_to` for ordinary bills, `v3_ecommerce_bill_to` or
  `v3_sub_merchant_bill_to` for encrypted fund-flow bills, and
  `upload_media_file` for signed media uploads.

## Verify and find more detail

- Run `cargo test --workspace --locked` from the repository for offline protocol
  fixtures, loopback HTTP/TLS tests, and doctests. Live authorization, callbacks,
  payments, refunds, and bill downloads require appropriately configured accounts.
- See [AGENTS.md](AGENTS.md) for instructions on changing this repository.
- [EasyWeChat](https://github.com/w7corp/easywechat) is a design reference.
  If migrating from PHP, use the [migration notes](docs/upstream.md) and
  [method inventory](docs/upstream-methods.md) to check Rust equivalents,
  intentional differences, and offline evidence.

## License

[MIT](LICENSE).
