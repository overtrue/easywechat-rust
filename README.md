# wekit

An async Rust SDK for WeChat, WeCom, and WeChat Pay.

## Start here

Install with `cargo add wekit`. If a project already depends on `weixin`, it
re-exports the same SDK; use one crate name consistently.

Use the [Rust API docs](https://docs.rs/wekit) for the version in `Cargo.lock`.
The [integration guide](docs/integration.md) follows `main` and calls out APIs
that aren't in the [published 0.1.0 crate](https://crates.io/crates/wekit/0.1.0).

1. Identify the product, account type, and operation. Use the table below to find
   the Rust entry point.
2. Use the product's official API docs for paths, fields, and permissions. Use
   a dedicated SDK method when one exists; otherwise call the documented endpoint
   through the product's authenticated client.
3. Keep credentials in the host application's secret store or environment.
   Exercise the integration offline with an injected `Transport` before making
   requests with real credentials.

## Choose the product

| If the task involves… | Start with | Guide |
| --- | --- | --- |
| Official Account tokens, OAuth, callbacks, or JS-SDK signatures | `official_account::OfficialAccount` | [Official Account](docs/integration.md#official-account) |
| Mini Program login, session decryption, phone-number codes, or callbacks | `mini_app::MiniApp` | [Mini Program](docs/integration.md#mini-program) |
| A WeCom organization's own applications, agent tickets, or bot callbacks | `work::Work` and `work::WorkConfig` | [WeCom](docs/integration.md#wecom) |
| A WeChat third-party platform managing authorized Official Accounts or Mini Programs | `open_platform::OpenPlatform` | [WeChat Open Platform](docs/integration.md#wechat-open-platform) |
| A WeCom third-party provider managing suites or authorized corporations | `open_work::OpenWork` and `open_work::OpenWorkConfig` | [WeCom service provider](docs/integration.md#wecom-service-provider) |
| WeChat Pay requests, notifications, certificates, bills, or invocation signatures | `pay::Pay` for requests; `pay::Merchant` for signing, verification, and notifications | [WeChat Pay](docs/integration.md#wechat-pay) |

## Example: call an Official Account endpoint

This example works with `wekit` 0.1.0. In a standalone Tokio binary, add the
dependencies below and supply `WECHAT_APP_ID` and `WECHAT_APP_SECRET` through
the environment. The client fetches a stable application token on demand.

```sh
cargo add wekit serde_json
cargo add tokio --features macros,rt-multi-thread
```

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

This calls the [follower-list endpoint](https://developers.weixin.qq.com/doc/subscription/api/usermanage/userinfo/api_getfans.html).
The account needs permission to list followers. To test without an account,
use the [offline fixture](docs/integration.md#test-without-credentials).

## Integration rules

- **Clients and retries:** Reuse product instances to retain their in-process
  caches. Inject a `TokenProvider` or the applicable store for shared credentials.
  The default transport requires HTTPS and rejects redirects. Transient retries
  are opt-in, and buffered writes require explicit permission to replay. Use
  `kernel::ApiClient` and `RequestOptions` for JSON, XML, form and multipart
  business requests; use `pay::Pay` for signed payment requests.
- **Callbacks and OAuth:** Pass the original `http::Request` to the product's
  callback adapter. The host owns OAuth `state`, callback deduplication, and
  persistent credential storage. See [callback routing and acknowledgements](docs/integration.md#serve-callbacks).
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
