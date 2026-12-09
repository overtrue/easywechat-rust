# easywechat

An independent Rust port of the ideas and APIs in
[EasyWeChat 6.20.0](https://github.com/w7corp/easywechat/releases/tag/6.20.0).
This is a bootstrap, not a drop-in replacement for the PHP SDK.

## Available now

After release, install with `cargo add easywechat`.

Request a WeChat Official Account stable access token over HTTPS. The client
returns the token lifetime separately, redacts secrets from debug output, and
does not follow redirects or include response bodies in errors. The normal
method does not force rotation; the separate refresh method does.

```rust
use easywechat::official_account::OfficialAccount;

let account = OfficialAccount::new(
    std::env::var("WECHAT_APP_ID")?,
    std::env::var("WECHAT_APP_SECRET")?,
)?;
let token = account.stable_access_token().await?;
// Pass token.expose_secret() to your API client; don't log it.
```

Run the tests with `cargo test --all-targets`. The tests do not call WeChat.
To make a live request yourself, supply `WECHAT_APP_ID` and
`WECHAT_APP_SECRET` in your environment and run
`cargo run --example official_account_token`. The example prints the lifetime,
not the credential.

## Not implemented

Token caching, the legacy token endpoint, a generic API client, webhooks,
Mini Program, Work, Open Platform, and WeChat Pay. See
[the migration map](docs/upstream.md) before adding API surface.

## License

[MIT](LICENSE).
