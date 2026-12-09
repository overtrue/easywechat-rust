# Upstream map

Reference: [w7corp/easywechat 6.20.0](https://github.com/w7corp/easywechat/tree/6.20.0),
licensed under [MIT](https://github.com/w7corp/easywechat/blob/6.20.0/LICENSE).
The Rust implementation is independent; no PHP source is bundled.

| PHP SDK | Rust bootstrap | Status |
| --- | --- | --- |
| [OfficialAccount/AccessToken.php](https://github.com/w7corp/easywechat/blob/6.20.0/src/OfficialAccount/AccessToken.php) | `official_account::OfficialAccount`, `AccessToken` | Stable token endpoint and explicit force refresh only. |
| Official Account application/client | Not yet implemented | Next: add token caching with an expiry margin and an injectable clock; make refresh single-flight. |
| Kernel client/request abstractions | Not yet implemented | Add a shared transport only when a second product needs it; retain product-specific error semantics. |
| Mini App, Open Platform, Work, and Pay | Not yet implemented | Add separately with fixture-based tests and product-specific authentication. |

The initial endpoint is `POST https://api.weixin.qq.com/cgi-bin/stable_token`.
Request encoding and success/error envelopes have offline fixtures. Live
app credentials and callback/signature verification are outside this bootstrap.
