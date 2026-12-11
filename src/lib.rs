//! Async Rust SDK for WeChat, WeCom, and WeChat Pay.
//!
//! | Account or operation | Entry point |
//! | --- | --- |
//! | Official Account | [`official_account::OfficialAccount`] |
//! | Mini Program | [`mini_app::MiniApp`] |
//! | WeCom self-built application | [`work::Work`] |
//! | WeChat third-party platform | [`open_platform::OpenPlatform`] |
//! | WeCom third-party suite | [`open_work::OpenWork`] |
//! | WeChat Pay | [`pay::Pay`] for signed requests; [`pay::Merchant`] for notifications |
//!
//! Reuse each product instance to retain its in-process credential caches. Use
//! dedicated methods for authorization and signing. For other operations, pass
//! the endpoint path from the product's official documentation to its client.
//!
//! Use [`kernel::Transport`] for offline fixtures and [`kernel::TokenProvider`]
//! for custom token sources. See [`webhook`] for inbound HTTP adapters or the
//! [integration guide](https://github.com/overtrue/wekit/blob/main/docs/integration.md)
//! for examples and API availability by version.

#![forbid(unsafe_code)]

pub mod callback;
pub mod kernel;
pub mod mini_app;
pub mod official_account;
pub mod open_platform;
pub mod open_work;
pub mod pay;
pub mod webhook;
pub mod work;
