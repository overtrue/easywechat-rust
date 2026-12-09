//! wekit is an independent Rust SDK for WeChat and WeCom, inspired by EasyWeChat.
//!
//! Use a product application to manage credentials and make authenticated requests.
//! The shared [`kernel`] also supports custom token sources and HTTP transports.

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
