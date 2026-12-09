# AGENTS.md

This file applies to the whole repository. [README.md](README.md) is the SDK
integration guide; use this file when changing the SDK.

## Where to work

- `src/official_account`, `src/mini_app`, `src/work`, `src/open_platform`,
  `src/open_work`, and `src/pay` contain product code and fixtures. Public module
  roots are the matching `.rs` files under `src/`.
- `src/kernel` owns HTTP, retry, credentials, and shared protocol helpers.
  `src/callback.rs`, `src/callback/`, and `src/webhook.rs` own callback handling
  and adapters for `http` and `http-body`.
- `wekit` is the implementation crate. `crates/weixin` only re-exports it.

## Implement and document

- Check the product's official protocol docs for wire behavior and the existing
  Rust API for compatibility. EasyWeChat is a migration reference; use idiomatic
  Rust and reuse the product client, `Transport`, and `TokenProvider` interfaces.
- Preserve product credential boundaries and existing defaults: HTTPS, no
  redirects, and opt-in transient retries. Keep Pay requests on their signed
  paths and callback verification ahead of dispatch. Do not log secrets or raw
  credential-bearing requests.
- Put protocol regression tests next to the product or shared module they cover.
  Assert the exact method, path, fields, bytes, or signature that can regress.
  Inject fixture transports or use loopback servers; keep default tests offline.
- When a mapped method changes, update its Rust entry point, test evidence, and
  intentional differences in [the method inventory](docs/upstream-methods.md).
  Record live results separately from fixture results.

## Verify before handing off

Use the Rust toolchain pinned in [the release workflow](.github/workflows/release.yml).
With dependencies cached, run:

```sh
cargo +1.100.1 fmt --all --check
cargo +1.100.1 clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo +1.100.1 test --workspace --all-targets --locked --offline
cargo +1.100.1 test --workspace --doc --locked --offline
```

For packaging changes, also run `cargo +1.100.1 package --locked -p <crate>`.
Report which checks passed and identify any live checks that require credentials.
