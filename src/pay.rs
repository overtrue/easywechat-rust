//! WeChat Pay merchant credentials, signed API requests, and payment callbacks.
//!
//! Configure [`Merchant`] with PEM contents and trusted platform certificates or
//! public keys from the merchant console. [`Pay`] signs requests and verifies v3
//! responses before returning their bytes. For callbacks, pass the **original**
//! header map and body bytes to [`Merchant::notification`].
//!
//! ```no_run
//! use wekit::pay::{Merchant, Pay, PayError};
//! use serde_json::Value;
//!
//! # async fn query(mch_id: &str, key_pem: &str, cert_pem: &str, api_v3_key: &[u8],
//! #                platform_id: &str, platform_pem: &str) -> Result<Value, PayError> {
//! let merchant = Merchant::from_pem(mch_id, key_pem, cert_pem, api_v3_key)?
//!     .with_platform_public_key(platform_id, platform_pem)?;
//! let pay = Pay::new(merchant)?;
//! pay.get("/v3/pay/transactions/out-trade-no/example", &[("mchid", mch_id)]).await
//! # }
//! ```

mod bill;
mod client;
mod gcm;
mod legacy;
mod merchant;
mod notification;
#[cfg(test)]
mod tests;
mod utils;

pub use bill::{BillEncryption, EncryptedBillOptions, FundFlowAccount};
pub use client::{Pay, V2ResponseSignature};
pub use legacy::{V2Algorithm, V2Fields};
pub use merchant::{Merchant, PlatformCertificate};
pub use notification::{Notification, UnverifiedRefund, V2_SUCCESS_ACK, V3_SUCCESS_ACK};
pub use utils::PaySignType;

use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};
use thiserror::Error;

/// Errors contain no upstream body, key material, authorization header or URL.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum PayError {
    #[error("invalid WeChat Pay configuration")]
    InvalidConfiguration,
    #[error("invalid WeChat Pay request")]
    InvalidRequest,
    #[error("invalid WeChat Pay message")]
    InvalidMessage,
    #[error("untrusted or expired WeChat Pay platform key")]
    UntrustedKey,
    #[error("invalid WeChat Pay signature")]
    InvalidSignature,
    #[error("WeChat Pay signature timestamp outside the allowed window")]
    ClockSkew,
    #[error("WeChat Pay cryptographic operation failed")]
    Crypto,
    #[error("could not reach the WeChat Pay API")]
    Transport,
    #[error("WeChat Pay returned HTTP {0}")]
    HttpStatus(u16),
    #[error("WeChat Pay rejected the request")]
    Rejected,
    /// A verified APIv2 XML response with `return_code=SUCCESS` and `result_code=FAIL`.
    #[error("WeChat Pay rejected the APIv2 request")]
    #[non_exhaustive]
    V2Business {
        /// The bounded `err_code` from the verified response.
        code: V2ErrorCode,
    },
    #[error("WeChat Pay bill does not match its verified digest")]
    BillDigestMismatch,
    #[error("could not read or write the WeChat Pay file")]
    FileIo,
}

/// A WeChat Pay APIv2 business error code. Debug output omits the code.
#[derive(Clone, PartialEq, Eq)]
pub struct V2ErrorCode(Box<str>);

impl V2ErrorCode {
    /// The exact error code from the signed XML response (at most 32 ASCII bytes).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn parse(value: &str) -> Option<Self> {
        if value.is_empty() || value.len() > 32 {
            return None;
        }
        // Legacy contract APIs also document space-separated codes and negative numbers.
        let valid = if let Some(digits) = value.strip_prefix('-') {
            !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
        } else {
            value.split(' ').all(|word| {
                !word.is_empty()
                    && word.bytes().all(|byte| {
                        byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'
                    })
            })
        };
        valid.then(|| Self(value.into()))
    }
}

impl fmt::Debug for V2ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("V2ErrorCode([redacted])")
    }
}

fn now() -> Result<u64, PayError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| PayError::ClockSkew)
}

fn nonce() -> Result<String, PayError> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| PayError::Crypto)?;
    Ok(hex::encode(bytes))
}
