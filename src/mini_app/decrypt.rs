//! MiniApp session-data AES-CBC decryption, distinct from callback encryption.

use std::{error::Error, fmt};

use aes::Aes128;
use base64::{engine::general_purpose::STANDARD, Engine};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use serde_json::Value;
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;

/// Errors deliberately contain neither decrypted data nor cryptographic inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecryptError {
    InvalidPayload,
    WrongAppId,
    InvalidSignature,
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPayload => "invalid MiniApp encrypted payload",
            Self::WrongAppId => "MiniApp watermark does not match the application",
            Self::InvalidSignature => "invalid MiniApp session signature",
        })
    }
}
impl Error for DecryptError {}

pub struct Decryptor;

impl Decryptor {
    /// Low-level decryptor for nonempty JSON objects or arrays, as accepted by
    /// EasyWeChat. Prefer `decrypt_for_app` when the payload must belong to an app.
    pub fn decrypt(session_key: &str, iv: &str, ciphertext: &str) -> Result<Value, DecryptError> {
        let key = STANDARD
            .decode(session_key)
            .map_err(|_| DecryptError::InvalidPayload)?;
        let iv = STANDARD
            .decode(iv)
            .map_err(|_| DecryptError::InvalidPayload)?;
        // Upstream's published fixture is wrapped over multiple lines. Accept
        // only ASCII whitespace, not arbitrary invalid base64 characters.
        let ciphertext: String = ciphertext
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let ciphertext = STANDARD
            .decode(ciphertext)
            .map_err(|_| DecryptError::InvalidPayload)?;
        if key.len() != 16 || iv.len() != 16 || ciphertext.is_empty() || ciphertext.len() % 16 != 0
        {
            return Err(DecryptError::InvalidPayload);
        }
        let cipher = cbc::Decryptor::<Aes128>::new_from_slices(&key, &iv)
            .map_err(|_| DecryptError::InvalidPayload)?;
        let mut plaintext = ciphertext;
        let plaintext = cipher
            .decrypt_padded_mut::<Pkcs7>(&mut plaintext)
            .map_err(|_| DecryptError::InvalidPayload)?;
        let value: Value =
            serde_json::from_slice(plaintext).map_err(|_| DecryptError::InvalidPayload)?;
        if !value.as_object().is_some_and(|object| !object.is_empty())
            && !value.as_array().is_some_and(|array| !array.is_empty())
        {
            return Err(DecryptError::InvalidPayload);
        }
        Ok(value)
    }

    /// Require the watermark even if the payload is otherwise decryptable.
    /// CBC is not authenticated encryption: validate a supplied raw-data
    /// signature separately when the client API supplies one.
    pub fn decrypt_for_app(
        app_id: &str,
        session_key: &str,
        iv: &str,
        ciphertext: &str,
    ) -> Result<Value, DecryptError> {
        let value = Self::decrypt(session_key, iv, ciphertext)?;
        if app_id.is_empty()
            || value.pointer("/watermark/appid").and_then(Value::as_str) != Some(app_id)
        {
            return Err(DecryptError::WrongAppId);
        }
        Ok(value)
    }

    /// Verify SHA1(rawData + session_key) using the original, unmodified bytes.
    pub fn verify_signature(
        session_key: &str,
        raw_data: &str,
        signature: &str,
    ) -> Result<(), DecryptError> {
        if STANDARD
            .decode(session_key)
            .map_err(|_| DecryptError::InvalidPayload)?
            .len()
            != 16
        {
            return Err(DecryptError::InvalidPayload);
        }
        let mut hash = Sha1::new();
        hash.update(raw_data.as_bytes());
        hash.update(session_key.as_bytes());
        let expected = format!("{:x}", hash.finalize());
        if !bool::from(expected.as_bytes().ct_eq(signature.as_bytes())) {
            return Err(DecryptError::InvalidSignature);
        }
        Ok(())
    }
}
