use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

use aes::Aes256;
use base64::{
    alphabet,
    engine::general_purpose::{GeneralPurpose, NO_PAD, STANDARD},
    Engine as _,
};
use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use serde_json::json;
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::{wire, CallbackError, CallbackFormat};

const KEY_LENGTH: usize = 32;
const AES_BLOCK: usize = 16;
const PREFIX_LENGTH: usize = AES_BLOCK + 4;
// WeChat pads the framed plaintext to a multiple of 32, not the AES block size.
const PADDING_BLOCK: usize = 32;
// Some keys (including upstream fixtures) have nonzero unused base64 bits.
const KEY_ENCODING: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    NO_PAD.with_decode_allow_trailing_bits(true),
);

/// Compute the lowercase SHA-1 hex digest of lexically sorted and concatenated
/// fields, as specified by the WeChat callback protocol.
pub fn sorted_sha1(parts: &[&str]) -> String {
    let mut parts = parts.to_vec();
    parts.sort_unstable();
    let mut digest = Sha1::new();
    for part in parts {
        digest.update(part.as_bytes());
    }
    hex::encode(digest.finalize())
}

#[derive(Clone)]
struct Encryption {
    key: Zeroizing<[u8; KEY_LENGTH]>,
    outgoing_receiver: String,
    incoming_receiver: Option<String>,
}

/// Callback credentials and exact receiver policy. Debug output redacts all values.
#[derive(Clone)]
pub struct CallbackConfig {
    token: Zeroizing<String>,
    encryption: Option<Encryption>,
}

impl fmt::Debug for CallbackConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackConfig").finish_non_exhaustive()
    }
}

impl CallbackConfig {
    /// `aes_key` is the 43-character, unpadded EncodingAESKey, or `None` for
    /// plaintext. `receiver` is the ID written on replies and checked on incoming
    /// callbacks. An explicit empty receiver only accepts an empty receiver.
    pub fn new(token: &str, aes_key: Option<&str>, receiver: &str) -> Result<Self, CallbackError> {
        if token.trim().is_empty() {
            return Err(CallbackError::InvalidConfiguration);
        }
        let encryption = match aes_key {
            Some(encoded) => {
                let mut key = Zeroizing::new([0; KEY_LENGTH]);
                if encoded.len() != 43
                    || KEY_ENCODING.decode_slice(encoded, &mut *key) != Ok(KEY_LENGTH)
                {
                    return Err(CallbackError::InvalidConfiguration);
                }
                Some(Encryption {
                    key,
                    outgoing_receiver: receiver.into(),
                    incoming_receiver: None,
                })
            }
            None => None,
        };
        Ok(Self {
            token: Zeroizing::new(token.into()),
            encryption,
        })
    }

    /// Select a different, still exact receiver on incoming frames. Useful when
    /// a Work/OpenWork endpoint's received ID differs from its reply ID.
    pub fn with_incoming_receiver(mut self, receiver: &str) -> Result<Self, CallbackError> {
        self.encryption
            .as_mut()
            .ok_or(CallbackError::InvalidConfiguration)?
            .incoming_receiver = Some(receiver.into());
        Ok(self)
    }

    pub(crate) fn has_aes_key(&self) -> bool {
        self.encryption.is_some()
    }

    pub(crate) fn uses_receiver(&self, receiver: &str) -> bool {
        self.encryption.as_ref().is_some_and(|encryption| {
            encryption.outgoing_receiver == receiver
                && encryption.incoming_receiver.as_deref().unwrap_or(receiver) == receiver
        })
    }

    pub(super) fn verify_plain(
        &self,
        signature: &str,
        nonce: &str,
        timestamp: &str,
    ) -> Result<(), CallbackError> {
        validate_signing_fields(nonce, timestamp)?;
        verify_signature(signature, &[&self.token, timestamp, nonce])
    }

    pub(super) fn decrypt(
        &self,
        ciphertext: &str,
        signature: &str,
        nonce: &str,
        timestamp: &str,
    ) -> Result<String, CallbackError> {
        let encryption = self
            .encryption
            .as_ref()
            .ok_or(CallbackError::InvalidConfiguration)?;
        validate_signing_fields(nonce, timestamp)?;
        verify_signature(signature, &[&self.token, timestamp, nonce, ciphertext])?;

        let mut bytes = Zeroizing::new(
            STANDARD
                .decode(ciphertext)
                .map_err(|_| CallbackError::InvalidCiphertext)?,
        );
        if bytes.is_empty() || bytes.len() % PADDING_BLOCK != 0 {
            return Err(CallbackError::InvalidCiphertext);
        }
        let cipher = cbc::Decryptor::<Aes256>::new_from_slices(
            &*encryption.key,
            &encryption.key[..AES_BLOCK],
        )
        .map_err(|_| CallbackError::InvalidConfiguration)?;
        let padded = cipher
            .decrypt_padded_mut::<NoPadding>(&mut bytes)
            .map_err(|_| CallbackError::InvalidCiphertext)?;
        let unpadded = unpad(padded)?;
        let length_bytes = unpadded
            .get(AES_BLOCK..PREFIX_LENGTH)
            .ok_or(CallbackError::InvalidCiphertext)?;
        let length = u32::from_be_bytes(
            length_bytes
                .try_into()
                .map_err(|_| CallbackError::InvalidCiphertext)?,
        );
        let length = usize::try_from(length).map_err(|_| CallbackError::InvalidCiphertext)?;
        let content_end = PREFIX_LENGTH
            .checked_add(length)
            .filter(|&end| end <= unpadded.len())
            .ok_or(CallbackError::InvalidCiphertext)?;
        let expected_receiver = encryption
            .incoming_receiver
            .as_deref()
            .unwrap_or(&encryption.outgoing_receiver);
        if &unpadded[content_end..] != expected_receiver.as_bytes() {
            return Err(CallbackError::ReceiverMismatch);
        }
        let content = std::str::from_utf8(&unpadded[PREFIX_LENGTH..content_end])
            .map_err(|_| CallbackError::InvalidCiphertext)?;
        Ok(content.into())
    }

    fn encrypt_payload(
        &self,
        plaintext: &str,
        nonce: &str,
        timestamp: u64,
    ) -> Result<EncryptedPayload, CallbackError> {
        let encryption = self
            .encryption
            .as_ref()
            .ok_or(CallbackError::InvalidConfiguration)?;
        let timestamp_string = timestamp.to_string();
        validate_signing_fields(nonce, &timestamp_string)?;
        let length = u32::try_from(plaintext.len()).map_err(|_| CallbackError::InvalidReply)?;
        let frame_len = PREFIX_LENGTH
            .checked_add(plaintext.len())
            .and_then(|len| len.checked_add(encryption.outgoing_receiver.len()))
            .ok_or(CallbackError::InvalidReply)?;
        let padding = PADDING_BLOCK - frame_len % PADDING_BLOCK;
        let padded_len = frame_len
            .checked_add(padding)
            .ok_or(CallbackError::InvalidReply)?;
        let mut frame = Zeroizing::new(Vec::new());
        frame
            .try_reserve_exact(padded_len)
            .map_err(|_| CallbackError::InvalidReply)?;
        frame.resize(AES_BLOCK, 0);
        random_bytes(&mut frame)?;
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(plaintext.as_bytes());
        frame.extend_from_slice(encryption.outgoing_receiver.as_bytes());
        frame.resize(padded_len, padding as u8);

        let cipher = cbc::Encryptor::<Aes256>::new_from_slices(
            &*encryption.key,
            &encryption.key[..AES_BLOCK],
        )
        .map_err(|_| CallbackError::InvalidConfiguration)?;
        let bytes = cipher
            .encrypt_padded_mut::<NoPadding>(&mut frame, padded_len)
            .map_err(|_| CallbackError::InvalidReply)?;
        let ciphertext = STANDARD.encode(bytes);
        let signature = sorted_sha1(&[&self.token, &timestamp_string, nonce, &ciphertext]);
        Ok(EncryptedPayload {
            ciphertext,
            signature,
            timestamp,
            nonce: nonce.into(),
        })
    }

    pub(super) fn encrypt(
        &self,
        plaintext: &str,
        format: CallbackFormat,
    ) -> Result<String, CallbackError> {
        let mut nonce = [0; AES_BLOCK];
        random_bytes(&mut nonce)?;
        let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
        self.encrypt_payload(plaintext, &nonce, timestamp()?)?
            .serialize(format)
    }
}

/// Standalone callback encryptor for opening signed messages and building replies.
#[derive(Debug, Clone)]
pub struct Encryptor(CallbackConfig);

impl Encryptor {
    pub fn new(token: &str, aes_key: &str, receiver: &str) -> Result<Self, CallbackError> {
        Self::from_config(CallbackConfig::new(token, Some(aes_key), receiver)?)
    }

    pub fn from_config(config: CallbackConfig) -> Result<Self, CallbackError> {
        if !config.has_aes_key() {
            return Err(CallbackError::InvalidConfiguration);
        }
        Ok(Self(config))
    }

    /// Verify the encrypted signature before opening the ciphertext (UTF-8).
    pub fn decrypt(
        &self,
        ciphertext: &str,
        signature: &str,
        nonce: &str,
        timestamp: &str,
    ) -> Result<String, CallbackError> {
        self.0.decrypt(ciphertext, signature, nonce, timestamp)
    }

    /// Encrypt and sign a message with a fresh timestamp and random nonce.
    pub fn encrypt(
        &self,
        plaintext: &str,
        format: CallbackFormat,
    ) -> Result<String, CallbackError> {
        self.0.encrypt(plaintext, format)
    }

    /// Build a signed payload with specified metadata. The AES prefix is random.
    pub fn encrypt_payload(
        &self,
        plaintext: &str,
        nonce: &str,
        timestamp: u64,
    ) -> Result<EncryptedPayload, CallbackError> {
        self.0.encrypt_payload(plaintext, nonce, timestamp)
    }
}

/// Signed ciphertext and its metadata, before XML/JSON envelope serialization.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedPayload {
    pub ciphertext: String,
    pub signature: String,
    pub timestamp: u64,
    pub nonce: String,
}

impl fmt::Debug for EncryptedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedPayload").finish_non_exhaustive()
    }
}

impl EncryptedPayload {
    /// XML and JSON use distinct field names and casing for their envelopes.
    pub fn serialize(&self, format: CallbackFormat) -> Result<String, CallbackError> {
        let fields = match format {
            CallbackFormat::Xml => json!({
                "Encrypt": self.ciphertext, "MsgSignature": self.signature,
                "TimeStamp": self.timestamp, "Nonce": self.nonce,
            }),
            CallbackFormat::Json => json!({
                "encrypt": self.ciphertext, "msgsignature": self.signature,
                "timestamp": self.timestamp, "nonce": self.nonce,
            }),
        };
        wire::serialize(
            format,
            fields.as_object().ok_or(CallbackError::InvalidReply)?,
        )
    }
}

fn validate_signing_fields(nonce: &str, timestamp: &str) -> Result<(), CallbackError> {
    if nonce.trim().is_empty()
        || timestamp.is_empty()
        || !timestamp.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(CallbackError::InvalidQuery);
    }
    Ok(())
}

fn verify_signature(signature: &str, parts: &[&str]) -> Result<(), CallbackError> {
    if signature.len() != 40
        || !bool::from(sorted_sha1(parts).as_bytes().ct_eq(signature.as_bytes()))
    {
        return Err(CallbackError::InvalidSignature);
    }
    Ok(())
}

fn unpad(padded: &[u8]) -> Result<&[u8], CallbackError> {
    let count = padded
        .last()
        .copied()
        .filter(|&byte| (1..=32).contains(&byte))
        .ok_or(CallbackError::InvalidCiphertext)?;
    let end = padded
        .len()
        .checked_sub(usize::from(count))
        .ok_or(CallbackError::InvalidCiphertext)?;
    if padded[end..].iter().any(|&byte| byte != count) {
        return Err(CallbackError::InvalidCiphertext);
    }
    Ok(&padded[..end])
}

pub(super) fn timestamp() -> Result<u64, CallbackError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| CallbackError::ClockUnavailable)
}

fn random_bytes(bytes: &mut [u8]) -> Result<(), CallbackError> {
    getrandom::getrandom(bytes).map_err(|_| CallbackError::RandomnessUnavailable)
}
