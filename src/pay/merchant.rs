use std::{collections::HashSet, fmt};

use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{
    header::{HeaderMap, HeaderValue},
    Identity, Method, Url,
};
use ring::{aead, rand::SystemRandom, signature};
use rsa::{
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPublicKey},
    pkcs8::{DecodePrivateKey, DecodePublicKey, SecretDocument},
    rand_core::OsRng,
    traits::PublicKeyParts,
    Oaep, RsaPrivateKey, RsaPublicKey,
};
use serde::Deserialize;
use sha1::Sha1;
use x509_cert::{
    der::{DecodePem, Encode},
    time::Validity,
    Certificate,
};
use zeroize::Zeroizing;

use super::{nonce, now, PayError};

struct PlatformKey {
    id: String,
    rsa: RsaPublicKey,
    verification_der: Vec<u8>,
    validity: Option<Validity>,
}

/// A platform certificate from a verified certificate-list response.
pub struct PlatformCertificate {
    pub serial: String,
    pub pem: String,
    /// WeChat's RFC 3339 times for use during rotation. They can differ from the X.509 validity.
    pub effective_time: Option<String>,
    pub expire_time: Option<String>,
}

/// Merchant identity and externally provisioned trust anchors. There is no
/// trust-on-first-use: an unknown response serial is always rejected.
pub struct Merchant {
    id: String,
    serial: String,
    signer: signature::RsaKeyPair,
    decryption_key: RsaPrivateKey,
    validity: Validity,
    pub(super) identity: Identity,
    aead_key: aead::LessSafeKey,
    v2_key: Option<Zeroizing<String>>,
    platform: Vec<PlatformKey>,
}

impl fmt::Debug for Merchant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Merchant").finish_non_exhaustive()
    }
}

fn read_cert(pem: &str) -> Result<(String, RsaPublicKey, Validity), PayError> {
    let cert = Certificate::from_pem(pem)
        .map_err(|_| PayError::InvalidConfiguration)?
        .tbs_certificate;
    let der = cert
        .subject_public_key_info
        .to_der()
        .map_err(|_| PayError::InvalidConfiguration)?;
    let key =
        RsaPublicKey::from_public_key_der(&der).map_err(|_| PayError::InvalidConfiguration)?;
    // ASN.1 INTEGER may carry a leading 00 to keep a high-bit serial positive.
    let bytes = cert.serial_number.as_bytes();
    let serial = hex::encode_upper(bytes.strip_prefix(&[0]).unwrap_or(bytes));
    if serial.is_empty() || key.n().bits() != 2048 {
        return Err(PayError::InvalidConfiguration);
    }
    Ok((serial, key, cert.validity))
}

fn valid_at(validity: &Validity, time: u64) -> bool {
    (validity.not_before.to_unix_duration().as_secs()
        ..=validity.not_after.to_unix_duration().as_secs())
        .contains(&time)
}

impl Merchant {
    /// Accepts an unencrypted RSA-2048 PKCS#8 or PKCS#1 merchant private key,
    /// its matching X.509 certificate, and the exact 32-byte APIv3 secret.
    pub fn from_pem(
        mch_id: &str,
        private_key: &str,
        certificate: &str,
        api_v3_key: &[u8],
    ) -> Result<Self, PayError> {
        if mch_id.is_empty() || !mch_id.bytes().all(|c| c.is_ascii_digit()) {
            return Err(PayError::InvalidConfiguration);
        }
        let (label, der) =
            SecretDocument::from_pem(private_key).map_err(|_| PayError::InvalidConfiguration)?;
        let signer = match label {
            "PRIVATE KEY" => signature::RsaKeyPair::from_pkcs8(der.as_bytes()),
            "RSA PRIVATE KEY" => signature::RsaKeyPair::from_der(der.as_bytes()),
            _ => return Err(PayError::InvalidConfiguration),
        }
        .map_err(|_| PayError::InvalidConfiguration)?;
        let decryption_key = match label {
            "PRIVATE KEY" => RsaPrivateKey::from_pkcs8_der(der.as_bytes()),
            "RSA PRIVATE KEY" => RsaPrivateKey::from_pkcs1_der(der.as_bytes()).map_err(Into::into),
            _ => return Err(PayError::InvalidConfiguration),
        }
        .map_err(|_| PayError::InvalidConfiguration)?;
        let (serial, public_key, validity) = read_cert(certificate)?;
        let public_der = public_key
            .to_pkcs1_der()
            .map_err(|_| PayError::InvalidConfiguration)?;
        if public_der.as_bytes() != signer.public().as_ref() {
            return Err(PayError::InvalidConfiguration);
        }
        let both = Zeroizing::new(format!("{certificate}\n{private_key}"));
        let identity =
            Identity::from_pem(both.as_bytes()).map_err(|_| PayError::InvalidConfiguration)?;
        let aead_key = aead::UnboundKey::new(&aead::AES_256_GCM, api_v3_key)
            .map_err(|_| PayError::InvalidConfiguration)?;
        Ok(Self {
            id: mch_id.into(),
            serial,
            signer,
            decryption_key,
            validity,
            identity,
            aead_key: aead::LessSafeKey::new(aead_key),
            v2_key: None,
            platform: Vec::new(),
        })
    }

    pub(super) fn unwrap_bill_key(&self, wrapped: &str) -> Result<Zeroizing<Vec<u8>>, PayError> {
        let wrapped = STANDARD
            .decode(wrapped)
            .map_err(|_| PayError::InvalidMessage)?;
        self.decryption_key
            .decrypt_blinded(&mut OsRng, Oaep::new::<Sha1>(), &wrapped)
            .map(Zeroizing::new)
            .map_err(|_| PayError::Crypto)
    }

    pub fn merchant_id(&self) -> &str {
        &self.id
    }
    pub fn certificate_serial(&self) -> &str {
        &self.serial
    }

    pub fn with_v2_key(mut self, key: &str) -> Result<Self, PayError> {
        if key.is_empty() {
            return Err(PayError::InvalidConfiguration);
        }
        self.v2_key = Some(Zeroizing::new(key.into()));
        Ok(self)
    }

    pub(super) fn v2_key(&self) -> Result<&str, PayError> {
        self.v2_key
            .as_ref()
            .map(|s| s.as_str())
            .ok_or(PayError::InvalidConfiguration)
    }

    /// Register a trusted platform certificate by its own serial and validity period.
    pub fn with_platform_certificate(self, pem: &str) -> Result<Self, PayError> {
        let (id, key, validity) = read_cert(pem)?;
        self.add_key(id, key, Some(validity))
    }

    /// Register a trusted WeChat Pay public key by its `PUB_KEY_ID_…` identifier.
    pub fn with_platform_public_key(self, id: &str, pem: &str) -> Result<Self, PayError> {
        let suffix = id
            .strip_prefix("PUB_KEY_ID_")
            .ok_or(PayError::InvalidConfiguration)?;
        if suffix.is_empty()
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(PayError::InvalidConfiguration);
        }
        let key = RsaPublicKey::from_public_key_pem(pem)
            .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
            .map_err(|_| PayError::InvalidConfiguration)?;
        self.add_key(id.to_owned(), key, None)
    }

    fn add_key(
        mut self,
        id: String,
        rsa: RsaPublicKey,
        validity: Option<Validity>,
    ) -> Result<Self, PayError> {
        if rsa.n().bits() != 2048 || self.platform.iter().any(|key| key.id == id) {
            return Err(PayError::InvalidConfiguration);
        }
        let verification_der = rsa
            .to_pkcs1_der()
            .map_err(|_| PayError::InvalidConfiguration)?
            .as_bytes()
            .to_vec();
        self.platform.push(PlatformKey {
            id,
            rsa,
            verification_der,
            validity,
        });
        Ok(self)
    }

    fn platform_key(&self, id: Option<&str>, time: u64) -> Result<&PlatformKey, PayError> {
        let key = match id {
            Some(id) => self.platform.iter().find(|key| key.id == id),
            None => self.platform.first(),
        }
        .ok_or(PayError::UntrustedKey)?;
        if key
            .validity
            .as_ref()
            .is_some_and(|validity| !valid_at(validity, time))
        {
            return Err(PayError::UntrustedKey);
        }
        Ok(key)
    }

    pub(super) fn platform_id(&self, id: Option<&str>) -> Result<&str, PayError> {
        Ok(&self.platform_key(id, now()?)?.id)
    }

    /// During migration, advertising the public-key ID asks WeChat to use
    /// that key for its response signature. Certificate mode can omit it.
    pub(super) fn request_serial(
        &self,
        selected: Option<&str>,
        time: u64,
    ) -> Result<Option<&str>, PayError> {
        if selected.is_some() {
            return Ok(Some(&self.platform_key(selected, time)?.id));
        }
        let key = self
            .platform
            .iter()
            .find(|key| {
                key.validity
                    .as_ref()
                    .is_none_or(|validity| valid_at(validity, time))
            })
            .ok_or(PayError::UntrustedKey)?;
        Ok(key.validity.is_none().then_some(key.id.as_str()))
    }

    pub(super) fn sign(&self, message: &[u8]) -> Result<String, PayError> {
        if !valid_at(&self.validity, now()?) {
            return Err(PayError::InvalidConfiguration);
        }
        let mut signature = vec![0; self.signer.public().modulus_len()];
        self.signer
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                message,
                &mut signature,
            )
            .map_err(|_| PayError::Crypto)?;
        Ok(STANDARD.encode(signature))
    }

    /// Create a sensitive v3 `Authorization` header for an already finalized
    /// URL. Pass the exact payload bytes (for multipart, only the JSON meta part).
    pub fn authorization(
        &self,
        method: &Method,
        url: &Url,
        payload: &[u8],
    ) -> Result<HeaderValue, PayError> {
        if url.scheme() != "https"
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(PayError::InvalidRequest);
        }
        let timestamp = now()?;
        let nonce = nonce()?;
        let target = &url[url::Position::BeforePath..url::Position::AfterQuery];
        let mut message =
            format!("{}\n{target}\n{timestamp}\n{nonce}\n", method.as_str()).into_bytes();
        message.extend_from_slice(payload);
        message.push(b'\n');
        let signature = self.sign(&message)?;
        let authorization = format!("WECHATPAY2-SHA256-RSA2048 mchid=\"{}\",nonce_str=\"{nonce}\",timestamp=\"{timestamp}\",serial_no=\"{}\",signature=\"{signature}\"", self.id, self.serial);
        let mut header =
            HeaderValue::from_str(&authorization).map_err(|_| PayError::InvalidRequest)?;
        header.set_sensitive(true);
        Ok(header)
    }

    /// Verify the exact bytes of a v3 HTTP response or notification and require
    /// a unique value for each signing header and at most five minutes of skew.
    pub fn verify_v3(&self, headers: &HeaderMap, body: &[u8]) -> Result<(), PayError> {
        self.verify_at(headers, body, now()?)
    }

    pub(super) fn verify_at(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        time: u64,
    ) -> Result<(), PayError> {
        let header = |name: &'static str| {
            let mut values = headers.get_all(name).iter();
            let value = values
                .next()
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
                .ok_or(PayError::InvalidSignature)?;
            if values.next().is_some() {
                return Err(PayError::InvalidSignature);
            }
            Ok(value)
        };
        if headers.contains_key("wechatpay-signature-type")
            && header("wechatpay-signature-type")? != "WECHATPAY2-SHA256-RSA2048"
        {
            return Err(PayError::InvalidSignature);
        }
        let timestamp = header("wechatpay-timestamp")?;
        if !timestamp.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PayError::InvalidSignature);
        }
        let seconds: u64 = timestamp.parse().map_err(|_| PayError::InvalidSignature)?;
        if time.abs_diff(seconds) > 300 {
            return Err(PayError::ClockSkew);
        }
        let nonce = header("wechatpay-nonce")?;
        let key = self.platform_key(Some(header("wechatpay-serial")?), seconds)?;
        let signature = STANDARD
            .decode(header("wechatpay-signature")?)
            .map_err(|_| PayError::InvalidSignature)?;
        let message = [
            timestamp.as_bytes(),
            b"\n",
            nonce.as_bytes(),
            b"\n",
            body,
            b"\n",
        ]
        .concat();
        signature::UnparsedPublicKey::new(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            &key.verification_der,
        )
        .verify(&message, &signature)
        .map_err(|_| PayError::InvalidSignature)
    }

    /// Encrypt a sensitive field using RSA-OAEP with SHA-1/MGF1-SHA1, as
    /// required by WeChat. Use the same serial for the request's serial header.
    pub fn encrypt_sensitive(
        &self,
        plaintext: &[u8],
        serial: Option<&str>,
    ) -> Result<String, PayError> {
        if plaintext.is_empty() {
            return Err(PayError::InvalidRequest);
        }
        let key = self.platform_key(serial, now()?)?;
        let bytes = key
            .rsa
            .encrypt(&mut rsa::rand_core::OsRng, Oaep::new::<Sha1>(), plaintext)
            .map_err(|_| PayError::Crypto)?;
        Ok(STANDARD.encode(bytes))
    }

    /// Decrypt an `AEAD_AES_256_GCM` APIv3 resource (including encrypted
    /// certificates). The final 16 decoded bytes are the authentication tag.
    pub fn decrypt_resource(
        &self,
        ciphertext: &str,
        nonce: &str,
        associated_data: &str,
    ) -> Result<Vec<u8>, PayError> {
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce.as_bytes())
            .map_err(|_| PayError::Crypto)?;
        let mut data = STANDARD.decode(ciphertext).map_err(|_| PayError::Crypto)?;
        let size = self
            .aead_key
            .open_in_place(
                nonce,
                aead::Aad::from(associated_data.as_bytes()),
                &mut data,
            )
            .map_err(|_| PayError::Crypto)?
            .len();
        data.truncate(size);
        Ok(data)
    }

    pub(super) fn parse_platform_certificates(
        &self,
        body: &[u8],
    ) -> Result<Vec<PlatformCertificate>, PayError> {
        #[derive(Deserialize)]
        struct CertificateList {
            data: Vec<Entry>,
        }

        #[derive(Deserialize)]
        struct Entry {
            serial_no: String,
            effective_time: Option<String>,
            expire_time: Option<String>,
            encrypt_certificate: EncryptedCertificate,
        }

        #[derive(Deserialize)]
        struct EncryptedCertificate {
            algorithm: String,
            associated_data: String,
            nonce: String,
            ciphertext: String,
        }

        let list: CertificateList =
            serde_json::from_slice(body).map_err(|_| PayError::InvalidMessage)?;
        if list.data.is_empty() {
            return Err(PayError::InvalidMessage);
        }
        let mut seen = HashSet::new();
        list.data
            .into_iter()
            .map(|entry| {
                let resource = entry.encrypt_certificate;
                if resource.algorithm != "AEAD_AES_256_GCM"
                    || resource.associated_data != "certificate"
                {
                    return Err(PayError::InvalidMessage);
                }
                let pem = String::from_utf8(self.decrypt_resource(
                    &resource.ciphertext,
                    &resource.nonce,
                    &resource.associated_data,
                )?)
                .map_err(|_| PayError::InvalidMessage)?;
                let (serial, _, _) = read_cert(&pem).map_err(|_| PayError::InvalidMessage)?;
                if !serial.eq_ignore_ascii_case(&entry.serial_no) || !seen.insert(serial.clone()) {
                    return Err(PayError::InvalidMessage);
                }
                Ok(PlatformCertificate {
                    serial,
                    pem,
                    effective_time: entry.effective_time,
                    expire_time: entry.expire_time,
                })
            })
            .collect()
    }
}
