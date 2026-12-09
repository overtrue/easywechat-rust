use std::collections::BTreeMap;

use md5::{Digest, Md5};
use ring::hmac;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{nonce, Merchant, PayError};

/// APIv2 XML/query fields; decimal numbers are signed as their wire strings.
pub type V2Fields = BTreeMap<String, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V2Algorithm {
    Md5,
    HmacSha256,
}

impl V2Algorithm {
    pub(super) fn wire(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::HmacSha256 => "HMAC-SHA256",
        }
    }
    pub(super) fn from_fields(fields: &V2Fields) -> Result<Self, PayError> {
        match fields.get("sign_type").map(String::as_str) {
            None | Some("MD5") => Ok(Self::Md5),
            Some("HMAC-SHA256") => Ok(Self::HmacSha256),
            _ => Err(PayError::InvalidRequest),
        }
    }
}

fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

impl Merchant {
    /// Canonical v2 signature, excluding `sign` and empty fields, without
    /// URL-escaping the values. `sign_type` (or JS `signType`) is signed too.
    pub fn v2_signature(
        &self,
        fields: &V2Fields,
        algorithm: V2Algorithm,
    ) -> Result<String, PayError> {
        let key = self.v2_key()?;
        let mut message = Zeroizing::new(String::new());
        for (name, value) in fields {
            if name == "key" || !valid_name(name) {
                return Err(PayError::InvalidRequest);
            }
            if name == "sign" || value.is_empty() {
                continue;
            }
            message.push_str(name);
            message.push('=');
            message.push_str(value);
            message.push('&');
        }
        message.push_str("key=");
        message.push_str(key);
        Ok(match algorithm {
            V2Algorithm::Md5 => hex::encode_upper(Md5::digest(message.as_bytes())),
            V2Algorithm::HmacSha256 => hex::encode_upper(
                hmac::sign(
                    &hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()),
                    message.as_bytes(),
                )
                .as_ref(),
            ),
        })
    }

    /// Sign outbound fields, preserving a supplied non-empty nonce and adding
    /// a random one otherwise. HMAC-SHA256 is selected by `sign_type`.
    pub fn sign_v2(&self, mut fields: V2Fields) -> Result<V2Fields, PayError> {
        fields.retain(|name, value| name != "sign" && !value.is_empty());
        if !fields.contains_key("nonce_str") {
            fields.insert("nonce_str".into(), nonce()?);
        }
        let sign = self.v2_signature(&fields, V2Algorithm::from_fields(&fields)?)?;
        fields.insert("sign".into(), sign);
        Ok(fields)
    }

    /// Require a signature of the expected algorithm. Do not derive that
    /// choice from an untrusted response or notification.
    pub fn verify_v2(&self, fields: &V2Fields, expected: V2Algorithm) -> Result<(), PayError> {
        if fields
            .get("sign_type")
            .is_some_and(|value| value != expected.wire())
        {
            return Err(PayError::InvalidSignature);
        }
        let sign = fields.get("sign").ok_or(PayError::InvalidSignature)?;
        let computed = self.v2_signature(fields, expected)?;
        if !bool::from(computed.as_bytes().ct_eq(sign.as_bytes())) {
            return Err(PayError::InvalidSignature);
        }
        Ok(())
    }

    /// Parse an unambiguous flat XML field map and verify its v2 signature
    /// without assuming a particular endpoint's business success fields.
    pub fn verify_v2_xml(&self, body: &[u8], expected: V2Algorithm) -> Result<V2Fields, PayError> {
        let fields = parse_xml(body, &["xml"])?;
        self.verify_v2(&fields, expected)?;
        Ok(fields)
    }
}

pub(super) fn xml(fields: &V2Fields) -> Result<Vec<u8>, PayError> {
    let mut document = String::from("<xml>");
    for (name, value) in fields {
        if !valid_name(name) {
            return Err(PayError::InvalidRequest);
        }
        document.push('<');
        document.push_str(name);
        document.push('>');
        for c in value.chars() {
            match c {
                '&' => document.push_str("&amp;"),
                '<' => document.push_str("&lt;"),
                '>' => document.push_str("&gt;"),
                // XML normalizes literal CR to LF before signature verification.
                '\r' => document.push_str("&#13;"),
                '\t'
                | '\n'
                | '\u{20}'..='\u{D7FF}'
                | '\u{E000}'..='\u{FFFD}'
                | '\u{10000}'..='\u{10FFFF}' => document.push(c),
                _ => return Err(PayError::InvalidRequest),
            }
        }
        document.push_str("</");
        document.push_str(name);
        document.push('>');
    }
    document.push_str("</xml>");
    Ok(document.into_bytes())
}

pub(super) fn parse_xml(bytes: &[u8], roots: &[&str]) -> Result<V2Fields, PayError> {
    let text = std::str::from_utf8(bytes).map_err(|_| PayError::InvalidMessage)?;
    let doc = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            nodes_limit: 32768,
            ..Default::default()
        },
    )
    .map_err(|_| PayError::InvalidMessage)?;
    let root = doc.root_element();
    if !roots.contains(&root.tag_name().name())
        || root.tag_name().namespace().is_some()
        || root.attributes().len() != 0
    {
        return Err(PayError::InvalidMessage);
    }
    let mut fields = V2Fields::new();
    for node in root.children() {
        if node.is_comment() || (node.is_text() && node.text().is_some_and(|t| t.trim().is_empty()))
        {
            continue;
        }
        let name = node.tag_name().name();
        if !node.is_element()
            || node.tag_name().namespace().is_some()
            || node.attributes().len() != 0
            || !valid_name(name)
            || fields.contains_key(name)
        {
            return Err(PayError::InvalidMessage);
        }
        let mut value = String::new();
        for child in node.children() {
            if !child.is_text() {
                return Err(PayError::InvalidMessage);
            }
            value.push_str(child.text().ok_or(PayError::InvalidMessage)?);
        }
        fields.insert(name.into(), value);
    }
    Ok(fields)
}

pub(super) fn check_success(fields: &V2Fields) -> Result<(), PayError> {
    if fields.get("return_code").map(String::as_str) != Some("SUCCESS")
        || fields
            .get("result_code")
            .is_some_and(|code| code != "SUCCESS")
    {
        return Err(PayError::Rejected);
    }
    Ok(())
}
