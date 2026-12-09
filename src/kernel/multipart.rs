use reqwest::header::HeaderValue;

use super::ApiError;

/// A buffered multipart form for endpoints such as material and media uploads.
/// Use a product-specific upload helper when the endpoint requires request signing.
pub struct Multipart {
    boundary: String,
    content_type: HeaderValue,
    body: Vec<u8>,
}

impl Multipart {
    pub fn new() -> Result<Self, ApiError> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let mut entropy = [0_u8; 16];
        getrandom::getrandom(&mut entropy).map_err(|_| ApiError::ClientInitialization)?;
        let boundary = format!(
            "{}-{}",
            env!("CARGO_PKG_NAME"),
            URL_SAFE_NO_PAD.encode(entropy)
        );
        let content_type =
            HeaderValue::from_str(&format!("multipart/form-data; boundary={boundary}"))
                .map_err(|_| ApiError::InvalidRequest)?;
        Ok(Self {
            boundary,
            content_type,
            body: Vec::new(),
        })
    }

    pub fn text(mut self, name: &str, value: &str) -> Result<Self, ApiError> {
        self.push(name, None, None, value.as_bytes())?;
        Ok(self)
    }

    pub fn file(
        mut self,
        name: &str,
        filename: &str,
        content_type: &str,
        bytes: &[u8],
    ) -> Result<Self, ApiError> {
        let content_type = content_type
            .parse::<mime::Mime>()
            .map_err(|_| ApiError::InvalidRequest)?;
        self.push(name, Some(filename), Some(content_type.as_ref()), bytes)?;
        Ok(self)
    }

    fn push(
        &mut self,
        name: &str,
        filename: Option<&str>,
        content_type: Option<&str>,
        bytes: &[u8],
    ) -> Result<(), ApiError> {
        let name = quoted(name)?;
        let filename = filename.map(quoted).transpose()?;

        self.body.extend_from_slice(
            format!(
                "--{}\r\nContent-Disposition: form-data; name=\"{name}\"",
                self.boundary
            )
            .as_bytes(),
        );
        if let Some(filename) = filename {
            self.body
                .extend_from_slice(format!("; filename=\"{filename}\"").as_bytes());
        }
        if let Some(content_type) = content_type {
            self.body
                .extend_from_slice(format!("\r\nContent-Type: {content_type}").as_bytes());
        }
        self.body.extend_from_slice(b"\r\n\r\n");
        self.body.extend_from_slice(bytes);
        self.body.extend_from_slice(b"\r\n");
        Ok(())
    }

    pub(super) fn into_parts(mut self) -> (HeaderValue, Vec<u8>) {
        self.body
            .extend_from_slice(format!("--{}--\r\n", self.boundary).as_bytes());
        (self.content_type, self.body)
    }
}

fn quoted(value: &str) -> Result<String, ApiError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(ApiError::InvalidRequest);
    }
    Ok(value.replace('\\', "\\\\").replace('"', "\\\""))
}
