use subtle::ConstantTimeEq;

use super::{ApiError, Url};

pub(crate) fn web_url(value: &str) -> Result<Url, ApiError> {
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(ApiError::InvalidRequest);
    }
    let url = Url::parse(value).map_err(|_| ApiError::InvalidRequest)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ApiError::InvalidRequest);
    }
    Ok(url)
}

pub(crate) fn validate_redirect(value: &str) -> Result<(), ApiError> {
    if web_url(value)?.fragment().is_some() {
        return Err(ApiError::InvalidRequest);
    }
    Ok(())
}

pub(crate) fn verify_state(received: Option<&str>, expected: &str) -> Result<(), ApiError> {
    let received = received.ok_or(ApiError::InvalidRequest)?;
    validate_state(expected)?;
    if !bool::from(received.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(ApiError::InvalidRequest);
    }
    Ok(())
}

pub(crate) fn validate_state(state: &str) -> Result<(), ApiError> {
    if state.trim().is_empty() || state.len() > 128 || state.chars().any(char::is_control) {
        return Err(ApiError::InvalidRequest);
    }
    Ok(())
}
