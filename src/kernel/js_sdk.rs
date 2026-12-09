use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;
use sha1::{Digest, Sha1};

use super::{oauth::web_url, ApiClient, ApiError, Token, TokenCache};

pub(crate) fn signing_url(url: &str) -> Result<&str, ApiError> {
    web_url(url)?;
    // WeChat signs the exact URL text before the fragment, without normalization.
    Ok(url.split_once('#').map_or(url, |(url, _)| url))
}

pub(crate) fn validate_signing_input<'a>(
    nonce: &str,
    timestamp: u64,
    url: &'a str,
) -> Result<&'a str, ApiError> {
    if nonce.trim().is_empty() || timestamp == 0 {
        return Err(ApiError::InvalidRequest);
    }
    signing_url(url)
}

/// SHA-1 of the literal string required by the WeChat JS SDK.
pub fn ticket_signature(
    ticket: &str,
    nonce: &str,
    timestamp: u64,
    url: &str,
) -> Result<String, ApiError> {
    if ticket.trim().is_empty() {
        return Err(ApiError::InvalidRequest);
    }
    let url = validate_signing_input(nonce, timestamp, url)?;
    let input = format!("jsapi_ticket={ticket}&noncestr={nonce}&timestamp={timestamp}&url={url}");
    Ok(sha1_hex(input.as_bytes()))
}

pub(crate) fn sha1_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha1::digest(bytes))
}

pub(crate) fn nonce() -> Result<String, ApiError> {
    let mut bytes = [0_u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| ApiError::InvalidConfiguration)?;
    Ok(hex::encode(bytes))
}

pub(crate) fn timestamp() -> Result<u64, ApiError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| ApiError::InvalidConfiguration)
}

#[derive(Default)]
pub(crate) struct WorkTickets {
    corp: TokenCache,
    agents: Mutex<HashMap<u64, Arc<TokenCache>>>,
}

impl WorkTickets {
    pub(crate) async fn corp(&self, client: &ApiClient) -> Result<Token, ApiError> {
        self.corp
            .get(|| fetch_ticket(client, "/cgi-bin/get_jsapi_ticket", &[]))
            .await
    }

    pub(crate) async fn agent(&self, client: &ApiClient, agent_id: u64) -> Result<Token, ApiError> {
        if agent_id == 0 {
            return Err(ApiError::InvalidRequest);
        }
        let cache = self
            .agents
            .lock()
            .map_err(|_| ApiError::InvalidConfiguration)?
            .entry(agent_id)
            .or_default()
            .clone();
        // The token identifies the authorized agent. The agent ID is only used for scoping and config output.
        cache
            .get(|| fetch_ticket(client, "/cgi-bin/ticket/get", &[("type", "agent_config")]))
            .await
    }
}

async fn fetch_ticket(
    client: &ApiClient,
    path: &str,
    query: &[(&str, &str)],
) -> Result<Token, ApiError> {
    #[derive(Deserialize)]
    struct Reply {
        ticket: String,
        expires_in: Seconds,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Seconds {
        Number(u64),
        String(String),
    }
    let reply: Reply = client.get(path, query).await?;
    let seconds = match reply.expires_in {
        Seconds::Number(seconds) => seconds,
        Seconds::String(seconds) => seconds.parse().map_err(|_| ApiError::InvalidResponse)?,
    };
    Token::new(reply.ticket, Duration::from_secs(seconds))
}
