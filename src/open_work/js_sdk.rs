use std::{fmt, sync::Arc};

pub use crate::kernel::js_sdk::ticket_signature;
use crate::kernel::{
    js_sdk::{validate_signing_input, WorkTickets},
    ApiClient, ApiError, Token,
};
use serde::Serialize;

/// Separate caches for corp JS configuration and each authorized agent.
pub struct JsApiTicket {
    corp_id: String,
    client: Arc<ApiClient>,
    tickets: WorkTickets,
}

impl fmt::Debug for JsApiTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsApiTicket").finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JsConfig {
    pub app_id: String,
    pub nonce_str: String,
    pub timestamp: u64,
    pub url: String,
    pub signature: String,
    pub js_api_list: Vec<String>,
    pub debug: bool,
    pub beta: bool,
}

impl fmt::Debug for JsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize)]
pub struct AgentConfig {
    pub corpid: String,
    pub agentid: u64,
    #[serde(rename = "nonceStr")]
    pub nonce_str: String,
    pub timestamp: u64,
    pub signature: String,
    #[serde(rename = "jsApiList")]
    pub js_api_list: Vec<String>,
}

impl fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentConfig").finish_non_exhaustive()
    }
}

impl JsApiTicket {
    pub(super) fn new(corp_id: String, client: Arc<ApiClient>) -> Self {
        Self {
            corp_id,
            client,
            tickets: WorkTickets::default(),
        }
    }

    pub async fn ticket(&self) -> Result<Token, ApiError> {
        self.tickets.corp(&self.client).await
    }

    /// The access token identifies the agent; `agent_id` scopes the cache and output only.
    /// Use a separate authorized-corp instance for each suite credential.
    pub async fn agent_ticket(&self, agent_id: u64) -> Result<Token, ApiError> {
        self.tickets.agent(&self.client, agent_id).await
    }

    /// Generate `wx.config` fields. Debug defaults to false and beta to true.
    pub async fn config(
        &self,
        nonce: &str,
        timestamp: u64,
        url: &str,
        js_api_list: &[&str],
    ) -> Result<JsConfig, ApiError> {
        let url = validate_signing_input(nonce, timestamp, url)?;
        let ticket = self.ticket().await?;
        Ok(JsConfig {
            app_id: self.corp_id.clone(),
            nonce_str: nonce.to_owned(),
            timestamp,
            signature: ticket_signature(ticket.expose_secret(), nonce, timestamp, url)?,
            url: url.to_owned(),
            js_api_list: js_api_list.iter().map(|s| (*s).to_owned()).collect(),
            debug: false,
            beta: true,
        })
    }

    /// Generate `wx.agentConfig` fields with a distinct `agent_config` ticket.
    pub async fn agent_config(
        &self,
        agent_id: u64,
        nonce: &str,
        timestamp: u64,
        url: &str,
        js_api_list: &[&str],
    ) -> Result<AgentConfig, ApiError> {
        let url = validate_signing_input(nonce, timestamp, url)?;
        let ticket = self.agent_ticket(agent_id).await?;
        Ok(AgentConfig {
            corpid: self.corp_id.clone(),
            agentid: agent_id,
            nonce_str: nonce.to_owned(),
            timestamp,
            signature: ticket_signature(ticket.expose_secret(), nonce, timestamp, url)?,
            js_api_list: js_api_list.iter().map(|s| (*s).to_owned()).collect(),
        })
    }
}
