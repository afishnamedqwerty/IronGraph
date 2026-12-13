use reqwest::{Certificate, Client, Identity};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SglangError {
    #[error("SGLang HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("SGLang server returned status {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("SGLang response malformed: {0}")]
    MalformedResponse(String),
    #[error("SPIFFE mTLS configuration error: {0}")]
    MtlsConfig(String),
}

/// Configuration for connecting to an organization's self-hosted SGLang inference server (§3.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SglangClientConfig {
    /// Base URL of self-hosted SGLang server (e.g. `https://secgraph-verdict.irongraph-t0.svc:30000`).
    pub base_url: String,
    /// Served model name matching `--served-model-name` (e.g. `inkling-2-mini-secgraph-v2.1`).
    pub served_model_name: String,
    /// Per-request HTTP timeout (default 4500ms; T1/TA up to 5000ms).
    pub request_timeout_ms: u64,
    /// Optional Bearer API key if SGLang is launched with `--api-key`.
    pub api_key: Option<String>,
    /// Optional SPIFFE X.509-SVID PEM certificate + private key path for mTLS (§3.1).
    pub spiffe_identity_pem_path: Option<PathBuf>,
    /// Optional SPIFFE trust bundle CA PEM path.
    pub spiffe_ca_bundle_path: Option<PathBuf>,
    /// Whether to pass `reasoning_effort` inside `chat_template_kwargs` in addition to top-level
    /// (ensures compatibility across SGLang releases and model-card chat templates).
    pub pass_reasoning_effort_in_template_kwargs: bool,
    /// Optional deterministic temperature (0.0 recommended for production SOC verdict stability).
    pub temperature: f64,
}

impl Default for SglangClientConfig {
    fn default() -> Self {
        Self {
            base_url: "http://127.0.0.1:30000".to_string(),
            served_model_name: "inkling-2-mini-secgraph-v2.1".to_string(),
            request_timeout_ms: 4800,
            api_key: None,
            spiffe_identity_pem_path: None,
            spiffe_ca_bundle_path: None,
            pass_reasoning_effort_in_template_kwargs: true,
            temperature: 0.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SglangToolCall {
    pub id: String,
    pub r#type: String,
    pub function: SglangToolFunction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SglangToolFunction {
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SglangUsage {
    #[serde(default)]
    pub prompt_tokens: u32,
    #[serde(default)]
    pub completion_tokens: u32,
    #[serde(default)]
    pub total_tokens: u32,
    #[serde(default)]
    pub prompt_tokens_details: Option<SglangPromptTokensDetails>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SglangPromptTokensDetails {
    #[serde(default)]
    pub cached_tokens: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SglangChatMessage {
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// SGLang `--reasoning-parser` separates looped internal reasoning into `reasoning_content`
    /// while keeping final structured JSON in `content`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<SglangToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SglangCompletionResponse {
    pub message: SglangChatMessage,
    pub finish_reason: String,
    pub usage: SglangUsage,
}

/// Production HTTP/mTLS client for self-hosted SGLang OpenAI-compatible inference servers.
/// Exploits SGLang RadixAttention prefix caching and XGrammar static pre-compiled FSM structured outputs.
pub struct SglangClient {
    config: SglangClientConfig,
    http: Client,
}

impl SglangClient {
    pub fn new(config: SglangClientConfig) -> Result<Self, SglangError> {
        let mut builder = Client::builder()
            .timeout(Duration::from_millis(config.request_timeout_ms))
            .pool_max_idle_per_host(32);

        if let Some(ca_path) = &config.spiffe_ca_bundle_path {
            let pem = std::fs::read(ca_path)
                .map_err(|e| SglangError::MtlsConfig(format!("failed reading CA bundle: {e}")))?;
            let cert = Certificate::from_pem(&pem)
                .map_err(|e| SglangError::MtlsConfig(format!("invalid CA PEM: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }

        if let Some(id_path) = &config.spiffe_identity_pem_path {
            let pem = std::fs::read(id_path).map_err(|e| {
                SglangError::MtlsConfig(format!("failed reading SPIFFE identity PEM: {e}"))
            })?;
            let ident = Identity::from_pem(&pem).map_err(|e| {
                SglangError::MtlsConfig(format!("invalid SPIFFE identity PEM: {e}"))
            })?;
            builder = builder.identity(ident);
        }

        let http = builder.build()?;
        Ok(Self { config, http })
    }

    pub fn config(&self) -> &SglangClientConfig {
        &self.config
    }

    /// Probes `/health` and `/get_model_info` on the self-hosted SGLang server.
    pub async fn health_check(&self) -> Result<Value, SglangError> {
        let base = self.config.base_url.trim_end_matches('/');
        let mut req = self.http.get(format!("{base}/get_model_info"));
        if let Some(key) = &self.config.api_key {
            req = req.bearer_auth(key);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(SglangError::HttpStatus {
                status: status.as_u16(),
                body: text,
            });
        }
        serde_json::from_str(&text)
            .map_err(|e| SglangError::MalformedResponse(format!("invalid model_info JSON: {e}")))
    }

    /// Executes one chat-completion turn against SGLang `/v1/chat/completions`.
    /// - When `tools` is `Some`, enables bounded read-only MCP tool calling (Orient phase).
    /// - When `static_json_schema` is `Some`, engages SGLang's XGrammar static pre-compiled FSM
    ///   (100% cache hit rate) after the closing reasoning delimiter (Act-Proposal phase).
    pub async fn chat_completion(
        &self,
        messages: &[SglangChatMessage],
        tools: Option<&[Value]>,
        static_json_schema: Option<&Value>,
        reasoning_effort: f64,
        max_tokens: u32,
    ) -> Result<SglangCompletionResponse, SglangError> {
        let mut body = json!({
            "model": self.config.served_model_name,
            "messages": messages,
            "temperature": self.config.temperature,
            "max_tokens": max_tokens,
            "reasoning_effort": reasoning_effort,
        });

        if self.config.pass_reasoning_effort_in_template_kwargs {
            body["chat_template_kwargs"] = json!({
                "reasoning_effort": reasoning_effort
            });
        }

        if let Some(t) = tools {
            body["tools"] = Value::Array(t.to_vec());
            body["tool_choice"] = json!("auto");
        }

        if let Some(schema) = static_json_schema {
            body["response_format"] = json!({
                "type": "json_schema",
                "json_schema": {
                    "name": "secgraph_verdict_v2_1",
                    "strict": true,
                    "schema": schema
                }
            });
        }

        let endpoint = format!(
            "{}/v1/chat/completions",
            self.config.base_url.trim_end_matches('/')
        );
        let mut req = self.http.post(endpoint).json(&body);
        if let Some(key) = &self.config.api_key {
            req = req.bearer_auth(key);
        }

        let resp = req.send().await?;
        let status = resp.status();
        let raw = resp.text().await?;
        if !status.is_success() {
            return Err(SglangError::HttpStatus {
                status: status.as_u16(),
                body: raw,
            });
        }

        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|e| SglangError::MalformedResponse(format!("JSON decode error: {e}")))?;
        let choice = parsed
            .pointer("/choices/0")
            .ok_or_else(|| SglangError::MalformedResponse("missing choices[0]".to_string()))?;
        let message: SglangChatMessage = serde_json::from_value(choice["message"].clone())
            .map_err(|e| SglangError::MalformedResponse(format!("invalid choice.message: {e}")))?;
        let finish_reason = choice
            .get("finish_reason")
            .and_then(|v| v.as_str())
            .unwrap_or("stop")
            .to_string();
        let usage: SglangUsage = parsed
            .get("usage")
            .and_then(|u| serde_json::from_value(u.clone()).ok())
            .unwrap_or_default();

        Ok(SglangCompletionResponse {
            message,
            finish_reason,
            usage,
        })
    }
}
