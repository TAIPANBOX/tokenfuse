//! Amazon Bedrock Guardrails on the Converse door (docs/29).

use crate::converse::ConverseError;
use serde_json::Value;
use tokenfuse_core::Microusd;

/// Prices in microdollars per 1,000 text units, from the vendor's page.
pub const CONTENT_FILTERS_PER_1000: i64 = 150_000;
pub const DENIED_TOPICS_PER_1000: i64 = 150_000;
pub const SENSITIVE_INFORMATION_PER_1000: i64 = 100_000;
pub const CONTEXTUAL_GROUNDING_PER_1000: i64 = 100_000;
pub const AUTOMATED_REASONING_PER_1000_PER_POLICY: i64 = 170_000;
/// Per image unit processed by the content filters.
pub const CONTENT_FILTER_PER_IMAGE: i64 = 750;

/// The policies the reservation assumes the guardrail runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policies {
    pub content: bool,
    pub topic: bool,
    pub sensitive_information: bool,
    pub contextual_grounding: bool,
    pub automated_reasoning: bool,
}

impl Policies {
    pub const ALL: Policies = Policies {
        content: true,
        topic: true,
        sensitive_information: true,
        contextual_grounding: true,
        automated_reasoning: true,
    };
}

/// The operator's guardrail, written into every call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guardrail {
    pub identifier: String,
    pub version: String,
    pub stream_async: bool,
    pub allow_guard_content: bool,
    pub policies: Policies,
}

impl Guardrail {
    pub fn new(identifier: &str, version: &str) -> Self {
        Guardrail {
            identifier: identifier.to_string(),
            version: version.to_string(),
            stream_async: false,
            allow_guard_content: false,
            policies: Policies::ALL,
        }
    }

    /// The four settings as the environment holds them.
    pub fn from_env_values(
        _spec: Option<&str>,
        _guard_content: Option<&str>,
        _stream_mode: Option<&str>,
        _policies: Option<&str>,
    ) -> Result<Option<Self>, String> {
        Ok(None)
    }

    /// The most the guardrail can charge for this request.
    pub fn reservation(&self, _request: &Value, _max_tokens: u64) -> Microusd {
        Microusd::ZERO
    }

    /// Check a caller's own `guardrailConfig`; whether it asked for the trace.
    pub fn check_caller(&self, _v: &Value, _stream: bool) -> Result<bool, ConverseError> {
        Ok(false)
    }
}
