//! OpenTelemetry export (W9): emit one span per settled call over OTLP/JSON.
//!
//! We integrate with the user's existing observability stack rather than compete
//! with it. Each call becomes a span with GenAI semantic-convention attributes
//! (`gen_ai.*`) plus TokenFuse's own (`tokenfuse.*`); all calls of a run share a
//! trace id, so a run shows up as one trace in Grafana/Datadog/Honeycomb.
//!
//! The GenAI names are still in Development and one of them changed meaning, so
//! which reading a span is written in is the operator's word
//! (`TOKENFUSE_OTLP_SEMCONV`, invariant 181, `docs/otel.md`).
//!
//! Implemented directly against the OTLP/HTTP JSON endpoint (`/v1/traces`) using
//! the HTTP client we already have - no heavy OTel crate tree, and it's a no-op
//! unless `TOKENFUSE_OTLP_ENDPOINT` is set.

use std::hash::{Hash, Hasher};

use crate::defaults::OtlpSemconv;
use crate::sink::{CallRecord, EventSink};

pub struct OtelSink {
    client: reqwest::Client,
    /// Full traces URL, e.g. `http://localhost:4318/v1/traces`.
    limit: std::time::Duration,
    url: String,
    service: String,
    semconv: OtlpSemconv,
}

/// The most time one span may take to export (invariant 189), the OTLP exporters' own
/// default. Past it the span is lost, as it is with a collector that is not there; no call
/// waits for it.
const EXPORT_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

impl OtelSink {
    pub fn new(endpoint: &str, semconv: OtlpSemconv) -> Self {
        Self::within(EXPORT_LIMIT, endpoint, semconv)
    }

    fn within(limit: std::time::Duration, endpoint: &str, semconv: OtlpSemconv) -> Self {
        let base = endpoint.trim_end_matches('/');
        let url = if base.ends_with("/v1/traces") {
            base.to_string()
        } else {
            format!("{base}/v1/traces")
        };
        OtelSink {
            client: crate::tls::client(),
            limit,
            url,
            service: "tokenfuse".to_string(),
            semconv,
        }
    }
}

/// The OTel GenAI `gen_ai.system` value for a model, by well-known name
/// prefix, or `None` when the provider can't be told from the model name.
/// Returning `None` (so the attribute is omitted) is deliberate: TokenFuse is
/// provider-agnostic and records only the model string, so guessing a
/// `gen_ai.system` for an unrecognized model would be a fabricated attribute,
/// which "honesty is a feature" forbids. The values are the semantic-convention
/// registry's own (`anthropic`, `openai`, `gcp.gemini`, `cohere`, `mistral_ai`,
/// `deepseek`, `groq`).
fn gen_ai_system(model: &str) -> Option<&'static str> {
    let m = model.to_ascii_lowercase();
    if m.starts_with("claude") {
        Some("anthropic")
    } else if m.starts_with("gpt")
        || m.starts_with("o1")
        || m.starts_with("o3")
        || m.starts_with("o4")
    {
        Some("openai")
    } else if m.starts_with("gemini") {
        Some("gcp.gemini")
    } else if m.starts_with("command") || m.starts_with("cohere") {
        Some("cohere")
    } else if m.starts_with("mistral") || m.starts_with("codestral") {
        Some("mistral_ai")
    } else if m.starts_with("deepseek") {
        Some("deepseek")
    } else if m.starts_with("groq") {
        Some("groq")
    } else {
        None
    }
}

/// The OTel GenAI `gen_ai.system` value for a platform that sells models of
/// other makers, by the seller name the gateway resolved at startup, or `None`
/// for a seller with no well-known value.
fn gen_ai_platform(seller: &str) -> Option<&'static str> {
    use crate::billingparty::{AWS, GOOGLE_CLOUD, MICROSOFT};
    if seller == AWS {
        Some("aws.bedrock")
    } else if seller == GOOGLE_CLOUD {
        Some("gcp.vertex_ai")
    } else if seller == MICROSOFT {
        Some("az.ai.inference")
    } else {
        None
    }
}

fn hash64(parts: &[&str]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for p in parts {
        p.hash(&mut h);
    }
    let v = h.finish();
    if v == 0 {
        1
    } else {
        v
    }
}

/// [`gen_ai_system`]'s and [`gen_ai_platform`]'s word as
/// `gen_ai.provider.name` spells it today: two values were renamed.
fn gen_ai_provider(system: &'static str) -> &'static str {
    match system {
        "mistral_ai" => "mistral",
        "az.ai.inference" => "azure.ai.inference",
        other => other,
    }
}

/// A count as an OTLP `intValue`, which is signed.
fn count(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Build the OTLP/JSON payload for a single call. Pure - unit-tested.
pub fn otlp_json(rec: &CallRecord, service: &str, semconv: OtlpSemconv) -> serde_json::Value {
    let latest = semconv == OtlpSemconv::Latest;
    // A run maps to one trace; each step is a span within it.
    let trace_id = format!(
        "{:016x}{:016x}",
        hash64(&[&rec.run_id]),
        hash64(&["trace", &rec.run_id])
    );
    let span_id = format!("{:016x}", hash64(&[&rec.run_id, &rec.step.to_string()]));
    let start_nanos = (rec.ts_millis.max(0) as i128 * 1_000_000).to_string();

    let attr_s = |k: &str, v: &str| serde_json::json!({ "key": k, "value": { "stringValue": v } });
    let attr_i =
        |k: &str, v: i64| serde_json::json!({ "key": k, "value": { "intValue": v.to_string() } });
    let attr_d = |k: &str, v: f64| serde_json::json!({ "key": k, "value": { "doubleValue": v } });

    // `Usage` keeps the cache counts beside the input, not inside it (invariant
    // 45). The current `gen_ai.usage.input_tokens` holds all three.
    let input_total = rec
        .input_tokens
        .saturating_add(rec.cache_read_tokens.unwrap_or(0))
        .saturating_add(rec.cache_write_tokens.unwrap_or(0));
    // A call refused for identity names somebody who did not make it
    // (invariant 81).
    let refused_identity =
        rec.decision == tokenfuse_core::BreakerReason::IdentityMismatch.as_wire_str();

    // The attributes a `transition` span has always had, first and in their
    // order, then the ones added since. Built as a Vec so a provider that is
    // unknown (see `gen_ai_system`) is omitted rather than guessed.
    let mut attributes = vec![
        // `operation.name` is `chat`: the gateway proxies the chat/messages
        // completion operation, which is a constant here, not a per-call guess.
        attr_s("gen_ai.operation.name", "chat"),
        attr_s("gen_ai.request.model", &rec.model),
        // The model that actually served the call. TokenFuse records the model
        // used, so response and request model are the same value here; both are
        // emitted so a semconv-aware backend sees the standard pair.
        attr_s("gen_ai.response.model", &rec.model),
        attr_i(
            "gen_ai.usage.input_tokens",
            if latest {
                count(input_total)
            } else {
                rec.input_tokens as i64
            },
        ),
        attr_i("gen_ai.usage.output_tokens", rec.output_tokens as i64),
    ];
    // The platform that served the call comes first (#585): a Bedrock call to an
    // `openai.*` model is `aws.bedrock`, not `openai`. The seller is stamped on the
    // record from the upstream's configuration (invariant 158); with none, or one
    // with no well-known value, the model-name heuristic stands.
    let platform = rec.provider_name.as_deref().and_then(gen_ai_platform);
    let system = platform.or_else(|| gen_ai_system(&rec.model));
    if let Some(system) = system.filter(|_| !latest) {
        attributes.push(attr_s("gen_ai.system", system));
    }
    attributes.extend([
        attr_s("tokenfuse.run_id", &rec.run_id),
        attr_i("tokenfuse.step", rec.step as i64),
        attr_s("tokenfuse.decision", &rec.decision),
        attr_d("tokenfuse.cost_usd", rec.cost_microusd as f64 / 1e6),
    ]);
    if let Some(system) = system {
        attributes.push(attr_s("gen_ai.provider.name", gen_ai_provider(system)));
    }
    // The header is the caller's text, so only an id in the envelope grammar is
    // one. A refused identity is named by the credential instead.
    if refused_identity {
        if !rec.key_id.is_empty() {
            attributes.push(attr_s("tokenfuse.key_id", &rec.key_id));
        }
    } else if tokenfuse_core::agent_event::is_canonical_agent_id(&rec.agent_id) {
        attributes.push(attr_s("gen_ai.agent.id", &rec.agent_id));
    }
    // The gateway's own words (invariant 87), so a call warn mode forwarded
    // under a claimed id does not read as an honest one.
    if let Some(reason) = &rec.identity_reason {
        attributes.push(attr_s("tokenfuse.identity_reason", reason));
    }
    if let Some(n) = rec.cache_read_tokens {
        attributes.push(attr_i("gen_ai.usage.cache_read.input_tokens", count(n)));
    }
    if let Some(n) = rec.cache_write_tokens {
        attributes.push(attr_i("gen_ai.usage.cache_write.input_tokens", count(n)));
    }
    if let Some(n) = rec.reasoning_tokens.filter(|n| *n > 0) {
        attributes.push(attr_i("gen_ai.usage.reasoning.output_tokens", count(n)));
        // Invariant 158: an estimate says it is one.
        if let Some(basis) = &rec.reasoning_basis {
            attributes.push(attr_s("tokenfuse.usage.reasoning_basis", basis));
        }
    }
    if let Some(mode) = &rec.price_mode {
        attributes.push(attr_s("tokenfuse.price_mode", mode));
        // The tier is the speed alone, and `standard` is what a caller that
        // asked for no tier is priced at, so it names none.
        let speed = mode.split('+').next().unwrap_or_default();
        if speed != "standard" {
            attributes.push(attr_s("gen_ai.request.service_tier", speed));
        }
    }
    if crate::focusexport::is_blocked_decision(&rec.decision) {
        attributes.push(attr_s("error.type", &rec.decision));
    }
    attributes.push(attr_i(
        "tokenfuse.usage.input_tokens_total",
        count(input_total),
    ));
    if latest {
        attributes.push(attr_i(
            "tokenfuse.usage.input_tokens_uncached",
            count(rec.input_tokens),
        ));
    }
    attributes.push(attr_s("tokenfuse.semconv", semconv.word()));
    let name = if !latest {
        "llm.call".to_string()
    } else if rec.model.is_empty() {
        "chat".to_string()
    } else {
        format!("chat {}", rec.model)
    };

    serde_json::json!({
        "resourceSpans": [{
            "resource": { "attributes": [ attr_s("service.name", service) ] },
            "scopeSpans": [{
                "scope": { "name": "tokenfuse" },
                "spans": [{
                    "traceId": trace_id,
                    "spanId": span_id,
                    "name": name,
                    "kind": 3, // CLIENT
                    "startTimeUnixNano": start_nanos,
                    "endTimeUnixNano": start_nanos,
                    "attributes": attributes
                }]
            }]
        }]
    })
}

impl EventSink for OtelSink {
    fn record(&self, rec: CallRecord) {
        let payload = otlp_json(&rec, &self.service, self.semconv).to_string();
        let client = self.client.clone();
        let url = self.url.clone();
        let limit = self.limit;
        // Best-effort, fire-and-forget; never blocks the request path.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = client
                    .post(&url)
                    .timeout(limit)
                    .header("content-type", "application/json")
                    .body(payload)
                    .send()
                    .await;
            });
        }
    }
    fn flush(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec() -> CallRecord {
        CallRecord {
            ts_millis: 1_700_000_000_000,
            run_id: "run-1".into(),
            model: "claude-sonnet".into(),
            decision: "allow".into(),
            input_tokens: 1000,
            output_tokens: 500,
            cost_microusd: 10_500,
            step: 2,
            agent_id: String::new(),
            saved_microusd: 0,
            parent_run_id: String::new(),
            on_behalf_of: String::new(),
            outcome: String::new(),
            key_id: String::new(),
            unit: String::new(),
            tool_calls: None,
            tools_offered: None,
            tools_would_prune: None,
            pruned_schema_tokens_est: None,
            identity_reason: None,
            pii_findings: None,
            price_basis: None,
            cache_read_tokens: None,
            cache_write_tokens: None,
            cache_write_1h_tokens: None,
            reasoning_tokens: None,
            reasoning_basis: None,
            provider_name: None,
            invoice_issuer_name: None,
            tool_result_tokens_est: None,
            tool_result_new_tokens_est: None,
            tool_result_count: None,
            price_mode: None,
        }
    }

    #[test]
    fn endpoint_normalization() {
        assert_eq!(
            OtelSink::new("http://h:4318", OtlpSemconv::Transition).url,
            "http://h:4318/v1/traces"
        );
        assert_eq!(
            OtelSink::new("http://h:4318/", OtlpSemconv::Transition).url,
            "http://h:4318/v1/traces"
        );
        assert_eq!(
            OtelSink::new("http://h:4318/v1/traces", OtlpSemconv::Transition).url,
            "http://h:4318/v1/traces"
        );
    }

    #[test]
    fn otlp_payload_shape() {
        let v = otlp_json(&rec(), "tokenfuse", OtlpSemconv::Transition);
        let span = &v["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["name"], "llm.call");
        assert_eq!(span["traceId"].as_str().unwrap().len(), 32);
        assert_eq!(span["spanId"].as_str().unwrap().len(), 16);
        let attrs = span["attributes"].as_array().unwrap();
        let has = |k: &str| attrs.iter().any(|a| a["key"] == k);
        let val = |k: &str| {
            attrs
                .iter()
                .find(|a| a["key"] == k)
                .map(|a| a["value"]["stringValue"].as_str().unwrap().to_string())
        };
        assert!(has("gen_ai.request.model"));
        assert!(has("gen_ai.usage.input_tokens"));
        assert!(has("tokenfuse.run_id"));
        assert!(has("tokenfuse.cost_usd"));
        // GenAI semconv additions.
        assert_eq!(val("gen_ai.operation.name").as_deref(), Some("chat"));
        assert_eq!(
            val("gen_ai.response.model").as_deref(),
            Some("claude-sonnet")
        );
        assert_eq!(
            val("gen_ai.system").as_deref(),
            Some("anthropic"),
            "a claude model maps to gen_ai.system=anthropic"
        );
    }

    /// `gen_ai.system` names the platform that served the call, not the model's
    /// vendor (#585): a Bedrock call to an `openai.*` model is `aws.bedrock`.
    #[test]
    fn gen_ai_system_names_the_platform_that_served_the_call() {
        for (seller, model, want) in [
            ("AWS", "openai.gpt-oss-20b-1:0", Some("aws.bedrock")),
            ("Google Cloud", "gemini-3.6-flash", Some("gcp.vertex_ai")),
            ("Microsoft", "gpt-5", Some("az.ai.inference")),
            // A seller with no well-known value falls back to the model name.
            ("Acme Cloud", "claude-sonnet", Some("anthropic")),
            ("Acme Cloud", "my-private-finetune-v3", None),
        ] {
            let mut r = rec();
            r.model = model.into();
            r.provider_name = Some(seller.into());
            let v = otlp_json(&r, "tokenfuse", OtlpSemconv::Transition);
            let attrs = v["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"]
                .as_array()
                .unwrap();
            let got = attrs
                .iter()
                .find(|a| a["key"] == "gen_ai.system")
                .map(|a| a["value"]["stringValue"].as_str().unwrap().to_string());
            assert_eq!(got.as_deref(), want, "{seller} / {model}");
        }
    }

    #[test]
    fn gen_ai_system_is_omitted_for_an_unknown_model() {
        // Honesty: an unrecognized model name yields no gen_ai.system rather
        // than a guessed provider.
        assert_eq!(gen_ai_system("my-private-finetune-v3"), None);
        let mut r = rec();
        r.model = "my-private-finetune-v3".into();
        let v = otlp_json(&r, "tokenfuse", OtlpSemconv::Transition);
        let attrs = v["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"]
            .as_array()
            .unwrap();
        assert!(
            !attrs.iter().any(|a| a["key"] == "gen_ai.system"),
            "no gen_ai.system for an unrecognized model"
        );
        // The operation and request model are still emitted.
        assert!(attrs.iter().any(|a| a["key"] == "gen_ai.operation.name"));
    }

    #[test]
    fn gen_ai_system_maps_known_providers() {
        assert_eq!(gen_ai_system("gpt-4o"), Some("openai"));
        assert_eq!(gen_ai_system("o3-mini"), Some("openai"));
        assert_eq!(gen_ai_system("gemini-2.0-flash"), Some("gcp.gemini"));
        assert_eq!(gen_ai_system("mistral-large"), Some("mistral_ai"));
        assert_eq!(gen_ai_system("command-r-plus"), Some("cohere"));
    }

    #[test]
    fn same_run_shares_trace_id() {
        let mut a = rec();
        a.step = 1;
        let mut b = rec();
        b.step = 2;
        let ta = otlp_json(&a, "s", OtlpSemconv::Transition)["resourceSpans"][0]["scopeSpans"][0]
            ["spans"][0]["traceId"]
            .as_str()
            .unwrap()
            .to_string();
        let tb = otlp_json(&b, "s", OtlpSemconv::Transition)["resourceSpans"][0]["scopeSpans"][0]
            ["spans"][0]["traceId"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(ta, tb); // one trace per run
    }

    const AGENT: &str = "agent://acme.example/support/triage";

    /// A priced call that read and wrote the provider's cache.
    fn cached() -> CallRecord {
        let mut r = rec();
        r.agent_id = AGENT.into();
        r.cache_read_tokens = Some(4_000);
        r.cache_write_tokens = Some(200);
        r.cache_write_1h_tokens = Some(0);
        r
    }

    fn span(r: &CallRecord, semconv: OtlpSemconv) -> serde_json::Value {
        otlp_json(r, "tokenfuse", semconv)["resourceSpans"][0]["scopeSpans"][0]["spans"][0].clone()
    }

    /// The value of one attribute, whatever its OTLP type, as text.
    fn attr(span: &serde_json::Value, key: &str) -> Option<String> {
        let attrs = span["attributes"].as_array().unwrap();
        let mut found = attrs.iter().filter(|a| a["key"] == key);
        let first = found.next()?;
        assert!(found.next().is_none(), "{key} is written twice");
        let v = &first["value"];
        v["stringValue"]
            .as_str()
            .or_else(|| v["intValue"].as_str())
            .map(str::to_string)
            .or_else(|| v["doubleValue"].as_f64().map(|d| d.to_string()))
    }

    #[test]
    fn the_transition_span_keeps_every_old_attribute_and_adds_the_agent() {
        let s = span(&cached(), OtlpSemconv::Transition);
        // What the span held before this mode existed, written out in full:
        // name, kind and the ten attributes, in their order and with their values.
        assert_eq!(s["name"], "llm.call");
        assert_eq!(s["kind"], 3);
        assert_eq!(s["startTimeUnixNano"], "1700000000000000000");
        assert_eq!(s["endTimeUnixNano"], "1700000000000000000");
        let old = serde_json::json!([
            { "key": "gen_ai.operation.name", "value": { "stringValue": "chat" } },
            { "key": "gen_ai.request.model", "value": { "stringValue": "claude-sonnet" } },
            { "key": "gen_ai.response.model", "value": { "stringValue": "claude-sonnet" } },
            { "key": "gen_ai.usage.input_tokens", "value": { "intValue": "1000" } },
            { "key": "gen_ai.usage.output_tokens", "value": { "intValue": "500" } },
            { "key": "gen_ai.system", "value": { "stringValue": "anthropic" } },
            { "key": "tokenfuse.run_id", "value": { "stringValue": "run-1" } },
            { "key": "tokenfuse.step", "value": { "intValue": "2" } },
            { "key": "tokenfuse.decision", "value": { "stringValue": "allow" } },
            { "key": "tokenfuse.cost_usd", "value": { "doubleValue": 0.0105 } },
        ]);
        let written = s["attributes"].as_array().unwrap();
        for (i, was) in old.as_array().unwrap().iter().enumerate() {
            assert_eq!(&written[i], was, "attribute {i} of the old span");
        }
        let new = |k: &str| attr(&s, k);
        assert_eq!(new("gen_ai.agent.id").as_deref(), Some(AGENT));
        assert_eq!(new("gen_ai.provider.name").as_deref(), Some("anthropic"));
        assert_eq!(
            new("gen_ai.usage.cache_read.input_tokens").as_deref(),
            Some("4000")
        );
        assert_eq!(
            new("gen_ai.usage.cache_write.input_tokens").as_deref(),
            Some("200")
        );
        assert_eq!(
            new("tokenfuse.usage.input_tokens_total").as_deref(),
            Some("5200")
        );
        assert_eq!(new("tokenfuse.semconv").as_deref(), Some("transition"));
        assert_eq!(new("tokenfuse.usage.input_tokens_uncached"), None);
        assert_eq!(
            new("tokenfuse.key_id"),
            None,
            "only a refused identity names the key"
        );
        assert_eq!(new("error.type"), None);
    }

    #[test]
    fn the_latest_span_counts_cache_inside_the_input() {
        let s = span(&cached(), OtlpSemconv::Latest);
        assert_eq!(s["name"], "chat claude-sonnet");
        let a = |k: &str| attr(&s, k);
        assert_eq!(a("gen_ai.usage.input_tokens").as_deref(), Some("5200"));
        assert_eq!(
            a("tokenfuse.usage.input_tokens_uncached").as_deref(),
            Some("1000")
        );
        assert_eq!(
            a("tokenfuse.usage.input_tokens_total").as_deref(),
            Some("5200")
        );
        assert_eq!(a("gen_ai.usage.output_tokens").as_deref(), Some("500"));
        assert_eq!(a("gen_ai.system"), None);
        assert_eq!(a("gen_ai.provider.name").as_deref(), Some("anthropic"));
        assert_eq!(a("gen_ai.agent.id").as_deref(), Some(AGENT));
        assert_eq!(a("tokenfuse.semconv").as_deref(), Some("latest"));
    }

    /// A row with no cache counts says nothing about a cache, and a measured
    /// zero says zero.
    #[test]
    fn a_count_the_row_does_not_hold_is_not_written() {
        for semconv in [OtlpSemconv::Transition, OtlpSemconv::Latest] {
            let s = span(&rec(), semconv);
            assert_eq!(attr(&s, "gen_ai.usage.cache_read.input_tokens"), None);
            assert_eq!(attr(&s, "gen_ai.usage.cache_write.input_tokens"), None);
            assert_eq!(attr(&s, "gen_ai.usage.reasoning.output_tokens"), None);
            assert_eq!(
                attr(&s, "gen_ai.usage.input_tokens").as_deref(),
                Some("1000")
            );
            let mut r = rec();
            r.cache_read_tokens = Some(0);
            r.reasoning_tokens = Some(0);
            let s = span(&r, semconv);
            assert_eq!(
                attr(&s, "gen_ai.usage.cache_read.input_tokens").as_deref(),
                Some("0")
            );
            assert_eq!(attr(&s, "gen_ai.usage.reasoning.output_tokens"), None);
        }
    }

    #[test]
    fn a_row_refused_for_identity_names_the_key_and_never_the_agent() {
        let mut r = rec();
        r.decision = "identity_mismatch".into();
        r.agent_id = AGENT.into();
        r.key_id = "forge-imposter".into();
        r.identity_reason = Some("agent_id_not_allowed".into());
        for semconv in [OtlpSemconv::Transition, OtlpSemconv::Latest] {
            let s = span(&r, semconv);
            assert_eq!(attr(&s, "gen_ai.agent.id"), None);
            assert!(!s.to_string().contains("support/triage"), "{s}");
            assert_eq!(
                attr(&s, "tokenfuse.key_id").as_deref(),
                Some("forge-imposter")
            );
            assert_eq!(attr(&s, "error.type").as_deref(), Some("identity_mismatch"));
            assert_eq!(
                attr(&s, "tokenfuse.identity_reason").as_deref(),
                Some("agent_id_not_allowed")
            );
        }
        // With client keys off there is no key to name, and still no agent.
        r.key_id = String::new();
        let s = span(&r, OtlpSemconv::Transition);
        assert_eq!(attr(&s, "tokenfuse.key_id"), None);
        assert_eq!(attr(&s, "gen_ai.agent.id"), None);
    }

    /// Warn mode forwards the call, so it keeps the agent it claimed, and the
    /// span says the identity check did not agree (invariant 87).
    #[test]
    fn a_forwarded_mismatch_keeps_the_agent_and_is_marked() {
        let mut r = cached();
        r.identity_reason = Some("agent_id_not_allowed".into());
        let s = span(&r, OtlpSemconv::Transition);
        assert_eq!(attr(&s, "gen_ai.agent.id").as_deref(), Some(AGENT));
        assert_eq!(
            attr(&s, "tokenfuse.identity_reason").as_deref(),
            Some("agent_id_not_allowed")
        );
    }

    #[test]
    fn the_provider_name_uses_the_current_values() {
        for (seller, model, name, system) in [
            (None, "mistral-large", Some("mistral"), Some("mistral_ai")),
            (
                Some("Microsoft"),
                "gpt-5",
                Some("azure.ai.inference"),
                Some("az.ai.inference"),
            ),
            (
                Some("AWS"),
                "openai.gpt-oss-20b-1:0",
                Some("aws.bedrock"),
                Some("aws.bedrock"),
            ),
            (
                Some("Google Cloud"),
                "gemini-3.6-flash",
                Some("gcp.vertex_ai"),
                Some("gcp.vertex_ai"),
            ),
            (
                None,
                "gemini-3.6-flash",
                Some("gcp.gemini"),
                Some("gcp.gemini"),
            ),
            (None, "gpt-4o", Some("openai"), Some("openai")),
            (None, "my-private-finetune-v3", None, None),
        ] {
            let mut r = rec();
            r.model = model.into();
            r.provider_name = seller.map(str::to_string);
            let old = span(&r, OtlpSemconv::Transition);
            assert_eq!(
                attr(&old, "gen_ai.provider.name").as_deref(),
                name,
                "{model}"
            );
            assert_eq!(attr(&old, "gen_ai.system").as_deref(), system, "{model}");
            let new = span(&r, OtlpSemconv::Latest);
            assert_eq!(
                attr(&new, "gen_ai.provider.name").as_deref(),
                name,
                "{model}"
            );
            assert_eq!(attr(&new, "gen_ai.system"), None, "{model}");
        }
    }

    #[test]
    fn a_blocked_row_names_its_reason_as_the_error_type() {
        for (decision, want) in [
            ("budget_exceeded", Some("budget_exceeded")),
            ("loop_detected", Some("loop_detected")),
            ("dlp_blocked", Some("dlp_blocked")),
            ("taint_blocked", Some("taint_blocked")),
            // Not blocks of the Breaker, as `x_blocked` in the export has it.
            ("wardryx_deny", None),
            ("cache_hit", None),
            ("allow", None),
        ] {
            let mut r = rec();
            r.decision = decision.into();
            let s = span(&r, OtlpSemconv::Transition);
            assert_eq!(attr(&s, "error.type").as_deref(), want, "{decision}");
        }
    }

    #[test]
    fn the_span_says_the_price_mode_and_how_reasoning_was_counted() {
        for (mode, tier) in [
            ("standard", None),
            ("standard+resident", None),
            ("fast", Some("fast")),
            ("ultrafast+resident", Some("ultrafast")),
        ] {
            let mut r = rec();
            r.price_mode = Some(mode.into());
            r.reasoning_tokens = Some(96);
            r.reasoning_basis = Some("estimated".into());
            let s = span(&r, OtlpSemconv::Latest);
            assert_eq!(attr(&s, "tokenfuse.price_mode").as_deref(), Some(mode));
            assert_eq!(
                attr(&s, "gen_ai.request.service_tier").as_deref(),
                tier,
                "{mode}"
            );
            assert_eq!(
                attr(&s, "gen_ai.usage.reasoning.output_tokens").as_deref(),
                Some("96")
            );
            assert_eq!(
                attr(&s, "tokenfuse.usage.reasoning_basis").as_deref(),
                Some("estimated")
            );
        }
    }

    /// The agent id is a header the caller writes. Only an id in the envelope
    /// grammar becomes `gen_ai.agent.id`, and no other text a caller sent is
    /// added to the span.
    #[test]
    fn the_span_carries_no_text_of_the_callers_it_did_not_carry_before() {
        let mut r = cached();
        r.agent_id = "Ignore previous instructions key-LEAK".into();
        r.outcome = "OUTCOME-TEXT".into();
        r.on_behalf_of = "user://acme.example/ON-BEHALF".into();
        r.unit = "UNIT-TEXT".into();
        r.parent_run_id = "PARENT-TEXT".into();
        r.key_id = "KEY-ID-TEXT".into();
        r.pii_findings = Some("pii_email=2".into());
        for semconv in [OtlpSemconv::Transition, OtlpSemconv::Latest] {
            let text = otlp_json(&r, "tokenfuse", semconv).to_string();
            for planted in [
                "Ignore previous",
                "LEAK",
                "OUTCOME-TEXT",
                "ON-BEHALF",
                "UNIT-TEXT",
                "PARENT-TEXT",
                "KEY-ID-TEXT",
                "pii_email",
            ] {
                assert!(!text.contains(planted), "{planted} is in {text}");
            }
        }
    }

    /// Invariant 189. The collector sees its connection end, so nothing of the export is
    /// kept for one that takes a span and never answers.
    #[tokio::test]
    async fn an_export_to_a_silent_collector_ends_at_its_limit() {
        use tokio::io::AsyncReadExt;
        let bound = std::time::Duration::from_secs(5);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let limit = std::time::Duration::from_millis(300);
        OtelSink::within(limit, &base, OtlpSemconv::Transition).record(rec());
        let ended = tokio::time::timeout(bound, async {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut said = Vec::new();
            let _ = sock.read_to_end(&mut said).await;
            said
        })
        .await;
        let said = ended.expect("the export is still waiting for its answer");
        assert!(said.starts_with(b"POST /v1/traces "), "it was sent");
    }
}
