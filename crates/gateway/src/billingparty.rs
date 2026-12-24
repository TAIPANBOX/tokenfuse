//! Who sells a call and who made the model it ran (invariant 158).
//!
//! FOCUS keeps three parties apart. `ProviderName` is the entity that made the
//! service available for purchase, `PublisherName` the entity that produced
//! it, `InvoiceIssuerName` the entity that invoices for it. Calling OpenAI's
//! own API, all three are OpenAI. Calling gpt-oss on Amazon Bedrock, AWS sells
//! it and sends the invoice, and OpenAI made the model. The export used to
//! read all three off the model name, so every Bedrock gpt-oss row named
//! OpenAI as the party sending an invoice that AWS sends (R3 of the Bedrock
//! runs, 2026-12-10).
//!
//! So the seller comes from the upstream's configuration, decided once at
//! startup ([`from_config`]): `TOKENFUSE_UPSTREAM_PROVIDER` when the operator
//! names it, else the host of `TOKENFUSE_UPSTREAM` ([`from_upstream_url`]).
//! It is never read from the request, the wire format or the model name. The
//! model's maker comes from the model name ([`publisher_from_model`]), which
//! is the one place that names it.

/// The name the operator may give the seller of this gateway's upstream.
pub const OVERRIDE_VAR: &str = "TOKENFUSE_UPSTREAM_PROVIDER";

/// The name the operator may give the party that issues the invoice, when it is
/// not the seller's short name (AWS's own FOCUS export names a legal entity,
/// such as `Amazon Web Services EMEA SARL`, as `InvoiceIssuerName`).
pub const INVOICE_ISSUER_VAR: &str = "TOKENFUSE_UPSTREAM_INVOICE_ISSUER";

/// The longest name [`OVERRIDE_VAR`] or [`INVOICE_ISSUER_VAR`] may carry, in
/// characters.
pub const MAX_NAME_CHARS: usize = 64;

pub const AWS: &str = "AWS";
pub const GOOGLE_CLOUD: &str = "Google Cloud";
pub const MICROSOFT: &str = "Microsoft";
pub const ANTHROPIC: &str = "Anthropic";
pub const OPENAI: &str = "OpenAI";
pub const OPENROUTER: &str = "OpenRouter";

/// AWS's domains, each a suffix a host must end with at a label: the classic
/// endpoints, China's, the European Sovereign Cloud's (`amazonaws.eu`), and
/// `api.aws`, where the dual-stack endpoints and Bedrock's OpenAI-compatible
/// `bedrock-mantle.<region>.api.aws` live. A custom domain, a CNAME, a proxy or
/// an IP address in front of Bedrock is none of these and needs
/// [`OVERRIDE_VAR`].
const AWS_SUFFIXES: &[&str] = &[
    ".amazonaws.com",
    ".amazonaws.com.cn",
    ".amazonaws.eu",
    ".api.aws",
];

/// Azure's AI endpoints, each a suffix a host must end with at a label.
const AZURE_SUFFIXES: &[&str] = &[
    ".openai.azure.com",
    ".services.ai.azure.com",
    ".cognitiveservices.azure.com",
    ".models.ai.azure.com",
    ".inference.ai.azure.com",
];

/// The seller of the upstream a URL names, from its host alone, or `None` for a
/// host this gateway does not recognize (a local proxy, a self-hosted server).
///
/// - Amazon Bedrock: a host under one of [`AWS_SUFFIXES`] with a label that
///   starts with `bedrock` (`bedrock-runtime.<region>.amazonaws.com`,
///   its FIPS twin, a VPC endpoint `vpce-....bedrock-runtime...`): AWS.
/// - Vertex AI: `aiplatform.googleapis.com` and `<region>-aiplatform...`:
///   Google Cloud.
/// - Azure AI endpoints ([`AZURE_SUFFIXES`]): Microsoft.
/// - The vendors' own APIs, the resellers the price book prices and OpenRouter, by their
///   exact hosts.
pub fn from_upstream_url(url: &str) -> Option<&'static str> {
    let parsed = reqwest::Url::parse(url.trim()).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    from_host(host.trim_end_matches('.'))
}

fn from_host(host: &str) -> Option<&'static str> {
    let aws = AWS_SUFFIXES.iter().any(|s| host.ends_with(s));
    if aws && host.split('.').any(|label| label.starts_with("bedrock")) {
        return Some(AWS);
    }
    if host == "aiplatform.googleapis.com"
        || host.ends_with("-aiplatform.googleapis.com")
        || host.ends_with(".aiplatform.googleapis.com")
    {
        return Some(GOOGLE_CLOUD);
    }
    if AZURE_SUFFIXES.iter().any(|s| host.ends_with(s)) {
        return Some(MICROSOFT);
    }
    match host {
        "api.anthropic.com" => Some(ANTHROPIC),
        "api.openai.com" => Some(OPENAI),
        "openrouter.ai" => Some(OPENROUTER),
        // Direct vendors and resellers the price book prices, each named as itself (#584),
        // so the startup warning is left for custom domains, proxies and IP addresses.
        "api.deepseek.com" => Some("DeepSeek"),
        "api.moonshot.ai" | "api.moonshot.cn" => Some("Moonshot AI"),
        "api.z.ai" => Some("Z.ai"),
        "api.mistral.ai" => Some("Mistral AI"),
        "api.groq.com" => Some("Groq"),
        "api.together.xyz" => Some("Together AI"),
        "api.fireworks.ai" => Some("Fireworks AI"),
        _ => None,
    }
}

/// The seller this gateway's rows name, from its configuration: the operator's
/// [`OVERRIDE_VAR`] when set, else the upstream URL's host. A blank override is
/// unset (invariant 98). An override that is too long or carries a character
/// outside printable ASCII is refused, naming the variable, so a mistyped
/// value stops the gateway rather than reaching every invoice row.
pub fn from_config(
    override_value: Option<&str>,
    upstream: Option<&str>,
) -> Result<Option<String>, String> {
    if let Some(name) = checked_name(OVERRIDE_VAR, override_value, Alphabet::PrintableAscii)? {
        return Ok(Some(name));
    }
    Ok(upstream.and_then(from_upstream_url).map(str::to_string))
}

/// The party that issues the invoice, when the operator names it apart from the
/// seller with [`INVOICE_ISSUER_VAR`]; `None` means the seller issues it, which
/// is what the export writes then. A legal entity's name need not be ASCII
/// (`Amazon AWS Serviços Brasil Ltda.`), so any printable character is
/// accepted; a control character and an over-long name are refused.
pub fn invoice_issuer_from_config(value: Option<&str>) -> Result<Option<String>, String> {
    checked_name(INVOICE_ISSUER_VAR, value, Alphabet::PrintableUnicode)
}

/// What a configured name may be written in: the seller is a short tag
/// (`AWS`), the invoice issuer a legal entity's name in any script.
#[derive(Clone, Copy)]
enum Alphabet {
    PrintableAscii,
    PrintableUnicode,
}

impl Alphabet {
    fn accepts(self, c: char) -> bool {
        match self {
            Alphabet::PrintableAscii => (' '..='~').contains(&c),
            Alphabet::PrintableUnicode => {
                !c.is_control() && !tokenfuse_core::injection::is_invisible(c)
            }
        }
    }

    fn words(self) -> &'static str {
        match self {
            Alphabet::PrintableAscii => "printable ASCII",
            Alphabet::PrintableUnicode => {
                "printable characters (no control or invisible characters)"
            }
        }
    }
}

/// A name an operator gave for an invoice row: blank is unset; too long, or a
/// character outside `alphabet`, is refused naming `var` and what is wrong.
fn checked_name(
    var: &str,
    value: Option<&str>,
    alphabet: Alphabet,
) -> Result<Option<String>, String> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let chars = v.chars().count();
    if chars > MAX_NAME_CHARS {
        return Err(format!(
            "{var} is {chars} characters long; a party that sells or invoices this gateway's \
             upstream is named in at most {MAX_NAME_CHARS}"
        ));
    }
    if let Some(bad) = v.chars().find(|c| !alphabet.accepts(*c)) {
        return Err(format!(
            "{var} carries U+{:04X}, which it does not accept: it takes {}",
            bad as u32,
            alphabet.words()
        ));
    }
    Ok(Some(v.to_string()))
}

/// A Bedrock cross-region inference profile names a geography before the
/// vendor: `eu.amazon.nova-2-lite-v1:0`, `global.anthropic.claude-...`.
const GEO_PREFIXES: &[&str] = &[
    "global.", "us-gov.", "us.", "eu.", "apac.", "jp.", "au.", "ca.", "in.",
];

/// The vendor a model id names before a `.` (Bedrock's `openai.gpt-oss-20b`)
/// or a `/` (OpenRouter's and Vertex AI's `openai/gpt-oss-120b`,
/// `google/gemini-2.5-flash`).
fn vendor(prefix: &str) -> Option<&'static str> {
    Some(match prefix {
        "openai" => OPENAI,
        "anthropic" => ANTHROPIC,
        "amazon" => "Amazon",
        "google" => "Google",
        "meta" | "meta-llama" => "Meta",
        "mistral" | "mistralai" => "Mistral AI",
        "deepseek" | "deepseek-ai" => "DeepSeek",
        "cohere" => "Cohere",
        "ai21" => "AI21 Labs",
        "moonshotai" => "Moonshot AI",
        "z-ai" => "Z.ai",
        "x-ai" => "xAI",
        "qwen" => "Qwen",
        "minimax" => "MiniMax",
        "writer" => "Writer",
        "nvidia" => "NVIDIA",
        _ => return None,
    })
}

/// The maker of the model a call ran, from its id: the vendor a Bedrock,
/// OpenRouter or Vertex AI id names first (after a Bedrock geography), else
/// the family the name belongs to, else `"Unknown"` rather than a guess.
pub fn publisher_from_model(model: &str) -> &'static str {
    let m = model.trim().to_ascii_lowercase();
    let rest = GEO_PREFIXES
        .iter()
        .find_map(|g| m.strip_prefix(g))
        .unwrap_or(&m);
    if let Some(cut) = rest.find(['.', '/']) {
        if let Some(name) = vendor(&rest[..cut]) {
            return name;
        }
    }
    if m.contains("claude") {
        ANTHROPIC
    } else if m.contains("gpt")
        || m.contains("chatgpt")
        || m.starts_with("o1")
        || m.starts_with("o3")
        || m.starts_with("o4")
    {
        OPENAI
    } else if m.contains("gemini") {
        "Google"
    } else if m.contains("llama") {
        "Meta"
    } else if m.contains("mistral") {
        "Mistral AI"
    } else {
        "Unknown"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bedrock_upstream_is_sold_and_invoiced_by_aws() {
        for url in [
            // The Bedrock door of stack-k8s, as R3 ran it (2026-12-10).
            "https://bedrock-runtime.eu-central-1.amazonaws.com/openai/v1/chat/completions",
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/converse",
            "https://vpce-0abc.bedrock-runtime.eu-central-1.vpce.amazonaws.com/openai/v1/chat/completions",
            "https://bedrock-runtime-fips.us-east-1.amazonaws.com/openai/v1/chat/completions",
            "https://BEDROCK-RUNTIME.EU-CENTRAL-1.AMAZONAWS.COM./openai/v1/chat/completions",
            "https://bedrock-runtime.cn-north-1.amazonaws.com.cn/openai/v1/chat/completions",
            // Bedrock's OpenAI-compatible Mantle endpoint and a dual-stack runtime host, both
            // under api.aws (review of #580: R0 listed models on bedrock-mantle).
            "https://bedrock-mantle.eu-central-1.api.aws/v1/chat/completions",
            "https://bedrock-runtime.eu-central-1.api.aws/openai/v1/chat/completions",
            // The AWS European Sovereign Cloud.
            "https://bedrock-runtime.eusc-de-east-1.amazonaws.eu/openai/v1/chat/completions",
        ] {
            assert_eq!(from_upstream_url(url), Some(AWS), "{url}");
        }
    }

    #[test]
    fn the_other_clouds_and_the_vendors_are_named_by_their_hosts() {
        let cases = [
            (
                "https://europe-west4-aiplatform.googleapis.com/v1/projects/p/locations/europe-west4/endpoints/openapi/chat/completions",
                Some(GOOGLE_CLOUD),
            ),
            (
                "https://aiplatform.googleapis.com/v1/projects/p/locations/global/endpoints/openapi/chat/completions",
                Some(GOOGLE_CLOUD),
            ),
            (
                "https://acme.openai.azure.com/openai/deployments/d/chat/completions",
                Some(MICROSOFT),
            ),
            ("https://acme.services.ai.azure.com/models/chat/completions", Some(MICROSOFT)),
            ("https://api.anthropic.com/v1/messages", Some(ANTHROPIC)),
            ("https://api.openai.com/v1/chat/completions", Some(OPENAI)),
            ("https://openrouter.ai/api/v1/chat/completions", Some(OPENROUTER)),
            // Direct vendors and resellers the price book prices (#584).
            ("https://api.deepseek.com/chat/completions", Some("DeepSeek")),
            ("https://api.moonshot.ai/v1/chat/completions", Some("Moonshot AI")),
            ("https://api.z.ai/api/paas/v4/chat/completions", Some("Z.ai")),
            ("https://api.mistral.ai/v1/chat/completions", Some("Mistral AI")),
            ("https://api.groq.com/openai/v1/chat/completions", Some("Groq")),
            ("https://api.together.xyz/v1/chat/completions", Some("Together AI")),
            ("https://api.fireworks.ai/inference/v1/chat/completions", Some("Fireworks AI")),
        ];
        for (url, want) in cases {
            assert_eq!(from_upstream_url(url), want, "{url}");
        }
    }

    #[test]
    fn a_host_that_only_looks_like_a_cloud_is_not_one() {
        for url in [
            "http://127.0.0.1:4000/v1/chat/completions",
            "https://bedrock.example.com/openai/v1/chat/completions",
            "https://s3.eu-central-1.amazonaws.com/x",
            "https://s3.eu-central-1.api.aws/x",
            "https://s3.eusc-de-east-1.amazonaws.eu/x",
            "https://llm.corp.example/openai/v1/chat/completions",
            "https://api.aws.evil.example/bedrock-runtime",
            "https://bedrock-runtime.api.aws.evil.example/v1",
            "https://amazonaws.com.evil.example/bedrock-runtime",
            "https://evilaiplatform.googleapis.com.example/v1",
            "https://openai.azure.com.example/x",
            "https://api.openai.com.example/v1",
            "https://api.deepseek.com.example/v1",
            "https://api.moonshot.ai.example/v1",
            "https://api.z.ai.example/v1",
            "https://api.mistral.ai.example/v1",
            "https://api.groq.com.example/v1",
            "https://api.together.xyz.example/v1",
            "https://api.fireworks.ai.example/v1",
            "https://evil-api.groq.com/v1",
            "not a url",
            "",
        ] {
            assert_eq!(from_upstream_url(url), None, "{url}");
        }
    }

    #[test]
    fn the_operators_name_wins_and_a_bad_one_is_refused() {
        let bedrock =
            Some("https://bedrock-runtime.eu-central-1.amazonaws.com/openai/v1/chat/completions");
        assert_eq!(from_config(None, bedrock), Ok(Some(AWS.to_string())));
        assert_eq!(
            from_config(Some("  Acme Cloud  "), bedrock),
            Ok(Some("Acme Cloud".to_string())),
            "the configured name wins over the host"
        );
        assert_eq!(
            from_config(
                Some("AWS"),
                Some("http://127.0.0.1:4000/v1/chat/completions")
            ),
            Ok(Some(AWS.to_string())),
            "a local proxy in front of Bedrock is named by the operator"
        );
        assert_eq!(
            from_config(Some("   "), bedrock),
            Ok(Some(AWS.to_string())),
            "blank is unset"
        );
        assert_eq!(from_config(None, None), Ok(None));
        assert_eq!(from_config(None, Some("http://127.0.0.1:4000/x")), Ok(None));
        for bad in ["a\nb", "\u{0436}", &"x".repeat(MAX_NAME_CHARS + 1)] {
            let e = from_config(Some(bad), bedrock).unwrap_err();
            assert!(e.contains(OVERRIDE_VAR), "{e}");
        }
        assert!(
            from_config(Some(&"x".repeat(MAX_NAME_CHARS)), None).is_ok(),
            "64 is allowed"
        );
    }

    #[test]
    fn the_invoice_issuer_is_named_apart_only_when_configured() {
        assert_eq!(invoice_issuer_from_config(None), Ok(None));
        assert_eq!(
            invoice_issuer_from_config(Some("  ")),
            Ok(None),
            "blank is unset"
        );
        assert_eq!(
            invoice_issuer_from_config(Some(" Amazon Web Services EMEA SARL ")),
            Ok(Some("Amazon Web Services EMEA SARL".to_string()))
        );
        assert_eq!(
            invoice_issuer_from_config(Some("Amazon AWS Servi\u{00e7}os Brasil Ltda.")),
            Ok(Some("Amazon AWS Servi\u{00e7}os Brasil Ltda.".to_string())),
            "a legal entity's name need not be ASCII"
        );
        for bad in [
            "a\tb",
            "a\u{0007}b",
            "a\u{202e}b",
            &"x".repeat(MAX_NAME_CHARS + 1),
        ] {
            let e = invoice_issuer_from_config(Some(bad)).unwrap_err();
            assert!(e.contains(INVOICE_ISSUER_VAR), "{e}");
            assert!(!e.contains(OVERRIDE_VAR), "names its own variable: {e}");
        }
        assert!(invoice_issuer_from_config(Some("a\tb"))
            .unwrap_err()
            .contains("U+0009"));
    }

    #[test]
    fn the_publisher_is_the_vendor_the_model_id_names() {
        let cases = [
            ("openai.gpt-oss-20b-1:0", OPENAI),
            ("openai.gpt-oss-120b-1:0", OPENAI),
            ("amazon.nova-2-lite-v1:0", "Amazon"),
            ("eu.amazon.nova-2-lite-v1:0", "Amazon"),
            ("in.amazon.nova-2-lite-v1:0", "Amazon"),
            ("global.anthropic.claude-fable-5-2", ANTHROPIC),
            ("anthropic.claude-haiku-5-5", ANTHROPIC),
            ("us.meta.llama4-maverick-17b-instruct-v1:0", "Meta"),
            ("mistral.mistral-large-2407-v1:0", "Mistral AI"),
            ("deepseek.v3-v1:0", "DeepSeek"),
            ("openai/gpt-oss-120b", OPENAI),
            ("anthropic/claude-haiku-5.5", ANTHROPIC),
            ("google/gemini-2.5-flash", "Google"),
            ("moonshotai/kimi-k3", "Moonshot AI"),
            ("z-ai/glm-5.3", "Z.ai"),
            ("claude-sonnet", ANTHROPIC),
            ("gpt-4o", OPENAI),
            ("o3-mini", OPENAI),
            ("gemini-2.5-pro", "Google"),
            ("llama-3", "Meta"),
            ("mistral-large", "Mistral AI"),
            ("totally-new-model", "Unknown"),
            ("", "Unknown"),
        ];
        for (model, want) in cases {
            assert_eq!(publisher_from_model(model), want, "{model}");
        }
    }
}
