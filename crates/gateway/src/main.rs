//! TokenFuse gateway binary. Defaults are safe for a drop-in trial: in-process
//! ledger, an illustrative price book, and shadow-mode policy.
//!
//! Provider selection:
//! - `TOKENFUSE_UPSTREAM=<url>` forwards to a real endpoint (e.g.
//!   `https://api.anthropic.com/v1/messages`) with SSE passthrough;
//! - unset → the deterministic stub, so `cargo run` works offline.

use std::sync::Arc;
use tokenfuse_core::{AnomalyConfig, Growth, Ledger, Policy, Window};
use tokenfuse_gateway::app;
use tokenfuse_gateway::pricebook::default_price_book;
use tokenfuse_gateway::provider::{
    HttpProvider, Provider, StubProvider, UpstreamAuth, UpstreamKey, UNBROKERED_WARNING,
};
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wire::Wire;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    // Every outbound client is handed its TLS configuration by crate::tls; the
    // process default is the second line, for a library that builds its own
    // rustls configuration from the default (invariant 151).
    if !tokenfuse_gateway::tls::install_process_default() {
        eprintln!(
            "tokenfuse: another rustls provider was installed before this process could install \
             its own; clients built from the process default may not offer the pinned key \
             exchange groups"
        );
    }
    // `--version`/`-V` and `--help`/`-h` answer before anything else,
    // including the TOKENFUSE_UPSTREAM precondition `serve()` enforces below
    // (plan item A12): a downloaded binary should be able to say what it is
    // with no provider configured at all. `std::env::args()` is read again,
    // independently, by the subcommand match right after - each call returns
    // a fresh iterator over the process's own argv, not a stream either read
    // consumes, so re-reading it here costs nothing and touches nothing below.
    match std::env::args().nth(1).as_deref() {
        Some("--version") | Some("-V") => {
            print_version();
            std::process::exit(0);
        }
        Some("--help") | Some("-h") => {
            print_help();
            std::process::exit(0);
        }
        _ => {}
    }

    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        // `tokenfuse top` launches the live TUI.
        Some("top") => {
            let addr =
                std::env::var("TOKENFUSE_ADDR").unwrap_or_else(|_| "127.0.0.1:4100".to_string());
            let base = std::env::var("TOKENFUSE_URL").unwrap_or_else(|_| format!("http://{addr}"));
            if let Err(e) = tokenfuse_gateway::tui::run(base).await {
                eprintln!("tui error: {e}");
                std::process::exit(1);
            }
        }
        // `tokenfuse sql "<query>"` queries the Parquet trace.
        Some("sql") => {
            let query = args.collect::<Vec<_>>().join(" ");
            if query.trim().is_empty() {
                eprintln!("usage: tokenfuse sql \"select ... from calls\"");
                std::process::exit(2);
            }
            let dir = std::env::var("TOKENFUSE_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
            if let Err(e) = tokenfuse_gateway::sqlq::run(&query, &dir).await {
                eprintln!("sql error: {e}");
                std::process::exit(1);
            }
        }
        // `tokenfuse backtest --budget … --max-steps …` replays a candidate
        // policy over the Parquet trace.
        Some("backtest") => {
            let rest: Vec<String> = args.collect();
            let dir = std::env::var("TOKENFUSE_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
            let policy = tokenfuse_gateway::backtestcli::parse_policy(&rest);
            let asked_for_nothing = policy.is_empty();
            if let Err(e) = tokenfuse_gateway::backtestcli::run(&dir, policy).await {
                eprintln!("backtest error: {e}");
                std::process::exit(1);
            }
            if asked_for_nothing {
                std::process::exit(2);
            }
        }
        // `tokenfuse savings` sums the avoided spend recorded at every
        // budget-protection block in the Parquet trace (the ROI of enforcement).
        Some("savings") => {
            let dir = std::env::var("TOKENFUSE_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
            if let Err(e) = tokenfuse_gateway::savingscli::run(&dir).await {
                eprintln!("savings error: {e}");
                std::process::exit(1);
            }
        }
        // `tokenfuse cache-floor [--json] [--dynamic-tokens <n>]` reports the
        // workloads whose prompts fall short of their model's cache floor and
        // what leaving them there costs a year (invariant 155).
        Some("cache-floor") => {
            let rest: Vec<String> = args.collect();
            let dir = std::env::var("TOKENFUSE_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
            if let Err(e) = tokenfuse_gateway::cachefloor::run(&dir, &rest).await {
                eprintln!("cache-floor error: {e}");
                std::process::exit(2);
            }
        }
        // `tokenfuse compliance [--since <ms>] [--until <ms>] [--json]`
        //     `[--markdown] [--scan-report <file>]` projects the control catalog
        // against the Parquet trace into an auditor-ready evidence pack.
        Some("compliance") => {
            let rest: Vec<String> = args.collect();
            let dir = std::env::var("TOKENFUSE_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
            let cargs = tokenfuse_gateway::compliancecli::parse_args(&rest);
            if let Err(e) = tokenfuse_gateway::compliancecli::run(&dir, cargs).await {
                eprintln!("compliance error: {e}");
                std::process::exit(1);
            }
        }
        // `tokenfuse mcp-scan <tools.json> [--lock <file>] [--write-lock]`
        //     `[--json] [--json-out <file>] [--sarif <file>] [--fail-on <severity>|none]`
        // `tokenfuse mcp-scan --url <endpoint> [--lock <file>] [--write-lock]`
        //     `[--json] [--json-out <file>] [--fail-on <severity>|none]`
        //     `[--skip-exposure] [--attempt-call --call-tool <name>]`
        Some("mcp-scan") => {
            let rest: Vec<String> = args.collect();
            let url_idx = rest.iter().position(|a| a == "--url");
            let url = url_idx.and_then(|i| rest.get(i + 1).cloned());
            let lock_idx = rest.iter().position(|a| a == "--lock");
            let lock_path = lock_idx.and_then(|i| rest.get(i + 1).cloned());
            let write_lock = rest.iter().any(|a| a == "--write-lock");
            let json_out_idx = rest.iter().position(|a| a == "--json-out");
            let json_out = json_out_idx.and_then(|i| rest.get(i + 1).cloned());
            let sarif_idx = rest.iter().position(|a| a == "--sarif");
            let sarif_out = sarif_idx.and_then(|i| rest.get(i + 1).cloned());
            let fail_on_idx = rest.iter().position(|a| a == "--fail-on");
            let fail_on_raw = fail_on_idx.and_then(|i| rest.get(i + 1).cloned());
            let call_tool_idx = rest.iter().position(|a| a == "--call-tool");
            let call_tool = call_tool_idx.and_then(|i| rest.get(i + 1).cloned());
            // Live-scan-only: exposure checks (unauth tools/list, plaintext
            // transport, wildcard CORS, SSRF-capable tools) run by default
            // against `--url` targets; `--skip-exposure` turns them off.
            // `--attempt-call` opts into the one invasive check (an
            // unauthenticated `tools/call`) — off by default because
            // invoking a stranger's tool is itself side-effecting. It
            // requires `--call-tool <name>`: the operator must name the
            // tool explicitly, since the server controls both the tool's
            // name and description and could describe a destructive tool as
            // "safe" to dodge an automatic keyword filter.
            let skip_exposure = rest.iter().any(|a| a == "--skip-exposure");
            let attempt_call = rest.iter().any(|a| a == "--attempt-call");
            let mode = if rest.iter().any(|a| a == "--json") {
                tokenfuse_gateway::mcpcli::OutputMode::Json
            } else {
                tokenfuse_gateway::mcpcli::OutputMode::Human
            };
            // `--fail-on` defaults to `high`; `none` disables failing.
            let threshold: Option<tokenfuse_core::Severity> = match fail_on_raw.as_deref() {
                None => Some(tokenfuse_core::Severity::High),
                Some("none") => None,
                Some(other) => match other.parse() {
                    Ok(s) => Some(s),
                    Err(e) => {
                        // A bad --fail-on is a config error: exit non-zero (2,
                        // distinct from 1 = findings) so a misconfigured CI
                        // pipeline fails loudly instead of silently passing.
                        eprintln!("mcp-scan error: {e}");
                        std::process::exit(2);
                    }
                },
            };
            // The bare positional tools-path arg: skip flags and the values
            // that belong to flags taking a value, so those don't get
            // mistaken for it.
            let flag_value_idx = [
                url_idx.map(|i| i + 1),
                lock_idx.map(|i| i + 1),
                json_out_idx.map(|i| i + 1),
                sarif_idx.map(|i| i + 1),
                fail_on_idx.map(|i| i + 1),
                call_tool_idx.map(|i| i + 1),
            ];
            let tools_path = rest
                .iter()
                .enumerate()
                .find(|(i, a)| !a.starts_with("--") && !flag_value_idx.contains(&Some(*i)))
                .map(|(_, a)| a.clone());
            let opts = tokenfuse_gateway::mcpcli::ScanOptions {
                lock_path,
                write_lock,
                mode,
                json_out,
                sarif_out,
                skip_exposure,
                attempt_call,
                call_tool,
            };
            // Ok(report) on a completed scan; Err(()) when the scan could not
            // run (bad args, a run/parse error, or nothing to scan). The Err
            // arms all `eprintln!` the reason so the operator sees it before
            // the non-zero exit below.
            let report: Result<tokenfuse_core::mcpreport::ScanReport, ()> = match (tools_path, url)
            {
                (Some(_), Some(_)) => {
                    eprintln!("mcp-scan error: pass either <tools.json> or --url, not both");
                    Err(())
                }
                (None, Some(url)) => tokenfuse_gateway::mcpcli::run_live(&url, &opts)
                    .await
                    .map_err(|e| eprintln!("mcp-scan error: {e}")),
                (Some(p), None) => {
                    // Exposure checks only make sense against a live server
                    // (`--url`); file mode has nothing to probe. Rather than
                    // silently ignoring a flag the caller took the trouble
                    // to pass, say so — a misused flag in a CI script should
                    // be visible, not a silent no-op.
                    if opts.skip_exposure || opts.attempt_call || opts.call_tool.is_some() {
                        eprintln!(
                            "mcp-scan: note: --skip-exposure/--attempt-call/--call-tool only apply to --url (live) scans; ignoring for file mode"
                        );
                    }
                    tokenfuse_gateway::mcpcli::run(&p, &opts)
                        .map_err(|e| eprintln!("mcp-scan error: {e}"))
                }
                (None, None) => {
                    eprintln!(
                        "usage: tokenfuse mcp-scan <tools.json> [--lock <file>] [--write-lock] [--json] [--json-out <file>] [--sarif <file>] [--fail-on <severity>|none]\n       tokenfuse mcp-scan --url <endpoint> [--lock <file>] [--write-lock] [--json] [--json-out <file>] [--sarif <file>] [--fail-on <severity>|none] [--skip-exposure] [--attempt-call --call-tool <name>]"
                    );
                    Err(())
                }
            };

            // Distinct exit codes so CI can distinguish outcomes: 2 = the scan
            // errored/never ran (above), 1 = findings ≥ threshold, 0 = clean.
            // A failed/never-run scan must NOT exit 0 (green) — that's the
            // whole point of the gate.
            let outcome = report.as_ref().map(|r| r.max_severity()).map_err(|_| ());
            let code = tokenfuse_core::mcpreport::scan_exit_code(&outcome, threshold);
            if let Ok(report) = &report {
                if mode == tokenfuse_gateway::mcpcli::OutputMode::Human {
                    let count = |s: tokenfuse_core::Severity| {
                        report.summary.get(s.as_str()).copied().unwrap_or(0)
                    };
                    let threshold_str = threshold.map(|t| t.as_str()).unwrap_or("none");
                    println!(
                        "RESULT: {} critical, {} high, {} medium, {} low — exit {code} (fail-on: {threshold_str})",
                        count(tokenfuse_core::Severity::Critical),
                        count(tokenfuse_core::Severity::High),
                        count(tokenfuse_core::Severity::Medium),
                        count(tokenfuse_core::Severity::Low),
                    );
                }
            }
            std::process::exit(code);
        }
        // `tokenfuse skill-scan <dir>... [--lock <file>] ...` reads agent skill
        // folders for shapes and compares each with its pin; `skill-verify` is the
        // comparison alone, for a hook (invariants 185 and 186).
        Some("skill-scan") => {
            let rest: Vec<String> = args.collect();
            std::process::exit(tokenfuse_gateway::skillcli::run_scan(&rest));
        }
        Some("skill-verify") => {
            let rest: Vec<String> = args.collect();
            std::process::exit(tokenfuse_gateway::skillcli::run_verify(&rest));
        }
        // `tokenfuse focus-export --traces <dir-or-glob> --out <file.csv>`
        //     `[--from <rfc3339>] [--to <rfc3339>] [--spec 1.5]` exports the
        // Parquet trace as a FOCUS 1.2-style CSV (FinOps Open Cost & Usage
        // Specification) so a bank/FinOps team can load LLM agent spend into
        // the same tooling they use for cloud spend; `--spec 1.5
        // --billing-account-id <id>` writes the ratified FOCUS 1.5 shape, one
        // row per token kind (docs/focus-export.md).
        Some("focus-export") => {
            let rest: Vec<String> = args.collect();
            let fargs = tokenfuse_gateway::focusexport::parse_args(&rest);
            if let Err(e) = tokenfuse_gateway::focusexport::run(&fargs).await {
                eprintln!("focus-export error: {e}");
                std::process::exit(1);
            }
        }
        // `tokenfuse outcomes --traces <dir-or-glob> [--from <rfc3339>]`
        //     `[--to <rfc3339>] [--json]` — unit economics per `X-Fuse-Outcome`
        // tag (P4): runs, total settled cost, mean cost per run, total calls,
        // and blocked calls, using the LAST non-empty tag per run.
        // `tokenfuse firewall --events <ndjson> [--run <id>] [--agent <id>]`
        //     `[--json]` — what the agent firewall did: how runs became
        // untrusted and from which tools, which rule decided what, which tools
        // the models asked for, at which stage, and what turning enforce on
        // over that window would have refused.
        Some("firewall") => {
            let rest: Vec<String> = args.collect();
            let fargs = tokenfuse_gateway::firewallcli::parse_args(&rest);
            if let Err(e) = tokenfuse_gateway::firewallcli::run(&fargs).await {
                eprintln!("firewall error: {e}");
                std::process::exit(1);
            }
        }
        Some("outcomes") => {
            let rest: Vec<String> = args.collect();
            let oargs = tokenfuse_gateway::outcomescli::parse_args(&rest);
            if let Err(e) = tokenfuse_gateway::outcomescli::run(&oargs).await {
                eprintln!("outcomes error: {e}");
                std::process::exit(1);
            }
        }
        // `tokenfuse run-cost --traces <dir-or-glob> --run <id> [--json]`: what
        // one run cost by component and by step (invariant 182, docs/run-cost.md).
        Some("run-cost") => {
            let rest: Vec<String> = args.collect();
            let done = match tokenfuse_gateway::runcostcli::parse_args(&rest) {
                Ok(rargs) => tokenfuse_gateway::runcostcli::run(&rargs).await,
                Err(e) => Err(e),
            };
            if let Err(e) = done {
                eprintln!("run-cost error: {e}");
                std::process::exit(1);
            }
        }
        // `tokenfuse constants` prints the stack constants this repository
        // publishes (`contracts/tokenfuse-constants.json`), built from the live
        // Rust definitions rather than from that file. It is what
        // `scripts/constants.sh` compares the committed copy against, and it is
        // also the fetch path for a consumer that has the binary but not a
        // checkout.
        Some("constants") => print!("{}", tokenfuse_gateway::constants::render()),
        // `tokenfuse mcp-broker` runs the MCP credential-broker proxy.
        Some("mcp-broker") => mcp_broker().await,
        // Anything else starts the gateway.
        _ => serve().await,
    }
}

/// `tokenfuse --version` / `-V`: one line, `tokenfuse <version> (<sha>)`, then
/// the caller exits 0 (plan item A12).
///
/// Both figures are stamped at build time by `.github/workflows/release.yml`
/// (`TOKENFUSE_VERSION=$GITHUB_REF_NAME`, `TOKENFUSE_GIT_SHA=${GITHUB_SHA::7}`)
/// via `option_env!`, which reads whatever the COMPILER's environment held,
/// not the environment the binary later runs in - a released binary carries
/// its own answer regardless of who launches it or how.
///
/// A `cargo build`/`cargo run` with neither variable set (any developer
/// checkout, and this crate's own test binary) falls back honestly rather
/// than fabricating a release number: `crates/gateway/Cargo.toml`'s
/// `[package] version` is `0.0.1` on every tag (workspace crates are not
/// bumped per release), so printing `CARGO_PKG_VERSION` bare would read as a
/// real 0.0.1 build rather than "not stamped". The sha fallback names the
/// same fact in the other field: `dev`, not a guessed or empty value.
fn print_version() {
    let version =
        option_env!("TOKENFUSE_VERSION").unwrap_or(concat!(env!("CARGO_PKG_VERSION"), "-dev"));
    let sha = option_env!("TOKENFUSE_GIT_SHA").unwrap_or("dev");
    println!("tokenfuse {version} ({sha})");
}

/// `tokenfuse --help` / `-h`: every subcommand this binary answers to, one
/// line each, plus the two variables that decide whether a plain `tokenfuse`
/// with none of them actually starts (plan item A12; see `serve`'s
/// `TOKENFUSE_UPSTREAM` precondition above).
///
/// One line per subcommand rather than each subcommand's own usage string -
/// `mcp-scan`'s alone runs to five lines above, and repeating it here would
/// drift from it the next time only one copy is edited. This is "what can I
/// run", not the full flag reference each subcommand already prints on
/// misuse (`tokenfuse mcp-scan` with no arguments, for instance).
fn print_help() {
    println!(
        "tokenfuse - budget-enforcing proxy between agents and LLM providers\n\
         \n\
         Usage: tokenfuse [COMMAND]\n\
         \n\
         With no command, starts the gateway server.\n\
         \n\
         Commands:\n\
         \x20 top           launch the live TUI\n\
         \x20 sql           query the Parquet trace\n\
         \x20 backtest      replay a candidate policy over the Parquet trace\n\
         \x20 savings       sum the avoided spend recorded at budget-protection blocks\n\
         \x20 cache-floor   the workloads whose prompts are too short to be cached, and their yearly cost\n\
         \x20 compliance    project the control catalog into an auditor-ready evidence pack\n\
         \x20 mcp-scan      scan an MCP tool listing, or a live server, for poisoning\n\
         \x20 skill-scan    scan agent skill folders and compare them with their pins\n\
         \x20 skill-verify  check one skill folder against its pin, for a hook\n\
         \x20 focus-export  export the Parquet trace as a FOCUS 1.2 CSV (FOCUS 1.5: --spec 1.5 --billing-account-id <id>), its price list with --dataset sku-price\n\
         \x20 firewall      report what the agent firewall did over a run\n\
         \x20 outcomes      unit economics per X-Fuse-Outcome tag\n\
         \x20 run-cost      what one run cost, by component and by step\n\
         \x20 constants     print the published stack constants\n\
         \x20 mcp-broker    run the MCP credential-broker proxy\n\
         \n\
         Environment (to start the gateway server):\n\
         \x20 TOKENFUSE_UPSTREAM    full provider endpoint, e.g. https://api.anthropic.com/v1/messages\n\
         \x20 TOKENFUSE_ALLOW_STUB  1 to run offline against a built-in stub instead (invented numbers)\n\
         \x20 TOKENFUSE_ADDR        bind address (default 127.0.0.1:4100)\n\
         \n\
         --version, -V   print the version and exit\n\
         --help, -h      print this help and exit"
    );
}

/// Run the MCP credential-broker: an agent points its MCP client here; the broker
/// injects secret handles and scans tool listings before forwarding upstream.
async fn mcp_broker() {
    use std::sync::Arc;
    use tokenfuse_gateway::mcpbroker::{app, run_stdio, BrokerState};

    // stdio mode: `mcp-broker --stdio` or TOKENFUSE_MCP_STDIO — logs go to stderr
    // so stdout stays the JSON-RPC protocol channel.
    let stdio =
        std::env::args().any(|a| a == "--stdio") || std::env::var("TOKENFUSE_MCP_STDIO").is_ok();
    let builder = tracing_subscriber::fmt().with_env_filter(
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    );
    if stdio {
        builder.with_writer(std::io::stderr).init();
    } else {
        builder.init();
    }

    let upstream = std::env::var("TOKENFUSE_MCP_UPSTREAM").unwrap_or_default();
    // Additional named upstreams: `TOKENFUSE_MCP_UPSTREAMS="name=url,name2=url2"`.
    // A request picks one by its `X-Fuse-Mcp-Upstream` header; an entry missing
    // its `=`, or with a URL where its name belongs, is skipped with a warning
    // rather than silently mis-parsed. A name is shown to callers (invariant 188).
    let mut named_upstreams = std::collections::BTreeMap::new();
    for (nth, entry) in std::env::var("TOKENFUSE_MCP_UPSTREAMS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .enumerate()
    {
        match entry.split_once('=') {
            Some((name, url))
                if !name.trim().is_empty() && !name.contains("://") && !url.trim().is_empty() =>
            {
                named_upstreams.insert(name.trim().to_string(), url.trim().to_string());
            }
            // By its place and not by its text, which may be a URL with a key in it.
            _ => eprintln!(
                "TOKENFUSE_MCP_UPSTREAMS: ignoring malformed entry number {} (want name=url)",
                nth + 1
            ),
        }
    }
    if upstream.is_empty() && named_upstreams.is_empty() {
        eprintln!(
            "set TOKENFUSE_MCP_UPSTREAM=<real MCP server url> \
             (and/or TOKENFUSE_MCP_UPSTREAMS=name=url,... for named upstreams)"
        );
        return;
    }
    // One named upstream and no other is the default. Several and no default
    // is no default: a call that names none is refused (invariant 188) rather
    // than sent to whichever name sorts first, so `upstream` stays empty.
    let upstream = match named_upstreams.values().next() {
        Some(only) if upstream.is_empty() && named_upstreams.len() == 1 => only.clone(),
        _ => upstream,
    };
    if upstream.is_empty() {
        let names = tokenfuse_gateway::mcpbroker::upstream_names(&named_upstreams);
        tracing::warn!(
            "mcp broker: no default mcp upstream, so a call must name one of {names} in \
             X-Fuse-Mcp-Upstream; set TOKENFUSE_MCP_UPSTREAM to make one the default"
        );
    }
    // The second PEP: the broker reuses the SAME Wardryx config the gateway
    // reads (TOKENFUSE_WARDRYX_*), so configuring Wardryx once gates both the
    // LLM path and MCP tool calls. Off unless TOKENFUSE_WARDRYX_MODE+URL are set.
    // The governance profile applies to the broker too (CLAUDE.md invariant 136):
    // an unset TOKENFUSE_WARDRYX_MODE is enforce under governed once a URL is
    // set, and the broker says what it governs, as `serve` does for its own.
    let profile = tokenfuse_gateway::defaults::profile_from_env();
    let wardryx = Arc::new(tokenfuse_gateway::wardryx::Wardryx::from_env(profile));
    tracing::info!(mode = ?wardryx.mode, failmode = ?wardryx.failmode(), "wardryx enforcement hook");
    let policy_hook_source =
        if std::env::var("TOKENFUSE_WARDRYX_URL").map_or(true, |u| u.trim().is_empty()) {
            "no-url"
        } else {
            tokenfuse_gateway::defaults::source_of("TOKENFUSE_WARDRYX_MODE")
        };
    // Read as 1|true (on) or 0|false (off); any other value is refused before
    // the listener binds, rather than read as off (invariant 98). Unset, the
    // profile decides.
    let require_secret_scopes =
        tokenfuse_gateway::defaults::require_secret_scopes_under_env(profile);
    let governance = tokenfuse_gateway::defaults::governance_line(
        profile,
        &[
            (
                "policy_hook",
                format!("{:?}", wardryx.mode).to_lowercase(),
                policy_hook_source,
            ),
            (
                "secret_scopes",
                if require_secret_scopes {
                    "required"
                } else {
                    "optional"
                }
                .to_string(),
                tokenfuse_gateway::defaults::source_of("TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES"),
            ),
        ],
    );
    if profile.is_governed() {
        tracing::info!("{governance}");
    } else {
        tracing::warn!(
            "{governance}: the observe profile enforces nothing that is not set explicitly"
        );
    }
    let mut vault = tokenfuse_core::SecretVault::from_pairs(
        &std::env::var("TOKENFUSE_MCP_SECRETS").unwrap_or_default(),
    );
    // Optional per-secret scoping (docs/23-mcp-broker-v2.md section 4, CLAUDE.md
    // invariant 23): which agent ids and/or tool names may resolve which
    // secret, and where it may stand. Set-but-unusable (a
    // typo, an unknown clause label) refuses to start rather than silently
    // leaving the named secret unscoped: same fail-closed posture
    // TOKENFUSE_MCP_KEYS and TOKENFUSE_IDENTITY_MAP already take for their own
    // set-but-unusable case.
    if let Err(e) =
        vault.apply_scope_spec(&std::env::var("TOKENFUSE_MCP_SECRET_SCOPES").unwrap_or_default())
    {
        eprintln!("tokenfuse: {e}");
        std::process::exit(2);
    }
    // An unscoped secret is resolvable by any agent, any tool: a real risk
    // that must never be silent, so this fires whenever it applies, not only
    // above some threshold.
    if let Some(warning) = tokenfuse_gateway::mcpbroker::unscoped_secrets_warning(&vault) {
        tracing::warn!("{warning}");
    }
    // And under the governed profile, or on the operator's word, a refusal to
    // start rather than a warning.
    if let Some(refusal) =
        tokenfuse_gateway::mcpbroker::refuse_unscoped_secrets(&vault, require_secret_scopes)
    {
        eprintln!("tokenfuse: {refusal}");
        std::process::exit(2);
    }
    // Every switch below is read through `defaults`, which refuses a value it
    // cannot read before the listener binds (invariant 98). None of them falls
    // to a weaker mode on a typo.
    let scan = tokenfuse_gateway::defaults::mcp_scan_mode_from_env();
    let dlp = tokenfuse_gateway::defaults::mcp_dlp_mode_from_env();
    // PII masks: a separate, opt-in extension of the same DLP scanner (see
    // tokenfuse_core::dlp's module doc), switched independently of
    // TOKENFUSE_MCP_DLP above. Unlike it, this one defaults to Off, not
    // Shadow: PII masking is new, and every existing mcp-broker deployment
    // must see zero behavior change until it explicitly opts in.
    let dlp_pii = tokenfuse_gateway::defaults::mcp_dlp_pii_mode_from_env();
    // The packs of countries, the operator's own rules: a file, or as before there was one.
    let pii =
        tokenfuse_gateway::piiconfig::from_env(tokenfuse_gateway::piiconfig::Door::Broker, dlp_pii);
    tracing::info!(file = pii.is_some(), "packs of personal data");
    // How long the broker waits on an upstream, and how much it reads (invariant 187).
    let limits = tokenfuse_gateway::defaults::mcp_upstream_limits_from_env();
    let inbound = tokenfuse_gateway::defaults::inbound_limits_from_env();
    let approval_pages = tokenfuse_gateway::defaults::exit_on_refusal(
        tokenfuse_gateway::heldinput::ApprovalPages::from(
            std::env::var(tokenfuse_gateway::heldinput::URL_BASE_VAR)
                .ok()
                .as_deref(),
        ),
    );
    if approval_pages.as_ref().is_some_and(|p| p.in_the_clear()) {
        tracing::warn!(
            "mcp broker: TOKENFUSE_APPROVAL_URL_BASE is http on another host, so the page where \
             a person approves a held call can be read and changed on the way"
        );
    }
    // Optional rug-pull baseline: a JSON lockfile of pinned tool fingerprints.
    let lock = std::env::var("TOKENFUSE_MCP_LOCK").ok().and_then(|p| {
        std::fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    });
    // The broker's own door. Same `secret:key_id,...` form, same resolver and
    // same header as the gateway's TOKENFUSE_CLIENT_KEYS, because a second
    // scheme is a second thing to get wrong. Unset means the broker
    // authenticates nobody, exactly as it always has: requiring a credential
    // by default would break every loopback deployment on upgrade.
    //
    // Set but unusable is NOT "unset": a typo or an empty interpolated
    // variable would otherwise leave the port open at the moment an operator
    // believed they had just closed it. Same conclusion clientkeys.rs reached.
    let keys = match tokenfuse_gateway::clientkeys::ClientKeys::from_spec(
        &std::env::var("TOKENFUSE_MCP_KEYS").unwrap_or_default(),
    ) {
        Ok(keys) => keys,
        Err(_) => {
            eprintln!(
                "tokenfuse: TOKENFUSE_MCP_KEYS is set but contains no usable `secret:key_id` \
                 entry (expected e.g. `sk-broker-abc:tool-user`); refusing to start rather \
                 than run the credential-broker with authentication silently off"
            );
            std::process::exit(2);
        }
    };
    let keys_enabled = keys.enabled();
    if keys_enabled {
        tracing::info!(
            keys = keys.len(),
            header = tokenfuse_gateway::clientkeys::CLIENT_KEY_HEADER,
            "mcp broker auth: ON"
        );
    }
    // The other door (CLAUDE.md invariant 30): CIMD client metadata documents,
    // and callers proving possession of a key one of them published. Off unless
    // TOKENFUSE_MCP_CLIENT_IDS is set, so a deployment that configures nothing
    // here is byte-for-byte unchanged.
    //
    // Set-but-unusable refuses to start rather than reading as "off", the same
    // conclusion TOKENFUSE_MCP_KEYS and TOKENFUSE_MCP_SECRET_SCOPES both
    // reached: reading a typo as "not configured" leaves the door in whatever
    // state the OTHER variable happens to be in, at the moment an operator
    // believed they had just tightened it.
    // The single origin and the list are one set (CLAUDE.md invariant 141): joined here, and
    // every entry validated by `from_spec`.
    let proof_origins = [
        std::env::var("TOKENFUSE_MCP_PROOF_URL").unwrap_or_default(),
        std::env::var("TOKENFUSE_MCP_PROOF_ORIGINS").unwrap_or_default(),
    ]
    .into_iter()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .collect::<Vec<_>>()
    .join(",");
    let clients = match tokenfuse_gateway::mcpdoor::ClientRegistry::from_spec(
        &std::env::var("TOKENFUSE_MCP_CLIENT_IDS").unwrap_or_default(),
        &proof_origins,
    ) {
        Ok(clients) => clients,
        Err(e) => {
            eprintln!("tokenfuse: {e}");
            std::process::exit(2);
        }
    };
    // Read as 1|true (on) or 0|false (off); any other value is refused before
    // the listener binds, rather than read as off (invariant 98).
    let require_proof =
        tokenfuse_gateway::defaults::required_switch_from_env("TOKENFUSE_MCP_REQUIRE_PROOF");
    if let Some(refusal) =
        tokenfuse_gateway::mcpbroker::refuse_proof_with_no_clients(clients.enabled(), require_proof)
    {
        eprintln!("tokenfuse: {refusal}");
        std::process::exit(2);
    }
    // Both doors open at once is the migration state, and it must not be
    // silent: a captured x-fuse-key header still works until an operator sets
    // TOKENFUSE_MCP_REQUIRE_PROOF.
    if let Some(warning) = tokenfuse_gateway::mcpbroker::bearer_door_still_open_warning(
        keys_enabled,
        clients.enabled(),
        require_proof,
    ) {
        tracing::warn!("{warning}");
    }
    if clients.enabled() {
        tracing::info!(
            clients = clients.len(),
            header = tokenfuse_gateway::mcpdoor::PROOF_HEADER,
            require_proof,
            "mcp broker proof door: ON"
        );
    }
    // The third door (W3-tokenfuse): a vouchryx XAA bearer access token.
    // process-local: the LLM proxy is not an OAuth protected resource at
    // this level (only the MCP broker publishes RFC 9728 metadata), so this
    // door is read here and nowhere else.
    let xaa = tokenfuse_gateway::xaadoor::from_env();
    if let Some(refusal) =
        tokenfuse_gateway::xaadoor::refuse_xaa_with_require_proof(xaa.is_some(), require_proof)
    {
        eprintln!("tokenfuse: {refusal}");
        std::process::exit(2);
    }
    if xaa.is_some() {
        tracing::info!(
            "mcp broker XAA door: ON, TOKENFUSE_MCP_RESOURCE names this broker's resource"
        );
    }
    // Agent-event NDJSON export (agent-passport SPEC.md §6): the mcp-broker is
    // its own process invocation, so it reads TOKENFUSE_EVENTS_PATH at its own
    // startup, same as the gateway does in `serve()`.
    let events = Arc::new(tokenfuse_gateway::events::from_env());
    // Signed checkpoints of this process's own stream (SPEC 6.5.1, invariant
    // 128): the broker writes a stream of its own, so it signs its own.
    let checkpoints = tokenfuse_gateway::checkpoints::from_env(&events).await;
    // The delegation issuer, or nothing, in which case every chain the PDP is
    // asked about stays a claim and says so.
    let broker_client = tokenfuse_gateway::mcpbroker::upstream_client();
    let chain_proof = tokenfuse_gateway::chainproof::from_env(&broker_client).await;
    if chain_proof.is_some() {
        tracing::info!("delegation door: ON, chains reaching the PDP are verified here");
    }
    // The revocation list, if one is named. The first fetch happens here and
    // must succeed: a door holding no list refuses every delegated call under
    // the default fail mode, and doing that while the log says the door is on
    // is the failure this exits rather than enters.
    let revocations = tokenfuse_gateway::revocations::from_env(
        &broker_client,
        chain_proof.is_some(),
        tokenfuse_gateway::sink::now_millis() / 1000,
    )
    .await;
    // The agent's own token as a door credential (invariant 123), read after the
    // delegation door and its revocation list, which it verifies against. The
    // LLM proxy reads it through the same call.
    // The broker's own static key set, which its list is checked against
    // (invariant 139): read here, before `keys` moves into the state.
    let configured: Vec<&str> = keys.key_ids().collect();
    let agent_tokens = tokenfuse_gateway::agenttoken::from_env(
        &chain_proof,
        tokenfuse_gateway::agenttoken::BROKER_STATIC_KEYS_VAR,
        "TOKENFUSE_MCP_KEYS",
        &configured,
    );
    if let Some(t) = &agent_tokens {
        tracing::info!(
            mode = t.mode().as_str(),
            "agent-token door: ON, an agent's own token is a door credential here"
        );
        let listed = t.static_key_ids();
        if !listed.is_empty() {
            tracing::info!(
                static_keys = ?listed,
                "agent-token door: under require these static keys are still admitted, as listed in TOKENFUSE_MCP_AGENT_TOKENS_STATIC_KEYS"
            );
        }
    }
    // One protected resource document names one resource (RFC 9728 section 2), and
    // this process alone publishes it: the agent door's audience must be a URL it
    // can name, and XAA's resource, when XAA is on, must be that same URL. Refused
    // here, before the listener binds.
    let agent_door = tokenfuse_gateway::resourcemeta::agent_door(&chain_proof, &agent_tokens);
    if let Some(refusal) = tokenfuse_gateway::resourcemeta::startup_refusal(
        agent_door.as_ref(),
        xaa.as_ref().map(|x| x.resource.as_str()),
    ) {
        eprintln!("tokenfuse: {refusal}");
        std::process::exit(2);
    }
    // The broker's own key for relaying an agent token to the taint gateway's
    // check (invariant 123), from a file; a file it cannot use refuses to start.
    let taint_gateway_key = tokenfuse_gateway::defaults::exit_on_refusal(
        tokenfuse_gateway::mcpbroker::taint_gateway_key_from(
            std::env::var("TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE")
                .ok()
                .as_deref(),
            |p: &str| std::fs::read_to_string(p),
        ),
    );
    // docs/07 B.7 level 3. Off unless an operator names the gateway whose
    // firewall should judge: the broker is a separate process invocation with
    // no taint state of its own, so with nothing to ask it can only let calls
    // through, and pretending otherwise would be worse than being plainly off.
    let taint_gateway = std::env::var("TOKENFUSE_MCP_TAINT_GATEWAY")
        .ok()
        .filter(|v| !v.trim().is_empty());
    // What each upstream's output carries (invariant 143), read after the taint
    // gateway because a label lives on that gateway's run. A value that cannot be
    // read refuses to start, and so does a classification with no gateway.
    let upstream_labels = tokenfuse_gateway::defaults::exit_on_refusal(
        tokenfuse_gateway::mcpbroker::upstream_labels_from(
            std::env::var(tokenfuse_gateway::mcpbroker::UPSTREAM_LABELS_VAR)
                .ok()
                .as_deref(),
            &upstream,
            &named_upstreams,
        ),
    );
    if let Some(refusal) = tokenfuse_gateway::mcpbroker::refuse_labels_without_a_gateway(
        &upstream_labels,
        taint_gateway.as_deref(),
    ) {
        eprintln!("tokenfuse: {refusal}");
        std::process::exit(2);
    }
    // The credential each upstream takes, from a file per upstream (tokenfuse#364).
    // A value that cannot be read refuses to start; the token is never logged.
    let upstream_credentials = tokenfuse_gateway::defaults::exit_on_refusal(
        tokenfuse_gateway::mcpbroker::upstream_credentials_from(
            std::env::var(tokenfuse_gateway::mcpbroker::UPSTREAM_CREDENTIALS_VAR)
                .ok()
                .as_deref(),
            &upstream,
            &named_upstreams,
            |path| std::fs::read_to_string(path),
        ),
    );
    if !upstream_credentials.is_empty() {
        tracing::info!(
            upstreams = upstream_credentials.len(),
            "mcp broker: sending each configured upstream its own credential"
        );
    }
    for up in upstream_labels.values() {
        tracing::info!(upstream = %up.name, labels = ?up.labels, "mcp broker: a read of this upstream labels its run");
    }
    // Agent tokens on and a taint gateway named, with no key of the broker's own
    // to relay a token with: every call a token admits would reach the check with
    // no credential and fall to the taint fail mode (invariant 129). Refused here,
    // before the listener binds.
    let relay_refusal = tokenfuse_gateway::mcpbroker::refuse_agent_tokens_without_relay_key(
        &agent_tokens,
        taint_gateway.as_deref(),
        taint_gateway_key.as_deref(),
    );
    if let Some(refusal) = relay_refusal {
        eprintln!("tokenfuse: {refusal}");
        std::process::exit(2);
    }
    // "Is there anything on the door" is a question about three variables
    // now. Asked once, here, so the two bind conditions below cannot answer
    // it differently: see `mcpbroker::something_on_the_door`. An agent-token
    // door that REQUIRES a token refuses a caller presenting nothing, as XAA
    // does, so it counts; one that only accepts leaves the open door open.
    let door_configured = tokenfuse_gateway::mcpbroker::something_on_the_door(
        &keys,
        &clients,
        xaa.is_some() || tokenfuse_gateway::agenttoken::required(&agent_tokens),
    );
    // The SAME dial the LLM door reads, and read here through the same function,
    // so the two doors cannot drift into parsing one variable two ways.
    let identity_strict = tokenfuse_gateway::identitymap::StrictMode::from_env();
    // Invariant 159 at this door too: a static key named in the map speaks only
    // for the agents its entry names. The same file and parse as the LLM door.
    let identity = tokenfuse_gateway::identitymap::IdentityMap::from_env();
    print_identity_warnings(&identity, identity_strict);
    let state = Arc::new(BrokerState {
        chain_proof,
        identity_strict,
        identity: Arc::new(identity),
        revocations,
        upstream: upstream.clone(),
        named_upstreams,
        vault,
        scan,
        dlp,
        dlp_pii,
        pii,
        lock,
        drifted: Default::default(),
        wardryx,
        keys,
        clients,
        require_proof,
        client: broker_client,
        approval_pages,
        limits,
        in_flight: Default::default(),
        events,
        taint_gateway,
        upstream_labels,
        upstream_credentials,
        taint_failclosed: tokenfuse_gateway::defaults::mcp_taint_failclosed_from_env(),
        xaa,
        agent_tokens,
        taint_gateway_key,
    });
    if stdio {
        tracing::info!(upstream = %tokenfuse_gateway::peer::shown_url(&upstream), "mcp credential-broker on stdio");
        if let Err(e) = run_stdio(state).await {
            eprintln!("stdio error: {e}");
        }
        if let Some(c) = &checkpoints {
            c.close();
        }
        return;
    }
    // Bind to loopback by DEFAULT. Until 2026-08-05 the default bind was the
    // ONLY thing between a process on the box and a vault of real
    // credentials, and TOKENFUSE_MCP_ADDR moved it silently.
    let addr = std::env::var("TOKENFUSE_MCP_ADDR").unwrap_or_else(|_| "127.0.0.1:4200".to_string());
    // The opt-out for an operator who has deliberately decided to run the
    // broker open. Same parsing this file already uses for TOKENFUSE_ALLOW_STUB
    // in serve() below: only "1" or "true" (case-insensitive) count, not any
    // other non-empty string, so a typo reads as "not opted out", never as
    // "opted out".
    let allow_open_bind = std::env::var("TOKENFUSE_MCP_ALLOW_OPEN_BIND")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    // Widening the bind with nothing on the door refuses to start (2026-08-06
    // decision, following the audit that added the warning below without
    // this: docs/12's "still open" note). A wide bind WITH credentials
    // configured, or one the operator opted into with
    // TOKENFUSE_MCP_ALLOW_OPEN_BIND, is a decision this repository already
    // lets an operator make, so it only warns, same posture and the same
    // voice as the Cloud's own non-loopback warning in
    // crates/cloud/src/main.rs.
    if let Some(refusal) =
        tokenfuse_gateway::mcpbroker::refuse_open_bind(&addr, door_configured, allow_open_bind)
    {
        eprintln!("tokenfuse: {refusal}");
        std::process::exit(2);
    }
    if let Some(warning) =
        tokenfuse_gateway::mcpbroker::bind_exposure_warning(&addr, door_configured)
    {
        tracing::warn!("{warning}");
    }
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("failed to bind");
    tracing::info!(
        %addr,
        upstream = %tokenfuse_gateway::peer::shown_url(&upstream),
        "mcp credential-broker listening"
    );
    match checkpoints {
        // A clean close is what a close record says, so with checkpoints on the
        // broker stops on SIGTERM or SIGINT the way `serve` does and writes it.
        // Off, the broker stops exactly as it always has.
        Some(c) => {
            tokenfuse_inbound::serve(listener, app(state), inbound, shutdown_signal()).await;
            c.close();
        }
        None => {
            tokenfuse_inbound::serve(listener, app(state), inbound, std::future::pending()).await
        }
    }
}

/// Reads the provider key the operator holds for the upstream (invariant 122), or refuses to
/// start: a key file that cannot be used, an auth word the gateway cannot read, an auth word with
/// no key file, or a key file with no upstream to send it to. The message names the variable and
/// never the key.
fn upstream_key_from_env(has_upstream: bool, wire: Wire) -> Option<UpstreamKey> {
    let auth = tokenfuse_gateway::defaults::upstream_auth_from_env();
    let file = std::env::var("TOKENFUSE_UPSTREAM_KEY_FILE")
        .ok()
        .map(|f| f.trim().to_string())
        .filter(|f| !f.is_empty());
    let Some(path) = file else {
        if auth.is_some() {
            refuse_start(
                "TOKENFUSE_UPSTREAM_AUTH is set but TOKENFUSE_UPSTREAM_KEY_FILE is not: \
                 the auth word names the header of a provider key this gateway holds, \
                 and none is held",
            );
        }
        return None;
    };
    if !has_upstream {
        refuse_start(
            "TOKENFUSE_UPSTREAM_KEY_FILE holds the provider key for TOKENFUSE_UPSTREAM, \
             and TOKENFUSE_UPSTREAM is not set",
        );
    }
    let auth = auth.unwrap_or_else(|| UpstreamAuth::default_for(wire));
    match UpstreamKey::from_file(std::path::Path::new(&path), auth) {
        Ok(key) => Some(key),
        Err(e) => refuse_start(&format!("TOKENFUSE_UPSTREAM_KEY_FILE cannot be used: {e}")),
    }
}

/// Prints why the gateway will not start, and exits 2 before the listener binds.
fn refuse_start(message: &str) -> ! {
    eprintln!("tokenfuse: refusing to start: {message}");
    std::process::exit(2);
}

async fn serve() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // Read once, up front: both the eventual bind and the admin gate below
    // (CLAUDE.md invariant, see `adminkeys`) need to know whether this
    // process is about to listen on loopback.
    let addr = std::env::var("TOKENFUSE_ADDR").unwrap_or_else(|_| "127.0.0.1:4100".to_string());
    let inbound = tokenfuse_gateway::defaults::inbound_limits_from_env();

    // The governance profile (CLAUDE.md invariant 136): governed unless the operator
    // says observe. Read before anything else is configured, so a value this process
    // cannot read refuses to start whatever else is set. `governance` collects each
    // governed setting with where its value came from, for the one startup line
    // printed before the listener binds.
    let profile = tokenfuse_gateway::defaults::profile_from_env();
    let mut governance: Vec<(&str, String, &str)> = Vec::new();

    // Default price book: illustrative generic entries plus exact entries for
    // the current Anthropic/OpenAI lineup. See pricebook.rs for the per-model
    // rates and units notes, and where each was read.
    let mut prices = default_price_book();
    // Invariant 85: what the operator's file did, kept for GET /v1/price-book
    // rather than only logged once.
    let mut price_book_source = tokenfuse_gateway::pricebookreport::PriceBookSource {
        built_in_rows: prices.entries().len(),
        operator: None,
    };
    // process-local: the MCP broker prices nothing; only the LLM proxy meters
    // a call against the book. An operator's file overrides built-in rows;
    // a set but unusable one stops the process (pricefile.rs).
    match tokenfuse_gateway::pricefile::from_env() {
        Ok(None) => {}
        Ok(Some(file)) => {
            let applied = file.apply(&mut prices);
            tracing::info!(
                overridden = applied.overridden,
                added = applied.added,
                long_context_dropped = applied.dropped_long_context_models.len(),
                schedule_dropped = applied.dropped_schedule_models.len(),
                "price book: rows from TOKENFUSE_PRICE_BOOK are in effect"
            );
            for note in &applied.dropped_schedule_notes {
                tracing::warn!("price book: TOKENFUSE_PRICE_BOOK drops a dated schedule: {note}");
            }
            price_book_source.operator = Some(tokenfuse_gateway::pricebookreport::OperatorRows {
                overridden: applied.overridden_models,
                added: applied.added_models,
                long_context_dropped: applied.dropped_long_context_models,
                schedule_dropped: applied.dropped_schedule_models,
            });
        }
        Err(e) => {
            eprintln!("tokenfuse: {e}");
            std::process::exit(2);
        }
    }

    // process-local: the MCP broker scans no declared tools; only the LLM
    // proxy reads a request's `tools[]` (invariant 93). An operator's reviewed
    // pins (invariant 154); a set but unusable file stops the process.
    let declared_pins = match tokenfuse_gateway::declaredpins::DeclaredPins::from_vars(
        std::env::var(tokenfuse_gateway::declaredpins::ENV)
            .ok()
            .as_deref(),
    ) {
        Ok(pins) => {
            if !pins.is_empty() {
                tracing::info!(
                    tools = pins.len(),
                    "declared tool pins: findings on these exact tool texts are acknowledged, \
                     not labelled (TOKENFUSE_DECLARED_TOOL_PINS)"
                );
            }
            pins
        }
        Err(e) => {
            eprintln!("tokenfuse: {e}");
            std::process::exit(2);
        }
    };

    // Provider selection, and the one place this binary refuses to start.
    //
    // With no upstream the stub answers every call itself and reports a fixed
    // 1000 input / 500 output tokens, which the ledger then meters as real
    // spend. That is invaluable for `cargo run` offline and indefensible
    // anywhere else: a metering proxy that invents usage is not a broken
    // feature, it is wrong numbers presented as an audit trail. It was found
    // exactly that way on a live cluster (stack-k8s GOTCHAS 22): a deployment
    // that forgot the variable served fabricated model answers and billed
    // $0.0035 a call for them, and everything looked plausible from both ends.
    //
    // So the stub is now opt-IN. `TOKENFUSE_ALLOW_STUB=1` keeps the offline
    // dev loop working and says out loud what it is doing; anything else with
    // no upstream stops here rather than producing figures nobody should trust.
    let upstream = std::env::var("TOKENFUSE_UPSTREAM")
        .ok()
        .filter(|u| !u.trim().is_empty());
    let allow_stub = std::env::var("TOKENFUSE_ALLOW_STUB")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    // `upstream` is consumed by the match below; the wire declaration reads
    // the URL too, so it needs its own copy rather than the one the match
    // moves into `HttpProvider::new`.
    let upstream_url = upstream.clone();
    // Which front door this process serves (docs/26-the-openai-door.md): what
    // the operator declared in TOKENFUSE_WIRE, else what TOKENFUSE_UPSTREAM's
    // path implies, else Anthropic, which is what every deployment that
    // predates this variable already is. The other door refuses rather than
    // forwarding a body the upstream cannot read. Read before the provider,
    // because the header a held provider key goes in defaults from it (invariant 122).
    let declared = std::env::var("TOKENFUSE_WIRE").ok();
    let wire = Wire::from_declaration(declared.as_deref(), upstream_url.as_deref());
    // The provider key the gateway holds for the upstream, if the operator gave one (invariant
    // 122). Refuses to start on a key file it cannot use.
    let upstream_key = upstream_key_from_env(upstream_url.is_some(), wire);
    // Invariant 167: in place of that key, a role session per agent on the Converse door.
    // Closed by default (`TOKENFUSE_CONVERSE_AUTH` unset is the key); set and unusable, or
    // set beside a key file, it refuses to start.
    let role_per_agent = match tokenfuse_gateway::awsauth::from_vars(
        &|k| std::env::var(k).ok(),
        wire == Wire::Converse,
        upstream_url
            .as_deref()
            .and_then(|o| tokenfuse_gateway::converse::region_of_origin(o.trim()))
            .as_deref(),
        upstream_key.is_some(),
    ) {
        Ok(cfg) => cfg,
        Err(e) => refuse_start(&e),
    };
    // Invariant 170: whose identity a Converse call carries to AWS, and whether
    // the gateway writes its requestMetadata. An unknown value refuses to start.
    let converse_env = |name: &str| tokenfuse_gateway::awsauth::env_text(std::env::var_os(name));
    let session_identity = match tokenfuse_gateway::awsauth::session_identity_from(
        converse_env(tokenfuse_gateway::awsauth::SESSION_IDENTITY_VAR).as_deref(),
        wire == Wire::Converse,
        role_per_agent.is_some(),
    ) {
        Ok(mode) => mode,
        Err(e) => refuse_start(&e),
    };
    let request_metadata = match tokenfuse_gateway::awsauth::request_metadata_from(
        converse_env(tokenfuse_gateway::awsauth::REQUEST_METADATA_VAR).as_deref(),
        wire == Wire::Converse,
    ) {
        Ok(on) => on,
        Err(e) => refuse_start(&e),
    };
    if wire == Wire::Converse {
        tracing::info!(
            "TOKENFUSE_CONVERSE_SESSION_IDENTITY={}",
            session_identity.as_str()
        );
        if request_metadata {
            tracing::info!("TOKENFUSE_CONVERSE_REQUEST_METADATA=on: the gateway writes requestMetadata, a caller's is dropped");
        }
    }
    // Invariant 158: the party that sells and invoices this gateway's upstream,
    // from its configuration (TOKENFUSE_UPSTREAM_PROVIDER, else the upstream's
    // host), later stamped on every trace row so the FOCUS export names AWS,
    // not the model's vendor, for a Bedrock call. Set and unusable, it refuses
    // to start, before anything else is opened.
    let upstream_seller = match tokenfuse_gateway::billingparty::from_config(
        std::env::var(tokenfuse_gateway::billingparty::OVERRIDE_VAR)
            .ok()
            .as_deref(),
        upstream_url.as_deref(),
    ) {
        Ok(Some(name)) => {
            tracing::info!(provider = %name, "the upstream's seller and invoice issuer, written on every trace row");
            Some(name)
        }
        Ok(None) => {
            // Invariant 158: an upstream this gateway does not recognize (a custom domain, a
            // CNAME, a proxy, an IP address) leaves every row naming the model's vendor as
            // seller and invoice issuer, which is wrong when a cloud sells it. Said loudly,
            // naming the host, unless there is no upstream at all (the stub).
            if let Some(url) = upstream_url.as_deref() {
                let host = reqwest::Url::parse(url.trim())
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .unwrap_or_else(|| "an unparsable URL".to_string());
                tracing::warn!(
                    %host,
                    "TOKENFUSE_UPSTREAM's host is not one this gateway recognizes as a seller; \
                     the FOCUS export names the model's vendor as ProviderName and \
                     InvoiceIssuerName. Behind a custom domain, a CNAME, a proxy or an IP \
                     address in front of a cloud, set TOKENFUSE_UPSTREAM_PROVIDER"
                );
            }
            None
        }
        Err(e) => {
            eprintln!("tokenfuse: refusing to start: {e}");
            std::process::exit(2);
        }
    };
    // The invoice issuer, when the operator names it apart from the seller
    // (TOKENFUSE_UPSTREAM_INVOICE_ISSUER); unset, the seller issues it.
    let upstream_issuer = match tokenfuse_gateway::billingparty::invoice_issuer_from_config(
        std::env::var(tokenfuse_gateway::billingparty::INVOICE_ISSUER_VAR)
            .ok()
            .as_deref(),
    ) {
        Ok(issuer) => issuer,
        Err(e) => {
            eprintln!("tokenfuse: refusing to start: {e}");
            std::process::exit(2);
        }
    };
    let provider: Arc<dyn Provider> = match (upstream, allow_stub) {
        (Some(url), _) => {
            tracing::info!(url = %tokenfuse_gateway::peer::shown_url(&url), "forwarding to real upstream");
            match (role_per_agent, upstream_key) {
                (Some(cfg), _) => {
                    tracing::info!(
                        role = %cfg.role_arn,
                        region = %cfg.region,
                        sts = %cfg.sts_endpoint,
                        "each Converse call is signed with SigV4 under the calling agent's own \
                         session of this role (TOKENFUSE_CONVERSE_AUTH=assume-role-per-agent); \
                         base credentials read from TOKENFUSE_CONVERSE_AWS_CREDENTIALS_FILE"
                    );
                    let role = tokenfuse_gateway::awsauth::RolePerAgent::new(
                        cfg,
                        &tokenfuse_gateway::tls::Roots::Public,
                    );
                    let role =
                        if session_identity == tokenfuse_gateway::awsauth::SessionIdentity::Run {
                            role.with_run_sessions()
                        } else {
                            role
                        };
                    Arc::new(HttpProvider::new(url).with_role_per_agent(Arc::new(role)))
                }
                (None, Some(key)) => {
                    tracing::info!(
                        "upstream provider key held by the gateway, sent as the {} header, read from TOKENFUSE_UPSTREAM_KEY_FILE",
                        key.header_name()
                    );
                    Arc::new(HttpProvider::new(url).with_upstream_key(key))
                }
                (None, None) => {
                    eprintln!(
                        "tokenfuse: WARNING ************************************************"
                    );
                    eprintln!("tokenfuse: WARNING {}", UNBROKERED_WARNING);
                    eprintln!(
                        "tokenfuse: WARNING ************************************************"
                    );
                    tracing::warn!("{}", UNBROKERED_WARNING);
                    Arc::new(HttpProvider::new(url))
                }
            }
        }
        (None, true) => {
            tracing::warn!(
                "TOKENFUSE_ALLOW_STUB=1 with no TOKENFUSE_UPSTREAM: this gateway will ANSWER \
                 requests itself with a canned body and meter a fixed 1000/500 tokens as spend. \
                 Every figure it reports from now on is fictional. Never run this against \
                 anything that reads the numbers."
            );
            Arc::new(StubProvider::default())
        }
        (None, false) => {
            eprintln!(
                "tokenfuse: refusing to start: TOKENFUSE_UPSTREAM is not set.\n\
                 \n\
                 Without it this gateway would answer every request from a built-in stub and\n\
                 meter a fixed 1000 input / 500 output tokens as real spend, so both the model\n\
                 answers and the money would be invented.\n\
                 \n\
                 Set the FULL provider endpoint, for example:\n\
                 \x20 TOKENFUSE_UPSTREAM=https://api.anthropic.com/v1/messages\n\
                 \n\
                 Or, for an offline dev loop where fictional numbers are the point:\n\
                 \x20 TOKENFUSE_ALLOW_STUB=1"
            );
            std::process::exit(2);
        }
    };

    if let Some(d) = declared.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        if !d.eq_ignore_ascii_case("openai")
            && !d.eq_ignore_ascii_case("anthropic")
            && !d.eq_ignore_ascii_case("converse")
        {
            tracing::warn!(
                value = %d,
                "TOKENFUSE_WIRE is none of `anthropic`, `openai` or `converse`; falling back to the \
                 shape implied by TOKENFUSE_UPSTREAM"
            );
        }
    }
    // The built-in stub always answers a fixed, Anthropic-shaped body
    // (`{"stub":true,"usage":{"input_tokens":...,"output_tokens":...}}`,
    // `provider::StubProvider`), never the OpenAI wire's `choices`/
    // `prompt_tokens` shape. A deployment that sets TOKENFUSE_ALLOW_STUB=1
    // and also declares (or is left to infer, though there is no upstream URL
    // here to infer FROM) TOKENFUSE_WIRE=openai would serve /v1/chat/completions
    // requests a body no OpenAI-speaking client can parse, while every other
    // check - the route answers, the ledger meters, the healthz check passes -
    // reports a healthy gateway. That is exactly the shape CLAUDE.md's other
    // ALLOW_STUB warning already exists to prevent for invented usage numbers,
    // one door over: silent-looking, discovered only by a caller reading a
    // response it cannot use.
    //
    // Refusing to start, not merely warning, because the operator has already
    // made TWO explicit choices to reach this state (ALLOW_STUB and WIRE=openai
    // both have to be set on purpose - there is no upstream URL for either to
    // be inferred from here), and both are opt-in variables that already carry
    // loud warnings elsewhere in this file. A third loud warning nobody reads
    // is not a control; refusing is one command away from being unblocked by
    // whichever fix the operator actually meant (drop TOKENFUSE_WIRE, or point
    // TOKENFUSE_UPSTREAM at a real OpenAI-compatible endpoint instead of the
    // stub), matching the shape of every other refuse-to-start gate in this
    // file (TOKENFUSE_UPSTREAM missing, TOKENFUSE_MCP_ALLOW_OPEN_BIND).
    //
    // Checked BEFORE the "serving one door" log line below, not after: a log
    // reader must never see a door announced and then refused a few lines
    // later, which is what this refusal used to read like.
    if upstream_url.is_none() && allow_stub && wire == Wire::OpenAi {
        eprintln!(
            "tokenfuse: refusing to start: TOKENFUSE_ALLOW_STUB=1 with the OpenAI wire \
             declared (TOKENFUSE_WIRE=openai) and no TOKENFUSE_UPSTREAM.\n\
             \n\
             The built-in stub always answers a fixed, Anthropic-shaped body. A caller\n\
             speaking to /v1/chat/completions would get a response it cannot parse, while\n\
             this gateway reports itself healthy throughout - the numbers were already\n\
             invented (that is what TOKENFUSE_ALLOW_STUB says out loud); this would also\n\
             invent the wire shape.\n\
             \n\
             Fix one of the following:\n\
             \x20 - drop TOKENFUSE_WIRE (or set it to `anthropic`) to match what the stub answers\n\
             \x20 - set TOKENFUSE_UPSTREAM to a real OpenAI-compatible endpoint instead of the stub"
        );
        std::process::exit(2);
    }

    // The Converse door (docs/29): the gateway's own key for Bedrock is a bearer, so
    // the process refuses to start without one, without an upstream that is an origin
    // over https (plain http only to a loopback stand-in), or with a default
    // `maxTokens` it cannot read. Nothing here has a stub to fall back to: the stub's
    // answer is not a Converse answer.
    // process-local: the guardrail goes on Converse calls, and the MCP broker makes none.
    let guardrail =
        match tokenfuse_gateway::guardrail::Guardrail::from_env(|name| std::env::var_os(name)) {
            Ok(g) => g,
            Err(e) => refuse_start(&e),
        };
    if let Some(g) = guardrail.as_ref() {
        tracing::info!(
            "TOKENFUSE_CONVERSE_GUARDRAIL_TRACE={}",
            if g.allow_trace {
                "allow: a caller who asks for the trace has it, with the values from before masking"
            } else {
                "off: the guardrail trace is taken out of every answer"
            }
        );
    }
    let converse_settings = if wire == Wire::Converse {
        let Some(origin) = upstream_url.as_deref() else {
            refuse_start(
                "TOKENFUSE_WIRE=converse needs TOKENFUSE_UPSTREAM (the bedrock-runtime origin); \
                 the built-in stub does not answer Converse",
            );
        };
        if std::env::var("TOKENFUSE_UPSTREAM_KEY_FILE")
            .ok()
            .is_none_or(|f| f.trim().is_empty())
            && !std::env::var(tokenfuse_gateway::awsauth::AUTH_VAR)
                .ok()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("assume-role-per-agent"))
        {
            refuse_start(
                "TOKENFUSE_WIRE=converse needs TOKENFUSE_UPSTREAM_KEY_FILE, or \
                 TOKENFUSE_CONVERSE_AUTH=assume-role-per-agent: the gateway holds the Bedrock \
                 credential and a caller's own AWS credential is never forwarded",
            );
        }
        if let Err(e) = tokenfuse_gateway::converse::check_upstream_origin(origin.trim()) {
            refuse_start(&e);
        }
        let default_max_tokens = match tokenfuse_gateway::defaults::converse_default_max_tokens_from(
            std::env::var("TOKENFUSE_CONVERSE_DEFAULT_MAX_TOKENS")
                .ok()
                .as_deref(),
        ) {
            Ok(n) => n,
            Err(e) => refuse_start(&e),
        };
        tokenfuse_gateway::state::ConverseSettings {
            default_max_tokens,
            upstream_region: tokenfuse_gateway::converse::region_of_origin(origin.trim()),
            guardrail: guardrail.map(std::sync::Arc::new),
            request_metadata,
        }
    } else {
        if guardrail.is_some() {
            refuse_start("TOKENFUSE_CONVERSE_GUARDRAIL needs TOKENFUSE_WIRE=converse");
        }
        tokenfuse_gateway::state::ConverseSettings::default()
    };
    if let Some(g) = &converse_settings.guardrail {
        tracing::info!(
            guardrail = %g.identifier,
            version = %g.version,
            "every Converse call carries the operator's guardrail; its cost is reserved and \
             settled beside the tokens"
        );
    }

    tracing::info!(?wire, path = %wire.route_path(), "serving one door");

    // Enforcement mode: TOKENFUSE_MODE = shadow | warn | enforce. Unset, the
    // governance profile decides (invariant 136): `governed`, the default,
    // enforces (402 and the circuit cut); `observe` is shadow, which surfaces
    // "would block" without changing behaviour. A value it cannot read exits
    // here rather than starting as either.
    let mode = tokenfuse_gateway::defaults::policy_mode_under_env(profile);
    tracing::info!(?mode, "policy mode");
    governance.push((
        "budget",
        format!("{mode:?}").to_lowercase(),
        tokenfuse_gateway::defaults::source_of("TOKENFUSE_MODE"),
    ));
    let policy = Policy {
        mode,
        anomalies: AnomalyConfig {
            identical_tool_call: Some(Window {
                window: 10,
                threshold: 3,
            }),
            no_new_call: Some(6),
            pingpong_pair: Some(Window {
                window: 8,
                threshold: 2,
            }),
            context_growth: Some(Growth {
                factor: 1.5,
                consecutive: 3,
                min_tokens: 8_000,
            }),
        },
        ..Policy::default()
    };

    // Who may call this gateway, and the stable `key_id` their spend is
    // attributed to. Unset leaves authentication off, exactly as before, so a
    // drop-in proxy stays drop-in on upgrade.
    //
    // Set-but-unusable exits instead of falling back to "off": that fallback
    // would leave the gateway open at precisely the moment an operator
    // believed they had just closed it, and a typo in an env var is not a
    // reason to serve unauthenticated traffic.
    let client_keys = match tokenfuse_gateway::clientkeys::ClientKeys::from_spec(
        &std::env::var("TOKENFUSE_CLIENT_KEYS").unwrap_or_default(),
    ) {
        Ok(keys) => keys,
        Err(e) => {
            eprintln!("tokenfuse: {e}");
            std::process::exit(2);
        }
    };
    governance.push((
        "client_auth",
        if client_keys.enabled() { "on" } else { "off" }.to_string(),
        tokenfuse_gateway::defaults::source_of("TOKENFUSE_CLIENT_KEYS"),
    ));
    if client_keys.enabled() {
        println!(
            "client auth: ON ({} key(s)); metered calls must send the `{}` header",
            client_keys.len(),
            tokenfuse_gateway::clientkeys::CLIENT_KEY_HEADER
        );
    }
    // Invariant 119: a gateway that authenticates nobody and listens beyond
    // loopback says so, loudly, on stderr where a container log keeps it, and
    // in the log. Not a refusal: a deployment behind a network only trusted
    // callers reach is legitimate, and refusing would break it at boot.
    if let Some(warning) =
        tokenfuse_gateway::clientkeys::open_bind_warning(&addr, client_keys.enabled())
    {
        eprintln!("tokenfuse: WARNING ************************************************");
        eprintln!("tokenfuse: WARNING {warning}");
        eprintln!("tokenfuse: WARNING ************************************************");
        tracing::warn!("{warning}");
    }

    // The declarative key<->agent<->unit identity map (docs/20). Unset leaves
    // identity off, exactly as before. Set-but-unusable exits instead of
    // falling back to "off", mirroring TOKENFUSE_CLIENT_KEYS above: a typo in
    // an env var must never silently disable what the operator believes is on.
    let identity_map = tokenfuse_gateway::identitymap::IdentityMap::from_env();
    // #592: the limits a key's entry names for itself, laid over the gateway-wide ones below.
    let key_limit_overrides = identity_map.key_limit_overrides();
    // Strict mode governs ONLY the key<->agent binding check; unit budgets
    // follow TOKENFUSE_MODE like every other budget. An unknown value exits
    // (same posture as an unusable map: refuse, never guess).
    let identity_strict = tokenfuse_gateway::identitymap::StrictMode::from_env();
    // The same three-step rollout as the identity map above, and an unknown
    // value exits for the same reason: a mistyped mode must not silently pick
    // the permissive one. Default off, because the emission path is fail-open
    // on purpose and a gateway that started refusing on upgrade would break
    // live traffic for a header nobody had looked at yet. `GET /v1/agent-ids`
    // is what an operator reads before turning this on.
    let agent_id_mode = {
        let raw = std::env::var("TOKENFUSE_AGENT_ID_MODE").unwrap_or_default();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            tokenfuse_gateway::agentids::AgentIdMode::Off
        } else {
            match trimmed.parse::<tokenfuse_gateway::agentids::AgentIdMode>() {
                Ok(mode) => mode,
                Err(_) => {
                    eprintln!(
                        "tokenfuse: TOKENFUSE_AGENT_ID_MODE must be off|warn|enforce, got `{trimmed}`"
                    );
                    std::process::exit(2);
                }
            }
        }
    };

    let units = Arc::new(tokenfuse_gateway::unitledger::UnitLedger::new(
        identity_map.unit_budgets(),
    ));
    if identity_map.enabled() {
        println!(
            "identity map: ON ({} unit(s), {} key binding(s)); strict={:?}",
            identity_map.unit_count(),
            identity_map.key_count(),
            identity_strict,
        );
        // Invariant 159: what the bindings do not hold (a shared key, a strict
        // mode that does not refuse), said loudly so it is never silent.
        print_identity_warnings(&identity_map, identity_strict);
        // A map key_id with no client key can never authenticate, so its
        // binding can never match live traffic. Warn, do not refuse: the two
        // env vars are legitimately staged independently.
        for id in identity_map.key_ids() {
            if !client_keys.key_ids().any(|k| k == id) {
                eprintln!(
                    "tokenfuse: identity map key_id `{id}` has no matching TOKENFUSE_CLIENT_KEYS entry; its binding cannot match live traffic"
                );
            }
        }
        if identity_strict != tokenfuse_gateway::identitymap::StrictMode::Off
            && !client_keys.enabled()
        {
            // Not "is set" any more: `enforce` is what a deployment that named
            // nothing gets since 2026-08-27, so this line now describes a
            // default rather than a choice, and saying "is set" to an operator
            // who set nothing is how a warning teaches people to ignore it.
            eprintln!(
                "tokenfuse: TOKENFUSE_IDENTITY_STRICT is {identity_strict:?} and TOKENFUSE_CLIENT_KEYS is not set; nothing is authenticated to check, so binding checks stay idle and only prefix attribution applies"
            );
        }
        // The mirror of the warning above, and the one that was missing. That
        // one names a binding that can never match; this names a credential
        // nothing describes. Such a caller authenticates, reaches the prefix
        // fallback, and picks its own unit with a header it writes, so under
        // strict its calls are reported (warn) or refused (enforce). An
        // operator should learn that here rather than from a 403.
        if identity_strict != tokenfuse_gateway::identitymap::StrictMode::Off
            && client_keys.enabled()
        {
            let fate = if identity_strict == tokenfuse_gateway::identitymap::StrictMode::Enforce {
                "refused"
            } else {
                "allowed and reported"
            };
            for id in client_keys.key_ids() {
                if identity_map.key_binding(id).is_none() {
                    eprintln!(
                        "tokenfuse: client key `{id}` has no keys[] binding in the identity map; under strict={} its calls are {fate}",
                        identity_strict.as_wire_str(),
                    );
                }
            }
        }
    }

    let mut state = AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(prices),
        Arc::new(policy),
        provider,
        "default",
    )
    .with_client_keys(Arc::new(client_keys))
    .with_bind_addr(&addr)
    .with_price_book_source(price_book_source)
    .with_declared_tool_pins(declared_pins)
    .with_identity(Arc::new(identity_map), identity_strict, units.clone())
    .with_agent_id_mode(agent_id_mode)
    .with_wire(wire)
    .with_converse(converse_settings)
    .with_profile(profile);

    // Who may call the observability/kill routes (CLAUDE.md invariant, see
    // `adminkeys`): TOKENFUSE_ADMIN_KEYS, comma-separated bearer keys, same
    // trimming rules as TOKENFUSE_CLIENT_KEYS. Set-but-unusable exits rather
    // than falling back to "not configured", the same posture every other
    // credential spec in this file takes.
    let admin_keys = match tokenfuse_gateway::adminkeys::AdminKeys::from_spec(
        &std::env::var("TOKENFUSE_ADMIN_KEYS").unwrap_or_default(),
    ) {
        Ok(keys) => keys,
        Err(e) => {
            eprintln!("tokenfuse: {e}");
            std::process::exit(2);
        }
    };
    // The opt-out for an operator who has deliberately decided to run these
    // five routes open on a wide bind. Same parsing as TOKENFUSE_ALLOW_STUB
    // and TOKENFUSE_MCP_ALLOW_OPEN_BIND: only "1" or "true" (case-insensitive)
    // count, so a typo reads as "not opted out".
    let allow_open_obs = std::env::var("TOKENFUSE_ALLOW_OPEN_OBS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if let Some(warning) =
        tokenfuse_gateway::adminkeys::open_obs_warning(&addr, admin_keys.enabled(), allow_open_obs)
    {
        tracing::warn!("{warning}");
    }
    if admin_keys.enabled() {
        tracing::info!(
            keys = admin_keys.len(),
            "admin auth: ON for /v1/runs, /v1/runs/{{id}}/kill, /v1/keys, /v1/policy-plane, /v1/agent-ids"
        );
    }
    let admin_gate = tokenfuse_gateway::adminkeys::AdminGate::resolve_for(
        admin_keys,
        tokenfuse_gateway::adminkeys::bind_is_loopback(&addr),
        allow_open_obs,
        profile,
    );
    let admin_label = match &admin_gate {
        tokenfuse_gateway::adminkeys::AdminGate::Keyed(_) => "keyed",
        tokenfuse_gateway::adminkeys::AdminGate::Open => "open",
        tokenfuse_gateway::adminkeys::AdminGate::Forbidden => "refused",
    };
    let admin_source = if tokenfuse_gateway::defaults::source_of("TOKENFUSE_ADMIN_KEYS") == "env"
        || std::env::var("TOKENFUSE_ALLOW_OPEN_OBS").is_ok()
    {
        "env"
    } else {
        "profile"
    };
    governance.push(("admin_routes", admin_label.to_string(), admin_source));
    state = state.with_admin_gate(admin_gate);

    // Per-key rate and concurrency limits (`ratelimit`), off unless set. A value
    // that cannot be read stops the gateway before it listens.
    //
    // process-local: the MCP broker has its own door and its own callers; these
    // limits bound the LLM doors this process serves.
    let key_limits = tokenfuse_gateway::defaults::exit_on_refusal(
        tokenfuse_gateway::ratelimit::limits_from_env(),
    );
    if key_limits.is_on() {
        tracing::info!(
            rps = ?key_limits.rps,
            burst = key_limits.burst,
            concurrency = ?key_limits.concurrency,
            "per-key limits on the LLM doors"
        );
    }
    state = state.with_key_limits(key_limits);
    if !key_limit_overrides.is_empty() {
        tracing::info!(
            keys = key_limit_overrides.len(),
            "per-key limits named in the identity map, laid over the gateway-wide ones"
        );
    }
    state = state.with_key_overrides(key_limit_overrides);

    // Semantic cache: TOKENFUSE_CACHE = off | shadow | on. Default OFF since
    // invariant 63 (issue #319): SemanticCache::get's single global lock and
    // linear walk cost every eligible request whether or not an operator
    // asked for the cache. See tokenfuse_gateway::defaults::cache_mode_from.
    let cache_mode = tokenfuse_gateway::defaults::cache_mode_from_env();
    state = state.with_cache(Arc::new(tokenfuse_core::SemanticCache::new(
        tokenfuse_gateway::embedder::build(),
        tokenfuse_core::cache::CacheConfig {
            mode: cache_mode,
            // Shadow measures a would-hit rate from a sample (tokenfuse#329).
            shadow_walk_every: tokenfuse_gateway::defaults::cache_shadow_sample_from_env(),
            ..Default::default()
        },
    )));
    tracing::info!(?cache_mode, "semantic cache");

    // Agent firewall: TOKENFUSE_FIREWALL = off | shadow | enforce (default shadow).
    //
    // process-local: the broker never sees a prompt. It brokers `tools/call`
    // and asks this gateway's firewall about a call through
    // TOKENFUSE_MCP_TAINT_GATEWAY rather than holding taint state of its own.
    let firewall = tokenfuse_gateway::firewall::from_env(profile);
    tracing::info!(mode = ?firewall.mode, "agent firewall");
    governance.push((
        "firewall",
        format!("{:?}", firewall.mode).to_lowercase(),
        firewall.mode_source,
    ));
    state = state.with_firewall(Arc::new(firewall));

    // TOKENFUSE_REQUIRE_RUN_ID: refuse calls that carry no run id instead of
    // passing them through unmetered. ON by default since 2026-08-06; see
    // `tokenfuse_gateway::defaults` for the finding that moved it.
    //
    // Logged either way, and the pass-through case is logged as a plain
    // statement of what will happen rather than as a setting name. An operator
    // reading the startup lines should not have to know that "pass-through"
    // means "reaches the provider and is recorded nowhere": on a live
    // deployment on 2026-08-04 a successful call left the event stream empty
    // for exactly this reason, and nothing on screen had said it would.
    let require_run_id = tokenfuse_gateway::defaults::require_run_id_from_env();
    if require_run_id {
        tracing::info!("metering required: a call with no x-fuse-run-id is refused");
    } else {
        tracing::warn!(
            "TOKENFUSE_REQUIRE_RUN_ID is off: a call with no x-fuse-run-id reaches the \
             provider and is recorded in no ledger, trace or event stream"
        );
    }
    state = state.with_require_run_id(require_run_id);

    // DLP: TOKENFUSE_DLP = off | shadow | mask | block. `block` by default
    // since 2026-08-06, same finding, same module.
    let dlp = tokenfuse_gateway::defaults::dlp_mode_from_env();
    tracing::info!(?dlp, "secret scanning (DLP)");
    if dlp == tokenfuse_core::DlpMode::Off {
        tracing::warn!("TOKENFUSE_DLP=off: prompts are not scanned for secrets before they leave");
    }
    state = state.with_dlp(dlp);

    // PII masks: TOKENFUSE_DLP_PII = off | shadow | mask | block, the same
    // accepted values switched independently - a separate, opt-in extension of
    // the same scanner (see tokenfuse_core::dlp's module doc). This one is
    // still `off` when unset, deliberately; `defaults` says why.
    let dlp_pii = tokenfuse_gateway::defaults::dlp_pii_mode_from_env();
    tracing::info!(?dlp_pii, "PII masks (DLP extension)");
    let pii = tokenfuse_gateway::piiconfig::from_env(
        tokenfuse_gateway::piiconfig::Door::Gateway,
        dlp_pii,
    );
    tracing::info!(file = pii.is_some(), "packs of personal data");
    state = state.with_dlp_pii(dlp_pii).with_pii(pii);

    // What no scanner reads: TOKENFUSE_DLP_UNREAD = refuse | pictures | note
    // (default pictures, invariant 200).
    //
    // process-local: only the gateway's doors read the documents of a prompt. The
    // broker scans the values of a tool call and looks at no document.
    let dlp_unread = tokenfuse_gateway::defaults::dlp_unread_from_env();
    tracing::info!(?dlp_unread, "documents that no scanner reads");
    state = state.with_dlp_unread(dlp_unread);

    // Whether the text of a file is read: TOKENFUSE_DLP_FILES = read | off (default read,
    // invariant 203).
    //
    // process-local: as the setting above, only the gateway's doors read a document.
    let dlp_files = tokenfuse_gateway::defaults::dlp_files_from_env();
    tracing::info!(dlp_files, "the text of files is read");
    state = state.with_dlp_files(dlp_files);

    // Model router: TOKENFUSE_ROUTER = off | shadow | on (default off), rules
    // from TOKENFUSE_ROUTER_RULES (optional JSON path; built-in default
    // table otherwise). Picks the cheapest model that still meets a task's
    // required quality tier before the request is priced and forwarded --
    // see router.rs for the full contract.
    //
    // process-local: the broker forwards MCP messages and picks no model, so
    // there is no task class to route and nothing cheaper to route it to.
    let router = tokenfuse_gateway::router::Router::from_env();
    tracing::info!(mode = ?router.mode, "model router");
    state = state.with_router(Arc::new(router));

    // Custom WASM policy (built with --features wasm): TOKENFUSE_WASM_POLICY=<path>.
    #[cfg(feature = "wasm")]
    if let Ok(path) = std::env::var("TOKENFUSE_WASM_POLICY") {
        if !path.is_empty() {
            match tokenfuse_gateway::wasmpolicy::WasmPolicy::from_file(&path) {
                Ok(p) => {
                    tracing::info!(%path, "loaded custom WASM policy");
                    state = state.with_wasm(Arc::new(p));
                }
                Err(e) => tracing::warn!(%path, "failed to load WASM policy: {e}"),
            }
        }
    }

    // Wardryx enforcement hook (a PEP): TOKENFUSE_WARDRYX_MODE = off | shadow
    // | enforce (default off), pointed at TOKENFUSE_WARDRYX_URL. An unset
    // URL keeps the hook off no matter what mode says, so there is nothing
    // to call and nothing to enforce. See wardryx.rs for the full contract
    // (fail-open/closed, the decision cache, etc.).
    let wardryx = tokenfuse_gateway::wardryx::Wardryx::from_env(profile);
    tracing::info!(mode = ?wardryx.mode, failmode = ?wardryx.failmode(), "wardryx enforcement hook");
    governance.push((
        "policy_hook",
        format!("{:?}", wardryx.mode).to_lowercase(),
        if std::env::var("TOKENFUSE_WARDRYX_URL").map_or(true, |u| u.trim().is_empty()) {
            "no-url"
        } else {
            tokenfuse_gateway::defaults::source_of("TOKENFUSE_WARDRYX_MODE")
        },
    ));
    state = state.with_wardryx(Arc::new(wardryx));

    // Shadow tool-pruning measurement (W2a, invariant 61): TOKENFUSE_TOOLS_PRUNE
    // = off (default) | shadow. Measures, in shadow only, how many input
    // tokens go to schemas of tools the wardryx policy would deny; the
    // forwarded request is never modified in any mode.
    //
    // process-local: applies to the model request path only; the MCP broker
    // forwards no model request and does not read this variable. What the
    // broker does with wardryx's filter-tools answer on a `tools/list` follows
    // TOKENFUSE_WARDRYX_MODE instead (invariant 146).
    let tools_prune = tokenfuse_gateway::defaults::tools_prune_mode_from_env();
    tracing::info!(?tools_prune, "shadow tool-pruning measurement");
    state = state.with_tools_prune(tools_prune);

    // Invariant 176: whether a call's tool results are estimated into its
    // trace row (`TOKENFUSE_TOOL_RESULT_TOKENS`), off unless asked.
    // process-local: applies to the model request path only; the MCP broker
    // writes no call row.
    let tool_result_tokens = tokenfuse_gateway::defaults::tool_result_tokens_mode_from_env();
    tracing::info!(?tool_result_tokens, "tool-result token estimate");
    state = state.with_tool_result_tokens(tool_result_tokens);

    // The operator's ceiling on a run budget the caller or a default chose
    // (`TOKENFUSE_MAX_RUN_BUDGET_USD`, invariant 73). Unset is no ceiling, the
    // behaviour before the variable existed; a value that cannot be read exits
    // 2 here instead of starting with no ceiling. process-local: the MCP
    // broker holds no run budget (it brokers credentials, it never opens a
    // run in the ledger), so there is nothing for it to clamp.
    let max_run_budget = tokenfuse_gateway::defaults::max_run_budget_from_env();
    match max_run_budget {
        Some(ceiling) => tracing::info!(
            ceiling_usd = ceiling.as_usd(),
            "run budget ceiling: a caller-declared or default budget is clamped to it"
        ),
        None => tracing::info!("run budget ceiling: none (a caller may declare any run budget)"),
    }
    state = state.with_max_run_budget(max_run_budget);

    // The delegation door, and the revocation list behind it. The same two
    // calls `mcp_broker` makes, because this process runs the other door and
    // `chainproof::resolve` at proxy.rs reads exactly the same config. Measured
    // 2026-08-26: it was configured in the broker and nowhere else, so every
    // chain reaching the PDP from the LLM proxy was a claim while the code at
    // the door read as though it were verified. `scripts/both-processes-
    // configure-the-same-doors.sh` is what now says so.
    let chain_proof =
        tokenfuse_gateway::chainproof::from_env(&tokenfuse_gateway::tls::client()).await;
    if chain_proof.is_some() {
        tracing::info!("delegation door: ON, chains reaching the PDP are verified here");
    }
    let revocations = tokenfuse_gateway::revocations::from_env(
        &tokenfuse_gateway::tls::client(),
        chain_proof.is_some(),
        tokenfuse_gateway::sink::now_millis() / 1000,
    )
    .await;
    // The agent's own token as a door credential (invariant 123): the same call
    // `mcp_broker` makes, against the delegation door just read.
    // The gateway's own client key set, which its list is checked against
    // (invariant 138). `state` holds it, the key set having moved into it.
    let configured: Vec<&str> = state.client_keys.key_ids().collect();
    let agent_tokens = tokenfuse_gateway::agenttoken::from_env(
        &chain_proof,
        tokenfuse_gateway::agenttoken::STATIC_KEYS_VAR,
        "TOKENFUSE_CLIENT_KEYS",
        &configured,
    );
    if let Some(t) = &agent_tokens {
        tracing::info!(
            mode = t.mode().as_str(),
            "agent-token door: ON, an agent's own token is a door credential here"
        );
        let listed = t.static_key_ids();
        if !listed.is_empty() {
            tracing::info!(
                static_keys = ?listed,
                "agent-token door: under require these static keys are still admitted, as listed in TOKENFUSE_AGENT_TOKENS_STATIC_KEYS"
            );
        }
    }
    state = state
        .with_chain_proof(chain_proof, revocations)
        .with_agent_tokens(agent_tokens);

    // Compose the event sink: Parquet trace (TOKENFUSE_DATA_DIR) and/or OTLP
    // spans (TOKENFUSE_OTLP_ENDPOINT). Both optional; default is a no-op.
    use tokenfuse_gateway::sink::{
        spawn_periodic_flush, EventSink, NullSink, ParquetSink, TeeSink,
    };
    let mut sink: Arc<dyn EventSink> = Arc::new(NullSink);
    if let Ok(dir) = std::env::var("TOKENFUSE_DATA_DIR") {
        if !dir.is_empty() {
            match ParquetSink::new(&dir, 256) {
                Ok(s) => {
                    tracing::info!(%dir, "recording trace to Parquet");
                    let s = Arc::new(s);
                    // Periodic flush so a call reaches disk on an ordinary
                    // ten-call day, not only at the 256-record threshold or on
                    // process exit (plan item A9) - same two-second cadence as
                    // the CloudSink flusher below.
                    spawn_periodic_flush(s.clone(), std::time::Duration::from_secs(2));
                    sink = s;
                }
                Err(e) => tracing::warn!(%dir, "could not open trace dir: {e}"),
            }
        }
    }
    if let Ok(endpoint) = std::env::var("TOKENFUSE_OTLP_ENDPOINT") {
        if !endpoint.is_empty() {
            tracing::info!(endpoint = %tokenfuse_gateway::peer::shown_url(&endpoint), "exporting OTLP spans");
            // process-local: the MCP broker writes no call row, so it has no
            // span to name.
            let semconv = tokenfuse_gateway::defaults::otlp_semconv_from_env();
            tracing::info!(semconv = semconv.word(), "OTLP span names");
            let otel = Arc::new(tokenfuse_gateway::otel::OtelSink::new(&endpoint, semconv));
            sink = Arc::new(TeeSink {
                first: sink,
                second: otel,
            });
        }
    }
    // Invariant 112: the Cloud sink, kept to deliver what it holds after the
    // server stops.
    let mut cloud_exit: Option<Arc<tokenfuse_gateway::cloudsink::CloudSink>> = None;
    // TokenFuse Cloud: push telemetry to a control plane for a cross-fleet view,
    // and pull operator kills back down. TOKENFUSE_CLOUD_URL is the control
    // plane base URL; TOKENFUSE_CLOUD_KEY is the org key.
    //
    // Set when the startup seed did not complete: the retry is started after
    // the retained-reservation replay, so it can credit the runs that replay
    // recreates (invariant 103).
    let mut seed_retry: Option<(String, String, tokenfuse_gateway::cloudsink::SeedParts)> = None;
    if let (Ok(base), Ok(key)) = (
        std::env::var("TOKENFUSE_CLOUD_URL"),
        std::env::var("TOKENFUSE_CLOUD_KEY"),
    ) {
        if !base.is_empty() && !key.is_empty() {
            tracing::info!(base = %tokenfuse_gateway::peer::shown_url(&base), "connected to TokenFuse Cloud");
            // Pull kills from the cloud and apply them to this gateway's runs.
            let st = state.clone();
            tokenfuse_gateway::cloudsink::spawn_kill_poller(
                base.clone(),
                key.clone(),
                move |run| st.kill(run),
            );
            // Pull centrally-managed budgets (override the client-supplied budget).
            let stb = state.clone();
            tokenfuse_gateway::cloudsink::spawn_budget_poller(
                base.clone(),
                key.clone(),
                move |map| {
                    let budgets = map
                        .into_iter()
                        .map(|(run, micros)| (run, tokenfuse_core::Microusd(micros)))
                        .collect();
                    stb.set_cloud_budgets(budgets);
                },
            );
            // Invariants 70, 52 and 103: read the control plane's money state
            // before the first call is admitted: each run's spend so far
            // (staged for that run's first open here), the Cloud run budgets
            // and kills, and, with an identity map loaded, each unit's month
            // and the Cloud unit caps. Synchronously and before the listener
            // binds, each read bounded by SEED_TIMEOUT. A control plane that
            // cannot be asked never stops the gateway from starting; it
            // closes the seed gate instead, and a call a budget governs waits
            // (503 in enforce) until the retry below reads what is missing.
            let mut seed_parts =
                tokenfuse_gateway::cloudsink::SeedParts::new(state.identity.enabled());
            if let Err(e) = tokenfuse_gateway::cloudsink::seed_control_plane(
                &base,
                &key,
                &state,
                &mut seed_parts,
                tokenfuse_gateway::sink::now_millis(),
                true,
            )
            .await
            {
                tracing::warn!(
                    reason = %e,
                    missing = %seed_parts.missing().join(","),
                    "the control plane did not answer the seed at startup: calls a budget governs \
                     are refused (503 seed_pending) in enforce, and marked in shadow and warn, \
                     until it does; asking again in the background"
                );
                state = state.with_seed_gate(Arc::new(
                    tokenfuse_gateway::seedgate::SeedGate::closed(e.to_string()),
                ));
                seed_retry = Some((base.clone(), key.clone(), seed_parts));
            }
            // Pull centrally-managed per-unit monthly caps (docs/20). Only
            // when the identity map is on: an unconfigured gateway has no
            // units to apply them to, so it does not poll the endpoint.
            if state.identity.enabled() {
                let stu = units.clone();
                tokenfuse_gateway::cloudsink::spawn_unit_budget_poller(
                    base.clone(),
                    key.clone(),
                    move |map| {
                        let overrides = map
                            .into_iter()
                            .map(|(unit, micros)| (unit, tokenfuse_core::Microusd(micros)))
                            .collect();
                        stu.set_overrides(overrides);
                    },
                );
            }
            // Invariant 144: count the provider's failures and report them to
            // the Cloud, which folds them into one incident per provider.
            tokenfuse_gateway::providerreport::install(&base, &key, upstream_url.as_deref());
            let cloud = Arc::new(
                tokenfuse_gateway::cloudsink::CloudSink::new(base, key)
                    .with_unit_owners(state.identity.unit_owners())
                    .with_price_book(Arc::clone(&state.prices)),
            );
            // A gateway with nothing to say still says it is alive (invariant
            // 66): otherwise an idle but healthy site and a dead one both go
            // quiet on GET /v1/gateways once neither has pushed for a while.
            // TOKENFUSE_CLOUD_HEARTBEAT_SECONDS, default 30, 0 turns it off.
            let heartbeat_secs = tokenfuse_gateway::cloudsink::cloud_heartbeat_seconds_from_env();
            cloud.spawn_heartbeat(std::time::Duration::from_secs(heartbeat_secs));
            // Periodic flush so telemetry ships promptly, not only once a batch fills.
            let flusher = cloud.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
                loop {
                    tick.tick().await;
                    flusher.flush();
                }
            });
            cloud_exit = Some(Arc::clone(&cloud));
            sink = Arc::new(TeeSink {
                first: sink,
                second: cloud,
            });
        }
    }
    // Invariant 158: every record names the upstream's seller and, when named
    // apart, its invoice issuer, both decided above.
    if upstream_seller.is_some() || upstream_issuer.is_some() {
        sink = Arc::new(tokenfuse_gateway::sink::ProviderNameSink::from_parts(
            sink,
            upstream_seller,
            upstream_issuer,
        ));
    }
    state = state.with_sink(sink);

    // Agent-event NDJSON export (agent-passport SPEC.md §6): TOKENFUSE_EVENTS_PATH,
    // read once here at startup — absent/empty keeps the exporter disabled
    // (zero per-request cost, see `tokenfuse_core::agent_event::Exporter`).
    let events = Arc::new(tokenfuse_gateway::events::from_env());
    // Signed checkpoints of the stream (SPEC 6.5.1, invariant 128): off unless
    // TOKENFUSE_CHECKPOINTS_DIR is set; set and unusable, this refuses to start.
    let checkpoints = tokenfuse_gateway::checkpoints::from_env(&events).await;
    state = state.with_events(Arc::clone(&events));

    // HA: replace the in-process ledger with a raft-replicated one shared across
    // gateways (built with --features cluster; configured via TOKENFUSE_CLUSTER_*).
    #[cfg(feature = "cluster")]
    if let Some(rl) = cluster_ledger().await {
        tracing::info!("budget ledger is raft-replicated (HA cluster mode)");
        state = state.with_ledger(rl);
    }

    // D8: closing a retained reservation with evidence. Read before the journal is replayed,
    // so the closures the journal still holds load into its books.
    // process-local: the MCP broker holds no ledger and retains nothing, so it has nothing to close.
    match tokenfuse_gateway::closure::ClosureDoor::from_env() {
        Ok(Some(door)) => {
            tracing::info!(
                "retained-reservation closure on: POST /v1/retained/close takes a console token (TOKENFUSE_CLOSURE_SECRET)"
            );
            state = state.with_closure(Arc::new(door));
        }
        Ok(None) => tracing::info!(
            "retained-reservation closure off: TOKENFUSE_CLOSURE_SECRET is not set, so a retained reservation stays outstanding"
        ),
        Err(e) => {
            eprintln!("tokenfuse: {e}");
            std::process::exit(2);
        }
    }

    // W03: retained reservations (invariant 50) survive a restart. With a data dir, every
    // retain is appended to its journal, and what the journal holds is put back here, after
    // the Cloud seeds (a unit seed is refused once anything is outstanding on the unit) and
    // after the ledger backend is final, before the first request can be admitted.
    match std::env::var("TOKENFUSE_DATA_DIR") {
        Ok(dir) if !dir.is_empty() => {
            let dir = std::path::PathBuf::from(dir);
            let path = dir.join(tokenfuse_gateway::retainedjournal::FILE_NAME);
            // A journal that exists and cannot be opened or read stops the gateway here, before
            // the listener binds (invariant 88). One that does not exist and cannot be created
            // holds nothing to restore, so that case still serves with an error line.
            let refuse = |e: &std::io::Error| -> ! {
                eprintln!(
                    "tokenfuse: {}",
                    tokenfuse_gateway::retainedjournal::startup_refusal(&path, e)
                );
                std::process::exit(2);
            };
            match tokenfuse_gateway::retainedjournal::Journal::open(&dir) {
                Ok(journal) => {
                    state = state.with_retained(Arc::new(
                        tokenfuse_gateway::settle::Retained::with_journal(journal),
                    ));
                    if let Err(e) = tokenfuse_gateway::retainedjournal::replay_at_startup(
                        &state,
                        &dir,
                        tokenfuse_gateway::sink::now_millis(),
                    )
                    .await
                    {
                        refuse(&e);
                    }
                }
                Err(e) if std::fs::symlink_metadata(&path).is_ok() => refuse(&e),
                Err(e) => tracing::error!(
                    path = %path.display(),
                    error = %e,
                    "the retained-reservation journal could not be created; retained reservations will not survive a restart"
                ),
            }
        }
        _ => tracing::info!(
            "retained-reservation journal off: TOKENFUSE_DATA_DIR is not set, so a retained reservation lives only in this process"
        ),
    }

    // Invariant 120: a run belongs to the principal that opened it, and a restart does not hand
    // every run to whoever names it first afterwards. With client keys off there is no principal,
    // so nothing is recorded, the journal is not touched, and the gateway says so. With a data
    // dir, the owners the journal holds are put back here, before the listener binds; a journal
    // that exists and cannot be read refuses to start, as the retained journal does.
    // process-local: the MCP broker opens no run, so it owns none.
    // An agent token is a principal too (invariant 123), so its runs are owned
    // and journaled with client keys off.
    // Invariant 136: under governed, a gateway that listens beyond loopback needs something
    // that authenticates its callers, or it does not start. Observe keeps the invariant-119
    // warning instead, as before.
    let client_auth_on = state.client_keys.enabled() || state.agent_tokens.is_some();
    if profile.is_governed()
        && !tokenfuse_gateway::adminkeys::bind_is_loopback(&addr)
        && !client_auth_on
    {
        eprintln!(
            "tokenfuse: refusing to start: {addr} is not a loopback address and nothing authenticates the callers of this gateway. \
             Choose one: TOKENFUSE_CLIENT_KEYS (static client keys), TOKENFUSE_AGENT_TOKENS=accept or require \
             (each agent's own token), or TOKENFUSE_PROFILE=observe (the old open defaults, with a warning)."
        );
        std::process::exit(2);
    }
    governance.push((
        "declassify",
        if std::env::var("TOKENFUSE_DECLASSIFY_KEY").is_ok_and(|k| !k.trim().is_empty()) {
            "keyed"
        } else if profile.is_governed() {
            "closed"
        } else {
            "open"
        }
        .to_string(),
        tokenfuse_gateway::defaults::source_of("TOKENFUSE_DECLASSIFY_KEY"),
    ));
    let line = tokenfuse_gateway::defaults::governance_line(profile, &governance);
    if profile.is_governed() {
        tracing::info!("{line}");
    } else {
        tracing::warn!("{line}: the observe profile enforces nothing that is not set explicitly");
    }

    if !state.client_keys.enabled() && state.agent_tokens.is_none() {
        tracing::info!("{}", tokenfuse_gateway::runowners::OFF_LINE);
    } else {
        match std::env::var("TOKENFUSE_DATA_DIR") {
            Ok(dir) if !dir.is_empty() => {
                let dir = std::path::PathBuf::from(dir);
                let path = dir.join(tokenfuse_gateway::runowners::FILE_NAME);
                let refuse = |e: &std::io::Error| -> ! {
                    eprintln!(
                        "tokenfuse: {}",
                        tokenfuse_gateway::runowners::startup_refusal(&path, e)
                    );
                    std::process::exit(2);
                };
                match tokenfuse_gateway::runowners::Journal::open(&dir) {
                    Ok(journal) => {
                        let owners = Arc::new(
                            tokenfuse_gateway::runowners::RunOwners::with_journal(journal),
                        );
                        if let Err(e) =
                            tokenfuse_gateway::runowners::replay_at_startup(&owners, &dir)
                        {
                            refuse(&e);
                        }
                        state = state.with_run_owners(owners);
                    }
                    Err(e) if std::fs::symlink_metadata(&path).is_ok() => refuse(&e),
                    Err(e) => tracing::error!(
                        path = %path.display(),
                        error = %e,
                        "the run-owner journal could not be created; run owners will not survive a restart"
                    ),
                }
            }
            _ => tracing::warn!("{}", tokenfuse_gateway::runowners::PROCESS_LOCAL_LINE),
        }
    }

    // Invariant 103: after the replay, so a late seed is credited to the runs it recreated, and
    // before the listener binds, so the state the retry opens is the state that serves.
    if let Some((base, key, parts)) = seed_retry {
        tokenfuse_gateway::cloudsink::spawn_seed_retry(base, key, state.clone(), parts);
    }

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("failed to bind");
    tracing::info!(%addr, "tokenfuse gateway listening");

    tokenfuse_inbound::serve(listener, app(state), inbound, shutdown_signal()).await;

    // Invariant 112: the server has stopped taking calls; deliver the calls it
    // answered that the Cloud has not yet received, bounded, before the
    // runtime (and the sink's buffer with it) goes away.
    if let Some(cloud) = cloud_exit {
        cloud
            .flush_before_exit(tokenfuse_gateway::cloudsink::EXIT_FLUSH_WITHIN)
            .await;
    }
    // Invariant 128: the close record, after the last call was answered.
    if let Some(c) = &checkpoints {
        c.close();
    }
}

/// Build the raft-replicated ledger from `TOKENFUSE_CLUSTER_*` env, or `None` if
/// cluster mode isn't configured. Requires the `cluster` feature.
///
/// * `TOKENFUSE_CLUSTER_ID`    — this node's id (enables cluster mode)
/// * `TOKENFUSE_CLUSTER_ADDR`  — this node's raft HTTP addr (default 127.0.0.1:5000+id)
/// * `TOKENFUSE_CLUSTER_PEERS` — `1=http://host:port,2=http://…` (all members incl. self)
/// * `TOKENFUSE_CLUSTER_BOOTSTRAP` — set on exactly one node to initialize
#[cfg(feature = "cluster")]
async fn cluster_ledger() -> Option<Arc<dyn tokenfuse_gateway::ledger_backend::LedgerBackend>> {
    use std::collections::BTreeMap;
    let id: u64 = std::env::var("TOKENFUSE_CLUSTER_ID").ok()?.parse().ok()?;
    let addr = std::env::var("TOKENFUSE_CLUSTER_ADDR")
        .unwrap_or_else(|_| format!("127.0.0.1:{}", 5000 + id));
    let peers_spec = std::env::var("TOKENFUSE_CLUSTER_PEERS").unwrap_or_default();
    let mut peers = BTreeMap::new();
    for pair in peers_spec.split(',').filter(|s| !s.is_empty()) {
        if let Some((pid, url)) = pair.split_once('=') {
            if let Ok(pid) = pid.trim().parse::<u64>() {
                peers.insert(pid, url.trim().to_string());
            }
        }
    }
    if peers.is_empty() {
        peers.insert(id, format!("http://{addr}"));
    }
    let bootstrap = std::env::var("TOKENFUSE_CLUSTER_BOOTSTRAP").is_ok();
    let data_dir = std::env::var("TOKENFUSE_CLUSTER_DATA_DIR").ok();
    let token = std::env::var("TOKENFUSE_CLUSTER_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    let sock = match addr.parse() {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(%addr, "bad TOKENFUSE_CLUSTER_ADDR: {e}");
            return None;
        }
    };
    match tokenfuse_gateway::raft_ledger::RaftLedger::start(
        id,
        sock,
        Arc::new(peers),
        bootstrap,
        data_dir,
        token,
    )
    .await
    {
        Ok(rl) => Some(rl),
        Err(e) => {
            // Cluster mode was explicitly requested (TOKENFUSE_CLUSTER_ID set).
            // Fail fast rather than silently degrade to a non-HA local ledger —
            // silently losing durability/HA is worse than a clear startup error.
            tracing::error!("failed to start cluster ledger: {e}");
            eprintln!("fatal: TOKENFUSE_CLUSTER_* set but the cluster ledger failed to start: {e}");
            std::process::exit(1);
        }
    }
}

/// Graceful-shutdown future for `tokenfuse_inbound::serve`.
///
/// SIGINT (ctrl_c) and, on Unix, SIGTERM both trigger it - `docker stop` and
/// every orchestrator's normal "stop this container" send SIGTERM, not
/// SIGINT, so a gateway that only listened for the latter never ran its
/// graceful path on the way it is actually stopped in production (plan item
/// A9). Graceful shutdown drops the server future's captured state,
/// including the event sink, so `ParquetSink::drop`'s own flush still runs on
/// either signal - this is what makes SIGTERM's tail land on disk, not new
/// flush logic of its own.
///
/// `#[cfg(not(unix))]` keeps non-Unix builds (Windows) compiling: there is no
/// `SIGTERM` there, so that branch is a future that never resolves and ctrl_c
/// alone drives shutdown, exactly as before this change.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("shutdown signal received");
}

/// Invariant 159: the startup lines about what a process's key bindings do
/// not hold, in the loud form a wide bind's warning takes, the same in both
/// processes.
fn print_identity_warnings(
    map: &tokenfuse_gateway::identitymap::IdentityMap,
    strict: tokenfuse_gateway::identitymap::StrictMode,
) {
    for line in map.startup_warnings(strict) {
        eprintln!("tokenfuse: WARNING {line}");
        tracing::warn!("{line}");
    }
}
