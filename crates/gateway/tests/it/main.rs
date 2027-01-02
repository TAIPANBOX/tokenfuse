//! The one integration-test binary of this crate (CLAUDE.md invariant 78).
//!
//! Every file under `tests/` used to be its own binary, each linking the whole
//! dependency graph with its own copy of the debug info, so one `cargo test`
//! after a change relinked all of them. They are modules of this binary now
//! and share one link. Run one of them with `cargo test --test it <module>::`.
//!
//! Sharing one process is the price, and it was audited when the files were
//! merged: no module changes the environment or the working directory, no two
//! modules bind the same fixed port or write the same scratch path, and none
//! installs a process-wide `tracing` subscriber (`shadow_tool_pruning` did, and
//! now scopes its capture to its own requests). A module that needs any of
//! those has to serialise on something in this binary or stay a binary of its
//! own, named in `scripts/one-test-binary-per-crate.sh`'s allow-list.

mod common;

mod a_body_it_cannot_read;
mod a_call_is_priced_in_its_mode;
mod a_key_speaks_for_one_agent_startup;
mod admin_gate;
mod agent_token_is_the_door_credential;
mod agent_tokens_startup;
mod bedrock_per_agent_principal;
mod bedrock_rows_name_aws_and_their_reasoning;
mod beside_the_body;
mod broker_needs_its_own_key;
mod broker_tools_list;
mod brokered_calls;
mod cache_default_startup;
mod cache_floor_report;
mod check_tool_call_answers_its_callers_runs;
mod cli_exit_codes;
mod closure_reaches_the_cloud;
mod codex_money_review;
mod dated_prices;
mod declared_tool_pins;
mod declared_tools_are_read;
mod delegated_parent_by_chain;
mod delegation_beside_agent_token;
mod delegation_htu_matches_wire;
mod dlp_shadow_on_the_bus;
mod doors_before_the_body;
mod event_checkpoints;
mod files_are_read;
mod firewall_mode_startup;
mod focus_1_5_is_the_ratified_shape;
mod focus_carries_cache_and_reasoning;
mod focus_names_price_basis_and_pii;
mod governed_profile;
mod governed_profile_scope;
mod image_user_group;
mod key_limits;
mod keys_endpoint;
mod limits_and_fallback_on_the_bus;
mod long_prompt_is_priced_at_its_long_rate;
mod loop_detector_stops_loops_not_work;
mod manifest;
mod masking_works_on_values;
mod mcp_agent_token;
mod mcp_broker;
mod mcp_client_redirect;
mod mcp_door;
mod mcp_scan_body_cap;
mod mcp_scan_exit_code;
mod mcp_scan_exposure;
mod mcp_scan_live;
mod mcp_scan_report;
mod mcp_xaa;
mod memory_and_unclassified;
mod no_usage_stream_settles_on_the_estimate;
mod pii_found_is_recorded;
mod refused_raise_on_the_wire;

mod open_bind_without_client_keys;
mod openai_wire_tool_output_is_tainted;
mod openrouter_openai_ids_are_priced;
mod otlp_span_names;
mod outcome_fixture;
mod packs_at_the_doors;
mod policy_hook_fails_closed_by_default;
mod policy_plane;
mod policy_plane_away;
mod price_book_startup;
mod production_prices_name_their_instant;
mod protected_resource_metadata;
mod reasoning_tokens_are_output;
mod refusals_without_an_agent_on_the_bus;
mod refused_key_on_the_bus;
mod require_run_id;
mod retained_closure;
mod retained_journal_unreadable;
mod retained_on_the_bus;
mod retained_survives_restart;
mod retired_models;
mod router;
mod run_belongs_to_its_principal;
mod run_budget_ceiling_startup;
mod run_cost;
mod run_owners_survive_restart;
mod security_switches_startup;
mod seed_before_admit;
mod send_failure_retention;
mod shadow_tool_pruning;
mod silent_peers;
mod skill_scan;
mod streamed_tool_calls_are_judged;
mod taint_raised_for_every_label;

mod delegation_origins;
mod observed_act;
mod spend_reports_survive_a_stop;
mod static_key_allow_list;
mod static_key_allow_list_startup;
mod stub_wire_mismatch;
mod the_bedrock_converse_door;
mod the_estimate_never_goes_negative;
mod the_gateway_holds_the_provider_key;
mod the_price_file_answers_the_cost_file;
mod tool_result_tokens_are_an_estimate;
mod unmapped_tool_after_untrusted;
mod unnamed_call_names_a_server;
mod upstream_tls_is_hybrid_pq;
mod usage_that_stops_short;
mod version_and_help;
mod wardryx;
mod what_is_sent_is_what_was_judged;
mod wire_door;
mod xaa_startup;
