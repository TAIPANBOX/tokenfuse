Feature: The Bedrock Converse door, a third front on one gateway

  An agent that talks to Amazon Bedrock through the AWS SDK (`Converse` and
  `ConverseStream`, the Nova models among them) points its endpoint at the
  gateway and keeps its own request and answer format. Everything the gateway
  does for the other two doors it does here: it meters the call, stops it at
  the budget, keeps secrets out of the model, judges the tool calls, stops a
  loop. The door is on only when the operator declares `TOKENFUSE_WIRE=converse`
  (docs/29-the-bedrock-converse-door.md).

  # @test:a_boto3_shaped_converse_call_is_reserved_forwarded_and_settled_on_its_usage
  Scenario: A Nova agent keeps its own format and is metered
    Given a gateway declared for the Converse wire and a run with a budget
    When a client sends a Converse request for a Nova model with its gateway key as the bearer
    Then the call is reserved, forwarded to that model's Converse path with the gateway's Bedrock key, and settled on the usage Bedrock reported, and the caller gets Bedrock's own answer

  # @test:a_run_that_cannot_afford_the_call_is_stopped_before_bedrock
  Scenario: A run that is out of budget is stopped before Bedrock is called
    Given a run whose budget cannot cover the call
    When the agent sends the request
    Then it is refused as a typed error the SDK can read and nothing reaches Bedrock

  # @test:an_arn_a_profile_arn_and_the_bare_id_are_one_model_to_price_and_policy
  Scenario: The spelling of a model id changes nothing
    Given a model the policy refuses
    When it is asked for by its id, by its foundation-model ARN and by an inference-profile ARN, each percent-encoded as boto3 encodes it
    Then all three are refused by the same rule, and for an allowed model all three are priced by the same row and called by the same path

  # @test:an_id_that_names_no_model_is_refused_and_never_called
  Scenario: An id the gateway cannot name is not called
    Given an application inference profile ARN, a prompt ARN and a provisioned model ARN
    When each is used as the model id
    Then each is refused with a validation error and nothing is reserved or forwarded

  # @test:a_model_id_cannot_be_spelled_past_the_price_and_the_policy
  Scenario: A hostile model id cannot reach another route
    Given model ids with an encoded slash, a double encoding, a traversal or an ARN of another region
    When each is sent to the door
    Then none is priced or called as something other than what it names, and none reaches another operation

  # @test:a_call_with_no_max_tokens_is_forwarded_with_the_gateways_and_reserved_for_it
  Scenario: A call that names no output limit is given one
    Given a Converse request with no maxTokens
    When the gateway forwards it
    Then the forwarded body carries the gateway's default maxTokens, the reservation covers that many output tokens, and a caller's own maxTokens is never changed

  # @test:a_secret_in_any_text_member_is_found_whatever_its_json_spelling
  Scenario: A secret in the request is found wherever it sits
    Given DLP in block mode
    When a secret sits in a message, a tool input, a tool result, a document name, the bytes of a text document, a system block, a tool description, requestMetadata or additionalModelRequestFields, written plainly or with escapes
    Then the call is refused in every case and nothing reaches Bedrock

  # @test:a_secret_in_a_call_is_blocked_before_bedrock_and_the_event_names_no_secret
  Scenario: The record of a blocked secret never holds the secret
    Given DLP in block mode
    When a request carries a secret
    Then it is blocked before Bedrock and the event on the bus names the kind and never the value

  # @test:a_masked_secret_is_replaced_in_the_body_and_never_in_what_cannot_be_masked
  Scenario: A secret that can be masked is masked, and one that cannot is a block
    Given DLP in mask mode
    When a secret sits in the body, and when it sits in the decoded bytes of a text document
    Then the first is replaced before Bedrock sees it, and the second is refused because there is nowhere to mask it

  # @test:a_member_the_rules_cannot_read_is_refused_while_a_rule_is_on
  Scenario: Content that cannot be inspected is not forwarded
    Given the firewall or DLP on
    When a request carries a PDF document, a video, an audio block or any s3Location
    Then it is refused with a validation error naming the member, and with every content rule off only the s3Location is still refused

  # @test:a_member_the_table_does_not_name_is_refused
  Scenario: An unknown member is refused, not passed
    When a request carries a top-level member or a content block the door does not know
    Then it is refused with a validation error and never forwarded

  # @test:a_price_changing_tier_is_refused
  Scenario: A dearer service tier is not served at the list price
    When a request asks for the priority tier or latency-optimised inference
    Then it is refused before anything is reserved

  # @test:a_web_result_in_the_history_taints_the_run_and_an_exec_call_is_refused
  # @test:a_tool_the_run_may_not_use_while_tainted_is_refused_and_a_benign_one_passes
  Scenario: A tool the run may not use is refused
    Given a run that has read a web result and the firewall in enforce mode
    When the answer asks for a write or exec tool, and when it asks for a harmless one
    Then the forbidden call is refused and the harmless call passes

  # @test:the_same_tool_call_over_and_over_is_stopped
  Scenario: A looping agent is stopped
    Given an agent that asks for the same tool call with the same result again and again
    When it reaches the loop limit
    Then the next call is refused

  # @test:a_killed_run_is_stopped_before_bedrock
  Scenario: A killed run is stopped
    Given a run that an operator killed
    When the agent sends another request
    Then it is refused before Bedrock is called

  # @test:a_streamed_answer_is_relayed_frame_for_frame_and_settled_on_its_metadata
  # @test:usage_is_the_largest_metadata_in_the_stream
  Scenario: A stream is relayed untouched and settled on its last event
    Given a ConverseStream answer whose usage arrives in metadata after messageStop
    When it is relayed at any chunking
    Then the caller receives the provider's bytes unchanged and the run settles on the largest usage the metadata reported

  # @test:a_frame_that_fails_its_crc_ends_the_stream_and_is_never_forwarded
  Scenario: A corrupt frame ends the stream
    Given a stream with one frame whose checksum is wrong
    When it is relayed
    Then every frame before it is delivered, that frame and all after it are not, and the call is settled and recorded as a failed provider stream

  # @test:a_streamed_tool_call_denied_by_taint_becomes_an_exception_frame
  Scenario: A denied tool call in a stream never reaches the agent
    Given a tainted run and a rule that denies write after untrusted input
    When the model streams text and then a toolUse for a write tool
    Then the text is delivered, the tool call is held from its first event and replaced by one validationException frame with valid checksums that names the price, and the call is still charged

  # @test:a_streamed_tool_call_the_policy_allows_is_released_whole
  Scenario: An allowed tool call in a stream is released whole
    Given a tainted run and a tool the policy allows
    When the model streams a toolUse for it
    Then the call reaches the agent byte for byte

  # @test:a_caller_that_leaves_after_message_stop_is_charged_the_estimate
  # @test:a_stream_cut_mid_way_still_settles_and_releases
  Scenario: Leaving a stream early is not free
    Given a stream the caller abandons after messageStop and before metadata, or that Bedrock cuts
    Then the reservation is settled at the estimate and never at zero, and nothing stays reserved

  # @test:a_sigv4_signed_call_is_refused_and_nothing_it_sent_is_forwarded
  Scenario: A caller that signs with SigV4 is told what to do
    When a call arrives signed with AWS4-HMAC-SHA256
    Then it is refused with an access-denied error naming AWS_BEARER_TOKEN_BEDROCK, nothing is forwarded, and the bus records the reason and never the header

  # @test:the_door_wants_a_gateway_credential_and_never_a_provider_one
  Scenario: An unsigned caller needs a gateway credential, not a Bedrock one
    When a call carries no credential, a wrong key, or a real Bedrock key in place of a gateway key
    Then it is refused and the Bedrock key is never accepted as the caller's credential

  # @test:a_dpop_bound_agent_token_works_on_this_door_and_a_missing_or_wrong_proof_is_refused
  Scenario: An agent's own DPoP-bound token is the credential on this door
    Given an agent token bound to a DPoP key
    When the call carries the token and a proof naming the token and this door's path
    Then it is admitted, and a call with no proof, a proof for another path, a proof that does not name the token or a replayed proof is refused before anything is reserved

  # @test:a_run_belongs_to_the_principal_that_opened_it
  Scenario: A run belongs to the caller that opened it
    Given a run opened by one gateway key
    When another key sends a call for the same run id
    Then it is refused

  # @test:the_run_id_may_ride_in_the_endpoint_path
  # @test:a_run_id_in_the_path_and_a_different_one_in_the_header_are_refused
  Scenario: The run id can come from the endpoint URL
    Given an endpoint URL ending in /run/r-123
    Then the call belongs to run r-123, and a different x-fuse-run-id header beside it is refused

  # @test:every_refusal_on_the_converse_door_names_an_error_type_boto3_models
  # @test:bedrocks_own_errors_are_relayed_with_their_type_and_cost_nothing
  Scenario: A refusal is a typed error to the SDK
    Given each refusal the pipeline can produce on this door, and each error Bedrock itself answers
    Then each carries x-amzn-errortype with a modelled name and a top-level message, Bedrock's own errors are relayed as they came, and a refused call costs nothing

  # @test:invoke_model_and_every_other_runtime_operation_are_refused_by_name
  Scenario: Operations outside the door are refused loudly
    When a client calls InvokeModel, InvokeModelWithResponseStream, CountTokens, ApplyGuardrail or StartAsyncInvoke
    Then each is refused with an error naming the operation and nothing is forwarded

  # @test:a_gateway_serving_another_wire_answers_the_converse_door_with_the_mismatch
  Scenario: A caller at the wrong door is refused before anything is reserved
    Given a gateway declared for another wire
    When a caller sends a Converse request
    Then it is refused with the wire mismatch naming TOKENFUSE_WIRE

  # @test:nothing_that_identifies_the_gateways_provider_key_reaches_the_caller
  # @test:the_provider_key_never_travels_over_plain_http_to_a_host_that_is_not_loopback
  Scenario: The gateway's Bedrock key stays with the gateway
    Given a gateway holding a Bedrock key
    When calls succeed, fail and stream, and when the upstream is plain http on a host that is not loopback
    Then no answer, header or event carries the key, and the key is never sent over plain http

  # @test:a_cached_answer_is_never_served_on_this_wire
  Scenario: The semantic cache is skipped on this wire
    Given the semantic cache switched on
    When the same Converse request is sent twice
    Then both calls reach Bedrock and are metered, and no cached answer is served

  # @test:the_binary_refuses_to_start_on_a_converse_config_it_cannot_serve_safely
  # @test:the_binary_starts_on_a_converse_config_that_names_everything
  Scenario: An unsafe Converse configuration does not start
    Given TOKENFUSE_WIRE=converse with no upstream, no key file, an upstream that is not an origin or not https, or an unreadable default maxTokens
    Then the gateway exits with status 2 before it listens, and a configuration that names everything starts

  # @test:the_operator_guardrail_is_written_into_every_converse_and_stream_call
  # @test:the_guardrail_settings_refuse_to_start_on_anything_but_an_id_and_a_numeric_version
  Scenario: The operator's guardrail is on every call
    Given a guardrail set by id and published version
    When agents call Converse and ConverseStream
    Then each forwarded request names that guardrail with its trace on, and a setting that is not an id and a number does not start

  # @test:a_callers_own_guardrail_pair_must_match_the_operators
  # @test:guard_content_is_refused_with_a_guardrail_on_unless_the_operator_allows_it
  Scenario: A caller cannot change or narrow the guardrail
    Given the operator's guardrail
    When a caller names another pair, or wraps part of its request in guardContent without the operator's leave
    Then the call is refused and nothing reaches Bedrock

  # @test:the_guardrail_is_reserved_before_the_call_and_refused_when_it_does_not_fit
  # @test:the_reservation_counts_what_the_guardrail_reads_and_the_output_ceiling_in_characters
  Scenario: The guardrail is paid for in advance
    Given a budget the tokens fit and the guardrail does not
    When the agent calls
    Then it is stopped before Bedrock, because the guardrail's text units are reserved too

  # @test:an_answered_call_settles_tokens_and_guardrail_units_from_the_trace
  # @test:a_blocked_input_costs_only_the_guardrail_and_has_its_own_row
  # @test:a_bedrock_refusal_charges_no_guardrail
  Scenario: The guardrail has its own cost row
    Given a call the guardrail judged
    When the answer comes back, or the input is stopped and no token is billed
    Then the units the trace reports are charged in the same budget as a row of their own

  # @test:an_answer_of_tool_use_alone_settles_at_the_units_the_trace_names
  # @test:an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated
  Scenario: An answer the guardrail had no reason to read is charged for what it read
    Given an answer of tool calls alone, whose trace names the units of the request and none of the answer
    When the call settles
    Then those units are the whole guardrail charge, and an answer with anything else beside the tool calls stays an estimate

  # @test:a_missing_or_unreadable_trace_settles_the_guardrail_at_its_reservation
  # @test:a_stream_the_caller_never_finishes_reading_charges_the_guardrail_reservation
  Scenario: A report that cannot be read is never free
    Given an answer with no trace, a damaged one, or a stream that ends early
    When the call settles
    Then the reservation is charged and the row says it is estimated

  # @test:the_trace_reaches_only_a_caller_who_asked_for_it
  # @test:a_caller_who_asks_for_the_trace_is_not_given_it_unless_the_operator_allows
  # @test:raw_fields_of_the_models_answer_are_refused_with_a_guardrail_on
  # @test:an_answer_whose_trace_cannot_be_removed_is_not_relayed
  Scenario: The trace stays with the gateway
    Given a trace that carries matched values and model output
    When the operator has not allowed callers the trace, or the caller did not ask
    Then it is removed from the answer, and an answer it cannot be removed from is not relayed

  # @test:each_run_has_its_own_session_named_for_the_run_and_its_source_identity
  # @test:a_run_session_is_never_served_to_another_agent
  Scenario: A session of the run's own, when the operator asks for one
    Given TOKENFUSE_CONVERSE_SESSION_IDENTITY=run
    When two runs of an agent call the door
    Then each is signed under a session named for its run, carrying the agent as source identity

  # @test:a_name_sts_would_not_take_is_refused_and_never_cut
  # @test:a_run_session_sts_refuses_never_falls_back_to_a_shared_one
  # @test:the_session_identity_setting_refuses_what_it_cannot_honour
  Scenario: An identity that cannot be given is refused
    Given a name STS would not take, a role STS refuses, or a setting that does not fit
    When the call arrives or the gateway starts
    Then it is refused with the reason, and no other identity is used in its place

  # @test:the_gateways_request_metadata_is_all_there_is_and_the_callers_is_dropped
  # @test:a_metadata_value_bedrock_would_not_take_is_left_out_and_counted
  Scenario: The gateway writes requestMetadata itself
    Given TOKENFUSE_CONVERSE_REQUEST_METADATA=on
    When a caller sends requestMetadata of its own
    Then AWS receives only the gateway's keys, and a value that does not fit is left out and counted

  # @test:a_refused_call_leaves_nothing_on_the_unit
  Scenario: A call refused for its identity holds none of the team's budget
    Given a unit with a monthly budget
    When a call is refused because no identity can be given to it
    Then nothing of it is reserved on the unit

  # @test:an_answer_stopped_on_the_way_out_is_charged_for_its_tokens
  # @test:zero_token_usage_without_an_intervention_is_not_free
  Scenario: Only a stopped input is free of tokens
    Given an answer the guardrail stopped after the model wrote it, or one that reports no tokens with no intervention
    When the call settles
    Then the tokens are charged, and a stopped answer is told apart in the trace

  # @test:a_trace_on_any_stream_frame_is_taken_out_and_the_frame_keeps_its_type
  # @test:a_metadata_frame_that_cannot_be_read_is_not_relayed
  # @test:a_second_trace_in_a_stream_is_added_to_the_first
  # @test:a_damaged_stream_with_a_guardrail_on_ends_as_a_broken_connection
  Scenario: A stream is relayed only as far as it can be read
    Given a stream with a guardrail on
    When a frame carries a trace, repeats it, or cannot be read
    Then no trace is relayed, every trace is charged, and a damaged stream ends as a broken connection

  # @test:a_guardrail_setting_that_is_not_text_refuses_to_start
  # @test:the_guardrail_prices_say_the_day_they_were_read
  Scenario: A guardrail setting nobody can read switches nothing off
    Given a guardrail setting that is not UTF-8
    When the gateway starts
    Then it refuses to start

  # @test:a_guardrail_row_counts_no_call_in_any_rollup
  # @test:a_guardrail_row_is_settled_unless_its_figure_is_the_reservation
  Scenario: A guardrail's charge is spend and never a second call
    Given a call with its guardrail rows in the control plane and the export
    When the rollups and the export are read
    Then the call counts once and the charge is in the spend

  # @test:first_calls_of_one_run_made_together_ask_sts_once
  # @test:a_refusal_by_sts_is_held_for_a_few_seconds
  Scenario: STS is not asked more than it must be
    Given a role that STS grants or refuses
    When calls of one run arrive together, or again right after a refusal
    Then STS is asked once
