Feature: A refusal for a call that names no agent is on the bus

  A call with no x-fuse-agent-id and no proven chain was refused 403
  taint_blocked and the bus held nothing: the refusal was handed an empty
  subject and the exporter skipped it. The mirror of the fault invariant 152
  closed for taint_raised.

  @claude 2026-12-05, the change as the session supervising this work asked
  for it: a refusal for a call that names no agent goes on the bus as a refusal
  for a named call does, under the subject the gateway already reserves for a
  call that names none.

  @claude 2026-12-05, the reading for each other event type: the shadow
  findings beside each refusal and dependency_failed are written the same way;
  price_fallback still waits for a named call; call_retained and
  retained_closed still take the agent the retained record carries.

  # @test:a_refused_tool_call_that_names_no_agent_is_on_the_bus
  # @test:a_claimed_chain_does_not_file_the_record
  Scenario: A tool call the taint refuses, for a call that names no agent, is on the bus
    Given a run that read router_logs and a policy that denies a write after logs
    When a call naming no agent gets an answer asking for write_file
    Then the call is refused with 403
    And one taint_block names the run under agent://unidentified.invalid/caller

  # @test:a_shadow_verdict_that_names_no_agent_is_on_the_bus
  Scenario: A shadow verdict for a call that names no agent is on the bus
    Given the same run with the firewall in shadow
    When a call naming no agent gets an answer asking for write_file
    Then the answer is forwarded
    And one taint_shadow names the run under the reserved subject

  # @test:a_secret_refused_for_a_call_that_names_no_agent_is_on_the_bus
  # @test:a_secret_let_through_for_a_call_that_names_no_agent_is_on_the_bus
  Scenario: A secret refused or let through, for a call that names no agent, is on the bus
    Given a prompt carrying an AWS access key
    When a call naming no agent sends it with the secret scan blocking, then in shadow
    Then one dlp_block, then one dlp_shadow, is filed under the reserved subject
    And neither carries the secret

  # @test:a_budget_refusal_that_names_no_agent_is_on_the_bus
  # @test:a_budget_would_block_that_names_no_agent_is_on_the_bus
  Scenario: A budget refusal or would-block, for a call that names no agent, is on the bus
    Given a run whose budget is smaller than the call's estimate
    When a call naming no agent is sent in enforce, then in shadow
    Then one breaker_tripped, then one breaker_shadow, is filed under the reserved subject

  # @test:a_provider_failure_for_a_call_that_names_no_agent_is_on_the_bus
  Scenario: A provider failure for a call that names no agent is on the bus
    Given a provider that cannot be reached
    When a call naming no agent is sent
    Then it is answered 502
    And one dependency_failed naming the provider is filed under the reserved subject

  # @test:an_over_cap_chain_that_names_no_agent_is_on_the_bus
  Scenario: A chain longer than the record holds, sent by a call that names no agent, is on the bus
    Given a declared chain of forty entries
    When a call naming no agent sends it
    Then it is refused with 400
    And one identity_mismatch carrying the count is filed under the reserved subject

  # @test:a_tool_check_refusal_that_names_no_agent_is_on_the_bus
  Scenario: A tool check the taint refuses, asked without an agent, is on the bus
    Given a run that read router_logs
    When an executor naming no agent asks whether write_file may run
    Then the answer is deny
    And one taint_block is filed under the reserved subject

  # @test:a_call_that_names_its_agent_is_filed_under_it_and_never_the_reserved_subject
  Scenario: A call that names its agent keeps its own subject
    Given the run that read router_logs
    When a call naming its agent gets an answer asking for write_file
    Then the taint_block is filed under that agent and never the reserved subject

  # @test:a_fallback_price_for_a_call_that_names_no_agent_is_left_for_a_named_call
  Scenario: A fallback price is not a refusal, and waits for a named call
    Given a model the price book does not know
    When a call naming no agent uses it, then a call naming an agent
    Then no price_fallback is written for the first call
    And one price_fallback is written for the second, under its agent

  # @test:a_binding_mismatch_for_a_call_that_names_no_agent_is_on_the_bus
  Scenario: A key the identity map does not bind, used by a call that names no agent, is on the bus
    Given strict identity in enforce and a client key no unit binds
    When a call presenting that key names no agent
    Then it is refused with 403
    And one identity_mismatch naming the key is filed under the reserved subject

  # @test:the_reserved_subject_is_capped_per_minute_and_a_named_agent_is_not
  # @test:the_reserved_subject_carries_at_most_sixty_events_a_minute
  Scenario: The reserved subject carries at most sixty events a minute
    Given many calls that name no agent, each refused
    When they arrive within one minute
    Then at most sixty refusals are written under the reserved subject and the rest are counted
    And a named agent's refusal in the same minute is still written

  # @test:a_label_an_anonymous_run_gains_is_on_the_bus_past_the_ceiling
  # @test:an_event_with_its_own_limit_is_not_held_by_the_subject_ceiling
  Scenario: A label an anonymous run gains is on the bus however full the anonymous minute is
    Given sixty refusals for calls that name no agent in this minute
    When a call that names no agent brings a label onto its run
    Then one taint_raised names that label

  # @test:a_refused_key_is_on_the_bus_past_the_anonymous_ceiling
  Scenario: A refused client key keeps its own budget past the anonymous ceiling
    Given sixty refusals for calls that name no agent in this minute
    When a call presents a client key the gateway does not know
    Then one identity_mismatch with reason unknown_key is on the bus
