Feature: A settled call is a GenAI span a collector of either age can read

  The gateway sends one OTLP span per call. The OpenTelemetry GenAI names have
  moved since it was first written, and one of them now means something else.

  @decided 2026-12-29: what an earlier release wrote stays as it was unless the
  operator asks for the current names, and the current names are added beside
  it. Invariant 181.

  # @test:the_transition_span_keeps_every_old_attribute_and_adds_the_agent
  Scenario: By default nothing an earlier release wrote changes
    Given a priced call that read and wrote the provider's cache
    When its span is built with no word chosen
    Then the span name and every old attribute are as they were
    And the agent, the provider and both cache counts stand beside them

  # @test:the_latest_span_counts_cache_inside_the_input
  Scenario: The current names count the cache inside the input
    Given the same call
    When its span is built under latest
    Then it is named chat and the model, and the old provider name is gone
    And the input tokens hold the cache, with the uncached part beside them

  # @test:a_row_refused_for_identity_names_the_key_and_never_the_agent
  Scenario: A refused identity is named by its credential
    Given a call refused because its key may not speak as the agent it named
    Then its span names the key and the reason and never that agent

  # @test:the_span_carries_no_text_of_the_callers_it_did_not_carry_before
  Scenario: Free text a caller sends does not reach the collector
    Given a call whose headers hold text that is no agent id
    Then none of that text is on its span

  # @test:the_provider_name_uses_the_current_values
  Scenario: The provider is named in the current words
    Given calls to Mistral and to Azure
    Then the current attribute spells them as the registry does today

  # @test:a_blocked_row_names_its_reason_as_the_error_type
  Scenario: A blocked call is an error with its reason
    Given a row the Breaker blocked
    Then its span carries the reason as the error type

  # @test:only_the_word_latest_changes_the_span_names
  Scenario: A mistyped word takes nothing away
    Given the variable set to a word nobody wrote
    Then the span is written as by default

  # @test:the_binary_writes_the_names_the_variable_chose
  Scenario: The running gateway writes what the variable chose
    Given a gateway pointed at a collector
    When a call goes through it under latest and another with nothing set
    Then each span arrives in the names chosen for it
