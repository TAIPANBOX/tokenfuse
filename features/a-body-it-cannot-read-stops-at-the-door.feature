Feature: A body it cannot read stops at the door

  A budget, a scanner, the firewall and the policy plane judge what a call says. A body
  that the gateway cannot read says nothing to them, so where one of them can stop a call
  such a body goes no further. Invariant 198.

  # @test:it_is_refused_where_what_a_call_says_can_stop_it
  Scenario: Something that judges the call can stop it
    Given a gateway that enforces a budget, masks, or enforces its firewall or its policy
    When a prompt comes with half of an emoji, a number out of range or too deep a nesting
    Then the caller gets 400 that says what is wrong with the body and where
    And the provider gets nothing, and nothing is reserved or charged

  # @test:it_goes_on_as_it_came_where_nothing_stops_a_call_and_the_answer_says_so
  # @test:malformed_json_body_is_never_rewritten_and_stays_kept
  Scenario: Nothing can stop the call
    Given a gateway that only watches
    When such a prompt comes
    Then the provider gets it as it came
    And the answer says that it was not read

  # @test:it_goes_on_as_it_came_in_a_call_that_names_no_run
  Scenario: The call names no run
    Given a gateway that takes calls with no run id
    When such a prompt comes with no run id
    Then the provider gets it as it came

  # @test:it_is_never_answered_from_the_cache
  Scenario: The cache is on
    Given a gateway that answers from its cache and stops nothing
    When two such prompts come that ask different things
    Then the provider answers both
