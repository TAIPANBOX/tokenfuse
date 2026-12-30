Feature: A held call is a question for the user of a client that can ask one

  A person has to approve some tool calls. An MCP client that can show its user a page is
  given the page, and sends the call again by itself. What it sends back is written by the
  client, so it opens nothing.

  # @test:a_held_call_is_a_question_for_a_client_that_can_ask_its_user
  # @test:the_question_has_the_shape_of_the_official_schema
  Scenario: The client can ask its user
    Given a client of MCP revision 2026-07-28 that can show its user an address
    And an operator who said where approvals are given
    When the policy plane holds its tool call and says that a repeat will open it
    Then the client is asked to show the page of that approval
    And the reason of the policy plane is not in what it shows

  # @test:a_held_call_with_one_condition_missing_is_answered_as_before
  Scenario: The client cannot ask, or a repeat would not open the call
    Given one of those conditions is missing
    When the policy plane holds the call
    Then the answer is the one it was before, to the byte

  # @test:a_user_who_declines_or_cancels_ends_the_call
  # @test:a_call_its_user_declined_is_in_the_log_with_its_agent_and_tool
  Scenario: The user says no
    Given a user who declined or cancelled
    When the client sends the call again
    Then the call is refused, and neither the policy plane nor the tool server hears of it

  # @test:a_repeat_is_judged_as_any_call_and_our_keys_go_no_further
  # @test:hostile_input_never_opens_a_call_or_shapes_an_address
  Scenario: The client says the user agreed
    Given a call that comes back with an acceptance and a state, true or forged
    When no approval was given
    Then the policy plane decides, and the call stays held
    And the client is told when to try again and is not asked a second time

  # @test:an_upstream_that_uses_our_names_is_not_relayed
  Scenario: A tool server speaks in the broker's name
    Given a tool server whose answer uses the name or the state of the broker's question
    When the broker reads that answer
    Then the client is not shown it, and is told that the call may have run
