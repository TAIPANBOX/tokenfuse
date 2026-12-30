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
    Then the call is refused, and neither the policy plane nor the tool server is asked about it

  # @test:a_decline_withdraws_the_approval_it_names_and_nothing_else_does
  # @test:a_caller_withdraws_only_what_it_was_asked_about_itself
  # @test:a_state_names_its_approval_to_the_caller_it_was_made_for_and_to_no_other
  # @test:a_key_that_does_not_speak_for_the_agent_withdraws_nothing
  Scenario: The user's no withdraws the approval
    Given a user who declined a held call, and an agent the approval was asked for
    When the client sends the call again
    Then that approval is withdrawn at the policy plane
    And a page that was closed, a forged state or another caller withdraws nothing

  # @test:a_withdrawal_that_fails_is_a_warning_and_what_never_works_is_said_once
  # @test:a_policy_plane_that_hangs_does_not_delay_the_refusal
  Scenario: The policy plane cannot withdraw it
    Given a policy plane that is slow, refuses, or does not know how to withdraw
    When a user declines
    Then the agent is refused as fast as before, and the log names the agent and the tool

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
