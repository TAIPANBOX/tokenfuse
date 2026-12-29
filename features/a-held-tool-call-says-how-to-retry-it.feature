Feature: A held tool call says how to retry it

  A person approves a held tool call, and wardryx can apply that approval to the
  agent's own repeat of the call. The agent has to be told so in words it can
  act on, and must not be told so when the policy plane cannot do it.

  @decided 2026-12-29: after a person approves a held call the agent only has to
  repeat it, with no token carried to it. The broker says that only for a tool
  call that wardryx answered with approval_delivery "retry"; the model path's
  hold answer stays as it was.

  # @test:a_held_call_wardryx_opens_on_a_repeat_says_to_retry_the_same_call
  Scenario: The agent is told to repeat the same call
    Given wardryx holds a tool call and says a repeat opens it
    When the broker answers the agent
    Then the code and the start of the message are what they were
    And the answer says to repeat the same call with the same arguments
    And it names the approval, the kind, and how long to wait in seconds
    And it says a changed call is held again as a new one

  # @test:a_hold_wardryx_will_not_open_on_a_repeat_is_answered_as_before
  Scenario: An older or unsure policy plane gets the old answer
    Given wardryx holds a tool call with no approval_delivery, or with a value other than "retry"
    When the broker answers the agent
    Then the answer is exactly the one it gave before

  # @test:a_retry_promise_with_no_approval_to_grant_is_not_passed_on
  Scenario: A hold with nothing to approve promises nothing
    Given wardryx says a repeat opens the call and names no approval
    When the broker answers the agent
    Then the answer does not ask the agent to retry

  # @test:no_approval_token_reaches_the_agent_and_a_presented_one_is_left_off_the_retry
  Scenario: No approval token reaches the agent
    Given the agent presented an approval token and wardryx holds the call again
    When the broker answers the agent
    Then the answer contains no token
    And it says to send the retry without x-fuse-approval-token

  # @test:a_held_model_call_promises_no_retry_of_a_call
  # @test:approval_delivery_is_read_for_a_held_tool_call_and_never_for_a_model_call
  Scenario: The model path promises no retry of a call
    Given wardryx holds a model call and says a repeat opens it
    When the gateway answers the caller
    Then the answer is the model path's hold answer as it was
