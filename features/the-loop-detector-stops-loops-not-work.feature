Feature: The loop detector stops a loop and leaves working agents alone

  Measured 2026-12-15 on a home-lab run: agents repairing a cluster through the
  gateway were stopped with 402 loop_detected while they were making progress.
  Some were stopped at their fourth small prompt, because every conversation
  multiplies its size in its first steps. Others were stopped for reading the
  same kubectl get again after each change, although the answer was new each time.

  @claude 2026-12-15, the shape: a repeat is a loop when it brings nothing new,
  and growth counts only from a context that is already large. Invariant 165.

  # @test:an_agent_that_checks_its_work_three_times_is_not_a_loop
  Scenario: An agent that checks its work is not a loop
    Given an agent made the same tool call three times within ten calls
    And each time the tool returned something new
    When its next model call arrives
    Then the call is answered

  # @test:the_same_answer_three_times_is_still_a_loop
  Scenario: The same call with the same answer is a loop
    Given an agent made the same tool call three times within ten calls
    And each time the tool returned the same thing
    When its next model call arrives
    Then it is refused with 402 loop_detected, naming the repeated call

  # @test:polling_that_always_returns_something_new_is_stopped_at_the_fifth_call
  Scenario: Polling without end is stopped whatever it returns
    Given an agent made the same tool call five times within ten calls
    And each time the tool returned something new
    When its next model call arrives
    Then it is refused with 402 loop_detected
    And with four such calls it was still answered

  # @test:the_first_steps_of_a_small_conversation_are_not_a_runaway
  Scenario: A small conversation may multiply its size
    Given a run whose prompt grows by half or more at each of its first steps
    And it is still below eight thousand tokens
    When its fourth model call arrives
    Then the call is answered

  # @test:a_large_context_that_keeps_growing_is_still_a_runaway
  Scenario: A large context that keeps multiplying is a runaway
    Given a run whose prompt is above eight thousand tokens
    And it grows by half or more at three steps in a row
    When the third of those calls arrives
    Then it is refused with 402 loop_detected, naming the growth
