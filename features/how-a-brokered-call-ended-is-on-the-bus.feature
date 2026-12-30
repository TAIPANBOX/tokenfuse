Feature: How a brokered call ended is on the bus

  The record of a tool call is written before the call goes out. A call that then got no
  answer may have run, and somebody may have to check before it is run again. So its end is
  a record of its own, joined to the first by an id. Invariant 192.

  # @test:every_way_to_get_no_answer_is_one_unknown_outcome
  # @test:the_records_of_one_call_are_the_specs_and_share_an_id
  Scenario: The tool server gives no answer
    Given a tool call that reached its server
    When the server stays silent, breaks off, or sends something that is no answer
    Then one record says that the outcome is unknown, with the id of the call

  # @test:an_answer_a_refusal_and_a_call_that_reached_nobody_have_no_outcome
  Scenario: There is nothing to say
    Given a tool call that was answered, was refused by its server, or reached nobody
    When the broker is done with it
    Then no record of an outcome is written

  # @test:a_caller_that_disconnects_leaves_one_abandoned_outcome
  # @test:a_cancel_and_a_reset_on_one_http2_connection_are_recorded
  Scenario: The caller leaves before the answer
    Given a tool call that is with its server
    When the caller disconnects
    Then one record says that the call was abandoned and may have run

  # @test:a_cancelled_call_with_no_answer_is_abandoned_soon_after
  # @test:an_answer_that_still_comes_after_the_cancel_is_the_answer
  # @test:a_caller_that_cancels_and_leaves_is_recorded_in_that_order
  Scenario: The caller takes its call back
    Given a tool call that is with its server
    When its caller cancels it
    Then one record says so, without the caller's reason
    And an answer that comes soon after is still given to the caller
    And with no answer a second record says that the call was abandoned

  # @test:a_call_cancelled_while_it_is_judged_is_never_sent
  Scenario: The caller takes its call back before it is sent
    Given a tool call the policy plane is still judging
    When its caller cancels it
    Then the call is not sent, and the record says that it did not run

  # @test:nobody_cancels_a_call_that_is_not_theirs
  # @test:a_cancel_that_could_mean_two_calls_cancels_neither
  # @test:an_id_over_the_cap_names_nothing_and_a_tool_name_is_cut_alike_in_every_record
  Scenario: A cancellation names somebody else's call
    Given two callers that both count their calls from one
    When one of them cancels a call with the number of the other's
    Then the other's call goes on, and no record says it was cancelled

  # @test:a_tool_name_writes_no_line_of_the_log
  Scenario: A tool's name looks like a line of the log
    Given a tool name with a line break in it
    When its call is cancelled, lost, left or declined
    Then the log has it inside the broker's own line
