Feature: Every label a run gains is one taint_raised on the bus

  Found by a live home-lab run on 2026-12-05: a router agent read router_logs,
  the gateway labelled the run from the tool's source and refused its later
  write with 403 taint_blocked, and the bus held no taint_raised for the label.
  Anything that reads the bus saw a refusal with no beginning.

  @claude 2026-12-05, the shape asked for: every path that adds a label writes
  the event the same way, through one shared function, and a label the run
  already carries is not written again. Invariant 152.

  # @test:the_lab_run_a_tool_read_then_a_refused_write_has_its_label_on_the_bus
  Scenario: The lab's run: a tool read, then a refused write, and the label is on the bus
    Given a policy that labels router_logs as logs and denies a write after logs
    When the model asks for router_logs, and on the next turn for write_file
    Then the write is refused with taint_blocked
    And exactly one taint_raised names the run, the agent, the label logs and the tool router_logs

  # @test:a_buffered_anthropic_tool_call_raises_its_label_before_the_answer_leaves
  # @test:a_buffered_openai_tool_call_raises_its_label_before_the_answer_leaves
  Scenario: A tool the model asks for in a buffered answer raises its label before the answer leaves
    Given a clean run
    When the model's buffered answer asks for web_search, on either wire
    Then one taint_raised names web and web_search at stage model_tool_call before the body is read

  # @test:a_streamed_anthropic_tool_call_raises_its_label_before_the_call_leaves
  # @test:a_streamed_openai_tool_call_raises_its_label_before_the_call_leaves
  Scenario: A tool the model asks for in a streamed answer raises its label before the call reaches the agent
    Given a clean run
    When the model streams a web_search call, on either wire
    Then the taint_raised is on the bus by the time the call's bytes reach the agent

  # @test:a_shadow_week_raises_the_label_as_enforce_does
  Scenario: Shadow raises the label as enforce does
    Given the firewall in shadow
    When the model asks for web_search
    Then one taint_raised names web

  # @test:the_next_turn_that_carries_the_tool_in_its_history_raises_nothing_again
  Scenario: A label the run already carries is not written again
    Given a run that gained web when the model asked for web_search
    When the model asks for web_search again and later turns carry the call in their history
    Then the bus still holds exactly one taint_raised for web

  # @test:a_carried_label_beside_a_new_one_is_not_written_again
  Scenario: A carried label is not written again beside a new one
    Given a run that declared web
    When the next request declares web again and its history carries read_email
    Then the only new taint_raised names email, from read_email

  # @test:a_tool_call_on_a_run_already_carrying_a_label_names_only_what_is_new
  Scenario: The event names only what is new
    Given a run that declared web in x-fuse-taint
    When the model asks for read_file
    Then the second taint_raised adds file alone and carries file and web

  # @test:a_tool_in_the_requests_history_raises_its_label_once
  # @test:a_label_the_caller_declares_raises_it_once
  # @test:a_label_inherited_from_the_parent_run_raises_it_once_on_the_child
  Scenario: The request's own paths raise each label once
    Given a tool in the history, a label in x-fuse-taint, or a label on the parent run
    When the same request is sent twice
    Then one taint_raised names the label, at stage request_history, request_header or parent_run

  # @test:a_bus_that_cannot_be_written_is_counted_and_the_call_still_answers
  Scenario: A bus that cannot be written is counted and the call still answers
    Given an exporter whose every write fails
    When the model asks for web_search
    Then the call is answered and the failed write is counted, as for every event type
