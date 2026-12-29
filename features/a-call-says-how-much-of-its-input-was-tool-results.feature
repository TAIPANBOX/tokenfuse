Feature: A call says how much of its input was tool results, and its price mode

  An agent's input grows with what its tools return, and the trace held one
  input figure per call: nobody could say what part of a step's cost came from
  tool output, or whether a row was priced at a fast or a resident rate.

  @decided 2026-12-29: the trace and the default export carry an estimate of
  the tool-result tokens, named an estimate, recorded only when the operator
  asks and never mixed into the billed tokens, and each row names the price
  mode it was priced in. Invariants 176 and 177.

  # @test:a_call_says_how_much_of_its_input_was_tool_results_only_when_asked
  Scenario: The estimate is recorded only when asked
    Given a gateway writing its trace to Parquet with the estimate switched on
    When a call carries an old tool result and a new one with an image beside its text
    Then its row counts both results, the new one apart, and the image adds nothing
    And the same call through a gateway nobody asked leaves the three columns blank
    And a call with no tool result reads zero

  # @test:a_tool_message_on_the_openai_wire_is_a_tool_result
  Scenario: A tool message is a tool result
    Given two tool messages after the last assistant turn
    Then both are counted as new and the billed input stays the provider's

  # @test:a_converse_tool_result_is_estimated_and_the_guardrail_row_names_no_mode
  Scenario: The Converse door reads a toolResult
    Given a Converse request with a text result and a JSON result
    Then the call's row estimates both
    And the guardrail's cost row carries neither an estimate nor a mode

  # @test:a_server_side_result_is_measured_by_its_readable_text_and_is_never_new
  Scenario: A result the provider's own tool produced is counted and is not new
    Given a request that sends back the results of server-side tools
    Then each is counted by its readable text, an encrypted payload adding nothing
    And none of them is new

  # @test:a_streamed_call_carries_the_estimate_and_the_price_mode
  Scenario: A streamed call says the same
    Given a streamed call with two tool results that asks for the fast speed
    Then its row carries the estimate and names the fast mode

  # @test:a_row_says_the_price_mode_it_was_priced_in
  Scenario: A row says the mode it was priced in
    Given calls that ask for the fast speed and for US inference
    When one answer says it was served at the standard speed and one call is over budget
    Then each row names the mode its price was taken in
    And the refused call carries no tool-result estimate

  # @test:a_segment_written_before_the_columns_existed_exports_them_blank
  Scenario: A trace written before the columns existed still exports
    Given a trace segment of the first twelve columns beside a new one
    Then its row reads its step, is not a cost-only row, and leaves the new figures blank
