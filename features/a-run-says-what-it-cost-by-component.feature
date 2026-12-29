Feature: A run says what it cost, by component and by step

  `tokenfuse run-cost` splits the recorded cost of one run into input, cache,
  output, calls with no counts and guardrail charges. People read it, and other
  tools read its JSON. Invariant 182.

  # @test:the_components_of_a_run_sum_to_its_cost
  # @test:the_published_figures_are_the_ones_worked_out_by_hand
  Scenario: The components are the cost
    Given a run with cached input, a guardrail charge and a blocked call
    When its cost is asked for
    Then the components add up to the recorded cost to the microdollar, on the run and on every step
    And the blocked call is counted and costs nothing

  # @test:a_run_is_split_exactly_as_the_1_5_export_splits_it
  # @test:the_runs_of_the_outcome_fixture_add_up_to_its_published_figures
  Scenario: Every report says the same of a run
    When a run is split here, in the FOCUS 1.5 export and in the outcomes report
    Then the figures are equal to the microdollar

  # @test:the_table_says_what_is_an_estimate_and_what_was_priced_at_the_fallback
  # @test:an_estimate_is_never_more_than_the_whole_input
  # @test:a_run_with_no_estimate_covers_none_of_its_calls_and_states_no_figure
  # @test:a_measured_zero_is_a_zero
  Scenario: What tool results cost is an estimate beside the cost
    Given a run where some calls carry an estimate of their tool results
    When its cost is asked for
    Then the estimate is named one, is in no sum, and says how many calls it covers
    And a run with no estimate shows none, and not a zero

  # @test:a_call_is_counted_by_how_it_ended
  # @test:the_table_says_what_is_an_estimate_and_what_was_priced_at_the_fallback
  Scenario: A price that was not the model's own is said
    Given a call charged at the fallback rate
    When its run's cost is asked for
    Then the answer counts it

  # @test:a_run_the_trace_does_not_hold_is_an_error_that_names_it
  # @test:a_trace_that_cannot_be_read_is_an_error
  # @test:a_flag_that_cannot_be_used_is_refused
  # @test:calls_made_with_no_run_id_are_in_no_run
  Scenario: No answer is an error and never a zero
    When the run is not in the trace, or the trace cannot be read
    Then the command fails, says why, and prints no figures

  # @test:a_run_spread_over_many_files_reads_as_one
  # @test:a_large_trace_gives_the_run_and_nothing_of_the_others
  # @test:a_trace_from_before_the_newer_columns_still_adds_up
  Scenario: The trace may be large, in many files, or old
    Then the run is added up from all of them, and from no other run

  # @test:a_run_id_is_a_value_and_never_sql_or_a_terminal_command
  Scenario: A run id is only a name
    Given run ids and model names with quotes, SQL and terminal commands in them
    When each run's cost is asked for
    Then each answer is of that run alone, and nothing in it acts on the terminal

  # @test:the_published_run_cost_fixture_is_what_the_binary_prints
  # @test:the_published_trace_holds_the_rows_this_file_describes
  # @test:the_published_hashes_are_the_files_own
  Scenario: Other tools compare themselves with a published answer
    Then the published trace gives the published answers, and their hashes are published with them
