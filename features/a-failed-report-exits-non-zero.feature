Feature: A failed report exits non-zero

  A script reads the exit code of a report and not the words on stderr. Invariant 197.

  # @test:a_report_that_failed_exits_non_zero_and_one_that_did_not_exits_0
  Scenario: A script runs a report
    Given a script that runs tokenfuse sql, backtest, savings or compliance
    When the report fails, or is asked for nothing that can be done
    Then the exit code is 1, or 2

  # @test:a_trace_that_cannot_be_read_is_not_an_empty_one
  # @test:a_damaged_scan_report_is_named_with_its_line
  Scenario: A file of the trace is damaged
    Given a trace with a file that cannot be read
    When savings, compliance or backtest reads it
    Then the exit code is 1 and the error names the file

  # @test:a_report_with_no_trace_says_that_there_is_none
  Scenario: Nothing was recorded yet
    Given a gateway that has written no trace
    When savings or compliance is asked for
    Then the exit code is 0 and the report says that there is no trace
