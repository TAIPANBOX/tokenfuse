Feature: A failed report exits non-zero

  A script reads the exit code of a report and not the words on stderr. Invariant 197.

  # @test:a_report_that_failed_exits_non_zero_and_one_that_did_not_exits_0
  Scenario: A script runs a report
    Given a script that runs tokenfuse sql, backtest, savings or compliance
    When the report fails, or is asked for nothing that can be done
    Then the exit code is 1, or 2
    And an empty trace is still an answer with exit code 0
