Feature: The ledger agrees with its model

  The ledger decides whether a call may spend, and a wrong answer there raises
  no error. The ask: prove the critical core instead of sampling it, and make
  the proof part of approving a change to it.

  # @test:the_ledger_agrees_with_its_model_on_every_sequence
  Scenario: Whatever order things happen in, the totals match what is outstanding
    Given a ledger and a model that adds up every reservation from nothing
    When the same random sequence of opens, reservations, settlements, closes and restarts is played on both
    Then after every step each run holds the same budget, reserved and spent amounts on both
    And a reservation is granted exactly when it fits the run and every ancestor
    And a reservation is settled once, on the runs it was admitted against

  # @test:a_record_numbered_at_the_end_of_a_counter_is_refused
  Scenario: A corrupted journal record cannot make two calls share a number
    Given a journal record whose id or generation is at the far end of its range
    When the gateway puts its outstanding reservations back
    Then that record is refused and nothing is credited for it
    And the largest number that is taken back still leaves a fresh one above it

  # @test:a_record_numbered_out_of_range_is_named_and_its_line_is_kept
  Scenario: The operator can find a record that was refused for its number
    Given a journal with one record numbered out of range and one ordinary record
    When the gateway puts its outstanding reservations back
    Then the ordinary record is held again on its run and its unit
    And the other one is named by its id, with its line still in the journal

  # @test:a_step_count_at_its_ceiling_stays_there
  Scenario: A record with an impossible step count keeps its liability
    Given a journal record whose step count is at its ceiling
    When it is restored and the run makes another call
    Then the reserved amount is still held and the step count stays at its ceiling
