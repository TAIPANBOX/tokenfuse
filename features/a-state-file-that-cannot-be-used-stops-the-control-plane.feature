Feature: A state file that cannot be used stops the control plane

  The ask, 2026-12-25: keep the file, refuse to start and say why, start empty
  only when the operator says so, and write the state durably.

  # @test:a_corrupt_state_file_is_set_aside_and_the_start_is_refused
  # @test:a_file_set_aside_earlier_is_not_overwritten
  # @test:a_second_file_set_aside_in_the_same_second_keeps_the_first
  Scenario: A state file that does not parse is kept and the start is refused
    Given a state file cut short by a power cut
    When the control plane starts
    Then it exits 2 and names where it kept the file and what to do
    And an earlier kept file is not written over

  # @test:a_restart_after_the_file_was_set_aside_is_refused_until_it_is_restored
  Scenario: A restart does not turn the refusal into an empty start
    Given a start that set the state file aside
    When the service is restarted by its supervisor
    Then it is refused again, until a good file is put back

  # @test:the_start_empty_flag_starts_and_leaves_the_kept_file_and_a_state_file
  # @test:the_start_empty_flag_on_a_corrupt_file_still_keeps_the_file
  # @test:the_start_empty_flag_does_not_wipe_a_good_state_file
  Scenario: Only the operator starts it empty
    Given a state file that was set aside
    When TOKENFUSE_CLOUD_START_EMPTY=1 is set
    Then it starts, says loudly that it is empty, and keeps the file
    And a state file that loads is never discarded by the flag

  # @test:a_state_file_that_cannot_be_read_refuses_and_stays_where_it_is
  # @test:a_state_file_without_read_permission_refuses_and_is_not_renamed
  Scenario: A file that cannot be read is not treated as corrupt
    Given a state file the process has no permission to read
    When the control plane starts
    Then it exits 2 and leaves the file where it is

  # @test:a_first_start_and_an_existing_good_file_start_as_before
  Scenario: A first start and a good file start as before
    Given an empty volume, or a state file that loads
    When the control plane starts
    Then it listens

  # @test:a_save_syncs_the_file_before_the_rename_and_the_directory_after_it
  # @test:a_failed_step_is_an_error_and_nothing_after_it_happens
  # @test:a_save_that_failed_is_tried_again
  Scenario: A save survives a power cut and a failed one is not forgotten
    Given a change to the state
    When it is saved
    Then the file is synced before the rename and the directory after it
    And a write that fails is an error and is tried again
