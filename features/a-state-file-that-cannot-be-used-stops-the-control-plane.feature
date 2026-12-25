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

  # @test:a_corrupt_file_that_cannot_be_set_aside_refuses_even_with_the_flag
  Scenario: A corrupt file that cannot be moved is never passed over
    Given a corrupt state file in a directory the service cannot write
    When it starts, with or without the flag
    Then it exits 2, leaves the file and says to move it by hand

  # @test:a_change_reaches_the_state_file_while_the_plane_runs
  # @test:a_change_made_just_before_sigterm_is_saved
  # @test:an_open_stream_does_not_hold_the_stop
  Scenario: A running plane saves, and saves once more when it is stopped
    Given a running control plane
    When a budget is set and the service is told to stop
    Then the budget is in the state file and the process exits cleanly
    And an event stream left open does not hold the stop

  # @test:an_error_says_whether_the_new_file_is_in_place
  # @test:a_filesystem_that_cannot_sync_a_directory_is_not_a_failed_save
  # @test:a_save_that_panicked_leaves_the_store_to_be_saved
  Scenario: A save says what did happen
    Given a filesystem that fails one step of a save
    When the state is saved
    Then the error says whether the new file is in place
    And a directory that can never be synced is not a failed save
