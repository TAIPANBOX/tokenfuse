Feature: A skill folder is pinned by its bytes

  An agent skill is a folder an agent reads and runs. Somebody reviews it once,
  and from then on the question is whether these are still the bytes that were
  reviewed. The digest answers for the whole folder, the lock keeps the answer,
  and a difference always names its paths.

  # @test:one_changed_byte_a_flipped_exec_bit_a_retargeted_symlink_and_a_renamed_file_each_change_the_digest
  # @test:a_change_names_every_path_that_changed_was_added_or_is_gone
  Scenario: Anything that changes in the folder changes the digest, and is named
    Given a skill whose digest is in the lock
    When a byte, an execute bit, the target of a link or a file name changes
    Then the skill is no longer pinned, and the paths that differ are listed

  # @test:the_order_the_file_system_lists_a_folder_in_does_not_change_the_digest
  # @test:every_published_vector_is_reproduced_from_a_real_folder
  Scenario: The same folder has the same digest everywhere
    Given one skill copied to two machines
    When each takes its digest, in whatever order its file system lists the files
    Then both have the digest the published vectors give

  # @test:a_link_is_its_target_and_what_it_points_at_is_never_read
  # @test:a_directory_swapped_for_a_link_after_the_listing_is_not_followed
  # @test:a_file_swapped_for_a_link_after_the_listing_is_not_followed
  # @test:what_is_read_is_below_the_folder_that_was_opened
  Scenario: Nothing outside the folder is read
    Given a skill with a link that leads out of it
    When its digest is taken, and even when a folder is swapped for a link half way
    Then the link counts as the text of its target, and what it leads to is not read

  # @test:only_the_git_directly_in_the_folder_is_left_out_and_it_is_said
  # @test:an_empty_directory_is_an_entry_and_a_full_one_is_not
  # @test:the_owners_exec_bit_is_the_only_mode_bit_in_the_digest
  Scenario: What does not count is said
    Given a skill that is a git clone
    When its digest is taken
    Then the .git in its own folder is left out and reported, and nothing else is

  # @test:a_skill_with_a_git_or_a_link_past_the_pin_is_never_simply_pinned
  # @test:a_link_into_the_git_that_is_left_out_is_not_covered
  # @test:a_link_out_of_the_folder_is_not_covered_and_one_inside_is
  # @test:only_the_exact_name_git_is_left_out
  Scenario: A skill that reaches past its pin is not simply pinned
    Given a pinned skill with a .git in its folder, or a link into it or out of the folder
    When it is compared with the lock
    Then it is pinned except for what is listed, which is a state of its own

  # @test:a_git_that_was_not_there_at_the_review_is_a_change
  Scenario: A .git that appears after the review is a change
    Given a skill that had no .git when it was pinned
    When a .git is put in its folder
    Then the skill is changed, and the path that is named is .git

  # @test:an_entry_that_cannot_be_read_is_an_error_and_never_left_out
  # @test:a_pipe_a_socket_and_a_device_have_no_digest
  # @test:a_folder_past_a_limit_has_no_digest_and_the_limit_is_named
  # @test:every_published_refusal_is_refused_by_its_name
  # @test:a_platform_without_an_exec_bit_is_refused
  Scenario: A folder that cannot be read whole has no digest
    Given a skill with a file nobody may read, a pipe, or two names another machine takes for one
    When its digest is taken
    Then there is an error with the path in it, and no digest

  # @test:a_file_that_changes_while_it_is_read_has_no_digest
  # @test:a_file_added_after_the_listing_is_not_missed_in_silence
  Scenario: A file or a directory that changes while it is being read has no digest
    Given a skill somebody is writing to
    When a file changes while its bytes are read, or a name appears in a directory that is being read
    Then there is an error that says so, even if the file's time was put back

  # @test:a_lock_of_another_form_is_not_comparable_and_never_a_change
  Scenario: A lock of another version is not a changed skill
    Given a lock written by a later version
    When the skills are compared with it
    Then each is not comparable, and none is reported as changed

  # @test:a_lock_cut_short_at_any_byte_is_an_error
  # @test:a_lock_with_a_field_or_a_key_that_should_not_be_there_is_an_error
  # @test:a_lock_that_does_not_add_up_is_an_error
  # @test:a_lock_that_is_missing_or_too_large_is_an_error_and_not_an_empty_one
  Scenario: A damaged lock is an error and not an empty one
    Given a lock that was cut short, or edited so that its files do not make its digest
    When it is read
    Then it is refused with the reason, and no skill counts as pinned or as new

  # @test:a_skill_that_has_no_digest_is_not_one_that_is_gone
  Scenario: A skill that cannot be read is not reported as gone
    Given a pinned skill with a socket in its folder
    When it is compared with the lock
    Then it is unreadable, with the reason and the path

  # @test:two_folders_with_one_id_are_both_without_a_pin
  Scenario: Two folders with one id are both without a pin
    Given a pinned skill and another folder of the same name elsewhere
    When both are compared with the lock
    Then neither is pinned

  # @test:the_same_skills_are_written_as_the_same_bytes
  # @test:the_published_lock_is_written_byte_for_byte
  # @test:a_lock_that_cannot_be_written_leaves_the_old_one_and_nothing_beside_it
  Scenario: Writing a lock again changes nothing
    Given a lock of some skills
    When the same skills are pinned again
    Then the file is the same bytes, and a write that fails leaves the old one
