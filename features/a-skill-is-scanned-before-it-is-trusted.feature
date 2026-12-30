Feature: A skill is scanned before it is trusted

  A pin says that somebody read these bytes and accepted them. The scan is what
  that person has beside the text: the shapes that are easy to miss, and the ones
  nobody can see. In CI the two together decide whether a change of a skill is
  merged, and they say which paths it is about.

  # @test:a_changed_skill_exits_1_and_names_the_paths
  # @test:an_unpinned_skill_fails_only_where_a_pin_is_required
  Scenario: A changed skill does not get through the gate
    Given a repository with pinned skills
    When a pull request changes a file of one of them
    Then the check fails and names the skill and the paths that differ

  # @test:a_finding_fails_at_its_severity_and_a_pin_answers_for_it
  Scenario: A reviewed skill does not fail on what was accepted
    Given a skill with a script that pipes a download into a shell
    When it is pinned after a review
    Then the finding is listed as acknowledged and the check passes

  # @test:a_symlink_out_of_the_folder_is_reported_and_no_pin_acknowledges_it
  # @test:no_pin_answers_for_what_a_reviewer_cannot_have_seen_and_none_is_offered
  # @test:a_hidden_character_in_a_name_is_what_it_is_in_a_text
  Scenario: What nobody could have reviewed is never accepted
    Given a pinned skill with hidden characters, a credential or a link out of its folder
    When it is scanned
    Then the check fails, whatever the lock says, and no digest to pin is offered
    And no lock is written for it

  # @test:a_zero_byte_or_another_encoding_hides_nothing
  # @test:a_comment_of_mdx_is_hidden_text_in_mdx
  # @test:a_file_of_no_certain_encoding_is_a_finding_whatever_is_read_in_it
  # @test:a_skill_file_that_can_be_read_in_two_ways_is_held_to_all_of_them
  Scenario: A file cannot pass for something nobody reads
    Given a text file with a zero byte in it, or in an encoding of two bytes a character
    When it is scanned
    Then it is read for the same shapes as any other text, and named for what it is

  # @test:a_skill_with_content_past_its_pin_is_not_covered_where_a_pin_is_required
  # @test:a_mention_of_git_is_a_finding_and_no_pin_answers_for_it_when_there_is_one
  Scenario: A skill with a .git is not covered by its pin
    Given a pinned skill whose folder holds a .git
    When every skill has to be pinned
    Then the check fails and names .git

  # @test:a_file_that_is_not_read_is_named_and_reported
  # @test:a_skill_that_cannot_be_read_is_no_clean_scan_and_no_lock_is_written
  # @test:a_run_that_cannot_answer_exits_2
  Scenario: What was not read is said
    Given a skill with a file that is not text, or one that cannot be read
    When it is scanned
    Then the report names it, and a run that did not finish does not count as clean

  # @test:a_run_without_an_answer_leaves_no_older_report
  # @test:a_skill_without_a_digest_fails_whatever_the_threshold
  Scenario: No answer is never taken for a clean one
    Given a report that an earlier run left, and a skill or a lock that cannot be read
    When the scan runs again
    Then the check fails, and the report of the earlier run is no longer there

  # @test:verify_answers_for_one_skill_and_only_a_whole_pin_is_0
  Scenario: A hook asks about one skill before it is loaded
    Given a lock and one skill folder on the machine of the agent
    When the hook compares them
    Then only a skill that is exactly the pinned one gets a yes

  # @test:a_file_is_held_to_the_rules_of_every_name_that_leads_to_it
  # @test:frontmatter_two_loaders_can_read_differently_is_reported
  # @test:a_line_that_is_carried_over_is_read_as_one
  # @test:a_skill_inside_another_is_scanned_and_compared_on_its_own
  Scenario: What two readers can take differently is reported
    Given a skill that a loader, a renderer or a shell reads in another way than plain text
    When it is scanned
    Then the scan reports it instead of choosing one reading

  # @test:hostile_bytes_never_break_the_scan
  # @test:a_flood_of_findings_is_counted_and_not_kept
  # @test:a_name_is_printed_escaped
  # @test:an_input_of_the_action_reaches_its_scripts_through_the_environment
  Scenario: A hostile skill does not take over the scan
    Given a skill made of broken text, with orders to a terminal in its file names
    When it is scanned
    Then the scan ends with a report, and nothing of the skill is run or printed raw
