Feature: A peer that says nothing does not hold a call

  The MCP broker waits on others: the tool server, the name server, the taint
  gateway, the issuer's key set and its revocation list. One of them that takes
  the connection and stays silent must not hold an agent's call for ever, must
  not stop the polling, and must not lead the agent to run a tool twice.

  # @test:a_tool_call_the_upstream_never_answers_says_it_may_have_run
  # @test:an_upstream_that_goes_silent_inside_its_answer_is_given_up_on
  Scenario: The tool server takes the call and stays silent
    Given a tool server that receives a call and sends nothing, or stops half way through its answer
    When the time the operator allows for silence has passed
    Then the agent gets an error that says the call may have run
    And it is told not to repeat the call before checking whether it did

  # @test:a_call_lost_after_it_was_sent_says_it_may_have_run
  # @test:a_call_that_never_left_does_not_say_it_may_have_run
  # @test:a_listing_the_upstream_never_answers_does_not_say_something_ran
  Scenario: Only a call that may have run is said to
    Given a call whose connection broke after it was sent, one that never got a connection, and a tool listing
    When the agent is answered
    Then only the first says that it may have run

  # @test:a_status_that_may_hide_a_run_says_so_and_a_refusal_does_not
  # @test:a_stream_that_ends_without_the_answer_says_the_call_may_have_run
  # @test:an_answer_that_is_not_whole_json_says_the_call_may_have_run
  Scenario: Something comes back that is not an answer
    Given a proxy that answers 504 for a tool still running, a stream that ends early, or a broken document
    When the agent is answered
    Then it is told that the call may have run
    And a call the server refused before acting on it is not said to have run

  # @test:an_approved_call_that_got_no_answer_is_not_told_to_repeat
  Scenario: An approval that is spent is not a reason to repeat
    Given a person approved a held call and its repeat reached a silent tool server
    When the agent is answered
    Then the answer has no word that asks for a retry

  # @test:an_upstream_that_keeps_sending_is_not_cut
  # @test:an_answer_that_is_here_is_the_answer_though_its_stream_stays_open
  Scenario: A long answer that keeps coming is read to its end
    Given a tool server that keeps sending for longer than the limit, or leaves its stream open after the answer
    When its answer has come
    Then the agent gets the answer

  # @test:what_a_stream_says_before_its_answer_does_not_count_towards_the_cap
  Scenario: A long tool that reports its progress is not cut for it
    Given a tool server whose progress reports together are larger than the byte cap
    When its answer has come
    Then the agent gets the answer
    And a single report or answer over the cap is still refused

  # @test:a_name_that_never_resolves_ends_the_call_at_the_connect_limit
  # @test:a_name_that_never_resolves_ends_a_poll_at_its_limit
  Scenario: The name server never answers
    Given a server whose name never resolves
    When the broker calls it or polls it
    Then the wait ends at the limit
    And the call is not said to have run

  # @test:the_list_is_fresh_again_after_one_hung_answer
  # @test:a_hung_poll_does_not_stop_the_key_polling
  Scenario: One hung answer does not stop the polling
    Given a revocation server and a key server that each leave one poll without an answer
    When they answer the next one
    Then the list is fresh again and the rotated key is held

  # @test:a_silent_feed_is_refused_from_the_same_second_as_no_feed_at_all
  # @test:a_slow_answer_is_as_old_as_the_question
  # @test:a_fetch_ends_before_the_list_it_replaces_is_stale
  Scenario: A feed that goes silent fails closed on time
    Given a door that fails closed and a revocation server that stopped answering
    When the held list reaches its maximum age
    Then tokens are refused from the same second as if nobody had polled
    And never later

  # @test:a_silent_taint_gateway_leaves_the_call_to_the_failmode
  # @test:an_answer_withheld_by_a_silent_label_gateway_says_the_call_has_run
  Scenario: The taint gateway stays silent
    Given a taint gateway that takes the question and does not answer
    When the time for its answer has passed
    Then a call is let through or refused by the failmode the operator chose
    And the log and the record say which
    And an answer withheld for its label says that the call has run

  # @test:an_unreadable_upstream_limit_stops_the_broker_before_it_serves
  # @test:the_upstream_timeout_an_operator_sets_ends_a_silent_call
  Scenario: The operator sets the time
    Given a timeout the broker cannot read, or one of a second
    When the broker starts
    Then the first stops it and the second is the time a silent tool server gets

  # @test:an_upstream_that_drips_for_ever_is_cut_at_the_total_limit
  # @test:an_answer_over_the_byte_cap_is_refused_and_one_at_the_cap_is_not
  # @test:a_revocation_answer_is_read_no_further_than_its_cap
  # @test:a_key_set_is_read_no_further_than_its_cap
  Scenario: A peer that never stops sending is cut too
    Given a tool server that sends a byte now and then without end, and a peer whose answer is larger than its cap
    When the total time has passed or the cap is reached
    Then the reading ends
    And a call that may have run is said to

  # @test:no_failure_shows_the_key_in_an_upstreams_url
  # @test:a_key_in_an_upstreams_url_reaches_no_log_answer_or_record
  # @test:a_failed_key_poll_logs_no_credential_of_its_url
  # @test:a_failed_revocation_poll_logs_no_credential_of_its_url
  Scenario: A key in a peer's URL stays out of what is written
    Given a tool server, a key server or a revocation server whose URL holds a key
    When a call or a poll of it fails
    Then the log line, the agent's answer and the record name the server
    And none of them holds the key
