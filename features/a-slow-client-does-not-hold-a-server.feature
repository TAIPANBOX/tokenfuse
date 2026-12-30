Feature: A slow client or a flood of calls does not hold a server

  A server keeps memory and a connection for every client it waits for. One that never
  finishes its request, or never takes its answer, must not keep them for ever, and more
  calls than the machine can hold must be turned away in words the agent can act on.

  # @test:a_connection_that_does_not_finish_a_head_is_ended
  # @test:both_servers_end_a_connection_that_never_finishes_a_head
  # @test:a_connection_that_never_finishes_a_head_is_ended
  Scenario: A client opens a connection and does not finish a request
    Given a client that sends nothing, or part of a request's head, or goes idle after an answer
    When the time the operator allows for a head has passed
    Then the server ends the connection

  # @test:a_body_that_does_not_end_in_time_is_answered_408
  Scenario: A client sends its body a byte at a time
    Given a request whose body keeps coming and does not end
    When the time the operator allows for a body has passed
    Then the client is answered 408

  # @test:an_answer_that_takes_longer_than_every_limit_is_not_cut
  Scenario: A model takes longer than every limit
    Given an answer that is streamed for longer than both limits
    When the client keeps reading it
    Then it gets the whole answer

  # @test:a_client_that_takes_nothing_of_its_answer_is_given_up_on
  Scenario: A client does not take its answer
    Given an answer that is ready and a client that reads none of it
    When the time the operator allows has passed
    Then the server ends the connection and lets the answer go

  # @test:an_http2_stream_whose_client_takes_nothing_gives_its_answer_up
  # @test:an_http2_client_that_takes_no_answer_gives_its_place_back
  Scenario: A client keeps its connection alive and takes no answer
    Given a client that sends several calls over one HTTP/2 connection
    And takes nothing of an answer that is ready
    When the time the operator allows has passed
    Then the broker lets that answer go and works on another call
    And the connection stays open

  # @test:a_call_over_the_limit_is_refused_before_the_policy_or_the_upstream_hears_of_it
  # @test:a_place_is_kept_until_the_client_has_taken_the_answer
  Scenario: More calls at once than the broker may hold
    Given a broker that works on as many calls as its operator allows
    When one more call comes
    Then the agent is told that the call was not sent and can be repeated
    And neither the policy plane nor the tool server heard of it
