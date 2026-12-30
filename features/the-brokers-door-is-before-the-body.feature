Feature: The broker's door is before the body

  A call's body may be large. Whoever sends one is known from the headers, so the broker
  reads it only for a caller it admitted and has a place for. Invariant 193.

  # @test:a_stranger_is_refused_with_its_body_unread_and_takes_no_place
  Scenario: A stranger sends a large body
    Given a caller the broker does not admit
    When it announces a body and sends none of it
    Then it is refused at once, and the place it did not take is there for another call

  # @test:a_slow_body_holds_a_place_for_no_longer_than_its_limit
  Scenario: An admitted caller sends its body slowly
    Given an admitted caller whose body does not end
    When the time the operator allows for a body has passed
    Then it is answered 408, and its place is free

  # @test:a_body_that_stops_coming_gives_its_place_back_in_seconds
  # @test:a_paced_body_is_cut_for_its_pace_and_never_for_its_size
  Scenario: An admitted caller stops in the middle of its body
    Given an admitted caller that has a place
    When its body stops coming, or comes a byte at a time
    Then it is answered 408 within seconds, and its place is free
    And a large body on a slow line is still read whole

  # @test:a_call_over_the_limit_is_not_read_to_the_end
  Scenario: A large call comes when every place is taken
    Given a broker that is busy with as many calls as it may hold
    When a call with a large or a slow body comes
    Then it is refused as busy without its body being read to the end

  # @test:a_body_that_is_no_call_is_refused_by_its_type_its_json_and_its_size
  # @test:a_call_that_names_no_agent_is_refused_as_before_the_door_moved
  Scenario: An admitted caller is answered as before
    Given an admitted caller
    When its body is no call, or its call names no agent
    Then the refusal is the one it was
