Feature: Every door is before the body

  A door that knows its caller from the headers does not read a stranger's body.
  Invariant 195.

  # @test:a_stranger_is_refused_with_its_body_unread
  # @test:a_clearance_nobody_may_make_is_refused_with_its_body_unread
  # @test:a_key_that_may_not_is_refused_with_its_body_unread
  Scenario: A caller that may not come in
    Given a gateway or a control plane that asks for a credential
    When a caller comes with none, with an unknown one or with a role that may not
    Then it is refused with its body unread

  # @test:a_call_over_its_rate_is_refused_with_its_body_unread
  Scenario: A caller over its rate
    Given a key with a limit on its rate
    When it calls more often than that
    Then it is answered 429 with its body unread

  # @test:an_admitted_caller_gets_the_refusals_of_a_body_it_got
  Scenario: An admitted caller sends a body that cannot be used
    Given an admitted caller
    When its body is too large, of another type, no JSON or of another shape
    Then the refusal is the one it was

  # @test:a_body_that_stops_coming_gives_its_place_back
  Scenario: An admitted caller stops in the middle of its body
    Given a key with a limit on calls at once
    When the body of a call stops coming
    Then the call is answered 408 and its place is free
