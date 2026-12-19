Feature: A Bedrock call is billed to the agent that made it

  Two agents behind one gateway reach Amazon Bedrock through the Converse door.
  With one Bedrock key they bill as one AWS principal and the cost data cannot
  tell them apart. When the operator turns on a role session per agent, each
  agent's calls are signed under its own session of one role, named from the
  agent id, so AWS bills each agent as its own principal (invariant 167).

  # @test:two_agents_behind_one_gateway_sign_as_two_principals
  Scenario: Two agents are two principals to AWS
    Given a gateway that signs each Converse call under the calling agent's own role session
    When two agents each send a call
    Then STS is asked for one session per agent, named from its agent id, and Bedrock receives two calls signed under two different sessions, each naming its agent in requestMetadata

  # @test:an_agents_session_is_held_and_not_asked_for_again
  Scenario: An agent's session is reused
    Given an agent that has already called
    When it calls again
    Then the session it already holds signs the call and STS is not asked again

  # @test:a_call_that_names_no_agent_is_refused_before_anything_is_reserved_or_sent
  Scenario: A call with no agent has no session to sign under
    Given a call that names no agent
    When it reaches the door
    Then it is refused as a typed error before anything is reserved, and neither STS nor Bedrock is called

  # @test:a_role_sts_refuses_sends_nothing_to_bedrock_and_charges_nothing
  Scenario: A session STS will not give sends nothing
    Given STS refuses the role for the agent
    When the agent calls
    Then nothing reaches Bedrock, nothing is charged, and STS's own message is not echoed to the caller

  # @test:session_names_are_valid_and_distinct_across_a_sweep
  Scenario: Two agent ids never share a session name
    Given agent ids of every shape and length
    When each becomes a session name
    Then every name is one STS accepts and no two ids share one

  # @test:the_binary_starts_signing_per_agent_only_on_a_whole_configuration
  Scenario: The mode starts only when it is whole
    Given the mode turned on beside a key file, without a role, without base credentials, or mistyped
    When the gateway starts
    Then it exits naming what is wrong and never prints the base secret, and a whole configuration starts and names its role

  # @test:an_agent_named_only_by_a_header_is_never_signed_for
  Scenario: An agent id the credential does not vouch for is not signed for
    Given a call whose agent id is only a header, or names an agent its key is not bound to
    When it reaches the door
    Then it is refused as a typed error and neither STS nor Bedrock is called
