Feature: A client key speaks for one agent unless the identity map says it is shared

  Measured 2026-12-10 on a cluster run: the identity map both launchers mint
  bound one client key to every agent under agents/, so a call made with that
  key could name any of those agents and spend under its identity and budget.

  @decided 2026-12-10: a static client key is bound to the agent or agents it
  was issued for; using it with an agent id it does not name is refused, and a
  key that can speak for many agents is allowed only where the map says so
  explicitly. Invariant 159.

  # @test:a_key_that_can_speak_as_more_than_one_agent_is_refused_unless_shared
  # @test:the_map_the_launchers_minted_on_2026_12_10_is_refused
  Scenario: A key entry that can name more than one agent does not load without the opt-in
    Given an identity map whose key entry names a prefix, no agent, or several agents
    And the entry does not say "shared": true
    When the gateway loads the map
    Then the load is refused, naming the key and the opt-in

  # @test:a_key_that_speaks_for_every_agent_under_a_prefix_stops_the_gateway
  Scenario: The gateway does not start on such a map
    Given the map the launchers minted, one key for every agent under agents/
    When the gateway starts
    Then it exits with status 2 before it listens, naming the variable, the key and the opt-in

  # @test:a_key_bound_to_one_agent_cannot_speak_as_another
  Scenario: A key bound to one agent cannot name another
    Given a key bound to exactly one agent id
    When a call with that key names a different agent, a longer id, or a bare prefix
    Then the binding reports agent_id_not_allowed, which strict mode refuses with 403

  # @test:a_shared_key_still_resolves_every_agent_it_names
  # @test:the_same_key_marked_shared_starts_and_says_it_is_shared
  Scenario: A key the operator marks shared keeps working and is named at startup
    Given the same key entry marked "shared": true
    When the gateway starts and a call names any agent the entry matches
    Then the call resolves as it did before
    And startup names the key as shared

  # @test:a_static_key_bound_to_one_agent_cannot_name_another_at_the_broker
  # @test:a_bound_key_naming_no_agent_is_refused_as_at_the_llm_door
  # @test:a_proven_chain_under_a_key_is_held_to_the_keys_map_entry
  Scenario: The MCP broker holds the same binding
    Given a broker reading the same identity map, a static key bound to one agent
    When a call with that key names another agent, names no agent, or carries a proven chain acting through another agent
    Then it is refused 403 identity_mismatch and nothing is forwarded
    And the same key naming its own agent is served

  # @test:startup_warnings_name_each_shared_key_and_a_strict_mode_that_does_not_refuse
  # @test:with_strict_off_the_broker_lets_the_key_name_another_agent
  Scenario: A mode that does not refuse is said at startup
    Given a map that binds keys and a strict mode of off or warn
    When the process starts
    Then a warning says a key used with an agent it does not name is not refused
