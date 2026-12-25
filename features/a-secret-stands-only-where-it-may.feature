Feature: A brokered secret stands only where it may, and a handle anywhere else is refused aloud

  An agent holds a handle, `{{secret:NAME}}`, and the MCP broker puts the value in
  its place on the way to the tool server. The value stands in a call's arguments or
  in its `_meta`, where servers such as typryx and scopyx take their key. A rule can
  hold it to named paths. A handle anywhere else used to be forwarded as text, so a
  misplaced one looked like a broken key at the server (CLAUDE.md invariant 23).

  # @test:a_handle_in_the_meta_of_a_call_reaches_the_upstream_as_the_secret
  Scenario: A server that takes its key in the metadata gets the key
    Given a secret limited to the tool "ask"
    When an agent calls "ask" with the handle in the call's _meta
    Then the tool server receives the secret's value there

  # @test:a_handle_in_the_meta_is_refused_for_a_tool_outside_its_scope
  Scenario: The metadata is no way around the rule on tools
    Given a secret limited to the tool "ask"
    When an agent calls another tool with the handle in the call's _meta
    Then the call is refused with -32008 and nothing reaches the tool server

  # @test:a_handle_where_no_secret_may_stand_is_refused_and_nothing_is_forwarded
  Scenario: A handle outside the arguments and the metadata is refused
    Given a secret the agent may use with the tool
    When the handle stands in another member of the call
    Then the call is refused with -32008 naming the place, and nothing reaches the tool server

  # @test:a_path_scoped_secret_reaches_the_upstream_at_its_path
  Scenario: A secret held to one argument is filled there
    Given a rule that names the Authorization header as the only place for a secret
    When an agent puts "Bearer" and the handle there
    Then the tool server receives the header with the secret's value

  # @test:a_path_scoped_secret_elsewhere_is_refused_naming_the_place
  Scenario: The same secret in a message body is refused
    Given a rule that names the Authorization header as the only place for a secret
    When an agent puts the handle in the body as well
    Then the call is refused with -32008 naming the body, not the agent or the tool

  # @test:the_stdio_transport_refuses_a_misplaced_secret_too
  Scenario: The stdio transport holds the same rule
    Given a rule that names one argument as the only place for a secret
    When the handle comes over stdio in another argument
    Then the call is refused with -32008 and nothing reaches the tool server
