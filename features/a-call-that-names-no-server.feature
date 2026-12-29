Feature: A call that names no MCP server is told which it can name

  The MCP broker can front several named servers. A call that names none of them,
  on a broker with no default, has no right server to go to.

  @decided 2026-12-29: such a call is refused at once, with an error that lists
  the server names the caller may use and says how to name one. One configured
  server, or a configured default, keeps working as before.

  # @test:an_unnamed_call_is_refused_before_any_server_hears_it
  Scenario: Several named servers and no default
    Given a broker with two named servers and no default
    When a call names no server
    Then it is refused with the two names and the header to use
    And neither server is contacted and no secret is read

  # @test:a_named_call_reaches_the_server_it_names
  Scenario: A call that names its server
    Given a broker with two named servers and no default
    When a call names one of them
    Then that server answers

  # @test:one_named_server_takes_an_unnamed_call
  # @test:a_configured_default_takes_an_unnamed_call
  Scenario: One server, or a default, works as before
    Given a broker with one named server, or with a configured default
    When a call names no server
    Then the one server, or the default, answers

  # @test:over_stdio_the_refusal_says_how_a_default_is_set
  Scenario: A transport with no header
    Given a broker on stdio with two named servers and no default
    When a call arrives
    Then the answer says which setting makes one the default

  # @test:the_start_up_log_names_the_servers_a_call_may_name_and_no_url
  # @test:an_entry_whose_name_is_a_url_is_never_listed
  Scenario: Only names are shown
    Given named servers, one entry written as a URL with no name
    When the broker starts and refuses an unnamed call
    Then the log and the answer list names and no URL

  # @test:a_per_upstream_list_cannot_name_a_default_there_is_not
  Scenario: A setting for a default that is not there
    Given two named servers, no default, and a credential or label for "default"
    When the broker starts
    Then it refuses to start and names the entry
