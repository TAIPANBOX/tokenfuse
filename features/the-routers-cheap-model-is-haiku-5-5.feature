Feature: The router's cheap model is Claude Haiku 5.5

  The ask, 2026-12-25: the default cheap model is Haiku 5.5 instead of Haiku 4.5.

  # @test:the_default_cheap_model_is_haiku_5_5
  # @test:table_driven_routing_decisions
  Scenario: A cheap task is routed to Haiku 5.5
    Given the built-in router rules
    When a cheap task asks for a dearer model
    Then it is sent to claude-haiku-5-5

  # @test:a_request_with_fields_haiku_5_5_refuses_is_not_moved_to_it
  # @test:a_request_with_a_temperature_is_forwarded_to_the_model_that_takes_it
  Scenario: A request Haiku 5.5 would refuse is not sent to it
    Given a cheap-task request that sets a temperature
    When the router routes it
    Then it is sent to claude-haiku-4-5, which takes it

  # @test:test_version_is_the_packaged_version
  # @test:test_raise_for_fuse_unit_budget_exceeded
  Scenario: The SDK says its own version and types a unit's spent budget
    Given the published SDK
    When its version is read, or the gateway refuses with unit_budget_exceeded
    Then the version is the package's own, and the refusal is its own exception
