Feature: The SDK says its own version and types a unit's spent budget

  The ask, 2026-12-25: the version the SDK reports is the package's own, and a
  unit_budget_exceeded refusal has its own exception.

  # @test:test_version_is_the_packaged_version
  # @test:test_raise_for_fuse_unit_budget_exceeded
  Scenario: The SDK says its own version and types a unit's spent budget
    Given the published SDK
    When its version is read, or the gateway refuses with unit_budget_exceeded
    Then the version is the package's own, and the refusal is its own exception
