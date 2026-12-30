Feature: A policy plane that is away can be tried again

  Nothing goes past a policy plane that cannot answer. The refusal says whether waiting is
  enough. Invariant 196.

  # @test:an_llm_call_says_whether_its_refusal_passes
  # @test:a_status_passes_only_when_the_peer_cannot_answer_now
  Scenario: A model call while the policy plane restarts
    Given an enforcing policy hook that fails closed
    When the policy plane cannot be reached or cannot answer now
    Then the call is refused, and the refusal says to try again in 5 seconds
    And an SDK of a provider tries it again by itself
    But a deny, a wrong key and a decision nobody knows never say so

  # @test:a_brokered_call_says_whether_its_refusal_passes
  # @test:a_call_the_taint_gate_did_not_judge_says_whether_that_passes
  Scenario: A tool call while whoever judges it is away
    Given a broker that asks a policy plane or a taint gate and fails closed
    When the one it asks is away
    Then nothing is sent, and the refusal says so and that the call can be repeated
