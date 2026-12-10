Feature: An answer the provider was already paid for names its price

  Measured 2026-12-10 on a home-lab run: the firewall refused a model's tool
  call with 403 taint_blocked after the provider had answered, the run was
  charged for that answer, and the 403 carried no x-fuse-cost-usd, so the
  caller saw a refusal and no price.

  @claude 2026-12-10, the shape this change was asked to take: every response
  the provider was paid for carries its price, a 403 or a 402 included. No
  402 is answered after the provider is asked, so a 402 is priced by nothing.
  Invariant 162.

  # @test:a_buffered_refusal_after_the_answer_names_what_the_call_cost
  Scenario: A buffered answer refused after the provider answered names its price
    Given a run that has already made one call
    And a second call whose answer asks for a tool the run's taint denies
    When the gateway refuses that answer with 403 taint_blocked
    Then x-fuse-cost-usd names what this call cost
    And x-fuse-spent-usd names what the run has spent, both calls
    And x-fuse-price names the basis of the price

  # @test:a_streamed_refusal_names_what_the_call_cost
  # @test:a_refusal_event_names_the_price_it_was_charged
  Scenario: A streamed answer refused after the provider answered names its price in the event
    Given a streamed answer whose headers left before the provider finished
    When the gateway replaces the denied tool call with its refusal event
    Then the event carries cost_usd, what the call cost, on both wires
    And an event for a price the gateway does not know carries no cost_usd

  # @test:a_2xx_whose_body_broke_answers_with_the_price_it_was_charged
  Scenario: A 2xx whose body broke answers 502 with the price it was charged
    Given a provider that answered 200 and broke its body
    When the gateway answers 502
    Then the 502 names the estimate or the reported usage the run was charged

  # @test:a_refusal_before_the_provider_was_asked_names_no_price
  Scenario: A call refused before the provider was asked names no price
    Given a run whose budget cannot cover the call
    When the gateway refuses it with 402 before asking the provider
    Then the 402 carries no x-fuse-cost-usd
