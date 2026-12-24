Feature: A call is reserved and settled at the price of the speed and place it was served in

  The ask, 2026-12-24: fix the router's built-in rules and the charge that is
  lower than the provider's bill.

  A model id does not hold the whole price. A Claude call with speed "fast"
  costs twice its row, a US-only one 1.1 times; an OpenAI call on the fast
  tier costs 1.7 to 2.5 times its row and on the ultrafast one up to six. The
  gateway read none of these fields, so such a call was charged at the row.
  Models dearer than the fallback rate had no row, and were charged less than
  their bill too.

  # @test:a_fast_claude_call_costs_the_vendors_fast_rate
  # @test:a_fast_or_us_only_claude_call_settles_at_what_anthropic_bills
  # @test:a_streamed_fast_call_settles_at_the_fast_rate
  Scenario: A fast Claude call costs twice the row
    Given a claude-opus-5-6 call of 1000 input and 1000 output tokens with speed "fast"
    When the answer says it ran fast, or says nothing
    Then the run is charged 48000 micro-USD, not 24000
    And with US-only inference as well it is charged 52800

  # @test:a_fast_openai_call_costs_the_vendors_fast_rate
  # @test:an_ultrafast_call_costs_the_vendors_rate_on_its_date
  # @test:a_dearer_openai_tier_settles_at_what_openai_bills
  Scenario: A dearer OpenAI tier costs what OpenAI lists for that model
    Given a gpt-5.6-sol call of 1000 input and 1000 output tokens
    When it is served on the fast tier
    Then the run is charged 70000 micro-USD, not 35000
    And the same gpt-6.1-sol call on the ultrafast tier is charged 72000, not 12000

  # @test:what_an_answer_states_is_what_is_billed
  Scenario: The provider's word on what it billed is the last
    Given a call that asked for the fast tier
    When the provider answers that it ran at standard speed
    Then the run is charged the row
    And a call that asked for nothing and was served fast is charged the fast rate

  # @test:a_fast_call_the_budget_cannot_cover_is_refused_before_it_is_sent
  Scenario: The reservation is made at the dearer price
    Given a budget that covers a call at the row and not at the fast rate
    When the call asks for the fast speed
    Then it is refused and nothing is sent to the provider

  # @test:what_a_request_asks_for
  Scenario: A speed nobody has documented is reserved as fast
    Given a request that names an unknown speed or tier
    When its price is estimated
    Then it is reserved at the fast rate, and a discounted tier at the row

  # @test:an_operators_row_is_not_charged_for_residency_twice
  Scenario: An operator's own row already holds the residency uplift
    Given an operator's price for a model in a workspace that runs in the US by default
    When a call that names no geography is answered from the US
    Then the operator's price is charged as it is written
    And a call that itself asks for the US is charged 1.1 times it

  # @test:every_id_dearer_than_the_fallback_has_its_own_row
  Scenario: A model dearer than the fallback is priced at its own rate
    Given OpenAI's pro and cyber models, its models on Bedrock, and Foundry's fast Claude models
    When the shipped book prices one of them
    Then it uses the vendor's rate, not the 15 / 75 fallback

  # @test:the_default_rules_name_no_model_its_vendor_refuses
  Scenario: The router's built-in rules send calls only to models that are served
    Given the built-in rules table
    When each of its models is looked up in the shipped book
    Then none of them is one its vendor refuses or has said it will refuse

  # @test:a_request_that_names_a_speed_or_a_geography_keeps_its_model
  Scenario: The router leaves a call that names a speed or a geography alone
    Given a call with speed "fast" that the router would send to a cheaper model
    When the router decides
    Then the call keeps the model it asked for, because the other could refuse it
