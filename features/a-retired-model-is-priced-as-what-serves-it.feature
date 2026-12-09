Feature: A retired model is priced as what serves it, and a substituted model cannot lower a charge

  Vendors retire models on dates. OpenAI, Anthropic and Vertex AI refuse a
  retired id (an HTTP 404); the Gemini API serves it with another model and
  bills that model's price. The price book had no field for either, so a
  rerouted id was priced at whatever its row said and a call to a retired id
  looked like any other.

  The ask: each row carries the retirement date and where calls go after it;
  after the date a call to the old id is priced as the new model, with a
  warning that the model is retired and which model serves it; where the
  provider names the model that answered, it is compared with the one asked
  for to catch a silent substitution. Refusal and redirect are different, and
  the Gemini API's OpenAI-compatible endpoint may name the replacement or keep
  the id asked for, so both cases are handled.

  @claude 2026-12-09, under delegated authority: a date with no zone is a
  26-hour window and a call inside it pays the dearer side; a settlement is
  the dearer of the price at admission and at settlement; an answering model
  name can only raise a charge; a 2xx answer to an id the vendor refuses is
  charged the dearest of the id, the answering model and the replacement;
  the signal is an answer header, a log line and the price-book route, since a
  new agent-event type needs the agent-passport registry first.

  # @test:every_row_in_the_shipped_book_has_a_lifecycle
  # @test:retirements_are_the_vendors_written_out_by_hand
  # @test:lifecycles_are_published_beside_the_rates
  Scenario: Every row says whether its model is retiring and what happens then
    Given the shipped price book
    When any id in it is asked for its lifecycle
    Then it answers with the vendor's date and what serves or refuses the id after it, or that none is announced

  # @test:a_rerouted_gemini_api_id_is_charged_as_its_replacement_and_says_so
  # @test:a_rerouted_gemini_id_is_priced_as_its_replacement_after_the_date
  # @test:a_reroute_is_priced_as_the_replacement_unless_the_answer_keeps_the_id
  Scenario: A rerouted id is charged as its replacement and says so
    Given a call to gemini-2.5-pro on the Gemini API after 2026-12-01
    When it is answered, naming either gemini-3.8-flash or gemini-2.5-pro
    Then it is charged as gemini-3.8-flash
    And the answer carries x-fuse-model-retired: on=2026-12-01; served-by=gemini-3.8-flash

  # @test:the_gateway_charges_a_rerouted_id_at_the_model_that_serves_it
  # @test:an_answer_naming_the_rerouted_id_takes_its_own_row_too
  # @test:a_reroute_is_priced_as_the_replacement_unless_the_answer_keeps_the_id
  Scenario: Through the gateway a rerouted id costs what serves it, unless the answer says it was not rerouted
    Given a book in which a rerouted id and the model that serves it are priced apart
    When a call to the old id is answered after the date
    Then it is charged at the serving model's price when the answer names that model
    And at the dearer of the old row and the serving model when the answer keeps the old id

  # @test:an_alias_answered_by_its_dated_snapshot_at_one_price_is_the_same_model
  Scenario: An alias answered by its dated snapshot is the same model
    Given a call to claude-haiku-4-5, which the book prices at the same rate as claude-haiku-4-5-20251001
    When Anthropic answers naming claude-haiku-4-5-20251001
    Then nothing is reported as substituted and the charge is unchanged

  # @test:a_2xx_inside_the_refusal_dates_window_is_charged_as_usual
  Scenario: A 2xx inside the day a refusal begins is charged as usual
    Given an id refused from a date with no zone
    When it is answered 2xx while that date has begun somewhere and not everywhere
    Then it is charged at its own price, not as the replacement

  # @test:an_unpriced_answering_name_raises_to_the_fallback
  # @test:an_answering_model_only_raises_the_settlement
  Scenario: An answering model the book does not price is charged at the fallback
    Given a call to gpt-6-luna
    When the answer names a model no row carries
    Then the call is charged at the book's fallback, its dearest rate

  # @test:the_header_names_an_operators_row_rather_than_unpriced
  Scenario: The retired header names an operator's row
    Given an operator's row for an id the vendor reroutes
    When it is called after the date
    Then the header names the model that serves it and that the operator's row prices it

  # @test:a_rerouted_id_is_priced_as_its_replacement_from_the_step
  # @test:a_call_that_spans_a_step_pays_the_dearer_side
  Scenario: A date with no zone is priced on the dearer side while it begins somewhere
    Given a reroute dated 2026-12-01
    When a call is made between 10:00 UTC on 2026-11-30 and 12:00 UTC on 2026-12-01, or spans the step
    Then it pays the dearer of the old price and the replacement's

  # @test:an_answering_model_raises_a_charge_and_never_lowers_it
  # @test:an_answering_model_only_raises_the_settlement
  # @test:an_answering_name_can_only_raise_the_charge
  # @test:a_snapshot_or_a_prefix_names_the_same_model_and_a_longer_name_does_not
  Scenario: A model name in the answer can only raise a charge
    Given a call to gpt-6-luna
    When the answer names gpt-6-astra, a dearer model the book prices
    Then the call is charged as gpt-6-astra
    And an answer naming a cheaper model, or a dated snapshot of gpt-6-luna, leaves the charge as gpt-6-luna's
    And a snapshot is a date or a version: eight digits, YYYY-MM-DD, or three digits

  # @test:a_2xx_for_an_id_vertex_refuses_is_charged_the_dearest_and_says_retired
  # @test:a_2xx_after_a_refusal_date_raises_to_the_replacement
  Scenario: A 2xx answer to an id the vendor refuses is an anomaly
    Given google/gemini-2.5-flash, which Vertex AI has refused since 2026-10-20
    When a provider answers it with a 2xx
    Then it is charged the dearest of the id and the replacement google/gemini-3.5-flash
    And the answer says the id is retired and refused

  # @test:chains_cycles_refusals_and_unknown_targets
  # @test:every_reroute_ends_at_a_priced_id_and_every_replacement_is_priced
  Scenario: A reroute the book cannot follow is priced at the dearest id it saw
    Given a reroute that cycles or names an unpriced model
    When a call to it is priced
    Then it is charged the dearest price along the chain, never the cheapest

  # @test:the_price_book_route_lists_lifecycles_and_what_was_seen
  # @test:the_answering_model_is_read_from_both_wires_and_bounded
  Scenario: The price-book route lists lifecycles and what the gateway saw
    Given a call answered by another model than the one asked for
    When GET /v1/price-book is read
    Then it lists every row's lifecycle and the substitution, bounded

  # @test:every_production_price_names_its_instant
  Scenario: Every production price names its instant, however the call is written
    Given the gateway's source
    When a price is computed outside a test
    Then it goes through the dated form, cost_at, estimate_cost_at, settle_amount_at or route_at
