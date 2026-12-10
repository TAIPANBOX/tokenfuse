Feature: A row's price follows its dated schedule

  Vendors announce prices with dates: an introductory rate until a day, the
  standard rate from the next. The price book held one rate per row and was
  edited on the day the price changed, and that edit was missed once already:
  the Gemini 4 rows still held a promotion a week after it ended.

  The ask: a row carries a schedule, its price until a date and its price
  from that date; a call is charged the price on its own date, and what the
  book publishes shows the step. This replaces the rule that a row holds
  today's price and is edited on the day it changes.

  @claude 2026-12-09, under delegated authority: a date with no zone takes
  effect across the 26-hour window in which it begins somewhere, the call
  paying the dearer side, as for a retirement (invariant 156); an operator's
  row is that id's price on every date and drops the vendor's schedule.

  # @test:every_row_in_the_shipped_book_has_a_schedule
  # @test:schedules_are_published_beside_the_rates
  # @test:the_price_book_route_lists_when_each_price_ends_and_what_follows
  # @test:a_rerouted_id_publishes_the_schedule_it_is_charged_on
  Scenario: Every row says when its price ends and what follows
    Given the shipped price book
    When any id in it is asked for its schedule
    Then it answers with the day its price ends and the dated price after it, or that no change is announced
    And an id rerouted to a model with a dated price follows that model's schedule, naming it

  # @test:dated_prices_are_the_vendors_written_out_by_hand
  # @test:a_steps_unchanged_columns_are_the_rows_own
  Scenario: Gemini 3.8 Flash on the Gemini API changes price on 2027-01-01
    Given a call to gemini-3.8-flash, or to an id the Gemini API reroutes to it
    When it is made on 2026-12-30 and again on 2027-01-02
    Then the first is charged 0.75 / 3.75 / 0.075 per Mtok and the second 1.50 / 7.50 / 0.15
    And every rate, the writes included, is checked on both sides of each step
    And a column a step does not change equals the row's own, so editing the row cannot be undone on the step's date

  # @test:a_scheduled_price_takes_effect_on_its_date
  # @test:steps_are_ordered_carry_their_tier_and_reach_a_rerouted_id
  Scenario: A dated price takes effect across the window its date begins in
    Given a price change dated 2027-01-01 with no time zone
    When a call is made between 10:00 UTC on 2026-12-31 and 12:00 UTC on 2027-01-01
    Then it pays the dearer of the two prices, for a raise and for a cut alike
    And an operator's own row for the id is its price on every date

  # @test:the_day_before_crosses_months_years_and_leap_days
  Scenario: The day a price ends is the day before the next one starts
    Given a step from 2027-01-01
    When the book says when the current price ends
    Then it says 2026-12-31

  # @test:overlapping_windows_charge_the_dearest_step_in_reach
  Scenario: Two steps a day apart overlap, and the dearer is charged
    Given steps on 2027-01-01 and 2027-01-02
    When a call is made at 11:00 UTC on 2027-01-01, inside both windows
    Then it pays the dearest step in reach
    And two steps on one date are refused rather than read in table order

  # @test:a_step_that_would_drop_the_rows_long_tier_is_refused
  # @test:a_tier_after_a_tierless_schedule_and_an_empty_schedule_are_refused
  Scenario: A step on a row with a long-prompt tier writes its own tier
    Given a row priced higher above 200K prompt tokens
    When a dated step names no long-prompt tier
    Then the schedule is refused, so a long prompt is never priced at the step's base rate
    And a tier given after such a schedule is refused too, and a schedule with no steps is not one

  # @test:a_dated_steps_tier_starts_one_token_over_its_threshold
  Scenario: A dated step's long-prompt tier starts one token over its threshold
    Given a dated step with its own tier above 100,000 prompt tokens
    When a call after the step's date sends exactly 100,000 tokens, and another 100,001
    Then the first is charged the step's base rate and the second the step's long rate

  # @test:an_operator_row_replaces_the_base_rate_and_drops_the_tier
  Scenario: An operator's row that drops a dated schedule says so
    Given TOKENFUSE_PRICE_BOOK sets a row for gemini-3.8-flash
    When the gateway starts
    Then the price book report names it among the ids whose schedule was dropped
    And the startup log names the step's date and the rerouted ids that lose the step with it

  # @test:a_reroute_to_a_model_priced_apart_ends_the_price_the_day_before
  Scenario: A reroute to a model priced apart is itself a price change
    Given an id at 0.25 that the vendor serves from 2027-05-07 with a model at 0.30
    When the book says when the id's price ends
    Then it says 2027-05-06, and the first step is the serving model's 0.30 from 2027-05-07
    And a reroute to a model priced the same adds no step

  # @test:a_chain_of_reroutes_publishes_what_each_link_charges
  Scenario: A chain of reroutes publishes the price each link charges on its dates
    Given an id served by a second model from 2027-01-15, which a third serves from 2027-06-01, each with a step of its own
    When the book publishes the id's schedule
    Then each date carries the price of the model serving the id that day, the second model's before 2027-06-01
    And each published price is what the gateway charges once that date has begun everywhere

  # @test:each_step_publishes_its_window_and_says_the_vendor_named_no_zone
  Scenario: The vendor names no time zone for a step, so the published step says so and gives its window
    Given 3.8 Flash's step to 1.50 on 2027-01-01, whose page gives no time zone
    When the schedule is published
    Then the step says the vendor named no zone
    And it gives the window from 10:00 UTC on 2026-12-31 to 12:00 UTC on 2027-01-01 in which the dearer side is charged

  # @test:vertex_3_8_3_7_and_3_6_flash_carry_their_introductory_and_standard_prices
  # @test:dated_prices_are_the_vendors_written_out_by_hand
  Scenario: Vertex AI's Gemini 3.8, 3.7 and 3.6 Flash carry both dated prices
    Given the Vertex AI pricing page, read 2026-12-10, lists 3.8, 3.7 and 3.6 Flash at an introductory rate through 2026-12-31 and the standard rate from 2027-01-01
    When a call of one million input tokens to google/gemini-3.8-flash is charged on 2026-12-31 before 10:00 UTC
    Then it pays 0.825 USD, the non-global introductory rate
    When the same call is charged from 10:00 UTC on 2026-12-31, inside the published window
    Then it pays 1.65 USD, the dearer side
    And a call on 2027-01-01 after noon UTC pays 1.65 USD, the standard rate
