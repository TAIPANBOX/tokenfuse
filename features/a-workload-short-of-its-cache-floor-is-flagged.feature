Feature: A workload whose prompts fall short of the cache floor is flagged, with its yearly cost

  Every vendor caches a prompt's prefix only above a minimum length, and below
  it reports zero cached tokens and bills the full input rate on every call.
  The minimum moves with the model and the platform, and with a vendor's
  rerouting: a 2,900-token prompt to gemini-2.5-pro was cacheable until
  2026-12-01, when the Gemini API began serving that id with gemini-3.8-flash,
  whose minimum is 4,096.

  The ask: a field per row and platform for the minimum cacheable prompt
  length, read from each vendor's page on the day and cited beside the rows,
  and a report per key and agent from the counters the trace already keeps:
  the mean prompt length against the floor, the share of calls below it, and
  the yearly saving from padding the stable prefix to the floor. Cost
  metering does not change.

  @claude 2026-12-09, under delegated authority: where the vendor names no
  minimum the row says so rather than carrying a guess; an OpenRouter id that
  may reach either Anthropic or Bedrock takes the higher of their floors; a
  workload is short when half or more of its calls are below the floor; the
  yearly figure is the steady state, scaled from the trace's window, with the
  dynamic tail an operator names paid at the input rate.

  # @test:every_row_in_the_shipped_book_has_a_cache_floor
  # @test:cache_floors_are_the_vendors_written_out_by_hand
  Scenario: Every row says how long a prompt must be to reach the cached rate
    Given the shipped price book
    When any id in it is asked for its cache floor
    Then it answers with the vendor's minimum for that platform, or that the vendor names none

  # @test:cache_floors_are_published_beside_the_rates
  # @test:the_binary_flags_the_workload_short_of_its_cache_floor_with_its_yearly_cost
  Scenario: The floors are published and read by the same book that prices calls
    Given the published constants and a running report
    When a reader looks up an id's floor
    Then it finds one floor per priced id, sorted by model

  # @test:the_inbox_workload_is_short_of_the_floor_with_its_yearly_cost
  # @test:the_binary_flags_the_workload_short_of_its_cache_floor_with_its_yearly_cost
  # @test:the_table_says_short_and_names_the_yearly_cost
  Scenario: The rerouted Gemini workload is flagged with its yearly cost
    Given ten 2,900-token prompts a day to gemini-2.5-pro on the Gemini API
    When the cache-floor report reads the trace
    Then the workload is short of its 4,096 floor
    And the yearly cost of leaving it there is 6,817,470 micro-USD

  # @test:a_prompt_at_the_floor_is_not_below_it_and_one_token_less_is
  Scenario: A prompt of exactly the floor is cacheable
    Given a 4,096-token prompt and a 4,095-token prompt to gemini-3.8-flash
    When each is judged against the floor
    Then the first is not below it and the second is

  # @test:a_prompt_counts_its_cache_reads_and_writes
  # @test:the_binary_flags_the_workload_short_of_its_cache_floor_with_its_yearly_cost
  Scenario: A prompt is counted with its cached tokens
    Given a call with 200 uncached input tokens and 1,000 read from the cache
    When its prompt length is taken
    Then it is 1,200, above gpt-6.1-sol's 1,024 floor

  # @test:a_model_with_no_named_floor_is_never_judged
  Scenario: A model whose vendor names no floor is not judged
    Given a call to deepseek-flash and one to a model the book does not know
    When the report reads them
    Then neither is short of a floor and neither has a yearly figure

  # @test:the_dynamic_tail_is_paid_at_the_input_rate
  # @test:padding_that_costs_more_than_it_saves_saves_nothing
  # @test:the_window_is_scaled_to_a_year
  Scenario: The yearly figure is the saving, never negative, scaled from the window
    Given an uncached tail per call, a prompt too small to be worth padding, and a ten-day trace
    When the saving is priced
    Then the tail is paid at the input rate, the small prompt saves nothing, and ten days scale by 36.5

  # @test:a_workload_is_short_when_half_or_more_of_its_calls_are
  # @test:workloads_are_grouped_by_key_agent_and_model
  Scenario: A workload is a key, an agent and a model, short when half its calls are
    Given calls from two agents and two models
    When the report groups them
    Then each key, agent and model is its own workload, short when half or more of its calls are below the floor

  # @test:a_cache_floor_is_kept_only_for_a_known_model_and_survives_a_new_price
  # @test:the_higher_of_two_floors_prefers_a_stated_one
  Scenario: A floor is a fact about the platform, not a price
    Given an operator's price row for an id with a built-in floor
    When the row replaces the built-in price
    Then the floor stays, and an id with no row has none

  # @test:arguments_are_read_or_refused_by_name
  # @test:an_unknown_argument_is_refused_and_a_missing_trace_is_no_calls
  # @test:hostile_traces_never_panic_or_go_negative
  Scenario: Bad arguments and hostile traces are refused or survived
    Given an unknown argument, a missing trace, and 200 seeded hostile traces
    When the report runs
    Then the argument is refused by name, the missing trace reads as no calls, and nothing panics or goes negative

  # @test:a_call_already_read_from_the_cache_is_priced_at_what_it_cost
  Scenario: A call that was cached anyway is priced at what it cost
    Given a 2,900-token prompt to gemini-2.5-pro of which 2,800 were read from the cache
    When the report prices padding it to the 4,096 floor
    Then it saves nothing, because the call already cost less than the padded one would

  # @test:a_row_with_no_token_counts_is_unmeasured_not_a_short_prompt
  Scenario: A call settled without usage is unmeasured, not a short prompt
    Given three calls with no token counts and one 9,000-token call to gemini-3.8-flash
    When the report reads them
    Then the three are counted as unmeasured and the workload is not short

  # @test:a_trace_that_cannot_be_read_is_an_error_not_an_empty_report
  # @test:a_counter_above_i64_max_is_read_not_a_failed_report
  Scenario: A trace that cannot be read is an error, never an empty report
    Given a trace directory holding a file that is not Parquet
    When the report runs
    Then it fails, rather than saying there are no admitted calls

  # @test:the_window_printed_is_the_window_scaled_by
  Scenario: The window printed is the window the year is scaled from
    Given two calls a day and a half apart
    When the report reads them
    Then it prints a two-day window and scales the year by two days
