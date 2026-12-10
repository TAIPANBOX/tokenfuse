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
  yearly figure is scaled from the trace's window, with the dynamic tail an
  operator names paid at the input rate.

  @claude 2026-12-09, after a review of the first version: a padded prefix is
  read only while the platform keeps it, so a call that follows its
  workload's previous call within the cache lifetime reads it and any other
  call writes it, at the write rate; the lifetimes are printed beside each
  workload, and a figure where padding costs more is shown negative.

  @claude 2026-12-10, after a review of main that found the January figure
  for Inbox Hero at half: each call is priced at the rates of its own date
  and of the model serving the id that day, the rates the gateway charged it
  at; each call is judged by that model's floor; each workload is scaled to a
  year from its own first call to the end of the trace; and a read refreshes
  the padded prefix, as the vendors say a cache hit does.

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

  # @test:a_sparse_workload_writes_on_every_call_and_padding_does_not_pay
  # @test:the_binary_flags_the_workload_short_of_its_cache_floor_with_its_yearly_cost
  # @test:the_table_says_short_and_names_the_yearly_cost
  Scenario: Ten calls a day to the rerouted Gemini id are short, and padding them does not pay
    Given ten 2,900-token prompts a day to gemini-2.5-pro on the Gemini API, 2.4 hours apart
    When the cache-floor report reads the trace
    Then the workload is short of its 4,096 floor
    And every padded call would write the prefix, so the yearly figure is -3,274,050 micro-USD
    And the report says padding does not pay

  # @test:a_dense_stream_reads_the_padded_prefix_on_every_call_but_the_first
  # @test:a_dense_stream_in_the_trace_pays_for_its_padding
  Scenario: A dense stream at Inbox Hero's rate pays for its padding
    Given 2,900-token prompts to gemini-2.5-pro at 9.5 calls a second, 300 million a year
    When the cache-floor report reads the trace
    Then every call after the first five seconds would read the padded prefix
    And each read saves 2,900 x 0.75 - 4,096 x 0.075 = 1,867.8 micro-USD

  # @test:calls_sent_together_all_write_the_prefix
  # @test:calls_are_judged_in_time_order_not_trace_order
  Scenario: Calls sent together cannot read what none of them has written yet
    Given a hundred calls to claude-haiku-4-5 sent together once an hour
    When the report judges them
    Then all of them write the padded prefix and padding does not pay
    And a call ten seconds after a burst reads it, in time order whatever order the trace gives

  # @test:a_call_one_lifetime_after_the_last_writes_and_one_millisecond_sooner_reads
  # @test:each_platform_has_its_cache_lifetime
  Scenario: A read needs the previous call inside the platform's cache lifetime
    Given two calls 299.999 seconds apart and two calls 300 seconds apart to a Gemini id
    When the report judges them against Gemini's assumed 5-minute lifetime
    Then the first pair reads and the second writes, and an OpenAI id keeps its prefix 30 minutes
    And a call less than 5 seconds after the last one writes, because that answer has not begun

  # @test:a_workload_mixing_long_and_short_prompts_prices_only_the_short_ones
  # @test:a_call_that_wrote_to_the_cache_is_priced_at_the_write_rate
  # @test:a_one_hour_cache_write_is_priced_at_the_one_hour_rate
  # @test:the_traces_one_hour_cache_writes_are_priced_at_their_rate
  Scenario: Today's cost is what the counters say, writes and 1-hour writes included
    Given a workload with long and short prompts, and short calls that wrote to the cache
    When the report prices them
    Then only the short calls are priced, and a long call still keeps the prefix alive
    And a write costs the write rate and a 1-hour write the 1-hour rate

  # @test:a_row_with_no_cached_rate_is_unpriced_never_free
  # @test:a_write_rate_below_the_input_rate_is_taken_at_the_input_rate
  Scenario: A row with no cached rate cannot make padding free
    Given an operator's row for gemini-2.5-pro with a cached rate of zero
    When the report prices its calls below the floor
    Then they are counted as unpriced and add nothing to the yearly figure
    And a write rate of zero is taken at the input rate, so a padded write is never free

  # @test:every_hiding_or_field_forging_character_is_printed_as_a_question_mark
  # @test:a_hostile_id_cannot_write_to_the_operators_terminal
  # @test:the_json_escapes_what_could_hide_text_and_keeps_the_id
  # @test:the_json_never_writes_a_hiding_character_raw
  Scenario: A caller's id cannot write to the operator's terminal
    Given an agent id carrying an escape, a C1 control and a bidirectional override
    When the report prints the table or the JSON
    Then the table shows each as a question mark and the JSON escapes it, keeping the id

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
  # @test:a_dynamic_tail_longer_than_the_prompt_is_cut_to_the_prompt
  # @test:padding_that_costs_more_than_it_saves_is_reported_as_not_paying
  # @test:the_window_is_scaled_to_a_year
  Scenario: The yearly figure is the saving with its sign, scaled from the window
    Given an uncached tail per call, a tail longer than the prompt, a prompt too small to be worth padding, and a ten-day trace
    When the saving is priced
    Then the tail is paid at the input rate up to the prompt, the small prompt is reported as not paying, and ten days scale by 36.5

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
  # @test:hostile_traces_never_panic_or_miscount
  Scenario: Bad arguments and hostile traces are refused or survived
    Given an unknown argument, a missing trace, and 200 seeded hostile traces
    When the report runs
    Then the argument is refused by name, the missing trace reads as no calls, and nothing panics or miscounts

  # @test:a_call_already_read_from_the_cache_is_priced_at_what_it_cost
  Scenario: A call that was cached anyway is priced at what it cost
    Given a 2,900-token prompt to gemini-2.5-pro of which 2,800 were read from the cache
    When the report prices padding it to the 4,096 floor
    Then it is priced at what it cost, 285 micro-USD, not as 2,900 uncached tokens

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

  # @test:the_inbox_hero_january_trace_is_priced_at_the_january_rate
  # @test:rate_at_bills_what_cost_at_charges
  Scenario: Inbox Hero in January is priced at January's rate
    Given a day of 2,900-token prompts at 9.5 calls a second to gemini-3.8-flash and to gemini-2.5-pro, dated 2027-01-12, with 1,400 tokens of each assumed uncached
    When the cache-floor report reads the trace
    Then each call is priced at 3.8 Flash's rate from 2027-01-01, 1.50 in and 0.15 cached
    And the Gemini API is taken to cache all but the last 2,030 tokens of each prompt, as it was measured doing
    And each workload loses $116,722.525392 a year by padding, so the report says padding does not pay

  # @test:a_platform_that_caches_below_the_floor_is_priced_as_it_caches
  # @test:the_platform_caches_of_the_gemini_api_are_named
  # @test:a_padded_gemini_4_read_leaves_its_trailing_window_uncached
  Scenario: A platform that caches below the floor it writes is priced as it caches
    Given Google writes 4,096 tokens as the minimum for Gemini 3, and on 2026-12-10 the Gemini API cached repeated 3.8 Flash prompts from 2,540 tokens up, all but their last 2,030 or so
    When the cache-floor report prices a call that finds its prefix still cached
    Then today's cost leaves only that trailing window at the input rate, and the padded call keeps the same window uncached
    And a call whose own counters show more cached is priced by its counters
    And Gemini 4 on the Gemini API keeps the trailing 2,050-token window its caching page states
    And the price book keeps the floor Google writes, and the report names the platform behaviour it priced

  # @test:each_call_is_priced_at_its_own_date_and_by_what_serves_it
  # @test:a_call_is_judged_by_the_floor_of_the_model_serving_it_that_day
  Scenario: A call is priced and judged by its own date and by what serves the id that day
    Given lone calls to gemini-3.8-flash and to gemini-2.5-pro on 2026-12-30 and on 2027-01-02, and a rerouted id whose replacement has a higher floor
    When the report prices them
    Then 3.8 Flash costs 0.75 before its step and 1.50 after it
    And gemini-2.5-pro, whose own row holds 0.75, costs 3.8 Flash's 1.50 after the step because 3.8 Flash serves it
    And a call to the rerouted id is judged by its replacement's floor from the reroute on

  # @test:a_workload_is_scaled_from_its_first_call_to_the_end_of_the_trace
  Scenario: A workload that began late is scaled from its own window
    Given a thirty-day trace and a workload whose first call is on its last day
    When the yearly figure is scaled
    Then that workload is scaled from its one day, not spread over thirty

  # @test:a_read_refreshes_the_padded_prefix
  Scenario: A read keeps the padded prefix alive
    Given calls at 0, 299 and 302 seconds on a 5-minute platform
    When the report judges them
    Then the second and the third read the prefix, because the second refreshed it

  # @test:a_trace_before_a_known_rate_change_names_it_and_prices_the_year_after
  Scenario: A trace taken before a known rate change names it and prices the year after it
    Given a December trace of calls to gemini-3.6-flash, whose rate doubles on 2027-01-01
    When the report scales the workload to a year
    Then it gives the year at December's rates, 5.808318 dollars
    And it names 2027-01-01 and the year at the rates from that day, 11.616636 dollars
    And a trace taken after the step names no change

  # @test:a_row_publishes_how_its_platform_caches_beside_the_written_floor
  Scenario: The price book publishes how the Gemini API caches beside the floor its page writes
    Given gemini-3.8-flash, whose page writes a 4,096-token floor and which was measured caching from 2,540 tokens
    When the price book publishes the row's answers
    Then the cache floor stays the written 4,096
    And beside it the row names what the platform caches, from 2,540 tokens with the last 2,030 uncached, as measured on 2026-12-10
    And a Vertex AI row publishes the written floor alone
