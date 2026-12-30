Feature: The price list is published as a FOCUS SKU price file

  The cost file of `tokenfuse focus-export --spec 1.5` names each price by a
  SkuPriceId. `--dataset sku-price` writes the list those ids come from.
  Invariant 180.

  # @test:every_sku_price_id_in_a_cost_file_is_in_the_price_file
  Scenario: Every id of a cost file is found once, at the price of its time
    Given a trace with calls on both sides of a change of price, long prompts, price modes and a fallback call
    When the cost file and the price file are exported
    Then each priced row is answered by exactly one list price with the same unit price

  # @test:a_price_change_inside_the_period_is_two_periods_that_touch
  Scenario: A dated change of price is two periods
    Given a model whose price changes on a date
    When the price file is exported
    Then the id has two periods that touch and do not overlap

  # @test:an_operators_row_is_listed_as_a_contracted_price
  Scenario: An operator's own row is a contracted price
    Given a price-book file of the operator's
    When the price file is exported with it
    Then the vendor's price is listed and the operator's stands beside it as contracted

  # @test:the_price_file_needs_no_trace_and_names_the_configured_seller
  Scenario: The list needs no trace
    Given a configured upstream and no trace
    When the price file is exported
    Then every row names that seller

  # @test:a_flag_the_price_file_cannot_use_is_refused
  Scenario: A flag that does not apply is refused
    When the export is asked for the price list with a billing account
    Then it refuses and writes no file
