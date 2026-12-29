Feature: The FOCUS 1.5 export is the ratified shape

  Other tools read money from the file `tokenfuse focus-export --spec 1.5`
  writes, so it has the columns of the ratified FOCUS 1.5 text, and the rules it
  does not keep are listed in docs/focus-export.md. Invariant 178.

  # @test:the_columns_are_the_ratified_ones_in_the_order_the_text_asks
  # @test:every_1_5_value_stands_under_its_own_name
  Scenario: The columns are the ratified ones
    When the export runs with --spec 1.5
    Then the FOCUS columns come first and the gateway's own after them, each group in alphabetical order
    And every value stands under its own name

  # @test:every_row_keeps_the_rules_the_text_sets
  # @test:a_resource_has_a_type_and_the_requester_its_two_entries
  # @test:a_billing_period_is_the_month_the_call_settled_in
  Scenario: Every row has what the text makes mandatory
    Given a trace with every kind of row the gateway writes
    When the export runs with --spec 1.5
    Then no mandatory cell is empty, every period ends after it starts, and every id has its type beside it

  # @test:every_row_says_its_figure_is_the_gateways
  # @test:every_row_keeps_the_rules_the_text_sets
  Scenario: The gateway bills nobody
    When the export runs with --spec 1.5
    Then BilledCost is 0 on every row and the recorded cost is the EffectiveCost
    And every row says that its figure comes from the gateway's ledger

  # @test:a_one_hour_write_is_its_own_row_and_every_figure_is_the_list
  # @test:a_unit_price_carries_the_mode_the_tier_and_the_date
  # @test:a_sku_price_id_has_one_list_price_at_any_instant
  # @test:a_list_rate_is_one_rate_for_every_call_of_an_instant
  # @test:the_listed_multiple_of_a_mode_is_the_charged_one_unrounded
  # @test:a_decimal_is_exact_and_plain
  Scenario: A unit price is the vendor's list at the call's own date
    Given calls with cache reads, five-minute and one-hour writes, in each price mode
    When the export runs with --spec 1.5
    Then a one-hour write is a row of its own
    And each unit price carries the mode, the long-prompt tier and the date of its call
    And one SKU price id has one list price at any instant

  # @test:the_rows_of_a_call_add_up_to_its_cost_in_every_mode
  Scenario: The rows of a call add up to its cost
    Given calls in every price mode, one at no cost and one below zero
    When the export runs with --spec 1.5
    Then the EffectiveCost of each call's rows sums to its recorded cost to the microdollar

  # @test:a_later_price_book_does_not_rewrite_an_old_row
  Scenario: A later price book does not rewrite an old row
    Given a call charged at the fallback rate before its model was listed
    When the export runs with a book that lists the model
    Then its SKU price id, its unit prices and its shares are still the fallback's

  # @test:two_adjacent_windows_hold_every_call_once
  # @test:a_window_bound_keeps_its_fraction_of_a_second
  Scenario: Two adjacent windows hold every call once
    Given one export up to an instant and another from it
    Then a call that settled at that instant is in the second and not in the first

  # @test:an_unfinished_file_never_takes_the_name
  Scenario: A file is there only when it is whole
    Given an earlier file under the same name
    When an export ends before its last row
    Then the earlier file is as it was and nothing is left beside it

  # @test:the_export_says_what_the_file_does_not
  Scenario: The export says what the file does not
    When some cells were marked, an account was not used or a price row is missing
    Then each is said on standard error, and standard output holds the file alone

  # @test:unknown_is_empty_and_a_call_never_sent_consumed_a_known_zero
  # @test:a_tool_result_estimate_reaches_no_quantity
  Scenario: Unknown is empty and an estimate is not a quantity
    Given a guardrail's charge, a call settled on an estimate, a refused call and a call with tool results
    When the export runs with --spec 1.5
    Then the first two have an empty quantity and the refused one a zero
    And the tool-result estimate is in no quantity and in no cost

  # @test:an_operators_row_is_the_contracted_price_and_not_the_list
  Scenario: An operator's own price is the contracted one
    Given a price book row set by the operator
    Then ContractedUnitPrice is that row and ListUnitPrice is the vendor's
    And for a model that only this row lists, both are that row

  # @test:the_billing_account_is_asked_for_and_filed_under_its_issuer
  # @test:an_account_belongs_to_one_invoice_issuer
  Scenario: The billing account is asked for
    When --spec 1.5 runs with no --billing-account-id
    Then it is refused and writes no file
    And with several invoice issuers each account is named with its issuer

  # @test:the_account_comes_from_the_environment_when_no_flag_names_it
  Scenario: The billing account comes from the environment
    Given TOKENFUSE_BILLING_ACCOUNT_ID
    When --spec 1.5 runs with no --billing-account-id
    Then that account is used, and a flag wins over it

  # @test:a_column_selection_writes_those_columns_and_refuses_a_wrong_name
  Scenario: A reader picks columns
    When the export runs with --columns
    Then only those columns are written, and a name that is not one is refused

  # @test:no_cell_a_caller_writes_opens_as_a_formula
  # @test:a_text_cell_never_opens_as_a_formula_and_gives_its_value_back
  # @test:a_json_cell_has_no_separator_and_the_same_value
  # @test:a_number_is_never_quoted_as_text_and_every_other_column_is_text
  Scenario: No cell a caller wrote opens as a formula
    Given run ids, agent ids and model names that begin with =, +, -, @, a tab, a line break or an apostrophe
    And ones with such a text behind a semicolon, a bar, a tab or a line break
    When the export runs with --spec 1.5
    Then an apostrophe stands before each, and dropping it gives the value back
    And a JSON cell has no separator to split at and parses to the same value
    And a number is written as it is

  # @test:the_default_export_is_byte_for_byte_what_it_was
  Scenario: The default export does not change
    When the export runs without --spec
    Then the file is byte for byte the one it wrote before
