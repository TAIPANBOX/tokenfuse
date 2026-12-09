Feature: Amazon Nova and gpt-oss on Amazon Bedrock in Frankfurt are priced at the region's rate

  Agents run against Amazon Bedrock in eu-central-1 called Amazon Nova 2 Lite
  and openai.gpt-oss-20b, ids the price book had no row for, so every such
  call was charged at the fallback rate of 15 and 75 USD per Mtok, about
  twenty times the region's list price for Nova 2 Lite.

  The ask: rows for the Nova and gpt-oss models Bedrock sells in eu-central-1,
  at the figures AWS publishes for that region on the day they are read, with
  the date beside them, and the cache floor where AWS states one.

  @claude 2026-12-09, under delegated authority: the figures come from AWS's
  Price List offer file for eu-central-1, because aws.amazon.com and
  docs.aws.amazon.com do not resolve from the machine that wrote the rows; an
  id that does not name its region is priced at Frankfurt's rate. A review of
  the rows read Bedrock's prompt-caching page: a Nova cache checkpoint needs
  1,000 tokens, and gpt-oss names no minimum.

  # @test:bedrock_eu_central_1_ids_price_at_the_regions_rate
  Scenario: Every Nova and gpt-oss id carries Frankfurt's rate
    Given the shipped price book
    When a Nova or gpt-oss id is looked up
    Then it carries the input, output and cache rates AWS lists for eu-central-1
    And a Nova id carries a cache floor of 1,000 tokens, a gpt-oss id none

  # @test:settle_amount_on_an_unknown_model_with_no_tokens_is_still_the_estimate
  Scenario: A model the book does not know still settles on the estimate
    Given an id no row carries, checked to be unknown
    When a call to it reports no tokens
    Then it settles on the estimate

  # @test:a_nova_2_lite_call_in_frankfurt_is_priced_at_its_rate_not_the_fallback
  Scenario: A Nova 2 Lite call is no longer priced at the fallback
    Given a call of 1,000 input and 200 output tokens to eu.amazon.nova-2-lite-v1:0
    When it is priced
    Then it costs 1,149 micro-USD, not the fallback's 30,000
