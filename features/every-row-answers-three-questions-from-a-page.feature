Feature: Every row of the price book answers three questions from a vendor page

  The price book is said to answer, for every route, when the rate ends,
  where calls go after the model retires, and the shortest prompt the
  platform caches. A row whose answer is "none" read the same as a row
  nobody had checked, and four of those answers were wrong: a shutdown
  booked as a reroute, retirements with no replacement where the vendor
  names one, and Claude on Bedrock and Google Cloud listed as not retiring
  while both had published dates.

  The ask: every row answers all three from the vendor's page, read in full
  on a named day, never with a guessed date; where a page gives no number,
  the row says what the page says instead; and a check fails when a row
  lacks any of the three.

  # @test:every_row_answers_all_three_questions_from_a_page
  Scenario: A row added without a page behind one of its answers fails the check
    Given the shipped price book
    When every row is checked for its three answers
    Then each answer names the vendor page and the day it was read, 2026-12-10
    And only the three illustrative rows, which name no platform, answer with a note alone

  # @test:every_row_answers_all_three_questions_from_a_page
  Scenario: A row with no cache-floor number says what the vendor's page says instead
    Given gpt-4o, whose vendor states no minimum for models before GPT-5.6
    And openai.gpt-oss-120b, which Bedrock's prompt-caching table does not list
    And deepseek-v4-pro, kimi-k3 and glm-5.3, whose vendors cache automatically
    When their cache floors are read
    Then each carries no number and a note saying why, beside the page it came from

  # @test:answers_are_published_beside_the_rates
  Scenario: The three answers are published beside the rates
    When the price book's constants are generated
    Then each priced id has its answers, with the page and the day behind each

  # @test:retirements_are_the_vendors_written_out_by_hand
  Scenario: A shutdown is a refusal with its replacement, not a reroute
    Given gemini-3.1-flash-lite, which the Gemini API shuts down on 2027-05-07
    When the book is asked where its calls go after that date
    Then they are refused, and gemini-3.5-flash-lite is the recommended replacement

  # @test:retirements_are_the_vendors_written_out_by_hand
  Scenario: Claude on Bedrock and Google Cloud retires on the cloud's own dates
    Given Sonnet 4.5 and Opus 4.5 under their Bedrock and Google Cloud ids
    When the book is asked when they retire
    Then Bedrock's say 2027-04-08 and 2027-05-23, each replaced by the newer model under the same profile prefix
    And Google Cloud's say 2026-12-08 (replaced by Sonnet 4.6) and 2027-01-22

  # @test:retirements_are_the_vendors_written_out_by_hand
  Scenario: A retired model names the replacement its vendor lists
    Given o1 and gpt-4.1-nano, shut down on 2026-10-23, and Claude Sonnet 4.5, retired on 2026-11-30
    When the book is asked what replaces them
    Then it names gpt-5.6-sol, gpt-5.6-luna and claude-sonnet-5-5

  # @test:retirements_are_the_vendors_written_out_by_hand
  Scenario: An OpenRouter id follows OpenRouter's catalogue, not the model vendor's
    Given openai/gpt-4o and openai/gpt-4.1-nano, whose expiration_date OpenRouter publishes as null
    And openai/o1, which OpenRouter's catalogue no longer lists
    When the book is asked when they retire
    Then the first two are not announced and openai/o1 is refused, replaced by openai/gpt-5.6-sol
