Feature: Masking works on values

  In mask mode a card, an address or a key is replaced and the rest of the call goes on
  as it was. So the scanner reads the values of the JSON and not its text, and what cannot
  be masked is stopped. Invariant 194.

  # @test:a_masked_prompt_is_the_same_body_but_for_what_was_masked
  # @test:a_masked_openai_prompt_is_the_same_body_but_for_what_was_masked
  Scenario: A prompt holds a card
    Given a gateway that masks PII
    When a prompt holds a card as text, as a number or behind an escape
    Then the provider gets the same prompt with the card replaced, and nothing else changed

  # @test:what_a_scanner_cannot_read_is_let_through_in_shadow_mode_only
  # @test:what_has_too_many_parts_is_let_through_in_shadow_mode_only
  Scenario: A body is over a limit of the scanner
    Given JSON written inside strings of JSON more than eight times over, or of millions of parts
    When a scanner that masks or blocks meets it
    Then the call is refused
    But a scanner in shadow mode lets it through and says that it was not read to its end

  # @test:a_prompt_that_is_not_one_json_document_is_let_through_in_shadow_mode_only
  Scenario: A prompt is not one JSON document in UTF-8
    Given a gateway with a scanner that masks or blocks
    When a prompt comes in another encoding, as plain text or as two documents
    Then it is a malformed request: the caller gets 400 with that reason and the provider nothing
    And no record says that DLP blocked something
    But a scanner in shadow mode sends it as it came and says that it was not read to its end

  # @test:a_prompt_that_cannot_be_masked_is_refused_and_recorded
  # @test:a_prompt_blocked_for_pii_is_recorded_as_one_blocked_for_a_secret
  Scenario: A prompt is refused
    Given a gateway that masks or blocks
    When a prompt is blocked, or cannot be read, or what was found in it cannot be masked
    Then the caller gets 403 and the provider gets nothing
    And the refusal is one row in the trace and one event on the bus

  # @test:arguments_are_masked_whatever_a_card_is_written_as
  # @test:a_call_whose_arguments_cannot_be_masked_is_not_made
  # @test:a_card_written_as_a_number_is_a_finding_when_pii_blocks
  Scenario: The arguments of a tool call hold a card
    Given a broker that masks PII
    When an agent calls a tool with a card in its arguments
    Then the tool gets the arguments with the card replaced, or the call is not made

  # @test:an_answer_is_masked_whatever_a_card_is_written_as
  # @test:an_answer_that_cannot_be_masked_is_withheld_and_says_that_the_call_ran
  # @test:the_id_of_a_call_is_never_masked_or_judged
  Scenario: The answer of a tool holds a card
    Given a broker that masks PII
    When a tool answers with a card in it, whole or as a stream
    Then the agent gets the answer with the card replaced
    Or a refusal that says the call has run and its answer is withheld

  # @test:no_part_of_a_private_key_goes_to_the_model_in_mask_mode
  # @test:no_part_of_a_private_key_comes_back_from_a_tool
  # @test:a_key_cut_short_does_not_take_the_field_after_it
  Scenario: A private key
    Given a scanner that is on
    When a prompt or a tool's answer holds a private key
    Then neither its body nor its last line goes on

  # @test:a_text_that_mentions_a_key_keeps_the_words_after_it
  Scenario: A text only mentions a private key
    Given a scanner that masks secrets
    When a text names the first line of a private key and goes on in plain words
    Then the line is replaced and the plain words go on

  # @test:each_scanner_of_a_prompt_does_its_part_whatever_the_other_is_set_to
  # @test:each_scanner_of_the_arguments_does_its_part_whatever_the_other_is_set_to
  # @test:each_scanner_of_an_answer_does_its_part_whatever_the_other_is_set_to
  Scenario: A secret and a card stand in the same place
    Given both scanners, each set to any of its modes
    When a call holds a token with a card in it
    Then each scanner masks, stops or reports what it found as if it were alone
    But where both mask, the mask of the secret stands for both

  # @test:a_card_that_a_secret_covers_in_part_is_never_quoted_in_part
  # @test:nothing_hidden_is_quoted_wherever_the_edge_of_the_excerpt_falls
  # @test:a_private_key_is_never_quoted_by_its_body
  # @test:nobody_masks_raw_text_by_hand
  Scenario: A suspected injection is quoted in the record
    Given a document with an order to the agent, a private key and a card
    When the record quotes the order
    Then no part of the key or of the card is in the quotation, wherever it is cut
