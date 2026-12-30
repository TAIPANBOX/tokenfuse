Feature: A door acts only on what the scanner is sure of

  @decided 2026-12-30: personal data of many countries is found by one scanner,
  and a number that may as well be a business one is recorded and not hidden.
  Invariant 201.

  # @test:a_medium_finding_only_records_whatever_the_door_says
  # @test:a_high_finding_acts_no_further_than_its_ceiling
  Scenario: A doubtful number is a line on the record
    Given a finding of level medium at a door in block
    Then the door records it and the call goes on as it came
    And a sure finding goes no further than the mode of its own pack

  # @test:a_word_beside_a_number_never_makes_it_less
  Scenario: A word beside a number never makes it less
    Given a config that gives a card less beside the word "card" than without it
    Then the config is refused when it is read

  # @test:only_a_word_of_its_own_makes_a_number_act
  # @test:a_shared_word_does_not_displace_one_of_its_own
  Scenario: A word every form has does not stop a call
    Given a ten-digit number beside "national id"
    Then it is recorded, and with a word of its own country beside it it is acted on

  # @test:a_mark_that_shows_nothing_is_not_there
  # @test:a_character_of_no_width_hides_neither_a_number_nor_its_edge
  Scenario: A character nobody sees hides no number
    Given a card number with characters of no width inside it
    Then it is a card, and all of it is masked

  # @test:a_refusal_never_repeats_a_value
  Scenario: A refused config keeps its values to itself
    Given a config with an address where the name of a kind should be
    Then the reason says where it is wrong and does not have the address

  # @test:a_prompt_with_a_persons_number_is_treated_as_the_file_says
  # @test:an_answer_of_a_tool_is_treated_as_the_file_says
  # @test:a_call_of_a_tool_is_treated_as_the_file_says
  Scenario: An operator turns a country on
    Given a gateway and a broker with a file that turns on one country
    When a prompt, a call or an answer has a personal number of it beside its own word
    Then the door does the weaker of what its mode and the file say
    And with no file the text goes on as it came

  # @test:a_number_the_door_is_not_sure_of_is_recorded_and_goes_on
  # @test:the_broker_masks_what_it_is_sure_of_and_records_the_rest
  Scenario: A person's number and a company's in one text
    Given a door that masks
    When a text has both
    Then the person's number is masked, and the company's is recorded and stays

  # @test:a_pii_config_that_cannot_be_read_stops_the_process
  Scenario: A file that cannot be used
    Given a file that names a country nobody knows
    When the gateway or the broker starts
    Then it refuses to, and says which variable and why
