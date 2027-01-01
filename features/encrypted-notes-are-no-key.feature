Feature: The encrypted notes of a model are not taken for a key

  A reasoning model's notes come to the agent encrypted, as long random text, and
  the agent sends them back with every turn. The short prefix of a key stands in
  such a text by chance, so a long conversation was refused as one that leaks a
  key. The notes are still read, since a real key can be put into them.

  @decided 2027-01-01: close the whole class of the fault, skip no field for it.
  Invariant 202.

  # @test:the_encrypted_notes_of_a_model_go_on_and_a_key_in_them_does_not
  Scenario: The notes go on as they are, and a key put into them stops the call
    Given the secret scan in mask or block mode
    When an agent sends back encrypted notes that hold the prefix of a key by chance
    Then the prompt is forwarded and not a byte of it is changed
    But when somebody put a whole key into the notes, block mode refuses the call with 403

  # @test:random_base64url_has_no_key_in_it
  Scenario: Eight million letters of random text hold no key
    Given random base64url in which the prefix stands many times
    When it is scanned for secrets and for personal data
    Then nothing is found

  # @test:a_key_that_stands_apart_is_found
  Scenario: A key where people and programs write one is found
    Given the keys of every vendor the scanner knows
    When one stands at the start of a line, in quotes, after "=", ":" or a word of another alphabet
    Then it is found, from its first letter to its last
