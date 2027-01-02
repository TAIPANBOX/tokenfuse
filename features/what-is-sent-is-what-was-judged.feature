Feature: What is sent is what was judged

  A gateway judges a message and then sends it. Whatever it could not read, or did not look
  at, goes no further in a mode that stops, and is noted in one that only watches.
  Invariants 104, 110, 121, 142, 198, 199 and 200.

  # @test:every_message_to_a_tool_server_is_scanned_whole
  # @test:a_card_anywhere_in_a_message_is_masked
  Scenario: A client sends a tool server a message of any kind
    Given a broker that scans for secrets and personal data
    When a call, another request, a notification or an answer carries one in any place
    Then the broker refuses it, or masks it where it is set to mask
    And the server gets nothing that was not judged

  # @test:what_carries_nothing_goes_on_as_it_came
  # @test:a_text_handle_is_judged_and_a_number_is_not
  Scenario: A message with nothing in it to find
    Given a broker with every scanner on
    When a client pings, lists tools and numbers its calls by the time
    Then each message reaches the server as it came

  # @test:a_known_name_in_another_spelling_is_refused
  # @test:a_message_that_does_not_say_what_it_is_is_refused
  # @test:an_answer_is_read_where_a_client_reads_it
  Scenario: Two readers could take one message for two
    Given a message whose known member names are also there in another letter case
    When a client or a tool server sends it
    Then the broker refuses it, and says why

  # @test:the_taint_gate_is_asked_about_everything_a_call_carries
  # @test:arguments_are_judged_by_themselves_whatever_stands_beside_them
  # @test:arguments_too_deep_for_the_question_are_judged_as_left_out
  # @test:each_door_judges_the_same_reading_of_the_arguments
  Scenario: A read after private data carries that data
    Given a run that has read a private file
    When it asks for a page and something of the call holds a secret, however it is encoded
    Then every door refuses the call

  # @test:a_streamed_event_the_gateway_cannot_read_is_refused_after_untrusted_input
  # @test:a_streamed_call_answered_with_one_document_is_judged
  Scenario: A streamed answer has a part the gateway cannot read
    Given a run that has read a web page
    When the model's stream has an event that is no JSON
    Then what came before it is shown, and the rest is refused
    And a run with no untrusted input gets the whole stream as it came

  # @test:what_is_no_call_is_never_held
  Scenario: A stream has comments, an end mark and events of a new kind
    When they come
    Then each goes on at once

  # @test:it_is_refused_where_what_a_call_says_can_stop_it
  # @test:names_that_a_caller_gives_are_its_own
  Scenario: A body names a member twice
    Given a gateway that enforces something
    When a prompt names a member twice, or a known one in another letter case
    Then the caller gets 400 that says what is wrong
    And names inside the caller's own data may differ in letter case

  # @test:a_text_document_beside_the_prompt_is_scanned
  # @test:a_text_is_read_whatever_it_is_called
  # @test:a_forwarded_header_is_scanned
  Scenario: A prompt brings a document
    Given a gateway that masks or blocks personal data
    When a document in base64 is a text with a card number in it, in any encoding
    Then the call is refused, because nothing can be masked there

  # @test:a_document_with_nothing_to_find_goes_on_as_it_came
  # @test:a_large_converse_document_with_backslashes_goes_on
  Scenario: A document has nothing in it to find
    When a clean text comes in any encoding, large or small
    Then it goes on as it came

  # @test:a_tool_is_described_in_one_spelling
  Scenario: A tool is described twice
    When a tool has its description or its schema under a name in another letter case
    Then the call is refused as a body with two readings

  # @test:a_percent_encoded_address_is_read
  # @test:an_address_is_read_as_every_reader_of_it_reads_it
  # @test:a_text_that_is_called_a_sound_or_a_film_is_read
  Scenario: A document is written in an address
    Given a gateway that masks or blocks personal data
    When the address is in percent, or in base64 that it does not name in the usual way
    Then it is read in every way that a provider may read it, and a card in it stops the call

  # @test:a_document_no_scanner_reads_is_refused_where_a_scanner_stops
  # @test:a_document_by_address_is_refused_as_one_sent_whole
  # @test:a_picture_sent_as_a_document_is_one
  Scenario: A document that no scanner reads comes
    Given a gateway that masks or blocks personal data
    When a PDF, a sound, a film, an archive or an office document that is not read whole comes, or one of them by its address
    Then the call is refused and says why, and in shadow it goes on with a note

  # @test:a_pdf_of_printable_bytes_is_a_pdf
  Scenario: A PDF is written in letters only
    Given a gateway that masks or blocks personal data
    When a PDF comes whose text is compressed and then written in letters that can be printed
    Then it is a PDF that no scanner reads, and not a clean text

  # @test:a_file_in_a_conversation_is_named_at_every_turn
  Scenario: A conversation goes on after a file was sent
    Given a gateway that masks or blocks personal data
    When every later turn carries the same file in its history
    Then each refusal says where the file stands, what it is and which setting lets it go on

  # @test:a_picture_goes_on_and_says_so
  # @test:the_switch_opens_known_formats_only
  Scenario: A picture comes
    Given a gateway that masks or blocks personal data
    When a picture comes where a picture is sent
    Then it goes on and the answer says that nobody read it, unless the operator refuses these too

  # @test:a_text_under_image_is_scanned_at_the_converse_door
  # @test:a_tool_result_nobody_read_stops_the_firewall
  # @test:the_firewall_reads_only_what_a_tool_answered
  Scenario: The Converse door is sent media
    When the bytes of a picture or a film are a text with a secret in it
    Then the call is refused, and a film in the result of a tool stops at the firewall

  # @test:a_document_nobody_can_read_is_let_through_in_shadow_only
  Scenario: A document is of no known format and is no text
    Given a gateway that masks or blocks personal data
    When a document comes that is a text in no encoding, or no base64
    Then the call is refused, and in shadow it goes on with a note

  # @test:a_card_is_a_card_however_the_number_is_written
  # @test:an_amount_is_no_card
  Scenario: A card is written as a number with a fraction of zeros or an exponent
    Then it is found, and an amount is not

  # @test:a_secret_behind_an_escape_is_never_quoted
  # @test:what_cannot_be_read_is_not_quoted
  Scenario: The record of a suspected injection quotes the document
    Given a document with a secret written with an escape
    When the gateway records the injection
    Then the quotation does not show the secret

  # @test:a_note_is_written_whatever_the_server_put_in_its_place
  Scenario: A server's answer has something where the broker writes its notes
    When the broker has a note to leave
    Then the note is there
