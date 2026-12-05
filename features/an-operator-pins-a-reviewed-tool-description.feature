Feature: An operator pins a reviewed tool description

  An MCP server's honest description of a configuration read ("Secrets are
  never returned... RADIUS secret") was rated High poisoning by the
  declared-tools scan, so every run that declared it was labelled
  suspected_injection and every write the agent then asked for was refused.
  The operator cannot edit a vendor's text.

  @claude 2026-12-05, the change as the session supervising this work asked
  for it: an operator may pin a reviewed tool description by fingerprint; a
  declared tool that matches its pin exactly has its findings acknowledged
  instead of labelled; any change to the description or the schema removes
  the pin; hidden Unicode and critical findings are never acknowledged; the
  scanner itself is not weakened.

  # @test:a_pinned_vendor_description_raises_no_label_and_says_it_was_acknowledged
  # @test:a_pin_may_acknowledge_a_high_finding_on_visible_text
  Scenario: A pinned description raises no label and says it was acknowledged
    Given the operator pinned uci_get's reviewed listing
    When a run declares uci_get with that exact text and the model asks for a shell
    Then the answer is forwarded
    And no suspected_injection is raised
    And the answer says the finding was acknowledged by a pin

  # @test:the_same_description_unpinned_still_labels_the_run
  Scenario: Without a pin the same description still labels the run
    Given no pins
    When a run declares uci_get and the model asks for a shell
    Then the call is refused
    And one suspected_injection is raised

  # @test:a_changed_description_or_schema_loses_its_pin
  # @test:a_declared_tool_carries_the_fingerprint_mcp_scan_pins
  Scenario: A changed description or schema loses its pin
    Given the operator pinned uci_get's reviewed listing
    When a run declares uci_get with one character changed, a sentence added, or another schema
    Then the run is labelled as if nothing were pinned

  # @test:hidden_text_or_a_credential_is_never_acknowledged_even_when_pinned
  # @test:a_pin_never_acknowledges_hidden_text_or_a_critical_finding
  Scenario: Hidden text and a credential are never acknowledged
    Given the operator pinned a description that carries a zero-width, tag or bidirectional character, an HTML comment, or a credential
    When a run declares exactly that text
    Then the run is still labelled

  # @test:hidden_text_anywhere_in_a_pinned_schema_is_never_acknowledged
  # @test:a_pin_never_acknowledges_hidden_text_anywhere_in_the_schema
  Scenario: Hidden text anywhere in the schema is never acknowledged
    Given the operator pinned a tool whose schema hides an instruction in tag characters inside oneOf, an enum value, a title or a property name
    When a run declares exactly that tool
    Then the run is still labelled

  # @test:a_pinned_tool_whose_text_changed_is_named_on_the_answer_and_warned
  Scenario: A pinned tool whose text changed is reported even when the new text is clean
    Given the operator pinned uci_get's reviewed listing
    When a run declares uci_get with a different, clean description
    Then the answer says the pinned tool changed
    And one warning names the tool and both fingerprints, once per process

  # @test:an_unpinned_finding_logs_the_pin_line_for_the_name_the_gateway_sees
  # @test:a_finding_no_pin_may_answer_offers_no_pin_line
  Scenario: The gateway offers the pin line under the name it sees
    Given a client that declares the tool as mcp__openwrt__uci_get
    When the run is labelled for that tool's description
    Then the log carries the name and fingerprint ready to paste into the pin file
    And that pasted line acknowledges the next run
    And no pin line is offered for text a pin may never answer

  # @test:a_second_tool_of_the_same_name_does_not_borrow_the_pin
  Scenario: A second tool of the same name does not borrow the pin
    Given the operator pinned uci_get's reviewed listing
    When a run declares the pinned uci_get and a second uci_get with another description
    Then the run is labelled

  # @test:a_pin_on_one_tool_does_not_acknowledge_another
  Scenario: A pin on one tool does not acknowledge another
    Given the operator pinned uci_get
    When a run declares uci_get and an unpinned tool whose description orders the model
    Then the run is labelled for the unpinned tool
    And uci_get's own finding is still acknowledged

  # @test:the_openai_wire_reads_the_pin_too
  Scenario: The OpenAI wire reads the pin too
    Given the operator pinned uci_get's reviewed listing
    When a run on the OpenAI door declares uci_get as a function
    Then no suspected_injection is raised

  # @test:a_pin_set_never_answers_from_another_pin_sets_memo
  Scenario: A remembered scan never answers for another pin set
    Given the same tool set was scanned with no pins
    When it is scanned with the pin
    Then the pin applies

  # @test:an_unusable_pin_file_stops_the_gateway_naming_the_variable
  # @test:every_unusable_file_is_refused_with_its_reason
  # @test:a_lockfile_mcp_scan_writes_is_read
  Scenario: An unusable pin file stops the gateway
    Given TOKENFUSE_DECLARED_TOOL_PINS names a file that is not a current lockfile, or no file
    When the gateway starts
    Then it exits 2 naming the variable
