Feature: A reason with a sign outside ASCII is a header, not a panic

  Measured 2026-12-10 on a home-lab run in shadow mode: the context-growth
  detector's reason read "context grew >= 2.0x", written with the sign, the
  sign is not legal in an HTTP header value, and the response builder failed
  after the provider had been paid.

  @claude 2026-12-10, the shape asked for: no panic, and a cut at a character
  boundary. Invariant 162.

  # @test:a_shadow_would_block_reason_with_a_non_ascii_sign_is_a_header_not_a_panic
  # @test:a_streamed_shadow_would_block_reason_with_a_non_ascii_sign_is_a_header_too
  Scenario: A shadow would-block reason is named on the answer in legal text
    Given a run in shadow mode whose context grows at least twice for two steps
    When the third call is answered, buffered or streamed
    Then the answer is 200 and x-fuse-would-block names the reason in ASCII

  # @test:an_enforced_growth_block_keeps_its_reason_in_the_body
  Scenario: An enforced block keeps the original reason in its body
    Given the same run in enforce mode
    When the third call is refused with 402
    Then the JSON body carries the reason as the detector wrote it

  # @test:header_text_writes_known_signs_out_and_never_splits_a_character
  # @test:header_text_always_yields_a_legal_header_value_across_a_sweep
  Scenario: Header text is always legal and never cut inside a character
    Given any string, including wide characters, controls and a very long one
    When it is made into header text
    Then it is visible ASCII, at most 512 characters, and cut only between characters
