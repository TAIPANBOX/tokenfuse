Feature: The gateway's TLS to its providers is hybrid post-quantum, groups pinned

  The leg from the gateway to a model provider carries the prompts, the
  completions and the provider key. A recording of it made today can be opened
  later by anybody who can break its key exchange, so it is the largest
  harvest-now-decrypt-later surface this repository has. reqwest built that
  leg on ring, which has no ML-KEM, so it was classical X25519.

  @claude 2026-12-05, under the estate post-quantum plan's wave 1: every
  outbound client offers X25519MLKEM768, X25519 and secp256r1, in that order,
  named one by one so a dependency bump cannot move them. Invariant 151.

  # @test:the_gateways_provider_client_negotiates_x25519mlkem768
  Scenario: A provider that speaks the hybrid group agrees it with the gateway
    Given a provider offering X25519MLKEM768 and X25519
    When the gateway sends it a call through its provider client
    Then the provider answers
    And the handshake the provider saw agreed X25519MLKEM768

  # @test:a_provider_that_offers_only_x25519_is_still_reached
  Scenario: A provider that speaks only X25519 is still reached
    Given a provider offering only X25519
    When the gateway sends it a call
    Then the provider answers on X25519

  # @test:a_provider_that_offers_only_secp256r1_is_still_reached
  Scenario: A provider that speaks only secp256r1 is still reached
    Given a provider offering only secp256r1
    When the gateway sends it a call
    Then the provider answers on secp256r1

  # @test:a_provider_that_offers_only_secp384r1_is_not_reached
  Scenario: The pin is exact
    Given a provider offering only secp384r1
    When the gateway sends it a call
    Then no handshake completes and the call is not sent

  # @test:the_groups_are_pinned_in_order
  Scenario: The groups are written out, not taken from a default list
    Given the gateway's TLS provider and its client configuration
    Then both offer exactly X25519MLKEM768, X25519, secp256r1, in that order

  # @test:the_cluster_client_negotiates_x25519mlkem768
  Scenario: The cluster's peer client agrees the hybrid group on its own
    Given a TLS server offering X25519MLKEM768 and X25519
    And no node server has run in this process
    When the cluster client calls it
    Then the server saw X25519MLKEM768 agreed

  # @test:the_cluster_server_agrees_x25519mlkem768
  Scenario: A cluster node agrees the hybrid group
    Given a node serving HTTPS
    When a client offering X25519MLKEM768 and X25519 connects
    Then the client saw X25519MLKEM768 agreed

  # @test:the_cluster_server_offers_no_group_outside_the_pin
  Scenario: A cluster node offers no group outside the pin
    Given a node serving HTTPS
    When a client offering only secp384r1 connects
    Then no handshake completes

  # @test:an_mtls_peer_with_its_certificate_is_answered_and_one_without_is_refused
  Scenario: Mutual TLS still admits a peer with its certificate and only that peer
    Given a node serving mutual TLS under a cluster CA
    When a peer presents a certificate that CA signed
    Then it is answered
    And a peer presenting none is refused

  # @test:rustls_on_aws_lc_rs_has_no_secp384r1mlkem1024_group
  Scenario: The CNSA 2.0 hybrid group is measured, not assumed
    Given the rustls and aws-lc-rs this lockfile pins
    Then neither names the SecP384r1MLKEM1024 codepoint 0x11ed
    And aws-lc-rs offers pure ML-KEM-1024

  # @test:an_ml_dsa_87_provider_certificate_is_verified
  Scenario: A provider certificate signed with ML-DSA-87 is verified
    Given a provider whose certificate and handshake signature are ML-DSA-87
    When the gateway sends it a call
    Then the provider answers
