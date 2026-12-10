Feature: A call through a cloud marketplace is filed under the cloud that invoices it, and its reasoning is named

  A run through the Bedrock door on 2026-12-10 found every gpt-oss row of the
  FOCUS export naming OpenAI as provider, publisher and invoice issuer, while
  AWS sends the invoice, and the reasoning column blank, while about 96 of a
  one-word answer's 97 output tokens were reasoning text. Bedrock names no
  reasoning count: it returns the reasoning as text inside reasoning tags and
  bills it inside the output.

  @decided 2026-12-10: the seller and the invoice issuer come from the
  upstream's configuration, the publisher from the model's vendor, and a
  reasoning count the provider does not report is the gateway's estimate,
  marked as one. Invariant 158.

  # @test:a_bedrock_call_is_filed_under_aws_and_names_its_reasoning
  Scenario: A Bedrock gpt-oss call is sold and invoiced by AWS and published by OpenAI
    Given a gateway whose upstream is Amazon Bedrock's OpenAI-compatible endpoint
    When gpt-oss answers one word with its reasoning in tags, 97 output tokens billed
    Then the export names AWS as provider and invoice issuer and OpenAI as publisher
    And x_tokens_out stays 97 and the cost is the output billed once
    And x_reasoning_tokens is 96 and x_reasoning_basis is estimated

  # @test:a_bedrock_call_is_filed_under_aws_and_names_its_reasoning
  Scenario: A streamed answer whose reasoning tag is split across chunks is read whole
    When the same kind of answer arrives as a stream with the tag cut in pieces
    Then its reasoning share is estimated from the joined text

  # @test:a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai
  Scenario: Both export shapes name the three parties, and an unrecognized seller names the vendor
    Given a row for an Amazon Nova model and a row for gpt-oss, each sold by AWS
    Then Nova is published by Amazon and gpt-oss by OpenAI, in the default and the 1.5 export
    And a row that names no seller names the model's vendor in all three, as before

  # @test:a_bedrock_upstream_is_sold_and_invoiced_by_aws
  Scenario: The seller comes from the upstream's host
    Then a Bedrock host, its FIPS twin and a VPC endpoint name AWS
    And so do Bedrock's OpenAI-compatible Mantle host and a dual-stack runtime host under api.aws
    And so does a Bedrock host in the AWS European Sovereign Cloud

  # @test:the_other_clouds_and_the_vendors_are_named_by_their_hosts
  Scenario: The same mechanism names the other clouds
    Then Vertex AI names Google Cloud, Azure names Microsoft, and the vendors' own APIs name themselves

  # @test:a_host_that_only_looks_like_a_cloud_is_not_one
  Scenario: A host that only looks like a cloud names nobody
    Then a local proxy or a look-alike domain names no seller
    And a non-Bedrock host under api.aws, or api.aws inside another domain, names none either

  # @test:an_unrecognized_upstream_is_warned_about_at_startup
  Scenario: An upstream whose host names no seller is warned about
    Given the upstream is a custom domain and no seller is configured
    Then the gateway warns at startup, naming the host and TOKENFUSE_UPSTREAM_PROVIDER

  # @test:the_operators_name_wins_and_a_bad_one_is_refused
  Scenario: The operator can name the seller, and a name that cannot sit on an invoice is refused
    Given TOKENFUSE_UPSTREAM_PROVIDER names AWS in front of a local proxy
    Then the configured name wins over the host
    And a name with a character outside printable ASCII, or too long, is refused naming the variable

  # @test:the_binary_writes_the_configured_seller_on_every_row
  Scenario: The running gateway writes the seller on every trace row
    Given the binary is started with TOKENFUSE_UPSTREAM_PROVIDER set to AWS
    When one call goes through it to Bedrock's answer
    Then the export of its trace names AWS, OpenAI, AWS and the estimated reasoning

  # @test:a_mistyped_seller_refuses_to_start
  Scenario: A mistyped seller stops the gateway before it listens
    Then the gateway exits 2 naming TOKENFUSE_UPSTREAM_PROVIDER

  # @test:the_invoice_issuer_is_named_apart_only_when_configured
  Scenario: The invoice issuer can be named apart from the seller
    Given TOKENFUSE_UPSTREAM_INVOICE_ISSUER names the legal entity that sends the invoice
    Then InvoiceIssuerName carries that name while ProviderName stays the seller
    And a legal entity's name outside ASCII is accepted
    And unset, the seller issues the invoice, and a control character or an over-long name is refused naming its variable

  # @test:a_think_tag_is_reasoning_too
  Scenario: A think tag is reasoning too
    Given a reasoning model that writes its reasoning inside think tags
    Then that text is reasoning, and a reasoning close inside it is text

  # @test:a_reasoning_sent_in_two_fields_is_counted_once
  Scenario: Reasoning sent in two fields is counted once
    Given a server that copies the reasoning into both reasoning_content and reasoning
    Then the reasoning is counted once, and an empty field is no field

  # @test:the_publisher_is_the_vendor_the_model_id_names
  Scenario: The publisher is the vendor the model id names
    Then openai.gpt-oss names OpenAI, amazon.nova and eu.amazon.nova name Amazon, and google/gemini names Google

  # @test:the_estimate_matches_the_logprob_measurement
  Scenario: The estimate agrees with the one exact measurement
    Given Bedrock's answers with every output token listed
    Then the estimate equals the tokens that were not the answer's own text, 51 of 52 and 39 of 41

  # @test:a_reported_reasoning_count_is_never_replaced_by_an_estimate
  Scenario: A count the provider reports is kept
    Then a reported count, a reported zero included, is the provider's and is never estimated over

  # @test:an_answer_without_reasoning_text_names_no_reasoning
  Scenario: An answer with no reasoning text names no reasoning
    Then the reasoning count stays blank rather than an invented zero

  # @test:the_allow_row_says_whether_its_reasoning_count_was_reported_or_estimated
  Scenario: The trace row says where its reasoning count came from
    Then an estimated count is marked estimated, a reported one reported, and no count no basis

  # @test:the_seller_is_stamped_on_every_row_and_round_trips
  Scenario: The seller is on every row, refusals included, and stays off the Cloud wire
    Then an admitted row and a refused row both carry the seller, and a row that names one keeps it
