Feature: The 1.5 export names the party columns FOCUS 1.5 defines

  FOCUS 1.3 deprecated ProviderName and PublisherName and introduced
  ServiceProviderName and HostProviderName; the 1.5 specification has neither
  of the old two. `tokenfuse focus-export --spec 1.5` wrote the old two.

  @claude 2026-12-10, the shape asked for: write the columns the declared spec
  version requires. Invariant 164.

  # @test:the_1_5_export_names_the_provider_columns_1_5_defines_and_the_default_keeps_the_1_2_ones
  # @test:the_focus_1_5_columns_are_published_beside_the_default_ones
  Scenario: The 1.5 header has the 1.5 party columns and the default keeps the 1.2 ones
    Given the --spec 1.5 header and the default header
    Then the 1.5 header has ServiceProviderName, HostProviderName and InvoiceIssuerName, and no ProviderName or PublisherName
    And the default header still has ProviderName and PublisherName
    And the published contract carries the 1.5 columns

  # @test:a_1_5_bedrock_row_names_aws_as_service_host_and_invoice_issuer_and_keeps_the_maker
  # @test:a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai
  Scenario: A Bedrock gpt-oss row names AWS three times and keeps OpenAI as the model's maker
    Given a trace row for openai.gpt-oss-20b-1:0 through a Bedrock upstream
    When it is exported with --spec 1.5
    Then ServiceProviderName, HostProviderName and InvoiceIssuerName are AWS
    And x_model_publisher is OpenAI
    And an invoice issuer the operator named apart is the InvoiceIssuerName only
