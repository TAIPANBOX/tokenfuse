# Recorded Bedrock Converse answers

Fourteen cases recorded on 2026-12-16 from `bedrock-runtime.eu-central-1.amazonaws.com`
with model `eu.amazon.nova-2-lite-v1:0`, using a Bedrock API key (bearer token). Each case is
`NAME.meta.json` (operation, model id, request, status, response headers) and the raw body in
`NAME.response.json`, or `NAME.response.bin` for an event stream. No account number, ARN or key is
in them (checked before they were copied here).

They are test data: the decoder, the usage reader and the relay are checked against bytes this
repository did not write. What they show that the published service model does not:

- `usage` repeats the cache counts under a second name (`cacheReadInputTokenCount` beside
  `cacheReadInputTokens`, `cacheWriteInputTokenCount` beside `cacheWriteInputTokens`) and adds
  `serverToolUsage`. Each is counted once.
- Stream payloads carry a padding member `p`.
- An unknown request member is ignored by Bedrock (`error-unknown-field` is a 200).
- `x-amzn-errortype` arrives as `Name:http://internal.amazon.com/...`; the name is the part before
  the colon. A 403 body names its message `Message`, a 400 body `message`.

`crates/gateway/src/eventstream.rs` also carries byte vectors from botocore's
`tests/unit/test_eventstream.py` (commit d8c99a3dc211), Apache License 2.0, Copyright 2018
Amazon.com, Inc. or its affiliates; its notice sits above them in that file.
