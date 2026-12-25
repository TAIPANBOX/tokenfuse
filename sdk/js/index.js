"use strict";

/**
 * TokenFuse JS/TS SDK — thin helpers to route an agent's LLM calls through the
 * TokenFuse gateway. TokenFuse is a drop-in proxy: point your provider client at
 * the gateway and attach a few `X-Fuse-*` headers.
 *
 * Pure, dependency-free. Mirrors the Python SDK's helpers.
 */

const DEFAULT_GATEWAY = "http://127.0.0.1:4100";

/** Base URL to hand to a provider client's `baseURL`. */
function gatewayUrl(gateway = DEFAULT_GATEWAY) {
  return gateway.replace(/\/+$/, "");
}

/** Full URL of the Anthropic-style messages endpoint. */
function messagesUrl(gateway = DEFAULT_GATEWAY) {
  return `${gatewayUrl(gateway)}/v1/messages`;
}

/**
 * Full URL of the OpenAI-style chat completions endpoint (the OpenAI door,
 * `TOKENFUSE_WIRE=openai`). One gateway process serves one wire shape.
 */
function chatCompletionsUrl(gateway = DEFAULT_GATEWAY) {
  return `${gatewayUrl(gateway)}/v1/chat/completions`;
}

/**
 * `baseURL` for an OpenAI-compatible client: the OpenAI SDK appends
 * `/chat/completions` itself, so the gateway root plus `/v1`. The Anthropic SDK
 * appends `/v1/messages` and takes `gatewayUrl()` unchanged.
 */
function openaiBaseUrl(gateway = DEFAULT_GATEWAY) {
  return `${gatewayUrl(gateway)}/v1`;
}

/**
 * Build the `X-Fuse-*` attribution headers for a run. Only `runId` is required,
 * and it is required: a gateway refuses a call it cannot account for with
 * `400 metering_required` unless the operator set `TOKENFUSE_REQUIRE_RUN_ID=0`,
 * which restores the old unmanaged pass-through.
 *
 * @param {string} runId
 * @param {{budgetUsd?: number, taskType?: string, parentRunId?: string, tags?: Record<string,string>}} [opts]
 * @returns {Record<string,string>}
 */
function runHeaders(runId, opts = {}) {
  const { budgetUsd, taskType, parentRunId, tags } = opts;
  /** @type {Record<string,string>} */
  const headers = { "X-Fuse-Run-Id": runId };
  if (budgetUsd !== undefined && budgetUsd !== null) {
    headers["X-Fuse-Budget-Usd"] = String(Number(budgetUsd));
  }
  if (taskType) headers["X-Fuse-Task-Type"] = taskType;
  if (parentRunId) headers["X-Fuse-Parent-Run-Id"] = parentRunId;
  if (tags && Object.keys(tags).length) {
    headers["X-Fuse-Tags"] = Object.entries(tags)
      .map(([k, v]) => `${k}=${v}`)
      .join(",");
  }
  return headers;
}

const agent = require("./agent.js");

module.exports = {
  VERSION: "1.37.0",
  DEFAULT_GATEWAY,
  gatewayUrl,
  messagesUrl,
  chatCompletionsUrl,
  openaiBaseUrl,
  runHeaders,
  AgentTokenError: agent.AgentTokenError,
  createAgentFetch: agent.createAgentFetch,
};
