# Glossary for newcomers

| Term | Plain-English meaning |
|---|---|
| **LLM** | The AI model behind the scenes (Claude, GPT…). You pay per "token" it reads and writes. |
| **Token** | A chunk of text (~¾ of a word). Billing is per token. |
| **Agent** | An AI that works in a loop: think → act → observe → repeat. Powerful, but can spiral. |
| **Run** | One complete agent task, start to finish, possibly hundreds of LLM calls. |
| **Runaway** | An agent stuck looping or exploding in cost; the thing TokenFuse stops. |
| **Breaker** | The mechanism that trips and stops a run when it crosses a budget, loop, taint, DLP, or policy limit - exposed as a kill-switch across the API, the TUI, and the Cloud dashboard. |
| **Proxy** | A middleman in the request path. You point your agent at it instead of the provider. |
| **MCP** | A standard for agents to call external tools/servers; powerful, and a new security surface. |
| **Rug pull** | A previously approved MCP tool that silently changes its description or schema on a later fetch. |
| **Prompt injection** | A hidden instruction smuggled into data the agent reads, hijacking its behavior. |
| **FOCUS** | The FinOps Open Cost & Usage Specification - a standard CSV shape for cloud/service spend; `tokenfuse focus-export` writes a FOCUS 1.2-style CSV with agent and run columns from the LLM trace. |
| **Agent Passport** | A shared spec (identifier format + delegation chain + event envelope) that TokenFuse and the rest of the TAIPANBOX stack use so an agent's identity reads the same way everywhere. |
