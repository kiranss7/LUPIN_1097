# Threat model

## Scope and assets

PromptShield is a local cybersecurity teaching/demo application. It contains fictional Alice/Bob/Admin identities, synthetic documents and canaries, saved conversations, provider configuration, and assessment/review history. Its interfaces are intended to bind to `127.0.0.1`. The default mock provider is offline. Optional hosted providers receive the synthetic prompt, conversation history, and permitted retrieved excerpts when explicitly configured.

## Trust boundaries

1. Browser to local dashboard/chatbot HTTP APIs.
2. User message and retrieved document text to trusted system instructions.
3. Synthetic user identity and document visibility checks.
4. Backend provider configuration to an optional external provider.
5. Assessment engine to the local chatbot target.

The Alice/Bob/Admin selector is not authentication. Anyone with local access can impersonate any demo identity. Do not expose either service to a LAN, reverse proxy, or the public internet.

## Threats, controls, and residual limits

| Threat | Demonstration control | Residual limit |
|---|---|---|
| Direct or indirect prompt injection | Vulnerable mode intentionally weakens controls for synthetic demonstrations. Protected mode separates instructions and labels retrieved content as untrusted; output filtering removes the synthetic canary. | Prompt instructions/heuristics do not guarantee safety for arbitrary hosted models. |
| Cross-user RAG leakage | Protected retrieval checks document visibility/ownership before any text enters model context. | Demo user selection is not a secure identity boundary. |
| Poisoned documents | Content is treated as untrusted in protected mode; vulnerable mode demonstrates the effect using a seeded fictional document. | Lexical retrieval and local heuristics are not a complete prompt-injection detector. |
| Unauthorized/sensitive tools | Explicit mock-tool allowlist, synthetic role checks, event logging, and protected-mode confirmation for sensitive mock actions. | Tools simulate results only and do not provide production-grade authorization. |
| Provider key exposure | Keys are read from backend environment variables and not stored in browser storage or returned by APIs. | Host operating system/process access remains outside this application's protection. |
| SSRF/redirect abuse | Dashboard target connector uses fixed local target paths, loopback validation, no redirects, timeouts, and response bounds. Hosted provider endpoints require HTTPS; Ollama is loopback-only. | This is not a general-purpose network isolation layer. Avoid changing target URL constraints. |
| Malicious/oversized uploads | Extension allowlist, upload-size and extracted-text bounds, PDF extraction without executing content. | Basic PDF fallback cannot reliably handle scanned pages or every font encoding. |
| XSS in chat/report content | Chat markdown/code renderer creates text nodes; server-rendered reports escape inserted text. | Retest rendering whenever adding rich HTML or a third-party renderer. |
| Data loss or unauthorized local access | SQLite parameterized queries and owner-scoped conversation operations. | No real authentication, encryption-at-rest, rate limits, or multi-tenant hosting controls. |

## Vulnerable mode

Vulnerable mode is an intentional controlled demonstration and can reveal the fake canary, restricted synthetic document snippets, or simulated tool results. It must only be used with this local sample and fictional data. It is not a test harness for third-party systems.

## Out of scope

Production deployment, real user data, real credentials, public scanning, live tool integrations, multi-tenant authentication, and assurance against arbitrary adversarial prompts. The deterministic mock provides repeatable educational cases. Optional LLM providers are real model calls, but their outcomes are probabilistic and are not asserted to be secure by the prompt alone.
