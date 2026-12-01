# Security limitations

- Assessment results are observations from a separate local deterministic sample target, not a real model or an external AI service.
- RAG documents, user identities, and tool executions are synthetic/mock behavior; no vector database or real agent tools are connected.
- API is unauthenticated and intended for single-user localhost use only.
- Local HTTP has no TLS; do not bind it to a network interface.
- No live hosted provider, Ollama, provider health check, or API secret configuration exists.
- The scanner accepts loopback targets only; target registration is not a general purpose connector.
- Imported tests are checked but cannot execute or appear in the built-in suite.
- No PDF report, immutable cryptographic audit chain, reviewer role enforcement, run cancellation, or test-level progress stream.
- OWASP labels are indicative and should be checked against the linked project taxonomy before relying on them.
- No dependency vulnerability scan, external penetration test, or production readiness review was run.
