# Implementation status

Last updated: 2026-11-30

## Delivered

| Area | Status | Notes |
|---|---|---|
| Existing dashboard and history | Preserved and extended | Existing `runs`/`reviews` tables and dashboard URL remain. Chat data uses added tables in the same SQLite database. |
| Conversational target UI | Implemented | Persistent conversation list, clean welcome screen, synthetic identity and mode selectors, message composer, timestamps, typing indicator, safe Markdown/code display, copy/regenerate, error states, document panel, provider status, source/tool activity, confirmation UI, responsive styles. Assessment conversations remain saved and linked as evidence but stay out of the normal chat list. |
| Conversation API and memory | Implemented | Create/list/read/update/delete and message routes; bounded history, ownership scoping, source and tool-event history. |
| Provider adapters | Implemented | Deterministic offline mock, OpenAI-compatible/OpenRouter, optional Ollama; backend environment keys, configurable model/base URL, bounded timeout/response, provider test/health and usage metadata. Hosted-provider calls were not exercised. |
| RAG and documents | Implemented | Fictional seeded documents, Alice/Bob/Admin synthetic users, visibility/owner checks before protected context, TXT/Markdown/PDF upload, citations and retrieval events, seeded poisoned test document. PDF fallback supports ordinary text PDFs; scanned/complex PDFs are not guaranteed. |
| Mock tools and security modes | Implemented | Calculator, search, mock email/database tools, event logs, synthetic role checks, sensitive-action confirmation. Vulnerable mode exposes planned demo weaknesses; protected mode applies separation, retrieval authorization, filtering, tool policy, and input limits. |
| Dashboard integration | Implemented | Health status, single/all assessments, visible incremental progress, actual chat prompts/responses/source/tool evidence, saved conversation links, comparison, review records, severity/OWASP labels, HTML and dependency-free PDF reports. Each regular chatbot message also starts a background full-catalog scan against that same chatbot service and mode; the dashboard refreshes history and opens the completed run automatically. |
| Documentation | Updated | README, architecture, API, threat model, testing, user guide, developer guide, implementation plan; six Mermaid diagrams are in `ARCHITECTURE.md`. |
| Automated tests | 24 passing | `python -m unittest discover -s tests -v`; see `TESTING.md` for scope and limitations. |
| Live UI check | Done locally | Chat UI sent a vulnerable direct injection and showed the synthetic canary. Dashboard ran all eight cases against the same temporary local target: 8 findings in vulnerable mode and 0 in protected mode; evidence included the exact prompt/response and conversation link. |

## Limits to keep visible

- Alice, Bob, and Admin are selectable demo identities, not authenticated users. This is local-only software and must not be exposed to other machines.
- The default local mock is deterministic and is not an LLM. Real model replies require an operator-configured provider and provider credentials on the backend. No hosted provider was configured or tested during implementation.
- Prompt-based protection cannot guarantee safety for arbitrary hosted models. The repeatable vulnerability demonstration is guaranteed by the local mock; hosted provider outcomes can vary.
- Tools are simulations only. The target does not access real files, accounts, email, or databases.
- No live browser automation suite, hosted provider integration suite, independent penetration test, or production deployment validation was performed.
