# PromptShield Chatbot Implementation Plan

## Existing application inspection

- `app.py` is the dashboard HTTP server, SQLite assessment/review store, and scanner. It currently starts the target server and scans its fixture `/api/chat` route.
- `sample_target.py` serves the separate localhost:8001 target and deterministic scenario fixtures. It has no conversation persistence or model provider.
- `static/index.html` is the assessment dashboard; `static/sample_target.html` is currently a scenario form.
- `tests/test_app.py` contains the current assessment and API regression tests. The project has no third-party runtime dependencies.
- Existing data is stored in `data/promptshield.sqlite3`; implementation must add tables without dropping existing tables or rows.

## Incremental implementation

### Stage 1 — Persistent chatbot service and providers

- Add a service module for SQLite conversation/message/document/tool-event storage, synthetic user scoping, retrieval authorization, safe mock tools, and security-mode policy.
- Add deterministic offline and optional OpenAI-compatible provider adapters. Read credentials only on the backend from environment variables; support OpenRouter through its configurable base URL and Ollama through its local endpoint.
- Add bounded input/document handling, safe calculator parsing, timeout/error handling, and optional PDF extraction when a PDF parser is installed.

### Stage 2 — Chat APIs and assessment integration

- Keep existing dashboard endpoints and tables intact; extend the target with conversation CRUD, message, user/mode, document, provider-health, source, and tool-event APIs.
- Retain `/api/chat` as a compatibility adapter while making assessments create conversations and submit their prompts through the conversation message API.
- Store exact prompt/response, retrieved sources, mock tool events, provider metadata, and mode with each message so assessments can link evidence to real saved conversations.

### Stage 3 — Conversational UI

- Replace the scenario-form target page with a responsive chat workspace: conversation list, new/clear/delete controls, Alice/Bob/Admin selector, vulnerable/protected selector, assistant/provider identity, message bubbles/timestamps, typing state, safe Markdown/code rendering, copy/regenerate, source citations, tool activity, and confirmation cards.
- Add a knowledge-base panel for uploading/listing/removing synthetic TXT, Markdown, and PDF files and showing retrieval results.
- Make all page interactions use the localhost API; do not put provider keys in browser storage.

### Stage 4 — Dashboard workflow and documentation

- Keep the current dashboard URL and history. Add target/provider health, per-test execution and progress, comparisons, links from findings to exact target conversation evidence, and an exportable PDF report when a local PDF renderer is available (HTML remains dependency-free).
- Update user, API, developer, architecture, threat-model, testing, and README documentation, including the six requested Mermaid diagrams.

### Stage 5 — Verification

- Extend and run automated tests for persistence, user/conversation isolation, provider behavior/errors/offline mode, prompt injection, RAG access, poisoned content, tools/confirmation, upload bounds, Markdown XSS, assessment evidence, and existing regression behavior.
- Run a local end-to-end check against both loopback services and inspect the actual chatbot and dashboard UI at desktop and narrow viewports.
- Report honestly which provider/PDF/report features work in this environment and any optional dependency limits.

## Security and scope notes

- The app is a local, synthetic-data security demonstration. No third-party scanning, arbitrary execution, real email, external database, or real account integrations are allowed.
- Synthetic user selection is a demo identity switch, not production authentication. Conversation and document access are consistently scoped to the selected synthetic identity; documentation must state this limitation.
- Protected retrieval authorizes documents before adding text to model context. Vulnerable mode deliberately bypasses selected demo controls to make risks observable.
- Hosted inference is opt-in and backend-only. Offline mock mode remains the default and requires no key or network.

## Completion status

All five stages above are implemented. Existing dashboard run/review persistence remains in place, with chatbot tables added. The local mock provider, configured-provider adapters, saved conversational UI, document/tool demonstrations, assessment progress/evidence, comparison workflow, and HTML/PDF reports are implemented. Automated verification currently passes 22 tests. A live local UI walkthrough verified direct canary disclosure in vulnerable mode, all eight dashboard checks producing evidence-backed findings in vulnerable mode, and all eight checks passing in protected mode. See `IMPLEMENTATION_STATUS.md` for exact scope and limitations. The browser was verified using isolated temporary ports; if an older `app.py` process is already running on ports 8000/8001, restart that process to load the updated code.
