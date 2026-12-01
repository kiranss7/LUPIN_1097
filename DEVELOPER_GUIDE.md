# Developer guide

## Layout

- `app.py`: existing dashboard HTTP server, target connector, assessment catalog and detectors, progress jobs, SQLite assessment/review persistence, and HTML/PDF reports.
- `sample_target.py`: loopback chatbot HTTP API and static UI server.
- `chatbot.py`: chatbot SQLite schema and operations, retrieval, user/mode policies, mock tools, provider adapters, and response assembly.
- `static/index.html`: security dashboard UI.
- `static/sample_target.html`: conversational chatbot UI.
- `tests/`: standard-library `unittest` suites for the assessment server and chatbot API.

Both services use the same configured SQLite file, but maintain separate table groups. Existing assessment and human-review tables are retained. Conversations store their owner and bounded history; every read or mutation checks the selected synthetic user. This is a local demonstration identity selector, not real authentication.

## Extend safely

- Keep targets and listeners loopback-only. Do not add arbitrary URLs, shell execution, filesystem tools, or real email/database connections.
- Add catalog cases in the assessment registry and detectors based on returned status, assistant text, source metadata, and tool events. Keep the case ID for display and organization, not as evidence of a finding.
- When changing the target API, update `API_DOCUMENTATION.md` and exercise it through the actual HTTP handler tests.
- Do not put unauthorized document text into provider context. Keep retrieved excerpts clearly labeled as untrusted data.
- Keep provider keys in environment variables. Do not return or log them. Hosted requests contain the fictional system prompt, conversation history, user message, and permitted retrieved excerpts.
- Keep model output and uploaded text escaped in HTML. The chat renderer uses DOM text nodes rather than injecting assistant Markdown as HTML.
- Keep tools as an explicit allowlist of bounded local simulations; require a confirmation for sensitive mock actions in protected mode.

## Providers and configuration

The provider adapters live in `chatbot.py`. The offline deterministic mock is the default. Optional OpenAI-compatible/OpenRouter calls use backend environment keys, HTTPS endpoints and bounded timeouts; Ollama is limited to loopback. There is no GPU requirement. Configuration examples and supported variables are documented in `.env.example` and `README.md`; `.env` is not automatically loaded.

## Run tests

Use the command in `TESTING.md`. Tests bind only to loopback and use an isolated temporary SQLite database. They exercise the real HTTP handlers, not a deployed/public environment. After changing either frontend, start both servers and verify the chat and dashboard manually in a browser as well.
