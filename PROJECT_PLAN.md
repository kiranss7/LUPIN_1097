# Project plan

## Scope and assumptions

PromptShield AI is a local hackathon demonstration, not a general-purpose scanner. It tests a separate deterministic synthetic target app served on loopback. To keep it reproducible on a student laptop without package installation, it uses Python's standard library (HTTP server, SQLite, unittest) and browser-native dashboards instead of FastAPI, SQLAlchemy, Streamlit, or third-party report generators. Scanner findings are based on actual HTTP responses from the controlled emulator, not observations of a hosted model.

## Architecture and modules

- `app.py`: PromptShield loopback HTTP API, fixed localhost connector, assessment registry, validation, SQLite persistence, HTML report.
- `sample_target.py`: separate loopback AI/RAG emulator with its own API and manually usable web UI.
- `static/index.html`: responsive browser dashboard, review form, result evidence, run history.
- `tests/test_app.py`: unit and HTTP integration tests.
- `data/`: runtime SQLite database; excluded from source control.
- `docs/`: architecture and workflow diagrams.

## Dependencies and run commands

Python 3.11+ (verified in this environment with Python 3.14.5); standard library only. Run `python app.py`, then open `http://127.0.0.1:8000`. If the Windows Store alias interferes, invoke the installed Python executable directly. Tests: `python -m unittest discover -s tests -v`.

## Development phases and milestones

1. Inspect environment and preserve existing files: complete; new empty deliverable folder.
2. Offline local API, vulnerable/protected synthetic target, persistent findings: implemented.
3. Browser dashboard, audit reviews, HTML exports, safe import validation: implemented in compact form.
4. Automated tests and project security documentation: implemented in compact form; see `IMPLEMENTATION_STATUS.md`.
5. Optional hosted providers, FastAPI/Streamlit, richer reports, full benchmark UX: not implemented; must not be represented as available.

## Threat model

Primary threats: target URL abuse/SSRF, untrusted imported tests, oversized request bodies, HTML injection in evidence/reports, accidental network exposure, and leaking real secrets into logs or fixture data. Mitigations: local-only target URL validation and server bind; import schema/size allowlist with execution disabled; 64 KiB API body limit; HTML escaping; fictional synthetic data; no provider keys; explicit simulated labeling. Residual risks include absent authentication/CSRF protection, simple HTTP server limits, no per-client rate limiting, and unreviewed transitive dependencies (none are installed by this project).

## Acceptance criteria

- Works offline without API key or third-party package.
- Calls the separate controlled local target; findings derive from its returned responses and mock-tool events.
- Distinguishes deterministic emulator behavior from actual LLM inference.
- Stores assessment and review history in SQLite.
- Serves dashboard, test catalog, health, assessment, review, safe-import and HTML-report endpoints.
- Restricts server bind and target registration to loopback.
- Tests run successfully using the documented command; claims must match actual output.
