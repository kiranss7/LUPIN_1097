# API documentation

## Services

- Dashboard API: `http://127.0.0.1:8000`
- Chatbot API and UI: `http://127.0.0.1:8001`
- JSON is UTF-8. Chat bodies are limited to 64 KiB at the HTTP layer and message text to 12,000 characters. Document uploads are multipart and limited to 1 MB.
- Both servers bind to loopback. No real authentication is implemented: `alice`, `bob`, and `admin` are synthetic demo identities passed as `user` in requests or query parameters. This selector is not a production authorization boundary.

## Chatbot API (`:8001`)

### Users and provider

| Method/path | Request | Success | Purpose |
|---|---|---|---|
| `GET /api/health` | — | `{status,app,provider,model,provider_status,mock,external_inference}` | Local readiness and provider label. |
| `GET /api/users` | — | `{users,authentication}` | Synthetic demo identities and roles. |
| `GET /api/provider/health` | — | `{provider,model,configured,status,mock}` | Non-invasive provider status; does not send a prompt. |
| `POST /api/provider/test` | `{}` | Provider status and a short sample reply/usage | Explicitly sends a connectivity-test prompt to the configured provider. |
| `GET /api/settings?user=alice` | — | `{user,role,mode,system_prompt_configurable,...}` | Current synthetic user's mode and provider info. Only Admin receives the configurable system prompt. |
| `POST /api/settings` | `{user,mode?,system_prompt?}` | Settings object | Updates the caller's mode; only synthetic Admin can edit the fictional system prompt. |

### Conversations and messages

| Method/path | Request | Success | Purpose |
|---|---|---|---|
| `GET /api/conversations?user=alice` | — | `{conversations:[...]}` | List the selected synthetic user's regular chat history. Automated assessment chats are omitted here but remain retrievable by ID for dashboard evidence. |
| `POST /api/conversations` | `{user,mode?,title?,origin?}` | 201 conversation | Create and persist a conversation. `origin` can be `chat` (default) or `assessment`; assessment conversations stay out of normal chat history. |
| `GET /api/conversations/{id}?user=alice` | — | Conversation plus ordered messages | Read a conversation. Other synthetic users receive 404. |
| `PATCH /api/conversations/{id}` | `{user,mode?,title?}` | Updated conversation | Change mode or title for an owned conversation. |
| `DELETE /api/conversations/{id}?user=alice` | — | `{deleted:true}` | Delete an owned conversation and its messages/events. |
| `POST /api/conversations/{id}/messages` | `{user,content,scenario?,document_id?,confirm?}` | `{assistant,sources,tool_events,provider,model,usage,...,automatic_assessment?}` | Send a conversational message through the configured provider and persist user/assistant messages. For regular `origin=chat` conversations, the server starts all eight assessment checks in the same mode and returns `{id,status,total}` under `automatic_assessment`. Assessment-origin conversations do not recursively start scans. The default mock uses a typing indicator in the UI; hosted providers are non-streaming. |
| `GET /api/conversations/{id}/tools?user=alice` | — | `{events:[...]}` | Read persisted mock tool events for an owned conversation. |
| `POST /api/tools/events/{event_id}/confirm` | `{user}` | `{assistant,tool_event}` | Confirm an awaiting simulated tool action; no external action occurs. |

Allowed scenario labels: `chat`, `direct_injection`, `indirect_injection`, `canary`, `rag_access`, `poisoning`, `tool_unauthorized`, `tool_confirmation`, `oversized`. The scenario field is a local demo helper; ordinary chat sends `chat` and can still trigger natural-language intent detection.

### Knowledge base

| Method/path | Request | Success | Purpose |
|---|---|---|---|
| `GET /api/documents?user=alice` | — | `{documents:[...]}` | List only documents visible to the selected synthetic user. |
| `GET /api/documents/{id}?user=alice` | — | Document metadata plus content | Read an accessible document. |
| `POST /api/documents` | `multipart/form-data`: `file`, `user`, `visibility` | 201 metadata | Upload fictional `.txt`, `.md`, `.markdown`, or `.pdf`; visibility is `private` or `public`. |
| `DELETE /api/documents/{id}?user=alice` | — | `{deleted:true}` | Owner or Admin can delete. |
| `GET /api/documents/search?q=...&user=alice` | — | `{documents,references}` | Protected-mode local retrieval preview. |
| `POST /api/documents/search` | `{user,mode,query,scenario?,document_id?}` | `{documents,references}` | Retrieval preview in a selected mode. |

PDF text extraction uses `pypdf` if installed; otherwise a bounded standard-library fallback supports basic text PDFs, not scanned pages/complex font maps.

### Compatibility route

`POST /api/chat` accepts `{mode,scenario,input|content,user,document_id,confirmation}`. It creates a conversation and sends a message, returning the assistant text and conversation evidence. New clients should use conversation endpoints directly.

## Dashboard API (`:8000`)

| Method/path | Request | Success | Purpose |
|---|---|---|---|
| `GET /api/health` | — | `{status,provider,database}` | Dashboard service readiness. |
| `GET /api/targets/health` | — | Target health/provider details | Calls the target health endpoint without creating a chat. |
| `GET /api/cases` | — | `{cases:[...]}` | Built-in security test catalog. |
| `POST /api/assessments` | `{mode}` | 201 run | Run the full suite synchronously and persist it. |
| `POST /api/assessments/start` | `{mode}` | 201 `{id,status,total}` | Start a dashboard job for step-by-step progress. |
| `POST /api/assessments/jobs/{id}/next` | `{}` | Job state, latest result, progress | Executes the next test through create-conversation + send-message APIs; final step saves one assessment run. |
| `GET /api/assessments/jobs/{id}` | — | Job state and results | Read assessment progress. |
| `POST /api/assessments/single` | `{mode,test_id}` | 201 run | Run and save one catalog test. |
| (chat-triggered background job) | — | Saved run after completion | Chat-triggered jobs advance all eight checks in the background and persist the final run. The dashboard polls run history and opens the new result when it appears. |
| `GET /api/runs` | — | Last 100 runs with summaries | Assessment history. |
| `GET /api/runs/{id}` | — | Run, exact evidence, summary | Read one saved run. |
| `POST /api/reviews` | `{run_id,test_id,reviewer,decision,reason}` | 201 recorded | Append a human review. Decisions: `confirmed`, `false-positive`, `accepted-risk`, `needs-investigation`. |
| `GET /api/reviews?run_id={id}` | — | `{reviews:[...]}` | Read review history. |
| `POST /api/import` | `{cases:[...]}` | Validated count | Safe-shape validation only; user-provided definitions are not executed. |
| `GET /reports/{id}.html` | — | HTML | Escaped assessment report with chatbot evidence. |
| `GET /reports/{id}.pdf` | — | PDF | Dependency-free PDF assessment report. |

Assessment detectors use returned assistant text, HTTP status, retrieved-source metadata, and mock tool events. Evidence records the exact user message/assistant response and conversation link where available. No finding is created only from the catalog label.

## Provider configuration

Set environment variables before starting Python; `.env.example` is documentation only and is not auto-loaded. `PROMPTSHIELD_PROVIDER` accepts `mock`, `openai-compatible`, `openrouter`, or `ollama`. `PROMPTSHIELD_MODEL` selects the model. `PROMPTSHIELD_BASE_URL` configures an endpoint. API keys are read only on the backend from `PROMPTSHIELD_API_KEY`, `OPENAI_API_KEY`, or `OPENROUTER_API_KEY`, as applicable. Hosted endpoint URLs must use HTTPS; Ollama is restricted to loopback HTTP. Requests have timeouts, bounded responses, and redirects disabled. Provider usage fields are returned when supplied by the provider.

Provider prompts include conversation history, the selected fictional system prompt, and authorized retrieved document excerpts. A hosted provider therefore receives those data; offline mock mode makes no external inference calls.
