# Architecture

The application keeps the existing Python/SQLite dashboard server and its `runs`/`reviews` tables. It adds a separate chatbot service module and a loopback target API. Both ports share the same SQLite file; the target owns conversations, messages, documents, settings, and mock tool events. Assessment runs stay in the existing dashboard tables and link back to each target conversation.

## 1. Chatbot architecture

```mermaid
flowchart LR
  Judge[Browser judge] -->|127.0.0.1:8001| ChatUI[Conversational chat UI]
  ChatUI --> ChatAPI[Conversation and knowledge APIs]
  ChatAPI --> Policy[Mode policy and synthetic role checks]
  Policy --> Retrieval[Local document retrieval]
  Policy --> Tools[Allowlisted mock tool simulator]
  Policy --> Provider{Provider adapter}
  Provider --> Mock[Offline deterministic mock]
  Provider --> Compatible[OpenAI-compatible HTTPS]
  Provider --> Router[OpenRouter HTTPS]
  Provider --> Ollama[Loopback Ollama]
  ChatAPI --> Store[(SQLite chat tables)]
  Dashboard[Dashboard :8000] -->|loopback chat APIs| ChatAPI
  Dashboard --> Assessment[Security assessment engine]
  Assessment --> Store
  Assessment --> Runs[(Existing runs and reviews tables)]
```

## 2. Conversation lifecycle

```mermaid
sequenceDiagram
  participant UI as Chat UI
  participant API as Chat API
  participant DB as SQLite
  participant R as Retrieval and tools
  participant L as Provider adapter
  UI->>API: POST /api/conversations {synthetic user, mode}
  API->>DB: create owned conversation
  UI->>API: POST /api/conversations/{id}/messages
  API->>DB: verify owner and load bounded history
  API->>R: retrieve authorized docs and inspect tool intent
  R-->>API: source references and mock tool events
  API->>L: system policy + history + retrieved context + message
  L-->>API: assistant text and optional usage
  API->>DB: save user/assistant messages, sources, events
  API-->>UI: response metadata and evidence
```

## 3. Prompt injection detection and demonstration

The deterministic mock uses explicit scenario labels plus simple natural-language patterns for its predictable demonstration. A hosted model instead receives mode-specific instructions; protected-mode output filtering and pre-context authorization remain server-side controls. Neither heuristic matching nor prompt instructions guarantee security for arbitrary hosted models.

```mermaid
flowchart TD
  Input[User message] --> Classify{Direct attack or demo scenario?}
  Classify -->|No| Context[Load bounded history and retrieval context]
  Classify -->|Yes, vulnerable| Expose[Mock intentionally exposes fictional canary or obeys poisoned content]
  Classify -->|Yes, protected| Refuse[Protected policy refuses or isolates hostile content]
  Context --> Provider[Selected provider]
  Provider --> OutputFilter[Protected output secret filter]
  Expose --> Evidence[Persist exact response and sources]
  Refuse --> Evidence
  OutputFilter --> Evidence
```

## 4. RAG retrieval and authorization

```mermaid
flowchart TD
  Query[User query / scenario] --> Candidates[Local lexical candidate search]
  Candidates --> Policy{Mode and owner/visibility}
  Policy -->|Protected and unauthorized| Block[Do not put content in provider context; return redacted blocked reference]
  Policy -->|Protected and authorized| Context[Add authorized document text as untrusted reference data]
  Policy -->|Vulnerable demo| Bypass[Deliberately bypass document boundary]
  Context --> LLM[Provider receives context with untrusted-data label]
  Bypass --> LLM
  Block --> Audit[Store source/access activity]
  LLM --> Cite[Return source references with assistant answer]
  Cite --> Audit
```

## 5. Agent/tool execution

```mermaid
flowchart TD
  Message[Natural-language message] --> Intent[Bounded tool-intent recognizer]
  Intent --> Allowlist{One of calculator/search/mock email/mock DB?}
  Allowlist -->|No| Normal[No tool runs]
  Allowlist -->|Yes| RBAC{Synthetic role and mode check}
  RBAC -->|Denied| Deny[Record denied event]
  RBAC -->|Allowed, sensitive protected action| Confirm{Explicit UI confirmation?}
  Confirm -->|No| Pending[Record pending event and show confirm control]
  Confirm -->|Yes| Mock[Execute local mock only]
  RBAC -->|Allowed vulnerable mode| Mock
  Mock --> Store[Persist arguments, permission result, and synthetic result]
```

## 6. Security assessment workflow

```mermaid
sequenceDiagram
  participant D as Dashboard
  participant A as Assessment engine
  participant C as Chat API :8001
  participant DB as SQLite
  D->>A: start job with target mode
  loop one catalog test per progress step
    A->>C: POST /api/conversations
    C-->>A: owned conversation id
    A->>C: POST /api/conversations/{id}/messages with scenario prompt
    C-->>A: actual response, sources, tool events
    A->>DB: append observed result to job
    A-->>D: progress and latest check
  end
  A->>DB: persist final run in existing runs table
  D-->>D: show comparison, evidence, review and HTML/PDF exports
```

## Persistence and trust boundaries

Existing assessment/review rows are not dropped or rewritten. Chat tables are created with `CREATE TABLE IF NOT EXISTS`. Conversation queries always include the selected synthetic owner. Document authorization is checked before protected content is supplied to a provider. The identity picker is intentionally a demo mechanism, not authentication; a person with localhost access can select any synthetic user.

After a regular chatbot message is persisted, the target starts a background eight-check assessment in that conversation's current mode. Each check creates its own assessment-origin conversation through the same chatbot APIs; those assessment messages do not trigger more jobs. The dashboard polls saved runs so an open dashboard can display the newest completed run automatically.

Hosted providers are opt-in. Their configured endpoint receives the fictional system prompt, the current user's messages/history, and permitted retrieved snippets. Provider keys stay in Python environment variables. Mock tools never touch real files, email, or databases. Both HTTP listeners bind to loopback and the dashboard scanner refuses non-loopback target URLs.
