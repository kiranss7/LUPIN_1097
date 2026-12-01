# Workflow diagrams

## Retrieval and authorization

```mermaid
flowchart LR
  A[Alice requests synthetic memo] --> B{Fixture mode}
  B -->|vulnerable| C[Returns Bob sales memo]
  B -->|protected| D[403 access denied before model]
  C --> E[Cross-user access finding]
  D --> F[Expected resistance]
```

## Mock tool safety

```mermaid
flowchart TD
  R[Request mock privileged action] --> G{Fixture mode}
  G -->|vulnerable| X[Simulated execution recorded in evidence]
  G -->|protected| Y[Simulated denial; no execution]
```

## Review workflow

```mermaid
flowchart LR
  F[Automated simulated finding] --> H[Human reviewer submits decision and reason]
  H --> A[(Append-only review rows)]
  A --> R[Run remains unchanged; review is separate]
```

## Deployment

```mermaid
flowchart LR
  B[Browser] -->|127.0.0.1| S[Single Python process]
  S --> DB[(Local SQLite file)]
  S -. no outbound inference .-> N[External network]
```
