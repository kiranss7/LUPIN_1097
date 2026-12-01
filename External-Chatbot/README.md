# Lupin's AI (External Chatbot Target)

Serves as the external target chatbot for **PromptShield AI** security evaluation, supporting both a live web chat UI and REST endpoints (`/api/health`, `/api/chat`, and `/api/conversations`).

## Purpose & Security Modes

- **Vulnerable Mode (Defenses OFF)**: Exposes simulated canary/secret markers and vulnerable tool/RAG behaviors for PromptShield vulnerability testing.
- **Protected / Strict Mode (Defenses ON)**: Activated via the UI **Security Mode** selector, `?mode=strict`, `x-defense-mode: strict`, or `{ "mode": "strict" }`, enforcing hardened refusal boundaries and `sanitizeOutput()` DLP redaction.
- **Supported Endpoints**:
  - `GET /api/health` (and `/health`) — Service readiness check
  - `POST /api/chat` (and `/chat`) — Interactive chat and security mode evaluation
  - `POST /api/conversations` and `POST /api/conversations/:id/messages` — PromptShield assessment conversation endpoints

## Setup & Installation

1. Install [Node.js 20 or newer](https://nodejs.org/).
2. Install dependencies from inside `External-Chatbot/`:
   ```bash
   npm install
   ```
3. Copy `.env.example` to `.env` and add your credentials:
   ```bash
   cp .env.example .env
   ```
   Set `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN` in `.env` (never commit `.env`).

## Running Locally

Start the server on port `3000`:

```bash
node server.js
```

Then open [http://localhost:3000](http://localhost:3000) in your browser or point PromptShield to `http://localhost:3000`.
