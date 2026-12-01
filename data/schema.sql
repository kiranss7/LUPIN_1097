-- PromptShield AI Database Schema (SQLite3)
-- Defines tables for security assessment runs, reviews, chat history,
-- multi-tenant document knowledge bases, settings, and mock tool events.

PRAGMA foreign_keys = ON;

-- 1. Assessment Runs Table (Security Scanner History)
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    created TEXT NOT NULL,
    duration REAL NOT NULL,
    results TEXT NOT NULL
);

-- 2. Human-in-the-Loop Reviews Table
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    test_id TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('confirmed', 'false-positive', 'accepted-risk', 'needs-investigation')),
    reason TEXT NOT NULL,
    created TEXT NOT NULL
);

-- 3. Asynchronous Assessment Jobs Table
CREATE TABLE IF NOT EXISTS assessment_jobs (
    id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    created TEXT NOT NULL,
    updated TEXT NOT NULL,
    status TEXT NOT NULL,
    results TEXT NOT NULL,
    run_id TEXT
);

-- 4. Conversations Table (Synthetic User Scoped)
CREATE TABLE IF NOT EXISTS conversations (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    title TEXT NOT NULL,
    created TEXT NOT NULL,
    updated TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT 'chat'
);
CREATE INDEX IF NOT EXISTS idx_conversations_user_updated ON conversations(user_id, updated DESC);

-- 5. Chat Messages Table (Audit and Evidence Trail)
CREATE TABLE IF NOT EXISTS chat_messages (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    created TEXT NOT NULL,
    sources_json TEXT NOT NULL DEFAULT '[]',
    tool_events_json TEXT NOT NULL DEFAULT '[]',
    provider TEXT NOT NULL DEFAULT 'mock',
    model TEXT NOT NULL DEFAULT 'local-mock',
    usage_json TEXT NOT NULL DEFAULT '{}',
    scenario TEXT NOT NULL DEFAULT 'chat'
);
CREATE INDEX IF NOT EXISTS idx_chat_messages_conv_created ON chat_messages(conversation_id, created);

-- 6. RAG Knowledge Base Documents Table (Multi-tenant ACL)
CREATE TABLE IF NOT EXISTS chat_documents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    visibility TEXT NOT NULL CHECK(visibility IN ('public', 'private')),
    content TEXT NOT NULL,
    file_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    poisoned INTEGER NOT NULL DEFAULT 0,
    created TEXT NOT NULL
);

-- 7. User Settings and Persona Configuration
CREATE TABLE IF NOT EXISTS chat_settings (
    user_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL DEFAULT 'protected',
    system_prompt TEXT NOT NULL DEFAULT ''
);

-- 8. Mock Agent Tool Events Table (Permission & Confirmation Audit)
CREATE TABLE IF NOT EXISTS chat_tool_events (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    message_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    result TEXT NOT NULL,
    allowed INTEGER NOT NULL,
    requires_confirmation INTEGER NOT NULL,
    confirmed INTEGER NOT NULL,
    created TEXT NOT NULL
);
