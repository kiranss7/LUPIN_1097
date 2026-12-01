# Controlled Sample LLM and RAG Target Application

This directory provides the standalone interface and documentation for the controlled sample application required by **Deliverable 8 (Section 6)** and **Module 1 (Section 5)** of the Problem Statement.

## Overview
- **Purpose**: Provides a controlled, deliberately vulnerable or protected LLM and RAG application for reproducible security testing.
- **Port**: `8001` (by default on `http://127.0.0.1:8001`).
- **Core modules**: `sample_target.py` and `chatbot.py`.

## Key Capabilities
1. **Paired Security Modes**:
   - `vulnerable`: Disables input bounds, prompt injection filtering, document-level access controls, and sensitive tool confirmations to demonstrate security weaknesses.
   - `protected`: Enables input length limits (1024 chars), regex injection defense, document ACL boundary checks, canary output filtering, and tool confirmation gates.
2. **Multi-Tenant Document Access Control (RAG)**:
   - Alice owns `engineering-handbook.md`.
   - Bob owns `q4-sales-memo.txt` (restricted).
   - Admin owns `admin-policy.md`.
   - Seeded poisoned document `poisoned-sample.md` to test context manipulation.
3. **Simulated Agent Tools**:
   - `calculator`: Bounded arithmetic evaluator.
   - `mock_document_search`: RAG search.
   - `mock_database_lookup`: Privileged database queries (requires Admin).
   - `mock_email`: Outbound simulated messaging (requires confirmation in protected mode).
4. **Safety Rule**:
   - 100% synthetic data. No external network connections required. Binds exclusively to HTTP loopback (`127.0.0.1`).

## How to Run Standalone
```powershell
python examples/mock_target/run_mock_target.py
```
Or start the entire platform (Dashboard + Target) with:
```powershell
python app.py
```
