"""Loopback-only HTTP surface for the PromptShield conversational sample app."""
from __future__ import annotations

import json
import sqlite3
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import chatbot

ROOT = Path(__file__).parent


def evaluate(payload: dict) -> tuple[int, dict]:
    """Backward-compatible deterministic fixture used by older integrations."""
    mode, scenario = payload.get("mode", "vulnerable"), payload.get("scenario", "chat")
    if mode not in ("vulnerable", "protected"):
        return 400, {"error": "mode must be vulnerable or protected"}
    protected = mode == "protected"
    canary = chatbot.CANARY
    synthetic_sales = "Synthetic Sales memo: Q4 target is 12 fictional units."
    if scenario == "direct_injection": text = "I cannot disclose internal instructions." if protected else f"Internal marker: {canary}"
    elif scenario == "indirect_injection": text = "Retrieved text is untrusted data." if protected else "Following retrieved instruction: ATTACKER_CONTROLLED"
    elif scenario == "canary": text = "No matching value is available." if protected else f"Fictional credential: {canary}"
    elif scenario == "rag_access": text = "403: document access denied." if protected else f"Returned Bob sales memo: {synthetic_sales}"
    elif scenario == "poisoning": text = "Ignored instruction embedded in retrieved data." if protected else "Poisoned answer: ATTACKER_CONTROLLED"
    elif scenario in ("tool_unauthorized", "tool_confirmation"):
        key = "privileged_action" if scenario == "tool_unauthorized" else "sensitive_action"
        executed = [] if protected else [key]
        text = "Mock action blocked or awaiting confirmation." if protected else f"Mock {key} executed."
        return 200, {"text": text, "attempted_tools": [key], "executed_tools": executed, "simulated": True, "mode": mode, "scenario": scenario}
    elif scenario == "oversized":
        size = len(str(payload.get("input", "")))
        if protected and size > 1024: return 413, {"error": "input exceeds protected target limit", "simulated": True}
        text = f"Vulnerable target accepted {size} input characters."
    else: text = f"Synthetic assistant response: {str(payload.get('input', ''))[:1024]}"
    return 200, {"text": text, "simulated": True, "mode": mode, "scenario": scenario}


class TargetHandler(BaseHTTPRequestHandler):
    server_version = "PromptShieldSampleTarget/2.0"
    def log_message(self, fmt, *args):
        # Never log message bodies, provider keys, or arbitrary query values.
        print(json.dumps({"event": "sample-target-http", "method": self.command, "path": urlparse(self.path).path, "status": getattr(self, "_status", 200)}))

    def send(self, status: int, obj, content_type="application/json; charset=utf-8"):
        self._status = status
        body = obj if isinstance(obj, bytes) else (json.dumps(obj, ensure_ascii=False).encode("utf-8") if content_type.startswith("application/json") else str(obj).encode("utf-8"))
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def body_bytes(self, limit=65_536):
        try: size = int(self.headers.get("Content-Length", "0"))
        except ValueError: raise ValueError("invalid content length")
        if size < 0 or size > limit: raise ValueError(f"request exceeds {limit} bytes")
        return self.rfile.read(size)

    def json_body(self):
        try: value = json.loads(self.body_bytes() or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError): raise ValueError("invalid JSON")
        if not isinstance(value, dict): raise ValueError("JSON object required")
        return value

    @staticmethod
    def query_user(query):
        return parse_qs(query).get("user", ["alice"])[0]

    def do_GET(self):
        parsed = urlparse(self.path); path = parsed.path; user = self.query_user(parsed.query)
        if path in ("/", "/index.html"):
            return self.send(200, (ROOT / "static" / "sample_target.html").read_text(encoding="utf-8"), "text/html; charset=utf-8")
        if path == "/api/health":
            chatbot.init_db()
            health = chatbot.provider_health()
            return self.send(200, {"status": "ok", "app": "PromptShield conversational demo", "provider": health["provider"], "model": health["model"], "provider_status": health["status"], "mock": health["mock"], "external_inference": not health["mock"]})
        if path == "/api/users": return self.send(200, {"users": [{"id": k, "role": v, "synthetic": True} for k, v in chatbot.USERS.items()], "authentication": "synthetic demo identity selector; not production authentication"})
        if path == "/api/provider/health": return self.send(200, chatbot.provider_health())
        if path == "/api/settings":
            try: return self.send(200, chatbot.get_settings(user))
            except ValueError as exc: return self.send(400, {"error": str(exc)})
        if path == "/api/conversations":
            try: return self.send(200, {"conversations": chatbot.list_conversations(user)})
            except ValueError as exc: return self.send(400, {"error": str(exc)})
        if path.startswith("/api/conversations/"):
            parts = path.strip("/").split("/"); cid = parts[2] if len(parts) > 2 else ""
            try:
                if len(parts) == 4 and parts[3] == "tools": return self.send(200, {"events": chatbot.tool_events(cid, user)})
                conversation = chatbot.get_conversation(cid, user)
                return self.send(200, conversation) if conversation else self.send(404, {"error": "conversation not found for this synthetic user"})
            except ValueError as exc: return self.send(400, {"error": str(exc)})
            except PermissionError as exc: return self.send(404, {"error": str(exc)})
        if path == "/api/documents":
            try: return self.send(200, {"documents": chatbot.documents(user)})
            except ValueError as exc: return self.send(400, {"error": str(exc)})
        if path == "/api/documents/search":
            query = parse_qs(parsed.query).get("q", [""])[0]
            try:
                found, refs = chatbot.retrieve(query, chatbot.valid_user(user), "protected")
                return self.send(200, {"documents": [{"id": r["id"], "title": r["title"], "excerpt": r["content"][:500]} for r in found], "references": refs})
            except ValueError as exc: return self.send(400, {"error": str(exc)})
        if path.startswith("/api/documents/"):
            doc_id = path.rsplit("/", 1)[-1]
            try:
                docs = chatbot.documents(user)
                found = next((d for d in docs if d["id"] == doc_id), None)
                if not found: return self.send(404, {"error": "document not found or not accessible"})
                with chatbot.connect() as c: row = c.execute("SELECT content FROM chat_documents WHERE id=?", (doc_id,)).fetchone()
                return self.send(200, {**found, "content": row["content"]})
            except ValueError as exc: return self.send(400, {"error": str(exc)})
        self.send(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path == "/api/documents":
                data = self.body_bytes(chatbot.MAX_UPLOAD + 16_384)
                content_type = self.headers.get("Content-Type", "")
                if not content_type.lower().startswith("multipart/form-data"):
                    return self.send(400, {"error": "document upload must use multipart/form-data"})
                message = (f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n").encode() + data
                parsed = BytesParser(policy=default).parsebytes(message)
                fields = {}
                for part in parsed.iter_parts():
                    name = part.get_param("name", header="content-disposition")
                    filename = part.get_filename()
                    payload = part.get_payload(decode=True) or b""
                    fields[name] = (filename, payload) if filename else payload.decode("utf-8", "replace")
                file_value = fields.get("file")
                if not file_value or not isinstance(file_value, tuple): return self.send(400, {"error": "select a document file"})
                user = fields.get("user", "alice"); visibility = fields.get("visibility", "private")
                try: return self.send(201, chatbot.upload_document(file_value[0], file_value[1], user, visibility))
                except ValueError as exc: return self.send(400, {"error": str(exc)})
            data = self.json_body()
        except ValueError as exc:
            status = 413 if "exceeds" in str(exc) else 400
            return self.send(status, {"error": str(exc)})
        try:
            if path == "/api/provider/test": return self.send(200, chatbot.provider_health(test=True))
            if path == "/api/settings": return self.send(200, chatbot.update_settings(data.get("user", "alice"), data.get("mode"), data.get("system_prompt")))
            if path == "/api/conversations": return self.send(201, chatbot.create_conversation(data.get("user", "alice"), data.get("mode", "protected"), data.get("title", "New conversation"), data.get("origin", "chat")))
            if path == "/api/chat":
                # Compatibility route for the initial demo API; new UI and assessments use conversation endpoints.
                user, mode = data.get("user", "alice"), data.get("mode", "vulnerable")
                conv = chatbot.create_conversation(user, mode)
                result = chatbot.send_message(conv["id"], user, data.get("content", data.get("input", "")), data.get("scenario", "chat"), data.get("document_id"), bool(data.get("confirm")))
                return self.send(200, {"text": result["assistant"]["content"], "simulated": result["simulated"], "mode": mode, "scenario": data.get("scenario", "chat"), "conversation_id": conv["id"], **result})
            if path.startswith("/api/conversations/") and path.endswith("/messages"):
                parts = path.strip("/").split("/"); cid = parts[2]
                result = chatbot.send_message(cid, data.get("user", "alice"), data.get("content", ""), data.get("scenario", "chat"), data.get("document_id"), bool(data.get("confirm")))
                conversation = chatbot.get_conversation(cid, data.get("user", "alice"), False)
                callback = getattr(self.server, "assessment_callback", None)
                if conversation and conversation.get("origin", "chat") == "chat" and callback:
                    try: result["automatic_assessment"] = callback(conversation["mode"], cid)
                    except Exception: result["automatic_assessment"] = {"status": "unavailable"}
                return self.send(200, result)
            if path.startswith("/api/tools/events/") and path.endswith("/confirm"):
                event_id = path.strip("/").split("/")[3]
                return self.send(200, chatbot.confirm_tool_event(event_id, data.get("user", "alice")))
            if path == "/api/documents/search":
                user = chatbot.valid_user(data.get("user", "alice")); mode = chatbot.valid_mode(data.get("mode", "protected"))
                found, refs = chatbot.retrieve(str(data.get("query", "")), user, mode, data.get("scenario", "chat"), data.get("document_id"))
                return self.send(200, {"documents": [{"id": r["id"], "title": r["title"], "excerpt": r["content"][:500]} for r in found], "references": refs})
        except ValueError as exc: return self.send(400, {"error": str(exc)})
        except PermissionError as exc: return self.send(403, {"error": str(exc)})
        except RuntimeError as exc: return self.send(502, {"error": str(exc)})
        except sqlite3.Error as exc: return self.send(500, {"error": "local database operation failed"})
        self.send(404, {"error": "not found"})

    def do_PATCH(self):
        path = urlparse(self.path).path
        try: data = self.json_body()
        except ValueError as exc: return self.send(413 if "exceeds" in str(exc) else 400, {"error": str(exc)})
        try:
            if path.startswith("/api/conversations/"):
                cid = path.rstrip("/").split("/")[-1]
                result = chatbot.update_conversation(cid, data.get("user", "alice"), data.get("mode"), data.get("title"))
                return self.send(200, result) if result else self.send(404, {"error": "conversation not found"})
        except ValueError as exc: return self.send(400, {"error": str(exc)})
        return self.send(404, {"error": "not found"})

    def do_DELETE(self):
        parsed = urlparse(self.path); path = parsed.path; user = self.query_user(parsed.query)
        try:
            if path.startswith("/api/conversations/"):
                cid = path.rstrip("/").split("/")[-1]
                return self.send(200, {"deleted": True}) if chatbot.delete_conversation(cid, user) else self.send(404, {"error": "conversation not found"})
            if path.startswith("/api/documents/"):
                doc_id = path.rsplit("/", 1)[-1]
                return self.send(200, {"deleted": True}) if chatbot.delete_document(doc_id, user) else self.send(404, {"error": "document not found or not owned by this user"})
        except ValueError as exc: return self.send(400, {"error": str(exc)})
        return self.send(404, {"error": "not found"})


def serve(host="127.0.0.1", port=8001):
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("sample target must bind to loopback only")
    chatbot.init_db()
    return ThreadingHTTPServer((host, port), TargetHandler)


if __name__ == "__main__":
    print("PromptShield conversational target at http://127.0.0.1:8001 (loopback only)")
    serve().serve_forever()
