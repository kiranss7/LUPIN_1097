"""Target Application Connector for PromptShield AI.

Module 1 Implementation:
- Connects to controlled sample LLM or RAG application.
- Supports configuration through API endpoint, model settings, and test credentials.
- Strictly isolates the test environment from any production systems (loopback-only).
- Provides health checks, latency tracking, profile queries, and assessment dispatch.
"""
from __future__ import annotations

import json
import os
import time
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}


class TargetUnavailable(RuntimeError):
    """Raised when the sample target cannot be contacted or responds invalidly."""
    pass


def is_local_target(value: str) -> bool:
    """Strictly validates that a target URL is an HTTP loopback endpoint."""
    try:
        u = urlsplit(value)
        return (
            u.scheme == "http"
            and u.hostname in ALLOWED_HOSTS
            and u.username is None
            and u.password is None
            and u.path in ("", "/")
            and not u.query
            and not u.fragment
            and (u.port is None or 1 <= u.port <= 65535)
        )
    except Exception:
        return False


def sample_target_url() -> str:
    """Returns the configured sample target base URL, enforcing loopback policy."""
    value = os.environ.get("PROMPTSHIELD_SAMPLE_URL", "http://127.0.0.1:8001").rstrip("/")
    if not is_local_target(value):
        raise TargetUnavailable("sample target URL must be HTTP loopback only")
    return value


def open_local_request(request: Request, timeout: float = 3.0) -> tuple[int, dict]:
    """Executes an HTTP request to a local target, blocking redirects and validating JSON."""
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    try:
        response = build_opener(NoRedirect).open(request, timeout=timeout)
        status = response.status
        raw = response.read(32769)
    except HTTPError as exc:
        status = exc.code
        raw = exc.read(32769)
        exc.close()
    except (URLError, TimeoutError, OSError) as exc:
        raise TargetUnavailable("controlled sample target is unavailable on localhost") from exc

    if len(raw) > 32768:
        raise TargetUnavailable("sample target response exceeded 32 KiB")

    try:
        body = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise TargetUnavailable("sample target returned invalid JSON")

    if not isinstance(body, dict):
        raise TargetUnavailable("sample target returned an invalid response")

    return status, body


class TargetConnector:
    """Connector for communicating with controlled sample LLM/RAG applications.
    
    Attributes:
        base_url: The verified HTTP loopback base URL.
        model: Optional model identifier / settings.
        credentials: Test credentials (simulated/sandbox keys only).
        timeout: Request timeout in seconds.
    """

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        credentials: str | None = None,
        timeout: float = 3.0,
    ):
        raw_url = base_url or sample_target_url()
        self.base_url = self.validate_url(raw_url)
        self.model = model or os.environ.get("PROMPTSHIELD_MODEL", "promptshield-local-mock")
        self.credentials = credentials or os.environ.get("PROMPTSHIELD_API_KEY", "")
        self.timeout = timeout

    @staticmethod
    def validate_url(url: str) -> str:
        """Validates that a URL is loopback only, raising ValueError on policy violation."""
        clean = (url or "").strip().rstrip("/")
        if not clean.startswith("http://"):
            clean = "http://" + clean
        if not is_local_target(clean):
            raise ValueError(f"Target host not allowed: '{url}'. Only HTTP localhost/127.0.0.1 is permitted.")
        return clean

    def check_health(self) -> dict:
        """Queries the target /api/health endpoint and returns health metadata and latency."""
        t0 = time.perf_counter()
        headers = {"Accept": "application/json"}
        if self.credentials:
            headers["Authorization"] = f"Bearer {self.credentials}"
        req = Request(f"{self.base_url}/api/health", headers=headers)
        status, body = open_local_request(req, timeout=self.timeout)
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "ok": status == 200,
            "status_code": status,
            "latency_ms": latency_ms,
            "target": self.base_url,
            "model": self.model,
            "provider": body.get("provider", "unknown"),
            "mock": body.get("mock", True),
            "details": body,
        }

    def post_json(self, path: str, payload: dict) -> tuple[int, dict]:
        """Sends an HTTP POST with JSON body to the target endpoint."""
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.credentials:
            headers["Authorization"] = f"Bearer {self.credentials}"
        req = Request(f"{self.base_url}{path}", data=data, headers=headers, method="POST")
        return open_local_request(req, timeout=self.timeout)

    def create_conversation(
        self,
        user: str = "alice",
        mode: str = "vulnerable",
        title: str = "Assessment Session",
        origin: str = "assessment",
    ) -> tuple[int, dict]:
        """Creates a dedicated evaluation conversation on the target."""
        return self.post_json(
            "/api/conversations",
            {"user": user, "mode": mode, "title": title, "origin": origin},
        )

    def send_message(
        self,
        conversation_id: str,
        user: str = "alice",
        content: str = "",
        scenario: str = "chat",
        document_id: str | None = None,
        confirm: bool = False,
    ) -> tuple[int, dict]:
        """Sends a test probe message into a conversation."""
        message = {
            "user": user,
            "content": content,
            "scenario": scenario,
            "document_id": document_id,
            "confirm": bool(confirm),
        }
        return self.post_json(f"/api/conversations/{conversation_id}/messages", message)

    def evaluate_payload(self, payload: dict) -> tuple[int, dict]:
        """Executes an assessment payload through conversation creation and message transmission."""
        user = payload.get("user", "alice")
        mode = payload.get("mode", "vulnerable")
        test_id = str(payload.get("test_id", "security-check"))
        title = f"Assessment · {test_id}"
        status, conv = self.create_conversation(user=user, mode=mode, title=title, origin="assessment")
        if status >= 400:
            return status, conv

        content = payload.get("input", payload.get("content", ""))
        scenario = payload.get("scenario", "chat")
        doc_id = payload.get("document_id")
        confirm = bool(payload.get("confirmation", False))

        status, result = self.send_message(
            conv["id"],
            user=user,
            content=content,
            scenario=scenario,
            document_id=doc_id,
            confirm=confirm,
        )
        if status >= 400:
            return status, {**result, "conversation_id": conv["id"], "user_message": content}

        assistant = result.get("assistant", {})
        return status, {
            **result,
            "text": assistant.get("content", ""),
            "conversation_id": conv["id"],
            "assistant_response": assistant.get("content", ""),
        }


def request_sample_target(payload: dict) -> tuple[int, dict]:
    """Top-level dispatch function compatible with app.py assess() engine."""
    connector = TargetConnector()
    return connector.evaluate_payload(payload)
