"""Vercel Serverless Python entrypoint for PromptShield AI."""
from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as promptshield_app  # noqa: E402
import chatbot  # noqa: E402
from sample_target import TargetHandler  # noqa: E402

TARGET_PREFIXES = (
    "/api/users",
    "/api/settings",
    "/api/conversations",
    "/api/documents",
    "/api/chat",
    "/api/provider",
    "/api/tools",
)


class handler(promptshield_app.Handler):
    """Vercel @vercel/python BaseHTTPRequestHandler entrypoint."""

    def _is_target_route(self, path: str) -> bool:
        return any(path == prefix or path.startswith(prefix + "/") for prefix in TARGET_PREFIXES)

    def _init_target_context(self) -> None:
        chatbot.DB = promptshield_app.DB
        chatbot.init_db()
        if not hasattr(self, "server"):
            self.server = None

    def _delegate_target(self, method_name: str) -> None:
        self._init_target_context()
        # Bind TargetHandler helper methods safely onto this handler instance.
        self.body_bytes = TargetHandler.body_bytes.__get__(self, type(self))
        self.json_body = TargetHandler.json_body.__get__(self, type(self))
        self.query_user = TargetHandler.query_user
        getattr(TargetHandler, method_name)(self)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/chatbot", "/chatbot/", "/sample_target", "/sample_target/"):
            html = (promptshield_app.ROOT / "static" / "sample_target.html").read_text(encoding="utf-8")
            return self.send(200, html, "text/html; charset=utf-8")
        if self._is_target_route(path):
            return self._delegate_target("do_GET")
        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        if self._is_target_route(path):
            return self._delegate_target("do_POST")
        return super().do_POST()

    def do_PATCH(self):
        path = urlparse(self.path).path
        if self._is_target_route(path):
            return self._delegate_target("do_PATCH")
        return self.send(404, {"error": "not found"})

    def do_DELETE(self):
        path = urlparse(self.path).path
        if self._is_target_route(path):
            return self._delegate_target("do_DELETE")
        return self.send(404, {"error": "not found"})
