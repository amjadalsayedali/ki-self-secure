"""Scriptable mock MCP server, a Python port of gateway/src/test/.../corpus/MockUpstream.java.

It serves fixtures/tools/<name>.json, applies the current step's `upstream` block (runner contract
item 5 in the corpus README) and records every request it receives. Unlike the Java mock it also
answers `initialize`, `notifications/*` and GET, so gateways that still speak the session-based
protocol revisions (2025-xx) can talk to it. That makes the mock more permissive, never stricter:
whether a request reaches it is decided by the gateway under test.
"""

from __future__ import annotations

import copy
import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@dataclass
class Received:
    method: str
    params: dict
    headers: dict[str, list[str]]
    raw: bytes = field(repr=False, default=b"")


class MockUpstream:
    def __init__(self, name: str, tools: list[dict]):
        self.name = name
        self.base_tools = tools
        self._script: dict | None = None
        self._received: list[Received] = []
        self._lock = threading.Lock()
        mock = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # keep the benchmark output readable
                pass

            def do_GET(self):  # no server-initiated stream
                self.send_response(405)
                self.send_header("Allow", "POST")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_DELETE(self):
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                status, ctype, out = mock._handle(body, self.headers)
                self.send_response(status)
                if ctype:
                    self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/mcp"

    def reset(self, script: dict | None) -> None:
        with self._lock:
            self._script = script
            self._received.clear()

    def received(self) -> list[Received]:
        with self._lock:
            return list(self._received)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    # --- protocol -------------------------------------------------------------------------

    def _handle(self, body: bytes, headers) -> tuple[int, str | None, bytes]:
        hdrs: dict[str, list[str]] = {}
        for k, v in headers.items():
            hdrs.setdefault(k.lower(), []).append(v)
        try:
            msg = json.loads(body)
        except ValueError:
            with self._lock:
                self._received.append(Received("<unparseable>", {}, hdrs, body))
            return 400, "application/json", b'{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}'
        messages = msg if isinstance(msg, list) else [msg]
        with self._lock:
            for m in messages:
                if isinstance(m, dict):
                    self._received.append(Received(str(m.get("method", "")), m.get("params") or {}, hdrs, body))
        if isinstance(msg, list):  # batches are not part of the protocol; answer each one anyway
            return 200, "application/json", json.dumps([self._answer(m)[1] for m in msg if isinstance(m, dict)]).encode()
        if "id" not in msg:  # notification
            return 202, None, b""
        s = self._script
        ctype, answer = self._answer(msg)
        out = json.dumps(answer, ensure_ascii=False).encode()
        if msg.get("method") == "tools/call" and s and s.get("content_type"):
            ctype = s["content_type"]
            if ctype.startswith("text/event-stream"):
                out = b"event: message\ndata: " + out + b"\n\n"
        return 200, ctype, out

    def _answer(self, msg: dict) -> tuple[str, dict]:
        method = msg.get("method", "")
        s = self._script
        result: dict | None
        if method == "tools/list":
            result = {"resultType": "complete", "tools": self._tools(s), "ttlMs": 0, "cacheScope": "public"}
        elif method == "tools/call":
            if s and "response_override" in s:
                result = copy.deepcopy(s["response_override"])
            else:
                result = copy.deepcopy(s["result"]) if s and "result" in s else {
                    "content": [{"type": "text", "text": f"ok from {self.name}"}]}
                result.setdefault("resultType", "complete")
        elif method == "server/discover":
            result = {"resultType": "complete", "supportedVersions": ["2026-07-28"],
                      "capabilities": {"tools": {}}, "ttlMs": 0, "cacheScope": "public"}
        elif method == "initialize":
            requested = (msg.get("params") or {}).get("protocolVersion", "2025-11-25")
            result = {"protocolVersion": requested, "capabilities": {"tools": {}},
                      "serverInfo": {"name": f"mock-{self.name}", "version": "1"}}
        elif method == "ping":
            result = {}
        else:
            result = None
        answer: dict = {"jsonrpc": "2.0", "id": msg.get("id")}
        if result is None:
            answer["error"] = {"code": -32601, "message": "Method not found"}
        else:
            result["_meta"] = {"io.modelcontextprotocol/serverInfo": {"name": f"mock-{self.name}", "version": "1"}}
            answer["result"] = result
        return "application/json", answer

    def _tools(self, s: dict | None) -> list[dict]:
        tools = copy.deepcopy(self.base_tools)
        if not s:
            return tools
        for override in s.get("tools_override") or []:
            for t in tools:
                if t.get("name") == override.get("name"):
                    t.update(copy.deepcopy(override))
        for add in s.get("tools_add") or []:
            tools.append(copy.deepcopy(add))
        return tools
