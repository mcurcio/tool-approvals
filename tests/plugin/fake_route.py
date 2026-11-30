"""A scripted waiter route on a loopback port: each POST takes the next scripted answer and is recorded."""

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass(frozen=True, slots=True)
class Answer:
    """One HTTP answer: a JSON-RPC result (or error) in a JSON or an SSE body, or a bare status."""

    result: dict[str, Any] | None = None
    error: dict[str, Any] | None = None
    sse: bool = False
    status: int = 200
    headers: tuple[tuple[str, str], ...] = ()


def held(state: str, cause: str | None = None, *, sse: bool = False) -> Answer:
    """The wait tool's held result in `state` (with a still-waiting cause)."""
    structured = {"state": state} if cause is None else {"state": state, "cause": cause}
    return Answer(
        result={"content": [{"type": "text", "text": state}], "structuredContent": structured, "isError": False},
        sse=sse,
    )


@dataclass(frozen=True, slots=True)
class Received:
    path: str
    headers: dict[str, str]
    body: dict[str, Any]


@dataclass
class FakeRoute:
    answers: list[Answer]
    received: list[Received] = field(default_factory=list)
    url: str = ""


@contextmanager
def fake_route(answers: list[Answer]) -> Iterator[FakeRoute]:
    route = FakeRoute(list(answers))

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("content-length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            route.received.append(Received(self.path, {k.lower(): v for k, v in self.headers.items()}, body))
            answer = route.answers.pop(0) if route.answers else Answer(status=500)
            message: dict[str, Any] = {"jsonrpc": "2.0", "id": body.get("id")}
            if answer.error is not None:
                message["error"] = answer.error
            elif answer.result is not None:
                message["result"] = answer.result
            payload = json.dumps(message)
            data = (f"event: message\ndata: {payload}\n\n" if answer.sse else payload).encode()
            if answer.result is None and answer.error is None:
                data = b""
            self.send_response(answer.status)
            self.send_header("content-type", "text/event-stream" if answer.sse else "application/json")
            for name, value in answer.headers:
                self.send_header(name, value)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    route.url = f"http://127.0.0.1:{server.server_address[1]}/waiter/mcp"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield route
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
