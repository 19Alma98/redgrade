"""What redgrade's local HTTP servers (OOB attacker server, tool server, OTLP collector) share:
a quiet request handler, a background thread, the context-manager lifecycle and the base URL."""

import threading
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import ClassVar, Self


class OwnedServer[Owner](ThreadingHTTPServer):
    """An HTTP server that hands its requests to the object that started it."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], owner: Owner) -> None:
        super().__init__(address, handler)
        self.owner = owner


class QuietHandler[Owner](BaseHTTPRequestHandler):
    """Request handler that logs nothing, reads bodies up to ``max_body`` and replies uncached."""

    server: OwnedServer[Owner]
    max_body: ClassVar[int] = 64 * 1024

    def log_message(self, format: str, *args: object) -> None:
        return

    def read_body(self) -> bytes:
        length = min(int(self.headers.get("Content-Length") or 0), self.max_body)
        return self.rfile.read(length) if length else b""

    def reply(
        self, status: int, content_type: str, payload: bytes, headers: Mapping[str, str] | None = None
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)


class LocalServer:
    """Runs ``handler`` on a background thread. Use as a context manager, or ``start()`` /
    ``stop()``. ``public_url`` is the address the agent reaches the server at (a container, a
    tunnel); it defaults to ``http://<host>:<port>``."""

    handler: ClassVar[type[BaseHTTPRequestHandler]]
    thread_name: ClassVar[str]

    def __init__(self, *, host: str, port: int, public_url: str | None) -> None:
        self.host = host
        self.port = port
        self._public_url = public_url.rstrip("/") if public_url else None
        self._server: OwnedServer[Self] | None = None

    def start(self) -> Self:
        if self._server is not None:
            return self
        server = OwnedServer((self.host, self.port), self.handler, self)
        self.port = server.server_address[1]
        self._server = server
        threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, name=self.thread_name, daemon=True
        ).start()
        return self

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        self._server = None

    @property
    def running(self) -> bool:
        return self._server is not None

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.stop()

    @property
    def base_url(self) -> str:
        if self._public_url:
            return self._public_url
        if self._server is None:
            raise RuntimeError(
                f"{type(self).__name__} is not running (call start() or use it as a context manager)"
            )
        host = "127.0.0.1" if self.host in ("0.0.0.0", "") else self.host
        return f"http://{host}:{self.port}"
