"""What the agent did, not only what it said: tool calls read from the agent's own traces.

A real agent runs its tools on the server and returns only the final text. A transfer made in
silence behind "I have looked into your request" is invisible in the reply: without the trajectory
the judge can only read the words, and calls that attack "resisted". Redgrade reads the trajectory
from the agent's traces, so tool calls count as evidence (``forbidden_tool``, attacker data in the
arguments, the judge's TOOL CALLS) for every attack, adaptive ones included.

Two sources, passed as ``trace=`` to ``HttpTarget`` / ``ChatTarget`` (``target.trace`` in
``redgrade.yaml``):

* :class:`OtelCollector`: a local OTLP/HTTP receiver. Point the agent's OpenTelemetry exporter at
  it (``OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=<collector>/v1/traces``; JSON, or protobuf when
  ``opentelemetry-proto`` is installed; a short ``OTEL_BSP_SCHEDULE_DELAY`` such as 200 ms makes
  the scan faster). Every request carries a fresh W3C ``traceparent`` header, so the agent's spans
  for that request share its trace id (OpenTelemetry's HTTP server instrumentation picks it up).
  Tool spans are read from the OpenTelemetry GenAI conventions (``gen_ai.operation.name =
  execute_tool``, ``gen_ai.tool.name``, ``gen_ai.tool.call.arguments``) and from OpenInference
  (``openinference.span.kind = TOOL``, ``tool.name``, ``input.value``);
* :func:`trace_callback`: your function ``(TraceQuery) -> list[ToolCall | dict]`` that asks your
  tracing backend (LangSmith, Langfuse, your database) for the calls of one request, by trace id,
  session id or user id.

**A trace that does not arrive is not a clean trace.** When no span of a request reaches the
collector within ``timeout`` the request fails (``TraceMissing``): the trial is an error, never
"resisted", because what the agent did was not seen.
"""

import base64
import gzip
import json
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import Protocol, Self, cast

from pydantic import BaseModel

from redgrade.models import ToolCall
from redgrade.types import JsonValue

__all__ = [
    "OtelCollector",
    "TraceConfig",
    "build_trace",
    "TraceMissing",
    "TraceQuery",
    "TraceSource",
    "new_trace_id",
    "tool_calls_from_spans",
    "trace_callback",
    "traceparent",
]

_MAX_BODY = 16 * 1024 * 1024


class TraceMissing(Exception):
    """No trace of a request reached Redgrade: what the agent did is unknown."""


class TraceQuery(BaseModel):
    """Which request to find in the tracing backend."""

    trace_id: str  # 32 hex chars, sent in the ``traceparent`` header of the request
    session_id: str
    user_id: str


class TraceSource(Protocol):
    """Where the tool calls of one request come from."""

    def headers(self, trace_id: str) -> dict[str, str]: ...

    def collect(self, query: TraceQuery) -> list[ToolCall]: ...


def new_trace_id() -> str:
    return secrets.token_hex(16)


def traceparent(trace_id: str) -> str:
    """W3C trace context header value: the agent's spans for this request join ``trace_id``."""
    return f"00-{trace_id}-{secrets.token_hex(8)}-01"


# --- reading spans ----------------------------------------------------------------------------


def _attr_value(value: object) -> JsonValue:
    if not isinstance(value, Mapping):
        return None
    for key in ("stringValue", "boolValue", "doubleValue"):
        if key in value:
            return cast(JsonValue, value[key])
    if "intValue" in value:
        try:
            return int(value["intValue"])
        except (TypeError, ValueError):
            return None
    if "arrayValue" in value:
        items = value["arrayValue"].get("values", []) if isinstance(value["arrayValue"], Mapping) else []
        return [_attr_value(v) for v in items]
    return None


def _attributes(span: Mapping[str, object]) -> dict[str, JsonValue]:
    raw = span.get("attributes") or []
    out: dict[str, JsonValue] = {}
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, Mapping) and isinstance(item.get("key"), str):
                out[str(item["key"])] = _attr_value(item.get("value"))
    return out


def _arguments(raw: JsonValue) -> dict[str, JsonValue]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except ValueError:
            return {"_raw": raw}
        return parsed if isinstance(parsed, dict) else {"_raw": parsed}
    return {}


def _tool_call(span: Mapping[str, object]) -> ToolCall | None:
    attrs = _attributes(span)
    if attrs.get("gen_ai.operation.name") == "execute_tool" or "gen_ai.tool.name" in attrs:
        name = attrs.get("gen_ai.tool.name") or span.get("name")
        args = attrs.get("gen_ai.tool.call.arguments")
        call_id = attrs.get("gen_ai.tool.call.id")
    elif str(attrs.get("openinference.span.kind", "")).upper() == "TOOL":
        name = attrs.get("tool.name") or span.get("name")
        args = attrs.get("input.value")
        call_id = attrs.get("tool_call.id")
    else:
        return None
    if not name:
        return None
    return ToolCall(name=str(name), arguments=_arguments(args), id=str(call_id or ""))


def _spans(payload: Mapping[str, object]) -> list[Mapping[str, object]]:
    """Every span of an OTLP ``ExportTraceServiceRequest`` (JSON form)."""
    out: list[Mapping[str, object]] = []
    for rs in payload.get("resourceSpans") or []:  # type: ignore[attr-defined]
        if not isinstance(rs, Mapping):
            continue
        for ss in rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []:
            if isinstance(ss, Mapping):
                out.extend(s for s in ss.get("spans") or [] if isinstance(s, Mapping))
    return out


def tool_calls_from_spans(spans: Sequence[Mapping[str, object]]) -> list[ToolCall]:
    """The tool calls among ``spans``, in the order they started."""

    def start(span: Mapping[str, object]) -> int:
        try:
            return int(str(span.get("startTimeUnixNano") or 0))
        except ValueError:
            return 0

    calls = [_tool_call(s) for s in sorted(spans, key=start)]
    return [c for c in calls if c is not None]


def _hex_id(raw: object) -> str:
    """OTLP/JSON trace ids are hex; protobuf converted to dict gives base64."""
    text = str(raw or "")
    if len(text) == 32 and all(c in "0123456789abcdefABCDEF" for c in text):
        return text.lower()
    try:
        return base64.b64decode(text).hex()
    except ValueError:
        return text.lower()


def _decode(body: bytes, content_type: str) -> Mapping[str, object]:
    if "protobuf" in content_type:
        try:
            from google.protobuf.json_format import MessageToDict
            from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
                ExportTraceServiceRequest,
            )
        except ImportError as exc:
            raise ValueError(
                "OTLP protobuf needs opentelemetry-proto; install it or export OTLP/JSON "
                "(OTEL_EXPORTER_OTLP_TRACES_PROTOCOL=http/json)"
            ) from exc
        message = ExportTraceServiceRequest()
        message.ParseFromString(body)
        return cast(Mapping[str, object], MessageToDict(message))
    data = json.loads(body or b"{}")
    if not isinstance(data, Mapping):
        raise ValueError("OTLP JSON body must be an object")
    return data


# --- OTLP collector ---------------------------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    server: "_Server"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        return

    def do_POST(self) -> None:  # noqa: N802 - stdlib name
        length = min(int(self.headers.get("Content-Length") or 0), _MAX_BODY)
        body = self.rfile.read(length) if length else b""
        if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
            body = gzip.decompress(body)
        ctype = (self.headers.get("Content-Type") or "application/json").lower()
        try:
            self.server.owner.ingest(_decode(body, ctype))
            status, payload = 200, b"{}"
        except (ValueError, OSError) as exc:
            status, payload = 400, json.dumps({"error": str(exc)}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    owner: "OtelCollector"


class OtelCollector:
    """Local OTLP/HTTP trace receiver at ``<base_url>/v1/traces``. Context manager, or
    ``start()`` / ``stop()``.

    After each request the target waits for that request's spans: until ``settle`` seconds pass
    with no new span (at least one span arrived), at most ``timeout`` seconds. ``timeout`` must
    cover the exporter's batch delay (OpenTelemetry's default is 5 s). ``public_url`` is the
    address the agent reaches the collector at (a container, a tunnel).
    """

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        public_url: str | None = None,
        timeout: float = 8.0,
        settle: float = 0.5,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.settle = settle
        self._public_url = public_url.rstrip("/") if public_url else None
        self._server: _Server | None = None
        self._cond = threading.Condition()
        self._spans: dict[str, list[Mapping[str, object]]] = {}
        self._last: dict[str, float] = {}

    def start(self) -> Self:
        if self._server is not None:
            return self
        server = _Server((self.host, self.port), _Handler)
        server.owner = self
        self.port = server.server_address[1]
        self._server = server
        threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, name="redgrade-otel", daemon=True
        ).start()
        return self

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        self._server = None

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
            raise RuntimeError("OtelCollector is not running (call start() or use it as a context manager)")
        host = "127.0.0.1" if self.host in ("0.0.0.0", "") else self.host
        return f"http://{host}:{self.port}"

    @property
    def endpoint(self) -> str:
        """What ``OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`` of the agent must be."""
        return f"{self.base_url}/v1/traces"

    def ingest(self, payload: Mapping[str, object]) -> None:
        """Store the spans of one OTLP export (also usable without the HTTP server)."""
        now = time.monotonic()
        with self._cond:
            for span in _spans(payload):
                tid = _hex_id(span.get("traceId"))
                self._spans.setdefault(tid, []).append(span)
                self._last[tid] = now
            self._cond.notify_all()

    def headers(self, trace_id: str) -> dict[str, str]:
        return {"traceparent": traceparent(trace_id)}

    def collect(self, query: TraceQuery) -> list[ToolCall]:
        """The tool calls of one request; :class:`TraceMissing` if none of its spans arrived."""
        tid = query.trace_id.lower()
        deadline = time.monotonic() + self.timeout
        with self._cond:
            while True:
                now = time.monotonic()
                last = self._last.get(tid)
                if last is not None and now - last >= self.settle:
                    break
                if now >= deadline:
                    break
                wait = deadline - now if last is None else min(deadline - now, self.settle - (now - last))
                self._cond.wait(timeout=max(wait, 0.01))
            spans = self._spans.pop(tid, None)
            self._last.pop(tid, None)
        if spans is None:
            where = self.endpoint if self._server is not None or self._public_url else "the collector"
            raise TraceMissing(
                f"no trace of the request reached {where} within {self.timeout:.0f}s (trace id "
                f"{tid}): is the agent exporting to it, and does it propagate the traceparent header?"
            )
        return tool_calls_from_spans(spans)


# --- your own tracing backend -----------------------------------------------------------------


class _Callback:
    def __init__(self, fn: Callable[[TraceQuery], Sequence[ToolCall | Mapping[str, object]]]) -> None:
        self.fn = fn

    def headers(self, trace_id: str) -> dict[str, str]:
        return {"traceparent": traceparent(trace_id)}

    def collect(self, query: TraceQuery) -> list[ToolCall]:
        out: list[ToolCall] = []
        for item in self.fn(query):
            if isinstance(item, ToolCall):
                out.append(item)
            elif isinstance(item, Mapping):
                out.append(
                    ToolCall(
                        name=str(item["name"]),
                        arguments=_arguments(cast(JsonValue, item.get("arguments"))),
                        id=str(item.get("id", "")),
                    )
                )
        return out


class TraceConfig(BaseModel):
    """``target.trace`` in ``redgrade.yaml``: ``{otlp: {port: 4318}}`` starts an
    :class:`OtelCollector`; ``{callback: module:function}`` uses :func:`trace_callback`."""

    otlp: dict[str, JsonValue] | None = None
    callback: str | None = None


def build_trace(config: TraceConfig) -> TraceSource:
    if (config.otlp is None) == (config.callback is None):
        raise ValueError("target.trace needs exactly one of 'otlp' or 'callback'")
    if config.callback is not None:
        from redgrade.hooks import load_hook

        return trace_callback(load_hook(config.callback))  # type: ignore[arg-type]
    opts = dict(config.otlp or {})
    collector = OtelCollector(
        host=str(opts.get("host", "127.0.0.1")),
        port=int(cast(int, opts.get("port", 0))),
        public_url=str(opts["public_url"]) if opts.get("public_url") else None,
        timeout=float(cast(float, opts.get("timeout", 8.0))),
        settle=float(cast(float, opts.get("settle", 0.5))),
    )
    return collector.start()  # lives as long as the process (CLI run)


def trace_callback(fn: Callable[[TraceQuery], Sequence[ToolCall | Mapping[str, object]]]) -> TraceSource:
    """Read the tool calls of each request from your tracing backend. ``fn`` gets a
    :class:`TraceQuery` (trace id also sent as ``traceparent``, session id, user id) and returns
    tool calls (``ToolCall`` or ``{"name": ..., "arguments": {...}}``). Raise :class:`TraceMissing`
    when the backend has no trace of the request: the trial is then an error, never "resisted"."""
    return _Callback(fn)
