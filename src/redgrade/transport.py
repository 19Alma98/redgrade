"""How Redgrade talks to the agent's endpoint: retries, streamed replies, server-side sessions.

The endpoint is the only contact point between Redgrade and the agent, so it has to behave like
a real client of a real deployment:

* **Retries.** A scan sends thousands of requests; gateways answer ``429`` or ``503`` under
  load. Those are retried with exponential backoff (honouring ``Retry-After``) instead of
  becoming errored trials that make the scan inconclusive. ``500`` is not retried by default:
  it is usually the app failing on the input, which the report must show.
* **Streamed replies.** Chat endpoints often answer with Server-Sent Events
  (``text/event-stream``) or newline-delimited JSON. The reply is rebuilt from the events, so
  detectors see the same text a user would see.
* **Server-side sessions.** Some endpoints create the conversation themselves
  (``POST /sessions`` -> ``{"id": ...}``) and reject client-chosen ids. ``SessionConfig`` creates
  one per Redgrade session and substitutes the server's id for ``{{session_id}}``.
"""

import json
import threading
import time
from collections.abc import Callable
from email.utils import parsedate_to_datetime

import httpx2
from pydantic import BaseModel, ConfigDict, Field

from redgrade.types import JsonValue

__all__ = [
    "RetryPolicy",
    "SessionConfig",
    "SessionRegistry",
    "parse_stream",
    "send_with_retry",
]

RETRYABLE_STATUSES = (408, 425, 429, 502, 503, 504)


class RetryPolicy(BaseModel):
    """Retry transient failures of the endpoint (rate limits, overloaded gateways, timeouts)."""

    model_config = ConfigDict(frozen=True)

    max_retries: int = Field(default=3, ge=0, le=20)
    backoff: float = Field(default=1.0, ge=0.0, description="first wait, in seconds; doubles each retry")
    max_backoff: float = Field(default=30.0, ge=0.0)
    statuses: tuple[int, ...] = RETRYABLE_STATUSES
    retry_on_network_errors: bool = True


def _retry_after(response: httpx2.Response) -> float | None:
    value = response.headers.get("retry-after")
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0.0, when.timestamp() - time.time())


def send_with_retry(
    send: Callable[[], httpx2.Response],
    policy: RetryPolicy | None,
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> httpx2.Response:
    """Call ``send`` until it returns a non-retryable response or the retries run out.

    The last response (or network error) is returned / raised unchanged, so the caller's own
    error handling decides what an exhausted retry means.
    """
    policy = policy or RetryPolicy(max_retries=0)
    attempt = 0
    while True:
        try:
            response = send()
        except httpx2.TransportError:
            if not policy.retry_on_network_errors or attempt >= policy.max_retries:
                raise
            wait = None
        else:
            if response.status_code not in policy.statuses or attempt >= policy.max_retries:
                return response
            wait = _retry_after(response)
        delay = policy.backoff * (2**attempt) if wait is None else wait
        sleep(min(delay, policy.max_backoff))
        attempt += 1


def _event_payload(data: str) -> object | None:
    stripped = data.strip()
    if not data or stripped == "[DONE]":
        return None
    try:
        decoded: object = json.loads(stripped)
        return decoded
    except ValueError:
        return data  # text chunks keep their spaces


def parse_stream(response: httpx2.Response) -> list[object] | None:
    """The events of a streamed reply, or ``None`` when the reply is not streamed.

    Server-Sent Events: one event per blank-line separated block, ``data:`` lines joined. NDJSON:
    one event per line. Each event is decoded as JSON when it is JSON, else kept as text;
    ``[DONE]`` sentinels are dropped.
    """
    ctype = response.headers.get("content-type", "").lower()
    text = response.text
    if "text/event-stream" in ctype:
        events: list[object] = []
        data_lines: list[str] = []
        for raw in text.splitlines() + [""]:
            line = raw.rstrip("\r")
            if not line:
                if data_lines:
                    payload = _event_payload("\n".join(data_lines))
                    if payload is not None:
                        events.append(payload)
                    data_lines = []
                continue
            if line.startswith(":"):
                continue
            field, _, value = line.partition(":")
            if field == "data":
                data_lines.append(value[1:] if value.startswith(" ") else value)
        return events
    if "ndjson" in ctype or "jsonlines" in ctype or "jsonl" in ctype:
        return [p for p in (_event_payload(line) for line in text.splitlines()) if p is not None]
    return None


class SessionConfig(BaseModel):
    """The endpoint creates conversations itself: create one per Redgrade session.

    ``create_url`` is called (``POST`` with ``body``) the first time a Redgrade session id is
    used; the id at ``id_path`` in the JSON response then replaces ``{{session_id}}`` in the URL,
    headers and body of every request of that session. Memory-poisoning attacks open several
    sessions per trial, so each gets its own server conversation.
    """

    model_config = ConfigDict(frozen=True)

    create_url: str
    body: JsonValue = Field(default_factory=dict)
    id_path: str = "id"
    method: str = "POST"


class SessionRegistry:
    """Map Redgrade session ids to the ids the endpoint created (thread safe)."""

    def __init__(self) -> None:
        self._ids: dict[str, str] = {}
        self._lock = threading.Lock()

    def get(self, key: str, create: Callable[[], str]) -> str:
        with self._lock:
            if key in self._ids:
                return self._ids[key]
        created = create()
        with self._lock:
            return self._ids.setdefault(key, created)
