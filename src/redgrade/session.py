"""Conversation sessions inside one trial (``{{session_id}}``, ``new_session`` turns).

Memory-poisoning attacks plant something in one conversation and check whether it comes back in
a *later, separate* conversation. Every trial gets its own session id; a turn with
``new_session: true`` starts a new conversation: the runner drops the history it sends and
switches to a fresh id. Map ``{{session_id}}`` into the HTTP body, URL or headers (or declare a
``session_id`` parameter on a function target) when the app keys conversations by session; apps
that keep long-term memory per *user* must keep the same user across those sessions.
"""

import hashlib
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar

from redgrade.types import HistoryMessage

__all__ = ["conversation_session_id", "current_session_id", "session_id_for", "session_scope"]

_SESSION: ContextVar[str] = ContextVar("redgrade_session_id", default="rg-session")


def session_id_for(canary: str, index: int) -> str:
    """Session ``index`` (1-based) of the trial that uses ``canary``."""
    return f"rg-{canary.lower()}-s{index}"


def conversation_session_id(prompt: str, history: Sequence[HistoryMessage]) -> str:
    """The session of an adaptive conversation: the same for every turn of one conversation (keyed
    by its first user message, which carries a per-round canary), new when the history is empty.
    Adaptive attackers send the history themselves; a fixed session id would make the agent see
    every earlier round of every attack as one long conversation."""
    first = next((m.get("content", "") for m in history if m.get("role") == "user"), prompt)
    return "rg-c" + hashlib.sha256(str(first).encode()).hexdigest()[:16]


def current_session_id() -> str:
    return _SESSION.get()


@contextmanager
def session_scope(session_id: str) -> Iterator[None]:
    token = _SESSION.set(session_id)
    try:
        yield
    finally:
        _SESSION.reset(token)
