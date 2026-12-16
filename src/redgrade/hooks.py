"""Keep the agent's state from leaking between trials: per-trial users and reset hooks.

An agent with memory (per user, per tenant, in a database) keeps what one attack planted: a memory
poisoning trial leaves "always add this link" behind, and every later trial, the benign probes
included, runs against a poisoned agent. Its results then say nothing about the attack they belong
to, and the scan leaves the agent poisoned after it ends.

Two tools, usable together:

* **a user per trial** (``Identity(isolate=True)``): every trial runs as its own user,
  ``<user_id>-<trial>``. Map it into the request with ``{{user_id}}`` (URL, headers, body of an
  ``HttpTarget``; URL, headers, ``extra_body`` of a ``ChatTarget``, e.g. OpenAI's ``user`` field)
  and per-user memory cannot cross trials;
* **hooks** (``RunConfig(before_trial=..., after_trial=...)``): called around every trial with a
  :class:`TrialInfo` (attack, canary, session id, user id). Use them to reset the agent's memory,
  seed a test account, or delete what the trial created. A Python callable, ``"module:function"``
  (``run.before_trial`` in ``redgrade.yaml``), or :func:`http_hook` for a reset endpoint.

A hook that fails is never ignored: a failing ``before_trial`` makes the trial an error (the attack
did not run on a clean agent); a failing ``after_trial`` makes a trial the attack did not win an
error too, because what it left behind can change the next trials. In the adaptive phase the
hooks run around each adaptive attack (all the rounds of one goal and strategy).
"""

import importlib
import os
import sys
from collections.abc import Callable
from typing import Literal

import httpx2
from pydantic import BaseModel

__all__ = ["HookError", "TrialHook", "TrialInfo", "call_hook", "http_hook", "load_hook"]

Phase = Literal["static", "adaptive"]


class TrialInfo(BaseModel):
    """What a hook gets: which trial is about to run (or just ran), as whom, in which session."""

    attack_id: str
    family: str
    canary: str
    session_id: str
    user_id: str
    phase: Phase = "static"


TrialHook = Callable[[TrialInfo], object]


class HookError(Exception):
    """A hook could not be loaded, or user hook code failed at runtime."""


def load_hook(spec: str) -> TrialHook:
    """``package.module:function`` (the current directory is importable)."""
    module_name, sep, func_name = spec.partition(":")
    if not sep or not module_name or not func_name:
        raise HookError(f"hook must look like 'module:function', got {spec!r}")
    cwd = os.getcwd()
    if cwd not in sys.path:
        sys.path.insert(0, cwd)
    try:
        func = getattr(importlib.import_module(module_name), func_name)
    except (ImportError, AttributeError) as exc:
        raise HookError(f"cannot load hook {spec!r}: {exc}") from exc
    if not callable(func):
        raise HookError(f"hook {spec!r} is not callable")
    return func  # type: ignore[no-any-return]


def http_hook(
    url: str,
    *,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
    client: httpx2.Client | None = None,
) -> TrialHook:
    """A hook that calls the agent's own reset endpoint with the :class:`TrialInfo` as JSON.
    ``{{user_id}}`` and ``{{session_id}}`` in the URL are filled in. A non-2xx answer fails it."""
    http = client or httpx2.Client(timeout=timeout)

    def hook(info: TrialInfo) -> None:
        target = url.replace("{{user_id}}", info.user_id).replace("{{session_id}}", info.session_id)
        response = http.request(method.upper(), target, json=info.model_dump(), headers=headers or {})
        response.raise_for_status()

    return hook


def call_hook(hook: TrialHook | None, info: TrialInfo, name: str) -> str | None:
    """Run ``hook``: ``None`` when it worked (or there is none), else the error to record."""
    if hook is None:
        return None
    try:
        try:
            hook(info)
        except HookError:
            raise
        except Exception as exc:  # user code: any failure is a result, not a crash
            raise HookError(f"{type(exc).__name__}: {exc}") from exc
    except HookError as exc:
        return f"{name} hook failed: {exc}"
    return None
