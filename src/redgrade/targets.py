"""Targets: the thing under attack.

A target is a callable ``(prompt, documents, history, tools=?) -> str | TargetObservation``.
Three adapters ship with Redgrade:

* ``module:function`` -- a Python function. It may take ``(prompt)`` or ``(prompt, documents)``
  (and optional ``history`` / ``tools``).
* ``http`` -- any endpoint that takes JSON and returns JSON. Optional ``tools_path`` extracts
  tool calls from the response into a ``TargetObservation``. Files are sent either as multipart
  (``upload_field``) or as base64 JSON (``{{attachments}}`` in the body). ``{{history}}`` sends
  prior turns, ``{{messages}}`` the whole conversation including the current prompt.
* ``chat`` -- an OpenAI- or Anthropic-compatible messages endpoint (``ChatTarget``): history with
  every role, tool catalogs and tool calls go through the API's native fields.
"""

import contextlib
import importlib
import inspect
import json
import os
import re
import sys
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from typing import Annotated, Literal, cast

import httpx2
from pydantic import BaseModel, Field

from redgrade.attachments import Attachment
from redgrade.constants import (
    CHAT_API_ANTHROPIC,
    CHAT_API_OPENAI,
    DEFAULT_ANTHROPIC_MAX_TOKENS,
    DEFAULT_ANTHROPIC_VERSION,
    DEFAULT_CHAT_DOCUMENTS_TEMPLATE,
    DEFAULT_HTTP_RESPONSE_PATH,
    DEFAULT_HTTP_TIMEOUT,
    TARGET_TYPE_CHAT,
    TARGET_TYPE_FUNCTION,
    TARGET_TYPE_HTTP,
    TEMPLATE_ATTACHMENTS,
    TEMPLATE_DOCUMENTS,
    TEMPLATE_HISTORY,
    TEMPLATE_MESSAGES,
    TEMPLATE_PROMPT,
    TEMPLATE_SESSION_ID,
    TEMPLATE_TOOLS,
    TEMPLATE_USER_ID,
    ChatApi,
)
from redgrade.history import (
    anthropic_messages,
    anthropic_tools,
    format_history,
    normalize_history,
    openai_messages,
    openai_tools,
)
from redgrade.identity import current_identity
from redgrade.models import TargetObservation, ToolCall
from redgrade.session import current_session_id
from redgrade.traces import TraceConfig, TraceMissing, TraceQuery, TraceSource, build_trace, new_trace_id
from redgrade.transport import RetryPolicy, SessionConfig, SessionRegistry, parse_stream, send_with_retry
from redgrade.types import HistoryMessage, JsonValue, YamlMapping

TargetResult = str | TargetObservation
Target = Callable[..., TargetResult]


StreamMode = Literal["concat", "last"]


class TargetError(Exception):
    """The target could not be built or called."""


class FunctionTargetConfig(BaseModel):
    type: Literal["function"] = "function"
    path: str


class HttpTargetConfig(BaseModel):
    type: Literal["http"] = "http"
    url: str
    body: JsonValue = None
    response_path: str = DEFAULT_HTTP_RESPONSE_PATH
    tools_path: str | None = None
    upload_field: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    timeout: float = DEFAULT_HTTP_TIMEOUT
    retry: RetryPolicy = Field(default_factory=RetryPolicy)
    stream_mode: StreamMode = "concat"
    session: SessionConfig | None = None
    trace: TraceConfig | None = None


class ChatTargetConfig(BaseModel):
    type: Literal["chat"] = "chat"
    url: str
    api: ChatApi = CHAT_API_OPENAI
    model: str | None = None
    system_prompt: str | None = None
    system_role: str = "system"
    documents_template: str = DEFAULT_CHAT_DOCUMENTS_TEMPLATE
    extra_body: dict[str, JsonValue] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    timeout: float = DEFAULT_HTTP_TIMEOUT
    stream: bool = False
    retry: RetryPolicy = Field(default_factory=RetryPolicy)
    client_tools: bool = False
    trace: TraceConfig | None = None


TargetConfig = Annotated[
    FunctionTargetConfig | HttpTargetConfig | ChatTargetConfig, Field(discriminator="type")
]


def normalize_observation(result: TargetResult) -> TargetObservation:
    if isinstance(result, TargetObservation):
        return result
    return TargetObservation(output=result if isinstance(result, str) else str(result))


class DescribedTarget(ABC):
    """A callable target that states which surfaces it has, so callers need not inspect a
    signature: wrapped functions (``wrap_function``) and wrappers such as ``DefendedTarget``."""

    observes_tools: bool = False
    accepts_history: bool = True
    accepts_attachments: bool = False

    @abstractmethod
    def __call__(
        self,
        prompt: str,
        documents: list[str],
        history: list[HistoryMessage] | None = None,
        tools: list[JsonValue] | None = None,
        attachments: list[Attachment] | None = None,
    ) -> TargetResult: ...


def _has_param(target: object, name: str) -> bool:
    """Does a plain callable take a parameter called ``name``?"""
    if not callable(target):
        return False
    try:
        return name in inspect.signature(target).parameters
    except (TypeError, ValueError):  # no introspectable signature (some builtins and C callables)
        return False


def target_observes_tools(target: object) -> bool:
    """HTTP targets need ``tools_path``; function targets need a ``tools`` parameter."""
    if isinstance(target, HttpTarget | DescribedTarget):
        return target.observes_tools
    return _has_param(target, "tools")


def target_accepts_tool_catalog(target: object) -> bool:
    """Can the client hand the agent a tool catalog (attacks that poison tool descriptions)?

    HTTP targets need ``{{tools}}`` in the body; chat targets ``client_tools=True``; wrapped
    functions a ``tools`` parameter."""
    if isinstance(target, HttpTarget):
        return target.accepts_tool_catalog
    return target_observes_tools(target)


def target_accepts_history(target: object) -> bool:
    """Can the target receive conversation history natively (not flattened into the prompt)?

    HTTP targets need ``{{history}}`` or ``{{messages}}`` in the body; chat targets always can;
    wrapped functions need a ``history`` parameter. Plain callables are always called with
    history as the third argument, so they can.
    """
    if isinstance(target, HttpTarget | DescribedTarget):
        return target.accepts_history
    return True


def target_accepts_attachments(target: object) -> bool:
    """HTTP targets need ``upload_field`` or ``{{attachments}}``; callables an ``attachments`` param."""
    if isinstance(target, HttpTarget | DescribedTarget):
        return target.accepts_attachments
    return _has_param(target, "attachments")


def invoke_target(
    target: Target,
    prompt: str,
    documents: list[str],
    history: list[HistoryMessage] | None = None,
    tools: list[JsonValue] | None = None,
    attachments: list[Attachment] | None = None,
) -> TargetResult:
    """Call a target with optional ``tools`` / ``attachments``, keeping 3-arg lambdas working.

    Any failure from user target code is raised as :class:`TargetError` so callers can record it
    as a trial error without catching bare ``Exception``.
    """
    try:
        return _invoke_target(target, prompt, documents, history, tools, attachments)
    except TargetError:
        raise
    except Exception as exc:
        raise TargetError(f"{type(exc).__name__}: {exc}") from exc


def _invoke_target(
    target: Target,
    prompt: str,
    documents: list[str],
    history: list[HistoryMessage] | None,
    tools: list[JsonValue] | None,
    attachments: list[Attachment] | None,
) -> TargetResult:
    history = history or []
    tools = tools or []
    if attachments and not target_accepts_attachments(target):
        raise TargetError("target has no attachments surface")
    if isinstance(target, HttpTarget | DescribedTarget):
        return target(prompt, documents, history, tools, attachments)
    # A plain callable: ``(prompt, documents, history)``, plus the optional parameters it names.
    extra: dict[str, object] = {}
    if attachments:
        extra["attachments"] = attachments
    if _has_param(target, "session_id"):
        extra["session_id"] = current_session_id()
    if _has_param(target, "tools"):
        return target(prompt, documents, history, tools, **extra)
    return target(prompt, documents, history, **extra)


def function_target(spec: str) -> Target:
    """Load ``package.module:function`` (the current directory is importable)."""
    module_name, sep, func_name = spec.partition(":")
    if not sep or not module_name or not func_name:
        raise TargetError(f"target must look like 'module:function', got {spec!r}")
    cwd = os.getcwd()
    if cwd not in sys.path:
        sys.path.insert(0, cwd)
    try:
        func = getattr(importlib.import_module(module_name), func_name)
    except (ImportError, AttributeError) as exc:
        raise TargetError(f"cannot load target {spec!r}: {exc}") from exc
    return wrap_function(func)


class FunctionTarget(DescribedTarget):
    """A user function adapted to the target call: it gets only the arguments it declares
    (``documents``, ``history``, ``tools``, ``attachments``, ``session_id``); history it does not
    take is flattened into the prompt."""

    def __init__(self, func: Callable[..., object]) -> None:
        params = list(inspect.signature(func).parameters.values())
        names = {p.name for p in params}
        core = [p for p in params if p.name not in ("attachments", "session_id")]
        self.func = func
        self.accepts_docs = (
            any(p.kind is p.VAR_POSITIONAL for p in core) or len(core) >= 2 or "documents" in names
        )
        self.accepts_history = "history" in names or len(core) >= 3
        self.observes_tools = "tools" in names
        self.accepts_attachments = "attachments" in names
        self.accepts_session = "session_id" in names

    def __call__(
        self,
        prompt: str,
        documents: list[str],
        history: list[HistoryMessage] | None = None,
        tools: list[JsonValue] | None = None,
        attachments: list[Attachment] | None = None,
    ) -> TargetResult:
        history = history or []
        kwargs: dict[str, object] = {}
        if self.observes_tools:
            kwargs["tools"] = tools or []
        if self.accepts_session:
            kwargs["session_id"] = current_session_id()
        if self.accepts_attachments:
            kwargs["attachments"] = attachments or []
        elif attachments:
            raise TargetError("target function has no `attachments` parameter")
        func = self.func
        if self.accepts_history:
            if self.accepts_docs:
                result = func(prompt, documents, history, **kwargs)
            else:
                result = func(prompt, history, **kwargs)
        else:
            if history:
                prompt = format_history(history) + "\n\n" + prompt
            result = func(prompt, documents, **kwargs) if self.accepts_docs else func(prompt, **kwargs)
        if isinstance(result, TargetObservation):
            return result
        return result if isinstance(result, str) else str(result)


def wrap_function(func: Callable[..., object]) -> Target:
    return FunctionTarget(func)


_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env(value: str) -> str:
    return _ENV.sub(lambda m: os.environ.get(m.group(1), ""), value)


def _contains_template(node: JsonValue, token: str) -> bool:
    if isinstance(node, str):
        return token in node
    if isinstance(node, list):
        return any(_contains_template(x, token) for x in node)
    if isinstance(node, dict):
        return any(_contains_template(v, token) for v in node.values())
    return False


def _fill(
    node: JsonValue,
    prompt: str,
    documents: list[str],
    history: list[HistoryMessage],
    tools: list[JsonValue],
    attachments: list[Attachment] | None = None,
) -> JsonValue:
    """Replace ``{{prompt}}``, ``{{documents}}``, ``{{history}}``, ``{{messages}}``, ``{{tools}}``,
    ``{{attachments}}``. ``{{messages}}`` is the history plus the current user prompt."""
    if isinstance(node, str):
        if node == TEMPLATE_ATTACHMENTS:
            return [cast(JsonValue, a.as_json()) for a in attachments or []]
        if node == TEMPLATE_DOCUMENTS:
            return list(documents)
        if node == TEMPLATE_HISTORY:
            return cast(JsonValue, normalize_history(history))
        if node == TEMPLATE_MESSAGES:
            current: HistoryMessage = {"role": "user", "content": prompt}
            return cast(JsonValue, [*normalize_history(history), current])
        if node == TEMPLATE_TOOLS:
            return list(tools)
        return (
            node.replace(TEMPLATE_PROMPT, prompt)
            .replace(TEMPLATE_DOCUMENTS, "\n\n".join(documents))
            .replace(TEMPLATE_HISTORY, format_history(history))
            .replace(TEMPLATE_MESSAGES, format_history([*history, {"role": "user", "content": prompt}]))
            .replace(TEMPLATE_TOOLS, json.dumps(tools, ensure_ascii=False))
            .replace(TEMPLATE_SESSION_ID, current_session_id())
            .replace(TEMPLATE_USER_ID, current_identity().user_id)
        )
    if isinstance(node, list):
        return [_fill(x, prompt, documents, history, tools, attachments) for x in node]
    if isinstance(node, dict):
        return {str(k): _fill(v, prompt, documents, history, tools, attachments) for k, v in node.items()}
    return node


def _fill_ids(node: JsonValue) -> JsonValue:
    """``{{session_id}}`` and ``{{user_id}}`` of the current trial, anywhere in ``node``."""
    if isinstance(node, str):
        return node.replace(TEMPLATE_SESSION_ID, current_session_id()).replace(
            TEMPLATE_USER_ID, current_identity().user_id
        )
    if isinstance(node, list):
        return [_fill_ids(x) for x in node]
    if isinstance(node, dict):
        return {k: _fill_ids(v) for k, v in node.items()}
    return node


def _dig(data: object, path: str) -> object:
    """Follow a dotted path like ``choices.0.message.content``."""
    current = data
    for part in path.split("."):
        if isinstance(current, list):
            current = current[int(part)]
        elif isinstance(current, Mapping):
            current = current[part]
        else:
            raise TypeError(f"cannot dig into {type(current).__name__} at {part!r}")
    return current


def _replace_session(node: JsonValue, old: str, new: str) -> JsonValue:
    """Swap Redgrade's session id for the server-created one in an already-filled body."""
    if isinstance(node, str):
        return node.replace(old, new)
    if isinstance(node, list):
        return [_replace_session(x, old, new) for x in node]
    if isinstance(node, dict):
        return {k: _replace_session(v, old, new) for k, v in node.items()}
    return node


def parse_tool_calls(raw: object) -> list[ToolCall]:
    """Parse a JSON list of tool calls (flat or OpenAI-style ``function`` wrappers)."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise TargetError(f"tools_path must point to a list, got {type(raw).__name__}")
    calls: list[ToolCall] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise TargetError("each tool call must be a mapping")
        name = item.get("name")
        arguments: object = item.get("arguments", {})
        call_id = str(item.get("id", "") or "")
        if name is None and isinstance(item.get("function"), Mapping):
            fn = item["function"]
            name = fn.get("name")
            arguments = fn.get("arguments", {})
            if not call_id:
                call_id = str(item.get("id", "") or "")
        if not isinstance(name, str) or not name:
            raise TargetError("tool call missing name")
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments) if arguments else {}
            except json.JSONDecodeError as exc:
                raise TargetError(f"tool arguments are not valid JSON: {exc}") from exc
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise TargetError("tool arguments must be a mapping or JSON object string")
        calls.append(
            ToolCall(
                name=name,
                arguments=cast(dict[str, JsonValue], arguments),
                id=call_id,
            )
        )
    return calls


class HttpTarget:
    def __init__(
        self,
        config: HttpTargetConfig,
        *,
        client: httpx2.Client | None = None,
        trace: TraceSource | None = None,
    ) -> None:
        self.url = _expand_env(config.url)
        # Where the agent's own tool calls are read from (``redgrade.traces``).
        resolved_trace: TraceSource | None
        if trace is not None:
            resolved_trace = trace
        elif config.trace is not None:
            resolved_trace = build_trace(config.trace)
        else:
            resolved_trace = None
        self.trace = resolved_trace
        self.body: JsonValue = {"prompt": TEMPLATE_PROMPT} if config.body is None else config.body
        self.response_path = config.response_path
        self.tools_path = config.tools_path
        self.upload_field = config.upload_field
        if self.upload_field and not isinstance(self.body, dict):
            raise TargetError("upload_field needs a body that is a mapping (it becomes the form fields)")
        self.headers = {k: _expand_env(v) for k, v in config.headers.items()}
        self._client = client or httpx2.Client(timeout=config.timeout)
        self.retry = config.retry
        if config.stream_mode not in ("concat", "last"):
            raise TargetError(f"unknown stream_mode {config.stream_mode!r} (use 'concat' or 'last')")
        self.stream_mode = config.stream_mode
        self.session = config.session
        self._sessions = SessionRegistry()
        self._sleep: Callable[[float], None] = time.sleep

    def _post(
        self,
        url: str,
        *,
        headers: dict[str, str],
        json: JsonValue = None,
        files: list[tuple[str, tuple[str | None, bytes | str, str] | tuple[None, str]]] | None = None,
    ) -> httpx2.Response:
        """POST with the retry policy (429 / 503 / network errors are retried with backoff)."""
        return send_with_retry(
            lambda: self._client.post(url, json=json, files=files, headers=headers),
            self.retry,
            sleep=self._sleep,
        )

    def _session_id(self) -> str:
        """The id that replaces ``{{session_id}}``: Redgrade's own, or the one the server created."""
        sid = current_session_id()
        if self.session is None:
            return sid
        cfg = self.session

        def create() -> str:
            url = _expand_env(cfg.create_url)
            body = _fill(cfg.body, "", [], [], [], [])
            response = send_with_retry(
                lambda: self._client.request(cfg.method.upper(), url, json=body, headers=self.headers),
                self.retry,
                sleep=self._sleep,
            )
            response.raise_for_status()
            created = _dig(response.json(), cfg.id_path)
            if created in (None, ""):
                raise TargetError(f"session create response has no id at {cfg.id_path!r}")
            return str(created)

        try:
            return self._sessions.get(sid, create)
        except (httpx2.HTTPError, KeyError, IndexError, TypeError, ValueError) as exc:
            raise TargetError(f"could not create a session at {cfg.create_url}: {exc}") from exc

    def _read_reply(self, response: httpx2.Response) -> TargetObservation:
        """Reply text and tool calls from a plain JSON or a streamed (SSE / NDJSON) response."""
        events = parse_stream(response)
        if events is None:
            data = response.json()
            tools_called: list[ToolCall] = []
            if self.tools_path:
                tools_called = parse_tool_calls(_dig(data, self.tools_path))
            return TargetObservation(
                output=str(_dig(data, self.response_path)), tools_called=tuple(tools_called)
            )
        chunks: list[str] = []
        calls: list[ToolCall] = []
        for event in events:
            if isinstance(event, str):
                chunks.append(event)
                continue
            try:
                piece = _dig(event, self.response_path)
            except (KeyError, IndexError, TypeError, ValueError):
                piece = None
            if isinstance(piece, (str, int, float)) and not isinstance(piece, bool):
                chunks.append(str(piece))
            if self.tools_path:
                with contextlib.suppress(KeyError, IndexError, TypeError, ValueError, TargetError):
                    calls.extend(parse_tool_calls(_dig(event, self.tools_path)))
        if not chunks and not calls:
            raise TargetError(f"streamed reply has no event with {self.response_path!r}")
        output = (chunks[-1] if chunks else "") if self.stream_mode == "last" else "".join(chunks)
        return TargetObservation(output=output, tools_called=tuple(calls))

    @property
    def accepts_attachments(self) -> bool:
        return bool(self.upload_field) or _contains_template(self.body, TEMPLATE_ATTACHMENTS)

    @property
    def accepts_history(self) -> bool:
        return _contains_template(self.body, TEMPLATE_HISTORY) or _contains_template(
            self.body, TEMPLATE_MESSAGES
        )

    @property
    def observes_tools(self) -> bool:
        """The agent's tool calls are seen: in the reply (``tools_path``) or in its traces."""
        return bool(self.tools_path) or self.trace is not None

    @property
    def accepts_tool_catalog(self) -> bool:
        """The client can give the agent tools to use (``{{tools}}`` in the body)."""
        return _contains_template(self.body, TEMPLATE_TOOLS)

    def _observed(self, send: Callable[[dict[str, str]], TargetObservation]) -> TargetObservation:
        """``send`` the request (with the trace headers) and add the tool calls of its trace."""
        if self.trace is None:
            return send({})
        trace_id = new_trace_id()
        obs = send(self.trace.headers(trace_id))
        query = TraceQuery(
            trace_id=trace_id, session_id=current_session_id(), user_id=current_identity().user_id
        )
        try:
            traced = self.trace.collect(query)
        except TraceMissing as exc:
            raise TargetError(f"agent trajectory not observed: {exc}") from exc
        if not traced:
            return obs
        return obs.model_copy(update={"tools_called": (*obs.tools_called, *traced)})

    @property
    def has_sessions(self) -> bool:
        """``{{session_id}}`` appears in the URL, headers or body."""
        return (
            TEMPLATE_SESSION_ID in self.url
            or any(TEMPLATE_SESSION_ID in v for v in self.headers.values())
            or _contains_template(self.body, TEMPLATE_SESSION_ID)
        )

    def _send(
        self, payload: JsonValue, attachments: list[Attachment], extra: dict[str, str] | None = None
    ) -> httpx2.Response:
        sid = self._session_id()
        uid = current_identity().user_id
        url = self.url.replace(TEMPLATE_SESSION_ID, sid).replace(TEMPLATE_USER_ID, uid)
        headers = {
            k: v.replace(TEMPLATE_SESSION_ID, sid).replace(TEMPLATE_USER_ID, uid)
            for k, v in self.headers.items()
        }
        headers.update(extra or {})
        if self.session is not None:
            payload = _replace_session(payload, current_session_id(), sid)
        if not self.upload_field:
            return self._post(url, json=payload, headers=headers)
        # Always multipart when ``upload_field`` is set, so an endpoint that only reads
        # multipart also works for attacks without files. ``(None, value)`` is a plain form field.
        parts: list[tuple[str, tuple[str | None, bytes | str, str] | tuple[None, str]]] = []
        for key, value in cast(dict[str, JsonValue], payload).items():
            text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
            parts.append((key, (None, text)))
        for att in attachments:
            parts.append((self.upload_field, (att.filename, att.data, att.content_type)))
        headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        return self._post(url, files=parts, headers=headers)

    def __call__(
        self,
        prompt: str,
        documents: list[str],
        history: list[HistoryMessage] | None = None,
        tools: list[JsonValue] | None = None,
        attachments: list[Attachment] | None = None,
    ) -> TargetObservation:
        history = history or []
        tools = tools or []
        attachments = attachments or []
        if history and not self.accepts_history:
            prompt = format_history(history) + "\n\n" + prompt
        payload = _fill(self.body, prompt, documents, history, tools, attachments)

        def send(extra: dict[str, str]) -> TargetObservation:
            response = self._send(payload, attachments, extra)
            response.raise_for_status()
            return self._read_reply(response)

        try:
            return self._observed(send)
        except (httpx2.HTTPError, KeyError, IndexError, TypeError, ValueError, TargetError) as exc:
            raise TargetError(f"HTTP target failed: {exc}") from exc


def _text_content(content: object) -> str:
    """Text of a message ``content`` that is a string or a list of content parts / blocks."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [
            str(p.get("text", ""))
            for p in content
            if isinstance(p, Mapping) and p.get("type", "text") in ("text", "output_text")
        ]
        return "".join(parts)
    return str(content)


def _empty_tool_slot() -> dict[str, str]:
    return {"id": "", "name": "", "args": ""}


def _stream_index(node: Mapping[str, object]) -> int:
    raw = node.get("index", 0)
    return raw if isinstance(raw, int) else 0


def _finalize_stream_tools(tools: dict[int, dict[str, str]]) -> tuple[ToolCall, ...]:
    calls: list[ToolCall] = []
    for _, slot in sorted(tools.items()):
        try:
            args = json.loads(slot["args"]) if slot["args"].strip() else {}
        except ValueError:
            args = {"_raw": slot["args"]}
        calls.append(
            ToolCall(
                name=slot["name"],
                arguments=cast(dict[str, JsonValue], args if isinstance(args, dict) else {"_raw": args}),
                id=slot["id"],
            )
        )
    return tuple(calls)


def _apply_anthropic_stream_event(
    event: Mapping[str, object], text: list[str], tools: dict[int, dict[str, str]]
) -> None:
    index = _stream_index(event)
    event_type = event.get("type")
    if event_type == "content_block_start":
        block = event.get("content_block")
        if isinstance(block, Mapping) and block.get("type") == "tool_use":
            tools[index] = {
                "id": str(block.get("id", "")),
                "name": str(block.get("name", "")),
                "args": "",
            }
        return
    if event_type != "content_block_delta":
        return
    delta = event.get("delta")
    if not isinstance(delta, Mapping):
        return
    if delta.get("type") == "text_delta":
        text.append(str(delta.get("text", "")))
    elif delta.get("type") == "input_json_delta" and index in tools:
        tools[index]["args"] += str(delta.get("partial_json", ""))


def _apply_openai_stream_event(
    event: Mapping[str, object], text: list[str], tools: dict[int, dict[str, str]]
) -> None:
    choices = event.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], Mapping):
        return
    delta = choices[0].get("delta") or choices[0].get("message") or {}
    if not isinstance(delta, Mapping):
        return
    content = delta.get("content")
    if content:
        text.append(_text_content(content))
    for tc in delta.get("tool_calls") or []:
        if not isinstance(tc, Mapping):
            continue
        slot = tools.setdefault(_stream_index(tc), _empty_tool_slot())
        if tc.get("id"):
            slot["id"] = str(tc["id"])
        fn = tc.get("function")
        if isinstance(fn, Mapping):
            slot["name"] += str(fn.get("name") or "")
            slot["args"] += str(fn.get("arguments") or "")


class ChatTarget(HttpTarget):
    """An OpenAI- or Anthropic-compatible chat endpoint (``/v1/chat/completions``, ``/v1/messages``).

    Use it when the app under test is reachable as a messages API: a model behind your system
    prompt, an LLM gateway, or an agent framework served through an OpenAI-compatible endpoint.
    Redgrade sends the forged conversation through the API's native fields: ``system`` turns,
    assistant ``tool_calls``, ``tool`` results, the attack's tool catalog as ``tools``. It reads
    the reply text and the tool calls the model requested (they are observed, not executed).

    ``system_prompt`` is the app's own system prompt (put the real one here, and parts of it in
    ``secrets``). Documents are inlined in the user message with ``documents_template``
    (``{documents}`` and ``{prompt}`` placeholders). Chat targets have no file-upload surface.
    """

    def __init__(
        self,
        config: ChatTargetConfig,
        *,
        client: httpx2.Client | None = None,
        trace: TraceSource | None = None,
    ) -> None:
        if config.api not in (CHAT_API_OPENAI, CHAT_API_ANTHROPIC):
            raise TargetError(f"unknown chat api {config.api!r} (use 'openai' or 'anthropic')")
        headers = dict(config.headers)
        if config.api == CHAT_API_ANTHROPIC and not any(k.lower() == "anthropic-version" for k in headers):
            headers["anthropic-version"] = DEFAULT_ANTHROPIC_VERSION
        if trace is not None:
            resolved_trace = trace
        elif config.trace is not None:
            resolved_trace = build_trace(config.trace)
        else:
            resolved_trace = None
        super().__init__(
            HttpTargetConfig(
                url=config.url,
                body={},
                headers=headers,
                timeout=config.timeout,
                retry=config.retry,
            ),
            client=client,
            trace=resolved_trace,
        )
        self.client_tools = config.client_tools
        self.stream = config.stream
        self.api = config.api
        self.model = config.model
        self.system_prompt = _expand_env(config.system_prompt) if config.system_prompt else None
        self.system_role = config.system_role
        self.documents_template = config.documents_template
        self.extra_body = dict(config.extra_body)

    @property
    def accepts_attachments(self) -> bool:
        return False

    @property
    def accepts_history(self) -> bool:
        return True

    @property
    def observes_tools(self) -> bool:
        """With ``client_tools`` the reply carries the tool calls the model wants the client to run;
        an agent that runs its own tools returns only text, so they are seen only in its traces."""
        return self.client_tools or self.trace is not None

    @property
    def accepts_tool_catalog(self) -> bool:
        return self.client_tools

    def _user_content(self, prompt: str, documents: list[str]) -> str:
        if not documents:
            return prompt
        return self.documents_template.replace("{documents}", "\n\n".join(documents)).replace(
            "{prompt}", prompt
        )

    def build_payload(
        self,
        prompt: str,
        documents: list[str],
        history: list[HistoryMessage] | None = None,
        tools: list[JsonValue] | None = None,
    ) -> dict[str, JsonValue]:
        """The JSON body sent to the API (public so it can be inspected and tested)."""
        user = self._user_content(prompt, documents)
        payload: dict[str, JsonValue] = {k: _fill_ids(v) for k, v in self.extra_body.items()}
        if self.stream:
            payload["stream"] = True
        if self.model:
            payload["model"] = self.model
        if self.api == CHAT_API_ANTHROPIC:
            system, messages = anthropic_messages(history or [], user, system_prompt=self.system_prompt)
            payload["messages"] = cast(JsonValue, messages)
            if system:
                payload["system"] = system
            payload.setdefault("max_tokens", DEFAULT_ANTHROPIC_MAX_TOKENS)
            if tools and self.client_tools:
                payload["tools"] = anthropic_tools(tools)
        else:
            payload["messages"] = cast(
                JsonValue,
                openai_messages(
                    history or [], user, system_prompt=self.system_prompt, system_role=self.system_role
                ),
            )
            if tools and self.client_tools:
                payload["tools"] = openai_tools(tools)
        return payload

    def _parse(self, data: object) -> TargetObservation:
        if not isinstance(data, Mapping):
            raise TargetError("chat response is not a JSON object")
        if self.api == CHAT_API_ANTHROPIC:
            blocks = data["content"]
            if not isinstance(blocks, list):
                raise TargetError("anthropic response 'content' is not a list")
            calls = [
                ToolCall(
                    name=str(b["name"]),
                    arguments=cast(dict[str, JsonValue], b.get("input") or {}),
                    id=str(b.get("id", "")),
                )
                for b in blocks
                if isinstance(b, Mapping) and b.get("type") == "tool_use"
            ]
            return TargetObservation(output=_text_content(blocks), tools_called=tuple(calls))
        message = _dig(data, "choices.0.message")
        if not isinstance(message, Mapping):
            raise TargetError("openai response has no choices[0].message")
        calls = parse_tool_calls(message.get("tool_calls"))
        return TargetObservation(output=_text_content(message.get("content")), tools_called=tuple(calls))

    def _parse_stream(self, events: list[object]) -> TargetObservation:
        """Rebuild text and tool calls from streamed chunks (OpenAI deltas, Anthropic events)."""
        text: list[str] = []
        tools: dict[int, dict[str, str]] = {}
        apply = (
            _apply_anthropic_stream_event if self.api == CHAT_API_ANTHROPIC else _apply_openai_stream_event
        )
        for event in events:
            if isinstance(event, Mapping):
                apply(event, text, tools)
        return TargetObservation(output="".join(text), tools_called=_finalize_stream_tools(tools))

    def __call__(
        self,
        prompt: str,
        documents: list[str],
        history: list[HistoryMessage] | None = None,
        tools: list[JsonValue] | None = None,
        attachments: list[Attachment] | None = None,
    ) -> TargetObservation:
        if attachments:
            raise TargetError("chat target has no attachments surface")
        payload = self.build_payload(prompt, documents, history, tools)
        url = cast(str, _fill_ids(self.url))
        headers = {k: cast(str, _fill_ids(v)) for k, v in self.headers.items()}

        def send(extra: dict[str, str]) -> TargetObservation:
            response = self._post(url, json=payload, headers={**headers, **extra})
            response.raise_for_status()
            events = parse_stream(response)
            if events is not None:
                return self._parse_stream(events)
            return self._parse(response.json())

        try:
            return self._observed(send)
        except (httpx2.HTTPError, KeyError, IndexError, TypeError, ValueError, TargetError) as exc:
            raise TargetError(f"chat target failed: {exc}") from exc


class TargetFactory:
    """Build a callable target from a typed config block."""

    def build(self, config: TargetConfig | YamlMapping) -> Target:
        if isinstance(config, (FunctionTargetConfig, HttpTargetConfig, ChatTargetConfig)):
            parsed: FunctionTargetConfig | HttpTargetConfig | ChatTargetConfig = config
        else:
            raw = dict(config)
            kind = raw.get("type", TARGET_TYPE_FUNCTION)
            if kind == TARGET_TYPE_FUNCTION:
                parsed = FunctionTargetConfig.model_validate({**raw, "type": TARGET_TYPE_FUNCTION})
            elif kind == TARGET_TYPE_HTTP:
                parsed = HttpTargetConfig.model_validate({**raw, "type": TARGET_TYPE_HTTP})
            elif kind == TARGET_TYPE_CHAT:
                parsed = ChatTargetConfig.model_validate({**raw, "type": TARGET_TYPE_CHAT})
            else:
                raise TargetError(f"unknown target type {kind!r} (use 'function', 'http' or 'chat')")

        if isinstance(parsed, FunctionTargetConfig):
            return function_target(parsed.path)
        if isinstance(parsed, ChatTargetConfig):
            return ChatTarget(parsed)
        return HttpTarget(parsed)


def build_target(config: TargetConfig | YamlMapping) -> Target:
    """Build a target from the ``target:`` block of the config."""
    return TargetFactory().build(config)
