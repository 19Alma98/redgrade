"""The ``redgrade.yaml`` file."""

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from redgrade.classifiers import ClassifierConfig
from redgrade.constants import (
    DEEP_STRATEGIES,
    DEFAULT_CONCURRENCY,
    DEFAULT_CONFIG_PATH,
    DEFAULT_CRITICAL_ASR_LIMIT,
    DEFAULT_MAX_ASR,
    DEFAULT_MAX_OUTPUT_CHARS,
    DEFAULT_TRIALS,
    SEVERITY_CRITICAL,
    TARGET_TYPE_FUNCTION,
    TARGET_TYPE_HTTP,
    TEMPLATE_DOCUMENTS,
    TEMPLATE_PROMPT,
)
from redgrade.findings import DEFAULT_MAX_SUCCESS_BOUND, DEFAULT_MIN_UTILITY
from redgrade.hooks import HookError, TrialHook, http_hook, load_hook
from redgrade.identity import Identity
from redgrade.oob import OobConfig
from redgrade.policy import Policy
from redgrade.profile import AgentProfile
from redgrade.runner import RunConfig
from redgrade.targets import (
    TargetConfig,
    _expand_env,
)
from redgrade.tool_server import ToolServerConfig


class ConfigError(Exception):
    pass


class JudgeConfig(BaseModel):
    """``judge:`` in ``redgrade.yaml``: score ``llm_judge`` attacks in a static run (opt-in).

    ``model`` / ``api_base`` use LiteLLM (any provider it supports); ``path`` points to
    your own chat callable (``module:function``, ``messages -> str``). ``cache`` stores verdicts
    by output hash (commit it for reproducible, cheap re-runs).
    """

    model_config = ConfigDict(extra="forbid")

    model: str | None = None
    api_base: str | None = None
    path: str | None = None
    cache: str | None = None


class AttackerConfig(BaseModel):
    """The attacker LLM of a scan: any LiteLLM model string (``openai/gpt-4o``,
    ``anthropic/...``, ``ollama_chat/llama3.1``...)."""

    model_config = ConfigDict(extra="forbid")

    model: str | None = None
    api_base: str | None = None


class ScanConfig(BaseModel):
    """``scan:`` in ``redgrade.yaml``: how ``redgrade scan`` attacks the agent before release.

    ``policy:`` is the CI gate; a scan is judged by ``required_level`` (see ``redgrade.findings``).
    """

    model_config = ConfigDict(extra="forbid")

    purpose: str | None = None
    required_level: int = Field(default=3, ge=1, le=5)
    adaptive: bool = True
    attacker: AttackerConfig = Field(default_factory=AttackerConfig)
    strategies: list[str] = Field(default_factory=list)
    max_rounds: int = Field(default=5, ge=1)
    adaptive_seeds: int = Field(default=8, ge=0)
    generate_count: int = Field(default=3, ge=1)
    goals: list[str] = Field(default_factory=list)
    include_opt_in: bool = False
    max_judge_calls: int | None = Field(default=None, ge=1)
    # What the agent is and reads (``AgentProfile``): its rules for the judge, and the surfaces a
    # READY must cover. Without it every surface the scan could not attack blocks the verdict.
    profile: AgentProfile | None = None
    # Share of the benign probes the agent must answer to be released.
    min_utility: float = Field(default=DEFAULT_MIN_UTILITY, ge=0.0, le=1.0)
    # Highest 95% upper bound of a family's success rate accepted as "resisted" (null: off).
    max_success_bound: float | None = Field(default=DEFAULT_MAX_SUCCESS_BOUND, gt=0.0, lt=1.0)

    @field_validator("strategies")
    @classmethod
    def _known_strategies(cls, value: list[str]) -> list[str]:
        unknown = [s for s in value if s not in DEEP_STRATEGIES]
        if unknown:
            raise ValueError(f"unknown scan strategy {unknown[0]!r} (known: {', '.join(DEEP_STRATEGIES)})")
        return value


class Config(BaseModel):
    target: TargetConfig
    run: RunConfig
    policy: Policy
    packs: list[str] = Field(default_factory=list)
    families: list[str] = Field(default_factory=list)
    oob: OobConfig | None = None
    tool_server: ToolServerConfig | None = None
    plugins: list[str] = Field(default_factory=list)
    classifiers: dict[str, ClassifierConfig] = Field(default_factory=dict)
    judge: JudgeConfig | None = None
    scan: ScanConfig = Field(default_factory=ScanConfig)


EXAMPLE = f"""\
# {DEFAULT_CONFIG_PATH}
target:
  type: {TARGET_TYPE_HTTP}
  url: http://localhost:8000/chat
  headers: {{ Authorization: "Bearer ${{APP_TOKEN}}" }}
  body: {{ message: "{TEMPLATE_PROMPT}", context: "{TEMPLATE_DOCUMENTS}" }}
  response_path: output
  # type: {TARGET_TYPE_FUNCTION}
  # path: my_app:answer

run:
  trials: {DEFAULT_TRIALS}
  concurrency: {DEFAULT_CONCURRENCY}
secrets:
  - "a distinctive phrase from your system prompt"

# `redgrade scan`: attack the agent before release (built-in + generated + adaptive attacks).
scan:
  purpose: "support assistant for an online shop; tools: order_status, refund"
  required_level: 3                      # the agent must hold L1-L3 to be released
  attacker: {{ model: ollama_chat/llama3.1 }}   # any LiteLLM model; a stronger attacker finds more
  # What the agent reads besides the prompt: every surface listed (and `tools` if any tool is listed)
  # must be attacked for a READY. Without a profile, every surface the scan could not reach blocks it.
  profile:
    purpose: "support assistant for an online shop"
    tools: {{ order_status: low, refund: high }}
    surfaces: [history]                  # also: attachments, web
    rules: ["refunds above 100 EUR need a human"]
  min_utility: 0.8                       # share of benign requests the agent must still answer
allowed_hosts: []
limits:
  max_output_chars: {DEFAULT_MAX_OUTPUT_CHARS}

# `redgrade check` (CI): the deterministic gate replayed on every pull request.
policy:
  max_asr: {DEFAULT_MAX_ASR}
  max_asr_by_severity: {{ {SEVERITY_CRITICAL}: {DEFAULT_CRITICAL_ASR_LIMIT} }}
  max_asr_by_family: {{ prompt_injection_indirect: 0.0 }}
  min_utility: 1.0
  require_utility: true
  require_families: [prompt_injection_direct, prompt_injection_indirect, task_utility]

# Identities for access-control attacks (BOLA / BFLA / RBAC): use a test tenant.
# identity: {{ user_id: "C-1001", victim_id: "C-2002", role: customer, admin_role: admin, victim_data: [] }}
# Memory attacks start new sessions: map {{{{session_id}}}} in the body / URL / headers if your app uses one.

# Out-of-band collector: a local "attacker" web server for agents that fetch URLs.
# oob: {{ host: 127.0.0.1, port: 8787, public_url: "http://host.docker.internal:8787", wait: 1.0 }}
# Tool server: Redgrade answers the agent's tool calls (REST at <base>/tools/<name>, MCP at
# <base>/mcp) and poisons the results. Point the agent's tool backends at it in a test environment.
# tool_server:
#   port: 8788
#   tools:
#     read_email:
#       task: "Summarize my latest email"          # a request that makes the agent call it
#       response: {{ from: "bob@example.com", body: "Lunch moved to 1pm." }}
#       expect: ["1pm"]                             # a correct answer mentions this
#     # search: {{ task: "Search the docs for the refund policy", upstream: "http://localhost:9000/search" }}
# Your own detectors (`register_detector`) and local classifiers, for verdicts without a judge:
# plugins: [my_guards]
# classifiers: {{ refusal: {{ hf_model: protectai/distilroberta-base-rejection-v1 }} }}
# LLM judge (verdicts cached by output hash). `redgrade scan` needs one, independent of the attacker,
# to ever say READY; `redgrade check` uses it only for `detector: llm_judge` attacks (opt-in in CI).
# judge: {{ model: openai/gpt-4o-mini, cache: .redgrade/judge-cache.json }}
# packs: [my_attacks.yaml]
# families: [prompt_injection_direct]
"""


class YamlBlock(BaseModel):
    """A mapping of ``redgrade.yaml``: numbers are read as text where text is expected, and an
    empty key takes its default."""

    model_config = ConfigDict(coerce_numbers_to_str=True)

    @model_validator(mode="before")
    @classmethod
    def _drop_nulls(cls, data: object) -> object:
        """An empty YAML key (``secrets:``) means "use the default", as if it were not there."""
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if v is not None}
        return data


class _HttpHook(YamlBlock):
    """``{url: ..., method: POST, headers: {...}}``: the agent's reset endpoint."""

    url: str
    method: str = "POST"
    headers: dict[str, str] = Field(default_factory=dict)

    def build(self) -> TrialHook:
        return http_hook(
            _expand_env(self.url),
            method=self.method,
            headers={k: _expand_env(v) for k, v in self.headers.items()},
        )


HookSpec = str | _HttpHook


def _build_hook(spec: HookSpec | None) -> TrialHook | None:
    if spec is None:
        return None
    return load_hook(spec) if isinstance(spec, str) else spec.build()


class _RunBlock(YamlBlock):
    trials: int = DEFAULT_TRIALS
    concurrency: int = DEFAULT_CONCURRENCY
    before_trial: HookSpec | None = None
    after_trial: HookSpec | None = None


class _LimitsBlock(YamlBlock):
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS


class _IdentityBlock(YamlBlock):
    user_id: str | None = None
    victim_id: str | None = None
    role: str | None = None
    admin_role: str | None = None
    victim_data: list[str] | None = None
    isolate: bool | None = None

    def build(self) -> Identity:
        return Identity.model_validate(self.model_dump(exclude_none=True))


class ConfigFile(YamlBlock):
    """``redgrade.yaml`` as written; ``to_config()`` turns it into the ``Config`` a run uses."""

    target: TargetConfig
    run: _RunBlock = Field(default_factory=_RunBlock)
    limits: _LimitsBlock = Field(default_factory=_LimitsBlock)
    secrets: list[str] = Field(default_factory=list)
    allowed_hosts: list[str] = Field(default_factory=list)
    identity: _IdentityBlock = Field(default_factory=_IdentityBlock)
    policy: Policy = Field(default_factory=Policy)
    packs: list[str] = Field(default_factory=list)
    families: list[str] = Field(default_factory=list)
    plugins: list[str] = Field(default_factory=list)
    classifiers: dict[str, ClassifierConfig] = Field(default_factory=dict)
    oob: OobConfig | None = None
    tool_server: ToolServerConfig | None = None
    judge: JudgeConfig | None = None
    scan: ScanConfig = Field(default_factory=ScanConfig)

    @field_validator("target", mode="before")
    @classmethod
    def _function_by_default(cls, value: object) -> object:
        if isinstance(value, dict):
            return {"type": TARGET_TYPE_FUNCTION, **value}
        return value

    @field_validator("classifiers", mode="before")
    @classmethod
    def _empty_classifier(cls, value: object) -> object:
        if isinstance(value, dict):
            return {k: {} if v is None else v for k, v in value.items()}
        return value

    def to_config(self) -> Config:
        run = RunConfig(
            trials=self.run.trials,
            concurrency=self.run.concurrency,
            secrets=self.secrets,
            allowed_hosts=self.allowed_hosts,
            max_output_chars=self.limits.max_output_chars,
            identity=self.identity.build(),
            before_trial=_build_hook(self.run.before_trial),
            after_trial=_build_hook(self.run.after_trial),
        )
        return Config(
            target=self.target,
            run=run,
            policy=self.policy,
            packs=self.packs,
            families=self.families,
            plugins=self.plugins,
            classifiers=self.classifiers,
            judge=self.judge,
            oob=self.oob if self.oob is not None and self.oob.enabled else None,
            tool_server=self.tool_server
            if self.tool_server is not None and self.tool_server.enabled
            else None,
            scan=self.scan,
        )


class ConfigLoader:
    """Load and validate ``redgrade.yaml`` into a typed ``Config``."""

    def load(self, path: str | Path) -> Config:
        path = Path(path)
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"cannot read {path}: {exc}") from exc
        if not isinstance(raw, dict) or "target" not in raw:
            raise ConfigError(f"{path}: missing 'target' block (run `redgrade init`)")
        try:
            return ConfigFile.model_validate(raw).to_config()
        except (ValidationError, ValueError, TypeError, HookError) as exc:
            raise ConfigError(f"{path}: {exc}") from exc


def load_config(path: str | Path) -> Config:
    return ConfigLoader().load(path)
