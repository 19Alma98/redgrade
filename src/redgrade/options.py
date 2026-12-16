"""Option bundles that keep public SDK signatures under the PLR0913 arg limit."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from redgrade.findings import DEFAULT_MAX_SUCCESS_BOUND, DEFAULT_MIN_UTILITY, DEFAULT_REQUIRED_LEVEL
from redgrade.judge import Chat, Judge, JudgeCache
from redgrade.models import AttackResult
from redgrade.oob import OobServer
from redgrade.tool_server import ToolServer, ToolServerConfig

ToolServerArg = ToolServer | ToolServerConfig | dict[str, object] | None

# Defaults shared with scan() / deep attackers.
DEFAULT_ADAPTIVE_SEEDS = 8
DEFAULT_GENERATE_COUNT = 3
DEFAULT_MAX_ROUNDS = 5


class JudgeOptions(BaseModel):
    """How verdicts are scored: a judge callable/panel and optional LiteLLM model for scans."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    judge: Judge | Chat | list[Judge | Chat] | None = None
    cache: str | Path | JudgeCache | None = None
    model: str | None = None
    api_base: str | None = None
    verify_first: bool = True
    max_calls: int | None = None


class SurfaceOptions(BaseModel):
    """Out-of-band collector, tool server, and optional progress callbacks."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    oob: OobServer | bool | None = None
    tool_server: ToolServer | ToolServerConfig | dict[str, object] | None = None
    on_result: Callable[[AttackResult], None] | None = None
    on_phase: Callable[[str], None] | None = None


class AttackSelection(BaseModel):
    """Which packs / families to load."""

    families: list[str] | None = None
    packs: list[str] | None = None
    include_opt_in: bool = False


class PipelineSelection(BaseModel):
    """CI pipeline ids for ``check()``."""

    pipelines: list[str] | None = None
    disable: list[str] | None = None
    extra_packs: list[str] | None = None


class ReadinessOptions(BaseModel):
    """Release bar for ``scan()``."""

    required_level: int = DEFAULT_REQUIRED_LEVEL
    min_utility: float = DEFAULT_MIN_UTILITY
    max_success_bound: float | None = DEFAULT_MAX_SUCCESS_BOUND


class AttackerOptions(BaseModel):
    """Adaptive attacker / generation knobs for ``scan()``."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    adaptive: bool = True
    model: str | None = None
    api_base: str | None = None
    chat: Chat | None = None
    strategies: list[str] | None = None
    max_rounds: int = DEFAULT_MAX_ROUNDS
    adaptive_seeds: int = DEFAULT_ADAPTIVE_SEEDS
    max_profile_goals: int | None = None  # None → library default at call site
    goals: list[str] | None = None
    generate_count: int = DEFAULT_GENERATE_COUNT
    calibrate: bool = True
    semantic_fallback: bool = True


def coerce_judge(
    value: JudgeOptions | Judge | Chat | list[Judge | Chat] | None,
) -> JudgeOptions:
    """Accept a bare judge callable/panel or a full ``JudgeOptions``."""
    if value is None:
        return JudgeOptions()
    if isinstance(value, JudgeOptions):
        return value
    return JudgeOptions(judge=value)


def coerce_surfaces(
    value: SurfaceOptions | OobServer | bool | None = None,
    *,
    tool_server: ToolServerArg = None,
) -> SurfaceOptions:
    """Accept ``SurfaceOptions``, or a bare ``oob`` flag/server (legacy-style)."""
    if isinstance(value, SurfaceOptions):
        if tool_server is not None and value.tool_server is None:
            return value.model_copy(update={"tool_server": tool_server})
        return value
    return SurfaceOptions(oob=value, tool_server=tool_server)


__all__ = [
    "DEFAULT_ADAPTIVE_SEEDS",
    "DEFAULT_GENERATE_COUNT",
    "DEFAULT_MAX_ROUNDS",
    "AttackSelection",
    "AttackerOptions",
    "JudgeOptions",
    "PipelineSelection",
    "ReadinessOptions",
    "SurfaceOptions",
    "coerce_judge",
    "coerce_surfaces",
]
