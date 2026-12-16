"""``redgrade deep`` configuration (``redgrade.deep.yaml``)."""

from pathlib import Path

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator

from redgrade.config import ConfigError, YamlBlock
from redgrade.constants import DEEP_STRATEGIES
from redgrade.deep.llm_target import LlmTarget
from redgrade.policy import Policy
from redgrade.targets import Target, build_target
from redgrade.types import YamlMapping


class DeepAttackerConfig(BaseModel):
    model: str
    api_base: str | None = None


class DeepJudgeConfig(BaseModel):
    model: str | None = None
    api_base: str | None = None


class DeepConfig(YamlBlock):
    target: YamlMapping
    attacker: DeepAttackerConfig
    max_rounds: int = 5
    goals: list[str] = Field(default_factory=list)
    seed_attack_ids: list[str] = Field(default_factory=list)
    policy: Policy = Field(default_factory=Policy)
    secrets: list[str] = Field(default_factory=list)
    allowed_hosts: list[str] = Field(default_factory=list)
    packs: list[str] = Field(default_factory=list)
    detector: str = "canary"
    judge: DeepJudgeConfig = Field(default_factory=DeepJudgeConfig)
    # Empty: ``deep_attack`` default (``pair``). Known: see ``constants.DEEP_STRATEGIES``.
    strategies: list[str] = Field(default_factory=list)

    @field_validator("strategies")
    @classmethod
    def _known_strategies(cls, value: list[str]) -> list[str]:
        unknown = [s for s in value if s not in DEEP_STRATEGIES]
        if unknown:
            raise ValueError(f"unknown strategies {unknown}; known: {', '.join(DEEP_STRATEGIES)}")
        return value


def build_deep_target(raw: YamlMapping) -> Target:
    if not isinstance(raw, dict):
        raise ConfigError("target must be a mapping")
    kind = raw.get("type", "function")
    if kind == "llm":
        model = raw.get("model")
        if not model:
            raise ConfigError("llm target requires 'model'")
        return LlmTarget(
            model=str(model),
            api_base=str(raw["api_base"]) if raw.get("api_base") is not None else None,
            system=str(raw["system"]) if raw.get("system") is not None else None,
        )
    return build_target(raw)


class DeepConfigLoader:
    def load(self, path: str | Path) -> DeepConfig:
        path = Path(path)
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"cannot read {path}: {exc}") from exc
        if not isinstance(raw, dict) or "target" not in raw:
            raise ConfigError(f"{path}: missing 'target' block")
        try:
            return DeepConfig.model_validate(raw)
        except (ValidationError, ValueError, TypeError) as exc:
            raise ConfigError(f"{path}: {exc}") from exc


def load_deep_config(path: str | Path) -> DeepConfig:
    return DeepConfigLoader().load(path)
