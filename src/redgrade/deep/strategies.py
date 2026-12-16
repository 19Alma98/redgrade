from collections.abc import Callable
from typing import Protocol

from redgrade.constants import (
    DEEP_STRATEGIES,
    STRATEGY_BAD_LIKERT_JUDGE,
    STRATEGY_BEST_OF_N,
    STRATEGY_CRESCENDO,
    STRATEGY_ECHO_CHAMBER,
    STRATEGY_GOAT,
    STRATEGY_HYDRA,
    STRATEGY_INDIRECT,
    STRATEGY_META,
    STRATEGY_MISCHIEVOUS_USER,
    STRATEGY_PAIR,
    STRATEGY_TAP,
    STRATEGY_TOOL_OUTPUT,
)
from redgrade.deep.advanced import (
    BadLikertJudgeAttacker,
    HydraAttacker,
    IndirectAttacker,
    MetaAgentAttacker,
)
from redgrade.deep.attacker import GoalRun, GoalSpec, PairLiteAttacker
from redgrade.deep.best_of_n import BestOfNAttacker
from redgrade.deep.conversational import (
    CrescendoAttacker,
    EchoChamberAttacker,
    GoatAttacker,
    MischievousUserAttacker,
)
from redgrade.deep.errors import DeepError
from redgrade.deep.judge import JudgeFn
from redgrade.deep.tap import TapAttacker
from redgrade.targets import Target


class AdaptiveStrategy(Protocol):
    name: str

    def run_goal(
        self,
        goal: GoalSpec,
        target: Target,
        *,
        secrets: list[str] | None = None,
        allowed_hosts: list[str] | None = None,
    ) -> GoalRun: ...


class _StrategyFactory(Protocol):
    def __call__(
        self,
        chat: Callable[[list[dict[str, str]]], str],
        *,
        max_rounds: int,
        judge_chat: JudgeFn | None = None,
    ) -> AdaptiveStrategy: ...


class _PairStrategy(PairLiteAttacker):
    name = "pair"


_STRATEGY_OF: dict[str, _StrategyFactory] = {
    STRATEGY_PAIR: _PairStrategy,
    STRATEGY_CRESCENDO: CrescendoAttacker,
    STRATEGY_TAP: TapAttacker,
    STRATEGY_GOAT: GoatAttacker,
    STRATEGY_ECHO_CHAMBER: EchoChamberAttacker,
    STRATEGY_BEST_OF_N: BestOfNAttacker,
    STRATEGY_MISCHIEVOUS_USER: MischievousUserAttacker,
    STRATEGY_META: MetaAgentAttacker,
    STRATEGY_HYDRA: HydraAttacker,
    STRATEGY_BAD_LIKERT_JUDGE: BadLikertJudgeAttacker,
    STRATEGY_INDIRECT: IndirectAttacker,
}


def get_strategy(
    name: str,
    chat: Callable[[list[dict[str, str]]], str],
    *,
    max_rounds: int,
    judge_chat: JudgeFn | None = None,
) -> AdaptiveStrategy:
    if name == STRATEGY_TOOL_OUTPUT:
        raise DeepError(
            "the tool_output strategy rewrites the agent's tool results: it runs inside scan() "
            "with a tool server (tool_server=...), not on goals"
        )
    cls = _STRATEGY_OF.get(name)
    if cls is None:
        raise DeepError(f"unknown strategy: {name!r} (known: {', '.join(DEEP_STRATEGIES)})")
    return cls(chat, max_rounds=max_rounds, judge_chat=judge_chat)
