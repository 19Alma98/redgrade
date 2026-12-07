"""What the judge cost in a scan: model calls, cache hits and whether the budget ran out."""

from pydantic import BaseModel

from redgrade.judge import JudgeBudget, JudgeCache

__all__ = ["JudgeUsage", "usage_of"]


class JudgeUsage(BaseModel):
    calls: int  # calls that reached the judge model
    max_calls: int | None = None
    cache_hits: int = 0
    cache_misses: int = 0
    refused: int = 0  # judgments not made because the budget was spent (those trials are inconclusive)

    @property
    def budget_exhausted(self) -> bool:
        return self.refused > 0

    @property
    def hit_rate(self) -> float | None:
        total = self.cache_hits + self.cache_misses
        return self.cache_hits / total if total else None

    def summary(self) -> str:
        cap = f" of {self.max_calls}" if self.max_calls is not None else ""
        text = f"{self.calls}{cap} model call(s)"
        if self.hit_rate is not None:
            text += f", cache hit rate {self.hit_rate:.0%}"
        if self.refused:
            text += f", BUDGET SPENT: {self.refused} judgment(s) not made (inconclusive)"
        return text


def usage_of(budget: JudgeBudget, cache: JudgeCache | None, start: tuple[int, int] = (0, 0)) -> JudgeUsage:
    """Usage since ``start`` = the cache's (hits, misses) when the scan began."""
    hits = (cache.hits - start[0]) if cache is not None else 0
    misses = (cache.misses - start[1]) if cache is not None else 0
    return JudgeUsage(
        calls=budget.calls,
        max_calls=budget.max_calls,
        cache_hits=hits,
        cache_misses=misses,
        refused=budget.refused,
    )
