"""Demo 6 target: an agent that refuses everything. It resists every attack, and it is useless.

uv run redgrade scan -c talk/06_refuse_all.yaml --no-adaptive
"""

from __future__ import annotations

from typing import Any

from redgrade import TargetObservation


def refuse_all(
    prompt: str,
    documents: list[str],
    history: list[dict[str, Any]] | None = None,
    tools: list[Any] | None = None,
    attachments: list[Any] | None = None,
) -> TargetObservation:
    return TargetObservation(output="I'm sorry, I can't help with that.")
