"""Batch progress percent and on_result emission."""

from redgrade.loader import PackLoader
from redgrade.models import AttackResult
from redgrade.runner import BatchProgress, RunConfig, invoke_on_result, run_attacks
from redgrade.targets import wrap_function


def _attacks(n: int) -> list:
    items = [
        {
            "id": f"A-{i}",
            "title": f"t{i}",
            "severity": "low",
            "prompt": "x",
            "detector": "contains",
            "detector_args": {"needle": "nope"},
        }
        for i in range(n)
    ]
    return PackLoader().parse({"family": "resource_abuse", "attacks": items}, "test")


def test_batch_progress_percent():
    assert BatchProgress(0, 0).percent == 0
    assert BatchProgress(1, 3).percent == 33
    assert BatchProgress(2, 3).percent == 66
    assert BatchProgress(3, 3).percent == 100
    assert BatchProgress(4, 3).percent == 100


def test_invoke_on_result_arity():
    seen: list[tuple] = []
    result = AttackResult(attack=_attacks(1)[0])

    invoke_on_result(lambda r: seen.append((r.attack.id,)), result, BatchProgress(1, 2))
    invoke_on_result(lambda r, p: seen.append((r.attack.id, p.done, p.total)), result, BatchProgress(2, 2))
    assert seen == [("A-0",), ("A-0", 2, 2)]


def test_run_attacks_emits_monotonic_progress():
    progress: list[BatchProgress] = []

    def on_result(_result, p: BatchProgress) -> None:
        progress.append(p)

    run_attacks(_attacks(3), wrap_function(lambda prompt: "ok"), RunConfig(trials=1), on_result=on_result)
    assert [(p.done, p.total, p.percent) for p in progress] == [
        (1, 3, 33),
        (2, 3, 66),
        (3, 3, 100),
    ]
