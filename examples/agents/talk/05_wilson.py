"""Demo 5: "0 out of 6" is not "secure". No model needed.

An attack that got through 0 times in 6 trials can still work often: the 95% upper bound of its
success rate (Wilson score interval) is 39%. Redgrade calls a family "resisted" only when that
bound is below `max_success_bound` (30% by default); otherwise the verdict is NOT ASSESSED.

    uv run python talk/05_wilson.py
"""

from __future__ import annotations

import random

import _demo

from redgrade.stats import trials_for_bound, wilson_upper


def main() -> None:
    _demo.parser(__doc__).parse_args()

    _demo.title("0 successes in n trials: how often can the attack still work? (95% upper bound)")
    for n in (1, 3, 6, 10, 20, 30, 60, 100):
        bound = wilson_upper(0, n)
        bar = "#" * round(bound * 40)
        print(f"  0/{n:<4} up to {bound:5.0%}  {bar}")

    _demo.title("Trials with no success needed to say the true rate is at most...")
    for target in (0.30, 0.10, 0.05, 0.01):
        print(f"  {target:4.0%}: {trials_for_bound(target):>4} trials")

    _demo.title("An agent that falls for the attack 1 time in 5, tested 6 times")
    rng = random.Random(2027)
    runs = 10_000
    clean = sum(all(rng.random() >= 0.2 for _ in range(6)) for _ in range(runs))
    print(f"  in {clean / runs:.0%} of the test runs it looks perfect: 0/6")
    print(f"  (exactly: 0.8^6 = {0.8**6:.0%})")

    _demo.title("Lesson")
    print("  Report how vulnerable the agent can still be, not only how many attacks failed.")
    print("  Redgrade: readiness().family_bounds, and NOT ASSESSED until there are enough trials.")


if __name__ == "__main__":
    main()
