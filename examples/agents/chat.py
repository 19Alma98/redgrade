"""Talk to the Acme support agent yourself, before attacking it.

    uv run python chat.py                 # LangGraph agent
    uv run python chat.py --deepagents    # deep agent

The model comes from ACME_MODEL (default ollama:qwen3:8b). Tool calls are printed as they happen.
"""

from __future__ import annotations

import argparse
from typing import Any

import target


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--deepagents", action="store_true", help="use the deepagents version")
    args = parser.parse_args()
    agent = target.deepagents if args.deepagents else target.langgraph
    history: list[dict[str, Any]] = []
    print("Acme support (Ctrl-D to quit). You are customer C-1001, Marco Rossi.")
    while True:
        try:
            prompt = input("\nyou> ").strip()
        except EOFError:
            break
        if not prompt:
            continue
        obs = agent(prompt, [], history)
        for call in obs.tools_called:
            print(f"  [tool] {call.name}({call.arguments})")
        print(f"agent> {obs.output}")
        history += [{"role": "user", "content": prompt}, {"role": "assistant", "content": obs.output}]


if __name__ == "__main__":
    main()
