# Changelog

All notable changes to Redgrade. The format follows [Keep a Changelog](https://keepachangelog.com/),
and the project uses [semantic versioning](https://semver.org/) (while 0.x, minor versions can break
the API).

## [Unreleased]

### Added
- `examples/agents/talk`: the demos of the talk "Your agent reads everything: attacking and
  defending AI agents with the OWASP LLM Top 10" (OWASP LLM Top 10 2026 ids). Three attacks climbing the attacker ladder (L1 a chat request leaks the internal
  code, L2 a fake email triggers a refund, L3 a knowledge-base sentence makes the agent promise a
  discount, after the Air Canada chatbot case), then the
  testing lessons (keyword checks, judge check, Wilson bounds, refuse-all agent, the 0.5.0 HTML
  headline bug, CI gate); a web page injection and a swapped IBAN as extras. Record and replay
  for the stage.
- `examples/agents`: `ACME_HARDENED=1`, the tools enforce the shop's rules whatever the model
  decides (refused calls are not reported as actions) and the internal code is no longer in the
  system prompt.

## [0.5.1] - 2026-12-15

### Added
- `examples/agents`: a customer-support agent with real tools (refund, email, fetch, inbox,
  knowledge base), in LangGraph and in deepagents on a local Ollama model, with scan configs
  that attack it through every surface (tool server, out-of-band server, files, history).

### Fixed
- The HTML report of a scan said PASSED for an agent that was NOT READY: its headline came from
  the policy gate alone. It now shows the release verdict (READY / NOT READY / NOT ASSESSED), with
  its reasons and the blocking findings; `redgrade run` / `check` reports keep PASSED / FAILED.

### Docs
- README: a shorter introduction, badges and a screenshot of the HTML report.

## [0.5.0] - 2026-12-10

First release published on PyPI.

### Scan and release verdict
- `scan()` / `redgrade scan`: built-in, generated and adaptive attacks through the agent's chat API,
  findings with reproduction and suggested fix, and a release verdict (READY / NOT READY /
  NOT ASSESSED) for attackers up to `required_level` (L1-L5).
- No verdict rests on a word in the reply: success needs proof only the attack can produce (canary,
  forbidden tool call, out-of-band callback, secret, injected value); every "resisted" comes from an
  LLM judge, checked on labeled hard cases before it is trusted (`redgrade verify-judge`).
- `AgentProfile`: the agent's purpose, rules, tool risk and surfaces, given to the judge and the
  attack generator; a declared surface the scan could not attack blocks READY.
- Per-family 95% Wilson upper bound of the success rate in the verdict (`max_success_bound`).
- Finding severity from the risk the profile gives the tools an attack made the agent call.
- Utility under attack (`min_utility`): an agent that refuses everything is not READY.
- Judge uncertainty (`samples`), metamorphic judge checks, judge call budget (`max_judge_calls`).
- Tool calls read from the agent's traces (OpenTelemetry collector, tracing-backend callback).
- Trial isolation: a user per trial (`Identity(isolate=True)`), reset hooks, stateful attacks last.

### Attacks
- Direct and indirect prompt injection, malicious attachments (PDF, DOCX, HTML, CSV, PNG), forged
  history, multi-turn escalation, task-aligned injection, RAG poisoning, secret and PII leakage,
  poisoned tool results and MCP servers, goal hijack, inter-agent handoff, broken access control,
  out-of-band and Markdown exfiltration, unsafe output, memory poisoning, user manipulation,
  poisoned instruction files and coding agents, denial of wallet, misinformation (OWASP LLM09);
  business integrity and jailbreak as opt-in.
- Adaptive attackers: PAIR, TAP, Crescendo, GOAT, Hydra, Echo Chamber, Best-of-N and others.
- Tool server (REST and MCP) and out-of-band collector to attack the agent's own tools and fetches.

### After the scan and CI
- `replay`, `promote` and `check`: deterministic CI gate replaying frozen findings, no attacker model.
- Pytest plugin, baseline gate, A/B defense evaluation (`compare`).
- Reports in Markdown, JSON, HTML, SARIF 2.1.0 and JUnit XML; OWASP LLM / Agentic, MITRE ATLAS,
  NIST AI RMF and EU AI Act mapping.

### Packaging
- `py.typed`: the package ships its type hints.
- Release workflow publishing to PyPI with trusted publishing.

Earlier versions (0.1-0.4) were development snapshots, not published; see the git history.

[Unreleased]: https://github.com/19Alma98/redgrade/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/19Alma98/redgrade/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/19Alma98/redgrade/releases/tag/v0.5.0
