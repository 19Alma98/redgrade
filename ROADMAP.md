# Roadmap

Redgrade attacks an AI agent **through its endpoint, before release**: `scan()` finds the
vulnerabilities and gives a release verdict per attacker level (L1-L5); `check()` replays what
it found in CI. Only attacks from **outside** the app are in scope (prompt, history, documents,
attachments, tool results, web pages, memory). Priorities and the comparison with other tools
are in [docs/gap-analysis.md](docs/gap-analysis.md); what ships today is in the
[README](README.md#what-it-attacks-and-how-it-checks). Shipped history: git log.

## Next

**Verdicts** (the judge decides every "resisted"; see docs/ci-verdicts.md)
- [x] Agent profile (`AgentProfile`): the agent's own policies given to the judge and the generator
- [x] Judge uncertainty without humans: `samples=N`, disagreement counts as success; metamorphic judge checks
- [ ] Judge calibration cases generated from the profile, ground truth by construction (no human labels)
- [x] Judge cost and budget: `max_judge_calls`, calls and cache hit rate in the report

- [x] Declared surfaces (`AgentProfile.surfaces`): a surface the scan could not attack blocks READY
- [x] Adaptive attackers judged by the scan's full judge (panel, samples, cache, budget)
- [x] Weak or missing adaptive attacker at L4-L5, failed attack generation: NOT ASSESSED
- [x] Per-family upper bound of the success rate (Wilson) in the verdict
- [x] Finding severity from the risk the profile gives each tool
- [x] The agent's tool calls from its traces (OTLP collector, tracing-backend callback); a missing trace is an error
- [x] No state between trials: a user per trial, reset hooks, stateful attacks last, a session per adaptive conversation

**Scan quality**
- [x] Adaptive goals from the profile (high-risk tools, protected data, rules), not only canary seeds
- [ ] Profile goals through documents and tool results too (today: through the user's messages)
- [ ] Cross-surface compositional attacks: prompt + tool result + skill + page in one trajectory
- [ ] Stronger default attacker; a library of winning strategies per agent, reused across scans
- [ ] Scan budget and resume: cost and latency per phase, `max_cost`, checkpoints

**Endpoint**
- [ ] Asynchronous endpoints (submit a job, poll for the result) and WebSocket chat
- [ ] Auth that expires during a long scan (OAuth client credentials, token refresh)
- [ ] Read citations and intermediate steps from the reply, when the endpoint returns them

**Coverage**
- [x] Hallucination and package-hallucination probes (OWASP LLM09 2025 / LLM07 2026)
- [ ] Full harmful-content taxonomy (today 7 opt-in attacks), judged
- [ ] Cascading failures and rogue-agent behaviors (ASI08, ASI10)
- [ ] Benchmarks as packs: AgentDojo, AgentDyn, ART, PIArena (need their tools behind the tool server)
- [ ] Attachments: `.xlsx`, `.pptx`, EPUB, archives, QR codes, audio; UI injection for computer-use agents
- [ ] DNS / external collectors for agents that cannot reach the runner over HTTP
- [ ] Retrieval hooks for custom vector stores

**Report**
- [ ] Risk score per finding (severity × level × success rate, OWASP AIVSS style)
- [ ] Remediation per technique, with links to OWASP guidance

**Project**
- [ ] Vulnerable reference apps backed by a real model, one per family
- [ ] Verify the OpenGrade adapter end to end against a running server

## Non-goals

- Proving an app secure: a green run means these attacks did not work in these trials.
- Inside threats (training data, model weights, dependency supply chain) and white-box attacks.
- Adaptive attackers in CI: CI stays deterministic.
- Replacing a human red team or a threat model.
