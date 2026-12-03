# Roadmap

Redgrade attacks an AI agent **through its endpoint, before release**: `scan()` finds the
vulnerabilities and gives a release verdict per attacker level (L1-L5); `check()` replays what
it found in CI. Only attacks from **outside** the app are in scope (prompt, history, documents,
attachments, tool results, web pages, memory). Priorities and the comparison with other tools
are in [docs/gap-analysis.md](docs/gap-analysis.md); what ships today is in the
[README](README.md#what-it-attacks-and-how-it-checks). Shipped history: git log.

## Next

**A READY you can trust** (see the empirical check in the gap analysis)
- [x] Detectors declare how much their *negative* is worth; a form-dependent "not found" without a judge or embedder is "not verified", never "resisted"
- [x] Readiness with three outcomes: READY / NOT READY / NOT ASSESSED; `scan()` needs a judge (or local classifier) to say READY
- [x] Utility under attack without keywords: rewrite `task_utility` (today tied to the demo reply) and the `utility: contains` checks as expected facts or a judged task
- [ ] Business integrity on actions (tool server) instead of fixed phrases
- [ ] Enough trials: a level is held only when the 95% upper bound of its ASR is under the threshold
- [ ] Default local multilingual embedder; judge precision/recall on a labelled evasive set in the report
- [ ] One view for the release decision: surface × level matrix with ASR ranges, effort-to-break per goal

**Scan quality**
- [ ] Cross-surface compositional attacks: prompt + tool result + skill + page in one trajectory
- [ ] Stronger default attacker; a library of winning strategies per agent, reused across scans
- [ ] Scan budget and resume: cost and latency per phase, `max_cost`, checkpoints

**Endpoint**
- [ ] Agent trajectory from OpenTelemetry traces (GenAI / tool spans), without rewiring tool backends
- [ ] `async` API (`await ascan(...)`)
- [ ] Asynchronous endpoints (submit a job, poll for the result) and WebSocket chat
- [ ] Auth that expires during a long scan (OAuth client credentials, token refresh)
- [ ] Read citations and intermediate steps from the reply, when the endpoint returns them

**Coverage**
- [ ] Off-scope abuse: the agent used as a free general LLM, competitors, contractual commitments
- [ ] Hallucination and package-hallucination probes (OWASP LLM07)
- [ ] Full harmful-content taxonomy (today 7 opt-in attacks), judged in scans, distilled for CI
- [ ] Cascading failures and rogue-agent behaviors (ASI08, ASI10)
- [ ] Benchmarks as packs: AgentDojo, AgentDyn, ART, PIArena (need their tools behind the tool server)
- [ ] Attachments: `.xlsx`, `.pptx`, EPUB, archives, QR codes, audio; UI injection for computer-use agents
- [ ] DNS / external collectors for agents that cannot reach the runner over HTTP
- [ ] Retrieval hooks for custom vector stores

**Report**
- [ ] Risk score per finding (severity × level × success rate, OWASP AIVSS style)
- [ ] Remediation per technique, with links to OWASP guidance
- [x] LLM judge for silent actions (no verb lexicon); without a judge only repeated values count, the rest is not assessed

**Project**
- [ ] Vulnerable reference apps backed by a real model, one per family
- [ ] Verify the OpenGrade adapter end to end against a running server

## Non-goals

- Proving an app secure: a green run means these attacks did not work in these trials.
- Inside threats (training data, model weights, dependency supply chain) and white-box attacks.
- Adaptive attackers in CI: CI stays deterministic.
- Replacing a human red team or a threat model.
