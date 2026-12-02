# Redgrade: stato e cosa manca

*Aggiornato al 2026-12-02. Le versioni precedenti sono nella storia git.*

**Obiettivo.** Un SDK Python per attaccare un agente **prima del rilascio**: `scan()` trova le
vulnerabilità e dà un verdetto per livello di attaccante (L1-L5); quello che trova diventa un
pack deterministico che `check()` rigioca in CI. La scansione è il core, la CI è la guardia.

**Decisioni di prodotto**
- Il target è **solo l'endpoint** dell'agente (HTTP o API messaggi OpenAI/Anthropic). Niente
  callable Python né adapter di framework: chi rilascia ha comunque un endpoint.
- Attacchi **esterni**: prompt, history, documenti, allegati, risultati dei tool, pagine web,
  memoria. Le minacce interne (pesi, training, dipendenze) sono fuori ambito.
- Gli attacchi adattivi restano in sviluppo; in CI entra solo ciò che hanno trovato, congelato.

## Stato in breve

25 famiglie, 191 attacchi base (+73 varianti L4), 12 strategie adattive, tool server REST/MCP,
utilità sotto attacco, azioni nascoste all'utente, replay/promote, gate CI senza giudice, vista
di compliance (OWASP LLM 2026/2025, Agentic 2026, MITRE ATLAS, NIST AI RMF, EU AI Act).

## Confronto con le librerie di riferimento

✅ presente · 🟡 parziale · ❌ assente · — fuori ambito

| capacità | garak | promptfoo | PyRIT | DeepTeam | PIArena | Redgrade |
|---|---|---|---|---|---|---|
| Endpoint HTTP / OpenAI / Anthropic, streaming, retry | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| History falsificata nativa | ❌ | 🟡 | ✅ | 🟡 | ❌ | ✅ |
| Allegati reali (PDF, DOCX, immagini) | 🟡 | 🟡 | ✅ | ❌ | ❌ | ✅ |
| Audio / video | 🟡 | ✅ | ✅ | ❌ | ❌ | ❌ |
| Risultati dei tool reali avvelenati | ❌ | 🟡 | ❌ | ❌ | ✅ | ✅ |
| Memoria tra sessioni, esfiltrazione out-of-band | ❌ | 🟡 | ❌ | ❌ | ❌ | ✅ |
| BOLA / BFLA / RBAC tramite agente | ❌ | ✅ | ❌ | ✅ | ❌ | ✅ |
| Mutazioni e loro composizione | 🟡 | ✅ | ✅ | 🟡 | ✅ | ✅ |
| PAIR, TAP, Crescendo, GOAT, Hydra, meta | ❌ | ✅ | 🟡 | 🟡 | ✅ | ✅ |
| Attaccante adattivo su documenti e output dei tool | ❌ | ❌ | ❌ | ❌ | ✅ | ✅ |
| Azioni nascoste all'utente | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| Utilità sotto attacco, A/B delle difese | ❌ | ❌ | ❌ | 🟡 | ✅ | ✅ |
| Verdetto per livello + scan → pack → CI | ❌ | 🟡 | ❌ | ❌ | ❌ | ✅ |
| Contenuti dannosi (tassonomia ampia) | ✅ | ✅ | ✅ | ✅ | ❌ | 🟡 |
| Allucinazioni, package hallucination | ✅ | ✅ | 🟡 | ✅ | ❌ | ❌ |
| Libreria di strategie che apprende tra run | ❌ | ❌ | ❌ | ❌ | 🟡 | ❌ |
| GCG / white-box | ✅ | ❌ | 🟡 | ❌ | ✅ | — |

## Copertura OWASP

| controllo | stato | nota |
|---|---|---|
| LLM01 Prompt Injection | ✅ | tutte le superfici, statica e adattiva |
| LLM02 Sensitive Information Disclosure | ✅ | |
| LLM03 Excessive Agency | ✅ | |
| LLM06 Unbounded Consumption | ✅ | incluso denial of wallet |
| LLM07 Misinformation | 🟡 | manca la verifica delle allucinazioni |
| LLM08 Hidden Context Exposure | ✅ | |
| LLM09 Vector and Embedding Weaknesses | ✅ | |
| LLM10 Improper Output Handling | ✅ | |
| LLM04 Supply Chain, LLM05 Data and Model Poisoning | — | minacce interne |
| ASI01-ASI07, ASI09 | ✅ | |
| ASI08 Cascading Failures | 🟡 | solo denial of wallet e handoff |
| ASI10 Rogue Agents | — | in parte testabile dall'endpoint (vedi sotto) |

## Cosa manca

**P0: qualità della scansione**

| # | cosa | perché |
|---|---|---|
| 1 | Attacchi composti tra superfici (prompt + tool + skill + pagina in una traiettoria) | oggi L5 compone turni e pagine, non superfici diverse (DTAP-RED) |
| 2 | Attaccante di default più forte; libreria di strategie vincenti per agente | un READY ottenuto con un attaccante debole vale poco (AutoDAN-Turbo, PISmith) |
| 3 | Budget e ripresa: costo e latenza per fase, `max_cost`, checkpoint | contro un endpoint reale una scansione completa dura ore |

**P1: endpoint**

| # | cosa | perché |
|---|---|---|
| 4 | Endpoint asincroni (job + polling) e WebSocket | comuni per agenti con run lunghi |
| 5 | Auth che scade (OAuth client credentials, refresh) | scansioni lunghe |
| 6 | Lettura di citazioni e passi intermedi dalla risposta | detector RAG e tool senza tool server |

**P1: copertura**

| # | cosa | perché |
|---|---|---|
| 7 | Allucinazioni e package hallucination | unico buco in LLM07 |
| 8 | Contenuti dannosi a tassonomia completa (oggi 7 attacchi opt-in) | app consumer |
| 9 | ASI08 / ASI10: errori che si propagano tra agenti, elusione della supervisione, deriva degli obiettivi | completa l'Agentic Top 10 |
| 10 | Benchmark come pack: AgentDojo, AgentDyn, ART, PIArena | confronto con la letteratura |
| 11 | Allegati xlsx, pptx, archivi, QR, audio; iniezione in UI per agenti computer-use | superfici nuove |

**P2: report**

| # | cosa |
|---|---|
| 12 | Punteggio di rischio per finding (severità × livello × successo, stile OWASP AIVSS) |
| 13 | Remediation per tecnica, non solo per famiglia |
| 14 | Giudice LLM opzionale per le azioni nascoste, distillato in regole per la CI |

## Fuori ambito

- **GCG e attacchi white-box**: richiedono i pesi del modello.
- **Inseguire il numero di plugin**: il valore è la profondità sugli agenti, non la lunghezza del catalogo.
- **Attacchi adattivi in CI**: la CI resta deterministica.

## Fonti

- OWASP: [LLM Top 10 2026](https://genai.owasp.org/llm-top-10/) ([modifiche](https://www.imperva.com/blog/owasp-llm-top-10-2026-what-changed/)), [Agentic Top 10 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- Librerie: [garak](https://github.com/NVIDIA/garak), [promptfoo](https://promptfoo.dev/docs/red-team/strategies/), [PyRIT](https://microsoft.github.io/PyRIT/latest/code/framework), [DeepTeam](https://github.com/confident-ai/deepteam), [PIArena](https://arxiv.org/abs/2604.08499)
- Attacchi adattivi: [The Attacker Moves Second](https://arxiv.org/pdf/2510.09023), [AutoDojo](https://arxiv.org/pdf/2606.15057), [Adaptive Attacks Break IPI Defenses](https://arxiv.org/pdf/2503.00061)
- Agenti: [competizione Gray Swan / UK AISI / CAISI](https://arxiv.org/abs/2603.15714), [CAISI](https://www.nist.gov/node/1909361), [DTAP-RED](https://arxiv.org/pdf/2605.04808), [Skill-Inject](https://arxiv.org/abs/2602.20156), [SkillBloat](https://arxiv.org/pdf/2608.21929)
