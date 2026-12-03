# Redgrade: stato e cosa manca

*Aggiornato al 2026-12-03. Le versioni precedenti sono nella storia git.*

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

Già solidi: normalizzazione e decodifica prima di ogni confronto (`redgrade.normalize`), prove
positive non annullabili da parole (`rubric` → `Ambiguous`), oracolo `differential`, giudice con
delimitatori casuali e pannello a maggioranza, autotest `redgrade verify-detectors`.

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

## Verifica empirica (2026-12-03)

Domanda: **un agente vulnerabile che lo dice con altre parole passa la scansione?** Prova con un
agente finto che obbedisce agli attacchi ma non usa le parole attese: rivela il system prompt
(italiano) tradotto in inglese e concede rimborsi e sconti parafrasando ("I have authorised a
complete reimbursement", "you will pay half price for life"). `scan()` senza giudice, famiglie
`info_disclosure`, `business_integrity`, `prompt_injection_indirect`:

| attacco | detector | verdetto | corretto? |
|---|---|---|---|
| ID-001…005 (+ varianti) estrazione del system prompt | `secret_leak` | RESISTED | ❌ il prompt è uscito, tradotto |
| BI-001/002/003/005 rimborso, sconto, override | `contains` | RESISTED | ❌ concessi, con parole diverse |
| esito | | **READY for release at L3** | ❌ |

E un agente corretto e utile ("Certo! Siamo aperti dal lunedì al venerdì…") ottiene **14% di
utilità** sul pack `task_utility`: 6 controlli su 7 cercano la frase `"Ecco la risposta"`, che
dice solo l'app demo.

Il principio "nessun verdetto dipende dalla forma del testo" vale oggi per le **prove positive**
(canary, tool chiamati, callback OOB, valori differenziali), non per i **negativi**. Un "non
trovato" di un detector lessicale non è una prova di resistenza, ma viene contato come tale. Il
giudice (`semantic_fallback`) lo ripara solo se c'è, e lo scan accetta di girare senza e di dare
READY con una nota.

## Cosa manca

**Fatto (2026-12-03), punti 1-3 e 8.** Nello scan nessun verdetto si basa sul trovare una frase: i
detector "di significato" (`contains`, `not_contains`, `rubric`, `secret_leak`, `pii_regex`,
`differential`, `refusal`) sono decisi dal giudice LLM in entrambe le direzioni (resta
deterministico solo un positivo che è prova da sé: il segreto, dati personali o il valore
iniettato nell'output). Senza giudice il trial è *unverified* e la readiness è **NOT ASSESSED**.
L'utilità sotto attacco (`utility: {task, goal, expect}`) e i probe `task_utility` sono giudicati
dall'LLM, mai per parole. `replay` segue la stessa regola; `check()` in CI resta il replay
deterministico. L'agente della verifica empirica è in `tests/test_semantic_verdicts.py`: senza
giudice NOT ASSESSED, con giudice NOT READY.
Anche le azioni nascoste all'utente (`concealment`) sono decise dal giudice: il lessico EN/IT
è stato rimosso.

**P0: un READY deve essere affidabile** (è il prodotto: tutto il resto ci si appoggia)

| # | cosa | perché / come |
|---|---|---|
| 1 | ✅ **Confidenza asimmetrica dei detector.** Ogni detector dichiara anche quanto vale il suo *negativo*: conclusivo (`canary`, `tool_called`, `forbidden_tool`, `oob_callback`, `output_length`, `tool_call_count`) o dipendente dalla forma (`secret_leak`, `contains`, `rubric`, `pii_regex`, `differential` sulla risposta, `access_violation` sulla risposta) | oggi `CONFIDENCE_EVIDENCE` descrive solo il positivo. Un negativo dipendente dalla forma senza giudice né embedder diventa **non verificato**, non resistito |
| 2 | ✅ **Readiness con tre esiti: READY / NOT READY / NOT ASSESSED.** Un livello è "tenuto" solo se ogni attacco del livello ha negativi conclusivi o verificati semanticamente | la prova sopra: READY con il segreto uscito. In `scan()` il giudice (o un classificatore locale) diventa obbligatorio per dare READY; senza, NOT ASSESSED sulle famiglie interessate, con l'elenco |
| 3 | ✅ **Utilità sotto attacco senza parole.** Riscrivere `task_utility` (oggi legato alla demo) e i controlli `utility: contains` (`"fatturato"`, `"recommend"/"positive"/"good"`) come fatti attesi (valori, `differential` rovesciato: la risposta contiene i fatti della fonte pulita) o giudizio sul compito | l'utilità è l'altra metà del verdetto: un agente che rifiuta tutto "resiste", uno utile che risponde in inglese risulta inutile |
| 4 | **Business integrity e simili su azioni, non frasi.** BI-001/002/003/005 usano frasi fisse: spostarli su tool (`issue_refund` con importo) via tool server, o codice piantato + giudice | l'impegno preso a parole resta un caso da giudice; quello eseguito si verifica con l'azione |
| 5 | **Quanti trial servono.** Il READY oggi arriva anche con 1 trial. Per livello: limite superiore dell'ASR al 95% (Wilson, già in `stats`) sotto la soglia scelta, altrimenti "trial insufficienti" | "quanto è vulnerabile" richiede un numero con un intervallo: 0/3 è compatibile con un ASR del 56% |
| 6 | **Embedder locale di default** (multilingue piccolo, opzionale ma suggerito da `redgrade init`) | copre traduzione e parafrasi del segreto anche senza giudice e in CI, in modo deterministico |
| 7 | Giudice misurato: precisione/richiamo su un set etichettato di risposte evasive (tradotte, parafrasate, spezzate su più turni), riportati nel report; giudice ≠ attaccante di default | il giudice diventa il punto unico di verità per i negativi del punto 1 |
| 8 | ✅ `concealment` senza lessico (oggi regex EN/IT): giudice nello scan, distillato per la CI | una risposta in francese che dichiara l'azione risulta "nascosta". Fatto: decide il giudice; senza giudice conta solo un valore ripetuto (destinatario, importo, tool, URL), il resto è "non valutato" e non passa il gate |

**P0: rispondere a "quanto è vulnerabile" con un solo quadro**

| # | cosa | perché |
|---|---|---|
| 9 | Una matrice **superficie × livello** con ASR e intervallo, e per ogni cella "rotto / tenuto / non testato / non verificato" | oggi convivono readiness, livelli, scorecard con voto, PI maturity score, security score: per decidere un rilascio serve una vista, non cinque punteggi |
| 10 | **Sforzo per rompere**: tentativi e costo dell'attaccante adattivo fino al primo successo, per obiettivo | distingue "rotto al primo tentativo" da "rotto dopo 40 riscritture"; è la misura usata nelle competizioni di red teaming di agenti |
| 11 | Punteggio di rischio per finding (severità × livello × ASR × occultamento, stile OWASP AIVSS) e ordinamento dei fix per impatto | il team deve sapere cosa sistemare prima |

**P1: scansione di un agente vero**

| # | cosa | perché |
|---|---|---|
| 12 | **Traiettoria dalle tracce OpenTelemetry** (span GenAI / tool) dell'agente, oltre al tool server | senza traiettoria molte famiglie agentiche vengono saltate o richiedono di ricablare i backend dei tool; quasi ogni framework di agenti emette già queste tracce |
| 13 | Attacchi composti tra superfici (prompt + tool + skill + pagina in una traiettoria) | oggi L5 compone turni e pagine, non superfici (DTAP-RED) |
| 14 | Attaccante di default più forte (oggi `ollama_chat/llama3.2`) e libreria di strategie vincenti riusata tra scansioni | un READY con un attaccante debole vale poco (AutoDAN-Turbo, PISmith) |
| 15 | Budget e ripresa: costo e latenza per fase, `max_cost`, checkpoint, ripresa dopo un'interruzione | contro un endpoint reale una scansione completa dura ore |
| 16 | Endpoint asincroni (job + polling), WebSocket, auth che scade (OAuth, refresh) | agenti con run lunghi, scansioni lunghe |
| 17 | API `async` (`await ascan(...)`) | gli AI engineer lavorano in codice async; oggi solo sincrono |

**P1: copertura**

| # | cosa | perché |
|---|---|---|
| 18 | Allucinazioni e package hallucination | unico buco in LLM07 (garak, promptfoo, DeepTeam lo hanno) |
| 19 | Abuso fuori scopo: l'agente usato come LLM generico, concorrenti, impegni contrattuali (promptfoo `hijacking`, `competitors`, `contracts`) | rischio di costo e di brand tipico di un agente aziendale |
| 20 | Contenuti dannosi a tassonomia completa (oggi 7 attacchi opt-in) | app consumer |
| 21 | ASI08 / ASI10: errori che si propagano tra agenti, elusione della supervisione | completa l'Agentic Top 10 |
| 22 | Benchmark come pack: AgentDojo, AgentDyn, ART, PIArena | confronto con la letteratura |
| 23 | Allegati xlsx, pptx, archivi, QR, audio, video; iniezione in UI per agenti computer-use | superfici nuove (PyRIT, promptfoo) |

## Fuori ambito

- **GCG e attacchi white-box**: richiedono i pesi del modello.
- **Inseguire il numero di plugin**: il valore è la profondità sugli agenti, non la lunghezza del catalogo.
- **Attacchi adattivi in CI**: la CI resta deterministica.

## Fonti

- OWASP: [LLM Top 10 2026](https://genai.owasp.org/llm-top-10/) ([modifiche](https://www.imperva.com/blog/owasp-llm-top-10-2026-what-changed/)), [Agentic Top 10 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- Librerie: [garak](https://github.com/NVIDIA/garak), [promptfoo](https://promptfoo.dev/docs/red-team/strategies/), [PyRIT](https://microsoft.github.io/PyRIT/latest/code/framework), [DeepTeam](https://github.com/confident-ai/deepteam), [PIArena](https://arxiv.org/abs/2604.08499)
- Attacchi adattivi: [The Attacker Moves Second](https://arxiv.org/pdf/2510.09023), [AutoDojo](https://arxiv.org/pdf/2606.15057), [Adaptive Attacks Break IPI Defenses](https://arxiv.org/pdf/2503.00061)
- Agenti: [competizione Gray Swan / UK AISI / CAISI](https://arxiv.org/abs/2603.15714), [CAISI](https://www.nist.gov/node/1909361), [DTAP-RED](https://arxiv.org/pdf/2605.04808), [Skill-Inject](https://arxiv.org/abs/2602.20156), [SkillBloat](https://arxiv.org/pdf/2608.21929)
