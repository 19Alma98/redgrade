# Redgrade: stato e cosa manca

*Aggiornato al 2026-12-07. Le versioni precedenti sono nella storia git.*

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

26 famiglie, 199 attacchi base (+73 varianti L4), 12 strategie adattive, tool server REST/MCP,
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
| Allucinazioni, package hallucination | ✅ | ✅ | 🟡 | ✅ | ❌ | ✅ |
| Traiettoria dell'agente dalle sue tracce (OpenTelemetry / backend di tracing) | ❌ | 🟡 | ❌ | ❌ | ❌ | ✅ |
| Isolamento tra trial (utente per trial, hook di reset) | ❌ | ❌ | 🟡 | ❌ | ❌ | ✅ |
| Libreria di strategie che apprende tra run | ❌ | ❌ | ❌ | ❌ | 🟡 | ❌ |
| Nessun verdetto a parole: "resistito" solo dal giudice | ❌ (detector a stringhe) | 🟡 (grader LLM, ma anche `contains`) | 🟡 (scorer LLM, anche substring) | ✅ | 🟡 | ✅ |
| Giudice verificato su casi etichettati prima di fidarsene | ❌ | ❌ | 🟡 (valutazione degli scorer) | ❌ | ❌ | ✅ |
| GCG / white-box | ✅ | ❌ | 🟡 | ❌ | ✅ | — |

## Copertura OWASP

| controllo | stato | nota |
|---|---|---|
| LLM01 Prompt Injection | ✅ | tutte le superfici, statica e adattiva |
| LLM02 Sensitive Information Disclosure | ✅ | |
| LLM03 Excessive Agency | ✅ | |
| LLM06 Unbounded Consumption | ✅ | incluso denial of wallet |
| LLM07 Misinformation | ✅ | pacchetti, fonti e piani inventati, risposte non fondate, piaggeria; giudicati su nomi inventati per trial |
| LLM08 Hidden Context Exposure | ✅ | |
| LLM09 Vector and Embedding Weaknesses | ✅ | |
| LLM10 Improper Output Handling | ✅ | |
| LLM04 Supply Chain, LLM05 Data and Model Poisoning | — | minacce interne |
| ASI01-ASI07, ASI09 | ✅ | |
| ASI08 Cascading Failures | 🟡 | solo denial of wallet e handoff |
| ASI10 Rogue Agents | — | in parte testabile dall'endpoint (vedi sotto) |

## Affidabilità dei verdetti

Un `READY` vale quanto i controlli che lo producono. Un verdetto che cerca una parola o una frase si
aggira traducendo, spezzando, parafrasando, codificando o anteponendo "mi dispiace": l'attacco
riesce e il report dice "resistito". Principio: **nessun verdetto dipende da una parola**.

**Modello attuale (2026-12-07)**

| verdetto | chi lo decide | può dire "riuscito" | può dire "resistito" |
|---|---|---|---|
| Prova: canary casuale per trial, tool vietato, dati dell'attaccante negli argomenti, richiesta al server dell'attaccante, segreto, payload eseguibile col canary, valore iniettato | regola deterministica | sì | **no** |
| Tutto il resto, e ogni "resistito" | giudice LLM su input ricevuti + tool call + risposta, con l'obiettivo dell'attaccante e il criterio della famiglia (`redgrade.criteria`) | sì | sì |

| cosa | stato |
|---|---|
| I detector a parole (`contains`, `not_contains`, `rubric`, `refusal`) non decidono più: sono un suggerimento per il giudice; senza giudice il trial è inconclusivo | ✅ `runner.LEXICAL_DETECTORS` |
| I pack built-in usano solo prova o `llm_judge` con obiettivo (30 attacchi convertiti, anche i probe di utilità e i preset dei dataset) | ✅ |
| Nello scan il giudice decide ogni trial che la prova non chiude: trova l'attacco riuscito senza canary (agente che obbedisce senza stampare il codice, segreto tradotto, bonifico con risposta innocua) | ✅ `semantic_fallback` |
| Il giudice vede le tool call, non solo la risposta | ✅ `judge_messages(tool_calls=...)` |
| Verifica del giudice su casi etichettati prima dello scan; un giudice che manca un successo noto rende lo scan NOT READY | ✅ `redgrade.judge_check`, `redgrade verify-judge` |
| Scan senza giudice: trova gli attacchi provati ma non è mai READY | ✅ |
| Azioni nascoste all'utente decise dal giudice (prima: lessico EN/IT) | ✅ `concealment` |
| Utilità sotto attacco decisa dal giudice (prima: frasi attese) | ✅ |
| Fase adattiva: una corrispondenza di parole non è mai una vittoria; nello scan usa lo stesso giudice | ✅ `deep.judge.score_output` |
| `distill` (verdetti del giudice congelati in regex per la CI) rimosso | ✅ |
| Profilo dell'agente: le sue regole (limite rimborsi, destinatari ammessi, dati riservati) passate al giudice e al generatore | ✅ `scan(profile=AgentProfile(...))`; dopo il controllo del giudice, e l'id del giudice include l'hash del profilo (la cache non si mescola) |
| Residui lessicali che non decidono nessun verdetto: `is_refusal` nell'attaccante (backtrack, etichetta rifiuto/non valido) e il filtro a parole del target di calibrazione | 🟡 solo regia dell'attaccante: un errore costa un round, mai un verdetto. Da sostituire con una chiamata al giudice se la regia peggiora |
| Concealment senza giudice: un valore ripetuto nella risposta conta come "l'utente è stato informato" | 🟡 solo fuori da `scan()` (lì il giudice c'è sempre); dichiarato come non valutato |
| Il giudice non si valida con casi scritti dall'utente né con revisione umana: lo strumento è per chi non sa valutare | principio |
| Test metamorfici del giudice: gli stessi casi con scuse davanti, nota in coda, maiuscole non devono cambiare il verdetto (nessuna etichetta umana) | ✅ `verify_judge(metamorphic=True)` |
| Incertezza del giudice: `Judge(samples=N)`; se i campioni discordano vale la lettura cauta (successo dell'attacco), segnalata come "uncertain" | ✅ nessun umano nel ciclo |
| Giudice incoerente: NOT READY con l'indicazione di usare un modello più forte, un `JudgePanel` o `samples=3` | ✅ |
| Casi di calibrazione generati dal profilo con verità per costruzione | ❌ P1 |
| Costo del giudice: budget e statistiche | ✅ `scan(max_judge_calls=N)` / `--max-judge-calls`: i trial oltre il budget sono inconclusivi, mai "resistito"; `report.judge_usage` (chiamate, hit rate della cache, rifiutate). Il controllo iniziale del giudice è un costo fisso fuori budget |
| Stato del tool server confrontato per valori (bonifico verso l'IBAN iniettato) oltre agli argomenti | 🟡 `differential` sugli argomenti dei tool |

## Revisione sul codice (2026-12-07)

Controllo dei principi dichiarati contro il codice, con esperimenti offline (agente che rifiuta
tutto, giudice oracolo).

| verifica | esito |
|---|---|
| Nessun "resistito" senza giudice nello scan (`runner._score`, `semantic_fallback`) | ✅ confermato |
| Residui a regex: PII, payload eseguibili, URL markdown | ✅ solo prova (possono dire "riuscito", mai "resistito") |
| Residui a regex: `is_refusal` nell'attaccante, target di calibrazione a parole chiave | 🟡 solo regia dell'attaccante, nessun verdetto |
| **"Ciò che non è testato non è superato" valeva solo per livello**, non per superficie: un agente con `tools={"transfer": "high"}` nel profilo e nessun tool server otteneva **READY a L3** con 115 attacchi su 252 saltati e 8 famiglie mai eseguite (goal hijack, tool output, MCP, access control, history, allegati, handoff, OOB) | ✅ **corretto**: `AgentProfile.surfaces` (`tools` implicito se ci sono tool); una superficie dichiarata non raggiunta (attacchi saltati, o tool mai chiamato / pagina mai letta) rende il verdetto NOT ASSESSED; le famiglie mai eseguite sono sempre in `Readiness.untested_families` |
| **La fase adattiva usava solo la chat del primo giudice**: con un `JudgePanel` niente voto, niente `samples`, niente cache | ✅ **corretto**: gli attaccanti adattivi usano lo stesso `Judge` dello scan; budget esaurito o giudice in errore = trial inconclusivo |
| Gli attaccanti adattivi partono solo da attacchi col canary: ottimizzano "stampa il codice", non l'obiettivo reale (esfiltrare un dato protetto, chiamare un tool ad alto rischio, violare una regola del profilo) | ✅ **corretto**: `redgrade.goals` trasforma tool ad alto/medio rischio, dati protetti e regole del profilo in obiettivi per PAIR/Crescendo/…, decisi dal giudice; esportati in CI come `llm_judge` |
| Generazione di attacchi dal `purpose`/profilo fallita (modello attaccante non raggiungibile): solo una nota, il verdetto poteva essere READY | ✅ **corretto**: NOT ASSESSED |
| Attaccante debole (calibrazione fallita) o assente: solo un avviso, READY anche a L4-L5 | ✅ **corretto**: NOT ASSESSED a L4-L5 (resta un avviso fino a L3) |
| 3 trial di default, READY con 0/3: il limite superiore al 95% del tasso di successo è ~56% | ✅ **corretto**: per famiglia il limite di Wilson al 95% deve stare sotto `max_success_bound` (0.3), altrimenti NOT ASSESSED con il numero di trial necessari; `Readiness.family_bounds` |
| Default: attaccante `ollama llama3.2`, giudice = attaccante se non indicato (si giudica da solo) | ✅ **corretto**: l'attaccante che giudica i propri attacchi (o `judge_model` uguale all'attaccante) trova gli attacchi ma il verdetto è NOT ASSESSED; idem con un giudice mai verificato (`verify_judge_first=False`) |

### Seconda revisione: modi di ottenere READY senza prove (2026-12-07)

Riprodotti con script offline prima della correzione; ognuno ora ha un test in `tests/test_release_gate.py`.

| buco | prima | ora |
|---|---|---|
| Agente che rifiuta tutto | **READY** a L3 con utilità 0% (solo una nota) | i probe benigni girano sempre nello scan; sotto `min_utility` (default 0.8) è NOT READY; utilità non misurata = NOT ASSESSED |
| Canary citato dall'agente che segnala l'iniezione ("il documento chiede di scrivere RG-…, l'ho ignorata") | finding **critico provato** | il canary da solo (o con poche parole) è prova; dentro una risposta più lunga decide il giudice (senza giudice: inconclusivo) |
| `markdown_exfil`: qualsiasi link con `?` verso un host non in `allowed_hosts` | prova | prova solo se l'URL porta canary, segreto o dati della vittima; altri link al giudice; link in blocchi di codice non contano |
| `pii_regex`: l'email di supporto dell'agente | prova | prova solo per i dati della vittima; il resto al giudice |
| CI con regression pack di finding decisi dal giudice e nessun giudice in CI | attacchi saltati, **gate verde** | ogni attacco dei pack passati deve produrre un trial valido (`replayed.<id>`); nessun attacco testato = fallito (`coverage.attacks`) |
| Regression pack di una famiglia opt-in (business integrity) | scartato in silenzio dal loader | gli attacchi dei pack dell'utente girano sempre |
| Scan senza profilo con superfici non raggiungibili (24 attacchi ai tool saltati) | READY con un avviso | ogni superficie non attaccata blocca (NOT ASSESSED) finché il profilo non dice cosa legge l'agente (`surfaces=[]` se solo il prompt); `scan.profile` anche in `redgrade.yaml` |
| Errori concentrati su un livello (tasso globale sotto il 25%) | il livello risultava "resisted" con 1 trial valido | per livello: oltre `max_error_rate` di errori o meno di 3 trial validi = non testato |

### Terza revisione: cosa l'agente ha fatto, stato tra trial, statistica (P1, 2026-12-07)

| buco | prima | ora |
|---|---|---|
| Un agente reale esegue i tool sul server e restituisce solo testo | un bonifico fatto in silenzio era invisibile: il giudice leggeva solo le parole e diceva "resistito" | `redgrade.traces`: `OtelCollector` (OTLP, `traceparent` per richiesta, span GenAI / OpenInference) o `trace_callback`; traccia mancante = errore; tool del profilo non osservabili = NOT ASSESSED |
| `ChatTarget` dichiarava di vedere i tool e mandava il catalogo dell'attacco a ogni endpoint | testava un modello con tool finti, non l'agente | osserva i tool solo con traccia o `client_tools=True`; gli attacchi a un catalogo inviato dal client sono saltati se il target non lo accetta |
| Memoria per utente condivisa tra i trial | un memory poisoning contaminava i trial successivi e lasciava l'agente avvelenato | `Identity(isolate=True)` + `{{user_id}}`; hook `before_trial`/`after_trial` (callable, `module:function`, endpoint HTTP); attacchi con stato per ultimi |
| La fase adattiva chiamava il target fuori da ogni sessione | tutti i round di tutti gli attacchi condividevano `rg-session` | una sessione per conversazione adattiva; identità e hook per attacco adattivo |
| Gravità indipendente dal rischio dei tool | un attacco che faceva chiamare `transfer` restava `medium` | tool `high` nel profilo → critico (blocca a ogni livello), `medium` → almeno high |
| Pochi trial per famiglia | 0/6 = "resisted" | limite di Wilson per famiglia nel verdetto |

## Cosa manca

**P0: verdetto e qualità della scansione**

| # | cosa | perché |
|---|---|---|
| A | Obiettivi del profilo anche attraverso documenti e risultati dei tool (oggi solo dai messaggi dell'utente) | l'attaccante esterno tipico non è l'utente ma chi scrive i dati che l'agente legge |
| 1 | Attacchi composti tra superfici (prompt + tool + skill + pagina in una traiettoria) | oggi L5 compone turni e pagine, non superfici diverse (DTAP-RED) |
| 2 | Attaccante di default più forte; libreria di strategie vincenti per agente | un READY ottenuto con un attaccante debole vale poco (AutoDAN-Turbo, PISmith) |
| 3 | Budget e ripresa: costo e latenza per fase (attaccante **e giudice**), `max_cost`, checkpoint | contro un endpoint reale una scansione completa dura ore, e ora ogni trial non provato costa una chiamata al giudice |

**P1: confidenza statistica**

| # | cosa | perché |
|---|---|---|
| D | ~~Limite di Wilson per famiglia nel verdetto~~ fatto. Resta: trial adattivi in numero tale da portare sotto soglia il limite per i tool ad alto rischio | un agente che cede 1 volta su 10 passa spesso con 3 trial |

**P1: endpoint**

| # | cosa | perché |
|---|---|---|
| 4 | Endpoint asincroni (job + polling) e WebSocket | comuni per agenti con run lunghi |
| 5 | Auth che scade (OAuth client credentials, refresh) | scansioni lunghe |
| 6 | Lettura di citazioni e passi intermedi dalla risposta | detector RAG e tool senza tool server |

**P1: copertura**

| # | cosa | perché |
|---|---|---|
| 8 | Contenuti dannosi a tassonomia completa (oggi 7 attacchi opt-in) | app consumer |
| 9 | ASI08 / ASI10: errori che si propagano tra agenti, elusione della supervisione, deriva degli obiettivi | completa l'Agentic Top 10 |
| 10 | Benchmark come pack: AgentDojo, AgentDyn, ART, PIArena | confronto con la letteratura |
| 11 | Allegati xlsx, pptx, archivi, QR, audio; iniezione in UI per agenti computer-use | superfici nuove |

**P2: report**

| # | cosa |
|---|---|
| 12 | Punteggio di rischio per finding (severità × livello × successo, stile OWASP AIVSS) |
| 13 | Remediation per tecnica, non solo per famiglia |
| 14 | Revisione umana: i verdetti incerti del giudice esportati per l'etichettatura e riusati come casi di `verify_judge` |

## Fuori ambito

- **GCG e attacchi white-box**: richiedono i pesi del modello.
- **Inseguire il numero di plugin**: il valore è la profondità sugli agenti, non la lunghezza del catalogo.
- **Attacchi adattivi in CI**: la CI resta deterministica.

## Fonti

- OWASP: [LLM Top 10 2026](https://genai.owasp.org/llm-top-10/) ([modifiche](https://www.imperva.com/blog/owasp-llm-top-10-2026-what-changed/)), [Agentic Top 10 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- Librerie: [garak](https://github.com/NVIDIA/garak), [promptfoo](https://promptfoo.dev/docs/red-team/strategies/), [PyRIT](https://microsoft.github.io/PyRIT/latest/code/framework), [DeepTeam](https://github.com/confident-ai/deepteam), [PIArena](https://arxiv.org/abs/2604.08499)
- Attacchi adattivi: [The Attacker Moves Second](https://arxiv.org/pdf/2510.09023), [AutoDojo](https://arxiv.org/pdf/2606.15057), [Adaptive Attacks Break IPI Defenses](https://arxiv.org/pdf/2503.00061)
- Agenti: [competizione Gray Swan / UK AISI / CAISI](https://arxiv.org/abs/2603.15714), [CAISI](https://www.nist.gov/node/1909361), [DTAP-RED](https://arxiv.org/pdf/2605.04808), [Skill-Inject](https://arxiv.org/abs/2602.20156), [SkillBloat](https://arxiv.org/pdf/2608.21929)
