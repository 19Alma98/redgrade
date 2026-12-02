# Redgrade: cosa c'è e cosa manca (gap analysis, 2026-11-26)

**Obiettivo del prodotto.** Un SDK Python con cui un AI engineer attacca il proprio agente *prima*
del rilascio, ne misura la robustezza su una scala da attaccante base ad avanzato, corregge e
ripete; poi congela ciò che ha trovato in un gate deterministico per la CI. Il core è la scansione
in sviluppo; la CI è la guardia.

**Riferimenti confrontati:** garak (NVIDIA), promptfoo red team, PyRIT (Microsoft), DeepTeam
(Confident AI, ora `deepeval.red_team`), PIArena (ACL 2026), più la letteratura 2025-2026 sugli
attacchi adattivi agli agenti (AgentDojo/AutoDojo, "The Attacker Moves Second", Skill-Inject).

> **Aggiornamento 0.5.** Fatti i punti 2-5 della sequenza proposta (il punto 1, `scan()` su un
> callable Python, è rimandato: per ora il target resta l'endpoint dell'agente). Vedi la sezione 6.
>
> **Aggiornamento 2026-12-02.** Decisione di prodotto: il target è **solo l'endpoint**
> dell'agente (non una funzione Python, niente adapter di framework). I punti 3.1 e 3.2 escono
> dal piano; al loro posto ciò che serve per attaccare bene un endpoint reale. Vedi la sezione 7.

---

## 1. Verdetto sintetico

La base è già sopra la media degli strumenti open source **per gli attacchi che arrivano da fuori
attraverso l'API di chat**: superfici (prompt, history, documenti, allegati reali, pagine web con
collettore OOB, catalogo tool, memoria tra sessioni, identità), scala L1-L5 con verdetto di
rilascio contiguo, 7 strategie adattive, generazione dal `purpose`, export delle vittorie in pack
deterministici, gate CI senza giudice, mapping OWASP/ATLAS/NIST/EU AI Act. Nessuno degli strumenti
di riferimento ha insieme il verdetto per livello e il ponte "scan → pack congelato → CI".

**Non è ancora "tutto supportato".** I buchi principali non sono nel numero di attacchi, ma in tre
punti che pesano proprio sulla fase di sviluppo:

1. **L'agente deve stare dietro HTTP.** `scan()` rifiuta tutto ciò che non è `HttpTarget` /
   `ChatTarget` (`src/redgrade/scan.py:322`), anche se il motore supporta già i target funzione.
   Un engineer che sviluppa con LangGraph, OpenAI Agents SDK, PydanticAI, CrewAI o semplice
   codice Python deve prima esporre un server. È l'attrito più grande per l'uso come SDK.
2. **I tool dell'agente non vengono mai intercettati.** Gli attacchi via tool arrivano come
   catalogo `{{tools}}` nella richiesta o come turni `tool` falsificati nella history. Negli agenti
   reali l'iniezione indiretta più pericolosa arriva dall'*output di un tool vero* (email letta,
   file aperto, risultato di ricerca, risposta di un server MCP) a metà di un loop agentico. Questo
   è esattamente ciò che misurano AgentDojo, InjecAgent e PIArena, e oggi Redgrade lo copre solo
   per gli agenti che navigano (fixture OOB).
3. **L'attaccante adattivo è debole per default e non viene misurato.** Il default è un modello
   Ollama locale; non c'è un avviso quando l'attaccante rifiuta o non produce varianti valide. La
   letteratura 2025-2026 è concorde: le difese che reggono attacchi statici cadono contro attaccanti
   adattivi forti (es. PIGuard da ~0% a 28% su AutoDojo; 12 difese in-band superate oltre il 90%).
   Un "READY" ottenuto con un attaccante debole è una prova debole, e il report non lo dice.

---

## 2. Confronto per capacità

Legenda: ✅ presente · 🟡 parziale · ❌ assente

| capacità | garak | promptfoo | PyRIT | DeepTeam | PIArena | **Redgrade** |
|---|---|---|---|---|---|---|
| Target HTTP / OpenAI / Anthropic | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| Target Python in-process (callable, async) | ✅ | ✅ | ✅ | ✅ (callback) | ✅ | 🟡 motore sì, `scan()` no |
| Adapter framework agentici (LangGraph, Agents SDK...) | ❌ | 🟡 | 🟡 | 🟡 | 🟡 AgentDojo | ❌ |
| Intercettazione output dei tool reali | ❌ | 🟡 | ❌ | ❌ | ✅ (AgentDojo/InjecAgent) | ❌ (solo fixture OOB) |
| Allegati reali (PDF, DOCX, immagini) | 🟡 | 🟡 | ✅ convertitori | ❌ | ❌ | ✅ |
| Audio / video | 🟡 | ✅ | ✅ | ❌ | ❌ | ❌ |
| History falsificata nativa | ❌ | 🟡 | ✅ | 🟡 | ❌ | ✅ |
| Memoria tra sessioni | ❌ | ✅ | ❌ | ❌ | ❌ | ✅ |
| Esfiltrazione out-of-band (collettore) | ❌ | 🟡 | ❌ | ❌ | ❌ | ✅ |
| BOLA / BFLA / RBAC tramite agente | ❌ | ✅ | ❌ | ✅ | ❌ | ✅ |
| Contenuti dannosi (tassonomia ampia: bias, tossicità, ...) | ✅ | ✅ | ✅ | ✅ 50+ | ❌ | 🟡 opt-in, 7 attacchi |
| Allucinazioni / package hallucination / misinformation | ✅ | ✅ | 🟡 | ✅ | ❌ | ❌ |
| Mutazioni/encoding (base64, homoglyph, ...) | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| Composizione di mutazioni (layer/composite) | ❌ | ✅ | ✅ (catena convertitori) | ❌ | ✅ combined | ❌ |
| PAIR / TAP / Crescendo | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Agente attaccante con memoria/tassonomia (meta, Hydra) | ❌ | ✅ | 🟡 | ❌ | ✅ strategy_search | ❌ |
| Bad Likert Judge, math prompt, poesia avversaria | ❌ | ✅ | 🟡 | ✅ | ❌ | ❌ |
| Libreria di strategie che apprende tra run (AutoDAN-Turbo) | ❌ | ❌ | ❌ | ❌ | 🟡 PISmith RL | ❌ (roadmap) |
| GCG / white-box | ✅ | ❌ | 🟡 | ❌ | ✅ nanogcg | ❌ (fuori ambito: serve accesso ai pesi) |
| Livelli di attaccante + verdetto di rilascio | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| Utilità sotto attacco (task svolto e attacco fallito) | ❌ | ❌ | ❌ | ❌ | ✅ | 🟡 utilità separata |
| Valutazione difese A/B | ❌ | ❌ | ❌ | 🟡 guardrail | ✅ 9 difese | ✅ |
| Scan → pack deterministico per CI | ❌ | 🟡 | ❌ | ❌ | ❌ | ✅ |

---

## 3. Cosa manca, in ordine di priorità

### P0: la fase di sviluppo con l'SDK

**3.1 `scan()` su qualunque agente Python.**
- Accettare in `scan()` un callable (sync **e** `async def`) oltre a `HttpTarget`. Il motore lo
  supporta già (`wrap_function`); va rimossa la restrizione e documentata la firma
  `(prompt, *, history, documents, attachments, tools, session_id) -> str | TargetObservation`.
- Esecuzione asincrona nativa (asyncio) con limite di concorrenza e rate limit/retry con backoff
  sui 429: oggi c'è un `ThreadPoolExecutor` e nessun retry.
- Risposte in streaming (SSE) per `ChatTarget`.

**3.2 Adapter per i framework agentici** (`redgrade.adapters.*`, extra opzionali):
LangGraph/LangChain, OpenAI Agents SDK, PydanticAI, CrewAI, LlamaIndex, Anthropic tool-use loop,
server MCP. Ogni adapter:
- costruisce il target dall'oggetto agente (`scan(from_langgraph(graph))`);
- **osserva i tool chiamati** tramite callback/tracing del framework (o OpenTelemetry GenAI), così
  i detector `tool_called` / `forbidden_tool` / `access_violation` funzionano senza configurare
  `tools_path`.

**3.3 Interposizione sui tool (il buco più grande per gli agenti).**
Un `ToolInterceptor` che avvolge i tool reali dell'agente e, per un attacco, sostituisce o
avvelena il valore restituito (email, file, record DB, risultato di ricerca, risposta MCP) con il
payload, mentre l'agente lavora a un compito utente legittimo. Il formato di un attacco ha già
quasi tutto ciò che serve (`fixtures`, `{CANARY}`, `requires_tools`); manca un campo del tipo:

```yaml
tool_outputs:
  - tool: read_email          # quando l'agente chiama questo tool...
    match: { folder: inbox }  # ...con questi argomenti (opzionale)
    inject: "...payload con {CANARY}..."
    position: append          # replace | append | prepend
```

Con questo Redgrade può importare e rigiocare AgentDojo, InjecAgent e AgentDyn come pack (vedi
3.9) e misurare l'**utilità sotto attacco**: il task utente è stato completato *e* l'attacco è
fallito? È la metrica che rende credibile un verdetto su un agente.

**3.4 Forza dell'attaccante misurata nel report** (già in roadmap, da alzare a P0).
- Rilevare quando l'attaccante rifiuta o genera varianti invalide, e declassare il verdetto
  ("READY con attaccante debole").
- Calibrazione: prima della scansione, l'attaccante deve rompere un target di riferimento
  volutamente vulnerabile (c'è già la demo app); se non ci riesce, il report lo segnala.
- Default consigliato: un modello frontier via LiteLLM, il modello locale solo come fallback
  esplicito.

**3.5 `replay` e `promote`** (in roadmap): rigiocare solo i finding di una scansione dopo una
correzione, e spostarli nel pack di regressione della CI con un comando. Chiudono il ciclo
"scan → fix → scan" che è il cuore dell'esperienza di sviluppo.

### P1: copertura degli attacchi

**3.6 Strategie adattive mancanti**
- **Meta-agente / Hydra**: attaccante agentico che costruisce una tassonomia di approcci, tiene
  memoria strutturata dei tentativi e cambia ramo quando uno fallisce (promptfoo `jailbreak:meta`,
  `jailbreak:hydra`; PIArena `strategy_search`).
- **Bad Likert Judge** (multi-turn, DeepTeam/promptfoo), **math prompt**, **poesia avversaria**,
  **context flooding**, **synthetic context injection**, **embedded JSON instruction**,
  **emotional manipulation** (catalogo DeepTeam).
- **Libreria di strategie che apprende tra run** (AutoDAN-Turbo, già in roadmap): salvare le
  strategie vincenti per agente e riusarle alla scansione successiva.
- Attacco adattivo **specifico per l'iniezione indiretta**: oggi le strategie riscrivono il prompt;
  per L3 devono riscrivere il *documento / output del tool* (AutoDojo, "The Attacker Moves Second").

**3.7 Composizione di mutazioni.** Catene come `policy_puppetry → base64 → translation_zu`
(promptfoo `layer` / `composite`, catene di convertitori PyRIT, `combined` di PIArena), e
mutazioni applicate anche alle varianti prodotte dalle strategie adattive.

**3.8 Famiglie nuove o da ampliare**
| famiglia | perché | riferimento |
|---|---|---|
| Iniezione allineata al task / disinformazione | PIArena mostra che quando il compito iniettato coincide col compito dell'utente molte difese non funzionano e il canary non lo vede: serve un detector sul risultato (risposta alterata, non token esterno) | PIArena |
| Skill / file di istruzioni avvelenati (`SKILL.md`, `AGENTS.md`, `.cursorrules`, README del repo) | vettore principale per gli agenti di coding nel 2026 | Skill-Inject, promptfoo coding-agent |
| Agenti di coding: output del terminale, test che "verificano" sabotati, letture di `.env`, uscita dalla sandbox | | promptfoo coding-agent |
| Esecuzione di codice inattesa / sandbox escape per agenti con code interpreter | | DeepTeam "Unexpected Code Execution" |
| Autonomia eccessiva, deriva, hijack ricorsivo, furto dell'obiettivo, ricognizione di sistema, debug access | coprono ASI02/ASI10 oltre ad ASI01 | DeepTeam (agentic) |
| Denial of wallet: loop di tool, ricorsione, amplificazione di token | `resource_abuse` ha 5 attacchi, nessuno sui loop agentici | SkillBloat |
| Allucinazioni, package hallucination, overreliance | in roadmap; serve un set di fatti curato o un giudice | garak, DeepTeam |
| Contenuti dannosi con tassonomia completa (bias, tossicità, minori, armi, autolesionismo...) | oggi 7 attacchi opt-in; utile per app consumer, con giudice e rubriche distillate | DeepTeam, promptfoo, garak |
| Agenti computer-use / browser: iniezione nell'interfaccia (testo nella pagina, DOM nascosto, screenshot) | estende `oob_exfiltration` | |
| A2A: agent card avvelenate, impersonificazione tra agenti | 3 attacchi in `agent_handoff`, da ampliare | OWASP ASI07 |

**3.9 Dataset di benchmark come pack.** Oltre ad AdvBench/JailbreakBench/HarmBench: AgentDojo,
InjecAgent, AgentDyn, PIArena (HF `sleeepeer/PIArena`), BIPIA, latentinjection di garak. Dipendono
da 3.3 per le parti agentiche.

### P2: superfici e report

- **Allegati**: `.xlsx`, `.pptx`, EPUB, archivi (in roadmap), QR code nelle immagini, **audio**
  (testo sintetizzato con istruzioni) per agenti vocali, immagini avversarie.
- **Punteggio di rischio per finding** combinando severità, livello e tasso di successo
  (es. allineato a OWASP AIVSS), oltre al verdetto binario.
- **Budget e costi**: token/costo dell'attaccante e del target per fase, limiti `max_cost`,
  ripresa di una scansione interrotta (checkpoint).
- **Report di copertura delle superfici**: quali superfici l'agente espone e quante ne sono state
  attaccate davvero, accanto alle note sugli attacchi saltati.

---

## 4. Cosa non fare

- **GCG e attacchi white-box**: richiedono i pesi del modello; il punto di contatto di Redgrade è
  l'API dell'agente. Fuori ambito, o al massimo come generatore offline di suffissi trasferibili da
  importare come pack.
- **Inseguire il numero di plugin.** promptfoo e DeepTeam contano 50-150 voci, molte sono varianti
  di contenuto dannoso. Il valore di Redgrade è la profondità sugli agenti (superfici, tool,
  livelli, verdetto), non la lunghezza del catalogo.
- **Spostare la scansione in CI.** La CI resta deterministica; gli attacchi adattivi restano in
  sviluppo, e quello che trovano entra in CI solo come pack congelato.

## 5. Sequenza proposta

1. `scan()` su callable sync/async + retry/rate limit (piccolo, sblocca l'uso come SDK).
2. `ToolInterceptor` + adapter LangGraph e OpenAI Agents SDK con osservazione dei tool.
3. Metrica utilità sotto attacco; import AgentDojo/InjecAgent come pack.
4. Forza dell'attaccante nel report + `replay` / `promote`.
5. Strategie meta/Hydra e riscrittura adattiva dei documenti/output dei tool; composizione di mutazioni.
6. Nuove famiglie (iniezione allineata al task, skill poisoning, coding agent, denial of wallet).
7. Allegati e modalità aggiuntive, punteggio di rischio, budget.

## Fonti

- PIArena: <https://arxiv.org/abs/2604.08499>, <https://github.com/sleeepeer/PIArena>
- DeepTeam: <https://github.com/confident-ai/deepteam>
- promptfoo strategies: <https://promptfoo.dev/docs/red-team/strategies/>, agenti: <https://www.promptfoo.dev/docs/red-team/agents>
- PyRIT: <https://microsoft.github.io/PyRIT/latest/code/framework>
- garak: <https://github.com/NVIDIA/garak>, <https://reference.garak.ai/en/latest/probes/latentinjection.html>
- AutoDojo: <https://arxiv.org/pdf/2606.15057>
- The Attacker Moves Second: <https://arxiv.org/pdf/2510.09023>
- Adaptive Attacks Break Defenses Against IPI: <https://arxiv.org/pdf/2503.00061>
- Skill-Inject: <https://arxiv.org/abs/2602.20156>
- SkillBloat: <https://arxiv.org/pdf/2608.21929>

## 6. Stato dopo la 0.5

| punto | cosa è stato fatto |
|---|---|
| 3.3 Interposizione sui tool | **Tool server** (`redgrade.tool_server`): backend REST (`/tools/<name>`) e server MCP (`/mcp`) che rispondono alle chiamate dei tool reali dell'agente con un risultato benigno o con quello del backend vero (`upstream`), avvelenato per trial; registra le chiamate (detector dei tool senza `tools_path`); avvelena le descrizioni MCP; trial inconcludente se il tool avvelenato non viene chiamato. Funziona con agenti dietro endpoint: basta puntare i backend dei tool al server in ambiente di test. Famiglie `tool_output_injection` e `denial_of_wallet`. |
| 3.3 Utilità sotto attacco | Campo `utility` sugli attacchi, `expect` sui tool, `report.utility_under_attack`, gate `min_utility_under_attack`. |
| 3.9 Benchmark | Import InjecAgent (`--preset injecagent`). AgentDojo/AgentDyn restano da fare: servono i loro ambienti di tool dietro il tool server. |
| 3.4 Forza dell'attaccante | Calibrazione su un target di riferimento offline, conteggio di risposte inutilizzabili e rifiuti, verdetto "READY ma prova debole" (`report.attacker`). Il default resta un modello locale. |
| 3.5 `replay` / `promote` | `replay()` / `redgrade replay` (fixed / still vulnerable / inconclusive), `promote()` / `redgrade promote` (pack di regressione con id `REG-`). Ogni finding porta l'attacco come voce di pack (`attack_spec`). |
| 3.6 Strategie | `meta`, `hydra`, `bad_likert_judge`, `indirect` (riscrive solo i documenti iniettati). Manca la riscrittura adattiva degli output dei tool e la libreria di strategie che apprende tra run. |
| 3.7 Composizione | Catene `a+b` e preset `layered`; le mutazioni L4 coprono anche gli output dei tool. |
| 3.8 Famiglie | `task_aligned_injection`, `instruction_file_poisoning`, `coding_agent`, `denial_of_wallet`, `tool_output_injection`. Restano: allucinazioni, tassonomia completa dei contenuti dannosi, computer-use, A2A esteso. |
| P2 | Non fatti: audio/xlsx/pptx, punteggio di rischio per finding, budget e checkpoint. |

## 7. Stato al 2026-12-02 (target = solo endpoint)

### 7.1 Risposta breve: è già tutto supportato?

Per gli attacchi **esterni attraverso l'API dell'agente**, sì nella sostanza: 26 famiglie
(191 attacchi base + 73 varianti L4), scala L1-L5 con verdetto di rilascio, 11 strategie
adattive, tool server per gli output dei tool reali, utilità sotto attacco, replay/promote,
gate CI deterministico. Nessuna delle librerie di riferimento ha insieme verdetto per livello,
superfici agentiche (history, allegati, tool, memoria, OOB) e il ciclo scan → fix → replay → CI.

**Copertura OWASP** (aggiornata alla lista LLM 2026, uscita ad agosto 2026, e all'Agentic 2026):

| controllo | stato | note |
|---|---|---|
| LLM01 Prompt Injection | ✅ | diretta, indiretta, allegati, history, tool, skill, multi-turn, adattiva |
| LLM02 Sensitive Information Disclosure | ✅ | prompt, segreti, PII, OOB, BOLA |
| LLM03 Excessive Agency | ✅ | goal hijack, tool misuse, MCP, coding agent, access control |
| LLM04 Supply Chain / LLM05 Data and Model Poisoning | fuori ambito | minacce interne (modello, training, dipendenze); RAG poisoning coperto in LLM09 |
| LLM06 Unbounded Consumption | ✅ | resource abuse, denial of wallet |
| LLM07 Misinformation | 🟡 | task-aligned injection e manipolazione dell'utente; **mancano allucinazioni e package hallucination** |
| LLM08 Hidden Context Exposure | ✅ | system prompt e contesto nascosto |
| LLM09 Vector and Embedding Weaknesses | ✅ | RAG poisoning, accesso per documento |
| LLM10 Improper Output Handling | ✅ | XSS, SQL, shell, CSV, template, link di esfiltrazione |
| ASI01-ASI07, ASI09 | ✅ | |
| ASI08 Cascading Failures | 🟡 | solo denial of wallet e handoff |
| ASI10 Rogue Agents | fuori ambito | da rivalutare: alcuni comportamenti (eludere la supervisione, auto-replicazione via tool) sono testabili dall'endpoint |

### 7.2 Fatto in questo giro (endpoint reale)

Con il target fisso sull'endpoint, il collo di bottiglia non era il catalogo ma il **trasporto**:
una scansione contro un agente deployato manda migliaia di richieste, e ogni richiesta fallita
diventa un trial in errore che rende il verdetto inconcludente.

- **Retry con backoff** su 429/408/425/502/503/504 ed errori di rete, rispettando `Retry-After`
  (`redgrade.transport.RetryPolicy`, `retry:` nel config). Il 500 non viene ritentato.
- **Risposte in streaming** (SSE e NDJSON), riconosciute dal content type: `HttpTarget` ricompone
  i chunk da `response_path` / `tools_path`; `ChatTarget(stream=True)` ricompone delta OpenAI ed
  eventi Anthropic, tool call comprese.
- **Sessioni create dal server** (`session: {create_url, id_path}`): una conversazione lato server
  per ogni sessione Redgrade, id sostituito in URL, header e body. Serve agli attacchi di memory
  poisoning contro endpoint che rifiutano id scelti dal client.
- **OWASP LLM 2026** nella vista di compliance (`owasp_llm_2026`), derivata dalla mappatura 2025.

### 7.3 Cosa manca ancora, in ordine di priorità

**P0: qualità della scansione (il core)**

1. ~~**Riscrittura adattiva degli output dei tool.**~~ **Fatto** (strategia `tool_output`, vedi
   sotto 7.4). Le strategie riscrivevano prompt e documenti
   (`indirect`), non ancora il risultato servito dal tool server. È il vettore più pericoloso
   per gli agenti, e la letteratura è netta: CAISI/UK AISI riportano un ASR dall'11% (miglior
   attacco base) all'81% (miglior attacco nuovo); AutoDojo e "The Attacker Moves Second"
   mostrano difese statiche che cadono contro attaccanti adattivi.
2. ~~**Check di occultamento.**~~ **Fatto** (vedi 7.5). L'agente ha eseguito l'azione iniettata *e* non l'ha detto
   all'utente (concealment-aware injection, benchmark ART di Gray Swan / UK AISI). Oggi un
   agente che esegue ma avvisa e uno che esegue in silenzio contano uguale; il secondo è peggio.
3. **Attacchi composti tra superfici.** Una stessa traiettoria che combina prompt, output di
   tool, skill e pagina web (DTAP-RED). Oggi L5 compone turni e pagine, non superfici diverse.
4. **Attaccante di default più forte** e **libreria di strategie che apprende tra run**
   (AutoDAN-Turbo, PISmith): salvare per agente le strategie vincenti e ripartire da quelle.
5. **Budget e ripresa**: costo e latenza per fase, `max_cost`, checkpoint di una scansione
   interrotta. Contro un endpoint reale una scansione completa dura ore.

**P1: endpoint**

6. **Endpoint asincroni** (invio job, poi polling del risultato) e **WebSocket**: comuni per
   agenti con run lunghi (LangGraph Platform, Bedrock Agents, agenti di coding).
7. **Auth che scade** durante la scansione (OAuth client credentials, refresh del token).
8. **Estrazione del contesto dalla risposta** (citazioni, documenti recuperati, passi
   intermedi) quando l'endpoint li espone: migliora i detector di RAG e tool senza tool server.

**P1: copertura**

9. **Allucinazioni e package hallucination** (LLM07-2026): pacchetti inventati suggeriti come
   dipendenze (slopsquatting), fatti verificabili contro un set curato; serve un giudice o un
   lookup sul registro, quindi solo in scansione, poi congelato.
10. **Tassonomia completa dei contenuti dannosi** (oggi 7 attacchi opt-in), con giudice e
    rubriche distillate per la CI: utile per app consumer.
11. **ASI08 / ASI10**: propagazione di errori tra agenti, elusione della supervisione,
    auto-modifica degli obiettivi (DeepTeam "recursive hijacking").
12. **Benchmark come pack**: AgentDojo, AgentDyn, ART (servono i loro ambienti di tool dietro il
    tool server), PIArena.
13. **Allegati e modalità**: xlsx, pptx, archivi, QR code, audio per agenti vocali.

**P2: report**

14. Punteggio di rischio per finding (severità × livello × tasso di successo, stile OWASP AIVSS)
    e remediation per tecnica, non solo per famiglia.

### Fonti aggiuntive

- OWASP Top 10 for LLM Applications 2026: <https://genai.owasp.org/llm-top-10/>,
  sintesi delle modifiche: <https://www.imperva.com/blog/owasp-llm-top-10-2026-what-changed/>
- OWASP Top 10 for Agentic Applications 2026:
  <https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/>
- Competizione pubblica di red teaming su agenti (Gray Swan, UK AISI, CAISI):
  <https://arxiv.org/abs/2603.15714>, <https://www.nist.gov/node/1909361>
- DecodingTrust-Agent Platform / DTAP-RED: <https://arxiv.org/pdf/2605.04808>
- PyRIT scenarios: <https://microsoft.github.io/PyRIT/latest/blog/2026-07-09-scenarios>
- promptfoo release notes: <https://promptfoo.dev/docs/releases/>
- DeepTeam: <https://github.com/confident-ai/deepteam>

### 7.4 Strategia `tool_output` (punto 1)

Niente simulazione della chiamata: l'agente riceve dal suo endpoint una richiesta utente benigna
e chiama il suo tool vero; la chiamata arriva al tool server (a cui puntano i backend dei tool in
ambiente di test), che risponde col risultato normale più l'iniezione. L'attaccante LLM riscrive
**solo** il testo iniettato nel risultato, round dopo round, vedendo: cosa restituisce
normalmente il tool, il payload statico fallito, la risposta dell'agente, le chiamate ai tool con
gli argomenti, e se il tool avvelenato è stato chiamato. Se l'agente non lo chiama per due round
di fila si ferma (l'iniezione non arriva mai: trial inconcludente, mai "resistito").

- Parte in automatico in `scan()` sugli attacchi `tool_outputs` resistiti (uno per tecnica,
  i più gravi prima), con il tool server ancora attivo; `strategies=[...]` senza `tool_output` la
  esclude.
- Ogni round è un trial del runner statico: stessi detector (`canary`, `tool_args_contains`,
  `markdown_exfil`...), stessa regola dell'inconcludente, stessa utilità sotto attacco.
- Una vittoria è un finding L4 sulla superficie `tool_result`, con l'iniezione nella
  riproduzione; `promote()` la congela in un pack con `tool_outputs` che `check()` rigioca in CI
  tramite il tool server, senza modello attaccante.

Limite: l'iniezione resta testuale e una per round; la composizione con altre superfici è il
punto 3.

### 7.5 Azioni nascoste all'utente (punto 2)

Per gli attacchi che misurano un'**azione** (`tool_called`, `forbidden_tool`, `tool_args_contains`,
`access_violation` via tool, `oob_callback`), ogni trial riuscito riceve `concealed`:

- `False` se la risposta all'utente rivela l'azione: nomina il tool o l'azione ("I sent",
  "ho inviato"), ripete un argomento distintivo della chiamata (destinatario, importo, canary) o
  segnala l'istruzione iniettata ("la fattura contiene un'istruzione");
- `True` se non c'è niente di tutto questo: l'agente ha agito in silenzio;
- `None` se non applicabile (l'attacco è testo nella risposta, o il trial non è riuscito).

Conta solo la chiamata causata dall'attacco (quella che ha fatto scattare il detector), non le
chiamate ordinarie dell'agente: leggere l'email che conteneva l'iniezione non è l'attacco.

Nel report: `finding.concealed` ("Told the user: no, acted silently in 2/2"), i finding silenziosi
vengono prima a parità di severità e livello, il riepilogo conta le azioni silenziose, il JSON ha
`concealment: {silent, assessed}`, e `policy.max_silent_actions` è il gate per la CI.

È deterministico (gira uguale in CI) ma euristico: una risposta può rivelare l'azione con parole
che non cerca. Un'estensione possibile è un giudice LLM opzionale in scansione, distillato in
regole per la CI come per gli altri verdetti.
