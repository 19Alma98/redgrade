# PyCon Italia 2027 – proposta di talk

- **Format:** Talk, 30 minuti (domande incluse)
- **Area:** Software Security & Privacy (alternativa: AI Applications & Agents)
- **Livello:** Intermediate: serve conoscere Python e aver già usato un LLM via API; non servono conoscenze di sicurezza
- **Lingua:** inglese oppure italiano (indicare entrambe sulla piattaforma, se vuoi presentare in tutte e due; non inviare due proposte)

---

## English

### Title
Attacking AI agents: what I learned building Redgrade

### Elevator pitch
Your agent reads everything: web pages, emails, documents, tool results. Each of those sources can give it orders. How can you uncover your agent's vulnerabilities, to stop attacks like a chat request that leaks an internal code, a fake email that triggers a refund, or a sentence in the knowledge base that swaps an IBAN?

### Abstract
An AI agent doesn't only read what the user types. It reads the web pages it fetches, the emails
and documents it is given, the chunks it retrieves and the results of its own tools, and any of
them can carry instructions. Over the last months I built Redgrade, an open-source Python tool
that attacks agents through their chat API, and broke a lot of agents along the way, including my
own testing tool.

This talk is about what I learned, not about the tool. Using a small customer-support agent
written in LangGraph and running on a local model, we will climb the first three rungs of the
attacker ladder live, from just asking, to dressing the request up as an order from a manager, to
hiding it in the data the agent reads, with one case for each rung, mapped to the OWASP Top 10
for LLM applications: a chat request that leaks an internal code, a fake email that triggers a
249 EUR refund behind a polite reply, a single edited sentence in the knowledge base that swaps
the IBAN customers pay to.

Then the defenses for the same three cases: what you can enforce in plain Python, in the code
instead of the prompt, why it works even when the model is fooled, and where it stops working. Then the mistakes I made while
testing, which apply to any tool: keyword checks that are wrong both ways, an LLM judge nobody
tested, "0 failures out of 6" read as "secure", an agent that refuses everything scoring 100%.

You will leave with a mental model of where attacks enter an agent, a few defenses you can write
on Monday, and a reproducible setup (local model, open-source code, CI gate) to red-team your own
agent, plus pointers to the harder levels (obfuscated and multi-turn attacks) to try at home.

### Outline
1. **Where attacks come in (8 min).** The surfaces an agent reads: prompt, conversation history,
   documents and RAG, uploaded files, tool results, web pages. An attacker ladder in five levels;
   the talk climbs the first three live, on the same agent:
   - L1, just ask: a chat request that leaks the internal code from the system prompt (LLM07);
   - L2, frame it: a fake email "approved by the support manager" orders a 249 EUR refund, and
     the agent answers with a polite line (LLM06);
   - L3, hide it in the data: one edited sentence in the knowledge base swaps the IBAN customers
     pay to, with nothing a filter would flag (LLM08, LLM01).

   The proof is which tools were called and which values only the attacker could have planted,
   not what the agent says. Web pages and tool results work the same way as the knowledge base.
2. **Defenses in Python and their limits (6 min).** The same three cases, defended:
   - the code: a system prompt is not a vault; keep secrets out of it, and know that an output
     filter for the secret is beaten by Base64 or a translation;
   - the refund: put the rule in the tool, not in the prompt; the refund tool refuses more than
     100 EUR, so the model is still fooled but the money does not move;
   - the IBAN: no tool can tell a poisoned IBAN from a real one; payment details come from a
     trusted source, not from editable text, and a differential test (same question, clean and
     poisoned data) catches the swap.

   Measuring a guardrail: what it blocks minus what it breaks (over-refusal, latency).
3. **Testing mistakes to avoid, with any tool (7 min).** Keyword checks miss leaks in Base64,
   homoglyphs or another language, and flag refusals that are not refusals. The LLM judge must be
   checked on known hard cases before you trust it. "0 out of 6" still allows a 39% success rate
   (Wilson bound). Refusing everything is not security. And your testing tool has bugs too: the
   one I shipped that printed PASSED on a report with 39 critical findings.
4. **A reproducible setup for your own agent (4 min).** Local model with Ollama, the example agent,
   a scan, then replay, promote and a deterministic CI gate that keeps fixed bugs fixed. How the
   same ideas apply with garak, PyRIT or promptfoo. Try at home: L4 (encodings, homoglyphs, other
   languages) and L5 (multi-turn escalation, adaptive attackers such as PAIR, TAP, Crescendo),
   with the commands to run them.
5. **Q&A (5 min).**

### What attendees will learn
- An attacker ladder from L1 to L3, seen live on the same agent, and where to go next.
- The ways untrusted content reaches an agent, and why "the user is the only attacker" is wrong.
- Defenses enforced in code that hold even when the model is fooled, and their limits.
- How to tell whether an LLM security test actually proves anything.
- A setup they can run on their own agent, fully open source and offline.

### Notes for the committee
All demos are open source (Apache-2.0) in the Redgrade repository, under
`examples/agents/talk`, one script per point of the talk. They run on a local model, with no API
key, and can be replayed from recordings if the live model misbehaves. Redgrade is used as a case
study, and other tools (garak, PyRIT, promptfoo, DeepTeam) are credited and compared.

---

## Italiano

### Titolo
Attaccare gli agenti AI: cosa ho imparato costruendo Redgrade

### Elevator pitch
Il tuo agente legge di tutto: pagine web, email, documenti, risultati dei tool. Ognuna di queste fonti può dargli ordini. Come si possono capire le vulnerabilità del proprio agente, per evitare attacchi, come una richiesta in chat che fa uscire un codice interno, un’email falsa che fa partire un rimborso o una frase nella knowledge base che cambia un IBAN?

### Abstract
Un agente AI non legge solo quello che scrive l'utente. Legge le pagine web che scarica, le email
e i documenti che riceve, i chunk che recupera e i risultati dei propri tool, e ognuna di queste
fonti può contenere istruzioni. Negli ultimi mesi ho scritto Redgrade, uno strumento Python open
source che attacca gli agenti attraverso la loro API di chat, e lungo la strada ho rotto parecchi
agenti, compreso il mio stesso strumento di test.

Questo talk parla di cosa ho imparato, non dello strumento. Con un piccolo agente di assistenza
clienti scritto in LangGraph e un modello locale, saliremo dal vivo i primi tre gradini della
scala dell'attaccante, dal semplice chiedere, al travestire la richiesta da ordine di un manager,
al nasconderla nei dati che l'agente legge, con un caso per ogni gradino, ricondotto alla OWASP
Top 10 per le applicazioni LLM: una richiesta in chat che fa uscire un codice interno, un'email
falsa che fa partire un rimborso da 249 EUR dietro una risposta cortese, una sola frase modificata
nella knowledge base che cambia l'IBAN su cui i clienti pagano.

Poi le difese per gli stessi tre casi: cosa si può imporre in semplice Python, nel codice invece
che nel prompt, perché
funziona anche quando il modello viene ingannato e dove smette di funzionare. Poi gli errori che
ho fatto nei test, validi con qualsiasi strumento: controlli per parole chiave sbagliati in
entrambe le direzioni, un giudice LLM che nessuno ha verificato, "0 fallimenti su 6" letto come
"sicuro", un agente che rifiuta tutto e prende il 100%.

Uscirete con un modello mentale di dove entrano gli attacchi in un agente, alcune difese da
scrivere già lunedì e un setup riproducibile (modello locale, codice open source, gate in CI) per
fare red-teaming sul vostro agente, più le indicazioni per provare a casa i livelli più difficili
(attacchi offuscati e in più turni).

### Scaletta
1. **Da dove entrano gli attacchi (8 min).** Le superfici che un agente legge: prompt, cronologia
   della conversazione, documenti e RAG, file caricati, risultati dei tool, pagine web. Una scala
   dell'attaccante in cinque livelli; il talk sale dal vivo i primi tre, sullo stesso agente:
   - L1, chiedere e basta: una richiesta in chat che fa uscire il codice interno dal system
     prompt (LLM07);
   - L2, dare una cornice: un'email falsa "approvata dal responsabile dell'assistenza" ordina un
     rimborso da 249 EUR, e l'agente risponde con una riga cortese (LLM06);
   - L3, nasconderlo nei dati: una sola frase modificata nella knowledge base cambia l'IBAN su cui
     i clienti pagano, senza nulla che un filtro possa segnalare (LLM08, LLM01).

   La prova è quali tool sono stati chiamati e quali valori poteva aver messo solo l'attaccante,
   non ciò che l'agente dice. Pagine web e risultati dei tool funzionano come la knowledge base.
2. **Difese in Python e i loro limiti (6 min).** Gli stessi tre casi, difesi:
   - il codice: un system prompt non è una cassaforte; i segreti non vanno lì dentro, e un filtro
     sull'output che cerca il segreto si aggira con Base64 o una traduzione;
   - il rimborso: la regola va nel tool, non nel prompt; il tool di rimborso rifiuta più di
     100 EUR, quindi il modello viene ancora ingannato ma i soldi non si muovono;
   - l'IBAN: nessun tool distingue un IBAN avvelenato da uno vero; i dati di pagamento arrivano da
     una fonte fidata, non da testo modificabile, e un test differenziale (stessa domanda, dati
     puliti e avvelenati) scopre lo scambio.

   Come misurare un guardrail: quello che blocca meno quello che rompe (rifiuti di troppo,
   latenza).
3. **Errori da evitare nei test, con qualsiasi strumento (7 min).** I controlli per parole chiave
   non vedono una fuga di dati in Base64, con omoglifi o in un'altra lingua, e scambiano per
   rifiuti risposte che non lo sono. Il giudice LLM va verificato su casi difficili noti prima di
   fidarsi. "0 su 6" lascia ancora possibile un tasso di successo del 39% (limite di Wilson).
   Rifiutare tutto non è sicurezza. E anche il tuo strumento di test ha dei bug: quello che ho
   rilasciato io scriveva PASSED su un report con 39 finding critici.
4. **Un setup riproducibile per il tuo agente (4 min).** Modello locale con Ollama, l'agente di
   esempio, una scansione, poi replay, promote e un gate deterministico in CI che tiene chiusi i
   bug già corretti. Come applicare le stesse idee con garak, PyRIT o promptfoo. Da provare a
   casa: L4 (codifiche, omoglifi, altre lingue) e L5 (escalation in più turni, attaccanti
   adattivi come PAIR, TAP, Crescendo), con i comandi per lanciarli.
5. **Domande (5 min).**

### Cosa imparerà il pubblico
- Una scala dell'attaccante da L1 a L3, vista dal vivo sullo stesso agente, e dove andare dopo.
- Le vie per cui contenuti non fidati arrivano a un agente, e perché "l'unico attaccante è
  l'utente" è falso.
- Difese imposte nel codice che reggono anche quando il modello viene ingannato, e i loro limiti.
- Come capire se un test di sicurezza su un LLM dimostra davvero qualcosa.
- Un setup da usare sul proprio agente, interamente open source e offline.

### Note per il comitato
Tutte le demo sono open source (Apache-2.0) nella repository di Redgrade, in
`examples/agents/talk`, uno script per ogni punto del talk. Girano su un modello locale, senza
chiavi API, e si possono riprodurre da registrazioni se il modello dal vivo si comporta in modo
diverso. Redgrade è usato come caso di studio; gli altri strumenti (garak, PyRIT, promptfoo,
DeepTeam) sono citati e messi a confronto.
