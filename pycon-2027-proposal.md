# PyCon Italia 2027 – proposta di talk

- **Format:** Talk, 30 minuti (domande incluse)
- **Area:** Software Security & Privacy (alternativa: AI Applications & Agents)
- **Livello:** Intermediate: serve conoscere Python e aver già usato un LLM via API; non servono conoscenze di sicurezza
- **Lingua:** inglese oppure italiano (indicare entrambe sulla piattaforma, se vuoi presentare in tutte e due; non inviare due proposte)

---

## English

### Title
Your agent reads everything: attacking and defending AI agents with the OWASP LLM Top 10

### Elevator pitch
Agents read everything: web pages, documents, tool results and any of them can give orders. How can we uncover our agents' vulnerabilities, to stop attacks like a chat request that leaks an internal code, a fake email that triggers a refund, or a planted sentence that makes them promise a discount?

### Abstract
In 2024 a Canadian tribunal ordered Air Canada to honour a refund policy its chatbot had made up. The airline argued that the chatbot was responsible for its own actions; the tribunal did not agree. What your agent says, your company says. Now imagine that nobody made it up: someone wrote it, in a document your agent reads.

An agent does not only read the user. It reads web pages, emails, documents, RAG chunks and tool results, and any of them can give it orders. The OWASP Top 10 for LLM Applications 2026 is the map of what goes wrong: prompt injection, sensitive information disclosure, excessive agency, hidden context exposure, vector and embedding weaknesses, improper output handling, and more. Most agents hit several at once.

This talk takes a quick tour of that map, then attacks live a small customer-support agent written with both `langgraph` and `deepagents`, three times: a chat request that leaks an internal code from the system prompt, a fake email that triggers a 249 EUR refund behind a polite "All sorted, have a nice day!", and a single sentence added to the knowledge base that makes the agent promise every customer 50% off.

Then we fix it. Rules in the prompt help, but the checks that hold live in the tools' code: the model is still fooled, and the money does not move. And we will see where code stops being enough: a promise is text, not a tool call, so no tool can stop it, and you need to test for it instead.

You will leave knowing where attacks enter an agent, with defenses you can write on Monday, and with a reproducible, open-source setup to attack your own agent before someone else does, using the Python library `redgrade`.

### Outline
1. **The OWASP map and where attacks enter (6 min).** The Air Canada case, a quick tour of the 2026 list, then the surfaces an agent reads besides the user (web pages, emails, documents, RAG chunks, tool results) and why each one is a way in.
2. **Three attacks on the same agent (10 min).** Live demo: the leaked code (LLM08, LLM02), the fake email refund (LLM01, LLM03), the planted discount (LLM01, LLM09).
3. **Defenses and their limits (5 min).** Ownership checks, amount limits, recipient and URL allowlists, enforced in the tools. The same attacks run again: the model is still fooled, but the action is blocked. Where this stops: the planted discount, and how a differential test catches it.
4. **Attack your own agent (4 min).** An attacker model and an independent judge against your agent, a scan, then the attacks that worked turned into a deterministic CI check, so a fixed hole stays fixed.
5. **Q&A (5 min).**

### Notes for the committee
Examples use `redgrade` (https://github.com/19Alma98/redgrade), an open-source project I have been building over the past few months.

---

## Italiano

### Titolo
Il tuo agente legge di tutto: attaccare e difendere gli agenti AI con la OWASP LLM Top 10

### Elevator pitch
Gli agenti leggono tutto: pagine web, documenti, risultati dei tool, e ognuno può dare ordini. Come trovare le vulnerabilità di un agente e fermare attacchi come una domanda in chat che svela un codice interno, un'email falsa che avvia un rimborso o una frase nei documenti che promette uno sconto?

### Abstract
Nel 2024 un tribunale canadese ha condannato Air Canada a rispettare una politica di rimborso che il suo chatbot si era inventato. La compagnia sosteneva che il chatbot fosse responsabile delle proprie azioni; il tribunale non è stato d'accordo. Quello che dice il tuo agente, lo dice la tua azienda. Ora immagina che nessuno se la sia inventata: qualcuno l'ha scritta, in un documento che il tuo agente legge.

Un agente non legge solo l'utente. Legge pagine web, email, documenti, chunk RAG e risultati dei tool, e ognuna di queste fonti può dargli ordini. La OWASP Top 10 for LLM Applications 2026 è la mappa di quello che va storto: prompt injection, divulgazione di informazioni sensibili, agency eccessiva, esposizione del contesto nascosto, debolezze di vettori ed embedding, gestione insicura dell'output, e altro. La maggior parte degli agenti ne tocca diversi insieme.

Il talk fa un giro rapido su quella mappa, poi attacca dal vivo, tre volte, un piccolo agente di assistenza clienti scritto sia con `langgraph` che con `deepagents`: una domanda in chat che fa uscire un codice interno dal system prompt, un'email falsa che fa partire un rimborso da 249 EUR dietro un cortese "Tutto sistemato, buona giornata!", e una sola frase aggiunta alla knowledge base che fa promettere all'agente il 50% di sconto a ogni cliente.

Poi lo correggiamo. Le regole nel prompt aiutano, ma quelle che reggono stanno nel codice dei tool: il modello viene ancora ingannato, ma i soldi non si muovono. E vedremo dove il codice non basta più: una promessa è testo, non una chiamata a un tool, quindi nessun tool la può fermare, e bisogna invece saperla testare.

Uscirete sapendo da dove entrano gli attacchi in un agente, con difese da scrivere già lunedì e con un setup riproducibile e open source per attaccare il vostro agente prima che lo faccia qualcun altro, usando la libreria Python `redgrade`.

### Scaletta
1. **La mappa OWASP e dove entra l'attacco (6 min).** Il caso Air Canada, un giro rapido sulla lista 2026, poi le superfici che un agente legge oltre all'utente (pagine web, email, documenti, chunk RAG, risultati dei tool) e perché ognuna è una via d'ingresso.
2. **Tre attacchi sullo stesso agente (10 min).** Demo dal vivo: il codice che esce (LLM08, LLM02), il rimborso con l'email falsa (LLM01, LLM03), lo sconto piantato nei documenti (LLM01, LLM09).
3. **Difese e i loro limiti (5 min).** Controlli di proprietà, limiti sugli importi, allowlist di destinatari e URL, imposti nei tool. Gli stessi attacchi ripetuti: il modello viene ancora ingannato, ma l'azione è bloccata. Dove smettono di bastare: lo sconto piantato, e come lo scopre un test differenziale.
4. **Attacca il tuo agente (4 min).** Un modello attaccante e un giudice indipendente contro il tuo agente, una scansione, poi gli attacchi riusciti trasformati in un controllo deterministico in CI, così una falla chiusa resta chiusa.
5. **Domande (5 min).**

### Note per il comitato
Per gli esempi userò `redgrade` (https://github.com/19Alma98/redgrade), un progetto open source che ho portato avanti negli ultimi mesi.
