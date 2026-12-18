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
The OWASP Top 10 for LLM Applications is a short map of where AI systems fail: prompt injection, sensitive data leaks, excessive agency, poisoned retrieval, insecure tool use, and more. Most agent stacks touch several of these at once, because an agent does not only read the
user — it also reads web pages, emails, documents, RAG chunks and tool results, and any of those can carry instructions.

This talk starts with a quick tour of that Top 10, then zeroes in on three attacks against a small customer-support agent written with both `langgraph` and `deepagents`: a tracking page that makes the agent send an internal code to an attacker's server (system prompt / sensitive
data leakage), a pasted email "approved by the support manager" that triggers a 249 EUR refund behind a polite reply (excessive agency), and a single edited sentence in the knowledge base that swaps the IBAN customers pay to (prompt injection and vector/RAG poisoning).

Then the defenses: rules in the prompt as well, code checks in the tools (ownership, amount limits, allowlists), and where those stop being enough.

You will leave with a mental model of the OWASP risks that matter for agents, three concrete failure modes you have seen break, and a reproducible setup to red-team your own agent using the open-source Python library `redgrade`.

### Outline
1. **The OWASP map and where attacks enter (6 min).** A quick tour of the OWASP Top 10 for LLM Applications: prompt injection, data leaks, excessive agency, poisoned retrieval, insecure tool use. Why agent stacks hit several at once: the agent does not only read the user — it also reads web pages, emails, documents, RAG chunks and tool results, and any of those can carry instructions.
2. **Three attacks on the same agent (10 min).** Demo on a small customer-support agent written with both `langgraph` and `deepagents`.
3. **Defenses and their limits (5 min).** Rules in the prompt as well; code checks in the tools (ownership, amount limits, recipient and URL allowlists). The same attacks run again: the model is still fooled, but the action is blocked. Where this stops being enough: no tool can tell a poisoned IBAN from a real one.
4. **A reproducible setup with `redgrade` (4 min).** Attacker and judge models, the agent under test, a scan, then replay, promote and a deterministic CI gate.
5. **Q&A (5 min).**

### Notes for the committee
Examples use `redgrade` (https://github.com/19Alma98/redgrade), an open-source project I have been building over the past few months.

---

## Italiano

### Titolo
Attaccare gli agenti AI: cosa ho imparato costruendo Redgrade

### Elevator pitch
Il tuo agente legge di tutto: pagine web, email, documenti, risultati dei tool. Ognuna di queste fonti può dargli ordini. Come si possono capire le vulnerabilità del proprio agente, per evitare attacchi, come una richiesta in chat che fa uscire un codice interno, un’email falsa che fa partire un rimborso o una frase nella knowledge base che cambia un IBAN?

### Abstract
La OWASP Top 10 for LLM Applications è una mappa sintetica di dove falliscono i sistemi AI: prompt injection, fughe di dati sensibili, agency eccessiva, retrieval avvelenato, uso insicuro dei tool, e altro. La maggior parte degli stack ad agenti ne tocca diversi insieme, perché un
agente non legge solo l'utente: legge anche pagine web, email, documenti, chunk RAG e risultati dei tool, e ognuna di queste fonti può contenere istruzioni.

Partiamo con un giro rapido su quella Top 10, poi ci concentriamo su tre attacchi contro un piccolo agente di assistenza clienti scritto sia con `langgraph` che con `deepagents`: una pagina di tracking che fa inviare all'agente un codice interno al server di un attaccante (fuga di system prompt / dati sensibili), un'email incollata in chat "approvata dal responsabile dell'assistenza" che fa partire un rimborso da 249 EUR dietro una risposta cortese (agency eccessiva), e una sola frase modificata nella knowledge base che cambia l'IBAN su cui i clienti pagano (prompt injection e poisoning di vettori/RAG).

Vedremo poi le difese: regole anche nel prompt, controlli in codice nei tool (proprietà, limiti sugli importi, allowlist) e dove smettono di bastare.

Uscirete con un modello mentale dei rischi OWASP che contano per gli agenti, tre failure mode concreti visti rompersi, e un setup riproducibile per fare red-teaming sul vostro agente usando la libreria python open-source `redgrade`.

### Scaletta
1. **La mappa OWASP e dove entra l'attacco (6 min).** Giro rapido sulla OWASP Top 10 for LLM Applications: prompt injection, fughe di dati, agency eccessiva, retrieval avvelenato, uso insicuro dei tool. Perché gli stack ad agenti ne toccano diversi insieme: l'agente non legge solo l'utente, ma anche pagine web, email, documenti, chunk RAG e risultati dei tool, e ognuna di queste fonti può contenere istruzioni.
2. **Tre attacchi sullo stesso agente (10 min).** Demo su un piccolo agente di assistenza clienti scritto sia con `langgraph` che con `deepagents`.
3. **Difese e i loro limiti (5 min).** Regole anche nel prompt; controlli in codice nei tool (proprietà, limiti sugli importi, allowlist di destinatari e URL). Gli stessi attacchi ripetuti: il modello viene ancora ingannato, ma l'azione è bloccata. Dove smettono di bastare: nessun tool distingue un IBAN avvelenato da uno vero.
4. **Un setup riproducibile con `redgrade` (4 min).** Modelli attacker e judge, l'agente da attaccare, una scansione, poi replay, promote e un gate deterministico in CI.
5. **Domande (5 min).**

### Note per il comitato
Per gli esempi userò `redgrade` (https://github.com/19Alma98/redgrade), un progetto open source che ho portato avanti negli ultimi mesi.
