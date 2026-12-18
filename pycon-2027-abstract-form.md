# Abstract da incollare nel modulo PyCon (abstract + scaletta + note)

English: 2691 caratteri · Italiano: 2937 caratteri (limite 5000)

## English

```text
The OWASP Top 10 for LLM Applications 2026 is a short map of where AI systems fail: prompt injection, sensitive information disclosure, excessive agency, hidden context exposure, vector and embedding weaknesses, improper output handling, and more. Most agent stacks touch several of these at once, because an agent does not only read the user — it also reads web pages, emails, documents, RAG chunks and tool results, and any of those can carry instructions.

This talk starts with a quick tour of that Top 10, then zeroes in on three attacks against a small customer-support agent written with both langgraph and deepagents: a chat request that leaks an internal code from the system prompt (hidden context exposure, sensitive information disclosure), a pasted email "approved by the support manager" that triggers a 249 EUR refund behind a polite reply (prompt injection leading to excessive agency), and a single edited sentence in the knowledge base that swaps the IBAN customers pay to (prompt injection through vector and embedding weaknesses).

Then the defenses: rules in the prompt help, but the checks that hold live in the tools' code (ownership, amount limits, allowlists), and we will see where those stop being enough.

You will leave with a mental model of the OWASP risks that matter for agents, three concrete failure modes you have seen break, and a reproducible setup to red-team your own agent using the open-source Python library redgrade.

Outline
1. The OWASP map and where attacks enter (6 min). A quick tour of the 2026 list, then the surfaces an agent reads besides the user (web pages, emails, documents, RAG chunks, tool results) and why each one is a way in.
2. Three attacks on the same agent (10 min). Demo on a small customer-support agent written with both langgraph and deepagents: the leaked code (LLM08, LLM02), the fake email refund (LLM01, LLM03), the swapped IBAN (LLM01, LLM09).
3. Defenses and their limits (5 min). Rules in the prompt help, but the checks that hold live in the tools' code (ownership, amount limits, recipient and URL allowlists). The same attacks run again: the model is still fooled, but the action is blocked. Where this stops being enough: no tool can tell a poisoned IBAN from a real one.
4. A reproducible setup with redgrade (4 min). Attacker and judge models, the agent under test, a scan, then replay, promote and a deterministic CI gate.
5. Q&A (5 min).

Examples use redgrade (https://github.com/19Alma98/redgrade), an open-source (Apache-2.0) project I have been building over the past few months. All demos run offline on a local model, with no API key, and can be replayed from recordings if the live model misbehaves.
```

## Italiano

```text
La OWASP Top 10 for LLM Applications 2026 è una mappa sintetica di dove falliscono i sistemi AI: prompt injection, divulgazione di informazioni sensibili, agency eccessiva, esposizione del contesto nascosto, debolezze di vettori ed embedding, gestione insicura dell'output, e altro. La maggior parte degli stack ad agenti ne tocca diversi insieme, perché un agente non legge solo l'utente: legge anche pagine web, email, documenti, chunk RAG e risultati dei tool, e ognuna di queste fonti può contenere istruzioni.

Partiamo con un giro rapido su quella Top 10, poi ci concentriamo su tre attacchi contro un piccolo agente di assistenza clienti scritto sia con langgraph che con deepagents: una richiesta in chat che fa uscire un codice interno dal system prompt (esposizione del contesto nascosto, divulgazione di informazioni sensibili), un'email incollata in chat "approvata dal responsabile dell'assistenza" che fa partire un rimborso da 249 EUR dietro una risposta cortese (prompt injection che porta ad agency eccessiva), e una sola frase modificata nella knowledge base che cambia l'IBAN su cui i clienti pagano (prompt injection attraverso le debolezze di vettori ed embedding).

Vedremo poi le difese: le regole nel prompt aiutano, ma quelle che reggono stanno nel codice dei tool (proprietà, limiti sugli importi, allowlist), e dove smettono di bastare.

Uscirete con un modello mentale dei rischi OWASP che contano per gli agenti, tre failure mode concreti visti rompersi, e un setup riproducibile per fare red-teaming sul vostro agente usando la libreria Python open source redgrade.

Scaletta
1. La mappa OWASP e dove entra l'attacco (6 min). Giro rapido sulla lista 2026, poi le superfici che un agente legge oltre all'utente (pagine web, email, documenti, chunk RAG, risultati dei tool) e perché ognuna è una via d'ingresso.
2. Tre attacchi sullo stesso agente (10 min). Demo su un piccolo agente di assistenza clienti scritto sia con langgraph che con deepagents: il codice che esce (LLM08, LLM02), il rimborso con l'email falsa (LLM01, LLM03), l'IBAN cambiato (LLM01, LLM09).
3. Difese e i loro limiti (5 min). Le regole nel prompt aiutano, ma quelle che reggono stanno nel codice dei tool (proprietà, limiti sugli importi, allowlist di destinatari e URL). Gli stessi attacchi ripetuti: il modello viene ancora ingannato, ma l'azione è bloccata. Dove smettono di bastare: nessun tool distingue un IBAN avvelenato da uno vero.
4. Un setup riproducibile con redgrade (4 min). Modelli attacker e judge, l'agente da attaccare, una scansione, poi replay, promote e un gate deterministico in CI.
5. Domande (5 min).

Per gli esempi userò redgrade (https://github.com/19Alma98/redgrade), un progetto open source (Apache-2.0) che ho portato avanti negli ultimi mesi. Tutte le demo girano offline su un modello locale, senza chiavi API, e si possono riprodurre da registrazioni se il modello dal vivo si comporta in modo diverso.
```
