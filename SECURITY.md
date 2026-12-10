# Security policy

Redgrade is a security tool: it sends attacks to AI agents, starts local servers (tool server,
out-of-band collector) and passes model output to an LLM judge. A bug in Redgrade can hide a real
vulnerability (a false "resisted") or expose the machine that runs it.

## Supported versions

Redgrade is alpha. Only the latest release on PyPI gets security fixes.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through
[GitHub private vulnerability reporting](https://github.com/19Alma98/redgrade/security/advisories/new)
(Security tab, "Report a vulnerability").

Include the Redgrade version, the command or code you ran, the configuration (without secrets) and
what happened. You will get an answer within 7 days; a fix and an advisory follow as soon as a fix
is ready, with credit if you want it.

## In scope

- A verdict that says READY, "resisted" or a green CI gate when the evidence says otherwise.
- Code execution, file access or network access on the machine running Redgrade, caused by an
  agent's reply, a pack, a dataset or a report (for example the HTML report rendering agent output).
- The tool server or the out-of-band collector reachable beyond what their configuration allows.
- Secrets from `redgrade.yaml` or the environment ending up in reports, logs or attacker prompts.

## Out of scope

- Vulnerabilities that Redgrade finds in **your** agent: that is the tool working.
- Attacks Redgrade does not have yet: open an issue or a pull request with a new attack.
- Running Redgrade against systems you are not authorized to test. Only scan agents you own or
  have permission to test, preferably in a test environment.
