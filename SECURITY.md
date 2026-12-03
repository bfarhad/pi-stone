# Security Policy

## Status
Pi-Stone is pre-release code (version 0.x). Try it on lab and test hosts first. The known limits are listed in [docs/03-security-model.md](docs/03-security-model.md).

## Supported versions
Only the latest release gets fixes. There are no backports.

## Reporting a vulnerability
Do not open a public issue for a security problem. Use a private report: the **Security** tab of this repository, then **Report a vulnerability** (GitHub private vulnerability reporting). Say what you found, which version (`pi-stone --version`), and how to reproduce it. Never put real keys, tokens or host data in a report.

The control plane signs jobs for every enrolled host, so a flaw there reaches the whole fleet. These count as security problems and get priority:
- running code on a host without a valid signature, or replaying or widening a signed job or AI run
- bypassing enrollment, approval or the risk acknowledgement for a change
- reading a secret back: the job signing key, enrollment tokens, API tokens, the LLM provider key (write-only by design) or a per-run relay key
- breaking the hash-chained audit log (`pi-stonectl audit verify`) or leaving a privileged action out of it
- sending the LLM provider key to a server other than the one it was entered for
- an AI run doing something its settings do not allow

## What we do with a report
We confirm the report, fix it on a private branch, and credit the reporter in the release notes unless asked not to. We do not promise a fixed time, because this is a small community project.
