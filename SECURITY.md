# Security policy

KI Self-Secure is a security tool, so we take reports about it seriously and would rather hear about a
weakness from you than read about it elsewhere.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a vulnerability.**

Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/amjadalsayedali/ki-self-secure/security/advisories/new)
(repository tab *Security* → *Report a vulnerability*). Only the maintainers can see the report.

Helpful to include:

- the affected component (gateway stage, CLI, Compose setup, demo server) and the commit or version,
- what an attacker can achieve, and under which configuration,
- steps or a request sequence to reproduce it. An attack case in the corpus format
  ([`attack-suite/`](attack-suite)) is the most useful form, but not required.

## What to expect

This is a small project maintained in spare time, so these are targets, not guarantees:

| Step | Target |
|---|---|
| Acknowledge your report | within 3 working days |
| First assessment (valid, severity, affected versions) | within 10 working days |
| Fix or mitigation for a confirmed high or critical issue | within 30 days, sooner where possible |

We keep you updated in the advisory, agree on a disclosure date with you, and credit you in the
advisory and release notes unless you prefer to stay anonymous. There is no bug bounty.

## Scope

In scope: everything that runs in or ships with the gateway.

- A tool call that reaches an upstream although the policy, pinning or request checks should have
  blocked it (a **bypass of S1, S2 or the transport and protocol checks**).
- Secrets, IBANs or injected instructions that pass **S3 response inspection** in a way the
  documentation says they should not.
- Ways to edit, drop or reorder **audit log** entries without `audit verify` noticing.
- Agent tokens leaking to upstreams or logs, authentication bypass, crashes or resource exhaustion
  triggered by a request.
- Insecure defaults in `deploy/compose/`, the example configuration in `config/` (rules, pins,
  upstreams) and the published container images. People copy these, so they must be safe as shipped.

Out of scope:

- The **demo servers** (`demo-servers/`) and the **naive-agent** are deliberately vulnerable test
  fixtures: the prompt-injection notes in the CRM data, the rug-pull switch and the unauthenticated
  `/admin/*` endpoints are features. Report them only if they affect the gateway.
- Known limits that are documented: pattern-based injection detection can be paraphrased around
  (the policy rules are the hard boundary, see [threat model](docs/bedrohungsmodell.md)), the human
  approval workflow is not built yet, and a database failure *after* a tool call leaves the result row
  missing (`audit verify` reports the gap).
- Findings that need an already compromised host, Docker daemon or configuration directory.
- Automated scanner output without a demonstrated impact.

## Supported versions

The project is in early development (0.x). Only the latest commit on `main` and the latest
published release receive security fixes.

## Testing guidelines

Test against your own local installation (`./deploy/quickstart.sh`). Please do not run attacks,
load tests or scanners against the public live demo or anyone else's deployment.
