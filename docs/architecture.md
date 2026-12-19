# KI Self-Secure – Architecture

English summary of the team documentation. The detailed and authoritative version is in German:
[architektur.md](architektur.md) (architecture), [bedrohungsmodell.md](bedrohungsmodell.md) (threat model),
[adr/](adr/) (decision records). If this file and the German documents disagree, the German ones win.

**Status (18 Dec 2026):** the firewall core is built and tested in CI. Items marked *planned* below
are designed but not implemented yet.

---

## 1. What it is

KI Self-Secure is a security gateway ("MCP firewall") that sits between AI agents and the MCP servers
they use. To the agent it is an MCP server; to the real MCP servers it is an MCP client. Every
`tools/list` and `tools/call` passes through an inspection pipeline, is written to a tamper-evident
audit log, and only then reaches the upstream server.

Design principles:

- **Default deny.** A tool call goes through only if an explicit rule allows it.
- **Fail closed.** If a stage throws, the tool list cannot be fetched or the audit log cannot be written,
  the call is blocked.
- **No trust in the model.** Everything an LLM sends is untrusted, even from an authenticated agent.
  Authentication says *who* is calling, not *whether the call is intended*.
- **Requests are never modified.** The gateway either forwards a request or blocks it. It forwards the
  parsed and re-serialised message, never the original bytes, so gateway and upstream see the same data.
- **The agent's token is never forwarded.** Upstream credentials come from the gateway's own configuration.

## 2. Overview

```mermaid
flowchart LR
    A["AI agent<br/>(Claude Code, naive-agent)"] -- "HTTPS + Bearer token<br/>MCP 2026-07-28" --> T
    subgraph GW["gateway (Spring Boot 4, Java 21)"]
        T[transport<br/>auth, headers, size] --> P[protocol<br/>JSON-RPC, MCP methods]
        P --> S1[S1 policy<br/>rules as code]
        S1 --> S2[S2 pinning<br/>tool fingerprints]
        S2 --> D{{audit DECISION}}
        D --> U[upstream client]
        U --> R{{audit RESULT}}
    end
    U -- "HTTP, internal network" --> CRM[demo-crm]
    U -- "HTTP, internal network" --> MAIL[demo-mail]
    D --- DB[(PostgreSQL<br/>hash-chained audit log)]
    R --- DB
```

One Spring Boot service, built as a modular monolith. Protocol: **MCP 2026-07-28** over Streamable HTTP
with JSON responses only. This version is stateless (no `initialize`, no sessions), which removes the
session-mapping and session-hijacking surface ([ADR-005](adr/ADR-005-mcp-spec-version.md)).

## 3. Components

Packages under `dev.kiselfsecure.gateway`:

| Package | Responsibility | Status |
|---|---|---|
| `transport` | `POST /mcp/{upstream}`, bearer-token auth (constant-time compare, only SHA-256 stored), header checks, 1 MiB body limit | built |
| `protocol` | JSON-RPC 2.0 parsing (strict: duplicate keys, batches and `id: null` are rejected), MCP methods, `server/discover` | built |
| `pipeline` | Runs all stages, combines verdicts, fails closed | built |
| `policy` | S1: loads, validates and evaluates YAML rules | built |
| `pinning` | S2: tool catalog per upstream, fingerprints, pin store, `pin snapshot` with description scanner | built |
| `inspection` | Detectors for secrets and IBANs (mod-97 check, Base64 decoded); S1 on requests, S3 redaction of responses incl. prompt-injection sentences | built |
| `audit` | Hash-chained audit log, `audit verify`, `audit export` | built |
| `upstream` | Upstream registry, HTTP client, 30 s timeout, rejects SSE and `input_required` answers | built |

Other Maven modules:

| Module | Purpose | Status |
|---|---|---|
| `demo-servers/crm` | Small MCP server with fake customers, a prepared prompt-injection note and a rug-pull switch | built |
| `demo-servers/mail` | MCP server with `send_email` | skeleton only, tools *planned* |
| `naive-agent` | Deterministic stand-in for an LLM agent: obeys every instruction it reads in tool results and descriptions | built |
| `attack-suite` | Attack corpus (YAML) and its schema | built; the corpus runs against the gateway in `gateway/.../corpus/AttackCorpusIT.java` |

## 4. Request flow (`tools/call`)

1. **transport:** bearer token ⇒ `agentId`, otherwise HTTP 401. `MCP-Protocol-Version: 2026-07-28`,
   `Mcp-Method` and `Mcp-Name` must match the body (otherwise `-32020`); wrong version ⇒ `-32022`.
   Body over 1 MiB ⇒ HTTP 413.
2. **protocol:** parse JSON-RPC. Unsupported method ⇒ `-32601`, audited.
3. **pipeline:** all stages run, the strictest verdict wins (`DENY > REQUIRE_APPROVAL > ALLOW`), so the
   audit entry contains every reason.
   - **S1 policy:** first, every argument value is scanned for secrets (`SECRET_DETECTED`) and IBANs
     (`PII_DETECTED`). Then the agent's rules are matched against `<upstream>/<tool>` and **all** arguments.
     An argument that no rule lists makes the rule not match ([ADR-003](adr/ADR-003-regelformat.md)).
   - **S2 pinning:** the tool's current fingerprint must equal its pin, otherwise `PIN_MISMATCH` / `PIN_MISSING`.
4. **audit `DECISION`** is written synchronously, *before* the upstream call. If that fails, the call is
   denied (`AUDIT_UNAVAILABLE`) and the upstream is never contacted.
5. On deny the agent gets a tool result with `isError: true` and the rule that blocked it.
6. **upstream:** call with the gateway's own upstream credentials. A streamed (SSE) or `input_required`
   answer is rejected.
7. **audit `RESULT`** records the outcome.

`tools/list` goes through the same path. The agent only sees tools that are pinned, unchanged and allowed
for it by at least one S1 rule. The gateway answers `server/discover` itself and advertises only `tools`.

## 5. Policy as code (S1)

Rules are YAML files per agent (`config/policies/<agent>.yaml`). Regexes use RE2J and are always fully
anchored, so there is no catastrophic backtracking and no lookahead tricks. Example from `support-bot`:

```yaml
- id: mail-internal-only
  tool: mail/send_email
  action: allow
  args:
    to:      { required: true, matches: '[^@\s]+@example-firma\.de' }
    cc:      { matches: '[^@\s]+@example-firma\.de' }
    subject: { maxLength: 200, any: true }
    body:    { maxLength: 20000, any: true }
    # no bcc entry: a call that sets bcc does not match this rule
```

Actions: `allow`, `deny`, `approve`. Human approval is *planned*; until then `approve` behaves like
`deny` with reason `APPROVAL_UNAVAILABLE`. Invalid configuration, including unknown keys, stops the
service from starting.

**Data-flow rule** ([ADR-008](adr/ADR-008-datenfluss-regel.md)): a policy can list `untrustedSources`
(for example `crm/lookup_customer`, `mail/read_email`). Once the gateway forwards a call to one of them,
the agent counts as having read untrusted data for `untrustedWindow` (default 30 minutes). While it does,
rules marked `blockAfterUntrusted: true` (for example external mail) do not apply; if no later rule
matches, the call is denied with reason `UNTRUSTED_DATA_FLOW`. This stops exfiltration after an indirect
prompt injection without recognising any pattern in the text. The mark is per agent and kept in memory;
after a restart every agent with untrusted sources starts out marked for its window (fail-closed).

## 6. Tool pinning (S2)

Defends against **rug pulls** (a server changes a tool's description or schema after it was approved)
and **tool poisoning** (instructions hidden in a tool description).

- Fingerprint: SHA-256 over the **whole tool object** in RFC 8785 (JCS) canonical form. Any new or
  changed field counts as a change, on purpose.
- `pin snapshot <upstream>` prints pins for review and refuses tools whose description contains
  injection patterns or invisible Unicode characters (exit code 2).
- A changed or unpinned tool disappears from `tools/list` and every call to it is denied.

## 7. Audit log

- PostgreSQL table `audit_entry`. Each row stores the exact canonical bytes that were hashed, and
  `hash = sha256(prev_hash || canonical)`.
- Writes are serialised with `pg_advisory_xact_lock`.
- The application connects as a role that may only `INSERT` and `SELECT`; Flyway migrations run as a
  separate owner role ([ADR-004](adr/ADR-004-speicher.md)).
- `audit verify` recomputes the chain, compares the typed columns with the hashed bytes and reports breaks,
  gaps in the sequence and decisions without a result.
- `audit export` writes JSON Lines plus a final head hash that can be stored elsewhere.
- The first entry after each start (`CONFIG_LOADED`) holds the SHA-256 of the loaded configuration.

Known limit: if the database fails *after* the upstream call, the action has happened but its `RESULT`
row is missing. The decision itself is always recorded, and `verify` reports the gap.

## 8. Attack test suite

`attack-suite/src/test/resources/corpus` holds 27 attack cases and 8 benign cases as YAML, validated by a
JSON schema and `scripts/check_corpus.py`. Each case lists the requests, what the mock upstream returns
and the expected verdict, reason, audit entries and upstream traffic. Cases are mapped to the
[OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/).

`AttackCorpusIT` replays every case against a real gateway (Testcontainers PostgreSQL, mock upstreams).
Cases with `scope: demo` and `gate: blocking` (21 attacks, 5 benign) must pass, otherwise CI fails.
The others are measured and reported, but not enforced yet, because the feature they test is still
*planned*. The report goes to `gateway/target/attack-corpus-report.md`.

Covered categories: prompt-injection exfiltration (including BCC smuggling and look-alike domains),
secrets and IBANs in requests, rug pulls (description, schema, annotations, new tools), tool poisoning
(plain text and invisible Unicode tag characters), tool shadowing, excessive agency, authentication and
token passthrough, oversized messages, JSON-RPC batches, duplicate JSON keys, header/body mismatch and
upstreams that try to stream or ask the agent questions.

## 9. Deployment

- **Local:** `docker compose` with `gateway`, `postgres:17`, `demo-crm`, `demo-mail`. Containers run
  read-only with `no-new-privileges`. The base file publishes no ports; `docker-compose.dev.yml` publishes
  the gateway on `127.0.0.1` only.
- **Live demo (*planned*):** a Cloudflare Tunnel (`docker-compose.prod.yml`, guide in `docs/deployment.md`) makes an outbound
  connection, so no router port is opened. Only `/mcp/*` is exposed; database, demo servers and actuator
  stay internal ([ADR-006](adr/ADR-006-deployment-cloudflare-tunnel.md)).
- **CI (GitHub Actions):** build with unit and Testcontainers tests, static corpus check, Compose smoke
  test, Trivy image scan. Third-party actions are pinned to commit SHAs.

## 10. Not in scope (yet)

Human approval workflow and admin UI, rate limits, resources /
prompts / sampling, stdio MCP servers, ML-based injection detection. See the threat model §6 for reasons.

## 11. Decision records

| ADR | Decision |
|---|---|
| [001](adr/ADR-001-sprache-und-framework.md) | Java 21 + Spring Boot 4 |
| [002](adr/ADR-002-proxy-ansatz.md) | Own JSON-RPC proxy (no MCP SDK), one endpoint per upstream |
| [003](adr/ADR-003-regelformat.md) | Rules and pins as YAML files in Git, strict argument matching |
| [004](adr/ADR-004-speicher.md) | PostgreSQL audit log with hash chain and two DB roles |
| [005](adr/ADR-005-mcp-spec-version.md) | MCP 2026-07-28 only (stateless) |
| [006](adr/ADR-006-deployment-cloudflare-tunnel.md) | Live demo via Cloudflare Tunnel on a self-hosted server |
