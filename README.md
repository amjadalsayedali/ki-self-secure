# KI Self-Secure

Security gateway ("MCP firewall") between AI agents and MCP servers. It inspects every
MCP 2026-07-28 message, enforces policy as code (default deny), pins tool definitions
against rug pulls and writes a hash-chained audit log.

> Status: firewall core plus S3 (T-10). The gateway proxies `tools/list` and `tools/call` (MCP 2026-07-28),
> enforces S1 rules (default deny, strict arguments, URL allowlist, secrets and IBANs in requests, also
> Base64-encoded), S2 tool pinning, S3 redaction of secrets and IBANs in responses, and writes a
> hash-chained audit log. All 32 demo-scope cases of the attack corpus pass in CI.
> Not built yet: injection marking in responses, approval workflow, rate limits.

## Modules

| Module | Purpose |
|---|---|
| `gateway` | Spring Boot 4 service (Java 21, virtual threads), the firewall itself |
| `demo-servers/crm`, `demo-servers/mail` | Small demo MCP servers used as upstreams |
| `naive-agent` | Deliberately naive test agent for deterministic attack demos |
| `attack-suite` | Attack corpus (`src/test/resources/corpus`) and its tests |

## Quick start

Requirements: Java 21, Docker.

```bash
mvn verify                                   # unit + Testcontainers integration tests
cd deploy/compose && cp .env.example .env    # then set the passwords, chmod 600 .env
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

Health: `curl http://127.0.0.1:8082/actuator/health`

## Operator commands

The gateway jar doubles as a CLI (same configuration and database settings as the service):

```bash
java -jar gateway.jar pin snapshot crm   # print pins for review; refuses suspicious tools (exit 2)
java -jar gateway.jar audit verify       # recompute the hash chain, report gaps and edited rows
java -jar gateway.jar audit export       # JSON Lines plus a final head line to store elsewhere
```

The attack corpus runs against the real gateway in `gateway/src/test/java/.../corpus/AttackCorpusIT.java`;
its report lands in `gateway/target/attack-corpus-report.md`.

## Repository layout

```
pom.xml                 Maven parent (Spring Boot 4.2, Java 21)
gateway/                Firewall service
demo-servers/           Demo MCP upstreams
naive-agent/            Test agent
attack-suite/           Attack corpus and runner
config/                 Example configuration, mounted read-only into the gateway
deploy/compose/         docker-compose.yml (+ .dev.yml, .tunnel.yml), Postgres role setup
docs/                   Architecture, threat model, ADRs (German, team documentation)
.github/workflows/      CI: build + tests, corpus check, compose smoke test, Trivy
```

## Security notes

- The gateway connects to PostgreSQL as `kss_app`, which may only `SELECT` and `INSERT`
  on `audit_entry`; Flyway migrations run as `kss_owner` (ADR-004).
- In the base Compose file no ports are published; Postgres, demo servers and the actuator
  stay on the internal network (ADR-006).
- Secrets live in `deploy/compose/.env` only and are never committed.
