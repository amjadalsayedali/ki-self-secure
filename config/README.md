# Configuration

Mounted read-only into the gateway at `/app/config` (see `deploy/compose/docker-compose.yml`).
The gateway reads them at start (`KSS_CONFIG_DIR`, default `config`) and refuses to start if any file
is invalid, including unknown keys. Formats: `docs/architektur.md` §5.3 and `docs/adr/ADR-003-regelformat.md`.
The SHA-256 over all files is the first audit entry after each start (`CONFIG_LOADED`).

Rule details beyond ADR-003: an argument entry needs one of `matches`, `equals`, `in` or `any: true`;
a rule without `args` matches any arguments if it is a `deny` rule, and only calls without arguments
if it is an `allow`/`approve` rule. Upstream credentials: `auth: { secretEnv: NAME }` reads the
environment variable `NAME`; the agent token is never forwarded.

| File | Content |
|---|---|
| `upstreams.yaml` | MCP servers behind the gateway |
| `agents.yaml` | Agent IDs and SHA-256 of their bearer tokens (never the token itself) |
| `policies/<agent>.yaml` | Rules per agent |
| `pins.yaml` | Tool fingerprints, generated with `pin snapshot` |
| `inspection/injection-patterns.yaml` | Injection patterns that S3 redacts in responses (ADR-003) |
