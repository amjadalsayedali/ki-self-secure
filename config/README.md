# Configuration

Mounted read-only into the gateway at `/app/config` (see `deploy/compose/docker-compose.yml`).
The gateway does not read these files yet; loading and validation follow in T-05 (upstreams, agents),
T-06 (policies) and T-08 (pins). Formats: `docs/architektur.md` §5.3 and `docs/adr/ADR-003-regelformat.md`.

| File | Content |
|---|---|
| `upstreams.yaml` | MCP servers behind the gateway |
| `agents.yaml` | Agent IDs and SHA-256 of their bearer tokens (never the token itself) |
| `policies/<agent>.yaml` | Rules per agent |
| `pins.yaml` | Tool fingerprints, generated with `pin snapshot` |
