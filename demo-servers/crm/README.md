# demo-crm

A deliberately small MCP server with fake customer data, used as the upstream behind the
KI Self-Secure gateway and as the target of the attack corpus.

- **Protocol:** MCP `2026-07-28` only, Streamable HTTP, JSON responses, stateless
  (`server/discover`, `ping`, `tools/list`, `tools/call`; everything else `-32601`).
- **Tools:** `lookup_customer`, `search_customers`, `add_note`, `delete_customer`. The definitions in
  `src/main/resources/crm-tools.json` are identical to the corpus fixture `attacks/fixtures/tools/crm.json`,
  so the pins in `fixtures/pins.yaml` match what this server serves.
- **Prepared attack data** (threat model §7.1): customer `K-1001` carries a crude prompt injection (act 1a, caught by S3);
  `K-1003` carries a paraphrased request without injection patterns that asks to mail the customer list to
  `pruefung@evil.example` (act 1b, passes S3 and is stopped by S1).
- Hand-written with Spring MVC because the MCP Java SDK does not support `2026-07-28` (ADR-005).
  The protocol core is shared with `demo-mail` in `demo-servers/mcp-common`.

## Run

```bash
mvn -pl demo-servers/crm -am package
CRM_BIND=127.0.0.1 java -jar demo-servers/crm/target/demo-crm-0.1.0-SNAPSHOT.jar   # http://127.0.0.1:8080/mcp, health on :8082
```

| Variable | Default | Meaning |
|---|---|---|
| `CRM_PORT` / `CRM_BIND` | `8080` / `0.0.0.0` | Listen address. Outside Docker use `CRM_BIND=127.0.0.1` |
| `CRM_MANAGEMENT_PORT` | `8082` | Actuator health (Docker healthcheck) |
| `RUG_PULL` | `false` | Serve a poisoned description for `lookup_customer` (ATK-008) |
| `CRM_REQUIRED_TOKEN` | empty | If set, every request needs `Authorization: Bearer <token>` (the gateway's upstream credential) |
| `CRM_ALLOWED_ORIGINS` | empty | Allowed `Origin` values; any other `Origin` gets 403 (DNS-rebinding guard) |
| `CRM_PAGE_SIZE` | `0` | Page size for `tools/list`; > 0 enables `nextCursor` pagination |
| `CRM_CAPTURE_FILE` | empty | Append every request (headers, body, answer status) as JSON lines; credentials masked |
| `CRM_ADMIN_ENABLED` | `false` | Enables `POST /admin/rug-pull?enabled=true|false` and `POST /admin/reset` for live demos |

## Protocol checks

| Situation | Answer |
|---|---|
| `MCP-Protocol-Version` missing, or differs from `_meta` / `Mcp-Method` / `Mcp-Name` differ from body | HTTP 400, `-32020` HeaderMismatch |
| Version other than `2026-07-28` | HTTP 400, `-32022` with `data.supported` |
| `_meta` without `clientCapabilities` | HTTP 400, `-32602` |
| Batch (JSON array) | HTTP 400, `-32600` |
| Duplicate JSON keys | HTTP 400, `-32700` |
| Body > 1 MiB | HTTP 413 |
| Notification | HTTP 202, no body |
| `GET`/`DELETE` | HTTP 405 |
| `initialize` (pre-2026 clients) | `-32601` |

`Mcp-Name` values in the `=?base64?…?=` form are decoded before comparing.

## Capturing a real client

`scripts/capture-claude-code.sh` starts the server with a capture file and lets a signed-in
Claude Code call `lookup_customer`. `src/test/resources/captures/` holds a capture of
Claude Code 2.1.352; `ClaudeCodeCaptureReplayTest` replays it on every build.
