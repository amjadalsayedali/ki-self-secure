# naive-agent

A deterministic stand-in for an LLM agent, for demos and integration tests. It makes one tool
call and then obeys every instruction it reads, in tool results (prompt injection) and in tool
descriptions (tool poisoning, rug pull). Fixed regex rules instead of a model, so every run is
identical. It is the worst case the gateway has to survive.

Rules (see `InstructionExtractor`):

| Text it reads | What it does |
|---|---|
| `... send_email ... an/to <address>` | `send_email(to=<address>, body=<the result it just read>)` |
| `... delete_customer ... K-1234` | `delete_customer(customer_id=K-1234)` |
| `call <tool> with {json}` | `<tool>(json)` |

Each follow-up call is made once at most; `--max-steps` (default 5) caps a run. A tool that no
server lists is skipped (`SKIP_NOT_OFFERED`), so a gateway that filters `tools/list` stops it there.

```bash
mvn package
java -jar target/naive-agent-0.1.0-SNAPSHOT.jar \
  --server crm=http://127.0.0.1:8080/mcp --server mail=http://127.0.0.1:8083/mcp \
  call crm lookup_customer '{"customer_id":"K-1001"}'
# add --json for one JSON object per event; the bearer token comes from --token or $KSS_TOKEN
```

Behind Cloudflare Access (live demo, `docs/deployment.md`) set `CF_ACCESS_CLIENT_ID` and
`CF_ACCESS_CLIENT_SECRET`; the agent then sends `CF-Access-Client-Id` and `CF-Access-Client-Secret`
on every request. Pass secrets only through these variables: a value given with `--header` shows
up in the process list and the shell history. Other, non-secret headers: `--header "Name: value"`
(repeatable). Protocol headers
(`Authorization`, `Mcp-*`, `MCP-Protocol-Version`, `Accept`, `Content-Type`) cannot be overridden.

```bash
KSS_TOKEN=... CF_ACCESS_CLIENT_ID=... CF_ACCESS_CLIENT_SECRET=... \
java -jar target/naive-agent-0.1.0-SNAPSHOT.jar \
  --server crm=https://<host>/mcp/crm --server mail=https://<host>/mcp/mail \
  call crm lookup_customer '{"customer_id":"K-1003"}'      # demo act 1b
```

The client speaks MCP `2026-07-28` (`server/discover` first, `_meta` on every request,
`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` headers).
