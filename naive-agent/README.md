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

The client speaks MCP `2026-07-28` (`server/discover` first, `_meta` on every request,
`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` headers).
