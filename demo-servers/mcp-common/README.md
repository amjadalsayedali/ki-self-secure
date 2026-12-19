# demo-mcp-common

Shared core of the demo MCP servers (`demo-crm`, `demo-mail`): the `/mcp` endpoint, MCP `2026-07-28`
protocol checks (headers vs. body, `_meta`, version, batches, duplicate keys, size, Origin, upstream
token), `tools/list` pagination, and the request capture. A server only provides a `ToolProvider`
bean and maps its environment variables onto `mcp-server.*` (see `McpServerProperties`).

The test jar ships `McpTestClient`, a raw HTTP client with full control over headers and body,
used by the server modules' tests. Because of the test jar, build the servers with
`mvn -pl demo-servers/<name> -am package` (or `verify`); `mvn test` alone does not produce it.
