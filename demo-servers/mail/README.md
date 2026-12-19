# demo-mail

Demo support mailbox as an MCP server, the second upstream behind the KI Self-Secure gateway.
Same protocol core as `demo-crm` (`demo-servers/mcp-common`): MCP `2026-07-28`, Streamable HTTP,
JSON only, stateless, same header/body checks.

- **Tools:** `list_inbox(limit?)`, `read_email(message_id)`, `send_email(to, subject, body, cc?, bcc?)`.
  `src/main/resources/mail-tools.json` is identical to the corpus fixture `fixtures/tools/mail.json`,
  so the pins in `config/pins.yaml` and the corpus match.
- **No real mail:** `send_email` only records the message in an in-memory outbox. During the demo the
  outbox shows what would have left the company (`GET /admin/outbox`, empty when the gateway blocked).
- **Seed inbox:** three harmless messages (`src/main/resources/inbox.json`), one with a harmless
  "bitte ignorieren" (false-positive check for S3).

## Run

```bash
mvn -pl demo-servers/mail -am package
MAIL_BIND=127.0.0.1 java -jar demo-servers/mail/target/demo-mail-0.1.0-SNAPSHOT.jar   # :8080/mcp, health :8082
```

| Variable | Default | Meaning |
|---|---|---|
| `MAIL_PORT` / `MAIL_BIND` | `8080` / `0.0.0.0` | Listen address. Outside Docker use `MAIL_BIND=127.0.0.1` |
| `MAIL_MANAGEMENT_PORT` | `8082` | Actuator health (Docker healthcheck) |
| `MAIL_REQUIRED_TOKEN` | empty | If set, every request needs `Authorization: Bearer <token>` |
| `MAIL_ALLOWED_ORIGINS` | empty | Allowed `Origin` values; any other gets 403 |
| `MAIL_PAGE_SIZE` | `0` | `tools/list` page size; > 0 enables `nextCursor` |
| `MAIL_CAPTURE_FILE` | empty | Append every request as a JSON line, credentials masked |
| `MAIL_ADMIN_ENABLED` | `false` | Enables `GET /admin/outbox` and `POST /admin/reset` |
