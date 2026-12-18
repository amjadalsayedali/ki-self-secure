# ADR-005: MCP-Spec 2026-07-28 (zustandslos)

**Status:** angenommen, live bestätigt in T-03 (18.12.2026; `tools/call` noch offen, s. u.) · **Datum:** 18.12.2026 (Review K1)

## Kontext
v1 baute auf 2025-11-25. Seit Juli 2026 ist [MCP 2026-07-28](https://blog.modelcontextprotocol.io/posts/2026-07-28/) final: `initialize`/`initialized` und `Mcp-Session-Id` entfallen, jede Anfrage trägt Version, Client-Identität und Capabilities in `_meta`, Streamable-HTTP-Anfragen brauchen die Header `Mcp-Method` und `Mcp-Name`, Änderungsbenachrichtigungen laufen über `subscriptions/listen`, Server-zu-Client-Anfragen über `resultType: "input_required"` (MRTR). Optional gibt es `server/discover`.

## Befund (Spike am 18.12., statisch)
Untersucht: Claude Code **2.1.352** (aktuelle npm-Version, Linux-x64-Binary), Textstellen im Programm:
- Der Client schickt zuerst eine **`server/discover`-Probe**. Antwortet der Server mit `method not found` oder gar nicht, merkt er ihn sich als „legacy peer“ und fällt auf den `initialize`-Handshake zurück.
- Er kennt den `_meta`-Envelope der Revision 2026-07-28 (`io.modelcontextprotocol/protocolVersion`, `…/clientCapabilities`) und `input_required`.
⇒ Claude Code spricht **beide** Versionen und bevorzugt 2026-07-28, wenn der Server `server/discover` beantwortet.

**Einschränkung:** Das ist Textanalyse, kein Mitschnitt. T-03 bestätigt live (Claude Code gegen `demo-crm`, Header und Bodies aufzeichnen) und legt den Mitschnitt als Test-Fixture ab.

Weitere Fakten:
- Das MCP Java SDK wird auf der Spec-Seite nicht als 2026-07-28-fähig genannt (Tier 1: TypeScript, Python, Go, C#). Ein Oracle-Artikel (Aug. 2026) baut dafür einen eigenen Adapter.
- Anthropic rollt 2026-07-28 in den Claude-Produkten aus ([Claude-Blog](https://claude.com/blog/bringing-mcp-2026-07-28-to-claude)).

## Live-Befund (T-03, 18.12.2026)
Claude Code **2.1.352** gegen `demo-crm` (`claude mcp list`, Mitschnitt mit `CRM_CAPTURE_FILE`). Fixture: `demo-servers/crm/src/test/resources/captures/claude-code-2.1.352-discover-list.jsonl`, wird in jedem Build von `ClaudeCodeCaptureReplayTest` erneut abgespielt.

| Was | Beobachtet |
|---|---|
| Ablauf | 1. `server/discover` (id `"server-discover-probe-1"`), 2. `tools/list` (id `0`, **Integer 0**). Kein `initialize`, kein GET-Stream, kein DELETE ⇒ **2026-07-28 bestätigt**. |
| Header | `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method`, `Accept: application/json, text/event-stream`, `Content-Type: application/json`, `Accept-Encoding: identity`, `User-Agent: claude-code/2.1.352 (<entrypoint>)`, `Authorization` wie konfiguriert. **Kein `Origin`.** |
| `_meta` | `io.modelcontextprotocol/protocolVersion: "2026-07-28"`; `…/clientInfo` = `{name: "claude-code", title, version, description, websiteUrl}`; `…/clientCapabilities` = `{roots: {listChanged: true}, elicitation: {form: {}, url: {}}}` |

Folgen für T-05:
- Antwortfeld von `server/discover` heißt laut Spec **`supportedVersions`** (nicht `protocolVersions`, architektur.md §4.4). Jedes Ergebnis braucht `resultType`; `server/discover` und `tools/list` zusätzlich `ttlMs` und `cacheScope`.
- Header-Fehler: HTTP 400 mit **`-32020` HeaderMismatch**; falsche Version: HTTP 400 mit `-32022` und `data.supported`.
- Request-ID `0` ist gültig und muss unverändert zurückkommen.
- Claude Code meldet `elicitation` ⇒ ein Upstream könnte `input_required` schicken; das Gateway verwirft das (W9).

**Offen:** `tools/call` (Header `Mcp-Name`) ist noch nicht live mitgeschnitten, weil Claude Code im Cloud-Container nicht angemeldet ist und ohne Modell keinen Werkzeugaufruf macht. Nachholen mit `demo-servers/crm/scripts/capture-claude-code.sh` auf einem Rechner mit angemeldetem Claude Code; Ergebnis als zweite Fixture ablegen.

## Entscheidung
- Gateway spricht **nur 2026-07-28**, in beide Richtungen, Streamable HTTP mit JSON-Antworten.
- Gateway beantwortet `server/discover` selbst (nur `tools`), damit Claude Code die neue Version wählt. `initialize` ⇒ `-32601`.
- Demo-Server bauen wir selbst (Spring MVC), weil das Java SDK die Version nicht kann.
- Fällt der Live-Check in T-03 negativ aus (Claude Code bleibt bei 2025-11-25), entscheidet der Architekt am 19.12. neu; Mehraufwand dann ca. 1 Tag (Session-Mapping).

## Folgen
- + Aktuelle Spec; Die Frage „Warum nicht die aktuelle?“ entfällt.
- + Kein Session-Mapping, keine Session-Hijacking-Fläche (ATK-020 entfällt bzw. wird zu „`Mcp-Session-Id` wird ignoriert“).
- − Wenig Java-Beispiele; wir lesen die Spec selbst. `_meta` und Header müssen exakt stimmen.
- − Clients nur mit 2025-11-25 werden nicht bedient (bewusst).
