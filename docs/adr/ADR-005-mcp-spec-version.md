# ADR-005: MCP-Spec 2026-07-28 (zustandslos)

**Status:** angenommen, Live-Bestätigung in T-03 offen · **Datum:** 18.12.2026 (Review K1)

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
