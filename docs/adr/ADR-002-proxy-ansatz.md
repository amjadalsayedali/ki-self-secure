# ADR-002: Eigener JSON-RPC-Proxy, ein Endpunkt pro Upstream

**Status:** angenommen · **Datum:** 18.12.2026 · **Geändert:** 18.12.2026 (Review K1, W7)

## Kontext
Die Firewall muss jede MCP-Nachricht lesen, prüfen und weiterleiten. MCP ändert sich schnell: Seit Juli 2026 ist [2026-07-28](https://blog.modelcontextprotocol.io/posts/2026-07-28/) final (zustandslos, ohne `initialize` und `Mcp-Session-Id`). SDKs binden an eine Spec-Version; das MCP Java SDK unterstützt 2026-07-28 noch nicht (ADR-005).

## Entscheidung
1. **Der Gateway-Kern liest JSON-RPC selbst** (Jackson 3), kein MCP-SDK.
2. **Ein Endpunkt pro Upstream:** `/mcp/{upstream}`. Der Agent registriert jeden Upstream einzeln. Kein Zusammenführen.
3. **Nur MCP 2026-07-28** über Streamable HTTP mit JSON-Antworten (ADR-005). `server/discover` beantwortet die Firewall selbst (`ping` gibt es in 2026-07-28 nicht mehr).
4. Die Firewall leitet die **geparste und neu serialisierte** Nachricht weiter, nie Original-Bytes. Doppelte Schlüssel und Batches werden abgelehnt.
5. Unbekannte Methoden ⇒ `-32601` (Default-Deny).

## Alternativen
- *SDK-Server + SDK-Client hintereinander:* weniger Code, aber kein 2026-07-28 in Java und jede SDK-Änderung bricht uns.
- *Aggregation aller Upstreams an einem Endpunkt:* bequemer, aber Namenskollisionen und Umbenennung. Später möglich.
- *Beide Spec-Versionen:* doppelter Aufwand im Sprint; Claude Code spricht 2026-07-28 (ADR-005).

## Folgen
- + Zustandslos ist für einen Proxy einfacher: kein Session-Mapping, keine Session-Hijacking-Fläche.
- + Volle Kontrolle, gut testbar mit aufgezeichneten Nachrichten.
- − Clients, die nur 2025-11-25 sprechen, werden nicht unterstützt.
- − Werkzeug-Isolation über getrennte Endpunkte schützt **nicht** gegen Tool Shadowing über Beschreibungen; dafür strikte Argument-Regeln (ADR-003).
