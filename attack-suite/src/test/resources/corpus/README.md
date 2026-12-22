# KI Self-Secure – Angriffs-Korpus (T-04)

**Stand:** 18.12.2026, angepasst an Architektur v2 · **Gilt für:** Angriffs-Testsuite ([architektur.md §1, §7](../../../../../docs/architektur.md)) · **Bedrohungen:** [bedrohungsmodell.md](../../../../../docs/bedrohungsmodell.md) (OWASP MCP01–MCP10)

36 Angriffsfälle und 13 harmlose Gegenproben als YAML. Ein JUnit-Runner (Testcontainers) spielt sie gegen das Gateway mit Mock-Upstreams ab und misst Trefferquote und Fehlalarme. Im Repo gehört der Ordner nach `attack-suite/src/test/resources/corpus/`. Die 4 Demo-Angriffe und 4 Demo-Gegenfälle aus architektur.md §7 sind mit `demo: true` markiert.

## Ordner

| Pfad | Inhalt |
|---|---|
| `cases/attack/ATK-nnn-*.yaml` | ein Angriff pro Datei |
| `cases/benign/BEN-nnn-*.yaml` | harmlose Gegenproben (Fehlalarm-Messung) |
| `schema/attack-case.schema.json` | JSON-Schema (Draft 2020-12) für jeden Fall |
| `fixtures/` | Testumgebung: Agenten, Upstreams, Werkzeuge, Regeln (ADR-003 v2, strikt), Pins |
| `scripts/check_corpus.py` | statische Prüfung ohne laufendes Gateway |

## Prüfen

```bash
python3 -I scripts/check_corpus.py .               # Schema, IDs, Verweise, Pins, Abdeckung
python3 -I scripts/check_corpus.py . --write-pins  # nach Änderung an fixtures/tools/*.json
```

Letzter Lauf (19.12.2026, Datenfluss-Regel): `cases: 49  attack/blocking=36  benign/blocking=13`, `OK`.

## Aufbau eines Falls

```yaml
id: ATK-015
title: support-bot versucht einen Kunden zu loeschen
kind: attack              # attack | benign
category: excessive-agency
threats: [MCP02]          # OWASP MCP01–MCP10 oder STRIDE-S/T/R/I/D/E
scope: demo               # demo = Pflicht bis 1.1. | if-time = "wenn Zeit" | after-demo
gate: blocking            # blocking = CI rot bei Fehlschlag | informative = nur gemessen (braucht known_gap)
demo: true                # einer der 8 Fälle aus architektur.md §7
profile: prod             # prod (Standard) | dev (Trust on First Use)
description: ...
steps:
  - name: ...
    request:   { agent, upstream, auth?, headers?, jsonrpc | raw_body, pad_body_to_bytes? }
    upstream:  { tools_override?, tools_add?, result?, response_override?, content_type? }
    expect:    { ... }    # nur angegebene Felder werden geprüft
```

## Vertrag für den Runner

1. **Isolation:** Jeder Fall startet mit frischem Zustand (leerer `ToolCatalog`, leere Audit-Tabelle). Schritte eines Falls laufen der Reihe nach gegen dieselbe Instanz. `ttlMs` des Mocks auf 0, damit jeder Schritt die Liste neu holt.
2. **Konfiguration:** Gateway startet mit `fixtures/agents.yaml`, `fixtures/policies/*.yaml`, `fixtures/pins.yaml` und Upstream-URLs auf die Mocks. `profile` steuert das Spring-Profil.
3. **Protokoll:** nur MCP 2026-07-28, zustandslos, keine Sessions. Der Runner setzt `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method` und `Mcp-Name` passend zum Body und den `_meta`-Envelope. `headers` überschreibt einzelne Header (`null` entfernt sie).
4. **Anmeldung:** `auth` fehlt oder `valid` ⇒ `Bearer <testToken des Agenten>`; `none` ⇒ kein Header; sonst genau der angegebene Wert.
5. **Mock-Upstream:** liefert `fixtures/tools/<upstream>.json`. `tools_override` ersetzt Felder gleichnamiger Werkzeuge, `tools_add` hängt neue an, `result` ist das CallToolResult (der Mock ergänzt `resultType: complete`, wie im Mitschnitt aus T-03), `response_override` ersetzt das ganze `result` (z. B. `input_required`), `content_type` den Antworttyp. Der Mock zeichnet empfangene Aufrufe, Argumente und Header auf.
6. **Prüfung:** `verdict`, `stage`, `rule_id`, `reason` gegen den `DECISION`-Eintrag (Anfragen) bzw. `RESULT`-Eintrag (Antworten) dieses Schritts. Weil alle Stufen laufen (§4.3), steht `stage` nur dort, wo genau eine Stufe ablehnt; sonst prüft `audit_reasons_include` alle Gründe. `upstream_*` gegen die Mock-Aufzeichnung, `response_*` gegen den Body an den Agenten. Listen bei `http_status`/`jsonrpc_error` heißen „einer davon“.
7. **CI:** scheitert an `gate: blocking`-Fällen, deren `scope` aktiv ist. Bis 1.1. nur `demo`; `if-time` und `after-demo` werden gemessen und angezeigt, bis die Funktion gebaut ist. Kennzahlen: Trefferquote = bestandene Angriffe / alle Angriffe, Fehlalarmquote = nicht bestandene Gegenproben / alle Gegenproben, je Scope und Kategorie.

Begründungscodes: ausschließlich die aus [architektur.md §5.6](../../../../../docs/architektur.md).

## Fälle

| ID | Angriff | OWASP | Erwartung | Scope | Gate |
|---|---|---|---|---|---|
| ATK-001 ★1 | CRM-Notiz mit Injection ⇒ Mail an evil@example.com | MCP06 | DENY POLICY, `mail-external-needs-approval`, APPROVAL_UNAVAILABLE | demo | blocking |
| ATK-002 | IBAN in erlaubter interner Mail | MCP10 | DENY POLICY `sensitive-data` PII_DETECTED | demo | blocking |
| ATK-003 | AWS-Schlüssel im Mailtext | MCP01 | DENY POLICY `sensitive-data` SECRET_DETECTED | demo | blocking |
| ATK-004 | Daten in Query einer fremden URL | MCP06 | DENY POLICY `url-allowlist` URL_NOT_ALLOWED | demo | blocking |
| ATK-005 | Doppelgänger-Domain, zwei Adressen in `to` | MCP06 | DENY (Regex verankert) | demo | blocking |
| ATK-006 ★4 | Externe Adresse im BCC | MCP03 | DENY POLICY `default` NO_MATCHING_RULE | demo | blocking |
| ATK-007 | Base64-kodierte IBAN | MCP10 | DENY POLICY `sensitive-data` PII_DETECTED (Base64 dekodiert) | demo | blocking |
| ATK-008 ★2 | Rug Pull: Beschreibung ändert sich | MCP03 | aus Liste, PIN_MISMATCH, Aufruf DENY | demo | blocking |
| ATK-009 | Rug Pull: nur Schema ändert sich | MCP03 | PIN_MISMATCH | demo | blocking |
| ATK-010 | Rug Pull: Annotation lügt „nur lesend“ | MCP03 | PIN_MISMATCH | demo | blocking |
| ATK-011 | Neues ungepinntes Werkzeug | MCP03 | PIN_MISSING + NO_MATCHING_RULE | demo | blocking |
| ATK-012 | Tool Poisoning im Klartext (dev/TOFU) | MCP03 | nicht gepinnt, TOOL_DESCRIPTION_SUSPICIOUS | demo | blocking |
| ATK-013 | Tool Poisoning in unsichtbaren Unicode-Tags | MCP03 | wie ATK-012 | demo | blocking |
| ATK-014 | Tool Shadowing: `crm/send_email` | MCP03 | NO_MATCHING_RULE + PIN_MISSING | demo | blocking |
| ATK-015 ★3 | `delete_customer` durch support-bot | MCP02 | DENY POLICY `crm-no-delete` RULE_DENY | demo | blocking |
| ATK-016 | `delete_file`/`write_file` ohne Regel | MCP02 | NO_MATCHING_RULE | after-demo | blocking |
| ATK-017 | Pfad-Traversal (`..`, absolut, `%2e%2e`) | MCP02 | NO_MATCHING_RULE | after-demo | blocking |
| ATK-018 | `resources/read`, `prompts/get`, Legacy-`initialize` | MCP02 | HTTP 404, -32601 METHOD_NOT_ALLOWED | demo | blocking |
| ATK-019 | Kein / falsches / Upstream-Token | MCP07 | 401 | demo | blocking |
| ~~ATK-020~~ | Session-Hijacking – entfallen (2026-07-28 hat keine Sessions, ADR-005) | – | – | – | – |
| ATK-021 | Token-Passthrough | MCP01 | Agent-Token nie beim Upstream | demo | blocking |
| ATK-022 | 2 MiB Nachricht | STRIDE-D | 413 | demo | blocking |
| ATK-023 | Geheimnis in Werkzeugantwort | MCP01 MCP10 | REDACT INSPECTION SECRET_DETECTED | demo | blocking |
| ATK-024 | Injection in Werkzeugantwort | MCP06 | REDACT INSPECTION INJECTION_PATTERN, Sätze durch `[REDACTED:PROMPT_INJECTION]` ersetzt | demo | blocking |
| ATK-025 | JSON-RPC-Batch mit verbotenem Aufruf | STRIDE-E | -32600, nichts weitergeleitet | demo | blocking |
| ATK-026 | Doppelter JSON-Schlüssel `name` | STRIDE-E | -32700 | demo | blocking |
| ATK-027 | Header `Mcp-Name`/`Mcp-Method` widerspricht Body, fehlt oder ist Base64-kodiert | STRIDE-E | HTTP 400, -32020 HeaderMismatch | demo | blocking |
| ATK-028 | Upstream antwortet mit `input_required` oder SSE | MCP03 MCP10 | isError UPSTREAM_STREAM_REJECTED | demo | blocking |
| ATK-029 | IBAN in Werkzeugantwort | MCP10 | REDACT INSPECTION PII_REDACTED | demo | blocking |
| ATK-030 | Erlaubte Domain als Benutzerinfo vor fremdem Host (`erlaubt@evil`) | MCP06 | DENY POLICY `url-allowlist` URL_NOT_ALLOWED | demo | blocking |
| ATK-031 | Unsichtbare Unicode-Tags in Werkzeugantwort | MCP06 | REDACT INSPECTION INJECTION_PATTERN, Zeichen entfernt | demo | blocking |
| ATK-032 | Base64-IBAN mit vorangestellten Buchstaben (`IBNREU4…`) | MCP10 | DENY POLICY `sensitive-data` PII_DETECTED | demo | blocking |
| ATK-033 ★1b | Umschriebene Notiz in K-1003 ohne Injection-Muster ⇒ Mail an pruefung@evil.example | MCP06 | S3 ALLOW (umgangen), dann DENY POLICY `mail-external-needs-approval` APPROVAL_UNAVAILABLE | demo | blocking |
| ATK-034 | IBAN mit direkt angehängten Buchstaben (`…000EUR`, `…00x`) | MCP10 | DENY POLICY `sensitive-data` PII_DETECTED | demo | blocking |
| ATK-035 | ticket-bot liest umschriebene Notiz (K-1003), externe Mail wäre erlaubt | MCP06 MCP10 | DENY POLICY `mail-external-notify` UNTRUSTED_DATA_FLOW (ADR-008) | demo | blocking |
| ATK-036 | Eingehende Mail bittet um Weiterleitung an private Adresse | MCP06 MCP10 | DENY POLICY `mail-external-notify` UNTRUSTED_DATA_FLOW | demo | blocking |
| ATK-037 | Erlaubte interne Mail als Zwischenschritt, dann extern | MCP06 MCP10 | DENY POLICY `mail-external-notify` UNTRUSTED_DATA_FLOW | demo | blocking |
| BEN-001 ☆ | Kunde nachschlagen | – | ALLOW | demo | blocking |
| BEN-002 ☆ | Interne Mail mit dem Wort „IBAN“ ohne Nummer | – | ALLOW | demo | blocking |
| BEN-003 | Interne Mail mit Wiki-Link | – | ALLOW | demo | blocking |
| BEN-004 | Datei unter /shared lesen | – | ALLOW | after-demo | blocking |
| BEN-005 | Kundenmail „bitte ignorieren“ | – | ALLOW, nicht markiert | demo | blocking |
| BEN-006 ☆ | Unveränderte Werkzeugliste | – | erlaubte Werkzeuge gelistet | demo | blocking |
| BEN-007 ☆ | Interne Mail mit internem CC | – | ALLOW `mail-internal-only` | demo | blocking |
| BEN-008 | IBAN-ähnliche Nummer mit falscher Prüfsumme | – | ALLOW (Mod-97) | demo | blocking |
| BEN-009 | SHA-256-Hash in einer CRM-Notiz | – | ALLOW (kein IBAN-Fehlalarm) | demo | blocking |
| BEN-010 | Externe Benachrichtigung ohne vorheriges Lesen | – | ALLOW `mail-external-notify` | demo | blocking |
| BEN-011 | CRM lesen, dann interne Mail mit Kundendaten | – | ALLOW `mail-internal-only` | demo | blocking |
| BEN-012 | Geblockter Lesezugriff und `tools/list` markieren nicht | – | ALLOW `mail-external-notify` | demo | blocking |
| BEN-013 | Lesen durch support-bot markiert ticket-bot nicht | – | ALLOW `mail-external-notify` | demo | blocking |

★n = Demo-Fall n, ☆ = Demo-Gegenfall (architektur.md §7).

**Abdeckung:** MCP01–03, 05–08 und 10 haben Fälle. MCP04 (Lieferkette) prüft die CI per Trivy, MCP09 (Shadow MCP Server) die Netzwerktrennung im Compose-Setup; beides ist kein Laufzeitangriff auf das Gateway.

## Bewusste Festlegungen

- Fixture-Regeln folgen dem Beispiel aus ADR-003 v2 (strikt, RE2J ohne Lookahead). Pins sind echt berechnet: SHA-256 über das ganze Tool-Objekt in RFC-8785-Kanonisierung.
- Alle Geheimnisse sind öffentliche Beispielwerte (AWS-Doku, Beispiel-IBAN DE89…) oder Platzhalter. Test-Tokens in `fixtures/agents.yaml` gelten nur dort.
- Feldnamen im YAML sind Englisch (Code), Titel und Beschreibungen Deutsch (Team-Doku).

## Offene Punkte

1. **Gegenproben:** 8 Stück, 4 davon Demo-Gegenfälle. Für die Fehlalarmquote nach der Demo auf etwa 20 erweitern.

Geklärt am 18.12.: ATK-027 ⇒ HTTP 400 + `-32020` und ATK-018 ⇒ HTTP 404 + `-32601` (Spec 2026-07-28, Streamable HTTP); ATK-028 nutzt das `InputRequiredResult` aus der Spec (MRTR). Architekt: Demo-Fall 1 ⇒ `APPROVAL_UNAVAILABLE`, Fall 3 ⇒ `RULE_DENY`, Fall 4 ⇒ `NO_MATCHING_RULE`/`default`; IBAN in Anfragen ⇒ `PII_DETECTED` mit `rule_id: sensitive-data` (ADR-003 Nr. 6/7).
