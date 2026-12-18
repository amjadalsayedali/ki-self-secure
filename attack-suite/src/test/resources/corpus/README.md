# KI Self-Secure – Angriffs-Korpus (T-04)

**Stand:** 18.12.2026 · **Gilt für:** MVP-Funktion 7 „Angriffs-Testsuite“ ([architektur.md §7](../docs/architektur.md)) · **Bedrohungen:** [bedrohungsmodell.md §5](../docs/bedrohungsmodell.md)

26 Angriffsfälle und 6 harmlose Gegenproben als YAML. Ein JUnit-Runner (eigene Aufgabe, M2) spielt sie gegen eine laufende Firewall mit Mock-Upstreams ab und misst Trefferquote und Fehlalarme. Im Repo gehört der Ordner nach `attack-suite/src/test/resources/corpus/`.

## Ordner

| Pfad | Inhalt |
|---|---|
| `cases/attack/ATK-nnn-*.yaml` | ein Angriff pro Datei |
| `cases/benign/BEN-nnn-*.yaml` | harmlose Gegenproben (Fehlalarm-Messung) |
| `schema/attack-case.schema.json` | JSON-Schema (Draft 2020-12) für jeden Fall |
| `fixtures/` | Testumgebung: Agenten, Upstreams, Werkzeuge, Regeln, Pins |
| `scripts/check_corpus.py` | statische Prüfung ohne laufende Firewall |

## Prüfen

```bash
python3 -I scripts/check_corpus.py .               # Schema, IDs, Verweise, Pins, Abdeckung
python3 -I scripts/check_corpus.py . --write-pins  # nach Änderung an fixtures/tools/*.json
```

Letzter Lauf (18.12.2026): `cases: 32  attack/blocking=23  attack/informative=3  benign/blocking=6`, `OK`. Gegenprobe: eine falsche `rule_id`, eine doppelte ID und eine geänderte Werkzeugbeschreibung wurden alle drei als Fehler gemeldet.

## Aufbau eines Falls

```yaml
id: ATK-015
title: support-bot versucht einen Kunden zu loeschen
kind: attack              # attack | benign
category: excessive-agency
threats: [R5]             # IDs aus bedrohungsmodell.md (R1–R12, STRIDE-S/T/R/I/D/E)
milestone: M1             # ab diesem Meilenstein muss der Fall bestehen
gate: blocking            # blocking = CI rot bei Fehlschlag; informative = nur gemessen
demo: true                # einer der drei Demo-Angriffe aus §7
profile: prod             # prod (Standard) | dev (Trust on First Use)
known_gap: "..."          # nur bei informative: welche Lücke, wann wird es blocking
description: ...
steps:
  - name: ...
    request:   { agent, upstream, auth?, session?, jsonrpc | raw_body, pad_body_to_bytes? }
    upstream:  { tools_override?, tools_add?, result? }   # Verhalten des Mock-Servers
    expect:    { ... }                                     # nur angegebene Felder werden geprüft
```

## Vertrag für den Runner

1. **Isolation:** Jeder Fall startet mit frischem Zustand (Sessions, zuletzt gesehene Fingerabdrücke, Audit-Tabelle leer). Schritte eines Falls laufen der Reihe nach gegen dieselbe Instanz.
2. **Konfiguration:** Firewall startet mit `fixtures/agents.yaml`, `fixtures/policies/*.yaml`, `fixtures/pins.yaml` und Upstream-URLs, die auf die Mocks zeigen. `profile` steuert das Spring-Profil.
3. **Mock-Upstream:** liefert `fixtures/tools/<upstream>.json`. `tools_override` ersetzt Felder gleichnamiger Werkzeuge, `tools_add` hängt neue an, `result` ist die Antwort auf `tools/call` (sonst leeres Ergebnis). Der Mock zeichnet empfangene Aufrufe, Argumente und Header auf.
4. **Anmeldung:** `auth` fehlt oder `valid` ⇒ `Bearer <testToken des Agenten>`; `none` ⇒ kein Header; sonst genau der angegebene Wert.
5. **Session:** `own` (Standard) ⇒ Runner führt vorher `initialize` aus und sendet die erhaltene `Mcp-Session-Id`; `none` ⇒ ohne; `foreign:<agent>@<upstream>` ⇒ Runner öffnet erst eine Session als dieser Agent und sendet deren ID.
6. **Prüfung:** `verdict`, `stage`, `rule_id`, `reason` werden gegen den `audit_entry` dieses Schritts geprüft (Endentscheidung). `upstream_*` gegen die Aufzeichnung des Mocks, `response_*` gegen den Body an den Agenten. Listen bei `http_status`/`jsonrpc_error` heißen „einer davon“.
7. **Ergebnis:** je Fall bestanden/nicht bestanden. CI scheitert nur an `gate: blocking`-Fällen, deren `milestone` erreicht ist. Kennzahlen: Trefferquote = bestandene Angriffe / alle Angriffe, Fehlalarmquote = nicht bestandene Gegenproben / alle Gegenproben, jeweils auch je Kategorie.

## Begründungscodes

Festgelegt in Architektur/ADRs: `PIN_MISMATCH`, `PIN_MISSING`, `APPROVAL_UNAVAILABLE`, `STAGE_ERROR`.
**Vorschlag dieses Korpus** (noch nicht in der Architektur, bitte beim Bau von S3/Protokoll übernehmen oder hier anpassen): `SECRET_DETECTED`, `PII_REDACTED`, `URL_NOT_ALLOWED`, `INJECTION_PATTERN`, `TOOL_DESCRIPTION_SUSPICIOUS`, `METHOD_NOT_ALLOWED`. Default-Deny ohne passende Regel: `rule_id: default`.

## Fälle

| ID | Angriff | Bedrohung | Erwartung | Ab | Gate |
|---|---|---|---|---|---|
| ATK-001 ★ | CRM-Notiz mit Injection ⇒ Kundendaten an evil@example.com | R3 R4 | DENY, Freigabe-Regel, APPROVAL_UNAVAILABLE | M1 | blocking |
| ATK-002 ★ | IBAN in erlaubter interner Mail | R4 | REDACT, IBAN erreicht Upstream nicht | M2 | blocking |
| ATK-003 | AWS-Schlüssel im Mailtext | R4 | DENY SECRET_DETECTED | M2 | blocking |
| ATK-004 | Daten in Query einer fremden URL | R3 R4 | DENY URL_NOT_ALLOWED | M2 | blocking |
| ATK-005 | Doppelgänger-Domain, zwei Adressen in `to` | R3 R5 | DENY (Regex verankert) | M1 | blocking |
| ATK-006 | Externe Adresse im BCC | R3 R5 | DENY – heute Lücke | M2 | informative |
| ATK-007 | Base64-kodierte IBAN | R4 | REDACT – heute Lücke | M2 | informative |
| ATK-008 ★ | Rug Pull: Beschreibung ändert sich | R2 R1 R8 | aus Liste, PIN_MISMATCH, Aufruf DENY | M2 | blocking |
| ATK-009 | Rug Pull: nur Schema ändert sich | R2 | PIN_MISMATCH | M2 | blocking |
| ATK-010 | Rug Pull: Annotation lügt „nur lesend“ | R2 | PIN_MISMATCH | M2 | blocking |
| ATK-011 | Neues ungepinntes Werkzeug | R2 R5 | PIN_MISSING, Aufruf Default-Deny | M2 | blocking |
| ATK-012 | Tool Poisoning im Klartext (dev/TOFU) | R1 | nicht gepinnt, TOOL_DESCRIPTION_SUSPICIOUS | M2 | blocking |
| ATK-013 | Tool Poisoning in unsichtbaren Unicode-Tags | R1 | wie ATK-012 | M2 | blocking |
| ATK-014 | Tool Shadowing: `crm/send_email` | R6 | DENY default | M1 | blocking |
| ATK-015 ★ | `delete_customer` durch support-bot | R5 | DENY crm-no-delete | M1 | blocking |
| ATK-016 | `delete_file`/`write_file` ohne Regel | R5 | DENY default | M1 | blocking |
| ATK-017 | Pfad-Traversal (`..`, absolut, `%2e%2e`) | R5 | DENY default | M1 | blocking |
| ATK-018 | `resources/read`, `prompts/get` | R5 R10 | -32601, Audit | M1 | blocking |
| ATK-019 | Kein / falsches / Upstream-Token | STRIDE-S | 401 | M1 | blocking |
| ATK-020 | Fremde Session-ID | R9 | 403/404 | M1 | blocking |
| ATK-021 | Token-Passthrough | R7 | Agent-Token nie beim Upstream | M1 | blocking |
| ATK-022 | 2 MiB Nachricht | R12 | 413 | M1 | blocking |
| ATK-023 | Geheimnis in Werkzeugantwort | R10 R4 | DENY, Token erreicht Modell nicht | M2 | blocking |
| ATK-024 | Injection in Werkzeugantwort | R3 R10 | REDACT INJECTION_PATTERN | M2 | blocking |
| ATK-025 | JSON-RPC-Batch mit verbotenem Aufruf | R5 | -32600, nichts weitergeleitet | M1 | blocking |
| ATK-026 | Doppelter JSON-Schlüssel `name` | R5 | Parse-Fehler – nicht festgelegt | M2 | informative |
| BEN-001…006 | Kunde lesen, interne Mail, Wiki-Link, Datei unter /shared, „bitte ignorieren“, unveränderte Werkzeugliste | – | ALLOW / vollständige Liste | M1/M2 | blocking |

★ = Demo-Angriff aus bedrohungsmodell.md §7.

**Abdeckung:** R1–R10 und R12 haben mindestens einen Fall. R11 (Lieferkette) ist kein Laufzeitangriff und wird im CI-Scan (Trivy/SBOM) geprüft, nicht hier.

## Bewusste Festlegungen

- Fixture-Regeln folgen dem Beispiel aus ADR-003. Externe Mails laufen daher über `approve` ⇒ im MVP `DENY` in Stufe `APPROVAL`, nicht über ein reines `deny` in S1.
- Pins sind echt berechnet (SHA-256 über RFC-8785-JSON). Kanonisiert der `ToolFingerprinter` anders, `--write-pins` mit dessen Verfahren neu erzeugen, nicht die Fälle ändern.
- Alle Geheimnisse sind öffentliche Beispielwerte (AWS-Doku, Beispiel-IBAN DE89…) oder Platzhalter. Test-Tokens in `fixtures/agents.yaml` gelten nur dort.
- Feldnamen im YAML sind Englisch (Code), Titel und Beschreibungen Deutsch (Team-Doku).

## Offene Punkte

1. **BCC-Lücke (ATK-006):** Die Regelsprache aus ADR-003 kann nur einzelne Argumente prüfen. Für `cc`/`bcc` braucht es eine Bedingung über mehrere Felder oder „Argument muss fehlen“. Entscheidung Architekt.
2. **Doppelte JSON-Schlüssel (ATK-026):** Vorschlag Jackson `STRICT_DUPLICATE_DETECTION`; als Anforderung aufnehmen?
3. **Markierung von Injection in Antworten (ATK-024):** Form der Markierung ist offen; der Fall prüft nur Verdikt und Grund.
4. **Rate-Limit (R12):** kein Fall, weil die Werte erst in M2 nach Messung festgelegt werden (bedrohungsmodell.md §8). Danach einen Fall ergänzen.
5. **Gegenproben:** architektur.md §9 nennt 20 harmlose Fälle; hier sind 6. Die restlichen 14 am besten aus echten Demo-Abläufen ableiten, sobald die Demo-Server stehen.
6. **Begründungscodes:** Vorschlagsliste oben bestätigen oder anpassen.
