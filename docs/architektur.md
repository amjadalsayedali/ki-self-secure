# KI Self-Secure – Architektur (v2)

**Stand:** 18.12.2026 · **Autor:** Architekt-Agent (T-01) · **Liest:** Entwickler, DevOps, QA
**Verwandt:** [bedrohungsmodell.md](bedrohungsmodell.md) · [REVIEW-T01.md](REVIEW-T01.md) · ADRs: [008 Datenfluss](adr/ADR-008-datenfluss-regel.md) · [001 Sprache](adr/ADR-001-sprache-und-framework.md) · [002 Proxy](adr/ADR-002-proxy-ansatz.md) · [003 Regeln](adr/ADR-003-regelformat.md) · [004 Speicher](adr/ADR-004-speicher.md) · [005 Spec-Version](adr/ADR-005-mcp-spec-version.md) · [006 Deployment](adr/ADR-006-deployment-cloudflare-tunnel.md) · [Deployment-Anleitung](deployment.md)

> Team-Doku auf Deutsch; Code, Bezeichner, Commits und README auf Englisch.

**Änderungen gegenüber v1 (Review K1–K6, W3–W11):** MCP **2026-07-28** statt 2025-11-25 (zustandslos, keine Sessions); Demo-Umfang auf drei Stufen + Audit-Kette reduziert, Zeitplan mit Datum; Audit `DECISION` vor dem Upstream-Aufruf; Hash über gespeicherte kanonische Bytes; strikte Argument-Regeln; Anfragen werden nie verändert (kein `REDACT` auf Anfragen); Pin über das ganze Tool-Objekt mit eigenem Listen-Cache; Actuator nur intern; Deployment über Cloudflare Tunnel.

---

## 1. Demo-Umfang (Pflicht für den 1.1.)

Maßstab: Was fachlich trägt **und** bis 30.12. stabil läuft. Nur das wird im README behauptet.

| Pflicht | Warum es trägt |
|---|---|
| Durchleiten MCP 2026-07-28 (`tools/list`, `tools/call`), Agent-Token | Aktuelle Spec, nicht die Vorgängerversion (häufigste Rückfrage) |
| **S1 Regeln** (Default-Deny, strikte Argumente) | Policy as Code; Demo-Fälle 1, 3, 4 |
| **S2 Werkzeug-Pinning** | Rug Pull, Demo-Fall 2; selten in vergleichbaren Projekten |
| **Audit-Log mit Hash-Kette**, `verify` + Export | Zeigt Datenbank-Stärke; Fail-Closed nachweisbar |
| 4 Angriffe + 4 harmlose Fälle als Integrationstests in der CI | Messbare Schutzwirkung, CI-Badge |
| Docker Compose, GitHub Actions mit Tests + Trivy, Deployment über Cloudflare Tunnel | DevOps-Nachweis |

| Wenn Zeit bleibt (28.12., sonst Januar) | Bewusst nach der Demo |
|---|---|
| S3: Secrets, IBAN und Injection-Sätze in **Antworten** schwärzen; URL-Allowlist und Base64-Dekodierung in S1 (**gebaut, T-10**) | Freigabe/Admin-UI (S4), PII-Erkennung, `demo-files`, SSE, SBOM, ArchUnit, Grafana/OTel, Helm/Terraform, Rate-Limit |

## 2. Überblick

Ein Spring-Boot-Dienst (`gateway`) als modularer Monolith. Für den Agenten ist er ein MCP-Server, für die echten MCP-Server ein MCP-Client, jeweils **MCP 2026-07-28 über Streamable HTTP, nur JSON-Antworten**.

```
 Agent ──HTTPS──► Cloudflare Edge ══Tunnel══► cloudflared ──► gateway:8080 /mcp/{upstream}
 (Claude Code /                                              │
  naiver Agent)        transport ─► protocol ─► pipeline: [S1 policy]→[S2 pinning]→(S3 inspection)
                                                   │ audit DECISION (synchron, vor Upstream)
                                                   ▼
                                               upstream ──HTTP──► demo-crm, demo-mail   (nur internes Docker-Netz)
                                                   │ Antwort ─► (S3) ─► audit RESULT ─► Agent
                                               PostgreSQL (internes Netz)      Actuator :8082 (internes Netz)
```

Grundsätze: **Default-Deny**, **Fail-Closed**, **kein Vertrauen ins Modell**, **Agent-Token wird nie weitergereicht**, **Anfragen werden nie verändert** (nur durchlassen oder blocken).

## 3. Komponenten (Pakete unter `dev.kiselfsecure.gateway`)

| Paket | Verantwortung | Wichtige Typen | Demo |
|---|---|---|---|
| `transport` | `POST /mcp/{upstream}`, Agent-Auth (Bearer, konstante Zeit), Header-Prüfung, Body ≤ 1 MiB | `McpEndpoint`, `AgentAuthFilter` | ✔ |
| `protocol` | JSON-RPC 2.0, MCP-Methoden, `_meta`-Envelope, `server/discover` | `JsonRpcMessage`, `McpMethod`, `ProtocolSupport` | ✔ |
| `pipeline` | Stufen ausführen, Verdicts kombinieren, Fail-Closed | `InspectionPipeline`, `InspectionStage`, `Decision`, `CallContext` | ✔ |
| `policy` | YAML-Regeln laden, validieren, auswerten (S1) | `PolicyLoader`, `PolicyEngine`, `Rule` | ✔ |
| `pinning` | Tool-Listen-Cache je Upstream, Fingerabdrücke, Vergleich (S2) | `ToolCatalog`, `ToolFingerprinter`, `PinStore` | ✔ |
| `inspection` | Detektoren (S1 auf Anfragen) und Schwärzen von Antworten (S3) | `Detector`, `SecretDetector`, `IbanDetector`, `InjectionMarker`, `ResponseRedactor`, `ResponseInspectionStage` | ✔ (T-10) |
| `audit` | Hash-Kette schreiben, `verify`, `export` | `AuditLog`, `AuditEntry`, `AuditVerifier` | ✔ |
| `upstream` | Registry, HTTP-Client, Timeouts, Upstream-Zugang | `UpstreamRegistry`, `UpstreamClient` | ✔ |

Außerhalb des Gateways (eigene Maven-Module):

| Modul | Inhalt | Demo |
|---|---|---|
| `demo-servers/crm` | `lookup_customer`, `delete_customer`; Fake-Daten mit präparierter Notiz (Injection); Schalter `RUG_PULL=true` ändert Beschreibung | ✔ |
| `demo-servers/mail` | `send_email(to, subject, body, cc?, bcc?)`, schreibt nur in ein Postfach im Speicher | ✔ |
| `naive-agent` | Kleiner CLI-/Test-Client, der jede Anweisung aus Werkzeugantworten ausführt (deterministische Demo, K3) | ✔ |
| `attack-suite` | Die 8 Demo-Fälle als JUnit-Integrationstests (Testcontainers) | ✔ |

Demo-Server werden **selbst** mit Spring MVC gebaut (ein Endpunkt, wenige Werkzeuge), weil das MCP Java SDK 2026-07-28 nach aktuellem Stand nicht unterstützt (ADR-005).

## 4. Ablauf

### 4.1 `tools/call`

1. **transport:** Bearer-Token ⇒ `agentId` (sonst HTTP 401). Header `MCP-Protocol-Version: 2026-07-28` und `Mcp-Method` müssen zum Body passen (sonst `HeaderMismatchError` `-32020`); falsche Version in `_meta` ⇒ `UnsupportedProtocolVersionError` `-32022`. Ergebnisse tragen `_meta.io.modelcontextprotocol/serverInfo` der Firewall. Body ≤ 1 MiB.
2. **protocol:** JSON-RPC parsen; nicht unterstützte Methode ⇒ `-32601`, Audit.
3. **pipeline** (alle Stufen laufen, strengstes Verdict gewinnt, §4.3):
   - **S1 policy:** Regel für `agentId` + `<upstream>/<tool>` mit allen Argumenten (strikt, ADR-003) ⇒ `ALLOW | DENY | REQUIRE_APPROVAL`. Hat der Agent innerhalb von `untrustedWindow` aus einer Quelle in `untrustedSources` gelesen, gelten Regeln mit `blockAfterUntrusted` nicht (Datenfluss-Regel, [ADR-008](adr/ADR-008-datenfluss-regel.md)).
   - **S2 pinning:** Aktueller Fingerabdruck aus `ToolCatalog` (§4.2) == Pin? Sonst `DENY PIN_MISMATCH` / `PIN_MISSING`.
4. **audit `DECISION`** synchron schreiben. Fehler ⇒ `DENY AUDIT_UNAVAILABLE`, **kein** Upstream-Aufruf.
4a. Bei `ALLOW` und einer Quelle aus `untrustedSources`: Agent als „hat Fremddaten gelesen“ markieren (ADR-008), dann weiter.
5. Bei `DENY` oder `REQUIRE_APPROVAL` (bis Januar wie DENY): Tool-Ergebnis `isError: true`, Text `"Blocked by KI Self-Secure (rule: mail-internal-only)"`.
6. **upstream:** Aufruf mit Upstream-Zugang, nie mit Agent-Token. Timeout 30 s. Antwort mit `Content-Type: text/event-stream` oder `resultType: "input_required"` ⇒ verworfen, `isError` (Fail-Closed, W9).
7. **S3** Antwort schwärzen (nur Antworten, nie Anfragen): Geheimnisse ⇒ `[REDACTED:SECRET]`, IBANs ⇒ `[REDACTED:IBAN]` in jedem String des Ergebnisses (auch `structuredContent`); eine Base64-Folge, die so etwas verbirgt, wird ganz ersetzt. Steckt es in einem Objekt-Schlüssel, wird die Antwort verworfen (`DENY`). Sätze mit Injection-Mustern ⇒ `[REDACTED:PROMPT_INJECTION]` (ADR-003 „Markierung von Injection“). Jede Schwärzung steht in `_meta["dev.kiselfsecure/redactions"]`.
8. **audit `RESULT`** (Erfolg/Fehler des Upstreams, ob geschwärzt). Schlägt das fehl, wird geloggt, aber nicht mehr verhindert (ehrliche Grenze, Bedrohungsmodell §5.4).

### 4.2 `tools/list` und `ToolCatalog`

`ToolCatalog` hält je Upstream die zuletzt geholte Liste mit Fingerabdrücken.
- Aktualisierung: bei jedem `tools/list` des Agenten, wenn der Cache älter als `ttlMs` des Upstreams ist (max. 60 s), und **vor** einem `tools/call`, wenn kein Eintrag existiert. Holen fehlgeschlagen ⇒ `DENY`.
- Fingerabdruck: `sha256` über **das gesamte Tool-Objekt** in RFC-8785-Kanonisierung (W3). Neue Felder ⇒ Abweichung, gewollt.
- An den Agenten gehen nur Werkzeuge, die gepinnt, unverändert **und** für ihn per S1 grundsätzlich erlaubt sind. Pagination (`cursor`) wird vollständig abgearbeitet, bevor gefiltert wird.
- `subscriptions/listen` (Änderungsbenachrichtigungen) wird im MVP **nicht** angeboten; der Agent holt die Liste neu (`ttlMs` in unserer Antwort: 30 s).

### 4.2a Pflichtfelder in Antworten (Befund T-03, Mitschnitt Claude Code)

- **Jedes** Ergebnis, das die Firewall selbst erzeugt oder weiterreicht, trägt `resultType` (normal `"complete"`; `"input_required"` vom Upstream wird abgelehnt, §4.1 Schritt 6).
- `server/discover` und `tools/list` tragen zusätzlich `ttlMs` und `cacheScope`. Die Firewall setzt dabei **eigene** Werte (`ttlMs: 30000`), nicht die des Upstreams, weil sie nach dem Filtern eine andere Liste ausliefert.
- **JSON-RPC-IDs:** `id` kann `0`, eine negative Zahl oder ein String sein. „Keine ID“ heißt nur: Schlüssel `id` fehlt (Notification). `id: 0` ist eine normale Anfrage (Claude Code sendet sie). `id: null` ⇒ `-32600`. Prüfung per `has("id")`, nie per Wahrheitswert. Die ID wird unverändert zurückgegeben.
- Der Mitschnitt aus T-03 ist die Test-Fixture für T-05; bei Abweichung zur Spec gilt, was Claude Code nachweislich sendet und erwartet, und die Abweichung wird hier notiert.

### 4.3 Verdict-Kombination (W6)

Strengstes gewinnt: `DENY > REQUIRE_APPROVAL > ALLOW`. Alle Stufen laufen trotzdem, damit das Audit alle Gründe enthält. Auf Anfragen gibt es **kein** `REDACT` (W5). Auf Antworten: `DENY > REDACT > ALLOW`. Exception einer Stufe ⇒ `DENY STAGE_ERROR`.

**Gleichstand bei mehreren `DENY`** (festgelegt mit T-05, PR #2): Stufe und `reason` der Endentscheidung kommen von der ersten Stufe in Reihenfolge S1 → S2 → S3, deren Grund **nicht** das generische `NO_MATCHING_RULE` ist; nur wenn alle generisch sind, gilt `NO_MATCHING_RULE`. Die `rule_id` kommt immer aus S1 (bei Default-Deny `default`). Alle Einzelgründe stehen trotzdem im `DECISION`-Eintrag.

### 4.4 Weitere Methoden

| Methode | Verhalten |
|---|---|
| `server/discover` | Firewall antwortet **selbst**: Capabilities nur `tools`, `supportedVersions: ["2026-07-28"]`, dazu `resultType`, `ttlMs`, `cacheScope` |
| `ping` | in 2026-07-28 **entfernt** (Changelog, Major 5) ⇒ `-32601` wie jede unbekannte Methode |
| `initialize` (Legacy-Clients) | `-32601`; Claude Code fragt zuerst `server/discover` (ADR-005) |
| alles andere (`resources/*`, `prompts/*`, `subscriptions/*`, …) | `-32601`, Audit |

## 5. Schnittstellen

### 5.1 Extern

| Endpunkt | Wo erreichbar | Zweck |
|---|---|---|
| `POST /mcp/{upstream}` | öffentlich über Cloudflare Tunnel | MCP 2026-07-28, Header `Authorization: Bearer …`, `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` |
| `/actuator/health`, `/actuator/prometheus` | nur intern, Port 8082 (`management.server.port`) | Betrieb |
| `/live/` (Live-Ansicht und Selbsttest, ADR-010) | nur Port 8082, standardmäßig aus, ohne Anmeldung und deshalb nur an `127.0.0.1` | Nutzer am eigenen Rechner |

Agent-Konfiguration: `claude mcp add --transport http crm https://<subdomain>/mcp/crm --header "Authorization: Bearer $KSS_TOKEN"`.

### 5.2 Stufen-Vertrag (verbindlich)

```java
// Jackson 3 (Spring Boot 4): tools.jackson.databind.JsonNode
public interface InspectionStage {
    StageId id();                                              // POLICY, PINNING, INSPECTION
    Decision onRequest(CallContext ctx);                       // darf Anfrage NICHT verändern
    default Decision onResponse(CallContext ctx, JsonNode result) { return Decision.allow(id()); }
}

public record CallContext(String agentId, String upstream, String method, String toolName,
                          JsonNode arguments, Instant receivedAt, String requestId, String traceId) {}

public record Decision(Verdict verdict, StageId stage, String ruleId, String reason,
                       JsonNode redactedResult /* nur onResponse + REDACT */) {}

public enum Verdict { ALLOW, REDACT, REQUIRE_APPROVAL, DENY }
```

### 5.3 Konfiguration (Dateien, read-only gemountet)

| Datei | Inhalt |
|---|---|
| `config/upstreams.yaml` | `name`, `url`, `timeout`, optional `auth.secretEnv` |
| `config/agents.yaml` | `id`, `tokenSha256` (Token ≥ 256 Bit Zufall ⇒ ungesalzenes SHA-256 ausreichend) |
| `config/policies/<agent>.yaml` | Regeln, [ADR-003](adr/ADR-003-regelformat.md) |
| `config/pins.yaml` | Fingerabdrücke je `<upstream>/<tool>`, erzeugt per `pin snapshot` |

Ungültige Konfiguration ⇒ Dienst startet nicht. SHA-256 der geladenen Konfiguration steht im ersten Audit-Eintrag nach dem Start (`CONFIG_LOADED`).

### 5.4 Datenbank

[ADR-004](adr/ADR-004-speicher.md): Tabelle `audit_entry` mit `canonical BYTEA` (die gehashten Bytes), zwei DB-Rollen (Flyway-Owner, App nur `INSERT`/`SELECT`), synchrones Schreiben unter `pg_advisory_xact_lock`.

### 5.5 Parser-Regeln (aus Angriffs-Korpus T-04)

| Regel | Umsetzung | Korpus |
|---|---|---|
| Doppelte JSON-Schlüssel ⇒ Nachricht ablehnen (`-32700`), weil Firewall und Upstream sonst verschiedene Werte lesen könnten | Jackson 3 `StreamReadFeature.STRICT_DUPLICATE_DETECTION` für alle eingehenden Nachrichten (Agent **und** Upstream) | ATK-026 ⇒ blocking |
| JSON-RPC-Batches (Array) ⇒ `-32600`, nichts wird weitergeleitet | Wurzel muss Objekt sein | ATK-025 |
| Body > 1 MiB ⇒ HTTP 413 | vor dem Parsen | ATK-022 |
| Weitergeleitet wird die **geparste und neu serialisierte** Nachricht, nie die Original-Bytes | Firewall und Upstream sehen garantiert dasselbe | ATK-013, ATK-026 |

### 5.6 Begründungscodes (`reason` in Audit und Fehlermeldung)

| Code | Stufe | Bedeutung | Demo |
|---|---|---|---|
| `RULE_DENY` | S1 | Regel mit `action: deny` passt (`rule_id` gesetzt) | ✔ |
| `NO_MATCHING_RULE` | S1 | Keine Regel passt ⇒ Default-Deny (`rule_id: default`) | ✔ |
| `APPROVAL_UNAVAILABLE` | S1 | Regel `approve`; Freigabe gibt es bis Januar nicht | ✔ |
| `PIN_MISSING` / `PIN_MISMATCH` | S2 | Werkzeug nicht gepinnt / geändert | ✔ |
| `TOOL_DESCRIPTION_SUSPICIOUS` | S2 (`pin snapshot`) | Beschreibung enthält Injection-Muster oder unsichtbare Unicode-Zeichen; Snapshot verweigert den Pin | ✔ (Warnung beim Pinnen) |
| `SECRET_DETECTED` | S1 (Anfrage), S3 (Antwort) | Geheimnis-Muster gefunden (auch Base64-kodiert); Anfrage ⇒ DENY, Antwort ⇒ REDACT | ✔ |
| `PII_DETECTED` | S1 | IBAN (mit Mod-97-Prüfung) in Anfrage ⇒ DENY | ✔ |
| `PII_REDACTED` | S3 | IBAN in Antwort geschwärzt | ✔ |
| `URL_NOT_ALLOWED` | S1 | URL in Argument außerhalb der Allowlist (ADR-003 Nr. 8, `rule_id: url-allowlist`) | ✔ (T-10) |
| `UNTRUSTED_DATA_FLOW` | S1 | Regel mit `blockAfterUntrusted` hätte gepasst, der Agent hat aber kurz vorher aus einer nicht vertrauenswürdigen Quelle gelesen und keine spätere Regel passt ([ADR-008](adr/ADR-008-datenfluss-regel.md)) | – (ATK-035–037) |
| `INJECTION_PATTERN` | S3 | Satz mit Injection-Muster in Antwort durch `[REDACTED:PROMPT_INJECTION]` ersetzt; Regeln in ADR-003 „Markierung von Injection“ | ✔ (T-10) |
| `METHOD_NOT_ALLOWED` | protocol | Methode nicht unterstützt (`-32601`) | ✔ |
| `UPSTREAM_STREAM_REJECTED` | upstream | SSE oder `input_required` vom Upstream | ✔ |
| `AUDIT_UNAVAILABLE` | audit | `DECISION` nicht schreibbar ⇒ DENY | ✔ |
| `STAGE_ERROR` | pipeline | Exception in einer Stufe | ✔ |

Geheimnisse in **Anfragen** werden geblockt, nicht geschwärzt (Anfragen werden nie verändert). Das betrifft ATK-002 (`DENY PII_DETECTED`), ATK-003 (`DENY SECRET_DETECTED`) und ATK-007 (Base64-IBAN, `DENY PII_DETECTED`, seit T-10 blocking). Bei Demo-Fall 1 greift `mail-external-needs-approval` ⇒ `APPROVAL_UNAVAILABLE`, bei Fall 3 `RULE_DENY`, bei Fall 4 `NO_MATCHING_RULE`; ADR-003 ist die maßgebliche Quelle.

### 5.7 Rate-Limit (nach der Demo, Werte festgelegt)

Token-Bucket je `agentId` + `upstream`: **60 `tools/call` pro Minute, Burst 20**; je Werkzeug mit Regel-Flag `costly: true` **10 pro Minute**. Überschreitung ⇒ HTTP 429 mit `Retry-After`, Audit `RATE_LIMITED`. Werte in `config/limits.yaml`, nach erster Messung anpassen. Bis zur Demo gilt nur das Größenlimit und der Upstream-Timeout.

## 6. Betrieb und Deployment

**Entwicklung:** `docker compose up` startet `gateway`, `postgres:17`, `demo-crm`, `demo-mail`.

**Live-Demo:** eigener Server (Arch Linux, Docker, IPv4 wechselt) mit **Cloudflare Tunnel**, [ADR-006](adr/ADR-006-deployment-cloudflare-tunnel.md):
- Container `cloudflared` baut eine **ausgehende** Verbindung zu Cloudflare auf. Kein offener Port am Router, wechselnde IP egal, TLS-Zertifikat übernimmt Cloudflare.
- Öffentlicher Hostname (z. B. `kss.<domain>`) zeigt nur auf `http://gateway:8080`. In der Tunnel-Konfiguration nur Pfad `/mcp/*` freigeben, alles andere 404.
- Postgres, Demo-Server und Actuator nur im internen Docker-Netz.
- Arch ist Rolling Release: ab 29.12. keine Systemupdates bis nach der Demo.
- Geheimnisse (`TUNNEL_TOKEN`, DB-Passwörter, Agent-Token) in `.env` (Rechte 600), nie im Repo.

## 7. Zeitplan bis zur Demo (demo-kritischer Pfad)

Annahme: 3–4 Stunden pro Tag, max. 2 Agents parallel. Aufgaben-IDs gelten ab jetzt für `team/STATUS.md`.

| Datum | ID | Rolle | Aufgabe | Fertig, wenn | Größe | Demo-Fall |
|---|---|---|---|---|---|---|
| Fr 18.12. | T-01 | Architekt | Architektur v2, ADR-005/006 | dieses Dokument | – | – |
| Fr 18.12. | T-02 | DevOps | Repo-Gerüst: Maven multi-module, CI (Build, Test, Trivy), Compose mit Postgres | `docker compose up` startet leeres Gateway, CI grün | M | – |
| Sa 19.12. | T-03 | Entwickler | `demo-crm` (2026-07-28, eigener Spring-MVC-Server) + **Live-Check:** Claude Code direkt gegen `demo-crm` | Claude Code ruft `lookup_customer` auf; Header-Mitschnitt in ADR-005 | S | – |
| Sa 19.12. | T-04 | QA | 4 Angriffe + 4 harmlose Fälle als Test-Spezifikation (YAML) inkl. erwarteter Audit-Zeilen | Datei im Repo | S | 1–4 |
| So 20.–Di 22.12. | T-05 | Entwickler | Durchleiten `tools/list`/`tools/call`, `server/discover`, Agent-Token, Audit `DECISION`/`RESULT` (noch ohne Kette) | Claude Code arbeitet über das Gateway wie direkt; Testcontainers-Test | M | – |
| Di 22.12. | T-06 | Entwickler | S1 Policy-Engine mit strikten Argumenten, RE2J | Fall 3 als Test grün | M | 3 |
| Mi 23.12. | T-07 | Entwickler | `demo-mail` + Regeln `mail-internal-only` | Fälle 1, 4 grün | S | 1, 4 |
| 24.–26.12. | – | – | Feiertage: nur Puffer, keine neuen Aufgaben | – | – | – |
| So 27.12. | T-08 | Entwickler | S2 Pinning, `ToolCatalog`, `pin snapshot`, Rug-Pull-Schalter | Fall 2 grün | M | 2 |
| Mo 28.12. | T-09 | Entwickler | Hash-Kette, `audit verify`, `audit export` mit Kopf-Hash | Manipulationstest scheitert wie erwartet | S | alle |
| Mo 28.12. | (T-10) | Entwickler | *wenn Zeit:* S3 Secrets/IBAN in Antworten | Test grün | S | – |
| Di 29.12. | T-11 | DevOps | Deployment mit Cloudflare Tunnel, `naive-agent`, Demo-Drehbuch, **Probelauf** | Alle 4 Fälle laufen auf dem Server | M | alle |
| Mi 30.12. | T-12 | Doku | **Feature-Freeze.** README (EN), Architekturbild, Demo-Video als Rückfall | Video liegt vor | S | – |
| Do 31.12. | – | – | Puffer, nur Fehlerbehebung | – | – | – |
| Fr 1.1. | – | Amjad | Live-Demo | – | – | – |

**Rückfall:** Läuft am 29.12. das Deployment nicht, ist die Demo lokal + Video der Hauptplan. Fällt ein Tag aus (Pro-Plan-Limit), entfällt zuerst T-10, dann rückt der Freeze nicht nach hinten.

## 8. Repository-Struktur (für T-02)

```
ki-self-secure/
├── pom.xml                       # Maven-Parent, Java 21
├── gateway/                      # Spring Boot 4, Pakete aus §3
├── demo-servers/crm/  demo-servers/mail/
├── naive-agent/
├── attack-suite/                 # Integrationstests (Testcontainers)
├── config/                       # Beispiel-Regeln, upstreams.yaml, agents.yaml, pins.yaml
├── deploy/compose/               # docker-compose.yml, docker-compose.prod.yml (cloudflared); deploy/server/
├── docs/                         # architecture.md (EN), adr/
└── .github/workflows/ci.yml      # build, test, trivy
```

## 9. Offene Risiken

| Risiko | Umgang |
|---|---|
| 2026-07-28 ist neu; Details (`_meta`-Envelope, `server/discover`-Antwort) müssen genau stimmen | T-03 prüft live mit Claude Code, bevor T-05 startet; Mitschnitt als Testfixture |
| Cloudflare terminiert TLS und sieht den Verkehr inkl. Agent-Token | Für die Demo mit Fake-Daten akzeptabel; offen benennen; später eigene TLS-Terminierung |
| Domain muss bei Cloudflare verwaltet werden (Nameserver) | Amjad klärt bis **22.12.** (ADR-006) |
| Pro-Plan-Limit kostet Tage | Freeze bleibt am 30.12.; Umfang wird gekürzt, nicht der Termin |
