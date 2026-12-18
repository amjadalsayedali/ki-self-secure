# ADR-004: PostgreSQL mit Flyway, Audit-Log als Hash-Kette

**Status:** angenommen · **Datum:** 18.12.2026 · **Geändert:** 18.12.2026 (Review K4, K6, N4, N5)

## Kontext
Das Audit-Log muss fälschungserkennbar, exportierbar und **vor** einer Aktion geschrieben sein (Fail-Closed). v1 hätte über getypte Spalten gehasht; `TIMESTAMPTZ` (Mikrosekunden) und `JSONB` (normalisiert) hätten `verify` bei korrekten Daten scheitern lassen.

## Entscheidung
PostgreSQL 17, Flyway, Spring `JdbcClient`, kein JPA für das Audit.

```sql
CREATE TABLE audit_entry (
  seq           BIGINT PRIMARY KEY,           -- von der App vergeben, lückenlos
  kind          TEXT NOT NULL,                -- DECISION | RESULT | CONFIG_LOADED | PROTOCOL
  request_id    TEXT,                         -- verbindet DECISION und RESULT
  ts            TIMESTAMPTZ NOT NULL,         -- auf Mikrosekunden gekürzt, BEVOR gehasht wird
  agent_id      TEXT, upstream TEXT, method TEXT, tool_name TEXT,
  verdict       TEXT, stage TEXT, rule_id TEXT, reason TEXT,
  args_summary  JSONB,                        -- nur Abfragekomfort, wird NICHT gehasht
  trace_id      TEXT,
  canonical     BYTEA NOT NULL,               -- RFC-8785-JSON aller Felder inkl. seq: genau die gehashten Bytes
  prev_hash     BYTEA NOT NULL,
  entry_hash    BYTEA NOT NULL                -- SHA-256(prev_hash || canonical)
);
```

- **Schreiben synchron** in einer Transaktion: `pg_advisory_xact_lock(<konstante>)`, letzten `seq`/`entry_hash` lesen, neuen Eintrag schreiben, commit. Keine asynchrone Queue (würde bei Absturz Einträge verlieren).
- **Zwei Einträge pro Aufruf:** `DECISION` vor dem Upstream-Aufruf (Fehler ⇒ DENY `AUDIT_UNAVAILABLE`, kein Upstream-Aufruf), `RESULT` danach.
- `audit verify` rechnet über `canonical` und `prev_hash` **und** vergleicht die getypten Spalten mit den Werten in `canonical` (sonst bliebe ein `UPDATE` nur einer Spalte unbemerkt). Es meldet: Bruch der Kette, Lücke in `seq`, `DECISION` ohne `RESULT` (Warnung).
- `audit export` liefert JSON Lines **und** am Ende den Kopf-Hash mit `seq` und Zeit, damit man ihn extern sichern kann (erkennt dann auch abgeschnittene Enden).
- **Zwei DB-Rollen:** `kss_owner` (Flyway, DDL), `kss_app` (nur `INSERT`, `SELECT` auf `audit_entry`). Die App verbindet sich nur als `kss_app`.
- Erster Eintrag: `prev_hash` = 32 Null-Bytes.
- Pflicht-Test: schreiben, lesen, `verify` ok; dann eine Zeile per SQL als Owner ändern ⇒ `verify` scheitert.

## Folgen
- + Manipulation einzelner Zeilen und Lücken sind nachweisbar.
- − DB-Superuser kann die Kette neu rechnen (Bedrohungsmodell §6), außer der Kopf-Hash wurde extern gesichert.
- − Synchroner, serieller Writer begrenzt Durchsatz und kostet Latenz pro Aufruf (2 Transaktionen). Für die Demo irrelevant; später Messung.
