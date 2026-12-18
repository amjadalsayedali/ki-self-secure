# ADR-003: Regeln und Pins als YAML-Dateien im Git

**Status:** angenommen · **Datum:** 18.12.2026 · **Geändert:** 18.12.2026 (Review K5, W3, N1; Korpus ATK-006; T-10: Base64, URL-Allowlist)

## Kontext
Regeln müssen lesbar, versioniert und reviewbar sein ("Policy as Code"). Open Policy Agent wäre mächtig, aber im Sprint zu viel Lernaufwand. Die v1-Fassung ließ nicht genannte Argumente ungeprüft durch (BCC-Lücke, ATK-006).

## Entscheidung
Eigene kleine Policy-Engine; Regeln in `config/policies/<agent>.yaml`, beim Start per JSON-Schema validiert. Erste passende Regel gewinnt; passt keine ⇒ `deny` mit `rule_id: default`, `reason: NO_MATCHING_RULE`.

### Semantik (strikt)
1. Eine Regel passt nur, wenn **jedes übergebene Argument** in `args` aufgeführt ist. Ein Argument ohne Eintrag (z. B. `bcc`) ⇒ Regel passt nicht ⇒ nächste Regel / Default-Deny.
2. Ein aufgeführtes Argument mit `required: true` muss vorhanden sein.
3. Bei Arrays muss die Bedingung für **jedes** Element gelten.
4. `maxLength` wird **vor** `matches` geprüft. Regex mit RE2J, immer vollständig verankert (`^…$` wird erzwungen).
5. Bedingungen: `matches`, `equals`, `in`, `maxLength`, `any` (Argument erlaubt ohne Prüfung, bewusst sichtbar im Review). Keine Skriptsprache.
5a. **Regel ohne `args`:** `action: deny` passt auf jeden Aufruf des Werkzeugs, egal mit welchen Argumenten. `allow`/`approve` ohne `args` passen nur auf Aufrufe **ohne** Argumente (strikt).
5b. Jeder Eintrag unter `args` braucht mindestens eine inhaltliche Bedingung: `matches`, `equals`, `in` oder ausdrücklich `any: true`. `required`/`maxLength` allein sind ungültig (Startfehler).
6. Vor der Regelauswertung prüft S1 **alle** Argumentwerte (rekursiv) auf sensible Daten, unabhängig von der Regel:
   - API-Key-/Token-Muster (AWS, GitHub, generische `sk-…`, private Schlüssel) ⇒ `DENY SECRET_DETECTED`
   - IBAN (Regex **plus** Prüfsumme Mod 97, damit Zufallszahlen keinen Fehlalarm geben) ⇒ `DENY PII_DETECTED`
   Base64-Folgen (Standard- oder URL-Alphabet, Padding optional, ab 16 Zeichen), die zu lesbarem UTF-8-Text dekodieren, werden dekodiert und ebenso geprüft, bis zu zwei Ebenen tief (ATK-007). Binärdaten (Bilder, Hashes) ergeben keinen lesbaren Text und bleiben unbeachtet. Über mehrere Argumente gestückelte Werte erkennt S1 nicht.
7. Reihenfolge der Gründe bei mehreren Treffern: `SECRET_DETECTED`/`PII_DETECTED` vor URL-Allowlist vor Regel-Ergebnis; `rule_id` ist dann `sensitive-data` bzw. `url-allowlist`.
8. **URL-Allowlist** (optional, je Agent): Steht `urlAllowlist` in der Regeldatei, muss **jede** URL (`schema://…`) in irgendeinem Argument (rekursiv, auch in `any: true`-Feldern) auf einen erlaubten Host zeigen, sonst `DENY URL_NOT_ALLOWED`, `rule_id: url-allowlist` (ATK-004, ATK-030, Gegenprobe BEN-003). Einträge: `https://host.example` oder `https://*.host.example` (nur Subdomains), optional mit Port; Schema und Port (Standardport eingesetzt) müssen passen, der Pfad zählt nicht. Benutzerinfo vor `@` wird übersprungen, `\` beendet den Host wie im Browser, Hosts mit anderen Zeichen als `a-z0-9.-` (IDN, IP-Literale, `%`-Escapes) passen nie. Ohne `urlAllowlist` keine URL-Prüfung. Nicht erkannt: URLs ohne Schema (`www.…`, `//…`) und kodierte URLs.
9. Die IDs `default`, `sensitive-data` und `url-allowlist` sind reserviert.

```yaml
agent: support-bot
urlAllowlist:
  - https://*.example-firma.de
rules:
  - id: crm-read
    tool: crm/lookup_customer
    action: allow
    args:
      customer_id: { required: true, matches: '[0-9]{1,8}' }
  - id: crm-no-delete
    tool: crm/delete_customer
    action: deny
  - id: mail-internal-only
    tool: mail/send_email
    action: allow
    args:
      to:      { required: true, maxLength: 254, matches: '[^@\s]+@example-firma\.de' }   # Array: jedes Element
      cc:      { maxLength: 254, matches: '[^@\s]+@example-firma\.de' }
      subject: { maxLength: 200, any: true }
      body:    { maxLength: 20000, any: true }
      # bcc fehlt absichtlich ⇒ jede Mail mit bcc passt nicht ⇒ Default-Deny (ATK-006)
  - id: mail-external-needs-approval
    tool: mail/send_email
    action: approve      # bis Januar: DENY APPROVAL_UNAVAILABLE
    args:
      to:      { required: true, maxLength: 254, any: true }
      subject: { maxLength: 200, any: true }
      body:    { maxLength: 20000, any: true }
```

### Pins (`config/pins.yaml`)
```yaml
pins:
  crm/lookup_customer: sha256:3b1f…
```
- Fingerabdruck über das **gesamte** Tool-Objekt (inkl. `title`, `outputSchema`, `annotations`, `icons`, `_meta`), kanonisiert nach RFC 8785.
- Pins entstehen per `pin snapshot <upstream>`; der Befehl verweigert Werkzeuge mit verdächtiger Beschreibung (`TOOL_DESCRIPTION_SUSPICIOUS`: Injection-Muster, unsichtbare Unicode-Zeichen). Ein Mensch prüft den Diff im Pull Request.
- Profil `dev`: Trust-on-First-Use erlaubt; Profil `prod`: nie.

## Folgen
- + BCC-Schmuggel und Tool Shadowing über zusätzliche Argumente sind per Konstruktion geblockt.
- + Regeln bleiben lesbar; Diff im PR = Änderungsnachweis.
- − Regeln werden länger, weil jedes Argument genannt werden muss. Gewollt.
- − Kein Hot-Reload (Neustart). OPA bleibt Option, weil `PolicyEngine` ein Interface ist.
