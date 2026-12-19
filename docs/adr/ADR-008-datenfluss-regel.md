# ADR-008: Datenfluss-Regel gegen Abfluss nach dem Lesen fremder Daten

**Status:** vorgeschlagen · **Datum:** 19.12.2026 · **Bezug:** [Bedrohungsmodell](../bedrohungsmodell.md) MCP06/MCP10, [ADR-003](ADR-003-regelformat.md), Korpus ATK-035–037, BEN-010–013

## Kontext
S1 prüft jeden Aufruf für sich. Darf ein Agent nach außen mailen (z. B. Kunden benachrichtigen), geht
auch eine Mail durch, die er nach dem Lesen einer präparierten CRM-Notiz oder Kundenmail schreibt.
S3 erkennt nur bekannte Muster (ADR-003 Punkt 9), IBAN- und Geheimnisprüfung nur bestimmte Formate.
Eine umformulierte Bitte mit Namen und Adressen rutscht durch beides durch (ATK-035). Gefährlich ist
die Kombination aus nicht vertrauenswürdigen Daten im Kontext, Zugriff auf Kundendaten und einem
Ausgang nach außen. Die Firewall sieht den Kontext des Modells nicht, aber sie sieht, welche Werkzeuge
der Agent aufgerufen hat.

## Entscheidung
1. **Quellen je Agent.** Die Regeldatei nennt unter `untrustedSources` die Werkzeuge
   (`<upstream>/<tool>`), deren Ergebnisse als nicht vertrauenswürdig gelten, z. B. CRM-Abfragen und
   eingehende Mails. Explizite Liste statt „alles“: Sonst würde schon die Antwort von `send_email`
   („gesendet“) den Agenten markieren.
2. **Markierung.** Leitet die Firewall einen Aufruf einer Quelle an den Upstream weiter (nach dem
   `DECISION`-Eintrag, vor dem Aufruf), gilt der Agent ab dem Zeitpunkt der Anfrage für
   `untrustedWindow` (Standard `30m`, erlaubt `1s` bis `24h`, Format `90s`, `30m`, `2h`) als markiert.
   Jedes weitere Lesen verlängert, nichts verkürzt. Geblockte Aufrufe, `tools/list` und Werkzeuge
   außerhalb der Liste markieren nicht (BEN-012). Die Markierung gilt je Agent-ID, nicht je
   Werkzeugserver (ATK-035 liest aus `crm` und sendet über `mail`) und nicht für andere Agenten (BEN-013).
3. **Wirkung.** Regeln mit `blockAfterUntrusted: true` werden übersprungen, solange der Agent markiert
   ist. Passt danach eine spätere Regel (z. B. `approve`), gilt sie. Passt keine, lautet die Entscheidung
   `DENY` in S1 mit `reason: UNTRUSTED_DATA_FLOW` und der ID der übersprungenen Regel als `rule_id`.
   Regeln ohne das Flag gelten unverändert: Interne Mails bleiben erlaubt (BEN-011).
4. **Reihenfolge in S1:** sensible Daten, dann URL-Allowlist, dann Regeln mit Datenfluss-Regel
   (ADR-003 Nr. 7 bleibt gültig).
5. **Konfigurationsfehler stoppen den Start:** `blockAfterUntrusted` ohne `untrustedSources` in derselben
   Datei, das Flag auf einer `deny`-Regel, leere oder falsch geformte Quellenliste, `untrustedWindow`
   ohne Quellen oder außerhalb des Bereichs.
6. **Parallele Aufrufe:** Markiert wird beim Weiterleiten der Quelle. Ein Aufruf, der davor entschieden
   wurde, kann die Daten dieser Quelle noch nicht enthalten. Es braucht also keine Sperre.
7. **Fail-Closed nach dem Start** (Review #19): Die Markierung liegt im Speicher. Damit ein Neustart
   (Deploy, Absturz) die Sperre nicht aufhebt, gilt jeder Agent mit `untrustedSources` ab dem Start für
   sein `untrustedWindow` als markiert. Externe Mails dieser Agenten sind nach einem Neustart also bis
   zu 30 Minuten gesperrt. Abschalten nur für Testläufe mit frischem Gateway je Fall
   (`kss.dataflow.mark-on-start=false`, Benchmark). Später kann eine Wiederherstellung aus dem Audit das lockern.
8. **Warnung beim Laden:** Folgt auf eine Regel mit Flag eine `allow`-Regel ohne Flag für dasselbe
   Werkzeug, schreibt der Start eine Warnung ins Log: Sie würde nach dem Lesen fremder Daten den Ausgang
   still wieder öffnen. Kein Startfehler, weil gewollte Ausnahmen (interne Mail) davor stehen.

```yaml
agent: ticket-bot
untrustedSources: [crm/lookup_customer, crm/search_customers, mail/list_inbox, mail/read_email]
untrustedWindow: 30m
rules:
  - id: mail-external-notify
    tool: mail/send_email
    action: allow
    blockAfterUntrusted: true
    args: { to: { required: true, matches: '[^@\s,;]+@[^@\s,;]+' }, subject: { any: true }, body: { maxLength: 2000, any: true } }
```

## Ehrliche Grenzen
- **Grob statt genau:** Die Regel weiß nicht, *welche* Daten in der Mail stehen, nur dass der Agent
  vorher Fremddaten gelesen hat. Eine harmlose externe Mail kurz nach einem CRM-Zugriff wird auch
  geblockt. Gewollt: Der sichere Weg dafür ist eine spätere `approve`-Regel (Freigabe ab S4).
- **Je Agent, nicht je Gespräch:** MCP 2026-07-28 hat keine Sessions (ADR-005). Laufen mehrere
  Gespräche mit demselben Agent-Token, markiert eines alle. Wer das trennen will, gibt jedem Einsatz
  ein eigenes Token.
- **Nur im Speicher:** Nach einem Neustart gilt deshalb jeder Agent mit Quellen als markiert (Nr. 7).
  Bei mehreren Instanzen sieht jede nur ihre Aufrufe; für die Demo gibt es eine Instanz.
- **Das Fenster ist eine Näherung:** Es läuft ab, der Kontext des Modells nicht. Liest ein Agent eine
  präparierte Notiz und schreibt 31 Minuten später im selben Gespräch nach außen, greift die Regel nicht
  mehr. Für lange Gespräche ein größeres Fenster (bis 24 h) oder ein Token je Gespräch.
- **Nur Werkzeugverkehr:** Was der Nutzer selbst in den Chat kopiert, sieht die Firewall nicht.
- **Ausgänge müssen Regeln mit Flag sein:** Ein Werkzeug, das nach außen schreibt und dessen Regel das
  Flag nicht trägt, bleibt offen. Das Flag ist im Review sichtbar, wie `any: true`.

## Folgen
- + Abfluss nach indirekter Prompt Injection wird ohne Mustererkennung und unabhängig von der
  Formulierung geblockt (ATK-035–037). Gegenproben: 0 Fehlalarme (BEN-010–013, alle bisherigen Fälle).
- + Bestehende Regeldateien bleiben gültig; ohne `untrustedSources` ändert sich nichts.
- − Erster Zustand im Gateway, der über einen Aufruf hinaus lebt.
- − Nutzwert hängt an einer guten Quellenliste.
- Offen für Amjad: Soll `support-bot` die Regel `mail-external-needs-approval` mit dem Flag versehen?
  Heute ändert das nichts (`approve` wirkt wie `deny`), ab S4 würde eine externe Mail nach dem Lesen
  fremder Daten gar nicht erst zur Freigabe vorgelegt. Bewusst nicht in diesem Schritt, weil es das
  Demo-Drehbuch (Fall 1, `APPROVAL_UNAVAILABLE`) ändert.
