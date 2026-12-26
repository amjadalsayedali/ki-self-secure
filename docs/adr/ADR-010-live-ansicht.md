# ADR-010: Live-Ansicht im Browser für den eigenen Rechner

**Status:** vorgeschlagen · **Datum:** 26.12.2026 · **Bezug:** [ADR-004](ADR-004-speicher.md), [ADR-006](ADR-006-deployment-cloudflare-tunnel.md), [ADR-007](ADR-007-lizenz-open-core.md)

## Kontext
Bisher sieht man die Firewall nur im Terminal und in der Datenbank. Wer sie benutzt, soll ohne Vorwissen
sehen, dass sie läuft, was der Agent tut und was sie stoppt. Die Darstellung soll spielerisch sein:
Gestoppte Aufrufe sind Diebe, ein Aufpasser sperrt sie ein oder wirft sie raus, Aufpasser und Welt sind wählbar.

## Entscheidung
1. **Die Firewall bleibt ein Dienst im Hintergrund, die Oberfläche ist eine Webseite**, die das Gateway selbst
   ausliefert (`/live/`). Schließt man das Fenster, schützt die Firewall weiter. Über das Web-Manifest lässt
   sich die Seite in Chrome und Edge als App installieren.
2. **Einzige Quelle ist das Audit-Log.** Die Seite kann nichts zeigen, was nicht protokolliert ist, und
   enthält keine Argumentwerte, weil das Log keine speichert.
3. **Nur auf dem Management-Port (8082), standardmäßig aus** (`kss.live.enabled`). Quickstart und
   Entwicklungs-Setup schalten sie ein und binden den Port an `127.0.0.1`. In Produktion bleibt sie aus.
4. **Keine Anmeldung, dafür Schutz gegen fremde Webseiten:** Der Host-Header muss ein lokaler Name sein
   (gegen DNS-Rebinding), der Selbsttest verlangt einen eigenen Header (gegen CSRF), die CSP erlaubt nur
   eigene Dateien, Namen aus Aufrufen werden nur als Text gesetzt.
5. **Selbsttest:** drei harmlose Angriffe laufen durch die echte Prüfkette. Der Code hat keinen Zugriff auf
   den Upstream-Client und leitet nie etwas weiter. Die Einträge stehen unter dem reservierten Agenten
   `kss-selftest` im Log und zählen nicht in den Statistiken.
6. **Kein Build-Schritt, keine Bibliothek:** HTML, CSS, JavaScript und SVG, dazu eine Schrift (Gabarito, OFL 1.1).

## Alternativen
| Lösung | Gegen |
|---|---|
| Desktop-Programm mit Symbol in der Taskleiste | Pro Betriebssystem bauen, signieren und aktualisieren; das Gateway braucht weiter Docker und PostgreSQL. Sinnvoll als späterer Schritt, die Seite lässt sich dann einbetten |
| Grafana | Weiterer Dienst, zeigt Kurven statt Geschichten |
| Server-Sent Events statt Abfrage pro Sekunde | Offene Verbindungen und Wiederanlauf-Logik ohne sichtbaren Gewinn bei einem Nutzer |

## Folgen
- + Man sieht in Sekunden, ob die Firewall arbeitet.
- − Andere Container im internen Netz erreichen Port 8082 und können den Host-Header fälschen. Sie könnten
  Namen und Zeiten von Aufrufen lesen. Deshalb nur für lokale Setups.
- − Aufrufe ohne gültiges Token stehen nicht im Audit-Log und fehlen daher auch hier.
- Abgrenzung zum bezahlten Teil (ADR-007): Diese Ansicht gehört zum offenen Kern, für einen Rechner und ein
  Gateway. Eine Team-Oberfläche mit Anmeldung, Rollen und Freigaben entsteht getrennt.
