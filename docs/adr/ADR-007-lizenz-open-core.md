# ADR-007: Lizenz Apache 2.0 für den offenen Kern (Open Core)

**Status:** vorgeschlagen · **Datum:** 19.12.2026

## Kontext
Das Repo soll öffentlich werden. Modell ist Open Core: Gateway mit Regeln, Pinning, Prüfung, Audit-Kette
und Angriffskatalog bleibt frei; spätere kommerzielle Erweiterungen entstehen in einem eigenen Modul.
Verbreitung soll über GitHub, MCP-Verzeichnisse und den offenen Angriffskatalog laufen.
Bisher hat das Repo **keine Lizenz**: Dann darf niemand den Code nutzen, auch wenn er öffentlich sichtbar ist.

Anforderungen an die Lizenz:
1. Firmen dürfen das Gateway ohne Rechtsprüfungs-Hürde intern einsetzen (Zielgruppe: kleine Teams, oft
   ohne Rechtsabteilung).
2. Beiträge von außen sollen ohne eigenen Vertrag (CLA) möglich sein.
3. Spätere kommerzielle Erweiterungen müssen unter eigener Lizenz möglich bleiben.
4. Der Angriffskatalog soll von anderen Gateways und in der Forschung genutzt werden können.

## Entscheidung
**Apache License 2.0** für das ganze Repo, Datei `LICENSE` im Originaltext, Urheberhinweis in `NOTICE`.
Beiträge laufen „inbound = outbound“ nach Abschnitt 5 der Lizenz, ohne CLA (siehe `CONTRIBUTING.md`).
Kommerzielle Erweiterungen entstehen später **getrennt** (eigenes Repo oder eigenes Modul mit eigener
Lizenzdatei); was heute offen ist, bleibt offen.

## Alternativen
| Lizenz | Für | Gegen |
|---|---|---|
| **Apache 2.0** (gewählt) | Bei Firmen bekannt und freigegeben; ausdrückliche Patentlizenz; erlaubt eigene bezahlte Erweiterungen; Standard bei Infrastruktur-Werkzeugen | Ein Konkurrent kann den Kern in ein geschlossenes Produkt übernehmen |
| MIT | Noch einfacher | Keine Patentklausel, kein NOTICE; für ein Sicherheitsprodukt mit Firmenkunden schwächer |
| AGPL-3.0 | Schützt vor Cloud-Anbietern, die den Kern als Dienst verkaufen | Viele Firmen verbieten AGPL intern; Gateway sitzt im Netzwerkpfad, also greift die Netzwerk-Klausel sofort; bremst genau die Verbreitung über GitHub und MCP-Verzeichnisse. Für kommerzielle Erweiterungen bräuchte es von jedem Beitragenden ein CLA |
| BSL / FSL (Source-available) | Schutz vor Konkurrenz, nach 2–4 Jahren Apache | Nicht Open Source im Sinne der OSI; MCP-Verzeichnisse, Awesome-Listen und Sicherheits-Community reagieren skeptisch; widerspricht der Botschaft „quelloffene MCP-Firewall“ |

## Folgen
- + Niedrigste Einstiegshürde für Nutzer und Beitragende, passt zu „in 5 Minuten lauffähig“.
- + Kommerzielle Erweiterungen bleiben rechtlich möglich, ohne CLA.
- − Kein rechtlicher Schutz gegen Nachbau durch größere Anbieter. Gegenmittel ist Vorsprung
  (Nachweise, Angriffskatalog, Nähe zu Nutzern), nicht die Lizenz.
- − Die Grenze zwischen offenem Kern und kommerziellen Erweiterungen wird vor der ersten kommerziellen
  Funktion in einem eigenen ADR festgelegt.
