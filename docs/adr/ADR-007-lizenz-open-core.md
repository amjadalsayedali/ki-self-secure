# ADR-007: Lizenz Apache 2.0 für den offenen Kern (Open Core)

**Status:** vorgeschlagen (Amjad entscheidet beim Merge) · **Datum:** 19.12.2026

## Kontext
Das Repo soll öffentlich werden (Phase 1 der Bau-Reihenfolge, Produktplan „KI Self-Secure: Produkt und
Marktplatzierung“). Der Plan empfiehlt Open Core: Gateway mit Regeln, Pinning, Prüfung, Audit-Kette und
Angriffskatalog bleibt frei, Geld kommt später aus einer Team-Version (Dashboard, Angriffsprotokoll,
Compliance-Berichte). Wachstum ohne Budget über GitHub, MCP-Verzeichnisse und den offenen Angriffskatalog.
Bisher hat das Repo **keine Lizenz**: Dann darf niemand den Code nutzen, auch wenn er öffentlich sichtbar ist.

Anforderungen an die Lizenz:
1. Firmen dürfen das Gateway ohne Rechtsprüfungs-Hürde intern einsetzen (Zielgruppe: kleine Teams, oft
   ohne Rechtsabteilung).
2. Beiträge von außen sollen ohne eigenen Vertrag (CLA) möglich sein.
3. Amjad muss später bezahlte Erweiterungen unter eigener Lizenz anbieten können.
4. Der Angriffskatalog soll von anderen Gateways und in Forschung genutzt werden (Rangliste, Phase 2).

## Entscheidung
**Apache License 2.0** für das ganze Repo, Datei `LICENSE` im Originaltext, Urheberhinweis in `NOTICE`.
Beiträge laufen „inbound = outbound“ nach Abschnitt 5 der Lizenz, ohne CLA (siehe `CONTRIBUTING.md`).
Bezahlte Teile der Team-Version entstehen später **getrennt** (eigenes Repo oder eigenes Modul mit eigener
Lizenzdatei); was heute offen ist, bleibt offen.

## Alternativen
| Lizenz | Für | Gegen |
|---|---|---|
| **Apache 2.0** (gewählt) | Bei Firmen bekannt und freigegeben; ausdrückliche Patentlizenz; erlaubt eigene bezahlte Erweiterungen; Standard bei Infrastruktur-Werkzeugen | Ein Konkurrent kann den Kern in ein geschlossenes Produkt übernehmen |
| MIT | Noch einfacher | Keine Patentklausel, kein NOTICE; für ein Sicherheitsprodukt mit Firmenkunden schwächer |
| AGPL-3.0 | Schützt vor Cloud-Anbietern, die den Kern als Dienst verkaufen | Viele Firmen verbieten AGPL intern; Gateway sitzt im Netzwerkpfad, also greift die Netzwerk-Klausel sofort; bremst genau die Verbreitung, auf die der Plan setzt. Für eigene Bezahlteile bräuchte Amjad von jedem Beitragenden ein CLA |
| BSL / FSL (Source-available) | Schutz vor Konkurrenz, nach 2–4 Jahren Apache | Nicht Open Source im Sinne der OSI; MCP-Verzeichnisse, Awesome-Listen und Sicherheits-Community reagieren skeptisch; widerspricht der Botschaft „quelloffene MCP-Firewall“ |

## Folgen
- + Niedrigste Einstiegshürde für Nutzer und Beitragende, passt zu „in 5 Minuten lauffähig“.
- + Bezahlte Team-Version bleibt rechtlich möglich, ohne CLA.
- − Kein rechtlicher Schutz gegen Nachbau durch größere Anbieter. Gegenmittel ist laut Produktplan
  Vorsprung (DACH-Fokus, Nachweise, Angriffskatalog), nicht die Lizenz.
- − Die Grenze offen/bezahlt muss vor dem ersten bezahlten Feature festgelegt werden (Phase 6, Vitruv).
- Offen für Amjad: Im `NOTICE` steht „The KI Self-Secure Authors“; wer seinen eigenen Namen als
  Rechteinhaber will, ersetzt die Zeile vor dem Veröffentlichen.
