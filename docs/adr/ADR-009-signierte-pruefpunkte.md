# ADR-009: Signierte Prüfpunkte und signierter Export für das Audit-Log

**Status:** vorgeschlagen · **Datum:** 20.12.2026 · **Bezug:** [ADR-004](ADR-004-speicher.md), [Bedrohungsmodell](../bedrohungsmodell.md) A4

## Kontext
Die Hash-Kette aus ADR-004 erkennt geänderte oder fehlende Zeilen. Wer aber Schreibrechte als
Datenbank-Superuser hat, kann die ganze Kette ab einer Stelle neu rechnen; `verify` ist dann wieder
grün (ADR-004, Folgen). Bisher half nur, den Kopf-Hash von Hand extern zu sichern. Ein Prüfer außerhalb
des Betriebs (Kunde, Datenschutzbeauftragter) kann einen Export außerdem nur mit dem Gateway selbst
prüfen.

## Entscheidung
1. **Schlüssel.** Ein Ed25519-Schlüsselpaar pro Installation, erzeugt mit `openssl genpkey -algorithm
   ed25519`. Privat- und öffentlicher Schlüssel liegen als PEM-Dateien außerhalb der Datenbank und
   werden schreibgeschützt in den Container gelegt (`kss.audit.signing.private-key-file`,
   `public-key-file`). Beim Start signiert und prüft das Gateway eine Probe; passt das Paar nicht
   zusammen, startet es nicht. Mit `kss.audit.signing.required=true` (Produktion) startet es ohne
   Schlüssel gar nicht.
2. **Schlüssel-ID.** `ed25519:` plus die ersten 16 Hex-Zeichen von SHA-256 über die 32 Roh-Bytes des
   öffentlichen Schlüssels. Diese ID wird außerhalb des Servers veröffentlicht (README, Website,
   Vertrag mit dem Kunden); nur damit ist ein Export unabhängig prüfbar.
3. **Prüfpunkt in der Kette.** Nach jeweils `kss.audit.checkpoint-every` Einträgen (Standard 100) und
   einmal nach jedem Start hängt das Gateway einen Eintrag `CHECKPOINT` an. Er enthält
   `{"statement": {"type": "kss-audit-checkpoint/v1", "seq": N, "entryHash": H, "keyId": K},
   "signature": <Base64>}` und signiert damit genau den Eintrag davor. Weil der Prüfpunkt selbst ein
   Kettenglied ist, braucht es keine neue Tabelle und keine Migration.
4. **Signiert wird** immer das RFC-8785-JSON des `statement`. Es enthält nur ASCII-Strings und ganze
   Zahlen; jede JSON-Bibliothek mit sortierten Schlüsseln ohne Leerzeichen erzeugt dieselben Bytes.
5. **Signierter Export.** `audit export` hängt an die Kopfzeile einen Block `signed` mit
   `kss-audit-export/v1` (seq, entryHash, Zahl der Einträge, Exportzeit, keyId), Signatur und dem
   öffentlichen Schlüssel an. Damit ist auch das Ende nach dem letzten Prüfpunkt abgedeckt.
6. **Externe Prüfung.** `scripts/verify_audit_export.py` prüft einen Export nur mit der
   Python-Standardbibliothek: Kette, Spalten, Prüfpunkte, Kopfzeile. Ed25519 folgt dem Referenzcode
   aus RFC 8032 §6. Dem Schlüssel in der Datei wird nur vertraut, wenn seine ID mit `--key-id`
   übereinstimmt oder er per `--public-key` übergeben wird.
7. **`audit verify`** prüft zusätzlich jeden Prüfpunkt (Typ, signiert den Vorgänger, bekannter
   Schlüssel, gültige Signatur). Fehler: ungültige Signatur, unbekannter Schlüssel, Prüfpunkt passt
   nicht zum Vorgänger, mit konfiguriertem Schlüssel mehr als `checkpoint-every` Einträge ohne einen
   einzigen gültigen Prüfpunkt. Warnung: längere Strecken ohne Prüfpunkt (z. B. Neustart ohne Schlüssel).
8. **Schlüsselwechsel.** Neuer Schlüssel per Konfiguration; alte öffentliche Schlüssel bleiben über
   `kss.audit.signing.trusted-public-key-files` für die Prüfung gültig.

## Alternativen
- *Signatur pro Eintrag:* 2 Signaturen pro Werkzeugaufruf, mehr Latenz und Speicher, kaum mehr Schutz,
  da ein Prüfpunkt alle Einträge davor über die Hash-Kette mit abdeckt.
- *Externer Zeitstempeldienst (RFC 3161) oder Transparenz-Log (Sigstore Rekor):* belegt zusätzlich den
  Zeitpunkt gegenüber Dritten, braucht aber Netz und einen fremden Dienst. Später als Option möglich.
- *Schlüssel im HSM/KMS:* sicherer, für die Zielgruppe (kleine Teams, selbst gehostet) zu schwer.

## Folgen
- \+ Wer nur die Datenbank kontrolliert, kann nichts vor dem letzten Prüfpunkt unbemerkt ändern.
  Ein signierter Export ist ohne Gateway und ohne Datenbank prüfbar.
- \+ Gleichstand mit Pipelock bei signierten Nachweisen (Plan, Phase 5).
- − Wer den Server samt privatem Schlüssel übernimmt, kann weiterhin alles neu schreiben und neu
  signieren. Dagegen hilft nur, Exporte oder Prüfpunkte regelmäßig außer Haus zu legen.
- − Zwischen zwei Prüfpunkten (höchstens `checkpoint-every` Einträge) kann ein Angreifer mit
  DB-Zugriff das Ende ändern oder abschneiden, bis der nächste Prüfpunkt oder Export es festschreibt.
- − Der private Schlüssel ist ein neues Geheimnis: Backup nötig, sonst sind nur neue Prüfpunkte mit
  einem neuen Schlüssel möglich (alte bleiben mit dem alten öffentlichen Schlüssel prüfbar).
