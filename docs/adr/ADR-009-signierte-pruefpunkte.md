# ADR-009: Signierte Prüfpunkte und signierter Export für das Audit-Log

**Status:** vorgeschlagen · **Datum:** 20.12.2026, überarbeitet 22.12.2026 nach dem Review von PR 21 (K1, W1) · **Bezug:** [ADR-004](ADR-004-speicher.md), [Bedrohungsmodell](../bedrohungsmodell.md) A4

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
2. **Schlüssel-ID.** `ed25519:` plus der volle SHA-256 (64 Hex-Zeichen) über die 32 Roh-Bytes des
   öffentlichen Schlüssels. Eine gekürzte ID wäre als Vertrauensanker zu schwach (Review W1). Diese ID wird außerhalb des Servers veröffentlicht (README, Website,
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
8. **Anker außerhalb der Datenbank (Review K1).** Ein Prüfpunkt schützt nur, solange er selbst in der
   Kette steht. Wer die Datenbank kontrolliert, könnte ihn samt allem danach löschen und neu schreiben,
   und das Gateway würde den gefälschten Kopf beim nächsten Prüfpunkt selbst signieren. Deshalb schreibt
   das Gateway nach jedem eigenen Prüfpunkt `(seq, entryHash)` in eine Datei auf einem eigenen Volume
   (`kss.audit.anchor-file`). Vor jedem neuen Prüfpunkt, auch beim Start, prüft es unter der
   Schreibsperre, ob die Kette diesen Eintrag mit genau diesem Hash noch enthält und von dort lückenlos
   bis zum Kopf läuft. Wenn nicht, signiert es nicht, loggt ERROR, meldet Health DOWN, und jeder weitere
   Audit-Eintrag scheitert: Aufrufe werden abgelehnt (Fail-Closed), beim Start startet das Gateway nicht.
   Fehlt die Datei und hat die Kette noch keinen eigenen Prüfpunkt (erster Start), beginnt der Anker
   mit dem ersten Prüfpunkt. Mit `kss.audit.signing.required=true` ist die Anker-Datei Pflicht; fehlt
   sie, obwohl die Kette schon eigene Prüfpunkte hat, ist das Volume verloren gegangen, und das Gateway
   signiert nicht und startet nicht. Erst ein Start mit `kss.audit.anchor-init=true` übernimmt den
   letzten eigenen Prüfpunkt der Kette als neuen Anker, nachdem der Betreiber die Kette gegen seinen
   letzten Export geprüft hat. Ohne `required` (lokal) geschieht das mit einem ERROR-Log. Der Anker
   wird nur vorwärts geschrieben (höhere `seq`). `audit verify`
   meldet einen Fehler, wenn die Kette den Anker nicht mehr enthält.
9. **Gelöschte spätere Prüfpunkte.** Nach einem Start mit Schlüssel (CONFIG_LOADED mit `auditKeyId`)
   ist eine Strecke von mehr als 2 × `checkpoint-every` Einträgen ohne gültigen Prüfpunkt ein Fehler, in
   `audit verify` und im Prüfskript. Längere Strecken nach einem Start ohne Schlüssel bleiben Warnungen.
   Diese Regel ist nur eine Heuristik und kein Schutz: Wer beim Neu-Hashen auch `auditKeyId` aus
   CONFIG_LOADED entfernt, macht aus dem Fehler eine Warnung. Den Angriff fangen der Anker im Gateway
   (Nr. 8) und der Vergleich mit einem früheren Export (Nr. 10).
10. **Externe Prüfung gegen Rückschritt.** `verify_audit_export.py --previous alter-export.jsonl` (oder
   `--expect-head SEQ:HASH`) verlangt, dass der neue Export den alten Kopf an derselben `seq` mit
   demselben Hash enthält. Ohne diesen Vergleich kann ein externer Prüfer ein Zurücksetzen nicht erkennen.
11. **Schlüsselwechsel.** Neuer Schlüssel per Konfiguration; alte öffentliche Schlüssel bleiben über
   `kss.audit.signing.trusted-public-key-files` für die Prüfung gültig.

## Alternativen
- *Signatur pro Eintrag:* 2 Signaturen pro Werkzeugaufruf, mehr Latenz und Speicher, kaum mehr Schutz,
  da ein Prüfpunkt alle Einträge davor über die Hash-Kette mit abdeckt.
- *Externer Zeitstempeldienst (RFC 3161) oder Transparenz-Log (Sigstore Rekor):* belegt zusätzlich den
  Zeitpunkt gegenüber Dritten, braucht aber Netz und einen fremden Dienst. Später als Option möglich.
- *Schlüssel im HSM/KMS:* sicherer, für die Zielgruppe (kleine Teams, selbst gehostet) zu schwer.

## Folgen
- \+ Wer nur die Datenbank kontrolliert, kann einen Eintrag nicht ändern, ohne dass der nächste
  Prüfpunkt oder `audit verify` es meldet. Zurücksetzen auf einen älteren Prüfpunkt und Abschneiden fallen
  über den Anker auf, solange das Anker-Volume erhalten bleibt. Das Gateway signiert dann nichts mehr
  und lehnt Aufrufe ab.
- \+ Ein signierter Export ist ohne Gateway und ohne Datenbank prüfbar; gegen einen früher außer Haus
  gesicherten Export (`--previous`) ist auch ein Zurücksetzen für Dritte nachweisbar.
- \+ Gleichstand mit Pipelock bei signierten Nachweisen (Plan, Phase 5).
- − Wer den Server samt privatem Schlüssel übernimmt, kann weiterhin alles neu schreiben und neu
  signieren. Dagegen hilft nur, Exporte oder Prüfpunkte regelmäßig außer Haus zu legen.
- − Einträge nach dem letzten Prüfpunkt (höchstens etwa `checkpoint-every`) kann ein Angreifer mit
  DB-Zugriff ändern oder abschneiden; das fällt erst beim nächsten Prüfpunkt auf. Wer auch das Anker-Volume
  löscht oder zurücksetzt (Host-Zugriff), umgeht den Anker; dann hilft nur der Vergleich mit einem
  früheren Export.
- − Ohne Anker-Datei (lokal, Quickstart) erkennt das Gateway ein Zurücksetzen nicht und würde den
  gefälschten Kopf signieren. Deshalb ist der Anker in Produktion Pflicht.
- − Der private Schlüssel ist ein neues Geheimnis: Backup nötig, sonst sind nur neue Prüfpunkte mit
  einem neuen Schlüssel möglich (alte bleiben mit dem alten öffentlichen Schlüssel prüfbar).
