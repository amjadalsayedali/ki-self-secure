# ADR-006: Live-Demo über Cloudflare Tunnel auf Amjads Server

**Status:** angenommen · **Datum:** 18.12.2026 (Review W8, W11; Info Amjad 18.12.)

## Kontext
Server: Arch Linux, Docker installierbar, Vodafone-Anschluss mit **wechselnder IPv4**. Feste IP + offene Ports + Let's Encrypt (v1-Plan mit Caddy) fällt damit aus. Domain vorhanden (`amjadalsayedali.de`), Subdomain frei wählbar.

## Entscheidung
- **Cloudflare Tunnel** (`cloudflared` als Container im Compose-Stack). Er baut nur **ausgehende** Verbindungen auf: kein Port am Router, IP-Wechsel egal, TLS-Zertifikat von Cloudflare.
- Öffentlicher Hostname, Vorschlag `kss.amjadalsayedali.de` (Amjad legt fest) ⇒ `http://gateway:8080`. Nur Pfad `/mcp/*` wird weitergeleitet, alles andere 404.
- Actuator auf Port 8082 und Postgres/Demo-Server nur im internen Docker-Netz; kein `ports:` außer im Dev-Compose.
- `TUNNEL_TOKEN` und alle Passwörter in `.env` (600), nie im Repo.
- Arch bleibt; ab 29.12. keine Systemupdates bis nach der Demo.

## Voraussetzung (Amjad, bis 22.12.)
- Domain `amjadalsayedali.de` muss bei Cloudflare als Zone verwaltet werden (Nameserver auf Cloudflare umstellen, kostenloser Plan reicht). Ohne das gibt es keinen Tunnel mit eigener Domain.
- Tunnel im Cloudflare-Dashboard anlegen, Token an DevOps (nicht per Chat, sondern direkt in `.env` auf dem Server).

## Alternativen
- *DynDNS + Portfreigabe + Caddy:* abhängig vom Router, offene Ports, IPv4-Wechsel stört Zertifikate/Clients.
- *Kleiner EU-VPS:* sauber, kostet aber Geld und braucht Amjads Entscheidung.
- *Rückfall:* lokale Demo + Video (wird am 30.12. ohnehin aufgenommen).

## Folgen
- + Keine offenen Ports, einfach, kostenlos.
- − Cloudflare terminiert TLS und sieht den Verkehr inkl. Agent-Token. Für Fake-Daten akzeptabel, offen benennen; bei echten Kunden eigene TLS-Terminierung oder Zero-Trust-Zugang.
- − Abhängigkeit von Cloudflare-Verfügbarkeit am Demo-Tag (Rückfall: Video).
