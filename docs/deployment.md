# Deployment: Live-Demo über Cloudflare Tunnel

**Stand:** 20.12.2026 · **Rolle:** DevOps · **Grundlage:** [ADR-006](adr/ADR-006-deployment-cloudflare-tunnel.md), [architektur.md §6](architektur.md)

Diese Anleitung ist für Amjad: Sie beschreibt alles, was **du selbst** in Cloudflare, auf dem Server und in GitHub tun musst. Kein Schritt verlangt, dass du ein Passwort oder Token in einen Chat oder ein Ticket kopierst. Geheimnisse gehen nur an drei Orte: in `/srv/kss/.env` auf dem Server, in GitHub-Secrets und in deinen Passwortmanager.

Platzhalter, die du ersetzt, falls du andere Namen willst:

| Platzhalter | Vorschlag |
|---|---|
| Demo-Hostname | `kss.amjadalsayedali.de` |
| SSH-Hostname für das Deployment | `ssh-kss.amjadalsayedali.de` |
| Linux-Benutzer für Deployments | `deploy` |
| Verzeichnis auf dem Server | `/srv/kss` |

> Beide Hostnamen haben nur **eine** Ebene unter der Domain. Das kostenlose Cloudflare-Zertifikat deckt `*.amjadalsayedali.de` ab, aber nicht `ssh.kss.amjadalsayedali.de`.

---

## 1. Wie es zusammenhängt

```
Agent (Claude Code, naive-agent)
   │ HTTPS + Access-Service-Token + Agent-Token
   ▼
Cloudflare Edge ── Access prüft Service-Token ── nur Pfad ^/mcp/
   ║ Tunnel (vom Server aus aufgebaut, kein offener Port)
   ▼
cloudflared ──► gateway:8080 ──► demo-crm / demo-mail / postgres (internes Docker-Netz)

GitHub Actions (nach grüner CI auf main)
   │ ssh über "cloudflared access ssh" + Access-Service-Token
   ▼
cloudflared ──► sshd des Servers ──► Benutzer deploy, darf nur: kss-deploy <commit>
```

- **Zwei Schutzschichten für die Demo:** Cloudflare Access lässt nur Anfragen mit gültigem Service-Token durch. Dahinter prüft das Gateway das Agent-Token (`config/agents.yaml`). Ohne beides kommt niemand an die MCP-Schnittstelle.
- **Deployment ohne Root und ohne offene Ports:** GitHub Actions meldet sich per SSH-Schlüssel als `deploy` an. Dieser Schlüssel kann nur ein einziges Skript aufrufen, und das Skript nimmt nur Commits an, die auf `main` liegen.
- Ehrliche Grenze: `deploy` ist in der Gruppe `docker`. Wer beliebige Docker-Befehle ausführen kann, ist praktisch root. Deshalb ist die Shell für diesen Benutzer per `ForceCommand` gesperrt; die echte Grenze ist „nur `kss-deploy <sha>`“. Rootless Docker wäre der nächste Schritt nach der Demo.

Dateien im Repo:

| Datei | Zweck |
|---|---|
| `deploy/compose/docker-compose.prod.yml` | Produktions-Overlay: `cloudflared` (Version + Digest gepinnt), Profil `prod`, Speicher- und Log-Limits, keine `ports:` |
| `deploy/server/kss-deploy.sh` | Deploy-Skript (wird nach `/usr/local/bin/kss-deploy` kopiert) |
| `deploy/server/sshd-kss-deploy.conf` | sshd-Einschränkungen für `deploy` |
| `.github/workflows/deploy.yml` | Deploy nach grüner CI auf `main`, aus bis `DEPLOY_ENABLED=true` |

---

## 2. Cloudflare (Browser, ca. 30 Min. + Wartezeit DNS)

Die Menünamen ändern sich bei Cloudflare gelegentlich. Wenn ein Menü anders heißt, such im Dashboard nach dem fettgedruckten Begriff.

### 2.1 Domain zu Cloudflare (bis 22.12., ADR-006) — erledigt
**Stand 20.12.2026:** erledigt. Die Domain bleibt beim bisherigen Registrar (kein Umzug); dort sind nur
die Nameserver auf Cloudflare umgestellt. Eine öffentliche DNS-Abfrage zeigt `dee.ns.cloudflare.com` und
`doug.ns.cloudflare.com`, und `kss.amjadalsayedali.de` zeigt schon auf Cloudflare-Adressen. Ein
Registrar-Umzug zu Cloudflare ist für den Tunnel nicht nötig. Die Schritte unten bleiben als Referenz.

1. Im Cloudflare-Dashboard **Add a domain** → `amjadalsayedali.de` → **Free**-Plan.
2. Cloudflare liest die bestehenden DNS-Einträge ein. **Vergleiche sie mit denen beim bisherigen Anbieter**, vor allem `MX`, `TXT` (SPF/DKIM) und die Website. Fehlt etwas, kommt danach keine Mail mehr an.
3. Beim Domain-Registrar die beiden angezeigten Cloudflare-**Nameserver** eintragen. DNSSEC beim Registrar vorher ausschalten, falls aktiv.
4. Warten, bis die Zone **Active** ist (Minuten bis 24 h; Cloudflare schickt eine Mail).

### 2.2 Zero Trust einrichten
1. Im Dashboard **Zero Trust** öffnen, einen Team-Namen wählen, **Free**-Plan (bis 50 Nutzer). Cloudflare fragt dabei unter Umständen eine Zahlungsmethode ab; der Free-Plan kostet trotzdem nichts.

### 2.3 Service-Tokens anlegen
**Access → Service credentials → Service Tokens → Create Service Token**, zweimal:

| Name | Laufzeit | Wofür |
|---|---|---|
| `kss-agent` | 1 Jahr | Agents (Claude Code, naive-agent) bei der Demo |
| `kss-deploy-gha` | 1 Jahr | GitHub Actions beim Deployment |

Client-ID und Client-Secret werden **nur einmal** angezeigt. Sofort in deinen Passwortmanager legen.

### 2.4 Access-Anwendungen anlegen (vor den Routen!)
Erst die Anwendungen, dann die Routen in 2.6. Andernfalls wäre der SSH-Zugang für ein paar Minuten ohne Access-Prüfung erreichbar.

**Access → Applications → Add an application → Self-hosted**, zweimal:

| Anwendung | Hostname | Policy |
|---|---|---|
| `kss-mcp` | `kss.amjadalsayedali.de` | Action **Service Auth**, Include **Service Token** = `kss-agent` |
| `kss-ssh` | `ssh-kss.amjadalsayedali.de` | Action **Service Auth**, Include **Service Token** = `kss-deploy-gha` |

Optional für `kss-mcp`: eine zweite Policy mit Action **Allow**, Include **Emails** = deine Adresse. Dann kommst du auch im Browser per Einmal-PIN durch.

### 2.4a Wildcard-DNS und Worker-Routen der Zone (Stand 21.12.2026)
In der Zone gibt es Einträge, die sonst auch die Demo-Hostnamen erfassen:

| Was | Wirkung auf `kss` und `ssh-kss` | Was zu tun ist |
|---|---|---|
| Proxied Wildcard-A-Eintrag `*.amjadalsayedali.de` | Ohne eigenen Eintrag zeigen beide Namen dorthin | Nichts löschen: Die Route in 2.6 legt für jeden Namen einen eigenen CNAME auf den Tunnel an, und ein konkreter Eintrag hat Vorrang vor der Wildcard |
| Worker-Routen `*.amjadalsayedali.de/*` und `amjadalsayedali.de/*` → Script `swebsite-failover` | Der Worker beantwortet auch Anfragen an `kss` und `ssh-kss` (die Seite „Temporarily unavailable“, HTTP 503) | Unter **Workers Routes** zwei spezifischere Routen `kss.amjadalsayedali.de/*` und `ssh-kss.amjadalsayedali.de/*` mit Worker **None** anlegen. Die spezifischere Route gewinnt, die Anfrage geht dann an den Tunnel |

Test nach 2.4 bis 2.6: `curl -s -o /dev/null -w '%{http_code}\n' https://kss.amjadalsayedali.de/mcp/crm` liefert `403` oder eine Weiterleitung zum Access-Login, aber nicht mehr die 503-Seite des Workers.

### 2.5 Tunnel anlegen
1. **Networks → Tunnels** (neu: **Networking → Tunnels**) → **Create a tunnel** → **Cloudflared** → Name `kss-demo`.
2. Als Umgebung **Docker** wählen. Cloudflare zeigt einen Befehl `docker run … --token eyJ…`. **Nicht ausführen.** Nur den Teil nach `--token` brauchst du; er kommt in 3.4 direkt auf dem Server in die `.env`.

### 2.6 Routen (Published applications) des Tunnels
Im Tunnel unter **Routes / Public Hostname → Add**:

| Hostname | Path | Service |
|---|---|---|
| `kss.amjadalsayedali.de` | `^/mcp/` | **HTTP** `gateway:8080` |
| `ssh-kss.amjadalsayedali.de` | leer | **SSH** `host.docker.internal:22` |

Alles andere beantwortet der Tunnel mit 404 (Standardregel). Der Actuator (Port 8082) und die Datenbank sind nicht als Route eingetragen und damit von außen nicht erreichbar.

---

## 3. Server (Arch Linux, als dein normaler Benutzer mit sudo)

### 3.1 Pakete
```bash
sudo pacman -S --needed docker docker-compose docker-buildx git openssh
sudo systemctl enable --now docker sshd
```

### 3.2 Benutzer `deploy` und Verzeichnis
```bash
sudo useradd --create-home --shell /bin/bash deploy
sudo passwd --lock deploy                 # kein Passwort-Login
sudo usermod -aG docker deploy
sudo install -d -o deploy -g deploy -m 700 /srv/kss
```

### 3.3 Repository auf den Server (Lese-Schlüssel, das Repo ist privat)
```bash
sudo -iu deploy ssh-keygen -t ed25519 -N '' -C kss-server-readonly -f /home/deploy/.ssh/github_ro
sudo cat /home/deploy/.ssh/github_ro.pub
```
Den ausgegebenen **öffentlichen** Schlüssel in GitHub eintragen: Repo **Settings → Deploy keys → Add deploy key**, Titel `kss-server`, **„Allow write access“ nicht anhaken**.

```bash
sudo -iu deploy bash -c 'cat >> ~/.ssh/config <<EOF
Host github.com
  IdentityFile ~/.ssh/github_ro
  IdentitiesOnly yes
EOF
ssh-keyscan -t ed25519 github.com >> ~/.ssh/known_hosts
ssh-keygen -lf ~/.ssh/known_hosts'
```
Den angezeigten Fingerabdruck mit GitHubs veröffentlichtem vergleichen (GitHub Docs, Seite „GitHub's SSH key fingerprints“, Zeile ED25519). Dann:

```bash
sudo -iu deploy git clone git@github.com:amjadalsayedali/ki-self-secure.git /srv/kss/app
```

### 3.4 Geheimnisse: `/srv/kss/.env`
```bash
sudo -iu deploy bash -c 'umask 077; {
  echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
  echo "KSS_DB_OWNER_PASSWORD=$(openssl rand -hex 24)"
  echo "KSS_DB_APP_PASSWORD=$(openssl rand -hex 24)"
  echo "KSS_AGENTS_FILE=/srv/kss/agents.yaml"
  echo "KSS_AUDIT_KEY_DIR=/srv/kss/keys"
  echo "TUNNEL_TOKEN="
} > /srv/kss/.env'
sudo -u deploy nano /srv/kss/.env          # Tunnel-Token aus 2.5 hinter TUNNEL_TOKEN= einfügen
sudo ls -l /srv/kss/.env                    # muss -rw------- deploy deploy sein
```

### 3.5 Agent-Token für die Demo
Das Token selbst bleibt bei dir (Passwortmanager). Auf den Server kommt nur der Hash.
```bash
token=$(openssl rand -hex 32)
echo "Agent-Token (in den Passwortmanager): $token"
hash=$(printf %s "$token" | sha256sum | cut -d' ' -f1)
sudo -u deploy tee /srv/kss/agents.yaml >/dev/null <<EOF
agents:
  - id: support-bot
    tokenSha256: $hash
EOF
sudo chmod 644 /srv/kss/agents.yaml        # der Gateway-Container liest sie als anderer Benutzer
unset token
```
`support-bot` passt zu `config/policies/support-bot.yaml`. Weitere Agents bekommen eigene Zeilen und eigene Policy-Dateien.

### 3.5a Signierschlüssel für das Audit-Log (ADR-009)
Das Gateway signiert die Audit-Kette mit Ed25519 und startet in Produktion ohne Schlüssel nicht.
Der private Schlüssel bleibt auf dem Server und in deinem Backup, nie im Repo oder in der Datenbank.
```bash
sudo install -d -o deploy -g deploy -m 700 /srv/kss/keys
sudo -iu deploy bash -c 'cd /srv/kss/keys && umask 077 \
  && openssl genpkey -algorithm ed25519 -out audit-signing.pem \
  && openssl pkey -in audit-signing.pem -pubout -out audit-signing.pub.pem \
  && chmod 444 audit-signing.pem audit-signing.pub.pem'
```
- `444` ist Absicht: Der Container läuft als eigener Benutzer und muss die Datei lesen. Auf dem Host
  schützt das Verzeichnis (`700`, nur `deploy` und root) den Schlüssel; Docker legt die Dateien einzeln
  und schreibgeschützt in den Container.
- **Backup:** `audit-signing.pem` verschlüsselt in den Passwortmanager (als Dateianhang). Geht er
  verloren, erzeugst du einen neuen; alte Prüfpunkte bleiben mit dem alten öffentlichen Schlüssel prüfbar.
- **Anker:** Das Gateway hält Sequenznummer und Hash seines letzten Prüfpunkts im Docker-Volume
  `kss_audit-anchor` (`/var/lib/kss/audit-anchor`) und prüft vor jeder Signatur, ob die Datenbank ihn noch
  enthält. Das Volume nie zusammen mit der Datenbank löschen. Meldet das Gateway „AUDIT CHAIN TAMPERED“
  (Health DOWN, alle Aufrufe abgelehnt), nichts neu starten oder zurücksetzen: Export sichern
  (`audit export`), mit dem letzten außer Haus gesicherten Export vergleichen (`--previous`) und erst dann
  entscheiden. Meldet es, dass die Anker-Datei fehlt, obwohl die Kette schon eigene Prüfpunkte hat, ist
  das Volume verloren gegangen: Kette wie oben gegen den letzten Export prüfen, dann genau einmal mit
  `KSS_AUDIT_ANCHOR_INIT=true` in `.env` starten und die Zeile danach wieder entfernen.
- Nach dem ersten Start (3.9) die **Schlüssel-ID** (voller Fingerabdruck, `ed25519:` + 64 Hex-Zeichen)
  anzeigen und veröffentlichen (README, Website):
  ```bash
  sudo -iu deploy docker compose -p kss exec -T gateway java -jar /app/app.jar audit public-key
  ```

### 3.6 Deploy-Skript und sshd
```bash
cd /srv/kss/app
sudo install -o root -g root -m 755 deploy/server/kss-deploy.sh /usr/local/bin/kss-deploy
sudo install -o root -g root -m 644 deploy/server/sshd-kss-deploy.conf /etc/ssh/sshd_config.d/50-kss-deploy.conf
grep -n '^Include' /etc/ssh/sshd_config  # muss sshd_config.d/*.conf einbinden; sonst die Zeile ergänzen
sudo sshd -t && sudo systemctl reload sshd
```
Das Skript liegt root-eigen außerhalb des Repos. Ein Commit kann es also nicht verändern. Nach Änderungen an `deploy/server/` den `install`-Befehl erneut ausführen.

### 3.7 SSH-Schlüssel für GitHub Actions
```bash
cd "$(mktemp -d)"
ssh-keygen -t ed25519 -N '' -C gha-deploy -f gha_deploy
echo "restrict,command=\"/usr/local/bin/kss-deploy\" $(cat gha_deploy.pub)" | \
  sudo -u deploy tee -a /home/deploy/.ssh/authorized_keys >/dev/null
sudo chmod 600 /home/deploy/.ssh/authorized_keys
awk '{print "ssh-kss.amjadalsayedali.de", $1, $2}' /etc/ssh/ssh_host_ed25519_key.pub > known_hosts_entry
```
`gha_deploy` (privat) und `known_hosts_entry` brauchst du gleich in Abschnitt 4. Danach: `shred -u gha_deploy`.

### 3.8 Firewall
Ist `nftables`, `iptables` oder `ufw` aktiv, muss SSH aus den Docker-Netzen erlaubt sein (`172.16.0.0/12` → Port 22). Am Router wird **nichts** freigegeben. Test:
```bash
docker run --rm --add-host host.docker.internal:host-gateway alpine \
  sh -c 'nc -zvw3 host.docker.internal 22'
```
Erwartet: `open`.

### 3.9 Erster Start von Hand
```bash
sudo -iu deploy kss-deploy "$(git -C /srv/kss/app rev-parse origin/main)"
```
Der erste Lauf baut alle Images (einige Minuten). Am Ende stehen alle Dienste auf `healthy`, auch `cloudflared`. Im Cloudflare-Dashboard steht der Tunnel dann auf **Healthy**.

Hinweis: In `config/pins.yaml` stehen noch keine Fingerabdrücke. Ohne Pins zeigt das Gateway im Profil `prod` keine Werkzeuge an (Fail-Closed). Die Pins werden mit `pin snapshot` erzeugt und ins Repo committet. Das ist Teil von T-11.

---

## 4. GitHub (Browser)

Repo **Settings → Environments → New environment** `production`:
- **Deployment branches and tags:** „Selected branches“ → `main`.
- **Environment secrets:**

| Secret | Inhalt |
|---|---|
| `DEPLOY_SSH_KEY` | Inhalt der Datei `gha_deploy` (privater Schlüssel aus 3.7) |
| `DEPLOY_KNOWN_HOSTS` | Inhalt von `known_hosts_entry` aus 3.7 |
| `CF_ACCESS_CLIENT_ID` | Client-ID von `kss-deploy-gha` |
| `CF_ACCESS_CLIENT_SECRET` | Client-Secret von `kss-deploy-gha` |

- **Environment variables:** `DEPLOY_SSH_HOST` = `ssh-kss.amjadalsayedali.de`, `DEPLOY_SSH_USER` = `deploy`.

Zuletzt **Settings → Secrets and variables → Actions → Variables** (Repository-Ebene, nicht Environment): `DEPLOY_ENABLED` = `true`. Vorher läuft der Deploy-Workflow nicht.

Ab jetzt: Jeder Push auf `main` mit grüner CI wird ausgerollt. Manuell geht es unter **Actions → Deploy → Run workflow** (Branch `main`).

Hinweis: „Required reviewers“ für das Environment gibt es bei privaten Repos nur in bezahlten GitHub-Plänen. Wird das Repo öffentlich, lohnt es sich, dich als Reviewer einzutragen. Dann wartet jeder Deploy auf deine Freigabe.

---

## 5. Prüfen

```bash
H=https://kss.amjadalsayedali.de
curl -s -o /dev/null -w '%{http_code}\n' $H/mcp/crm                     # 403 (Access blockt ohne Service-Token)
curl -s -o /dev/null -w '%{http_code}\n' $H/actuator/health             # 403 (Access), dahinter 404
curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  -H "CF-Access-Client-Id: $CF_ID" -H "CF-Access-Client-Secret: $CF_SECRET" \
  $H/mcp/crm                                                            # 401 (Gateway: kein Agent-Token)
```

Claude Code gegen die Live-Demo (Werte aus dem Passwortmanager, nicht in Dateien im Repo):
```bash
claude mcp add --transport http crm https://kss.amjadalsayedali.de/mcp/crm \
  --header "Authorization: Bearer $KSS_TOKEN" \
  --header "CF-Access-Client-Id: $CF_ID" \
  --header "CF-Access-Client-Secret: $CF_SECRET"
```

---

### Audit-Nachweis prüfen (ADR-009)
```bash
sudo -iu deploy docker compose -p kss exec -T gateway java -jar /app/app.jar audit verify
sudo -iu deploy docker compose -p kss exec -T gateway java -jar /app/app.jar audit export > audit-$(date +%F).jsonl
python3 scripts/verify_audit_export.py audit-$(date +%F).jsonl --public-key /srv/kss/keys/audit-signing.pub.pem \
  --previous <letzter außer Haus gesicherter Export>
```
`verify` meldet `signed: N valid checkpoints` und den Anker. Den Export kann jeder ohne Gateway prüfen,
der den öffentlichen Fingerabdruck kennt (`--key-id ed25519:<64 Hex-Zeichen>`). Exporte regelmäßig
(z. B. wöchentlich) außer Haus ablegen und jeden neuen mit `--previous` gegen den letzten prüfen: Nur so
ist auch für Dritte nachweisbar, dass das Protokoll nicht zurückgesetzt wurde.

---

## 6. Betrieb

| Aufgabe | Befehl / Ort |
|---|---|
| Status | `sudo -iu deploy docker compose -p kss ps` |
| Logs | `sudo -iu deploy docker compose -p kss logs -f gateway cloudflared` |
| Rollback | `sudo -iu deploy kss-deploy <älterer Commit auf main>`, oder Actions → Deploy auf einem älteren Lauf erneut starten |
| Deploy-Historie | `/srv/kss/deploy.log` |
| Audit-Signierschlüssel wechseln | alten öffentlichen Schlüssel als `audit-signing-<datum>.pub.pem` aufheben, neues Paar wie in 3.5a erzeugen, dann `kss-deploy <aktueller sha>`. Ältere Exporte prüfst du mit beiden Schlüsseln: `verify_audit_export.py … --public-key alt.pub.pem --public-key neu.pub.pem` (ADR-009 Nr. 8) |
| Tunnel-Token wechseln | Dashboard: Tunnel → **Refresh token**, neuen Wert in `/srv/kss/.env`, dann `kss-deploy <aktueller sha>` |
| Zugang sofort sperren | Access-Anwendung `kss-mcp` oder Service-Token `kss-agent` im Dashboard widerrufen |
| Agent-Token wechseln | neuen Hash in `/srv/kss/agents.yaml`, dann `kss-deploy <aktueller sha>` |
| Demo-Schalter (Rug Pull, Outbox) | Nur für die Live-Demo: `CRM_ADMIN_ENABLED=true` / `MAIL_ADMIN_ENABLED=true` nur in `/srv/kss/.env` setzen, dann `kss-deploy <aktueller sha>`. `docker-compose.prod.yml` reicht beide Variablen an die Container durch (Standard `false`); die Compose-Datei auf dem Server nicht von Hand ändern, `kss-deploy` überschreibt sie. Die Endpunkte `/admin/*` haben **kein Token**; sie sind nur im internen Docker-Netz erreichbar (`docker compose -p kss exec demo-crm wget …`), nie über den Tunnel. Nach der Demo wieder ausschalten. |

Ab **29.12.** keine Arch-Systemupdates bis nach der Demo (ADR-006). `cloudflared` wird nur bewusst über eine neue Version und einen neuen Digest in `docker-compose.prod.yml` aktualisiert.

## 7. Offene Punkte

- ~~naive-agent kann keine zusätzlichen Header senden~~ erledigt (PR #10): `CF_ACCESS_CLIENT_ID`/`CF_ACCESS_CLIENT_SECRET` setzen, siehe `naive-agent/README.md`.
- ~~Pins für `crm` und `mail`~~ erledigt (PR #10, #13), stehen in `config/pins.yaml`.
- **Beobachtung 20./21.12.2026:** `https://kss.amjadalsayedali.de/mcp/crm` liefert die Seite „Temporarily unavailable“ (HTTP 503) **ohne** Access-Anmeldung. Ursache laut Lesecheck im Konto: Zero Trust/Access ist noch nicht aktiviert, es gibt noch keinen Tunnel, und die Wildcard-Worker-Route `swebsite-failover` beantwortet den Namen (siehe 2.4a).
- Cloudflare sieht den Verkehr im Klartext (TLS endet am Edge). Für Fake-Daten akzeptabel, offen benennen (ADR-006).
