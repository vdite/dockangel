<img src="assets/icon.png" alt="" width="96" align="right">

# DockAngel

[English](README.md) · **Deutsch**

Selbst gehosteter Sicherheits-Wächter für deine Docker-Apps, angelehnt an Tools wie aikido.dev. Er prüft täglich deine laufenden Container und neue Images, bevor du sie einspielst:

- **Schwachstellen (CVEs):** Scannt täglich alle Images deiner laufenden Container mit [Trivy](https://github.com/aquasecurity/trivy) und meldet nur, was **neu** relevant geworden ist (kein tägliches Wiederholen alter Funde).
- **Updates vorab prüfen:** DockAngel bemerkt neue Images (gleiches Tag mit neuem Image oder neuere GitHub-Release) und zeigt sie in der Übersicht an. **Neues Image prüfen** lädt das Image in einen temporären Ordner, scannt es mit Trivy und ClamAV, vergleicht es mit der laufenden Version und löscht es wieder, bevor du aktualisierst. In Docker landet nichts.
- **Malware bei Updates:** Neue Images scannt **ClamAV** komplett: auf Wunsch schon vor dem Update (oder automatisch mit `UPDATE_AUTO_SCAN=true`), sonst sobald der Container das neue Image bekommt (Watchtower, `docker compose pull && up -d`, neue App).
- **Bekannte Schadpakete:** Installierte npm-/PyPI-/RubyGems-/crates-/NuGet-Pakete werden mit der [OSV](https://osv.dev)-Datenbank bekannter Schadpakete (`MAL-…`) abgeglichen. Das deckt Supply-Chain-Angriffe ab, die ClamAV meist nicht erkennt.
- **Python-Lücken früher sehen:** Python-Pakete werden zusätzlich mit den Lücken in OSV abgeglichen (PyPA-Datenbank). Dort stehen neue Lücken oft Tage, bevor sie in der Trivy-Datenbank ankommen, zum Beispiel die [orjson-Lücken vom Dezember 2026](https://osv.dev/vulnerability/PYSEC-2026-4406). Doppelte Einträge werden über die CVE-Nummer zusammengeführt.
- **Priorisierung:** Lücken, die laut [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) aktiv ausgenutzt werden, werden hervorgehoben und immer gemeldet. Images mit Basis-OS ohne Sicherheitsupdates (End of Life) werden markiert.
- **Vorher/Nachher bei Updates:** „durch das Update: +3 neu, −9 behoben“.
- **Benachrichtigungen per Pushover und/oder E-Mail (SMTP)**, eingerichtet direkt im Dashboard, mit Testnachricht. Malware-Funde gehen bei Pushover mit hoher Priorität raus.
- **Dashboard** mit Übersicht pro Compose-Projekt, Detailseite je Container, Filtern (ab High, nur mit Fix, KEV), einer Suche nach CVE-Nummer oder Paketname über alle Container und Einstellungsseite. Dort steht auch, wie alt die Trivy-Datenbank, die ClamAV-Signaturen und der KEV-Katalog sind.
- **Risiko pro Container akzeptieren:** Für Altlasten, die sich nicht ohne Bruch aktualisieren lassen, meldet DockAngel dann nur noch Malware und neu aktiv ausgenutzte Lücken und lässt sie aus den Summen heraus.
- **KI-Assistent (MCP):** Claude Code & Co. können die Ergebnisse direkt abfragen und mit dir bewerten.

> ClamAV allein findet keine Schwachstellen, nur Malware-Signaturen. Deshalb ist für die CVEs Trivy dabei.

> **Sprache:** Dashboard, Benachrichtigungen und Kommandozeile gibt es auf Deutsch und Englisch (`LANGUAGE=de` oder `en`). Log-Meldungen sind immer Englisch.

## So sieht es aus

**Übersicht:** alle Container nach App gruppiert, mit Schwachstellen je Schweregrad, verfügbaren Fixes, aktiv ausgenutzten Lücken (KEV) und Malware-Status.

![DockAngel-Übersicht mit allen Containern, Schwachstellen und Malware-Status](assets/screenshots/uebersicht.png)

**Container-Detail:** Malware-Scans mit Umfang und Signaturen, darunter alle Lücken mit Paket, installierter und behobener Version, filterbar nach Schweregrad, Fix und KEV.

![DockAngel-Detailseite eines Containers mit Malware-Scan und Schwachstellenliste](assets/screenshots/container.png)

**Update-Prüfung:** Für einen Container mit Version 1.3.1 hat DockAngel die 1.3.2 gefunden. **Neues Image prüfen** hat sie vor dem Update gescannt: ClamAV sauber, 3 Lücken behoben, keine neue.

![DockAngel-Update-Karte: neue Version gefunden und vor dem Einspielen geprüft](assets/screenshots/update.png)

## Aufbau

```
 Docker-Host
 ┌──────────────────────────────────────────────────────────────────┐
 │  /var/run/docker.sock                                            │
 │        │ (ro)                                                    │
 │  ┌─────▼──────────┐  eigenes Netz    ┌──────────────────────────┐│
 │  │ socket-proxy   │◄─────────────────│ dockangel                ││
 │  │ nur GET-Zugriff│  Liste, Events,  │  ├ Trivy  (CVE-Scan)     ││
 │  └────────────────┘  Export, Images  │  ├ clamd  (bei Bedarf)   ││
 │                                      │  ├ SQLite (/data)        ││
 │                                      │  └ Dashboard :8080       ││
 │                                      └───────────┬──────────────┘│
 └──────────────────────────────────────────────────┼───────────────┘
                                                    ▼
                         Trivy-DB, ClamAV-Signaturen, KEV, OSV, Pushover/SMTP
```

Der Malware-Scan liest das Dateisystem des Containers per `docker export` als Stream und schickt jede Datei an clamd. Dabei wird nichts auf die Platte entpackt. clamd läuft nur während eines Scans (spart ~1 GB RAM im Leerlauf).

## Installation

Das fertige Image für amd64 und arm64 liegt unter `ghcr.io/vdite/dockangel:latest`. Es wird jeden Montag neu gebaut, damit Sicherheitsupdates der Basis-Images ankommen. Für Versionen gibt es zusätzlich Tags wie `0.1.4`.

In allen Varianten gilt: **ein eigenes Dashboard-Passwort setzen.** Mit dem Platzhalter `CHANGE-ME` aus den Vorlagen startet DockAngel absichtlich nicht.

Beim ersten Start lädt DockAngel die Trivy-Datenbank (~1,8 GB) und die ClamAV-Signaturen (~110 MB) und scannt alle laufenden Container einmal komplett. Danach kommt eine Zusammenfassung „DockAngel aktiv – N Container geprüft“. Den Fortschritt zeigen das Dashboard oben rechts und die Container-Logs von `dockangel`.

### ZimaOS / CasaOS

1. [`zimaos.docker-compose.yml`](zimaos.docker-compose.yml) herunterladen, `DASHBOARD_PASSWORD` ändern und `LANGUAGE: de` setzen. Optional auch `DASHBOARD_URL` (für Links in Benachrichtigungen) und den Port `8091` anpassen.
2. App Store → *Benutzerdefinierte App* → **Import** → Datei auswählen → installieren.
3. `http://<zimaos>:8091` öffnen, Benutzer `admin`, dann unter **Einstellungen** Pushover und/oder E-Mail eintragen.

Die Datei berücksichtigt die Eigenheiten des ZimaOS-Imports: feste Werte statt `${VARIABLEN}`, ein gemeinsames Netzwerk für alle Dienste und Containernamen als Hostnamen. Die Daten liegen in `/DATA/AppData/dockangel`. Updates zeigt ZimaOS selbst an („Image-Update verfügbar“).

### Portainer

1. *Stacks* → *Add stack* → Name `dockangel` → Inhalt von [`portainer-stack.yml`](portainer-stack.yml) in den Web editor.
2. Darunter bei *Environment variables* → *Advanced mode* den Inhalt von [`portainer.env.example`](portainer.env.example) einfügen und anpassen (`NAME=Wert`-Zeilen, ohne Einrückung). Mindestens `DASHBOARD_PASSWORD` ändern, für Deutsch `LANGUAGE=de`. Die ausgefüllte Fassung enthält dein Passwort, sie gehört nicht ins Git.
3. *Deploy the stack*. Dashboard: `http://<server>:8091`.
4. Im Dashboard unter **Einstellungen** Pushover und/oder E-Mail eintragen → **Speichern & Testnachricht senden**.

**Update:** *Stacks* → `dockangel` → *Update the stack* mit „Re-pull image“. Ist eine neue Einstellung dazugekommen, auch die YAML durch die aktuelle `portainer-stack.yml` ersetzen. Sonst kommt die Variable nicht im Container an, selbst wenn sie unten eingetragen ist. Die laufende Version steht oben rechts im Dashboard.

### docker compose

```bash
cp .env.example .env && nano .env
docker compose up -d            # zieht ghcr.io/vdite/dockangel:latest
# oder selbst bauen:
docker compose up -d --build
```

Das Dashboard ist dann nur auf dem Host selbst erreichbar (`http://127.0.0.1:8080`). Für Zugriff aus dem LAN in `.env` `DASHBOARD_BIND=0.0.0.0` und `DASHBOARD_PASSWORD` setzen.

### Ohne Registry (Image-Archiv für Portainer)

Wer das Image selbst bauen und per Portainer importieren möchte, muss auf die Architektur des Servers achten (Mac = arm64, die meisten NAS/Mini-PCs = amd64):

```bash
docker buildx build --platform linux/amd64 --provenance=false --sbom=false -t dockangel:test --load .
docker save --platform linux/amd64 dockangel:test -o dockangel-amd64.tar
```

In Portainer dann *Images* → **Import** → `dockangel-amd64.tar` hochladen (nicht „Build a new image“), und in der env `DOCKANGEL_IMAGE=dockangel:test` setzen.

## Benachrichtigungen

Eingerichtet wird im Dashboard unter **Einstellungen**:

- **Pushover:** API-Token einer eigenen Pushover-Anwendung und dein User-Key. Malware-Funde kommen mit Priorität „hoch“ (umgeht Ruhezeiten). Lange Meldungen werden auf 1.024 Zeichen gekürzt; der Link führt ins Dashboard (dafür `DASHBOARD_URL` setzen).
- **E-Mail (SMTP):** Server, Port, Verschlüsselung (STARTTLS/SSL/keine), Benutzer, Passwort, Absender und Empfänger (kommagetrennt).

Gespeicherte Passwörter und Tokens werden nie wieder angezeigt („gespeichert – leer lassen zum Behalten“). Die Seite zeigt pro Kanal, ob der letzte Versand geklappt hat. Optional lassen sich `PUSHOVER_*`/`SMTP_*` in der env vorbelegen. Das wird nur beim allerersten Start übernommen, danach gilt das Dashboard.

Das Dashboard zeigt, welche Lücken deine Infrastruktur hat, und enthält die Zugangsdaten für Pushover/SMTP. Es gehört deshalb hinter ein Passwort und nie direkt ins Internet.

## KI-Assistent anbinden (MCP)

DockAngel hat einen eingebauten [MCP](https://modelcontextprotocol.io)-Endpunkt. Damit kann ein KI-Assistent wie Claude Code die Ergebnisse direkt abfragen und mit dir bewerten, ohne Screenshots.

1. In der env ein Token setzen, mindestens 24 Zeichen: `MCP_TOKEN=$(openssl rand -hex 32)`. Ohne Token ist `/mcp` aus.
2. In Claude Code einmalig eintragen:

   ```bash
   claude mcp add --transport http dockangel http://<server>:8091/mcp \
     --header "Authorization: Bearer <MCP_TOKEN>"
   ```

3. Danach z. B. fragen: „Welche meiner Container haben aktiv ausgenutzte Lücken, und was davon kann ich selbst beheben?“

So sieht eine Auswertung in Claude Code aus, mit den Daten, die es per MCP vom Server abgefragt hat:

![Claude Code bewertet die DockAngel-Ergebnisse und priorisiert die aktiv ausgenutzten Lücken](assets/screenshots/mcp.png)

| Werkzeug | Zweck |
|---|---|
| `get_overview` | Status und alle Container mit Zählern, Basis-OS, Risiko-Akzeptanz, letzten Scans |
| `get_container` | Details, Malware-Scans mit Funden, wichtigste Lücken, Aktivität |
| `list_findings` | Funde eines Containers, filterbar (Schweregrad, nur mit Fix, KEV, Art) |
| `find_vulnerability` | Welche Container von einer CVE oder einem Paket betroffen sind |
| `get_activity` | Aktivitätsprotokoll |
| `scan_update` | Neues Image vor dem Update prüfen (Download, Trivy, ClamAV) |
| `trigger_scan` | Scan anstoßen |

Das Token gibt nur Lesezugriff auf die Scan-Ergebnisse. Pushover- und SMTP-Zugangsdaten gibt der Endpunkt nie heraus. Der Endpunkt nimmt nur Anfragen mit Token und JSON an. Browser-Anfragen von fremden Seiten lehnt er ab.

Paketnamen, Dateipfade und Titel stammen aus den gescannten Images. Ein manipuliertes Image könnte darin Text unterbringen, der wie eine Anweisung an die KI aussieht. DockAngel weist den Assistenten darauf hin, diese Inhalte nur als Daten zu behandeln.

## Was passiert wann

| Auslöser | CVE-Scan (Trivy) | Malware (ClamAV) | Schadpakete (OSV) | Meldung |
|---|---|---|---|---|
| Erster Start | alle Images | alle Container¹ | ja | eine Zusammenfassung |
| Container mit neuem Image / neuer Container (sofort per Docker-Event, spätestens nach `RECONCILE_MINUTES`) | ja | ja | ja | pro Update-Welle eine Meldung, auch „alles sauber“² |
| Täglich um `VULN_SCAN_TIMES` | alle Images, mit frischer Datenbank | Container, deren letzter Scan älter als `MALWARE_RESCAN_DAYS` ist | ja | nur wenn etwas **neu** relevant ist |
| `docker exec dockangel python -m dockangel scan [--malware] [name…]` | ja | mit `--malware` | ja | immer |

¹ abschaltbar mit `MALWARE_INITIAL_SCAN=false` · ² abschaltbar mit `NOTIFY_CLEAN_UPDATES=false`

**„Relevant“** heißt: Schweregrad ≥ `NOTIFY_MIN_SEVERITY` (Standard HIGH), oder aktiv ausgenutzt (KEV), oder ein bekanntes Schadpaket. Gemeldet wird ein Fund genau dann, wenn er neu relevant wird. Das kann ein neues Image sein, eine neu veröffentlichte CVE, eine Hochstufung oder eine Aufnahme in den KEV-Katalog.

Mehrere Updates kurz hintereinander (z. B. Watchtower um 4 Uhr) werden zu einer Meldung gebündelt (`DEBOUNCE_SECONDS`).

## Updates vorab prüfen

Nach dem Tagesscan sucht DockAngel nach neuen Images, ohne etwas herunterzuladen:

- **Gleiches Tag, neues Image:** Das Tag (z. B. `latest` oder `16-alpine`) zeigt in der Registry auf ein anderes Image.
- **Neuere Version:** Das Label `org.opencontainers.image.source` im Image nennt das GitHub-Repository. Gibt es dort eine neuere Release und das passende Image in der Registry, bietet DockAngel es an. Eine neue Hauptversion wird markiert, zusätzlich gibt es die neueste Version deiner aktuellen Hauptversion.

Die Übersicht zeigt dann ⬆ mit der Version, und pro neuer Version kommt eine Meldung. Auf der Detailseite des Containers lädt **Neues Image prüfen** das Image einmal in einen temporären Ordner, prüft jeden Layer gegen seine Prüfsumme, scannt es mit Trivy und ClamAV und löscht es wieder. In Docker landet nichts, der Socket-Proxy bleibt rein lesend. Das Ergebnis vergleicht das neue Image mit dem laufenden: Malware, behobene und neue Lücken sowie neu aktiv ausgenutzte.

**Jetzt prüfen** unter Einstellungen → Updates startet die Suche sofort, statt auf den nächsten Tagesscan zu warten.

Spielst du das Update danach ein, erkennt DockAngel das geprüfte Image am Digest und übernimmt das Malware-Ergebnis, statt neu zu scannen. Mit `UPDATE_AUTO_SCAN=true` werden neue Images automatisch geprüft. Lokal gebaute Images ohne Registry fragt DockAngel nie ab, private Image-Namen verlassen deinen Server also nicht.

## Risiko akzeptieren (Altlasten)

Manche Apps lassen sich nicht ohne Bruch aktualisieren oder bringen einen kompletten Browser mit Tausenden CVEs mit. Auf der Detailseite des Containers ändert **Risiko akzeptieren** (optional mit Begründung) zwei Dinge für diesen Container:

- Gemeldet werden nur noch Malware, bekannte Schadpakete und **neu** aktiv ausgenutzte Lücken (KEV), nicht mehr jede neue CVE.
- In den Summen der Übersicht zählt er nicht mit und ist mit ✋ markiert. Seine Funde bleiben sichtbar.

**Wieder normal melden** auf derselben Seite macht das rückgängig. Die Einstellung liegt in DockAngel, an der App selbst ändert sich nichts.

## Steuerung per Label

```yaml
services:
  meine-app:
    labels:
      dockangel.skip: "true"       # Container komplett ignorieren
      dockangel.malware: "false"   # nur CVE-Scan, kein ClamAV-Scan (z. B. riesige ML-Images)
      dockangel.enable: "true"     # nur relevant mit ONLY_LABELED=true
```

## Kommandos

```bash
docker exec dockangel python -m dockangel status                  # Kurzübersicht im Terminal
docker exec dockangel python -m dockangel scan                    # CVE-Scan aller Container jetzt
docker exec dockangel python -m dockangel scan --malware nextcloud # inkl. ClamAV, nur ein Container
docker exec dockangel python -m dockangel test-notify             # Testnachricht an alle aktiven Kanäle
```

JSON-API: `GET /api/status`, `POST /api/scan` (`{"targets": ["name"], "malware": true}`, Content-Type `application/json`).

## Funktionstest mit EICAR

[EICAR](https://www.eicar.org/download-anti-malware-testfile/) ist eine harmlose Standard-Testdatei, die jeder Virenscanner absichtlich als Fund meldet:

```bash
docker run -d --name eicar-test alpine sh -c \
  'printf "%s" "X5O!P%@AP[4\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*" > /root/eicar.com; sleep infinity'
# nach ~1 Minute: Meldung „🚨 Malware gefunden: eicar-test“
docker rm -f eicar-test
```

## Konfiguration

Alle Optionen mit Erklärung stehen in [`.env.example`](.env.example). Die wichtigsten:

| Variable | Standard | Bedeutung |
|---|---|---|
| `LANGUAGE` | `en`¹ | Sprache von Dashboard, Benachrichtigungen und Kommandozeile: `de` oder `en` |
| `NOTIFY_MIN_SEVERITY` | `HIGH` | Meldeschwelle |
| `NOTIFY_ONLY_FIXABLE` | `false` | nur Lücken mit verfügbarem Fix melden |
| `VULN_SCAN_TIMES` | `03:30` | Uhrzeit(en) des Tagesscans |
| `MALWARE_ON_UPDATE` | `true` | ClamAV-Scan bei neuem Image |
| `MALWARE_RESCAN_DAYS` | `7` | regelmäßiger Nachscan (0 = aus) |
| `MALWARE_ACTION` | `notify` | `stop` stoppt befallene Container (Proxy: `ALLOW_STOP=1`) |
| `CLAMAV_IGNORE_SIGNATURES` / `CLAMAV_IGNORE_PATHS` | – | Fehlalarme ausblenden (`*` erlaubt) |
| `TRIVY_SCANNERS` | `vuln` | `vuln,secret` findet zusätzlich eingebaute Schlüssel |
| `OSV_MALWARE_CHECK` | `true` | Schadpaket-Abgleich (sendet Paketnamen an api.osv.dev) |
| `OSV_VULN_CHECK` | `true` | Python-Pakete zusätzlich in OSV auf Lücken prüfen (sendet Paketnamen an api.osv.dev) |
| `UPDATE_CHECK` | `true` | tägliche Suche nach neuen Images (Registry und GitHub-Releases) |
| `UPDATE_AUTO_SCAN` | `false` | neue Images automatisch statt auf Knopfdruck prüfen |
| `GITHUB_TOKEN` | – | optional, für mehr als 60 GitHub-Abfragen pro Stunde |

¹ Ohne `LANGUAGE` starten neue Installationen auf Englisch; Installationen von vor 0.1.4 bleiben auf Deutsch.

## Ressourcen

Gemessen auf einem Apple-M-Rechner (Docker Desktop, ClamAV 1.4.6, Trivy 0.76.2):

- **RAM:** im Leerlauf ~200 MB, während eines Malware-Scans bis ~1,2 GB (clamd mit geladenen Signaturen). Plane mindestens 2 GB frei ein.
- **Platte (Volume `dockangel-data`):** ~2 GB: Trivy-Datenbank ~1,8 GB, ClamAV-Signaturen ~110 MB. Bei Java-Apps lädt Trivy zusätzlich seine Java-Datenbank. Während eines CVE-Scans liegt kurz ein Image-Export in `/data/tmp`.
- **Dauer:** Signaturen laden ~6 s (auf einem Raspberry Pi eher 1–2 min). Malware-Scan ~11 MB/s mit 2 Threads, z. B. 200 MB / 6.000 Dateien in 18 s. Mit `CLAMAV_THREADS` geht es schneller, wenn genug CPU-Kerne frei sind. CVE-Scan: wenige Sekunden pro Image, sobald die Datenbank geladen ist.

## Sicherheit und Datenschutz

- DockAngel bekommt **keinen** direkten Zugriff auf den Docker-Socket. Der Socket-Proxy erlaubt nur lesende Aufrufe (Container/Images auflisten, Events, `export`). Er hängt in einem internen Netz, das nur DockAngel erreicht.
- Der Container läuft als Nicht-Root-Benutzer, mit read-only Root-Dateisystem, ohne Capabilities und mit `no-new-privileges`.
- Trivy ist auf Version **0.76.2** gepinnt und wird beim Bauen per SHA256 geprüft (Hintergrund: [Supply-Chain-Angriff auf Trivy im März 2026](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)). Die Trivy-Telemetrie ist abgeschaltet.
- **Ausgehende Verbindungen:**
  - `mirror.gcr.io`/`ghcr.io` für die Trivy-Datenbank
  - `database.clamav.net` für die ClamAV-Signaturen
  - `cisa.gov` (Fallback `raw.githubusercontent.com`) für den KEV-Katalog
  - `api.osv.dev` für den Schadpaket-Abgleich und die Python-Lücken. Gesendet werden nur Paketname, Version und Ökosystem, keine Container- oder Hostnamen. Abschaltbar mit `OSV_MALWARE_CHECK=false` und `OSV_VULN_CHECK=false`.
  - `api.pushover.net` bzw. dein SMTP-Server für die Benachrichtigungen
  - die Registries deiner Images (z. B. `ghcr.io`, Docker Hub) und `api.github.com` für die Update-Prüfung. GitHub erhält nur Repository-Namen aus den Image-Labels. Abschaltbar mit `UPDATE_CHECK=false`.

## Grenzen (ehrlich)

- **Ohne Vorab-Prüfung wird nach dem Update gescannt.** Wenn Watchtower ein Image zieht und sofort startet, läuft der Container schon, bevor DockAngel fertig ist. Mit **Neues Image prüfen** oder `UPDATE_AUTO_SCAN=true` prüfst du vorher. Mit `MALWARE_ACTION=stop` wird er bei einem Fund wenigstens direkt gestoppt.
- **ClamAV erkennt bekannte Malware** (Cryptominer, Webshells, bekannte Backdoors). Neue, gezielte Supply-Chain-Angriffe erkennt es meist nicht. Dafür ist der OSV-Abgleich da, aber der kennt auch nur bereits gemeldete Pakete.
- **Volumes und Bind-Mounts werden nicht gescannt**, nur das Container-Dateisystem (Image + Änderungen zur Laufzeit).
- Viele CVEs in Images kannst du nicht selbst beheben, sondern nur durch ein Update des Images. „Fix verfügbar“ heißt: Der Hersteller des Images könnte updaten. Debian-basierte Images haben außerdem viele Lücken mit Status „affected“, für die Debian keinen Fix plant.
- Kein Code-Scan (SAST), keine IaC-Prüfung, keine Repo-Integration. Das macht Aikido zusätzlich.

## Fehlersuche

| Problem | Lösung |
|---|---|
| `HTTP 403 … Socket-Proxy verweigert` | `ALLOW_EXPORT: 1` und `IMAGES: 1` beim `socket-proxy` setzen, aktuelles Proxy-Image ziehen |
| `clamd ist beim Start abgestürzt` | zu wenig RAM, mindestens ~2 GB frei |
| Testnachricht schlägt fehl | Fehlertext steht unter Einstellungen beim Kanal; bei SMTP Port/Verschlüsselung prüfen (587 = STARTTLS, 465 = SSL) |
| Fehlalarm von ClamAV | Signatur in `CLAMAV_IGNORE_SIGNATURES` eintragen (steht in Meldung und Dashboard) |
| Docker-Socket liegt woanders (z. B. rootless) | Pfad im `volumes:` des Socket-Proxys anpassen |

## Trivy aktualisieren

1. Neue Version unter https://github.com/aquasecurity/trivy/releases auswählen. Ein paar Tage abwarten und prüfen, ob es Sicherheitsmeldungen dazu gibt.
2. Aus `trivy_<version>_checksums.txt` die SHA256-Werte für `Linux-64bit.tar.gz` und `Linux-ARM64.tar.gz` übernehmen.
3. `TRIVY_VERSION`, `TRIVY_SHA256_AMD64`, `TRIVY_SHA256_ARM64` im `Dockerfile` anpassen, dann `docker compose up -d --build`.

## Entwicklung

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests
```

## Lizenz

[MIT](LICENSE)
