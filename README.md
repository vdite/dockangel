<img src="assets/icon.png" alt="" width="96" align="right">

# DockAngel

**English** · [Deutsch](README.de.md)

Self-hosted security guard for your Docker apps, inspired by tools like aikido.dev. It checks your running containers every day, and new images before you install them:

- **Vulnerabilities (CVEs):** Scans the images of all running containers daily with [Trivy](https://github.com/aquasecurity/trivy) and only reports what has **newly** become relevant (no daily repetition of old findings).
- **Check updates before installing:** DockAngel notices new images (same tag with a new image, or a newer GitHub release) and shows them in the overview. **Check new image** downloads the image into a temporary folder, scans it with Trivy and ClamAV, compares it with the running version and deletes it again, before you update. Nothing ends up in Docker.
- **Malware on updates:** New images are scanned completely with **ClamAV**: on demand before you update (or automatically with `UPDATE_AUTO_SCAN=true`), otherwise as soon as the container gets the new image (Watchtower, `docker compose pull && up -d`, a new app).
- **Known malicious packages:** Installed npm/PyPI/RubyGems/crates/NuGet packages are checked against the [OSV](https://osv.dev) database of known malicious packages (`MAL-…`). This covers supply-chain attacks that ClamAV usually misses.
- **Python vulnerabilities, earlier:** Python packages are also checked against the vulnerability data in OSV (PyPA advisories). New issues often appear there days before they reach the Trivy database, for example the [orjson vulnerabilities of December 2026](https://osv.dev/vulnerability/PYSEC-2026-4406). Duplicates are merged by CVE number.
- **Prioritization:** Vulnerabilities that are actively exploited according to [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) are highlighted and always reported. Images whose base OS no longer receives security updates (end of life) are flagged.
- **Before/after on updates:** "this update: +3 new, −9 fixed".
- **Notifications via Pushover and/or email (SMTP)**, set up directly in the dashboard, with a test message. Malware findings are sent with high priority on Pushover.
- **Dashboard** with an overview per Compose project, a detail page per container, filters (High and above, fixable only, KEV), a search across all containers for a CVE number or package name, and a settings page. It also shows how old the Trivy database, the ClamAV signatures and the KEV catalog are.
- **Accept risk per container:** for legacy apps that cannot be updated without breaking, DockAngel then only reports malware and newly actively exploited vulnerabilities, and leaves them out of the totals.
- **AI assistant (MCP):** Claude Code and other assistants can query the results directly and help you assess them.

> ClamAV alone does not find vulnerabilities, only malware signatures. That is why Trivy is included for the CVEs.

> **Language:** Dashboard, notifications and CLI output are available in English and German (`LANGUAGE=en` or `de`). Log messages are always English.

## What it looks like

**Overview:** all containers grouped by app, with vulnerabilities per severity, available fixes, actively exploited vulnerabilities (KEV) and malware status.

![DockAngel overview with all containers, vulnerabilities and malware status](assets/screenshots/uebersicht.png)

**Container detail:** malware scans with scope and signatures, followed by all vulnerabilities with package, installed and fixed version, filterable by severity, fix and KEV.

![DockAngel detail page of a container with malware scan and vulnerability list](assets/screenshots/container.png)

**Update check:** DockAngel found version 1.3.2 for a container running 1.3.1. **Check new image** scanned it before the update: ClamAV clean, 3 vulnerabilities fixed, none new.

![DockAngel update card: a new version was found and checked before installing](assets/screenshots/update-en.png)

## Architecture

```
 Docker host
 ┌──────────────────────────────────────────────────────────────────┐
 │  /var/run/docker.sock                                            │
 │        │ (ro)                                                    │
 │  ┌─────▼──────────┐  own network     ┌──────────────────────────┐│
 │  │ socket-proxy   │◄─────────────────│ dockangel                ││
 │  │ GET only       │  list, events,   │  ├ Trivy  (CVE scan)     ││
 │  └────────────────┘  export, images  │  ├ clamd  (on demand)    ││
 │                                      │  ├ SQLite (/data)        ││
 │                                      │  └ Dashboard :8080       ││
 │                                      └───────────┬──────────────┘│
 └──────────────────────────────────────────────────┼───────────────┘
                                                    ▼
                         Trivy DB, ClamAV signatures, KEV, OSV, Pushover/SMTP
```

The malware scan streams the container filesystem via `docker export` and sends every file to clamd. Nothing is unpacked to disk. clamd only runs during a scan (saves ~1 GB of RAM while idle).

## Installation

The ready-made image for amd64 and arm64 is available as `ghcr.io/vdite/dockangel:latest`. It is rebuilt every Monday so that security updates of the base images arrive. Releases are additionally tagged, e.g. `0.1.4`.

In every variant: **set your own dashboard password.** With the placeholder `CHANGE-ME` from the templates, DockAngel deliberately refuses to start.

On first start, DockAngel downloads the Trivy database (~1.8 GB) and the ClamAV signatures (~110 MB) and scans all running containers once completely. Afterwards it sends a summary "DockAngel active – N containers checked". The dashboard (top right) and the container logs of `dockangel` show the progress.

### ZimaOS / CasaOS

1. Download [`zimaos.docker-compose.yml`](zimaos.docker-compose.yml) and change `DASHBOARD_PASSWORD`. Optionally adjust `LANGUAGE` (`en`/`de`), `DASHBOARD_URL` (for links in notifications) and the port `8091`.
2. App Store → *Custom App* → **Import** → select the file → install.
3. Open `http://<zimaos>:8091`, user `admin`, then enter Pushover and/or email under **Settings**.

The file takes the quirks of the ZimaOS import into account: fixed values instead of `${VARIABLES}`, one shared network for all services and container names as hostnames. Data is stored in `/DATA/AppData/dockangel`. ZimaOS itself shows available image updates.

### Portainer

1. *Stacks* → *Add stack* → name `dockangel` → paste the content of [`portainer-stack.yml`](portainer-stack.yml) into the web editor.
2. Below, under *Environment variables* → *Advanced mode*, paste the content of [`portainer.env.example`](portainer.env.example) and adjust it (`NAME=value` lines, no indentation). At least change `DASHBOARD_PASSWORD`. The filled-in version contains your password, so keep it out of Git.
3. *Deploy the stack*. Dashboard: `http://<server>:8091`.
4. In the dashboard, enter Pushover and/or email under **Settings** → **Save & send test message**.

**Update:** *Stacks* → `dockangel` → *Update the stack* with "Re-pull image". If a new setting was added, also replace the YAML with the current `portainer-stack.yml`. Otherwise the variable does not reach the container, even if it is set below. The running version is shown at the top right of the dashboard.

### docker compose

```bash
cp .env.example .env && nano .env
docker compose up -d            # pulls ghcr.io/vdite/dockangel:latest
# or build it yourself:
docker compose up -d --build
```

The dashboard is then only reachable on the host itself (`http://127.0.0.1:8080`). For access from your LAN, set `DASHBOARD_BIND=0.0.0.0` and `DASHBOARD_PASSWORD` in `.env`.

### Without a registry (image archive for Portainer)

If you want to build the image yourself and import it via Portainer, mind the server's architecture (Mac = arm64, most NAS/mini PCs = amd64):

```bash
docker buildx build --platform linux/amd64 --provenance=false --sbom=false -t dockangel:test --load .
docker save --platform linux/amd64 dockangel:test -o dockangel-amd64.tar
```

In Portainer, go to *Images* → **Import** → upload `dockangel-amd64.tar` (not "Build a new image") and set `DOCKANGEL_IMAGE=dockangel:test` in the env.

## Notifications

Set up in the dashboard under **Settings**:

- **Pushover:** API token of your own Pushover application and your user key. Malware findings are sent with high priority (bypasses quiet hours). Long messages are truncated to 1,024 characters; the link leads to the dashboard (set `DASHBOARD_URL` for that).
- **Email (SMTP):** server, port, encryption (STARTTLS/SSL/none), user, password, sender and recipients (comma-separated).

Saved passwords and tokens are never displayed again ("saved – leave empty to keep"). The page shows for each channel whether the last delivery worked. Optionally, `PUSHOVER_*`/`SMTP_*` can be pre-filled in the env. They are only applied on the very first start; after that, the dashboard settings apply.

The dashboard shows which vulnerabilities your infrastructure has and holds the Pushover/SMTP credentials. Keep it behind a password and never expose it directly to the internet.

## Connect an AI assistant (MCP)

DockAngel has a built-in [MCP](https://modelcontextprotocol.io) endpoint. An AI assistant such as Claude Code can query the results directly and assess them with you, no screenshots needed.

1. Set a token in the env, at least 24 characters: `MCP_TOKEN=$(openssl rand -hex 32)`. Without a token, `/mcp` is disabled.
2. Register it once in Claude Code:

   ```bash
   claude mcp add --transport http dockangel http://<server>:8091/mcp \
     --header "Authorization: Bearer <MCP_TOKEN>"
   ```

3. Then ask, for example: "Which of my containers have actively exploited vulnerabilities, and which of them can I fix myself?"

This is what an assessment in Claude Code looks like, based on the data it fetched from the server via MCP:

![Claude Code assesses the DockAngel results and prioritizes the actively exploited vulnerabilities](assets/screenshots/mcp.png)

| Tool | Purpose |
|---|---|
| `get_overview` | Status and all containers with counters, base OS, risk acceptance, last scans |
| `get_container` | Details, malware scans with findings, most important vulnerabilities, activity |
| `list_findings` | Findings of a container, filterable (severity, fixable only, KEV, kind) |
| `find_vulnerability` | Which containers are affected by a CVE or a package |
| `get_activity` | Activity log |
| `scan_update` | Check a new image before updating (download, Trivy, ClamAV) |
| `trigger_scan` | Start a scan |

The token only grants read access to the scan results. The endpoint never returns Pushover or SMTP credentials. It only accepts requests with a token and JSON, and rejects browser requests from other sites.

Package names, file paths and titles come from the scanned images. A manipulated image could place text there that looks like an instruction to the AI. DockAngel tells the assistant to treat this content as data only.

## What happens when

| Trigger | CVE scan (Trivy) | Malware (ClamAV) | Malicious packages (OSV) | Notification |
|---|---|---|---|---|
| First start | all images | all containers¹ | yes | one summary |
| Container with a new image / new container (immediately via Docker event, at the latest after `RECONCILE_MINUTES`) | yes | yes | yes | one message per update wave, including "all clean"² |
| Daily at `VULN_SCAN_TIMES` | all images, with a fresh database | containers whose last scan is older than `MALWARE_RESCAN_DAYS` | yes | only if something is **newly** relevant |
| `docker exec dockangel python -m dockangel scan [--malware] [name…]` | yes | with `--malware` | yes | always |

¹ can be disabled with `MALWARE_INITIAL_SCAN=false` · ² can be disabled with `NOTIFY_CLEAN_UPDATES=false`

**"Relevant"** means: severity ≥ `NOTIFY_MIN_SEVERITY` (default HIGH), or actively exploited (KEV), or a known malicious package. A finding is reported exactly when it becomes relevant for the first time. That can be a new image, a newly published CVE, an upgraded severity or a new entry in the KEV catalog.

Several updates in quick succession (e.g. Watchtower at 4 a.m.) are bundled into one message (`DEBOUNCE_SECONDS`).

## Check updates before installing

After the daily scan, DockAngel looks for new images without downloading anything:

- **Same tag, new image:** the tag (e.g. `latest` or `16-alpine`) now points to a different image in the registry.
- **Newer version:** the image label `org.opencontainers.image.source` names the GitHub repository. If there is a newer release there and the matching image exists in the registry, DockAngel offers it. A new major version is marked, and the newest version of your current major version is offered as well.

The overview then shows ⬆ and the version, and a notification is sent once per new version. On the container's detail page, **Check new image** downloads the image once into a temporary folder, verifies every layer against its checksum, scans it with Trivy and ClamAV and deletes it again. Nothing ends up in Docker, the socket proxy stays read-only. The result compares the new image with the running one: malware, vulnerabilities fixed and new, and newly actively exploited ones.

**Check now** under Settings → Updates starts the search right away instead of waiting for the next daily scan.

When you then install the update, DockAngel recognizes the checked image by its digest and takes over the malware result instead of scanning again. With `UPDATE_AUTO_SCAN=true`, new images are checked automatically. Locally built images without a registry are never looked up, so no private image names leave your server.

## Accept risk (legacy apps)

Some apps cannot be updated without breaking, or bundle a whole browser with thousands of CVEs. On the container's detail page, **Accept risk** (with an optional reason) changes two things for that container:

- Only malware, known malicious packages and **newly** actively exploited vulnerabilities (KEV) are reported, no longer every new CVE.
- It is excluded from the totals on the overview and marked with ✋. Its findings stay visible.

**Notify normally again** on the same page undoes it. The setting is stored in DockAngel, nothing changes in the app itself.

## Control via labels

```yaml
services:
  my-app:
    labels:
      dockangel.skip: "true"       # ignore the container completely
      dockangel.malware: "false"   # CVE scan only, no ClamAV scan (e.g. huge ML images)
      dockangel.enable: "true"     # only relevant with ONLY_LABELED=true
```

## Commands

```bash
docker exec dockangel python -m dockangel status                   # short overview in the terminal
docker exec dockangel python -m dockangel scan                     # CVE scan of all containers now
docker exec dockangel python -m dockangel scan --malware nextcloud # including ClamAV, one container only
docker exec dockangel python -m dockangel test-notify              # test message to all active channels
```

JSON API: `GET /api/status`, `POST /api/scan` (`{"targets": ["name"], "malware": true}`, Content-Type `application/json`).

## Function test with EICAR

[EICAR](https://www.eicar.org/download-anti-malware-testfile/) is a harmless standard test file that every virus scanner deliberately reports as a finding:

```bash
docker run -d --name eicar-test alpine sh -c \
  'printf "%s" "X5O!P%@AP[4\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*" > /root/eicar.com; sleep infinity'
# after ~1 minute: notification "🚨 Malware found: eicar-test"
docker rm -f eicar-test
```

## Configuration

All options with explanations are listed in [`.env.example`](.env.example). The most important ones:

| Variable | Default | Meaning |
|---|---|---|
| `LANGUAGE` | `en`¹ | language of dashboard, notifications and CLI output: `en` or `de` |
| `NOTIFY_MIN_SEVERITY` | `HIGH` | notification threshold |
| `NOTIFY_ONLY_FIXABLE` | `false` | only report vulnerabilities with an available fix |
| `VULN_SCAN_TIMES` | `03:30` | time(s) of the daily scan |
| `MALWARE_ON_UPDATE` | `true` | ClamAV scan on a new image |
| `MALWARE_RESCAN_DAYS` | `7` | regular rescan (0 = off) |
| `MALWARE_ACTION` | `notify` | `stop` stops infected containers (proxy: `ALLOW_STOP=1`) |
| `CLAMAV_IGNORE_SIGNATURES` / `CLAMAV_IGNORE_PATHS` | – | hide false positives (`*` allowed) |
| `TRIVY_SCANNERS` | `vuln` | `vuln,secret` additionally finds embedded keys |
| `OSV_MALWARE_CHECK` | `true` | malicious package check (sends package names to api.osv.dev) |
| `OSV_VULN_CHECK` | `true` | also check Python packages for vulnerabilities in OSV (sends package names to api.osv.dev) |
| `UPDATE_CHECK` | `true` | daily check for new images (registry and GitHub releases) |
| `UPDATE_AUTO_SCAN` | `false` | check new images automatically instead of on demand |
| `GITHUB_TOKEN` | – | optional, for more than 60 GitHub release lookups per hour |

¹ Without `LANGUAGE`, new installations start in English; installations from before 0.1.4 stay German.

## Resources

Measured on an Apple M machine (Docker Desktop, ClamAV 1.4.6, Trivy 0.76.2):

- **RAM:** ~200 MB idle, up to ~1.2 GB during a malware scan (clamd with loaded signatures). Plan for at least 2 GB free.
- **Disk (volume `dockangel-data`):** ~2 GB: Trivy database ~1.8 GB, ClamAV signatures ~110 MB. For Java apps, Trivy additionally downloads its Java database. During a CVE scan, an image export briefly lives in `/data/tmp`.
- **Duration:** loading signatures ~6 s (more like 1–2 min on a Raspberry Pi). Malware scan ~11 MB/s with 2 threads, e.g. 200 MB / 6,000 files in 18 s. `CLAMAV_THREADS` speeds it up if enough CPU cores are free. CVE scan: a few seconds per image once the database is loaded.

## Security and privacy

- DockAngel gets **no** direct access to the Docker socket. The socket proxy only allows read-only calls (list containers/images, events, `export`). It sits in an internal network that only DockAngel can reach.
- The container runs as a non-root user, with a read-only root filesystem, without capabilities and with `no-new-privileges`.
- Trivy is pinned to version **0.76.2** and verified via SHA256 at build time (background: [supply-chain attack on Trivy in March 2026](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)). Trivy telemetry is disabled.
- **Outgoing connections:**
  - `mirror.gcr.io`/`ghcr.io` for the Trivy database
  - `database.clamav.net` for the ClamAV signatures
  - `cisa.gov` (fallback `raw.githubusercontent.com`) for the KEV catalog
  - `api.osv.dev` for the malicious package check and the Python vulnerability check. Only package name, version and ecosystem are sent, no container or host names. Can be disabled with `OSV_MALWARE_CHECK=false` and `OSV_VULN_CHECK=false`.
  - `api.pushover.net` or your SMTP server for notifications
  - The registries of your images (e.g. `ghcr.io`, Docker Hub) and `api.github.com` for the update check. GitHub only receives repository names from the image labels. Can be disabled with `UPDATE_CHECK=false`.

## Limitations (honestly)

- **Without a pre-update check, scanning happens after the update.** When Watchtower pulls an image and starts it right away, the container is already running before DockAngel is done. Use **Check new image** or `UPDATE_AUTO_SCAN=true` to check first. With `MALWARE_ACTION=stop`, it is at least stopped immediately on a finding.
- **ClamAV detects known malware** (cryptominers, web shells, known backdoors). New, targeted supply-chain attacks usually go undetected. That is what the OSV check is for, but it also only knows packages that have already been reported.
- **Volumes and bind mounts are not scanned**, only the container filesystem (image + runtime changes).
- You cannot fix many CVEs in images yourself, only through an image update. "Fix available" means: the image maintainer could update. Debian-based images also have many vulnerabilities with status "affected" for which Debian plans no fix.
- No code scanning (SAST), no IaC checks, no repository integration. Aikido does that on top.

## Troubleshooting

| Problem | Solution |
|---|---|
| `HTTP 403 … refused by the socket proxy` | Set `ALLOW_EXPORT: 1` and `IMAGES: 1` on the `socket-proxy`, pull the current proxy image |
| `clamd crashed on start` | Not enough RAM, at least ~2 GB free |
| Test message fails | The error text is shown under Settings next to the channel; for SMTP check port/encryption (587 = STARTTLS, 465 = SSL) |
| ClamAV false positive | Add the signature to `CLAMAV_IGNORE_SIGNATURES` (shown in the message and the dashboard) |
| Docker socket is somewhere else (e.g. rootless) | Adjust the path in the `volumes:` of the socket proxy |

## Updating Trivy

1. Pick a new version at https://github.com/aquasecurity/trivy/releases. Wait a few days and check whether there are security advisories for it.
2. Take the SHA256 values for `Linux-64bit.tar.gz` and `Linux-ARM64.tar.gz` from `trivy_<version>_checksums.txt`.
3. Update `TRIVY_VERSION`, `TRIVY_SHA256_AMD64`, `TRIVY_SHA256_ARM64` in the `Dockerfile`, then `docker compose up -d --build`.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests
```

## License

[MIT](LICENSE)
