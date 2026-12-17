"""Ablaufsteuerung: erkennt neue/aktualisierte Container und koordiniert die Scans.

Alle Scans laufen nacheinander in einem einzigen Worker-Thread. So konkurrieren
Trivy und ClamAV nicht um RAM/CPU und die Datenbanken werden nie parallel geladen.
"""

from __future__ import annotations

import logging
import os
import queue
import shutil
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from . import report
from .clamav import ClamAV, ClamAVError, ScanAborted
from .config import SEV_RANK, Config
from .i18n import tr
from .dockerapi import DockerAPI
from .intel import KEV, OSV, OSVError, is_osv_vuln
from .models import KIND_MALICIOUS_PKG, ContainerInfo, ContainerReport, Finding, MalwareResult
from .notify import Notifier
from .registry import Registry, RegistryError, parse_ref
from .state import State
from .trivy import Trivy, TrivyError
from .updates import UpdateChecker, candidate_key, compare, layer_chunks, merge_malware
from .util import age_seconds, falsy, fmt_int, now_iso, short_error, short_id

log = logging.getLogger(__name__)

RETRY_FAILED_SECONDS = 6 * 3600
TRIVY_DB_STALE_SECONDS = 72 * 3600  # Trivy baut alle 6 h, lädt nach 24 h neu: älter = etwas hakt
PRECHECK_MAX_AGE = 14 * 86400
UPDATE_CHECK_INTERVAL = 20 * 3600


@dataclass
class Job:
    kind: str  # reconcile | daily | manual | update_check | update_scan
    debounce: bool = True
    targets: tuple[str, ...] = ()
    malware: bool = False
    reason: str = ""
    digest: str = ""  # update_scan: welcher Kandidat
    submitted: str = field(default_factory=now_iso)


class Engine:
    def __init__(self, cfg: Config, state: State, docker: DockerAPI, trivy: Trivy, clam: ClamAV,
                 kev: KEV, osv: OSV, notifier: Notifier, checker: UpdateChecker | None = None,
                 registry: Registry | None = None):
        self.cfg = cfg
        self.state = state
        self.docker = docker
        self.trivy = trivy
        self.clam = clam
        self.kev = kev
        self.osv = osv
        self.notifier = notifier
        self.checker = checker
        self.registry = registry
        self.queue: queue.Queue[Job] = queue.Queue()
        self.status = tr("startet", "starting")
        self.next_daily: datetime | None = None

    # ------------------------------------------------------------ Datenbanken
    def databases(self) -> dict:
        """Stand der Datenbanken, gegen die geprüft wird (für Dashboard und MCP)."""
        def mtime_iso(path: str) -> str | None:
            try:
                return datetime.fromtimestamp(os.path.getmtime(path), timezone.utc).isoformat(timespec="seconds")
            except OSError:
                return None

        trivy = self.trivy.db_info()
        if trivy is not None:
            age = age_seconds(trivy["updated_at"])
            trivy["stale"] = age is not None and age > TRIVY_DB_STALE_SECONDS
        clam_age = self.clam.db_age_hours()
        return {
            "trivy": trivy,
            "clamav": {"updated_at": (datetime.now(timezone.utc) - timedelta(hours=clam_age)).isoformat(timespec="seconds")
                       if clam_age is not None else None},
            "kev": {"entries": len(self.kev), "updated_at": mtime_iso(self.cfg.kev_cache)} if self.cfg.kev_enabled else None,
            "osv": {"malicious_packages": self.osv.malware, "python_vulnerabilities": self.osv.vulns},
        }

    # ----------------------------------------------------------------- Jobs
    def submit(self, job: Job) -> None:
        self.queue.put(job)

    def _drain(self) -> list[Job]:
        jobs = []
        while True:
            try:
                jobs.append(self.queue.get_nowait())
            except queue.Empty:
                return jobs

    @staticmethod
    def _coalesce(jobs: list[Job]) -> list[Job]:
        out: list[Job] = []
        if any(j.kind == "daily" for j in jobs):
            out.append(Job("daily"))  # enthält den Abgleich
        elif any(j.kind == "reconcile" for j in jobs):
            out.append(Job("reconcile"))
        out += [j for j in jobs if j.kind in ("manual", "update_scan")]
        if any(j.kind == "update_check" for j in jobs):
            out.append(Job("update_check"))
        return out

    def run(self, stop: threading.Event) -> None:
        self.status = tr("bereit", "ready")
        while not stop.is_set():
            try:
                job = self.queue.get(timeout=1)
            except queue.Empty:
                continue
            if job.kind == "reconcile" and job.debounce and self.cfg.debounce_seconds:
                # Watchtower & Co. aktualisieren oft mehrere Container direkt nacheinander
                self.status = tr("Änderung erkannt, warte auf weitere ...", "change detected, waiting for more ...")
                if stop.wait(self.cfg.debounce_seconds):
                    break
            for j in self._coalesce([job] + self._drain()):
                if stop.is_set():
                    break
                self._run(j)
            self.status = tr("bereit", "ready")

    def _run(self, job: Job) -> None:
        log.debug("Starting job %s", job.kind)
        try:
            if job.kind == "reconcile":
                self._reconcile()
            elif job.kind == "daily":
                self._daily()
            elif job.kind == "manual":
                self._manual(job)
            elif job.kind == "update_check":
                self._update_check()
            elif job.kind == "update_scan":
                self._update_scan(job)
        except Exception as exc:  # noqa: BLE001 - Worker darf nicht sterben
            log.exception("Job %s failed", job.kind)
            self.state.log(None, "error", tr(f"Job {job.kind} fehlgeschlagen", f"Job {job.kind} failed") + f": {exc}")
            if self.cfg.notify_errors:
                self.notifier.send(report.Message(
                    title="⚠️ DockAngel: " + tr(f"{job.kind} fehlgeschlagen", f"{job.kind} failed"),
                    body=str(exc)[:1500], level="failure"))

    # ------------------------------------------------------------- Regeln
    def is_relevant(self, f: Finding) -> bool:
        if f.kind == KIND_MALICIOUS_PKG:
            return True
        if f.kev and self.cfg.notify_kev:
            return True
        if f.rank < SEV_RANK[self.cfg.notify_min_severity]:
            return False
        if self.cfg.notify_only_fixable and not f.fixed:
            return False
        return True

    def is_relevant_accepted(self, f: Finding) -> bool:
        """Container mit akzeptiertem Risiko: nur Schadpakete und aktiv ausgenutzte Lücken melden."""
        return f.kind == KIND_MALICIOUS_PKG or (f.kev and self.cfg.notify_kev)

    def relevance(self, container: str):
        return self.is_relevant_accepted if self.state.risk_accepted(container) is not None else self.is_relevant

    def _live(self) -> list[ContainerInfo]:
        out = []
        for c in self.docker.list_containers(include_stopped=self.cfg.scan_stopped):
            if c.skip or not c.image_id:
                continue
            if self.cfg.only_labeled and not c.enabled:
                continue
            out.append(c)
        return out

    def _needs_vuln(self, c: ContainerInfo) -> bool:
        scan = self.state.image_scan(c.image_id)
        if scan is None:
            return True
        if scan["scanned_at"]:
            return False
        age = age_seconds(scan["error_at"])
        return age is None or age > RETRY_FAILED_SECONDS

    def _needs_malware(self, c: ContainerInfo, initial: bool) -> bool:
        if not (self.cfg.malware_initial if initial else self.cfg.malware_on_update):
            return False
        if falsy(c.label("dockangel.malware")):
            return False
        last = self.state.last_malware_scan(c.name)
        if last is None or last["image_id"] != c.image_id:
            return True
        if last["status"] == "error":
            age = age_seconds(last["finished_at"])
            return age is None or age > RETRY_FAILED_SECONDS
        return False

    # ----------------------------------------------------------- Abläufe
    def _reconcile(self) -> list[ContainerInfo]:
        self.status = tr("gleiche Container ab ...", "checking containers ...")
        self.kev.refresh()
        live = self._live()
        changes, removed = self.state.sync_containers(live)
        for name in removed:
            self.state.log(name, "info", tr("Container nicht mehr vorhanden", "Container no longer exists"))
        initial = self.state.meta_get("initialized") is None

        items: list[tuple[ContainerInfo, str, str | None]] = []
        for ch in changes:
            if not initial:
                if ch.kind == "updated":
                    msg = (tr("Update erkannt", "Update detected")
                           + f": {short_id(ch.prev_image_id)} → {short_id(ch.container.image_id)}")
                else:
                    msg = tr("Neuer Container erkannt", "New container detected")
                self.state.log(ch.container.name, "info", msg)
                log.info("%s: %s", ch.container.name, msg)
                if ch.kind == "updated":
                    self.state.set_updates(ch.container.name, [])  # wird beim nächsten Update-Check neu ermittelt
            items.append((ch.container, "initial" if initial else ch.kind, ch.prev_image_id))
        if not initial and any(ch.kind == "updated" for ch in changes):
            # Neu ermitteln statt bis zum nächsten Tagesscan zu warten (sonst fehlt z. B. ein noch neueres Image)
            self.submit(Job("update_check", reason="container updated"))
        # Container, deren Scan noch fehlt (z. B. Abbruch beim letzten Mal) nachholen
        changed = {ch.container.name for ch in changes}
        for c in live:
            if c.name not in changed and (self._needs_vuln(c) or self._needs_malware(c, initial)):
                items.append((c, "initial" if initial else "new", None))

        if not items:
            return live
        malware = {c.name for c, _, _ in items if self._needs_malware(c, initial)}
        if initial:
            log.info("First run: registering %d containers (malware scan: %d)", len(items), len(malware))
        reports = self._process(items, malware, vuln_max_age=RETRY_FAILED_SECONDS)
        if initial:
            self.state.meta_set("initialized", now_iso())
            self.state.meta_set("last_daily", now_iso())
        self.notifier.send(report.build("initial" if initial else "update", reports, self.cfg))
        return live

    def _daily(self) -> None:
        self.status = tr("Tagesscan ...", "daily scan ...")
        log.info("Daily scan starting")
        self.kev.refresh()
        live = self._reconcile()
        malware: set[str] = set()
        if self.cfg.malware_rescan_days > 0:
            max_age = self.cfg.malware_rescan_days * 86400 - 3600
            for c in live:
                if falsy(c.label("dockangel.malware")):
                    continue
                last = self.state.last_malware_scan(c.name, successful_only=True)
                age = age_seconds(last["finished_at"]) if last else None
                if age is None or age > max_age:
                    malware.add(c.name)
        reports = self._process([(c, "daily", None) for c in live], malware, vuln_max_age=3600)
        self.state.meta_set("last_daily", now_iso())
        self.notifier.send(report.build("daily", reports, self.cfg))
        self.state.prune()
        log.info("Daily scan finished")
        self._update_check()

    def _manual(self, job: Job) -> None:
        live = self._reconcile()
        wanted = set(job.targets)
        selected = [c for c in live if not wanted or c.name in wanted]
        missing = wanted - {c.name for c in selected}
        if missing:
            log.warning("Manual scan: unknown containers %s", ", ".join(sorted(missing)))
        if not selected:
            return
        malware = {c.name for c in selected} if job.malware else set()
        reports = self._process([(c, "manual", None) for c in selected], malware, vuln_max_age=0)
        self.notifier.send(report.build("manual", reports, self.cfg), dedupe=False)

    # ------------------------------------------------------------ Scannen
    def _process(self, items: list[tuple[ContainerInfo, str, str | None]], malware: set[str],
                 vuln_max_age: float) -> list[ContainerReport]:
        # 1) CVE-Scan je Image (mehrere Container können dasselbe Image nutzen)
        errors: dict[str, str] = {}
        done: set[str] = set()
        for c, _, _ in items:
            if c.image_id not in done:
                done.add(c.image_id)
                err = self._vuln_scan(c, vuln_max_age)
                if err:
                    errors[c.image_id] = err

        # 2) Auswertung je Container gegen das, was schon bekannt/gemeldet war
        reports = []
        for c, reason, prev in items:
            rep = ContainerReport(name=c.name, image_ref=c.image_ref, image_id=c.image_id,
                                  reason=reason, prev_image_id=prev,
                                  risk_accepted=self.state.risk_accepted(c.name) is not None)
            scan = self.state.image_scan(c.image_id)
            if c.image_id in errors:
                rep.errors.append(tr("CVE-Scan fehlgeschlagen", "CVE scan failed") + f": {errors[c.image_id]}")
            if scan is not None and scan["scanned_at"]:
                rep.counts = self.state.counts(c.image_id)
                rep.os = scan["os"] or ""
                rep.eosl = bool(scan["eosl"])
                if c.image_id not in errors:
                    diff = self.state.update_baseline(c.name, self.state.findings(c.image_id),
                                                      self.relevance(c.name))
                    rep.new_relevant = [f for f in diff.new_relevant if f.kind != KIND_MALICIOUS_PKG]
                    rep.malicious_pkgs = [f for f in diff.new_relevant if f.kind == KIND_MALICIOUS_PKG]
                    rep.new_total, rep.resolved_total = diff.new_total, diff.resolved_total
            reports.append(rep)

        # 3) Malware-Scan der Container-Dateisysteme (clamd nur einmal pro Durchgang laden)
        targets = [(rep, c) for rep, (c, _, _) in zip(reports, items) if c.name in malware]
        # Schon vor dem Update geprüft? Dann das Ergebnis übernehmen statt neu zu scannen
        for rep, c in list(targets):
            if rep.reason == "updated" and self._reuse_precheck(rep, c):
                targets.remove((rep, c))
        if targets:
            done: set[str] = set()  # gescannt oder bewusst übersprungen
            try:
                with self.clam.session():
                    for rep, c in targets:
                        rep.malware = self._malware_scan(c, rep.reason)
                        done.add(c.name)
            except ClamAVError as exc:
                log.error("ClamAV not available: %s", exc)
                for rep, c in targets:
                    if rep.malware is None and c.name not in done:
                        rep.malware = MalwareResult(status="error", error=str(exc))
                        self.state.add_malware_scan(c, rep.reason, now_iso(), rep.malware)

        # 4) Optional: infizierte Container stoppen
        if self.cfg.malware_action == "stop":
            for rep, (c, _, _) in zip(reports, items):
                if rep.infected:
                    try:
                        self.docker.stop(c.id)
                        rep.action = tr("Container wurde gestoppt (MALWARE_ACTION=stop)",
                                        "Container was stopped (MALWARE_ACTION=stop)")
                        self.state.log(c.name, "error", tr("Container wegen Malware-Fund gestoppt",
                                                           "Container stopped because of a malware finding"))
                    except Exception as exc:  # noqa: BLE001
                        rep.action = tr(f"Stoppen fehlgeschlagen ({exc}) – ALLOW_STOP=1 im Socket-Proxy gesetzt?",
                                        f"Stopping failed ({exc}) – ALLOW_STOP=1 set on the socket proxy?")
        return reports

    def _vuln_scan(self, c: ContainerInfo, max_age: float) -> str | None:
        scan = self.state.image_scan(c.image_id)
        age = age_seconds(scan["scanned_at"]) if scan else None
        if age is not None and age < max_age:
            return None
        self.status = tr("CVE-Scan", "CVE scan") + f": {c.name}"
        log.info("CVE scan of %s (%s) ...", c.name, c.image_ref)
        try:
            result = self.trivy.scan(c.image_id)
        except TrivyError as exc:
            log.error("CVE scan of %s failed: %s", c.name, exc)
            self.state.save_image_scan_error(c.image_id, c.image_ref, str(exc))
            self.state.log(c.name, "error", tr("CVE-Scan fehlgeschlagen", "CVE scan failed") + f": {exc}")
            return str(exc)
        try:
            extra = self._osv(result)
        except OSVError as exc:  # OSV ist ein Zusatz, kein Grund, den CVE-Scan zu verwerfen
            log.warning("%s: %s", c.name, exc)
            # Bisherige OSV-Funde behalten, sonst gelten sie als behoben und kommen morgen als "neu" zurück.
            # Frisch erkannte Schadpakete (partial) kommen dazu.
            extra = list(exc.partial)
            have = {f.vkey for f in result.findings + extra}
            for f in self.state.findings(c.image_id):
                if (f.kind == KIND_MALICIOUS_PKG or is_osv_vuln(f)) and f.vkey not in have:
                    extra.append(f)
                    have.add(f.vkey)
        for f in result.findings + extra:
            f.kev = self.kev.contains(f.vuln_id)
        for f in extra:
            if f.kind == KIND_MALICIOUS_PKG:
                log.warning("Malicious package in %s: %s %s (%s)", c.name, f.pkg, f.installed, f.vuln_id)
        self.state.save_image_scan(c.image_id, c.image_ref, result.os, result.eosl, result.findings + extra)
        counts = self.state.counts(c.image_id)
        summary = report.counts_line(counts).removeprefix("🛡️ ")
        if counts["malicious"]:
            summary += f", {counts['malicious']} " + tr("Schadpaket(e)!", "malicious package(s)!")
        self.state.log(c.name, "warning" if counts["malicious"] or counts["CRITICAL"] else "info",
                       tr("CVE-Scan", "CVE scan") + f": {summary}")
        return None

    def _osv(self, result) -> list[Finding]:
        """Schadpakete und Python-Lücken aus OSV, die Trivy nicht schon gefunden hat. Fehler: OSVError."""
        return self.osv.check(result.packages, result.findings, include_unfixed=not self.cfg.trivy_ignore_unfixed)

    def _malware_scan(self, c: ContainerInfo, reason: str) -> MalwareResult | None:
        self.status = tr("Malware-Scan", "Malware scan") + f": {c.name}"
        log.info("Malware scan of %s ...", c.name)
        started = now_iso()

        def progress(n: int) -> None:
            self.status = tr("Malware-Scan", "Malware scan") + f": {c.name} ({fmt_int(n)} " + tr("Dateien", "files") + ")"

        def keep_going() -> bool:
            # Container entfernt oder mit neuem Image neu erstellt? Dann ist dieses Ergebnis wertlos.
            try:
                return self.docker.container_image_id(c.id) == c.image_id
            except Exception:  # noqa: BLE001 - im Zweifel weiterscannen
                return True

        if not keep_going():
            log.info("Malware scan of %s skipped: container gone or recreated", c.name)
            return None
        try:
            result = self.clam.scan_tar(self.docker.export(c.id), progress=progress, keep_going=keep_going)
        except ScanAborted:
            log.info("Malware scan of %s aborted: container gone or recreated", c.name)
            self.state.log(c.name, "info", tr("Malware-Scan abgebrochen: Container entfernt oder neu erstellt",
                                              "Malware scan aborted: container removed or recreated"))
            return None
        except Exception as exc:  # noqa: BLE001
            result = MalwareResult(status="error", error=tr("Container-Dateisystem nicht lesbar",
                                                            "Container filesystem not readable") + f": {short_error(exc)}")
        self.state.add_malware_scan(c, reason, started, result)
        if result.status == "infected":
            hits = ", ".join(f"{h.path} ({h.signature})" for h in result.active_hits[:5])
            self.state.log(c.name, "error", tr("MALWARE gefunden", "MALWARE found") + f": {hits}")
        elif result.status == "error":
            self.state.log(c.name, "error", tr("Malware-Scan fehlgeschlagen", "Malware scan failed") + f": {result.error}")
        else:
            self.state.log(c.name, "info", tr("Malware-Scan sauber", "Malware scan clean")
                           + f" ({fmt_int(result.files)} " + tr("Dateien", "files") + f", {result.duration:.0f} s)")
        log.info("Malware scan of %s: %s (%d files, %.0f s)", c.name, result.status, result.files, result.duration)
        return result


    # ------------------------------------------------------------- Updates
    def _reuse_precheck(self, rep: ContainerReport, c: ContainerInfo) -> bool:
        try:
            digests = {rd.split("@", 1)[1] for rd in self.docker.inspect_image(c.image_id).get("RepoDigests") or []
                       if "@" in rd}
        except Exception:  # noqa: BLE001
            return False
        row = self.state.update_scan_for(digests)
        age = age_seconds(row["finished_at"]) if row else None
        if row is None or age is None or age > PRECHECK_MAX_AGE or row["malware_status"] not in ("clean", "infected"):
            return False
        rep.malware = self.state.update_scan_malware(row)
        self.state.add_malware_scan(c, "precheck", row["finished_at"], rep.malware)
        self.state.log(c.name, "info", tr("Malware-Ergebnis aus der Vorab-Prüfung übernommen",
                                          "Malware result taken from the pre-update check"))
        log.info("%s: malware result taken from pre-update check (%s)", c.name, row["digest"][:19])
        return True

    def _update_check(self) -> None:
        if self.checker is None or not self.cfg.update_check:
            return
        self.status = tr("suche nach Updates ...", "checking for updates ...")
        log.info("Update check starting")
        live = self._live()
        found = self.checker.check(live)
        new = []
        for name, candidates in found.items():
            new += self.state.set_updates(name, candidates)
        self.state.meta_set("last_update_check", now_iso())
        log.info("Update check finished: %d update(s), %d new", sum(len(v) for v in found.values()), len(new))
        if not new:
            return
        image_ids = {c.name: c.image_id for c in live}
        if self.cfg.update_auto_scan:
            done: set[str] = set()
            for cand in new:
                if cand.scannable and cand.digest not in done:
                    done.add(cand.digest)
                    self._scan_candidate(cand)
        for cand in new:
            self.state.log(cand.container, "info", tr("Update verfügbar", "Update available") + ": "
                           + (cand.version or cand.ref or "?"))
        self.notifier.send(report.build_updates(new, self._scan_info(new, image_ids), self.cfg))

    def _scan_info(self, candidates, image_ids: dict[str, str]) -> dict:
        info = {}
        for cand in candidates:
            row = self.state.update_scan(cand.digest) if cand.digest else None
            if row is not None and row["status"] == "done" and cand.container in image_ids:
                info[(cand.container, cand.digest)] = (row, compare(self.state, image_ids[cand.container],
                                                                    candidate_key(cand.digest)))
        return info

    def _update_scan(self, job: Job) -> None:
        cand = self.state.update_candidate(job.targets[0], job.digest) if job.targets else None
        if cand is None:
            log.warning("Pre-update check: unknown candidate %s %s", job.targets, job.digest[:19])
            return
        self.kev.refresh()
        self._scan_candidate(cand)
        c = self.state.container(cand.container)
        info = self._scan_info([cand], {cand.container: c["image_id"]} if c else {})
        row = self.state.update_scan(cand.digest)
        scanned = info.get((cand.container, cand.digest))
        self.notifier.send(report.build_update_scan(cand, row, scanned[1] if scanned else None, self.cfg),
                           dedupe=False)
        level, verdict = report.update_verdict(row, scanned[1] if scanned else None)
        self.state.log(cand.container, "error" if level == "danger" else ("warning" if level in ("warn", "error") else "info"),
                       tr("Vorab-Prüfung", "Pre-update check") + f" {cand.ref}: {verdict}")

    def _scan_candidate(self, cand) -> None:
        ref = parse_ref(cand.ref)
        name = cand.container
        self.status = tr("prüfe neues Image", "checking new image") + f": {name}"
        log.info("Pre-update check of %s (%s) ...", cand.ref, cand.digest[:19])
        self.state.start_update_scan(cand.digest, cand.ref)
        workdir = os.path.join(self.cfg.tmp_dir, "update-" + cand.digest.split(":", 1)[-1][:16])
        size = 0
        try:
            if ref is None or self.registry is None:
                raise RegistryError(tr("ungültige Image-Referenz", "invalid image reference"))
            image = self.registry.resolve(ref, cand.digest, self.docker.arch())
            size = image.size
            free = shutil.disk_usage(self.cfg.tmp_dir).free
            if free < size + 512 * 1024 * 1024:
                raise RegistryError(tr(f"zu wenig freier Platz im Datenordner ({free >> 20} MB frei, "
                                       f"Image {size >> 20} MB)",
                                       f"not enough free space in the data folder ({free >> 20} MB free, "
                                       f"image {size >> 20} MB)"))
            self.status = tr("lade neues Image", "downloading new image") + f": {name} ({size >> 20} MB)"
            self.registry.write_oci_layout(image, workdir)
            self.status = tr("CVE-Scan des neuen Images", "CVE scan of new image") + f": {name}"
            result = self.trivy.scan_layout(workdir)
            # Ohne OSV wäre das Ergebnis geschönt (Schadpakete fehlen, OSV-Lücken gelten als behoben):
            # dann lieber als fehlgeschlagen melden, "Erneut prüfen" geht ja jederzeit
            extra = self._osv(result)
            for f in result.findings + extra:
                f.kev = self.kev.contains(f.vuln_id)
            self.state.save_image_scan(candidate_key(cand.digest), cand.ref, result.os, result.eosl,
                                       result.findings + extra)
            parts = []
            with self.clam.session():
                for i, layer in enumerate(image.layers, 1):
                    self.status = (tr("Malware-Scan des neuen Images", "Malware scan of new image")
                                   + f": {name} (Layer {i}/{len(image.layers)})")
                    parts.append(self.clam.scan_tar(layer_chunks(Registry.layer_path(workdir, layer))))
            malware = merge_malware(parts)
            self.state.finish_update_scan(cand.digest, size, malware)
            log.info("Pre-update check of %s: malware %s, %d files", cand.ref, malware.status, malware.files)
        except (RegistryError, TrivyError, ClamAVError, OSVError, OSError) as exc:
            log.error("Pre-update check of %s failed: %s", cand.ref, exc)
            self.state.finish_update_scan(cand.digest, size, None, short_error(exc))
        finally:
            shutil.rmtree(workdir, ignore_errors=True)


# ------------------------------------------------------------------ Zeitplan
def next_daily_run(times: tuple[str, ...], after: datetime) -> datetime:
    candidates = []
    for t in times:
        hour, minute = (int(x) for x in t.split(":"))
        candidate = after.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if candidate <= after:
            candidate += timedelta(days=1)
        candidates.append(candidate)
    return min(candidates)


def scheduler(engine: Engine, cfg: Config, state: State, stop: threading.Event) -> None:
    import time

    engine.submit(Job("reconcile", debounce=False, reason="start"))
    last_daily = age_seconds(state.meta_get("last_daily"))
    if state.meta_get("initialized") and (last_daily is None or last_daily > 26 * 3600):
        log.info("Last daily scan is too long ago – catching up")
        engine.submit(Job("daily"))
    last_check = age_seconds(state.meta_get("last_update_check"))
    if cfg.update_check and (last_check is None or last_check > UPDATE_CHECK_INTERVAL):
        engine.submit(Job("update_check"))
    engine.next_daily = next_daily_run(cfg.vuln_scan_times, datetime.now())
    next_reconcile = time.monotonic() + cfg.reconcile_minutes * 60
    while not stop.wait(15):
        if time.monotonic() >= next_reconcile:
            engine.submit(Job("reconcile", debounce=False, reason="intervall"))
            next_reconcile = time.monotonic() + cfg.reconcile_minutes * 60
        now = datetime.now()
        if now >= engine.next_daily:
            engine.submit(Job("daily"))
            engine.next_daily = next_daily_run(cfg.vuln_scan_times, now)
