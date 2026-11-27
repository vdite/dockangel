"""Ablaufsteuerung: erkennt neue/aktualisierte Container und koordiniert die Scans.

Alle Scans laufen nacheinander in einem einzigen Worker-Thread. So konkurrieren
Trivy und ClamAV nicht um RAM/CPU und die Datenbanken werden nie parallel geladen.
"""

from __future__ import annotations

import logging
import queue
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from . import report
from .clamav import ClamAV, ClamAVError
from .config import SEV_RANK, Config
from .i18n import tr
from .dockerapi import DockerAPI
from .intel import KEV, OSVMalware
from .models import KIND_MALICIOUS_PKG, ContainerInfo, ContainerReport, Finding, MalwareResult
from .notify import Notifier
from .state import State
from .trivy import Trivy, TrivyError
from .util import age_seconds, falsy, fmt_int, now_iso, short_error, short_id

log = logging.getLogger(__name__)

RETRY_FAILED_SECONDS = 6 * 3600


@dataclass
class Job:
    kind: str  # reconcile | daily | manual
    debounce: bool = True
    targets: tuple[str, ...] = ()
    malware: bool = False
    reason: str = ""
    submitted: str = field(default_factory=now_iso)


class Engine:
    def __init__(self, cfg: Config, state: State, docker: DockerAPI, trivy: Trivy, clam: ClamAV,
                 kev: KEV, osv: OSVMalware, notifier: Notifier):
        self.cfg = cfg
        self.state = state
        self.docker = docker
        self.trivy = trivy
        self.clam = clam
        self.kev = kev
        self.osv = osv
        self.notifier = notifier
        self.queue: queue.Queue[Job] = queue.Queue()
        self.status = tr("startet", "starting")
        self.next_daily: datetime | None = None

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
        out += [j for j in jobs if j.kind == "manual"]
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
            items.append((ch.container, "initial" if initial else ch.kind, ch.prev_image_id))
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
        if targets:
            try:
                with self.clam.session():
                    for rep, c in targets:
                        rep.malware = self._malware_scan(c, rep.reason)
            except ClamAVError as exc:
                log.error("ClamAV not available: %s", exc)
                for rep, c in targets:
                    if rep.malware is None:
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
        for f in result.findings:
            f.kev = self.kev.contains(f.vuln_id)
        try:
            malicious = self.osv.check(result.packages)
        except Exception as exc:  # noqa: BLE001 - OSV ist ein Zusatz, kein Grund zum Abbruch
            log.warning("OSV malicious package check failed: %s", exc)
            malicious = [f for f in self.state.findings(c.image_id) if f.kind == KIND_MALICIOUS_PKG]
        for f in malicious:
            log.warning("Malicious package in %s: %s %s (%s)", c.name, f.pkg, f.installed, f.vuln_id)
        self.state.save_image_scan(c.image_id, c.image_ref, result.os, result.eosl, result.findings + malicious)
        counts = self.state.counts(c.image_id)
        summary = report.counts_line(counts).removeprefix("🛡️ ")
        if counts["malicious"]:
            summary += f", {counts['malicious']} " + tr("Schadpaket(e)!", "malicious package(s)!")
        self.state.log(c.name, "warning" if counts["malicious"] or counts["CRITICAL"] else "info",
                       tr("CVE-Scan", "CVE scan") + f": {summary}")
        return None

    def _malware_scan(self, c: ContainerInfo, reason: str) -> MalwareResult:
        self.status = tr("Malware-Scan", "Malware scan") + f": {c.name}"
        log.info("Malware scan of %s ...", c.name)
        started = now_iso()

        def progress(n: int) -> None:
            self.status = tr("Malware-Scan", "Malware scan") + f": {c.name} ({fmt_int(n)} " + tr("Dateien", "files") + ")"

        try:
            result = self.clam.scan_tar(self.docker.export(c.id), progress=progress)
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
