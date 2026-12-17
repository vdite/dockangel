"""CVE-Scan von Images mit Trivy."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
from dataclasses import dataclass, field
from datetime import timezone

from .config import Config
from .i18n import tr
from .models import KIND_SECRET, KIND_VULN, Finding
from .util import parse_iso, short_id

log = logging.getLogger(__name__)


class TrivyError(RuntimeError):
    pass


@dataclass
class TrivyReport:
    os: str = ""
    eosl: bool = False
    findings: list[Finding] = field(default_factory=list)
    # (Trivy-Ergebnistyp, Paketname, Version, Fundort) – für den OSV-Abgleich
    packages: list[tuple[str, str, str, str]] = field(default_factory=list)


class Trivy:
    def __init__(self, cfg: Config):
        self.cfg = cfg

    def version(self) -> str:
        try:
            out = subprocess.run(["trivy", "--version"], capture_output=True, text=True, timeout=30)
            return out.stdout.strip().splitlines()[0] if out.stdout.strip() else "?"
        except (OSError, subprocess.SubprocessError):
            return "?"

    def db_info(self) -> dict | None:
        """Stand der Schwachstellen-Datenbank aus dem Cache (ohne Trivy aufzurufen).

        Trivy lädt sie vor einem Scan selbst neu, sobald ``NextUpdate`` erreicht ist.
        """
        try:
            with open(os.path.join(self.cfg.trivy_cache_dir, "db", "metadata.json"), encoding="utf-8") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            return None
        if not isinstance(meta, dict):
            return None
        return {"updated_at": _iso(meta.get("UpdatedAt")), "next_update": _iso(meta.get("NextUpdate")),
                "downloaded_at": _iso(meta.get("DownloadedAt"))}

    def scan(self, image_id: str) -> TrivyReport:
        # Kurze Image-ID statt Tag: das Tag kann inzwischen auf ein anderes Image zeigen
        return self._run(["--image-src", "docker", "--docker-host", self.cfg.docker_host, short_id(image_id)])

    def scan_layout(self, directory: str) -> TrivyReport:
        """Scannt ein heruntergeladenes Image im OCI-Layout (Vorab-Prüfung eines Updates)."""
        return self._run(["--input", directory])

    def _run(self, target: list[str]) -> TrivyReport:
        cmd = [
            "trivy", "image",
            "--format", "json",
            "--no-progress",
            "--disable-telemetry",
            "--skip-version-check",
            "--cache-dir", self.cfg.trivy_cache_dir,
            "--scanners", self.cfg.trivy_scanners,
            "--timeout", self.cfg.trivy_timeout,
        ]
        if self.cfg.osv_malware_check or self.cfg.osv_vuln_check:
            cmd.append("--list-all-pkgs")
        if self.cfg.trivy_ignore_unfixed:
            cmd.append("--ignore-unfixed")
        cmd += list(self.cfg.trivy_extra_args)
        cmd += target

        env = dict(os.environ, TMPDIR=self.cfg.tmp_dir)
        log.debug("Running: %s", " ".join(cmd))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=4 * 3600)
        except subprocess.TimeoutExpired:
            raise TrivyError(tr("Trivy-Scan hat das Zeitlimit überschritten", "Trivy scan exceeded the time limit")) from None
        if proc.returncode != 0:
            tail = "\n".join(proc.stderr.strip().splitlines()[-5:])
            raise TrivyError(tr("Trivy beendet mit Code", "Trivy exited with code") + f" {proc.returncode}: {tail}")
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise TrivyError(tr("Trivy-Ausgabe ist kein gültiges JSON", "Trivy output is not valid JSON") + f": {exc}") from None
        return parse_report(data)


def _iso(value) -> str | None:
    """Trivy-Zeitstempel (Nanosekunden, Z) -> ISO mit Sekunden, wie im Rest von DockAngel."""
    dt = parse_iso(re.sub(r"(\.\d{6})\d+", r"\1", str(value or "")).replace("Z", "+00:00"))
    if dt is None or dt.year < 2000:  # Go-Nullwert 0001-01-01
        return None
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_report(data: dict) -> TrivyReport:
    report = TrivyReport()
    meta = data.get("Metadata") or {}
    os_info = meta.get("OS") or {}
    if os_info:
        report.os = f"{os_info.get('Family', '')} {os_info.get('Name', '')}".strip()
        report.eosl = bool(os_info.get("EOSL"))

    collapsed: dict[str, Finding] = {}

    def add(f: Finding) -> None:
        existing = collapsed.get(f.vkey)
        if existing is None or f.rank > existing.rank:
            collapsed[f.vkey] = f

    for result in data.get("Results") or []:
        target = result.get("Target") or ""
        rtype = result.get("Type") or ""
        for v in result.get("Vulnerabilities") or []:
            title = v.get("Title") or (v.get("Description") or "").strip().split("\n")[0][:200]
            add(Finding(
                vuln_id=v.get("VulnerabilityID") or "?",
                pkg=v.get("PkgName") or v.get("PkgID") or "?",
                installed=v.get("InstalledVersion") or "",
                fixed=v.get("FixedVersion") or "",
                severity=(v.get("Severity") or "UNKNOWN").upper(),
                title=title,
                url=v.get("PrimaryURL") or "",
                target=target,
                status=v.get("Status") or "",
                kind=KIND_VULN,
            ))
        for s in result.get("Secrets") or []:
            add(Finding(
                vuln_id=f"secret:{s.get('RuleID', '?')}",
                pkg=f"{target}:{s.get('StartLine', '?')}",
                severity=(s.get("Severity") or "UNKNOWN").upper(),
                title=s.get("Title") or s.get("Category") or "Secret",
                target=target,
                kind=KIND_SECRET,
            ))
        for p in result.get("Packages") or []:
            name, version = p.get("Name"), p.get("Version")
            if name and version:
                location = p.get("FilePath") or target
                report.packages.append((rtype, name, version, location))

    report.findings = list(collapsed.values())
    return report
