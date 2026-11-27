"""Externe Bedrohungsdaten: CISA-KEV-Katalog und OSV-Datenbank für Schadpakete."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request

from . import __version__
from .models import KIND_MALICIOUS_PKG, Finding

log = logging.getLogger(__name__)

USER_AGENT = f"dockangel/{__version__}"

KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

# Trivy-Ergebnistyp -> OSV-Ökosystem. Bewusst nur Ökosysteme, für die es
# MAL-Einträge (OpenSSF Malicious Packages) in nennenswerter Zahl gibt.
OSV_ECOSYSTEMS = {
    "node-pkg": "npm", "npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm",
    "python-pkg": "PyPI", "pip": "PyPI", "pipenv": "PyPI", "poetry": "PyPI", "uv": "PyPI",
    "gemspec": "RubyGems", "bundler": "RubyGems",
    "cargo": "crates.io", "rust-binary": "crates.io",
    "nuget": "NuGet", "dotnet-core": "NuGet", "packages-props": "NuGet",
}


def _http_json(url: str, payload: dict | None = None, timeout: int = 60):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - feste https-URLs
        return json.loads(resp.read())


class KEV:
    """CISA Known Exploited Vulnerabilities: CVEs, die nachweislich aktiv ausgenutzt werden."""

    def __init__(self, cache_path: str, enabled: bool):
        self.cache_path = cache_path
        self.enabled = enabled
        self._ids: frozenset[str] = frozenset()
        self._lock = threading.Lock()
        self._last_attempt = 0.0
        if enabled:
            self._load_cache()

    def _load_cache(self) -> None:
        try:
            with open(self.cache_path, encoding="utf-8") as fh:
                self._ids = self._extract(json.load(fh))
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            log.warning("KEV-Cache unlesbar: %s", exc)

    @staticmethod
    def _extract(data: dict) -> frozenset[str]:
        return frozenset(v["cveID"] for v in data.get("vulnerabilities", []) if v.get("cveID"))

    def refresh(self, max_age_hours: int = 20) -> None:
        if not self.enabled:
            return
        with self._lock:
            try:
                if time.time() - os.path.getmtime(self.cache_path) < max_age_hours * 3600 and self._ids:
                    return
            except OSError:
                pass
            # Nach einem Fehlschlag (z. B. offline) höchstens einmal pro Stunde neu versuchen
            if time.time() - self._last_attempt < 3600:
                return
            self._last_attempt = time.time()
            for url in KEV_URLS:
                try:
                    data = _http_json(url)
                    ids = self._extract(data)
                    if not ids:
                        raise ValueError("leerer Katalog")
                    tmp = self.cache_path + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as fh:
                        json.dump(data, fh)
                    os.replace(tmp, self.cache_path)
                    self._ids = ids
                    log.info("KEV-Katalog aktualisiert: %d aktiv ausgenutzte CVEs", len(ids))
                    return
                except (OSError, ValueError, urllib.error.URLError) as exc:
                    log.warning("KEV-Download von %s fehlgeschlagen: %s", url, exc)

    def contains(self, cve_id: str) -> bool:
        return cve_id in self._ids

    def __len__(self) -> int:
        return len(self._ids)


class OSVMalware:
    """Gleicht installierte Sprach-Pakete (npm, PyPI, ...) mit bekannten Schadpaketen ab.

    Dabei werden Paketname, Version und Ökosystem an api.osv.dev gesendet.
    """

    def __init__(self, enabled: bool):
        self.enabled = enabled

    def check(self, packages: list[tuple[str, str, str, str]]) -> list[Finding]:
        if not self.enabled or not packages:
            return []
        unique: dict[tuple[str, str, str], str] = {}
        for rtype, name, version, location in packages:
            ecosystem = OSV_ECOSYSTEMS.get(rtype)
            if ecosystem:
                unique.setdefault((ecosystem, name, version), location)
        if not unique:
            return []
        keys = list(unique)
        findings: list[Finding] = []
        for start in range(0, len(keys), 1000):
            batch = keys[start:start + 1000]
            payload = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in batch]}
            data = _http_json(OSV_BATCH_URL, payload, timeout=120)
            for (ecosystem, name, version), result in zip(batch, data.get("results") or []):
                for vuln in result.get("vulns") or []:
                    vid = vuln.get("id", "")
                    if vid.startswith("MAL-"):
                        findings.append(Finding(
                            vuln_id=vid, pkg=name, installed=version, severity="CRITICAL",
                            title=f"Bekanntes Schadpaket ({ecosystem})",
                            url=f"https://osv.dev/vulnerability/{vid}",
                            target=unique[(ecosystem, name, version)], kind=KIND_MALICIOUS_PKG,
                        ))
        return findings
