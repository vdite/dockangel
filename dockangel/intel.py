"""Externe Bedrohungsdaten: CISA-KEV-Katalog und OSV-Datenbank (Schadpakete, Python-Lücken)."""

from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .models import KIND_MALICIOUS_PKG, KIND_VULN, Finding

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
            log.warning("KEV cache unreadable: %s", exc)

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
                        raise ValueError("empty catalog")
                    tmp = self.cache_path + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as fh:
                        json.dump(data, fh)
                    os.replace(tmp, self.cache_path)
                    self._ids = ids
                    log.info("KEV catalog updated: %d actively exploited CVEs", len(ids))
                    return
                except (OSError, ValueError, urllib.error.URLError) as exc:
                    log.warning("KEV download from %s failed: %s", url, exc)

    def contains(self, cve_id: str) -> bool:
        return cve_id in self._ids

    def __len__(self) -> int:
        return len(self._ids)


OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
OSV_LINK = "https://osv.dev/vulnerability/"
# Ökosysteme, in denen zusätzlich normale Lücken aus OSV übernommen werden. Für Python ist das sinnvoll:
# Die Trivy-Datenbank kennt nur von GitHub geprüfte Einträge, die PyPA-Datenbank (PYSEC) ist oft Tage schneller.
OSV_VULN_ECOSYSTEMS = frozenset({"PyPI"})
_GHSA_SEVERITY = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}
_VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+)*)")


def _version(text: str) -> tuple[int, ...] | None:
    m = _VERSION_RE.match((text or "").strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def _norm_pkg(name: str) -> str:
    """PyPI-Namen vergleichen wie pip: Groß/klein und -_. sind gleich."""
    return re.sub(r"[-_.]+", "-", (name or "").lower())


def cvss3_score(vector: str) -> float | None:
    """Basis-Score aus einem CVSS-3.x-Vektor (Formel aus der FIRST-Spezifikation)."""
    if not vector.startswith("CVSS:3."):
        return None
    m = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        scope_changed = m["S"] == "C"
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        c, i, a = ({"H": 0.56, "L": 0.22, "N": 0.0}[m[k]] for k in ("C", "I", "A"))
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = min(1.08 * (impact + exploitability), 10) if scope_changed else min(impact + exploitability, 10)
    scaled = round(raw * 100000)  # Roundup aus CVSS 3.1, Anhang A
    return scaled / 100000 if scaled % 10000 == 0 else (math.floor(scaled / 10000) + 1) / 10


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW" if score > 0 else "UNKNOWN"


def osv_severity(vuln: dict) -> str:
    label = _GHSA_SEVERITY.get(str((vuln.get("database_specific") or {}).get("severity") or "").upper())
    if label:
        return label
    scores = [cvss3_score(s.get("score") or "") for s in vuln.get("severity") or [] if s.get("type") == "CVSS_V3"]
    return severity_from_score(max((s for s in scores if s is not None), default=None))


def fixed_version(affected: list[dict], name: str, installed: str) -> str:
    """Kleinste korrigierte Version oberhalb der installierten, leer wenn es keine gibt."""
    cur = _version(installed)
    fixes = set()
    for entry in affected:
        if _norm_pkg((entry.get("package") or {}).get("name", "")) != _norm_pkg(name):
            continue
        for rng in entry.get("ranges") or []:
            if rng.get("type") != "ECOSYSTEM":
                continue
            for event in rng.get("events") or []:
                fix = event.get("fixed")
                if fix and (cur is None or (_version(fix) or ()) > cur):
                    fixes.add(fix)
    return min(fixes, key=lambda v: _version(v) or ()) if fixes else ""


def primary_id(vuln_id: str, aliases: list[str]) -> str:
    """CVE vor GHSA vor dem Rest: So heißen die Lücken auch bei Trivy und im KEV-Katalog."""
    ids = [vuln_id] + list(aliases)
    for prefix in ("CVE-", "GHSA-"):
        found = sorted(i for i in ids if i.startswith(prefix))
        if found:
            return found[0]
    return vuln_id


def is_osv_vuln(f: Finding) -> bool:
    return f.kind == KIND_VULN and f.url.startswith(OSV_LINK)


class OSV:
    """Gleicht installierte Sprach-Pakete (npm, PyPI, ...) mit der OSV-Datenbank ab.

    - Bekannte Schadpakete (MAL-Einträge) in allen Ökosystemen aus OSV_ECOSYSTEMS.
    - Normale Lücken für Python-Pakete, die Trivy (noch) nicht kennt.

    Dabei werden Paketname, Version und Ökosystem an api.osv.dev gesendet.
    """

    def __init__(self, malware: bool, vulns: bool = False, cache_path: str = ""):
        self.malware = malware
        self.vulns = vulns
        self.cache_path = cache_path
        self._cache: dict[str, dict] | None = None

    @property
    def enabled(self) -> bool:
        return self.malware or self.vulns

    # ------------------------------------------------------------ Details
    def _load_cache(self) -> dict[str, dict]:
        if self._cache is None:
            self._cache = {}
            if self.cache_path:
                try:
                    with open(self.cache_path, encoding="utf-8") as fh:
                        self._cache = json.load(fh)
                except FileNotFoundError:
                    pass
                except (OSError, ValueError) as exc:
                    log.warning("OSV cache unreadable: %s", exc)
        return self._cache

    def _save_cache(self) -> None:
        if not self.cache_path or self._cache is None:
            return
        tmp = self.cache_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self._cache, fh)
            os.replace(tmp, self.cache_path)
        except OSError as exc:
            log.warning("OSV cache not writable: %s", exc)

    def _details(self, wanted: dict[str, str]) -> dict[str, dict]:
        """Einträge per ID holen. ``wanted``: ID -> modified (aus querybatch); gecacht, bis sich modified ändert."""
        cache = self._load_cache()
        changed = False
        out = {}
        for vid, modified in wanted.items():
            entry = cache.get(vid)
            if entry is None or entry.get("modified") != modified:
                data = _http_json(OSV_VULN_URL + urllib.parse.quote(vid, safe=""))
                entry = {
                    "modified": modified, "aliases": data.get("aliases") or [],
                    "summary": (data.get("summary") or (data.get("details") or "").strip().split("\n")[0])[:200],
                    "severity": osv_severity(data), "withdrawn": bool(data.get("withdrawn")),
                    "affected": [{"package": {"name": (a.get("package") or {}).get("name", "")},
                                  "ranges": a.get("ranges") or []} for a in data.get("affected") or []],
                }
                cache[vid] = entry
                changed = True
            out[vid] = entry
        if changed:
            self._save_cache()
        return out

    # ------------------------------------------------------------- Abgleich
    def check(self, packages: list[tuple[str, str, str, str]], known: list[Finding] = (),
              include_unfixed: bool = True) -> list[Finding]:
        """Schadpakete plus Python-Lücken, die nicht schon in ``known`` (Trivy) stehen."""
        if not self.enabled or not packages:
            return []
        unique: dict[tuple[str, str, str], str] = {}
        for rtype, name, version, location in packages:
            ecosystem = OSV_ECOSYSTEMS.get(rtype)
            if ecosystem and (self.malware or ecosystem in OSV_VULN_ECOSYSTEMS):
                unique.setdefault((ecosystem, name, version), location)
        if not unique:
            return []
        keys = list(unique)
        malicious: list[Finding] = []
        hits: list[tuple[tuple[str, str, str], str, str]] = []  # (Paket, OSV-ID, modified)
        for start in range(0, len(keys), 1000):
            batch = keys[start:start + 1000]
            payload = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in batch]}
            data = _http_json(OSV_BATCH_URL, payload, timeout=120)
            for key, result in zip(batch, data.get("results") or []):
                ecosystem, name, version = key
                for vuln in result.get("vulns") or []:
                    vid = vuln.get("id", "")
                    if vid.startswith("MAL-"):
                        if self.malware:
                            malicious.append(Finding(
                                vuln_id=vid, pkg=name, installed=version, severity="CRITICAL",
                                title=f"Bekanntes Schadpaket ({ecosystem})", url=OSV_LINK + vid,
                                target=unique[key], kind=KIND_MALICIOUS_PKG,
                            ))
                    elif self.vulns and ecosystem in OSV_VULN_ECOSYSTEMS and vid:
                        hits.append((key, vid, vuln.get("modified", "")))
        return malicious + (self._vulns(hits, unique, known, include_unfixed) if hits else [])

    def _vulns(self, hits, unique, known, include_unfixed: bool) -> list[Finding]:
        details = self._details({vid: modified for _, vid, modified in hits})
        have = {(f.vuln_id, _norm_pkg(f.pkg)) for f in known}
        merged: dict[tuple[str, str], Finding] = {}
        for (ecosystem, name, version), vid, _ in hits:
            d = details[vid]
            if d["withdrawn"]:
                continue
            ids = [vid] + d["aliases"]
            if any((i, _norm_pkg(name)) in have for i in ids):
                continue  # Trivy kennt die Lücke schon
            fixed = fixed_version(d["affected"], name, version)
            f = Finding(
                vuln_id=primary_id(vid, d["aliases"]), pkg=name, installed=version, fixed=fixed,
                severity=d["severity"], title=d["summary"], url=OSV_LINK + vid,
                target=unique[(ecosystem, name, version)], status="fixed" if fixed else "affected", kind=KIND_VULN,
            )
            other = merged.get(f.vkey)  # PYSEC und GHSA beschreiben oft dieselbe Lücke
            if other is not None:
                if f.rank > other.rank:
                    other.severity = f.severity
                if f.fixed and (not other.fixed or (_version(f.fixed) or ()) > (_version(other.fixed) or ())):
                    other.fixed, other.status = f.fixed, f.status  # Quellen uneins: die sichere, höhere Version
                if not other.title:
                    other.title = f.title
                continue
            merged[f.vkey] = f
        return [f for f in merged.values() if include_unfixed or f.fixed]
