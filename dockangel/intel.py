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
OSV_MAX_PAGES = 20
_GHSA_SEVERITY = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}
_PEP440 = re.compile(
    r"^v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>\d*))?"
    r"(?:-(?P<post_implicit>\d+)|[-_.]?(?P<post>post|rev|r)[-_.]?(?P<post_n>\d*))?"
    r"(?:[-_.]?(?P<dev>dev)[-_.]?(?P<dev_n>\d*))?(?:\+[a-z0-9.]*)?$", re.IGNORECASE)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def _version(text: str) -> tuple | None:
    """Sortierschlüssel nach PEP 440 (dev < a < b < rc < final < post), None wenn nicht lesbar."""
    m = _PEP440.match((text or "").strip())
    if not m:
        return None
    release = [int(x) for x in m["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()  # 1.0 == 1.0.0
    if m["pre"]:
        pre = (_PRE_RANK[m["pre"].lower()], int(m["pre_n"] or 0))
    elif m["dev"] and not (m["post"] or m["post_implicit"]):
        pre = (-1, 0)  # 1.0.dev1 kommt vor 1.0a1
    else:
        pre = (3, 0)
    post = int(m["post_implicit"] or m["post_n"] or 0) if (m["post"] or m["post_implicit"]) else -1
    dev = (0, int(m["dev_n"] or 0)) if m["dev"] else (1, 0)
    return (int(m["epoch"] or 0), tuple(release), pre, post, dev)


def _newer(a: str, b: str) -> bool:
    ka, kb = _version(a), _version(b)
    return ka is not None and (kb is None or ka > kb)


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
                if not fix:
                    continue
                key = _version(fix)
                # Nicht lesbare Versionen behalten: OSV sagt ja, dass die installierte betroffen ist
                if cur is None or key is None or key > cur:
                    fixes.add(fix)
    readable = sorted((f for f in fixes if _version(f) is not None), key=_version)
    return (readable or sorted(fixes) or [""])[0]


def primary_id(vuln_id: str, aliases: list[str]) -> str:
    """CVE vor GHSA vor dem Rest: So heißen die Lücken auch bei Trivy und im KEV-Katalog."""
    ids = [vuln_id] + list(aliases)
    for prefix in ("CVE-", "GHSA-"):
        found = sorted(i for i in ids if i.startswith(prefix))
        if found:
            return found[0]
    return vuln_id


class OSVError(RuntimeError):
    """OSV-Abgleich gescheitert. ``partial`` enthält, was trotzdem sicher erkannt wurde (Schadpakete)."""

    def __init__(self, message: str, partial: list[Finding] | None = None):
        super().__init__(message)
        self.partial = partial or []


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
        malicious: list[Finding] = []
        hits: list[tuple[tuple[str, str, str], str, str]] = []  # (Paket, OSV-ID, modified)
        try:
            for key, vuln in self._query(list(unique)):
                ecosystem, name, version = key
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
        except Exception as exc:  # noqa: BLE001 - z. B. Folgeseite gescheitert: schon gefundene Schadpakete behalten
            raise OSVError(f"OSV query failed: {exc}", partial=malicious) from exc
        try:
            vulns = self._vulns(hits, unique, known, include_unfixed) if hits else []
        except Exception as exc:  # noqa: BLE001 - Schadpakete trotzdem weitergeben
            raise OSVError(f"OSV vulnerability details failed: {exc}", partial=malicious) from exc
        return malicious + vulns

    def _query(self, keys: list[tuple[str, str, str]]):
        """querybatch in Blöcken zu 1000, mit Folgeseiten (next_page_token) je Paket."""
        for start in range(0, len(keys), 1000):
            pending = [(key, None) for key in keys[start:start + 1000]]
            for _ in range(OSV_MAX_PAGES):
                if not pending:
                    break
                queries = []
                for (e, n, v), token in pending:
                    q = {"package": {"ecosystem": e, "name": n}, "version": v}
                    if token:
                        q["page_token"] = token
                    queries.append(q)
                data = _http_json(OSV_BATCH_URL, {"queries": queries}, timeout=120)
                results = data.get("results") or []
                if len(results) != len(pending):
                    raise ValueError(f"expected {len(pending)} results, got {len(results)}")
                nxt = []
                for (key, _), result in zip(pending, results):
                    for vuln in result.get("vulns") or []:
                        yield key, vuln
                    if result.get("next_page_token"):
                        nxt.append((key, result["next_page_token"]))
                pending = nxt
            else:
                if pending:
                    raise ValueError("too many result pages")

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
                if f.fixed and (not other.fixed or _newer(f.fixed, other.fixed)):
                    other.fixed, other.status = f.fixed, f.status  # Quellen uneins: die sichere, höhere Version
                if not other.title:
                    other.title = f.title
                continue
            merged[f.vkey] = f
        return [f for f in merged.values() if include_unfixed or f.fixed]
