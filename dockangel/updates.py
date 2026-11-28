"""Update-Prüfung: Gibt es für einen Container ein neueres Image, und ist es sauber?

Zwei Wege, die sich ergänzen:
- Digest-Vergleich: Zeigt das Tag (z. B. latest oder 16-alpine) in der Registry auf ein anderes Image?
- Versions-Abgleich: Laut Label stammt das Image aus einem GitHub-Repo. Gibt es dort eine neuere Release,
  und existiert das Image dazu schon in der Registry?

Heruntergeladen wird dabei nichts. Erst "Neues Image prüfen" (oder UPDATE_AUTO_SCAN) lädt den Kandidaten
einmal in einen temporären Ordner, prüft ihn mit Trivy und ClamAV und löscht ihn wieder.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.request
import zlib
from collections.abc import Iterator
from dataclasses import dataclass

from . import __version__
from .models import KIND_MALICIOUS_PKG, ContainerInfo, Finding, MalwareResult
from .registry import ImageRef, Registry, RegistryError, ResolvedImage, parse_ref, same_repository
from .util import age_seconds, now_iso

log = logging.getLogger(__name__)

VERSION_LABEL = "org.opencontainers.image.version"
SOURCE_LABEL = "org.opencontainers.image.source"
GITHUB_CACHE_SECONDS = 20 * 3600
_VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+)*)")
CHUNK = 1 << 20


def version_tuple(text: str | None) -> tuple[int, ...] | None:
    m = _VERSION_RE.match((text or "").strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def github_repo(source: str | None) -> str | None:
    """'https://github.com/owner/repo(.git)(/tree/...)' -> 'owner/repo'."""
    m = re.match(r"^(?:https?://|git@)github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", (source or "").strip())
    if not m:
        return None
    return f"{m.group(1)}/{m.group(2).removesuffix('.git')}"


@dataclass
class Candidate:
    container: str
    kind: str  # digest = gleiches Tag, neues Image | version = neuere Release | release = Release ohne Image
    ref: str  # Image-Referenz des neuen Images (name:tag), leer bei release
    digest: str
    version: str
    current_version: str
    major: bool
    release_url: str

    @property
    def scannable(self) -> bool:
        return bool(self.ref and self.digest)


class GitHub:
    """Releases eines Repos, gecacht in der Datenbank (60 Anfragen/Stunde ohne Token)."""

    def __init__(self, state, token: str = ""):
        self.state = state
        self.token = token

    def releases(self, repo: str) -> list[dict]:
        key = f"github_releases:{repo}"
        cached = self.state.meta_get(key)
        if cached:
            try:
                data = json.loads(cached)
                age = age_seconds(data.get("ts"))
                if age is not None and age < GITHUB_CACHE_SECONDS:
                    return data["releases"]
            except (ValueError, KeyError, TypeError):
                pass
        headers = {"Accept": "application/vnd.github+json", "User-Agent": f"dockangel/{__version__}",
                   "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases?per_page=50", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - feste https-URL
                items = json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                items = []
            else:
                log.warning("GitHub releases for %s: HTTP %s", repo, exc.code)
                return []
        except (urllib.error.URLError, OSError, ValueError) as exc:
            log.warning("GitHub releases for %s: %s", repo, exc)
            return []
        releases = [{"tag": r.get("tag_name") or "", "url": r.get("html_url") or ""}
                    for r in items if isinstance(r, dict) and not r.get("draft") and not r.get("prerelease")]
        releases = [r for r in releases if version_tuple(r["tag"])]
        self.state.meta_set(key, json.dumps({"ts": now_iso(), "releases": releases}))
        return releases


class UpdateChecker:
    def __init__(self, docker, registry: Registry, github: GitHub):
        self.docker = docker
        self.registry = registry
        self.github = github

    def _arch(self) -> str:
        try:
            return self.docker.arch()
        except Exception:  # noqa: BLE001
            return "amd64"

    def _find_tag(self, ref: ImageRef, release_tag: str) -> tuple[str, str]:
        for tag in dict.fromkeys((release_tag, release_tag.removeprefix("v"))):
            try:
                return tag, self.registry.head_digest(ref.with_tag(tag))
            except RegistryError:
                continue
        return "", ""

    def _is_running(self, ref: ImageRef, img: ResolvedImage, image_id: str, local: set[str]) -> bool:
        """Ist das Image hinter dem Tag für unsere Plattform dasselbe, das schon läuft?

        Multi-Arch-Tags zeigen auf eine Image-Liste (Index). Die bekommt einen neuen Digest, sobald irgendeine
        Plattform neu gebaut wird, auch wenn sich das Image für diesen Server nicht geändert hat.
        """
        if img.config_digest == image_id or img.manifest_digest in local:
            return True  # klassischer Image-Store: Image-ID = Config-Digest
        for digest in local:  # containerd-Image-Store: alte Liste nachschlagen, solange die Registry sie hat
            try:
                if self.registry.platform_digest(ref, digest, self._arch()) == img.manifest_digest:
                    return True
            except RegistryError:
                continue
        return False

    def candidates_for(self, c: ContainerInfo) -> list[Candidate]:
        ref = parse_ref(c.image_ref)
        if ref is None:
            return []
        try:
            info = self.docker.inspect_image(c.image_id)
        except Exception:  # noqa: BLE001
            return []
        labels = (info.get("Config") or {}).get("Labels") or {}
        local = set()
        for rd in info.get("RepoDigests") or []:
            name, _, digest = rd.partition("@")
            other = parse_ref(name)
            if digest and other and same_repository(other, ref):
                local.add(digest)
        if not local:
            return []  # lokal gebaut oder importiert: nichts nach außen fragen (privater Name!)
        label_version = labels.get(VERSION_LABEL, "")
        current = label_version if version_tuple(label_version) else (ref.tag if version_tuple(ref.tag) else "")
        out: list[Candidate] = []

        # A) Gleiches Tag, neues Image
        try:
            remote = self.registry.head_digest(ref)
        except RegistryError as exc:
            log.debug("Update check %s: %s", ref, exc)
            remote = ""
        if remote and remote not in local:
            resolved = None
            try:
                resolved = self.registry.resolve(ref, remote, self._arch())
            except RegistryError as exc:
                log.debug("Update check %s: %s", ref, exc)
            if resolved is not None and self._is_running(ref, resolved, c.image_id, local):
                log.debug("Update check %s: only the image list changed, same image for this platform", ref)
            else:
                version = resolved.labels.get(VERSION_LABEL, "") if resolved is not None else ""
                out.append(Candidate(c.name, "digest", str(ref), remote,
                                     version if version != label_version else "", current, False, ""))

        # B) Neuere Release auf GitHub
        repo = github_repo(labels.get(SOURCE_LABEL))
        cur = version_tuple(current)
        if repo and cur:
            newer = [r for r in self.github.releases(repo) if version_tuple(r["tag"]) > cur]
            if newer:
                best = max(newer, key=lambda r: version_tuple(r["tag"]))
                picks = [best]
                if version_tuple(best["tag"])[0] != cur[0]:
                    same = [r for r in newer if version_tuple(r["tag"])[0] == cur[0]]
                    if same:
                        picks.append(max(same, key=lambda r: version_tuple(r["tag"])))
                for r in picks:
                    major = version_tuple(r["tag"])[0] != cur[0]
                    version = r["tag"].removeprefix("v")
                    tag, digest = self._find_tag(ref, r["tag"])
                    if any(x.digest and x.digest == digest for x in out):
                        for x in out:  # dasselbe Image wie beim Digest-Vergleich: nur Version ergänzen
                            if x.digest == digest:
                                x.version, x.major, x.release_url = version, major, r["url"]
                        continue
                    if digest and digest in local:
                        continue
                    if digest:
                        out.append(Candidate(c.name, "version", str(ref.with_tag(tag)), digest, version, current,
                                             major, r["url"]))
                    else:
                        out.append(Candidate(c.name, "release", "", "", version, current, major, r["url"]))
        return out

    def check(self, containers: list[ContainerInfo]) -> dict[str, list[Candidate]]:
        result: dict[str, list[Candidate]] = {}
        seen: dict[tuple[str, str], list[Candidate]] = {}
        for c in containers:
            key = (c.image_ref, c.image_id)
            if key not in seen:
                seen[key] = self.candidates_for(c)
            result[c.name] = [Candidate(**{**cand.__dict__, "container": c.name}) for cand in seen[key]]
        return result


# ----------------------------------------------------------------------- Layer
def layer_chunks(path: str) -> Iterator[bytes]:
    """Inhalt eines Layer-Blobs als unkomprimierter Tar-Stream (gzip oder unkomprimiert)."""
    with open(path, "rb") as fh:
        head = fh.read(4)
        fh.seek(0)
        if head == b"\x28\xb5\x2f\xfd":
            raise RegistryError("zstd-compressed layer is not supported")
        d = zlib.decompressobj(16 + zlib.MAX_WBITS) if head[:2] == b"\x1f\x8b" else None
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            yield d.decompress(chunk) if d else chunk
        if d:
            yield d.flush()


def merge_malware(results: list[MalwareResult]) -> MalwareResult:
    merged = MalwareResult(status="clean", db_version=next((r.db_version for r in results if r.db_version), ""))
    errors = []
    for r in results:
        merged.files += r.files
        merged.bytes += r.bytes
        merged.skipped += r.skipped
        merged.errors += r.errors
        merged.hits += r.hits
        merged.duration += r.duration
        if r.error:
            errors.append(r.error)
    merged.error = "; ".join(dict.fromkeys(errors))
    if merged.active_hits:
        merged.status = "infected"
    elif merged.error:
        merged.status = "error"
    return merged


# ------------------------------------------------------------------ Vergleich
@dataclass
class Comparison:
    added: list[Finding]
    removed: list[Finding]
    new_kev: list[str]  # IDs aktiv ausgenutzter Lücken, die das neue Image mitbringt
    new_malicious: list[Finding]
    counts_new: dict
    counts_current: dict | None

    @property
    def verdict(self) -> str:
        """danger | warn | ok (ohne Malware-Ergebnis)"""
        if self.new_malicious:
            return "danger"
        if self.new_kev:
            return "warn"
        return "ok"


def compare(state, current_image_id: str, candidate_key: str) -> Comparison:
    cur = {f.vkey: f for f in state.findings(current_image_id)}
    new = {f.vkey: f for f in state.findings(candidate_key)}
    added = [f for k, f in new.items() if k not in cur]
    removed = [f for k, f in cur.items() if k not in new]
    new_kev = sorted({f.vuln_id for f in added if f.kev and f.kind != KIND_MALICIOUS_PKG})
    has_current = state.image_scan(current_image_id) is not None
    return Comparison(added, removed, new_kev, [f for f in added if f.kind == KIND_MALICIOUS_PKG],
                      state.counts(candidate_key), state.counts(current_image_id) if has_current else None)


def candidate_key(digest: str) -> str:
    return "update:" + digest
