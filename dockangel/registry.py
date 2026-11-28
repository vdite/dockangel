"""Lesender Zugriff auf Container-Registries (OCI Distribution API), ganz ohne Docker.

Damit prüft DockAngel, ob es für ein Tag ein neueres Image gibt, und lädt Kandidaten für die
Vorab-Prüfung herunter. Der Socket-Proxy bleibt dabei rein lesend.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from . import __version__

log = logging.getLogger(__name__)

INDEX_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)
MANIFEST_TYPES = (
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
ACCEPT = ", ".join(INDEX_TYPES + MANIFEST_TYPES)
USER_AGENT = f"dockangel/{__version__}"
CHUNK = 1 << 20


class RegistryError(RuntimeError):
    pass


@dataclass(frozen=True)
class ImageRef:
    registry: str  # Host für die API, z. B. registry-1.docker.io
    repository: str  # z. B. library/postgres
    tag: str = "latest"

    @property
    def name(self) -> str:
        """Kurzform wie in docker-compose (docker.io und library/ weggelassen)."""
        if self.registry == "registry-1.docker.io":
            repo = self.repository.removeprefix("library/")
            return repo
        return f"{self.registry}/{self.repository}"

    def with_tag(self, tag: str) -> "ImageRef":
        return ImageRef(self.registry, self.repository, tag)

    def __str__(self) -> str:
        return f"{self.name}:{self.tag}"


def parse_ref(ref: str) -> ImageRef | None:
    """'postgres:16-alpine', 'ghcr.io/x/y:1.2', 'lscr.io/linuxserver/duplicati' -> ImageRef."""
    ref = (ref or "").strip()
    if not ref or ref.startswith("sha256:"):
        return None
    ref = ref.split("@", 1)[0]
    name, tag = ref, "latest"
    if ":" in ref.rsplit("/", 1)[-1]:
        name, tag = ref.rsplit(":", 1)
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        host, repo = first, rest
    else:
        host, repo = "docker.io", name
    if host in ("docker.io", "index.docker.io"):
        host = "registry-1.docker.io"
        if "/" not in repo:
            repo = "library/" + repo
    if not re.fullmatch(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*", repo) or not re.fullmatch(r"[\w][\w.-]{0,127}", tag):
        return None
    return ImageRef(host.lower(), repo, tag)


def same_repository(a: ImageRef, b: ImageRef) -> bool:
    return (a.registry, a.repository) == (b.registry, b.repository)


@dataclass
class Layer:
    digest: str
    media_type: str
    size: int


@dataclass
class ResolvedImage:
    ref: ImageRef
    digest: str  # Digest, den die Registry für das Tag liefert (Index oder Manifest)
    manifest_digest: str
    manifest_raw: bytes
    manifest_type: str
    config_digest: str
    config_raw: bytes
    layers: list[Layer] = field(default_factory=list)

    @property
    def config(self) -> dict:
        try:
            return json.loads(self.config_raw)
        except ValueError:
            return {}

    @property
    def labels(self) -> dict:
        return (self.config.get("config") or {}).get("Labels") or {}

    @property
    def size(self) -> int:
        return sum(layer.size for layer in self.layers)


class _NoAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """Blobs liegen oft auf einem CDN mit signierten Links: dorthin kein Registry-Token mitschicken."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlparse(newurl).netloc != urllib.parse.urlparse(req.full_url).netloc:
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Registry:
    def __init__(self, timeout: int = 60):
        self.timeout = timeout
        self._tokens: dict[tuple[str, str], str] = {}
        self._opener = urllib.request.build_opener(_NoAuthOnRedirect())

    # ----------------------------------------------------------------- HTTP
    def _token(self, challenge: str, ref: ImageRef) -> str | None:
        if not challenge.lower().startswith("bearer "):
            return None
        params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        realm = params.get("realm", "")
        if not realm.startswith("https://"):
            return None
        query = {"service": params.get("service", ""), "scope": params.get("scope") or f"repository:{ref.repository}:pull"}
        url = realm + "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v})
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with self._opener.open(req, timeout=self.timeout) as resp:
            data = json.load(resp)
        return data.get("token") or data.get("access_token")

    def _open(self, method: str, ref: ImageRef, path: str, accept: str | None = None):
        url = f"https://{ref.registry}/v2/{ref.repository}/{path}"
        key = (ref.registry, ref.repository)
        for attempt in (1, 2):
            headers = {"User-Agent": USER_AGENT}
            if accept:
                headers["Accept"] = accept
            if key in self._tokens:
                headers["Authorization"] = f"Bearer {self._tokens[key]}"
            try:
                return self._opener.open(urllib.request.Request(url, method=method, headers=headers),
                                         timeout=self.timeout)
            except urllib.error.HTTPError as exc:
                challenge = exc.headers.get("WWW-Authenticate", "") if exc.headers else ""
                if exc.code == 401 and attempt == 1 and challenge:
                    token = self._token(challenge, ref)
                    if token:
                        self._tokens[key] = token
                        continue
                raise RegistryError(f"HTTP {exc.code} {exc.reason} ({ref.registry})") from None
            except (urllib.error.URLError, OSError) as exc:
                raise RegistryError(f"{ref.registry}: {exc}") from None
        raise RegistryError(f"{ref.registry}: authentication failed")

    # ------------------------------------------------------------ Manifeste
    def head_digest(self, ref: ImageRef) -> str:
        """Digest, auf den das Tag gerade zeigt. Zählt bei Docker Hub nicht gegen das Download-Limit."""
        with self._open("HEAD", ref, f"manifests/{ref.tag}", ACCEPT) as resp:
            digest = resp.headers.get("Docker-Content-Digest", "")
        if digest.startswith("sha256:"):
            return digest
        _, raw, _ = self._manifest(ref, ref.tag)
        return _sha256(raw)

    def _manifest(self, ref: ImageRef, reference: str) -> tuple[str, bytes, dict]:
        with self._open("GET", ref, f"manifests/{reference}", ACCEPT) as resp:
            raw = resp.read(8 << 20)
            media_type = resp.headers.get("Content-Type", "").split(";")[0].strip()
        try:
            data = json.loads(raw)
        except ValueError:
            raise RegistryError(f"{ref}: manifest is not valid JSON") from None
        if reference.startswith("sha256:") and _sha256(raw) != reference:
            raise RegistryError(f"{ref}: manifest digest mismatch")
        return media_type or data.get("mediaType", ""), raw, data

    @staticmethod
    def _platform_entry(ref: ImageRef, index: dict, arch: str) -> str:
        candidates = [m for m in index.get("manifests") or []
                      if (m.get("platform") or {}).get("os") == "linux"
                      and (m.get("platform") or {}).get("architecture") == arch]
        if not candidates:
            raise RegistryError(f"{ref}: no image for linux/{arch}")
        return candidates[0]["digest"]

    def platform_digest(self, ref: ImageRef, digest: str, arch: str) -> str:
        """Manifest-Digest für linux/<arch> hinter ``digest`` (Index oder schon das Manifest)."""
        media_type, _, data = self._manifest(ref, digest)
        if media_type in INDEX_TYPES or "manifests" in data:
            return self._platform_entry(ref, data, arch)
        return digest

    def resolve(self, ref: ImageRef, digest: str, arch: str) -> ResolvedImage:
        """Index -> Manifest für linux/<arch> -> Config. ``digest`` pinnt das geprüfte Image."""
        media_type, raw, data = self._manifest(ref, digest)
        manifest_digest = digest
        if media_type in INDEX_TYPES or "manifests" in data:
            manifest_digest = self._platform_entry(ref, data, arch)
            media_type, raw, data = self._manifest(ref, manifest_digest)
        if not data.get("layers") or "config" not in data:
            raise RegistryError(f"{ref}: unsupported manifest ({media_type})")
        config_digest = data["config"]["digest"]
        config_raw = self._blob_bytes(ref, config_digest, 16 << 20)
        layers = [Layer(layer["digest"], layer.get("mediaType", ""), int(layer.get("size") or 0))
                  for layer in data["layers"]]
        return ResolvedImage(ref, digest, manifest_digest, raw, media_type, config_digest, config_raw, layers)

    # ----------------------------------------------------------------- Blobs
    def _blob_bytes(self, ref: ImageRef, digest: str, limit: int) -> bytes:
        with self._open("GET", ref, f"blobs/{digest}") as resp:
            data = resp.read(limit + 1)
        if len(data) > limit:
            raise RegistryError(f"{ref}: blob {digest[:19]} too large")
        if _sha256(data) != digest:
            raise RegistryError(f"{ref}: blob digest mismatch")
        return data

    def download_blob(self, ref: ImageRef, digest: str, path: str) -> int:
        """Lädt einen Blob in eine Datei und prüft dabei die Prüfsumme."""
        h = hashlib.sha256()
        size = 0
        with self._open("GET", ref, f"blobs/{digest}") as resp, open(path, "wb") as fh:
            while True:
                chunk = resp.read(CHUNK)
                if not chunk:
                    break
                h.update(chunk)
                fh.write(chunk)
                size += len(chunk)
        if "sha256:" + h.hexdigest() != digest:
            os.unlink(path)
            raise RegistryError(f"{ref}: layer {digest[:19]} digest mismatch")
        return size

    def write_oci_layout(self, image: ResolvedImage, directory: str) -> None:
        """Speichert das Image als OCI-Layout (für trivy --input) – jede Datei per Prüfsumme verifiziert."""
        blobs = os.path.join(directory, "blobs", "sha256")
        os.makedirs(blobs, exist_ok=True)
        with open(os.path.join(directory, "oci-layout"), "w") as fh:
            json.dump({"imageLayoutVersion": "1.0.0"}, fh)
        with open(os.path.join(blobs, image.manifest_digest.split(":", 1)[1]), "wb") as fh:
            fh.write(image.manifest_raw)
        with open(os.path.join(blobs, image.config_digest.split(":", 1)[1]), "wb") as fh:
            fh.write(image.config_raw)
        for layer in image.layers:
            self.download_blob(image.ref, layer.digest, os.path.join(blobs, layer.digest.split(":", 1)[1]))
        index = {"schemaVersion": 2, "manifests": [{
            "mediaType": image.manifest_type or MANIFEST_TYPES[0], "digest": image.manifest_digest,
            "size": len(image.manifest_raw), "annotations": {"org.opencontainers.image.ref.name": image.ref.tag},
        }]}
        with open(os.path.join(directory, "index.json"), "w") as fh:
            json.dump(index, fh)

    @staticmethod
    def layer_path(directory: str, layer: Layer) -> str:
        return os.path.join(directory, "blobs", "sha256", layer.digest.split(":", 1)[1])
