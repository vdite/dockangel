"""Schlanker Zugriff auf die Docker Engine API (über den Socket-Proxy, nur lesend)."""

from __future__ import annotations

import logging
import time
from collections.abc import Iterator

import docker
from docker.errors import DockerException, NotFound

from .models import ContainerInfo

log = logging.getLogger(__name__)


class DockerAPI:
    def __init__(self, host: str, timeout: int = 300):
        self.host = host
        self.timeout = timeout
        self._api: docker.APIClient | None = None

    @property
    def api(self) -> docker.APIClient:
        if self._api is None:
            self._api = docker.APIClient(base_url=self.host, version="auto", timeout=self.timeout)
        return self._api

    def wait_until_ready(self, stop_event) -> bool:
        delay = 2
        while not stop_event.is_set():
            try:
                self._api = None
                version = self.api.version()
                log.info("Docker Engine %s (API %s) reachable via %s",
                         version.get("Version"), version.get("ApiVersion"), self.host)
                return True
            except (DockerException, OSError) as exc:
                log.warning("Docker API at %s not reachable (%s), retrying in %ss",
                            self.host, exc, delay)
                if stop_event.wait(delay):
                    return False
                delay = min(delay * 2, 60)
        return False

    def list_containers(self, include_stopped: bool) -> list[ContainerInfo]:
        result = []
        for c in self.api.containers(all=include_stopped):
            names = c.get("Names") or []
            name = names[0].lstrip("/") if names else c["Id"][:12]
            image_id = c.get("ImageID") or ""
            ref = c.get("Image") or ""
            # Wurde das Tag inzwischen auf ein neueres Image umgehängt, zeigt die Liste nur
            # die ID. Die ursprüngliche Referenz steht in Config.Image.
            if not ref or ref.startswith("sha256:") or ref == image_id:
                try:
                    ref = self.api.inspect_container(c["Id"])["Config"]["Image"] or ref
                except DockerException:
                    pass
            result.append(ContainerInfo(
                id=c["Id"], name=name, image_ref=ref, image_id=image_id,
                state=c.get("State") or "", labels=c.get("Labels") or {},
            ))
        return result

    def export(self, container_id: str) -> Iterator[bytes]:
        """Dateisystem eines Containers als unkomprimierter Tar-Stream (wie `docker export`)."""
        return self.api.export(container_id, chunk_size=1 << 20)

    def container_image_id(self, container_id: str) -> str | None:
        """Image-ID, mit der der Container gerade läuft. None, wenn es ihn nicht mehr gibt."""
        try:
            return self.api.inspect_container(container_id).get("Image") or None
        except NotFound:
            return None

    def inspect_image(self, image_id: str) -> dict:
        return self.api.inspect_image(image_id)

    def arch(self) -> str:
        """Architektur des Docker-Hosts im Registry-Format (amd64, arm64, ...)."""
        return self.api.version().get("Arch") or "amd64"

    def stop(self, container_id: str) -> None:
        self.api.stop(container_id, timeout=15)

    def watch_events(self, stop_event, on_event) -> None:
        """Lauscht auf Container-Starts und ruft ``on_event`` auf. Verbindet sich bei Abbruch neu
        (der Socket-Proxy beendet lange Verbindungen regelmäßig)."""
        since = int(time.time())
        while not stop_event.is_set():
            try:
                for event in self.api.events(
                    since=since, decode=True, filters={"type": ["container"], "event": ["start"]}
                ):
                    if stop_event.is_set():
                        return
                    since = max(since, int(event.get("time", since)) + 1)
                    attrs = (event.get("Actor") or {}).get("Attributes") or {}
                    on_event(attrs.get("name", ""))
            except Exception as exc:  # noqa: BLE001 - Stream-Abbrüche sind normal
                log.debug("Docker event stream interrupted: %s", exc)
            stop_event.wait(5)
