"""Datenklassen, die zwischen den Modulen ausgetauscht werden."""

from __future__ import annotations

from dataclasses import dataclass, field

from .config import SEV_RANK
from .util import truthy

# Arten von Findings
KIND_VULN = "vuln"
KIND_SECRET = "secret"
KIND_MALICIOUS_PKG = "malicious-pkg"


@dataclass
class Finding:
    vuln_id: str
    pkg: str
    installed: str = ""
    fixed: str = ""
    severity: str = "UNKNOWN"
    title: str = ""
    url: str = ""
    target: str = ""
    status: str = ""
    kind: str = KIND_VULN
    kev: bool = False

    @property
    def vkey(self) -> str:
        return f"{self.vuln_id}|{self.pkg}"

    @property
    def rank(self) -> int:
        return SEV_RANK.get(self.severity, 0)


@dataclass
class MalwareHit:
    path: str
    signature: str
    ignored: bool = False


@dataclass
class MalwareResult:
    status: str  # clean | infected | error
    files: int = 0
    bytes: int = 0
    skipped: int = 0
    errors: int = 0
    hits: list[MalwareHit] = field(default_factory=list)
    db_version: str = ""
    error: str = ""
    duration: float = 0.0

    @property
    def active_hits(self) -> list[MalwareHit]:
        return [h for h in self.hits if not h.ignored]


@dataclass(frozen=True)
class ContainerInfo:
    id: str
    name: str
    image_ref: str
    image_id: str
    state: str
    labels: dict = field(default_factory=dict, hash=False, compare=False)

    @property
    def project(self) -> str:
        return self.labels.get("com.docker.compose.project", "")

    def label(self, key: str) -> str | None:
        return self.labels.get(key)

    @property
    def skip(self) -> bool:
        return truthy(self.labels.get("dockangel.skip"))

    @property
    def enabled(self) -> bool:
        return truthy(self.labels.get("dockangel.enable"))


@dataclass
class ContainerReport:
    name: str
    image_ref: str
    image_id: str
    reason: str  # initial | new | updated | daily | manual
    prev_image_id: str | None = None
    counts: dict | None = None
    fixable: int = 0
    kev: int = 0
    os: str = ""
    eosl: bool = False
    new_relevant: list[Finding] = field(default_factory=list)
    new_total: int = 0
    resolved_total: int = 0
    malicious_pkgs: list[Finding] = field(default_factory=list)
    malware: MalwareResult | None = None
    errors: list[str] = field(default_factory=list)
    action: str = ""
    risk_accepted: bool = False  # nur Malware/Schadpakete/KEV werden gemeldet

    @property
    def infected(self) -> bool:
        return bool(self.malware and self.malware.active_hits) or bool(self.malicious_pkgs)
