"""Konfiguration aus Umgebungsvariablen."""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass

from . import i18n

SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

_TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
# Platzhalter aus den Beispiel-Dateien: damit darf DockAngel nicht starten
PLACEHOLDER_PASSWORDS = ("bitte-aendern", "bitte-ändern", "change-me", "changeme")
# Platzhalter aus YAML-Generatoren, z. B. [HIER-DASHBOARD-PASSWORT-EINTRAGEN]
_BRACKET_PLACEHOLDER = re.compile(r"^\[.*\]$")


class ConfigError(ValueError):
    pass


def _str(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    return default if value is None else value.strip()


def _bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    value = value.strip().lower()
    if value in ("1", "true", "yes", "on", "ja"):
        return True
    if value in ("0", "false", "no", "off", "nein"):
        return False
    raise ConfigError(f"{name} must be true or false, but is {value!r}")


def _int(name: str, default: int, minimum: int | None = None) -> int:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    try:
        number = int(value.strip())
    except ValueError:
        raise ConfigError(f"{name} must be an integer, but is {value!r}") from None
    if minimum is not None and number < minimum:
        raise ConfigError(f"{name} must be at least {minimum}, but is {number}")
    return number


def _list(name: str, default: str = "") -> tuple[str, ...]:
    raw = _str(name, default)
    return tuple(item.strip() for item in raw.replace("\n", ",").split(",") if item.strip())


def _choice(name: str, default: str, choices: tuple[str, ...]) -> str:
    value = _str(name, default).lower()
    if value not in choices:
        raise ConfigError(f"{name} must be one of {', '.join(choices)}, but is {value!r}")
    return value


@dataclass(frozen=True)
class Config:
    data_dir: str
    docker_host: str
    scan_stopped: bool
    only_labeled: bool
    reconcile_minutes: int
    debounce_seconds: int
    vuln_scan_times: tuple[str, ...]

    trivy_scanners: str
    trivy_timeout: str
    trivy_ignore_unfixed: bool
    trivy_extra_args: tuple[str, ...]

    osv_malware_check: bool
    osv_vuln_check: bool
    kev_enabled: bool

    malware_on_update: bool
    malware_initial: bool
    malware_rescan_days: int
    malware_action: str
    clamav_max_file_mb: int
    clamav_threads: int
    clamav_keep_running: bool
    clamav_detect_pua: bool
    clamav_ignore_signatures: tuple[str, ...]
    clamav_ignore_paths: tuple[str, ...]
    clamav_db_max_age_hours: int
    clamav_start_timeout: int

    notify_min_severity: str
    notify_only_fixable: bool
    notify_kev: bool
    notify_clean_updates: bool
    notify_errors: bool
    notify_max_items: int

    dashboard_port: int
    dashboard_user: str
    dashboard_password: str
    dashboard_url: str
    mcp_token: str
    update_check: bool
    update_auto_scan: bool
    github_token: str
    language: str  # "" = automatisch (siehe i18n.resolve)

    log_level: str

    @property
    def db_path(self) -> str:
        return os.path.join(self.data_dir, "dockangel.db")

    @property
    def trivy_cache_dir(self) -> str:
        return os.path.join(self.data_dir, "trivy")

    @property
    def clamav_db_dir(self) -> str:
        return os.path.join(self.data_dir, "clamav")

    @property
    def tmp_dir(self) -> str:
        return os.path.join(self.data_dir, "tmp")

    @property
    def kev_cache(self) -> str:
        return os.path.join(self.data_dir, "kev.json")

    @property
    def osv_cache(self) -> str:
        return os.path.join(self.data_dir, "osv-vulns.json")

    @property
    def osv_vulns(self) -> bool:
        """Python-Lücken aus OSV nur, wenn Trivy überhaupt nach Lücken sucht."""
        return self.osv_vuln_check and "vuln" in self.trivy_scanners.split(",")

    @classmethod
    def from_env(cls) -> "Config":
        times = _list("VULN_SCAN_TIMES", "03:30")
        for t in times:
            if not _TIME_RE.match(t):
                raise ConfigError(f"VULN_SCAN_TIMES: {t!r} is not a time in the format HH:MM")
        times = tuple(sorted({f"{int(t.split(':')[0]):02d}:{t.split(':')[1]}" for t in times}))

        min_sev = _str("NOTIFY_MIN_SEVERITY", "HIGH").upper()
        if min_sev not in SEV_RANK:
            raise ConfigError(f"NOTIFY_MIN_SEVERITY must be one of {', '.join(SEVERITIES)}")

        raw_password = os.environ.get("DASHBOARD_PASSWORD")
        if raw_password and not raw_password.strip():
            # Compose prüft mit ${VAR:?} nur auf fehlend/leer. Leerzeichen kämen durch, würden hier entfernt,
            # und das Dashboard liefe ohne Login.
            raise ConfigError("DASHBOARD_PASSWORD consists only of whitespace – set a real password or leave it empty")
        password = _str("DASHBOARD_PASSWORD")
        if password.lower() in PLACEHOLDER_PASSWORDS or _BRACKET_PLACEHOLDER.match(password):
            raise ConfigError("DASHBOARD_PASSWORD is still the placeholder – please set your own password")

        mcp_token = _str("MCP_TOKEN")
        if _BRACKET_PLACEHOLDER.match(mcp_token):
            raise ConfigError("MCP_TOKEN is still a placeholder – set your own token or leave it empty")
        if mcp_token and len(mcp_token) < 24:
            raise ConfigError("MCP_TOKEN must be at least 24 characters long (e.g. openssl rand -hex 32)")

        try:
            language = i18n.parse(_str("LANGUAGE"))
        except ValueError:
            raise ConfigError(f"LANGUAGE must be one of {', '.join(i18n.LANGUAGES)}") from None

        scanners = _str("TRIVY_SCANNERS", "vuln").lower().replace(" ", "")
        for s in scanners.split(","):
            if s not in ("vuln", "secret"):
                raise ConfigError("TRIVY_SCANNERS may only contain 'vuln' and/or 'secret'")

        return cls(
            data_dir=_str("DATA_DIR", "/data"),
            docker_host=_str("DOCKER_HOST", "tcp://socket-proxy:2375"),
            scan_stopped=_bool("SCAN_STOPPED", False),
            only_labeled=_bool("ONLY_LABELED", False),
            reconcile_minutes=_int("RECONCILE_MINUTES", 15, minimum=1),
            debounce_seconds=_int("DEBOUNCE_SECONDS", 45, minimum=0),
            vuln_scan_times=times,
            trivy_scanners=scanners,
            trivy_timeout=_str("TRIVY_TIMEOUT", "30m"),
            trivy_ignore_unfixed=_bool("TRIVY_IGNORE_UNFIXED", False),
            trivy_extra_args=tuple(shlex.split(_str("TRIVY_EXTRA_ARGS", ""))),
            osv_malware_check=_bool("OSV_MALWARE_CHECK", True),
            osv_vuln_check=_bool("OSV_VULN_CHECK", True),
            kev_enabled=_bool("KEV_ENABLED", True),
            malware_on_update=_bool("MALWARE_ON_UPDATE", True),
            malware_initial=_bool("MALWARE_INITIAL_SCAN", True),
            malware_rescan_days=_int("MALWARE_RESCAN_DAYS", 7, minimum=0),
            malware_action=_choice("MALWARE_ACTION", "notify", ("notify", "stop")),
            clamav_max_file_mb=_int("CLAMAV_MAX_FILE_MB", 100, minimum=1),
            clamav_threads=_int("CLAMAV_THREADS", 2, minimum=1),
            clamav_keep_running=_bool("CLAMAV_KEEP_RUNNING", False),
            clamav_detect_pua=_bool("CLAMAV_DETECT_PUA", False),
            clamav_ignore_signatures=_list("CLAMAV_IGNORE_SIGNATURES"),
            clamav_ignore_paths=_list("CLAMAV_IGNORE_PATHS"),
            clamav_db_max_age_hours=_int("CLAMAV_DB_MAX_AGE_HOURS", 6, minimum=1),
            clamav_start_timeout=_int("CLAMAV_START_TIMEOUT", 600, minimum=30),
            notify_min_severity=min_sev,
            notify_only_fixable=_bool("NOTIFY_ONLY_FIXABLE", False),
            notify_kev=_bool("NOTIFY_KEV", True),
            notify_clean_updates=_bool("NOTIFY_CLEAN_UPDATES", True),
            notify_errors=_bool("NOTIFY_ERRORS", True),
            notify_max_items=_int("NOTIFY_MAX_ITEMS", 10, minimum=1),
            dashboard_port=_int("DASHBOARD_PORT", 8080, minimum=1),
            dashboard_user=_str("DASHBOARD_USER", "admin"),
            dashboard_password=password,
            dashboard_url=_str("DASHBOARD_URL").rstrip("/"),
            mcp_token=mcp_token,
            update_check=_bool("UPDATE_CHECK", True),
            update_auto_scan=_bool("UPDATE_AUTO_SCAN", False),
            github_token=_str("GITHUB_TOKEN"),
            language=language,
            log_level=_str("LOG_LEVEL", "INFO").upper(),
        )
