"""Kleine Hilfsfunktionen."""

from __future__ import annotations

import os
from datetime import datetime, timezone


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def age_seconds(value: str | None) -> float | None:
    dt = parse_iso(value)
    if dt is None:
        return None
    return (datetime.now(timezone.utc) - dt).total_seconds()


def fmt_local(value: str | None) -> str:
    dt = parse_iso(value)
    if dt is None:
        return "–"
    return dt.astimezone().strftime("%d.%m.%Y %H:%M")


def short_id(image_or_container_id: str | None) -> str:
    if not image_or_container_id:
        return ""
    return image_or_container_id.split(":", 1)[-1][:12]


def fmt_int(n: int) -> str:
    return f"{n:,}".replace(",", ".")


def fmt_bytes(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            text = f"{size:.0f}" if unit == "B" else f"{size:.1f}"
            return f"{text.replace('.', ',')} {unit}"
        size /= 1024
    return f"{n} B"


def short_error(exc: BaseException) -> str:
    """Kurze, einzeilige Fehlermeldung (Docker-API-Fehler enthalten sonst HTML-Seiten)."""
    response = getattr(exc, "response", None)
    code = getattr(response, "status_code", None)
    if code:
        text = f"HTTP {code} {getattr(response, 'reason', '') or ''}".strip()
        if code == 403:
            text += " – vom Socket-Proxy verweigert (ALLOW_EXPORT=1 / IMAGES=1 gesetzt?)"
        elif code == 404:
            text += " – Container existiert nicht mehr"
        return text
    lines = str(exc).strip().splitlines()
    return (lines[0] if lines else exc.__class__.__name__)[:300]


def truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on", "ja")


def falsy(value: str | None) -> bool:
    return (value or "").strip().lower() in ("0", "false", "no", "off", "nein")


def group_label(project: str, names: list[str]) -> str:
    """ZimaOS benennt importierte Apps mit zufälligen Projektnamen (custom__xyz) – dann den App-Namen
    aus den Containernamen ableiten (doory-api, doory-db, … -> doory)."""
    if not project:
        return "ohne Compose-Projekt"
    if not project.startswith("custom__") or not names:
        return project
    names = sorted(names)
    prefix = os.path.commonprefix(names).rstrip("-_. ")
    return prefix if len(prefix) >= 3 else names[0]
