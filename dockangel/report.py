"""Erzeugt die Texte für Benachrichtigungen (Markdown)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import quote

from .config import Config
from .i18n import tr
from .models import ContainerReport, Finding
from .util import fmt_bytes, fmt_int, short_id

SEV_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "UNKNOWN": "⚪"}
SEV_LABEL = (("CRITICAL", "Critical"), ("HIGH", "High"), ("MEDIUM", "Medium"), ("LOW", "Low"))
MAX_BODY = 3800


@dataclass
class Message:
    title: str
    body: str
    level: str  # info | success | warning | failure


def _md(text: str) -> str:
    """Neutralisiert Zeichen, die in Markdown/Telegram/Discord stören (Inhalte stammen aus Images)."""
    return text.replace("`", "'").replace("*", "∗").replace("[", "(").replace("]", ")")


def _code(text: str) -> str:
    return "`" + text.replace("`", "'") + "`"


def counts_line(counts: dict) -> str:
    parts = [f"{counts[s]} {label}" for s, label in SEV_LABEL if counts.get(s)]
    if not parts:
        return "🛡️ " + tr("Keine bekannten Schwachstellen", "No known vulnerabilities")
    extra = []
    if counts.get("fixable"):
        extra.append(f"{counts['fixable']} " + tr("mit Fix", "fixable"))
    if counts.get("kev"):
        extra.append(f"{counts['kev']} " + tr("aktiv ausgenutzt", "actively exploited"))
    return "🛡️ " + " · ".join(parts) + (f" ({', '.join(extra)})" if extra else "")


def finding_line(f: Finding) -> str:
    icon = SEV_ICON.get(f.severity, "⚪")
    kev = " ⚡KEV" if f.kev else ""
    fix = f" → {_md(f.fixed)}" if f.fixed else tr(" (noch kein Fix)", " (no fix yet)")
    return f"• {icon} {_md(f.vuln_id)}{kev} · {_md(f.pkg)} {_md(f.installed)}{fix}"


def _malware_lines(rep: ContainerReport) -> list[str]:
    m = rep.malware
    lines = []
    if m is not None:
        if m.status == "infected":
            lines.append(f"🦠 **ClamAV: {len(m.active_hits)} " + tr("Fund(e)!", "finding(s)!") + "**")
            for hit in m.active_hits[:8]:
                lines.append(f"  • {_code(hit.path)} → {_md(hit.signature)}")
            if len(m.active_hits) > 8:
                lines.append(f"  • … " + tr("und", "and") + f" {len(m.active_hits) - 8} " + tr("weitere", "more"))
        elif m.status == "error":
            lines.append("⚠️ " + tr("Malware-Scan fehlgeschlagen", "Malware scan failed") + f": {_md(m.error)}")
        else:
            sig = m.db_version.split("/")[1] if m.db_version.count("/") >= 1 else ""
            text = (f"🦠 ClamAV: ✅ " + tr("keine Funde", "no findings") + f" – {fmt_int(m.files)} "
                    + tr("Dateien", "files") + f", {fmt_bytes(m.bytes)}")
            if sig:
                text += " (" + tr("Signaturen", "signatures") + f" {sig})"
            if m.skipped:
                text += f", {fmt_int(m.skipped)} " + tr("zu groß/übersprungen", "too large/skipped")
            lines.append(text)
    if rep.malicious_pkgs:
        lines.append(f"☠️ **{len(rep.malicious_pkgs)} "
                     + tr("bekannte(s) Schadpaket(e):", "known malicious package(s):") + "**")
        for f in rep.malicious_pkgs[:8]:
            lines.append(f"  • {_md(f.pkg)} {_md(f.installed)} – {_md(f.vuln_id)} ({_code(f.target)})")
    return lines


def _section(rep: ContainerReport, cfg: Config, budget: list[int]) -> list[str]:
    lines = [f"**{_md(rep.name)}** · {_code(rep.image_ref)}"]
    if rep.reason == "updated" and rep.prev_image_id:
        lines.append(f"Image {_code(short_id(rep.prev_image_id))} → {_code(short_id(rep.image_id))}")
    lines += _malware_lines(rep)
    if rep.action:
        lines.append(f"⛔ {rep.action}")
    if rep.counts is not None:
        lines.append(counts_line(rep.counts))
        if rep.reason == "updated" and (rep.new_total or rep.resolved_total):
            lines.append("↳ " + tr(f"durch das Update: +{rep.new_total} neu, −{rep.resolved_total} behoben",
                                   f"this update: +{rep.new_total} new, −{rep.resolved_total} fixed"))
    if rep.eosl:
        lines.append("⚠️ " + tr(f"Basis-OS {_md(rep.os)} bekommt keine Sicherheitsupdates mehr",
                                f"Base OS {_md(rep.os)} no longer receives security updates"))
    if rep.risk_accepted:
        lines.append("✋ " + tr("Risiko akzeptiert: gemeldet werden nur Malware und aktiv ausgenutzte Lücken",
                                "Risk accepted: only malware and actively exploited vulnerabilities are reported"))
    if rep.new_relevant and rep.reason != "initial":
        lines.append(tr("Neu und relevant:", "New and relevant:"))
        shown = rep.new_relevant[:max(budget[0], 1)]
        budget[0] -= len(shown)
        lines += [finding_line(f) for f in shown]
        if len(rep.new_relevant) > len(shown):
            lines.append("• … " + tr("und", "and") + f" {len(rep.new_relevant) - len(shown)} " + tr("weitere", "more"))
    for err in rep.errors:
        lines.append(f"⚠️ {_md(err)}")
    if cfg.dashboard_url:
        lines.append(f"[Details]({cfg.dashboard_url}/c/{quote(rep.name)})")
    return lines


def _initial_body(reports: list[ContainerReport], cfg: Config) -> list[str]:
    total = {s: 0 for s, _ in SEV_LABEL}
    kev = 0
    for r in reports:
        if r.counts:
            for s in total:
                total[s] += r.counts.get(s, 0)
            kev += r.counts.get("kev", 0)
    scanned = [r for r in reports if r.malware and r.malware.status != "error"]
    lines = [tr("Erfasst", "Monitored") + f": {len(reports)} Container"]
    lines.append(counts_line({**total, "kev": kev}) + tr(" (Summe)", " (total)"))
    if scanned:
        clean = sum(1 for r in scanned if r.malware.status == "clean")
        lines.append("🦠 " + tr(f"Malware-Scan: {clean} von {len(scanned)} Containern sauber",
                                f"Malware scan: {clean} of {len(scanned)} containers clean"))
    worst = sorted((r for r in reports if r.counts and (r.counts["CRITICAL"] or r.counts["HIGH"])),
                   key=lambda r: (-r.counts["kev"], -r.counts["CRITICAL"], -r.counts["HIGH"]))
    if worst:
        lines.append("")
        lines.append(tr("Die meisten kritischen Lücken:", "Most critical vulnerabilities:"))
        for r in worst[:cfg.notify_max_items]:
            lines.append(f"• {_md(r.name)}: " + counts_line(r.counts).removeprefix("🛡️ "))
    flagged = [r for r in reports if r.infected or r.errors or (r.malware and r.malware.status == "error")]
    for r in flagged:
        lines.append("")
        lines += _section(r, cfg, [cfg.notify_max_items])
    if cfg.dashboard_url:
        lines.append("")
        lines.append("[" + tr("Zum Dashboard", "Open dashboard") + f"]({cfg.dashboard_url})")
    return lines


def build(kind: str, reports: list[ContainerReport], cfg: Config) -> Message | None:
    """kind: initial | update | daily | manual"""
    if not reports:
        return None
    infected = [r for r in reports if r.infected]
    failed = [r for r in reports if r.errors or (r.malware and r.malware.status == "error")]
    relevant = [r for r in reports if r.new_relevant]
    noteworthy = bool(infected or relevant or (failed and cfg.notify_errors))

    if kind == "daily" and not noteworthy:
        return None
    if kind == "update" and not noteworthy and not cfg.notify_clean_updates:
        return None

    if infected:
        level = "failure"
    elif relevant or failed:
        level = "warning"
    else:
        level = "success"

    if infected:
        title = "🚨 " + tr("Malware gefunden", "Malware found") + ": " + ", ".join(r.name for r in infected)
    elif kind == "initial":
        title = "🛡️ " + tr(f"DockAngel aktiv – {len(reports)} Container geprüft",
                           f"DockAngel active – {len(reports)} containers checked")
    elif kind == "update":
        if len(reports) == 1:
            r = reports[0]
            title = ("🔄 " + tr("Update geprüft", "Update checked") + f": {r.name}" if r.reason == "updated"
                     else "🆕 " + tr("Neuer Container geprüft", "New container checked") + f": {r.name}")
        else:
            title = "🔄 " + tr(f"{len(reports)} Container geprüft (Updates/neu)",
                               f"{len(reports)} containers checked (updates/new)")
    elif kind == "daily":
        n = sum(len(r.new_relevant) for r in reports)
        if n:
            title = "🛡️ " + tr(f"Tagesscan: {n} neue relevante Schwachstelle(n) in {len(relevant)} Container(n)",
                               f"Daily scan: {n} new relevant vulnerabilit{'y' if n == 1 else 'ies'} "
                               f"in {len(relevant)} container(s)")
        else:
            title = "🛡️ " + tr("Tagesscan: Probleme beim Scannen", "Daily scan: problems while scanning")
    else:
        title = "🔎 " + tr("Scan abgeschlossen", "Scan finished") + f": {len(reports)} Container"

    if kind == "initial":
        lines = _initial_body(reports, cfg)
    else:
        if kind == "daily":
            shown = [r for r in reports if r.infected or r.new_relevant or (cfg.notify_errors and r in failed)]
        else:
            shown = reports
        shown = sorted(shown, key=lambda r: (not r.infected, not r.new_relevant, r.name))
        budget = [cfg.notify_max_items]
        lines = []
        for r in shown:
            if lines:
                lines.append("")
            lines += _section(r, cfg, budget)

    body = "\n".join(lines)
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY].rsplit("\n", 1)[0] + "\n… " + tr("(gekürzt – Details im Dashboard)",
                                                                 "(truncated – details in the dashboard)")
    return Message(title=title, body=body, level=level)


# ------------------------------------------------------------------ Updates
def update_title(cand) -> str:
    """Kurzbeschreibung eines Update-Kandidaten, z. B. '2.0.2 → 2.5.12 (neue Hauptversion)'."""
    if cand.kind == "digest":
        text = tr("neues Image", "new image") + (f" {cand.version}" if cand.version else "")
    else:
        text = f"{cand.current_version or '?'} → {cand.version}"
    if cand.major:
        text += tr(" (neue Hauptversion)", " (new major version)")
    if cand.kind == "release":
        text += tr(" – Image noch nicht in der Registry", " – image not yet in the registry")
    return text


def update_verdict(row, comparison) -> tuple[str, str]:
    """(danger|warn|ok|error, Text) für eine fertige Vorab-Prüfung."""
    if row is None or row["status"] == "running":
        return "none", ""
    if row["status"] == "error":
        return "error", tr("Prüfung fehlgeschlagen", "Check failed") + f": {row['error'] or '?'}"
    hits = json.loads(row["malware_hits"] or "[]")
    active = [h for h in hits if not h.get("ignored")]
    if active:
        return "danger", tr(f"ClamAV: {len(active)} Fund(e) im neuen Image – nicht einspielen!",
                            f"ClamAV: {len(active)} finding(s) in the new image – do not install!")
    if comparison is not None and comparison.new_malicious:
        return "danger", tr("Bekanntes Schadpaket im neuen Image – nicht einspielen!",
                            "Known malicious package in the new image – do not install!")
    malware = (tr("ClamAV sauber", "ClamAV clean") if row["malware_status"] == "clean"
               else tr("Malware-Scan unvollständig", "malware scan incomplete") + f" ({row['malware_error'] or '?'})")
    if comparison is None:
        return ("ok" if row["malware_status"] == "clean" else "warn"), malware
    text = malware + " · " + tr(f"Lücken: {len(comparison.removed)} behoben, {len(comparison.added)} neu",
                                f"vulnerabilities: {len(comparison.removed)} fixed, {len(comparison.added)} new")
    if comparison.new_kev:
        return "warn", text + " · " + tr("neu aktiv ausgenutzt", "newly actively exploited") + ": " + ", ".join(
            comparison.new_kev[:5])
    return ("ok" if row["malware_status"] == "clean" else "warn"), text


VERDICT_ICON = {"danger": "🚨", "warn": "⚠️", "ok": "✅", "error": "⚠️"}


def _update_section(cand, scan, cfg: Config) -> list[str]:
    lines = [f"**{_md(cand.container)}** · {_md(update_title(cand))}"]
    if cand.ref:
        lines.append(_code(cand.ref))
    if scan is not None:
        level, text = update_verdict(*scan)
        lines.append(f"{VERDICT_ICON.get(level, '')} {_md(text)}")
    links = []
    if cand.release_url:
        links.append(f"[Release Notes]({cand.release_url})")
    if cfg.dashboard_url:
        links.append("[" + tr("Im Dashboard prüfen", "Check in the dashboard") + f"]({cfg.dashboard_url}/c/{quote(cand.container)})")
    if links:
        lines.append(" · ".join(links))
    return lines


def build_updates(candidates: list, scans: dict, cfg: Config) -> Message | None:
    if not candidates:
        return None
    names = sorted({c.container for c in candidates})
    if len(candidates) == 1:
        c = candidates[0]
        title = "🔄 " + tr("Update verfügbar", "Update available") + f": {c.container}" + (f" {c.version}" if c.version else "")
    else:
        title = "🔄 " + tr(f"{len(candidates)} Updates verfügbar", f"{len(candidates)} updates available") + (
            f": {', '.join(names[:3])}{' …' if len(names) > 3 else ''}")
    lines: list[str] = []
    levels = []
    for cand in candidates:
        if lines:
            lines.append("")
        scan = scans.get((cand.container, cand.digest))
        if scan is not None:
            levels.append(update_verdict(*scan)[0])
        lines += _update_section(cand, scan, cfg)
    if not scans:
        lines += ["", tr("Ob ein neues Image sauber ist, prüfst du im Dashboard mit „Neues Image prüfen“.",
                         "Use “Check new image” in the dashboard to check whether a new image is clean.")]
    level = "failure" if "danger" in levels else ("warning" if "warn" in levels else "info")
    body = "\n".join(lines)
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY].rsplit("\n", 1)[0] + "\n… " + tr("(gekürzt – Details im Dashboard)",
                                                                 "(truncated – details in the dashboard)")
    return Message(title=title, body=body, level=level)


def build_update_scan(cand, row, comparison, cfg: Config) -> Message:
    level, _ = update_verdict(row, comparison)
    if level == "danger":
        title = "🚨 " + tr(f"Neues Image von {cand.container}: nicht einspielen", f"New image of {cand.container}: do not install")
    elif level == "error":
        title = "⚠️ " + tr(f"Vorab-Prüfung fehlgeschlagen: {cand.container}", f"Pre-update check failed: {cand.container}")
    elif level == "warn":
        title = "⚠️ " + tr(f"Neues Image von {cand.container} geprüft: bitte ansehen",
                           f"New image of {cand.container} checked: please review")
    else:
        title = "✅ " + tr(f"Neues Image von {cand.container} geprüft: unbedenklich",
                           f"New image of {cand.container} checked: looks fine")
    lines = _update_section(cand, (row, comparison), cfg)
    if comparison is not None:
        lines.append(counts_line(comparison.counts_new))
    return Message(title=title, body="\n".join(lines),
                   level={"danger": "failure", "warn": "warning", "error": "warning"}.get(level, "success"))
