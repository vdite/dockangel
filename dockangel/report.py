"""Erzeugt die Texte für Benachrichtigungen (Markdown)."""

from __future__ import annotations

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
