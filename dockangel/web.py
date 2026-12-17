"""Schlankes Web-Dashboard plus kleine JSON-API (ohne JavaScript)."""

from __future__ import annotations

import base64
import hmac
import html
import json
import logging
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse

from . import __version__
from .config import SEV_RANK, Config
from .engine import Engine, Job
from .i18n import language, tr
from .intel import is_osv_vuln
from .mcp import MCPServer
from .models import Finding
from .notify import CHANNELS, SECRETS, SECURITY_MODES, Notifier, label
from .report import update_title, update_verdict
from .state import State
from .updates import candidate_key, compare
from .util import age_seconds, fmt_age, fmt_bytes, fmt_int, fmt_local, fmt_short, group_label, short_id

log = logging.getLogger(__name__)

SEV_CLASS = {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "med", "LOW": "low", "UNKNOWN": "unk"}
SEV_SHORT = (("CRITICAL", "C"), ("HIGH", "H"), ("MEDIUM", "M"), ("LOW", "L"))
SETTINGS_PATHS = ("/settings", "/einstellungen")  # /einstellungen: alte Links bis 0.1.3
NOTE_MAX = 200
STALE_SCAN_SECONDS = 6 * 3600
VERDICT_BADGE = {"danger": "b-bad", "warn": "b-warn", "ok": "b-ok", "error": "b-warn"}


def reason_label(reason: str) -> str:
    return {
        "initial": tr("Erstscan", "initial scan"), "new": tr("neuer Container", "new container"),
        "updated": tr("Update", "update"), "daily": tr("Routine", "routine"), "manual": tr("manuell", "manual"),
        "precheck": tr("vorab geprüft", "checked before update"),
    }.get(reason, reason)


def fix_status(status: str) -> tuple[str, str] | None:
    """Trivy-Status, wenn es (noch) keine korrigierte Version gibt: (Kurztext, Erklärung)."""
    return {
        "affected": (tr("Fix ausstehend", "fix pending"),
                     tr("Es gibt noch keine korrigierte Paketversion.", "There is no fixed package version yet.")),
        "fix_deferred": (tr("Fix zurückgestellt", "fix deferred"),
                         tr("Die Distribution hat den Fix auf später verschoben.",
                            "The distribution has postponed the fix.")),
        "will_not_fix": (tr("kein Fix geplant", "no fix planned"),
                         tr("Die Distribution plant kein Update – meist als geringfügig oder praktisch nicht "
                            "ausnutzbar eingestuft.",
                            "The distribution plans no update – usually rated minor or not practically exploitable.")),
        "end_of_life": (tr("Paket ohne Support", "package without support"),
                        tr("Für dieses Paket gibt es keine Updates mehr.", "This package no longer gets updates.")),
        "under_investigation": (tr("wird geprüft", "under investigation"),
                                tr("Die Distribution prüft noch, ob sie betroffen ist.",
                                   "The distribution is still checking whether it is affected.")),
    }.get(status)


CSS = """
:root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--muted:#5d6675;--line:#e3e6eb;--accent:#2f6fdd;
--crit:#c0262d;--high:#d9640b;--med:#a87f00;--low:#2f6fdd;--unk:#7a828f;--ok:#1d8a4e;--okbg:#e6f4ec;
--badbg:#fbe9ea;--warnbg:#fdf3e3}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1a1e26;--fg:#e4e7ec;--muted:#9aa3b2;
--line:#2a303b;--accent:#6c9cf0;--crit:#f0646b;--high:#f59a4f;--med:#e2c14a;--low:#6c9cf0;--unk:#9aa3b2;
--ok:#4cc488;--okbg:#173225;--badbg:#3a1d20;--warnbg:#3a2d17}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;
padding:16px 24px;border-bottom:1px solid var(--line);background:var(--card)}
header h1{font-size:18px;margin:0}header .meta{color:var(--muted);font-size:13px}
main{max-width:1280px;margin:0 auto;padding:20px 24px 48px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:20px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.tile .n{font-size:26px;font-weight:650;font-variant-numeric:tabular-nums}.tile .l{color:var(--muted);font-size:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;margin-bottom:20px;overflow:hidden}
.card h2{font-size:14px;margin:0;padding:12px 14px;border-bottom:1px solid var(--line)}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:8px 14px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--muted);font-weight:600;white-space:nowrap}
tr:last-child td{border-bottom:0}
td.num{font-variant-numeric:tabular-nums;white-space:nowrap}td.nowrap{white-space:nowrap}.plain{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:13px}
tr.group td{background:var(--bg);font-weight:600;color:var(--muted);font-size:12px}
tr.acc td{opacity:.6}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.muted{color:var(--muted)}
.pill{display:inline-block;min-width:22px;padding:1px 7px;border-radius:999px;font-size:12px;font-weight:600;
text-align:center;margin-right:3px;border:1px solid currentColor}
.crit{color:var(--crit)}.high{color:var(--high)}.med{color:var(--med)}.low{color:var(--low)}.unk{color:var(--unk)}
.zero{color:var(--line)}
.badge{display:inline-block;padding:1px 8px;border-radius:6px;font-size:12px;font-weight:600}
.b-ok{background:var(--okbg);color:var(--ok)}.b-bad{background:var(--badbg);color:var(--crit)}
.b-warn{background:var(--warnbg);color:var(--high)}.b-none{background:var(--bg);color:var(--muted)}
.filters{padding:10px 14px;border-bottom:1px solid var(--line);display:flex;gap:8px;flex-wrap:wrap}
.filters a{padding:3px 10px;border:1px solid var(--line);border-radius:999px;font-size:12px;color:var(--fg)}
.filters a.on{border-color:var(--accent);color:var(--accent)}
header nav{display:flex;gap:16px;font-size:14px}header .left{display:flex;gap:24px;align-items:center}
.note{padding:12px 14px;border-radius:10px;margin-bottom:20px;border:1px solid var(--line);background:var(--card)}
.note.warn{background:var(--warnbg);border-color:transparent}.note.ok{background:var(--okbg);border-color:transparent}
.note.bad{background:var(--badbg);border-color:transparent}
.sub{color:var(--muted);font-size:12px;margin:-8px 0 20px}
form .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px 16px;padding:14px}
form label.f{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--muted)}
form label.on{padding:12px 14px 0;display:flex;gap:8px;align-items:center;font-weight:600}
form.inline{display:flex;gap:10px;flex-wrap:wrap;align-items:center;padding:0 14px 14px}
form.inline input[type=text]{flex:1;min-width:220px}
header .left{display:flex;flex-wrap:wrap;gap:12px 20px;align-items:center}
form.search input{width:240px}
input[type=search],input[type=text],input[type=password],input[type=number],select{font:inherit;color:var(--fg);background:var(--bg);
border:1px solid var(--line);border-radius:8px;padding:7px 9px}
.actions{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:20px}
button{font:inherit;font-weight:600;padding:8px 14px;border-radius:8px;border:1px solid var(--accent);cursor:pointer;
background:var(--accent);color:#fff}button.sec{background:transparent;color:var(--accent)}
.hint{color:var(--muted);font-size:12px;padding:0 14px 14px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 16px;margin:0;padding:14px}
dt{color:var(--muted)}dd{margin:0}
.lvl-error{color:var(--crit)}.lvl-warning{color:var(--high)}
.b-upd{background:var(--bg);color:var(--accent)}
.upd{padding:12px 14px;border-top:1px solid var(--line)}.upd:first-of-type{border-top:0}.upd p{margin:4px 0}
.upd form.inline{padding:6px 0 0}
"""


def e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _pills(counts: dict | None) -> str:
    if counts is None:
        return '<span class="muted">–</span>'
    out = []
    for sev, letter in SEV_SHORT:
        n = counts.get(sev, 0)
        cls = SEV_CLASS[sev] if n else "zero"
        out.append(f'<span class="pill {cls}" title="{e(sev)}">{n}{letter if n else ""}</span>')
    if counts.get("kev"):
        title = tr("Aktiv ausgenutzte Lücken (CISA KEV)", "Actively exploited vulnerabilities (CISA KEV)")
        out.append(f'<span class="badge b-bad" title="{e(title)}">⚡ {counts["kev"]} KEV</span>')
    if counts.get("malicious"):
        out.append(f'<span class="badge b-bad">☠ {counts["malicious"]} {e(tr("Schadpaket", "malicious package"))}</span>')
    return "".join(out)


def _malware_badge(row) -> str:
    if row is None:
        return f'<span class="badge b-none">{e(tr("nicht geprüft", "not scanned"))}</span>'
    status = row["status"]
    when = fmt_local(row["finished_at"])
    if status == "clean":
        return f'<span class="badge b-ok" title="{e(when)}">{e(tr("sauber", "clean"))}</span>'
    if status == "infected":
        return f'<span class="badge b-bad" title="{e(when)}">MALWARE</span>'
    return f'<span class="badge b-warn" title="{e(row["error"] or "")}">{e(tr("Fehler", "error"))}</span>'


def _accepted_badge(row) -> str:
    title = tr("Risiko akzeptiert", "Risk accepted") + (f": {row['note']}" if row["note"] else "")
    return f' <span class="badge b-none" title="{e(title)}">✋ {e(tr("akzeptiert", "accepted"))}</span>'


def is_os_target(target: str, os_name: str) -> bool:
    return bool(os_name) and target.endswith(f"({os_name})")


def fix_cell(f, os_name: str) -> str:
    if f.fixed:
        return e(f.fixed)
    status = fix_status(f.status)
    if status is None:
        return '<span class="muted">–</span>'
    text, explanation = status
    if is_os_target(f.target, os_name):
        text = f"{os_name.split()[0].capitalize()}: {text}"
    return f'<span class="muted plain" title="{e(explanation)}">{e(text)}</span>'


def _page(title: str, body: str, status: str = "", query: str = "") -> bytes:
    search = (f'<form class="search" method="get" action="/search" role="search">'
              f'<input type="search" name="q" value="{e(query)}" placeholder="{e(tr("CVE oder Paket suchen", "Search CVE or package"))}" '
              f'aria-label="{e(tr("CVE oder Paket suchen", "Search CVE or package"))}"></form>')
    return f"""<!doctype html>
<html lang="{language()}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)}</title><style>{CSS}</style></head>
<body><header><div class="left"><h1><a href="/">😇 DockAngel</a></h1>
<nav><a href="/">{e(tr("Übersicht", "Overview"))}</a><a href="/settings">{e(tr("Einstellungen", "Settings"))}</a></nav>{search}</div>
<div class="meta">{status}</div></header>
<main>{body}</main></body></html>""".encode()


class Dashboard:
    def __init__(self, cfg: Config, state: State, engine: Engine, notifier: Notifier):
        self.cfg = cfg
        self.state = state
        self.engine = engine
        self.notifier = notifier
        # Schutz gegen CSRF: Formulare müssen dieses Token mitschicken
        self.csrf = secrets.token_urlsafe(32)
        self.mcp = MCPServer(cfg, state, engine, notifier)

    # ----------------------------------------------------------- Daten
    def _status_line(self) -> str:
        nd = self.engine.next_daily
        parts = [f"Status: <b>{e(self.engine.status)}</b>"]
        parts.append(f"{e(tr('letzter Tagesscan', 'last daily scan'))}: {e(fmt_local(self.state.meta_get('last_daily')))}")
        if nd:
            parts.append(f"{e(tr('nächster', 'next'))}: {e(fmt_short(nd))}")
        trivy = self.engine.databases()["trivy"]
        if trivy and trivy["stale"]:
            parts.append(f'<a class="lvl-error" href="/settings#databases">'
                         f'{e(tr("Trivy-Datenbank", "Trivy database"))} {e(fmt_age(trivy["updated_at"]))}</a>')
        parts.append(f"v{__version__}")
        return " · ".join(parts)

    def _rows(self):
        rows = []
        for c in self.state.containers():
            scan = self.state.image_scan(c["image_id"])
            counts = self.state.counts(c["image_id"]) if scan and scan["scanned_at"] else None
            rows.append((c, scan, counts, self.state.last_malware_scan(c["name"])))
        return rows

    def status_json(self) -> dict:
        accepted = self.state.risk_accepted_map()
        updates = self._updates_by_container()
        out = []
        for c, scan, counts, mal in self._rows():
            acc = accepted.get(c["name"])
            out.append({
                "name": c["name"], "project": c["project"], "image": c["image_ref"], "image_id": c["image_id"],
                "updated_at": c["updated_at"], "vuln_scanned_at": scan["scanned_at"] if scan else None,
                "vuln_error": scan["error"] if scan else None, "counts": counts,
                "os": scan["os"] if scan else None, "eosl": bool(scan["eosl"]) if scan else False,
                "risk_accepted": None if acc is None else {"since": acc["since"], "note": acc["note"] or ""},
                "malware": None if mal is None else {
                    "status": mal["status"], "scanned_at": mal["finished_at"], "files": mal["files"],
                    "hits": [h.__dict__ for h in self.state.malware_hits(mal)],
                },
                "updates": [{"kind": u.kind, "version": u.version, "ref": u.ref, "major": u.major}
                            for u in updates.get(c["name"], [])],
            })
        return {"status": self.engine.status, "language": language(), "last_daily": self.state.meta_get("last_daily"),
                "databases": self.engine.databases(),
                "next_daily": self.engine.next_daily.isoformat() if self.engine.next_daily else None,
                "containers": out}

    # ---------------------------------------------------------- Seiten
    def _updates_by_container(self) -> dict[str, list]:
        out: dict[str, list] = {}
        for u in self.state.updates():
            out.setdefault(u.container, []).append(u)
        return out

    def _update_badge(self, candidates) -> str:
        if not candidates:
            return ""
        cand = candidates[0]
        text = cand.version or tr("neues Image", "new image")
        scan = self.state.update_scan(cand.digest) if cand.digest else None
        cls = "b-bad" if scan is not None and update_verdict(scan, None)[0] == "danger" else "b-upd"
        title = "; ".join(update_title(c) for c in candidates)
        return f' <span class="badge {cls}" title="{e(title)}">⬆ {e(text)}</span>'

    def overview(self) -> bytes:
        rows = self._rows()
        accepted = self.state.risk_accepted_map()
        updates = self._updates_by_container()
        tot = {"CRITICAL": 0, "HIGH": 0, "kev": 0, "malicious": 0}
        infected = unscanned = 0
        for c, _, counts, mal in rows:
            # Container mit akzeptiertem Risiko zählen in den Summen nicht mit (Malware schon)
            if counts and c["name"] not in accepted:
                for k in tot:
                    tot[k] += counts.get(k, 0)
            if mal is None:
                unscanned += 1
            elif mal["status"] == "infected":
                infected += 1
        malware_text = ("🚨 " + str(infected) + " " + tr("befallen", "infected")) if infected else (
            tr("alle sauber", "all clean") if not unscanned else f"{unscanned} " + tr("ungeprüft", "not scanned"))
        total = tr("Summe", "total")
        malicious_txt = f" · {tot['malicious']} {tr('Schadpakete', 'malicious packages')}" if tot["malicious"] else ""
        tiles = f"""<div class="tiles">
<div class="tile"><div class="n">{len(rows)}</div><div class="l">Container</div></div>
<div class="tile"><div class="n crit">{tot['CRITICAL']}</div><div class="l">Critical ({e(total)})</div></div>
<div class="tile"><div class="n high">{tot['HIGH']}</div><div class="l">High ({e(total)})</div></div>
<div class="tile"><div class="n {'crit' if tot['kev'] else ''}">{tot['kev']}</div><div class="l">{e(tr('aktiv ausgenutzt (KEV)', 'actively exploited (KEV)'))}</div></div>
<div class="tile"><div class="n {'crit' if infected or tot['malicious'] else ''}" style="font-size:18px;padding:5px 0">{e(malware_text)}</div><div class="l">Malware (ClamAV){e(malicious_txt)}</div></div>
</div>"""
        n_acc = sum(1 for c, _, _, _ in rows if c["name"] in accepted)
        if n_acc:
            tiles += '<div class="sub">' + e(tr(
                f"Ohne {n_acc} Container mit akzeptiertem Risiko (✋) – für sie werden nur Malware und aktiv "
                "ausgenutzte Lücken gemeldet.",
                f"Excluding {n_acc} container(s) with accepted risk (✋) – only malware and actively exploited "
                "vulnerabilities are reported for them.")) + "</div>"
        heads = ("Container", "Image", tr("Schwachstellen", "Vulnerabilities"), tr("Fix verfügbar", "Fixable"),
                 "Malware", tr("CVE-Scan", "CVE scan"), tr("Letztes Update", "Last update"))
        table = ['<div class="card"><h2>Container</h2><div class="scroll"><table><tr>'
                 + "".join(f"<th>{e(h)}</th>" for h in heads) + "</tr>"]
        members: dict[str, list[str]] = {}
        for r in rows:
            members.setdefault(r[0]["project"] or "", []).append(r[0]["name"])
        labels = {p: group_label(p, names) for p, names in members.items()}
        project = None
        for c, scan, counts, mal in sorted(
                rows, key=lambda r: (not r[0]["project"], labels[r[0]["project"] or ""].lower(), r[0]["name"])):
            if c["project"] != project:
                project = c["project"]
                zima = ' <span class="muted">ZimaOS-App</span>' if (project or "").startswith("custom__") else ""
                table.append(f'<tr class="group"><td colspan="7">{e(labels[project or ""])}{zima}</td></tr>')
            scan_txt = e(fmt_local(scan["scanned_at"])) if scan and scan["scanned_at"] else "–"
            if scan and scan["error"]:
                scan_txt += f' <span class="badge b-warn" title="{e(scan["error"])}">{e(tr("Fehler", "error"))}</span>'
            eol = ""
            if scan and scan["eosl"]:
                eol = (f' <span class="badge b-warn" title="{e(tr("Basis-OS ohne Sicherheitsupdates", "Base OS without security updates"))}">'
                       "EOL</span>")
            acc = accepted.get(c["name"])
            table.append(
                f'<tr{" class=acc" if acc else ""}><td><a href="/c/{quote(c["name"])}">{e(c["name"])}</a>'
                f'{_accepted_badge(acc) if acc else ""}</td>'
                f'<td><code>{e(c["image_ref"])}</code><br><span class="muted mono">{e(short_id(c["image_id"]))}</span>{eol}'
                f'{self._update_badge(updates.get(c["name"]))}</td>'
                f'<td class="num">{_pills(counts)}</td>'
                f'<td class="num">{counts["fixable"] if counts else "–"}</td>'
                f'<td>{_malware_badge(mal)}</td><td class="num">{scan_txt}</td>'
                f'<td class="num">{e(fmt_local(c["updated_at"]))}</td></tr>'
            )
        if not rows:
            table.append('<tr><td colspan="7" class="muted">' + e(tr(
                "Noch keine Container erfasst – der erste Scan läuft gleich los.",
                "No containers registered yet – the first scan starts shortly.")) + "</td></tr>")
        table.append("</table></div></div>")
        notice = ""
        if not self.notifier.channels:
            notice = ('<div class="note warn">' + e(tr(
                "Noch keine Benachrichtigung eingerichtet – Funde landen nur hier im Dashboard.",
                "No notifications set up yet – findings only show up here in the dashboard."))
                + ' <a href="/settings">' + e(tr("Pushover oder E-Mail einrichten", "Set up Pushover or email"))
                + "</a></div>")
        return _page("DockAngel", notice + tiles + "".join(table) + self._activity(self.state.activity(30)),
                     self._status_line())

    # ------------------------------------------------------- Einstellungen
    def settings_page(self, values: dict | None = None, notices: list[tuple[str, str]] = ()) -> bytes:
        s = values or self.notifier.settings()
        saved = self.notifier.settings()
        status = self.notifier.status()

        def val(key: str) -> str:
            return e(s.get(key, ""))

        def secret_ph(key: str) -> str:
            return e(tr("gespeichert – leer lassen zum Behalten", "saved – leave empty to keep")) if saved.get(key) else ""

        def last(channel: str) -> str:
            info = status.get(channel)
            if not info:
                return f'<span class="muted">{e(tr("noch nichts gesendet", "nothing sent yet"))}</span>'
            when = e(fmt_local(info.get("ts")))
            if info.get("ok"):
                return (f'<span class="badge b-ok">{e(tr("zuletzt erfolgreich", "last delivery ok"))}</span> '
                        f'<span class="muted">{when}</span>')
            return (f'<span class="badge b-bad">{e(tr("Fehler", "error"))}</span> <span class="muted">{when}</span> '
                    f'<span class="lvl-error">{e(info.get("error"))}</span>')

        def checked(channel: str) -> str:
            return "checked" if channel in s.get("channels", []) else ""

        security = "".join(
            f'<option value="{m}" {"selected" if s.get("smtp_security") == m else ""}>{e(text)}</option>'
            for m, text in (("starttls", tr("STARTTLS (meist Port 587)", "STARTTLS (usually port 587)")),
                            ("ssl", tr("SSL/TLS (meist Port 465)", "SSL/TLS (usually port 465)")),
                            ("none", tr("keine (unverschlüsselt)", "none (unencrypted)")))
        )
        out = []
        for kind, text in notices:
            out.append(f'<div class="note {kind}">{text}</div>')
        if self.notifier.seeded_from_env:
            out.append('<div class="note">' + e(tr(
                "Startwerte wurden aus der Umgebung (PUSHOVER_* / SMTP_*) übernommen. "
                "Was du hier speicherst, hat ab jetzt Vorrang.",
                "Initial values were taken from the environment (PUSHOVER_* / SMTP_*). "
                "What you save here takes precedence from now on.")) + "</div>")
        sev = f"<b>{e(self.cfg.notify_min_severity)}</b>"
        rules = tr(
            f"Gemeldet werden neue Schwachstellen ab {sev}"
            f"{', nur mit verfügbarem Fix' if self.cfg.notify_only_fixable else ''}"
            f"{', aktiv ausgenutzte (KEV) immer' if self.cfg.notify_kev else ''}, Malware-Funde immer"
            f"{', bei Updates auch „alles sauber“' if self.cfg.notify_clean_updates else ''}. "
            "Ändern über die Umgebungsvariablen NOTIFY_* in der env. Für Container mit akzeptiertem Risiko (✋) "
            "nur Malware und aktiv ausgenutzte Lücken.",
            f"New vulnerabilities are reported from {sev}"
            f"{', only with an available fix' if self.cfg.notify_only_fixable else ''}"
            f"{', actively exploited ones (KEV) always' if self.cfg.notify_kev else ''}, malware findings always"
            f"{', and “all clean” on updates' if self.cfg.notify_clean_updates else ''}. "
            "Change this with the NOTIFY_* environment variables. For containers with accepted risk (✋) "
            "only malware and actively exploited vulnerabilities.")
        out.append(f"""<form method="post" action="/settings" autocomplete="off">
<input type="hidden" name="csrf" value="{e(self.csrf)}">
<div class="card"><h2>Pushover</h2>
<label class="on"><input type="checkbox" name="channels" value="pushover" {checked("pushover")}> {e(tr("Pushover aktiv", "Pushover enabled"))}</label>
<div class="grid">
<label class="f">{e(tr("API-Token der Anwendung", "Application API token"))}<input type="password" name="pushover_token" placeholder="{secret_ph('pushover_token')}" autocomplete="new-password"></label>
<label class="f">User-Key<input type="text" name="pushover_user" value="{val('pushover_user')}"></label>
</div>
<div class="hint">{e(tr("Malware-Funde kommen mit hoher Priorität.", "Malware findings are sent with high priority."))} {e(tr("Letzter Versand", "Last delivery"))}: {last("pushover")}</div></div>

<div class="card"><h2>{e(tr("E-Mail (SMTP)", "Email (SMTP)"))}</h2>
<label class="on"><input type="checkbox" name="channels" value="smtp" {checked("smtp")}> {e(tr("E-Mail aktiv", "Email enabled"))}</label>
<div class="grid">
<label class="f">{e(tr("SMTP-Server", "SMTP server"))}<input type="text" name="smtp_host" value="{val('smtp_host')}" placeholder="smtp.example.com"></label>
<label class="f">Port<input type="number" name="smtp_port" value="{val('smtp_port')}" min="1" max="65535"></label>
<label class="f">{e(tr("Verschlüsselung", "Encryption"))}<select name="smtp_security">{security}</select></label>
<label class="f">{e(tr("Benutzer", "User"))}<input type="text" name="smtp_user" value="{val('smtp_user')}"></label>
<label class="f">{e(tr("Passwort", "Password"))}<input type="password" name="smtp_password" placeholder="{secret_ph('smtp_password')}" autocomplete="new-password"></label>
<label class="f">{e(tr("Absender (leer = Benutzer)", "Sender (empty = user)"))}<input type="text" name="smtp_from" value="{val('smtp_from')}"></label>
<label class="f">{e(tr("Empfänger (kommagetrennt)", "Recipients (comma-separated)"))}<input type="text" name="smtp_to" value="{val('smtp_to')}"></label>
</div>
<div class="hint">{e(tr("Letzter Versand", "Last delivery"))}: {last("smtp")}</div></div>

<div class="actions"><button type="submit" name="action" value="save">{e(tr("Speichern", "Save"))}</button>
<button class="sec" type="submit" name="action" value="test">{e(tr("Speichern & Testnachricht senden", "Save & send test message"))}</button></div>
</form>
<div class="card"><h2>{e(tr("Was gemeldet wird", "What gets reported"))}</h2><div class="hint" style="padding-top:14px">{rules}</div></div>
{self._updates_settings_card()}
{self._databases_card()}
{self._mcp_card()}""")
        return _page(tr("Einstellungen", "Settings") + " – DockAngel", "".join(out), self._status_line())

    def _updates_settings_card(self) -> str:
        if not self.cfg.update_check:
            body = tr("Aus. Mit <code>UPDATE_CHECK=true</code> prüft DockAngel täglich, ob es neue Images gibt.",
                      "Off. With <code>UPDATE_CHECK=true</code>, DockAngel checks daily for new images.")
        else:
            last = self.state.meta_get("last_update_check")
            body = tr("Nach dem Tagesscan prüft DockAngel, ob es für deine Container neue Images gibt: gleiches Tag mit "
                      "neuem Image oder eine neuere Release auf GitHub. Dabei wird nichts heruntergeladen.",
                      "After the daily scan, DockAngel checks whether there are new images for your containers: the same "
                      "tag with a new image or a newer release on GitHub. Nothing is downloaded.") + " "
            body += (tr("Neue Images werden automatisch vorab geprüft (UPDATE_AUTO_SCAN=true).",
                        "New images are checked automatically before you install them (UPDATE_AUTO_SCAN=true).")
                     if self.cfg.update_auto_scan else
                     tr("Neue Images prüfst du auf der Detailseite mit „Neues Image prüfen“. Automatisch geht es mit "
                        "UPDATE_AUTO_SCAN=true.",
                        "Check new images on the detail page with “Check new image”. Set UPDATE_AUTO_SCAN=true to do "
                        "this automatically."))
            if last:
                body += " " + tr("Zuletzt geprüft", "Last checked") + f": {e(fmt_local(last))}."
        card = (f'<div class="card"><h2>{e(tr("Updates", "Updates"))}</h2>'
                f'<div class="hint" style="padding-top:14px">{body}</div>')
        if self.cfg.update_check:
            card += (f'<form class="inline" method="post" action="/settings/update-check">'
                     f'<input type="hidden" name="csrf" value="{e(self.csrf)}">'
                     f'<button class="sec" type="submit">{e(tr("Jetzt prüfen", "Check now"))}</button></form>')
        return card + "</div>"

    def request_update_check(self) -> None:
        self.engine.submit(Job("update_check", reason="dashboard"))
        self.state.log(None, "info", tr("Update-Prüfung von Hand angestoßen", "Update check started manually"))

    def _databases_card(self) -> str:
        db = self.engine.databases()
        rows = []
        trivy = db["trivy"]
        if trivy is None:
            text = e(tr("Noch nicht geladen. Trivy holt sie beim ersten CVE-Scan.",
                        "Not loaded yet. Trivy fetches it with the first CVE scan."))
        else:
            text = (e(tr("Stand", "Built")) + f" {e(fmt_local(trivy['updated_at']))} ({e(fmt_age(trivy['updated_at']))}), "
                    + e(tr("geladen", "downloaded")) + f" {e(fmt_local(trivy['downloaded_at']))}. "
                    + e(tr("Trivy lädt vor einem Scan automatisch eine neue, sobald sie fällig ist, ab",
                           "Trivy downloads a new one before a scan once it is due, from"))
                    + f" {e(fmt_local(trivy['next_update']))}.")
            if trivy["stale"]:
                text = (f'<span class="badge b-bad">{e(tr("veraltet", "outdated"))}</span> ' + text + " "
                        + e(tr("Schlägt der Download fehl? Das Protokoll des Containers zeigt den Grund.",
                               "Is the download failing? The container log shows why.")))
        rows.append((tr("Schwachstellen (Trivy)", "Vulnerabilities (Trivy)"), text))
        clam = db["clamav"]["updated_at"]
        rows.append((tr("Malware-Signaturen (ClamAV)", "Malware signatures (ClamAV)"),
                     e(tr("Zuletzt aktualisiert", "Last updated") + f" {fmt_local(clam)} ({fmt_age(clam)}). "
                       + tr("Vor jedem Malware-Scan, wenn älter als", "Before every malware scan if older than")
                       + f" {self.cfg.clamav_db_max_age_hours} h.") if clam else
                     e(tr("Noch nicht geladen.", "Not loaded yet."))))
        if db["kev"] is not None:
            kev = db["kev"]
            rows.append((tr("Aktiv ausgenutzte Lücken (CISA KEV)", "Actively exploited (CISA KEV)"),
                         e(f"{fmt_int(kev['entries'])} " + tr("Einträge", "entries") + ", "
                           + tr("Stand", "as of") + f" {fmt_local(kev['updated_at'])} ({fmt_age(kev['updated_at'])}).")))
        osv = db["osv"]
        parts = []
        if osv["malicious_packages"]:
            parts.append(tr("bekannte Schadpakete", "known malicious packages"))
        if osv["python_vulnerabilities"]:
            parts.append(tr("Python-Lücken, die Trivy noch nicht kennt", "Python vulnerabilities Trivy does not know yet"))
        rows.append(("OSV (api.osv.dev)", e(tr("Live-Abfrage bei jedem CVE-Scan", "Live query with every CVE scan")
                                           + ": " + ", ".join(parts) + ".") if parts else e(tr("Aus.", "Off."))))
        body = "".join(f"<tr><td>{e(k)}</td><td>{v}</td></tr>" for k, v in rows)
        return (f'<div class="card" id="databases"><h2>{e(tr("Datenbanken", "Databases"))}</h2>'
                f'<div class="scroll"><table>{body}</table></div></div>')

    def _mcp_card(self) -> str:
        if not self.cfg.mcp_token:
            body = tr("Aus. Mit der Umgebungsvariable <code>MCP_TOKEN</code> (mind. 24 Zeichen) kann ein "
                      "KI-Assistent wie Claude Code die Ergebnisse direkt abfragen.",
                      "Off. With the environment variable <code>MCP_TOKEN</code> (min. 24 characters), an "
                      "AI assistant such as Claude Code can query the results directly.")
        else:
            url = (e(self.cfg.dashboard_url) or "http://&lt;server&gt;:&lt;port&gt;") + "/mcp"
            body = (tr("Aktiv. Einrichten in Claude Code (Token = Wert von <code>MCP_TOKEN</code>):",
                       "Active. Set up in Claude Code (token = value of <code>MCP_TOKEN</code>):") + "<br>"
                    f'<code>claude mcp add --transport http dockangel {url} --header '
                    '"Authorization: Bearer &lt;MCP_TOKEN&gt;"</code><br>'
                    + tr("Nur lesender Zugriff auf Scan-Ergebnisse, plus „Scan anstoßen“. Zugangsdaten werden nie "
                         "herausgegeben.",
                         "Read-only access to scan results, plus “trigger scan”. Credentials are never returned."))
        return (f'<div class="card"><h2>{e(tr("KI-Zugang (MCP)", "AI access (MCP)"))}</h2>'
                f'<div class="hint" style="padding-top:14px">{body}</div></div>')

    def save_settings(self, form: dict[str, list[str]]) -> tuple[dict, list[str]]:
        def field(key: str) -> str:
            return (form.get(key) or [""])[0].strip()

        new = self.notifier.settings()
        new["channels"] = [c for c in CHANNELS if c in form.get("channels", [])]
        for key in ("pushover_user", "smtp_host", "smtp_user", "smtp_from", "smtp_to"):
            new[key] = field(key)
        for key in SECRETS:
            if field(key):
                new[key] = field(key)
        errors = []
        try:
            port = int(field("smtp_port") or 587)
            if not 1 <= port <= 65535:
                raise ValueError
            new["smtp_port"] = port
        except ValueError:
            errors.append(tr("Der SMTP-Port muss eine Zahl zwischen 1 und 65535 sein.",
                             "The SMTP port must be a number between 1 and 65535."))
        security = field("smtp_security")
        new["smtp_security"] = security if security in SECURITY_MODES else "starttls"
        if "pushover" in new["channels"] and not (new["pushover_token"] and new["pushover_user"]):
            errors.append(tr("Für Pushover werden API-Token und User-Key gebraucht.",
                             "Pushover needs an API token and a user key."))
        if "smtp" in new["channels"]:
            if not (new["smtp_host"] and new["smtp_to"]):
                errors.append(tr("Für E-Mail werden SMTP-Server und Empfänger gebraucht.",
                                 "Email needs an SMTP server and recipients."))
            if not (new["smtp_from"] or new["smtp_user"]):
                errors.append(tr("Für E-Mail wird ein Absender oder Benutzer gebraucht.",
                                 "Email needs a sender or a user."))
        if not errors:
            self.notifier.save(new)
            self.state.log(None, "info", tr("Benachrichtigungs-Einstellungen gespeichert", "Notification settings saved")
                           + " (" + (", ".join(label(c) for c in new["channels"]) or tr("keine aktiv", "none active"))
                           + ")")
        return new, errors

    def set_risk(self, name: str, form: dict[str, list[str]]) -> bool:
        if self.state.container(name) is None:
            return False
        action = (form.get("action") or [""])[0]
        note = " ".join((form.get("note") or [""])[0].split())[:NOTE_MAX]
        if action == "accept":
            self.state.set_risk_accepted(name, True, note)
            self.state.log(name, "info", tr("Risiko akzeptiert", "Risk accepted") + (f": {note}" if note else "")
                           + tr(" – nur noch Malware und aktiv ausgenutzte Lücken werden gemeldet",
                                " – only malware and actively exploited vulnerabilities are reported"))
        elif action == "revoke":
            self.state.set_risk_accepted(name, False)
            self.state.log(name, "info", tr("Risiko-Akzeptanz aufgehoben – es wird wieder normal gemeldet",
                                            "Risk acceptance revoked – normal notifications again"))
        return True

    def _activity(self, items) -> str:
        out = [f'<div class="card"><h2>{e(tr("Aktivität", "Activity"))}</h2><div class="scroll"><table>']
        for a in items:
            who = f'<a href="/c/{quote(a["container"])}">{e(a["container"])}</a>' if a["container"] else "–"
            out.append(f'<tr><td class="num muted">{e(fmt_local(a["ts"]))}</td><td>{who}</td>'
                       f'<td class="lvl-{e(a["level"])}">{e(a["message"])}</td></tr>')
        if not items:
            out.append(f'<tr><td class="muted">{e(tr("Noch nichts passiert.", "Nothing happened yet."))}</td></tr>')
        out.append("</table></div></div>")
        return "".join(out)

    def _update_card(self, c) -> str:
        name = c["name"]
        title = f'<div class="card"><h2>{e(tr("Update", "Update"))}</h2>'
        if not self.cfg.update_check:
            return title + f'<div class="hint" style="padding-top:14px">{e(tr("Die Update-Prüfung ist ausgeschaltet (UPDATE_CHECK=false).", "The update check is turned off (UPDATE_CHECK=false)."))}</div></div>'
        candidates = self.state.updates(name)
        last = self.state.meta_get("last_update_check")
        if not candidates:
            text = tr("Kein Update gefunden.", "No update found.")
            if last:
                text += " " + tr("Zuletzt geprüft", "Last checked") + f": {fmt_local(last)}."
            text += " " + tr("Lokal gebaute Images ohne Registry prüft DockAngel nicht.",
                             "Locally built images without a registry are not checked.")
            return title + f'<div class="hint" style="padding-top:14px">{e(text)}</div></div>'
        out = [title]
        for cand in candidates:
            scan = self.state.update_scan(cand.digest) if cand.digest else None
            running = scan is not None and scan["status"] == "running"
            stale = running and (age_seconds(scan["started_at"]) or 0) > STALE_SCAN_SECONDS
            cmp = (compare(self.state, c["image_id"], candidate_key(cand.digest))
                   if scan is not None and scan["status"] == "done" else None)
            head = f"<b>{e(update_title(cand))}</b>"
            if cand.ref:
                head += f' <code>{e(cand.ref)}</code>'
            if cand.release_url.startswith("https://"):
                head += f' · <a href="{e(cand.release_url)}" rel="noreferrer noopener" target="_blank">Release Notes</a>'
            parts = [f"<p>{head}</p>"]
            if not cand.scannable:
                parts.append(f'<p class="muted">{e(tr("Für diese Version gibt es noch kein Image in der Registry.", "There is no image for this version in the registry yet."))}</p>')
            elif running and not stale:
                parts.append(f'<p class="muted">{e(tr("Prüfung läuft ... Die Seite zeigt das Ergebnis, sobald sie fertig ist.", "Check running ... This page shows the result once it is done."))}</p>')
            else:
                if scan is not None and not stale:
                    level, verdict = update_verdict(scan, cmp)
                    parts.append(f'<p><span class="badge {VERDICT_BADGE.get(level, "b-none")}">{e(verdict)}</span></p>')
                    details = tr("Geprüft", "Checked") + f" {fmt_local(scan['finished_at'])}"
                    if scan["size"]:
                        details += f" · {fmt_bytes(scan['size'])}"
                    if scan["malware_files"]:
                        details += f" · {fmt_int(scan['malware_files'])} " + tr("Dateien", "files")
                    parts.append(f'<p class="muted">{e(details)}</p>')
                    if cmp is not None:
                        parts.append(f"<p>{_pills(cmp.counts_new)}</p>")
                    label_btn = tr("Erneut prüfen", "Check again")
                else:
                    parts.append(f'<p class="muted">{e(tr("Noch nicht geprüft. DockAngel lädt das neue Image dafür einmal herunter, prüft es mit Trivy und ClamAV und löscht es danach wieder. In Docker landet nichts.", "Not checked yet. DockAngel downloads the new image once, checks it with Trivy and ClamAV and deletes it afterwards. Nothing ends up in Docker."))}</p>')
                    label_btn = tr("Neues Image prüfen", "Check new image")
                parts.append(f'<form class="inline" method="post" action="/c/{quote(name)}/update-scan">'
                             f'<input type="hidden" name="csrf" value="{e(self.csrf)}">'
                             f'<input type="hidden" name="digest" value="{e(cand.digest)}">'
                             f'<button class="sec" type="submit">{e(label_btn)}</button></form>')
            out.append('<div class="upd">' + "".join(parts) + "</div>")
        out.append("</div>")
        return "".join(out)

    def request_update_scan(self, name: str, form: dict[str, list[str]]) -> bool:
        digest = (form.get("digest") or [""])[0]
        cand = self.state.update_candidate(name, digest)  # nur Kandidaten, die DockAngel selbst gefunden hat
        if cand is None:
            return False
        scan = self.state.update_scan(digest)
        if scan is not None and scan["status"] == "running" and (age_seconds(scan["started_at"]) or 0) < STALE_SCAN_SECONDS:
            return True
        self.state.start_update_scan(digest, cand.ref)
        self.engine.submit(Job("update_scan", targets=(name,), digest=digest, reason="dashboard"))
        self.state.log(name, "info", tr("Vorab-Prüfung angestoßen", "Pre-update check started") + f": {cand.ref}")
        return True

    def _risk_card(self, name: str) -> str:
        acc = self.state.risk_accepted(name)
        csrf = f'<input type="hidden" name="csrf" value="{e(self.csrf)}">'
        action = f"/c/{quote(name)}/risk"
        if acc is not None:
            text = (tr("Risiko akzeptiert seit", "Risk accepted since") + f" {fmt_local(acc['since'])}"
                    + (f" – {acc['note']}" if acc["note"] else "") + ". "
                    + tr("Für diesen Container werden nur noch Malware, Schadpakete und neu aktiv ausgenutzte Lücken "
                         "(KEV) gemeldet. In den Summen der Übersicht zählt er nicht mit.",
                         "For this container, only malware, malicious packages and newly actively exploited "
                         "vulnerabilities (KEV) are reported. It is excluded from the totals on the overview."))
            form = (f'<form class="inline" method="post" action="{action}">{csrf}'
                    f'<button class="sec" type="submit" name="action" value="revoke">'
                    f'{e(tr("Wieder normal melden", "Notify normally again"))}</button></form>')
            return (f'<div class="card"><h2>✋ {e(tr("Risiko akzeptiert", "Risk accepted"))}</h2>'
                    f'<div class="hint" style="padding-top:14px">{e(text)}</div>{form}</div>')
        text = tr("Für Altlasten, die sich nicht ohne Bruch aktualisieren lassen: Wenn du das Risiko akzeptierst, "
                  "meldet DockAngel für diesen Container nur noch Malware und neu aktiv ausgenutzte Lücken (KEV), "
                  "nicht mehr jede neue CVE. Die Funde bleiben hier sichtbar.",
                  "For legacy apps that cannot be updated without breaking: if you accept the risk, DockAngel only "
                  "reports malware and newly actively exploited vulnerabilities (KEV) for this container, not every "
                  "new CVE. The findings stay visible here.")
        form = (f'<form class="inline" method="post" action="{action}" autocomplete="off">{csrf}'
                f'<input type="text" name="note" maxlength="{NOTE_MAX}" '
                f'placeholder="{e(tr("Begründung (optional), z. B. Update bricht die App", "Reason (optional), e.g. update breaks the app"))}">'
                f'<button class="sec" type="submit" name="action" value="accept">'
                f'{e(tr("Risiko akzeptieren", "Accept risk"))}</button></form>')
        return (f'<div class="card"><h2>{e(tr("Risiko", "Risk"))}</h2>'
                f'<div class="hint" style="padding-top:14px">{e(text)}</div>{form}</div>')

    def container(self, name: str, query: dict) -> bytes | None:
        c = self.state.container(name)
        if c is None:
            return None
        scan = self.state.image_scan(c["image_id"])
        findings = self.state.findings(c["image_id"])
        first_seen = self.state.first_seen_map(name)
        min_sev = (query.get("min") or [""])[0].upper()
        only_fix = (query.get("fix") or [""])[0] == "1"
        only_kev = (query.get("kev") or [""])[0] == "1"
        shown = [f for f in findings
                 if (not min_sev or f.rank >= SEV_RANK.get(min_sev, 0))
                 and (not only_fix or f.fixed) and (not only_kev or f.kev)]
        shown.sort(key=lambda f: (f.kind != "malicious-pkg", not f.kev, -f.rank, not f.fixed, f.vuln_id))
        os_name = scan["os"] if scan and scan["os"] else ""
        scanned_at = scan["scanned_at"] if scan else None
        project = c["project"] or ""
        if project.startswith("custom__"):
            siblings = [r["name"] for r in self.state.containers() if r["project"] == project]
            project_txt = f'{e(group_label(project, siblings))} <span class="muted">ZimaOS-App {e(project)}</span>'
        else:
            project_txt = e(project or "–")

        removed = (f" ({e(tr('entfernt', 'removed'))} {e(fmt_local(c['removed_at']))})" if c["removed_at"] else "")
        eol = (f' <span class="badge b-warn">{e(tr("End of Life – keine Sicherheitsupdates mehr", "End of life – no more security updates"))}</span>'
               if scan and scan["eosl"] else "")
        scan_err = (' · <span class="lvl-error">' + e(scan["error"]) + "</span>") if scan and scan["error"] else ""
        info = f"""<div class="card"><h2>{e(name)}</h2><dl>
<dt>Image</dt><dd><code>{e(c['image_ref'])}</code> <span class="muted mono">{e(short_id(c['image_id']))}</span></dd>
<dt>{e(tr("Vorheriges Image", "Previous image"))}</dt><dd class="mono">{e(short_id(c['prev_image_id'])) or '–'}</dd>
<dt>{e(tr("Compose-Projekt", "Compose project"))}</dt><dd>{project_txt}</dd>
<dt>{e(tr("Zustand", "State"))}</dt><dd>{e(c['state'])}{removed}</dd>
<dt>{e(tr("Basis-OS", "Base OS"))}</dt><dd>{e(scan['os'] if scan and scan['os'] else '–')}{eol}</dd>
<dt>{e(tr("Erstmals gesehen", "First seen"))}</dt><dd>{e(fmt_local(c['first_seen']))}</dd>
<dt>{e(tr("Letztes Update", "Last update"))}</dt><dd>{e(fmt_local(c['updated_at']))}</dd>
<dt>{e(tr("CVE-Scan", "CVE scan"))}</dt><dd>{e(fmt_local(scan['scanned_at']) if scan else '–')}{scan_err}</dd>
</dl></div>"""

        mal_rows = []
        ignored = e(tr("(ignoriert)", "(ignored)"))
        for m in self.state.malware_history(name, 10):
            hits = self.state.malware_hits(m)
            hit_txt = "<br>".join(
                f'<code>{e(h.path)}</code> → <b>{e(h.signature)}</b>{" <span class=muted>" + ignored + "</span>" if h.ignored else ""}'
                for h in hits[:20]) or (f'<span class="lvl-error">{e(m["error"])}</span>' if m["error"] else "–")
            sig = (m["db_version"] or "").split("/")
            skipped = f' · {fmt_int(m["skipped"])} {e(tr("übersprungen", "skipped"))}' if m["skipped"] else ""
            mal_rows.append(
                f'<tr><td class="num">{e(fmt_local(m["finished_at"]))}</td><td>{e(reason_label(m["reason"]))}</td>'
                f'<td>{_malware_badge(m)}</td><td class="num">{fmt_int(m["files"])} · {e(fmt_bytes(m["bytes"]))}'
                f'{skipped}</td>'
                f'<td class="num mono">{e(sig[1] if len(sig) > 1 else "–")}</td><td>{hit_txt}</td></tr>')
        mal_heads = (tr("Zeit", "Time"), tr("Anlass", "Reason"), tr("Ergebnis", "Result"), tr("Geprüft", "Scanned"),
                     tr("Signaturen", "Signatures"), tr("Funde", "Findings"))
        malware = (f'<div class="card"><h2>{e(tr("Malware-Scans (ClamAV, Container-Dateisystem)", "Malware scans (ClamAV, container filesystem)"))}</h2>'
                   '<div class="scroll"><table><tr>' + "".join(f"<th>{e(h)}</th>" for h in mal_heads) + "</tr>"
                   + ("".join(mal_rows) or f'<tr><td colspan="6" class="muted">{e(tr("Noch kein Malware-Scan.", "No malware scan yet."))}</td></tr>')
                   + "</table></div></div>")

        def flink(text: str, params: str) -> str:
            current = "&".join(f"{k}={v[0]}" for k, v in sorted(query.items()))
            cls = "on" if current == params else ""
            return f'<a class="{cls}" href="/c/{quote(name)}{"?" + params if params else ""}">{e(text)}</a>'

        filters = ('<div class="filters">' + flink(tr("Alle", "All"), "") + flink(tr("ab Medium", "Medium+"), "min=MEDIUM")
                   + flink(tr("ab High", "High+"), "min=HIGH") + flink(tr("nur Critical", "Critical only"), "min=CRITICAL")
                   + flink(tr("nur mit Fix", "fixable only"), "fix=1")
                   + flink(tr("aktiv ausgenutzt (KEV)", "actively exploited (KEV)"), "kev=1") + "</div>")
        frows = []
        for f in shown[:2000]:
            sev = SEV_CLASS.get(f.severity, "unk")
            vid = e(f.vuln_id)
            if f.url.startswith("https://"):
                vid = f'<a href="{e(f.url)}" rel="noreferrer noopener" target="_blank">{vid}</a>'
            tags = ""
            if f.kev:
                tags += ' <span class="badge b-bad">⚡ KEV</span>'
            if f.kind == "malicious-pkg":
                tags += f' <span class="badge b-bad">☠ {e(tr("Schadpaket", "malicious package"))}</span>'
            elif f.kind == "secret":
                tags += ' <span class="badge b-warn">Secret</span>'
            elif is_osv_vuln(f):
                tags += (f' <span class="badge b-none" title="{e(tr("Aus der OSV-Datenbank, Trivy kennt sie noch nicht", "From the OSV database, not yet known to Trivy"))}">OSV</span>')
            # Bei OS-Paketen ist der Fundort immer "<image-id> (debian 13.8)" – das steht schon oben
            where = "" if is_os_target(f.target, os_name) else (
                f'<br><span class="muted mono" title="{e(f.target)}">{e(f.target[:60])}</span>')
            seen = first_seen.get(f.vkey) or scanned_at
            frows.append(
                f'<tr><td><span class="pill {sev}">{e(f.severity)}</span></td><td class="mono nowrap">{vid}{tags}</td>'
                f'<td><code>{e(f.pkg)}</code>{where}</td>'
                f'<td class="mono">{e(f.installed)}</td><td class="mono">{fix_cell(f, os_name)}</td>'
                f'<td>{e(f.title)}</td><td class="num muted">{e(fmt_local(seen))}</td></tr>')
        if len(shown) > 2000:
            frows.append(f'<tr><td colspan="7" class="muted">… {len(shown) - 2000} '
                         f'{e(tr("weitere (Filter nutzen)", "more (use the filters)"))}</td></tr>')
        vuln_heads = (tr("Schwere", "Severity"), "ID", tr("Paket / Fundort", "Package / location"),
                      tr("Installiert", "Installed"), tr("Fix in", "Fixed in"), tr("Titel", "Title"),
                      tr("Bekannt seit", "Known since"))
        title = tr(f"Schwachstellen ({len(shown)} von {len(findings)})", f"Vulnerabilities ({len(shown)} of {len(findings)})")
        vulns = (f'<div class="card"><h2>{e(title)}</h2>{filters}<div class="scroll"><table><tr>'
                 + "".join(f"<th>{e(h)}</th>" for h in vuln_heads) + "</tr>"
                 + ("".join(frows) or f'<tr><td colspan="7" class="muted">{e(tr("Keine Einträge.", "No entries."))}</td></tr>')
                 + "</table></div></div>")
        activity = self._activity(self.state.activity(30, container=name))
        return _page(f"{name} – DockAngel", info + self._update_card(c) + self._risk_card(name) + malware + vulns + activity,
                     self._status_line())


    def search(self, query: str) -> bytes:
        query = query.strip()[:200]
        title = tr("Suche", "Search")
        if not query:
            body = f'<div class="card"><div class="hint" style="padding-top:14px">{e(tr("CVE-, GHSA- oder PYSEC-Nummer (genau) oder einen Paketnamen (Teilwort) eingeben.", "Enter a CVE, GHSA or PYSEC number (exact) or a package name (partial)."))}</div></div>'
            return _page(title + " – DockAngel", body, self._status_line())
        rows, truncated = self.state.search_findings(query)
        trows = []
        for r in rows:
            f = Finding(r["vuln_id"], r["pkg"], r["installed"] or "", r["fixed"] or "", r["severity"], r["title"] or "",
                        r["url"] or "", r["target"] or "", r["status"] or "", r["kind"], bool(r["kev"]))
            vid = e(f.vuln_id)
            if f.url.startswith("https://"):
                vid = f'<a href="{e(f.url)}" rel="noreferrer noopener" target="_blank">{vid}</a>'
            if f.kev:
                vid += ' <span class="badge b-bad">⚡ KEV</span>'
            if f.kind == "malicious-pkg":
                vid += f' <span class="badge b-bad">☠ {e(tr("Schadpaket", "malicious package"))}</span>'
            trows.append(
                f'<tr><td><a href="/c/{quote(r["name"])}">{e(r["name"])}</a><br><span class="muted mono">{e(r["image_ref"])}</span></td>'
                f'<td><span class="pill {SEV_CLASS.get(f.severity, "unk")}">{e(f.severity)}</span></td>'
                f'<td class="mono nowrap">{vid}</td><td><code>{e(f.pkg)}</code></td>'
                f'<td class="mono">{e(f.installed)}</td><td class="mono">{fix_cell(f, r["os"] or "")}</td><td>{e(f.title)}</td></tr>')
        containers = len({r["name"] for r in rows})
        summary = (tr(f"{len(rows)} Treffer in {containers} Container(n)", f"{len(rows)} match(es) in {containers} container(s)")
                   + (tr(", gekürzt", ", truncated") if truncated else ""))
        heads = ("Container", tr("Schwere", "Severity"), "ID", tr("Paket", "Package"), tr("Installiert", "Installed"),
                 tr("Fix in", "Fixed in"), tr("Titel", "Title"))
        empty = tr("Nichts gefunden. Gesucht wird in den Funden der laufenden Container. Ist eine Lücke noch in "
                   "keiner Datenbank, findet sie erst der nächste Scan.",
                   "Nothing found. The search covers the findings of current containers. A vulnerability that is "
                   "not in any database yet only shows up after the next scan.")
        body = (f'<div class="card"><h2>{e(title)}: {e(query)}</h2><div class="hint" style="padding-top:14px">{e(summary)}</div>'
                '<div class="scroll"><table><tr>' + "".join(f"<th>{e(h)}</th>" for h in heads) + "</tr>"
                + ("".join(trows) or f'<tr><td colspan="7" class="muted">{e(empty)}</td></tr>')
                + "</table></div></div>")
        return _page(f"{title}: {query} – DockAngel", body, self._status_line(), query)


def _same(given: str, expected: str) -> bool:
    return hmac.compare_digest(given.encode("utf-8", "surrogateescape"), expected.encode("utf-8"))


def make_handler(app: Dashboard, cfg: Config):
    expected = None
    if cfg.dashboard_password:
        token = base64.b64encode(f"{cfg.dashboard_user}:{cfg.dashboard_password}".encode()).decode()
        expected = f"Basic {token}"

    def text(de: str, en: str) -> bytes:
        return tr(de, en).encode()

    class Handler(BaseHTTPRequestHandler):
        server_version = "DockAngel"
        sys_version = ""

        def log_message(self, fmt, *args):  # noqa: N802 - API von http.server
            log.debug("HTTP %s - %s", self.address_string(), fmt % args)

        def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _redirect(self, location: str) -> None:
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def _json(self, code: int, data) -> None:
            self._send(code, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def _authorized(self) -> bool:
            if expected is None:
                return True
            if _same(self.headers.get("Authorization", ""), expected):
                return True
            self.send_response(HTTPStatus.UNAUTHORIZED)
            self.send_header("WWW-Authenticate", 'Basic realm="DockAngel", charset="UTF-8"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False

        def do_GET(self):  # noqa: N802
            url = urlparse(self.path)
            if url.path == "/healthz":
                return self._send(200, b"ok", "text/plain")
            if url.path == "/mcp":
                # Zustandsloser Server: kein SSE-Stream per GET
                self.send_response(405)
                self.send_header("Allow", "POST")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
            if not self._authorized():
                return None
            try:
                if url.path == "/":
                    return self._send(200, app.overview())
                if url.path.startswith("/c/"):
                    page = app.container(unquote(url.path[3:]), parse_qs(url.query))
                    if page is None:
                        return self._send(404, _page(tr("Nicht gefunden", "Not found"),
                                                     f"<p>{e(tr('Container unbekannt.', 'Unknown container.'))}</p>"))
                    return self._send(200, page)
                if url.path in SETTINGS_PATHS:
                    notices = ([("ok", e(tr("Update-Prüfung gestartet. Das Ergebnis steht nach ein bis zwei Minuten in "
                                            "der Übersicht.",
                                            "Update check started. The result shows up in the overview after a "
                                            "minute or two.")))]
                               if "update_check" in parse_qs(url.query) else [])
                    return self._send(200, app.settings_page(notices=notices))
                if url.path == "/search":
                    return self._send(200, app.search((parse_qs(url.query).get("q") or [""])[0]))
                if url.path == "/api/status":
                    return self._json(200, app.status_json())
            except Exception:  # noqa: BLE001
                log.exception("Error while rendering %s", url.path)
                return self._send(500, text("Interner Fehler", "Internal error"), "text/plain; charset=utf-8")
            return self._send(404, text("Nicht gefunden", "Not found"), "text/plain; charset=utf-8")

        do_HEAD = do_GET

        def do_POST(self):  # noqa: N802
            url = urlparse(self.path)
            if url.path == "/mcp":
                return self._mcp()
            if not self._authorized():
                return None
            if url.path in SETTINGS_PATHS:
                return self._post_settings()
            if url.path == "/settings/update-check":
                return self._post_update_check()
            if url.path.startswith("/c/") and url.path.endswith("/risk"):
                return self._post_risk(unquote(url.path[3:-len("/risk")]))
            if url.path.startswith("/c/") and url.path.endswith("/update-scan"):
                return self._post_update_scan(unquote(url.path[3:-len("/update-scan")]))
            if url.path != "/api/scan":
                return self._send(404, text("Nicht gefunden", "Not found"), "text/plain; charset=utf-8")
            # Nur JSON annehmen: Browser schicken das cross-origin nicht ohne CORS-Preflight (CSRF-Schutz)
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._json(415, {"error": "Content-Type application/json required"})
            try:
                length = min(int(self.headers.get("Content-Length", "0")), 65536)
                data = json.loads(self.rfile.read(length) or b"{}")
                targets = tuple(str(t) for t in data.get("targets") or [])
                malware = bool(data.get("malware"))
            except (ValueError, TypeError, AttributeError):
                return self._json(400, {"error": "invalid JSON"})
            app.engine.submit(Job("manual", targets=targets, malware=malware, reason="api"))
            return self._json(202, {"queued": True, "targets": list(targets) or "all", "malware": malware})

        def _mcp(self):
            if not cfg.mcp_token:
                return self._send(404, b"MCP is off (set MCP_TOKEN)", "text/plain")
            # Schutz vor DNS-Rebinding: Browser-Anfragen fremder Seiten ablehnen
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc != self.headers.get("Host", ""):
                return self._send(403, b"Foreign origin rejected", "text/plain")
            if not _same(self.headers.get("Authorization", ""), f"Bearer {cfg.mcp_token}"):
                self.send_response(HTTPStatus.UNAUTHORIZED)
                self.send_header("WWW-Authenticate", 'Bearer realm="DockAngel MCP"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._send(415, b"Content-Type application/json required", "text/plain")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= 1_048_576:
                return self._send(413, b"Request empty or too large", "text/plain")
            try:
                payload = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeDecodeError):
                return self._json(400, {"jsonrpc": "2.0", "id": None,
                                        "error": {"code": -32700, "message": "Parse error"}})
            reply = app.mcp.handle(payload)
            if reply is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
            return self._json(200, reply)

        def _read_form(self) -> dict[str, list[str]] | None:
            """Formular lesen und prüfen (Herkunft + CSRF-Token). None = Fehlerantwort ist schon raus."""
            # Formular kam von einer fremden Seite? (Browser schicken Origin bei POST mit)
            origin = self.headers.get("Origin")
            if origin and origin != "null" and urlparse(origin).netloc != self.headers.get("Host", ""):
                self._send(403, text("Fremde Herkunft abgelehnt", "Foreign origin rejected"), "text/plain; charset=utf-8")
                return None
            try:
                length = min(int(self.headers.get("Content-Length", "0")), 65536)
                form = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
            except (ValueError, UnicodeDecodeError):
                self._send(400, text("Ungültiges Formular", "Invalid form"), "text/plain; charset=utf-8")
                return None
            if not _same((form.get("csrf") or [""])[0], app.csrf):
                self._send(403, text("Formular abgelaufen – Seite neu laden", "Form expired – reload the page"),
                           "text/plain; charset=utf-8")
                return None
            return form

        def _post_settings(self):
            form = self._read_form()
            if form is None:
                return None
            values, errors = app.save_settings(form)
            if errors:
                notices = [("bad", e(err)) for err in errors]
                return self._send(400, app.settings_page(values, notices))
            notices = [("ok", e(tr("Gespeichert.", "Saved.")))]
            if (form.get("action") or [""])[0] == "test":
                if not values["channels"]:
                    notices.append(("warn", e(tr("Kein Kanal aktiv – es wurde nichts gesendet.",
                                                 "No channel enabled – nothing was sent."))))
                for channel, error in app.notifier.test().items():
                    if error:
                        notices.append(("bad", f"{e(label(channel))}: {e(tr('Fehler', 'error'))} – {e(error)}"))
                    else:
                        notices.append(("ok", f"{e(label(channel))}: {e(tr('Testnachricht gesendet.', 'test message sent.'))}"))
            return self._send(200, app.settings_page(notices=notices))

        def _post_update_check(self):
            form = self._read_form()
            if form is None:
                return None
            if not cfg.update_check:
                return self._send(404, text("Nicht gefunden", "Not found"), "text/plain; charset=utf-8")
            app.request_update_check()
            return self._redirect("/settings?update_check=1")

        def _post_update_scan(self, name: str):
            form = self._read_form()
            if form is None:
                return None
            if not app.request_update_scan(name, form):
                return self._send(404, text("Nicht gefunden", "Not found"), "text/plain; charset=utf-8")
            return self._redirect(f"/c/{quote(name)}")

        def _post_risk(self, name: str):
            form = self._read_form()
            if form is None:
                return None
            if not app.set_risk(name, form):
                return self._send(404, text("Nicht gefunden", "Not found"), "text/plain; charset=utf-8")
            return self._redirect(f"/c/{quote(name)}")

    return Handler


def serve(cfg: Config, state: State, engine: Engine, notifier: Notifier,
          stop: threading.Event) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("0.0.0.0", cfg.dashboard_port),
                                 make_handler(Dashboard(cfg, state, engine, notifier), cfg))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, name="web", daemon=True)
    thread.start()
    if not cfg.dashboard_password:
        log.warning("Dashboard without password (DASHBOARD_PASSWORD) – bind locally only or set a password")
    log.info("Dashboard on port %d", cfg.dashboard_port)
    return server
