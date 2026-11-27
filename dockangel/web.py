"""Schlankes, rein lesendes Web-Dashboard plus kleine JSON-API (ohne JavaScript)."""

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
from .mcp import MCPServer
from .notify import CHANNELS, LABELS, SECRETS, SECURITY_MODES, Notifier
from .state import State
from .util import fmt_bytes, fmt_int, fmt_local, group_label, short_id

log = logging.getLogger(__name__)

SEV_CLASS = {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "med", "LOW": "low", "UNKNOWN": "unk"}
SEV_SHORT = (("CRITICAL", "C"), ("HIGH", "H"), ("MEDIUM", "M"), ("LOW", "L"))
REASON = {"initial": "Erstscan", "new": "neuer Container", "updated": "Update", "daily": "Routine",
          "manual": "manuell"}
# Trivy-Status, wenn es (noch) keine korrigierte Version gibt: (Kurztext, Erklärung)
FIX_STATUS = {
    "affected": ("Fix ausstehend", "Es gibt noch keine korrigierte Paketversion."),
    "fix_deferred": ("Fix zurückgestellt", "Die Distribution hat den Fix auf später verschoben."),
    "will_not_fix": ("kein Fix geplant", "Die Distribution plant kein Update – meist als geringfügig "
                     "oder praktisch nicht ausnutzbar eingestuft."),
    "end_of_life": ("Paket ohne Support", "Für dieses Paket gibt es keine Updates mehr."),
    "under_investigation": ("wird geprüft", "Die Distribution prüft noch, ob sie betroffen ist."),
}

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
form .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px 16px;padding:14px}
form label.f{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--muted)}
form label.on{padding:12px 14px 0;display:flex;gap:8px;align-items:center;font-weight:600}
input[type=text],input[type=password],input[type=number],select{font:inherit;color:var(--fg);background:var(--bg);
border:1px solid var(--line);border-radius:8px;padding:7px 9px}
.actions{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:20px}
button{font:inherit;font-weight:600;padding:8px 14px;border-radius:8px;border:1px solid var(--accent);cursor:pointer;
background:var(--accent);color:#fff}button.sec{background:transparent;color:var(--accent)}
.hint{color:var(--muted);font-size:12px;padding:0 14px 14px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 16px;margin:0;padding:14px}
dt{color:var(--muted)}dd{margin:0}
.lvl-error{color:var(--crit)}.lvl-warning{color:var(--high)}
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
        out.append(f'<span class="badge b-bad" title="Aktiv ausgenutzt (CISA KEV)">⚡ {counts["kev"]} KEV</span>')
    if counts.get("malicious"):
        out.append(f'<span class="badge b-bad">☠ {counts["malicious"]} Schadpaket</span>')
    return "".join(out)


def _malware_badge(row) -> str:
    if row is None:
        return '<span class="badge b-none">nicht geprüft</span>'
    status = row["status"]
    when = fmt_local(row["finished_at"])
    if status == "clean":
        return f'<span class="badge b-ok" title="{e(when)}">sauber</span>'
    if status == "infected":
        return f'<span class="badge b-bad" title="{e(when)}">MALWARE</span>'
    return f'<span class="badge b-warn" title="{e(row["error"] or "")}">Fehler</span>'


def is_os_target(target: str, os_name: str) -> bool:
    return bool(os_name) and target.endswith(f"({os_name})")


def fix_cell(f, os_name: str) -> str:
    if f.fixed:
        return e(f.fixed)
    status = FIX_STATUS.get(f.status)
    if status is None:
        return '<span class="muted">–</span>'
    label, explanation = status
    if is_os_target(f.target, os_name):
        label = f"{os_name.split()[0].capitalize()}: {label}"
    return f'<span class="muted plain" title="{e(explanation)}">{e(label)}</span>'


def _page(title: str, body: str, status: str = "") -> bytes:
    return f"""<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)}</title><style>{CSS}</style></head>
<body><header><div class="left"><h1><a href="/">😇 DockAngel</a></h1>
<nav><a href="/">Übersicht</a><a href="/einstellungen">Einstellungen</a></nav></div>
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
        parts.append(f"letzter Tagesscan: {e(fmt_local(self.state.meta_get('last_daily')))}")
        if nd:
            parts.append(f"nächster: {e(nd.strftime('%d.%m. %H:%M'))}")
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
        out = []
        for c, scan, counts, mal in self._rows():
            out.append({
                "name": c["name"], "project": c["project"], "image": c["image_ref"], "image_id": c["image_id"],
                "updated_at": c["updated_at"], "vuln_scanned_at": scan["scanned_at"] if scan else None,
                "vuln_error": scan["error"] if scan else None, "counts": counts,
                "os": scan["os"] if scan else None, "eosl": bool(scan["eosl"]) if scan else False,
                "malware": None if mal is None else {
                    "status": mal["status"], "scanned_at": mal["finished_at"], "files": mal["files"],
                    "hits": [h.__dict__ for h in self.state.malware_hits(mal)],
                },
            })
        return {"status": self.engine.status, "last_daily": self.state.meta_get("last_daily"),
                "next_daily": self.engine.next_daily.isoformat() if self.engine.next_daily else None,
                "containers": out}

    # ---------------------------------------------------------- Seiten
    def overview(self) -> bytes:
        rows = self._rows()
        tot = {"CRITICAL": 0, "HIGH": 0, "kev": 0, "malicious": 0}
        infected = unscanned = 0
        for _, _, counts, mal in rows:
            if counts:
                for k in tot:
                    tot[k] += counts.get(k, 0)
            if mal is None:
                unscanned += 1
            elif mal["status"] == "infected":
                infected += 1
        malware_text = ("🚨 " + str(infected) + " befallen") if infected else (
            "alle sauber" if not unscanned else f"{unscanned} ungeprüft")
        tiles = f"""<div class="tiles">
<div class="tile"><div class="n">{len(rows)}</div><div class="l">Container</div></div>
<div class="tile"><div class="n crit">{tot['CRITICAL']}</div><div class="l">Critical (Summe)</div></div>
<div class="tile"><div class="n high">{tot['HIGH']}</div><div class="l">High (Summe)</div></div>
<div class="tile"><div class="n {'crit' if tot['kev'] else ''}">{tot['kev']}</div><div class="l">aktiv ausgenutzt (KEV)</div></div>
<div class="tile"><div class="n {'crit' if infected or tot['malicious'] else ''}" style="font-size:18px;padding:5px 0">{e(malware_text)}</div><div class="l">Malware (ClamAV){' · ' + str(tot['malicious']) + ' Schadpakete' if tot['malicious'] else ''}</div></div>
</div>"""
        table = ['<div class="card"><h2>Container</h2><div class="scroll"><table><tr><th>Container</th><th>Image</th>'
                 '<th>Schwachstellen</th><th>Fix verfügbar</th><th>Malware</th><th>CVE-Scan</th><th>Letztes Update</th></tr>']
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
                scan_txt += f' <span class="badge b-warn" title="{e(scan["error"])}">Fehler</span>'
            eol = ' <span class="badge b-warn" title="Basis-OS ohne Sicherheitsupdates">EOL</span>' if scan and scan["eosl"] else ""
            table.append(
                f'<tr><td><a href="/c/{quote(c["name"])}">{e(c["name"])}</a></td>'
                f'<td><code>{e(c["image_ref"])}</code><br><span class="muted mono">{e(short_id(c["image_id"]))}</span>{eol}</td>'
                f'<td class="num">{_pills(counts)}</td>'
                f'<td class="num">{counts["fixable"] if counts else "–"}</td>'
                f'<td>{_malware_badge(mal)}</td><td class="num">{scan_txt}</td>'
                f'<td class="num">{e(fmt_local(c["updated_at"]))}</td></tr>'
            )
        if not rows:
            table.append('<tr><td colspan="7" class="muted">Noch keine Container erfasst – der erste Scan läuft gleich los.</td></tr>')
        table.append("</table></div></div>")
        notice = ""
        if not self.notifier.channels:
            notice = ('<div class="note warn">Noch keine Benachrichtigung eingerichtet – Funde landen nur hier im '
                      'Dashboard. <a href="/einstellungen">Pushover oder E-Mail einrichten</a></div>')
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
            return "gespeichert – leer lassen zum Behalten" if saved.get(key) else ""

        def last(channel: str) -> str:
            info = status.get(channel)
            if not info:
                return '<span class="muted">noch nichts gesendet</span>'
            when = e(fmt_local(info.get("ts")))
            if info.get("ok"):
                return f'<span class="badge b-ok">zuletzt erfolgreich</span> <span class="muted">{when}</span>'
            return (f'<span class="badge b-bad">Fehler</span> <span class="muted">{when}</span> '
                    f'<span class="lvl-error">{e(info.get("error"))}</span>')

        def checked(channel: str) -> str:
            return "checked" if channel in s.get("channels", []) else ""

        security = "".join(
            f'<option value="{m}" {"selected" if s.get("smtp_security") == m else ""}>{label}</option>'
            for m, label in (("starttls", "STARTTLS (meist Port 587)"), ("ssl", "SSL/TLS (meist Port 465)"),
                             ("none", "keine (unverschlüsselt)"))
        )
        out = []
        for kind, text in notices:
            out.append(f'<div class="note {kind}">{text}</div>')
        if self.notifier.seeded_from_env:
            out.append('<div class="note">Startwerte wurden aus der Umgebung (PUSHOVER_* / SMTP_*) übernommen. '
                       'Was du hier speicherst, hat ab jetzt Vorrang.</div>')
        rules = (f"Gemeldet werden neue Schwachstellen ab <b>{e(self.cfg.notify_min_severity)}</b>"
                 f"{', nur mit verfügbarem Fix' if self.cfg.notify_only_fixable else ''}"
                 f"{', aktiv ausgenutzte (KEV) immer' if self.cfg.notify_kev else ''}, Malware-Funde immer"
                 f"{', bei Updates auch „alles sauber“' if self.cfg.notify_clean_updates else ''}. "
                 "Ändern über die Umgebungsvariablen NOTIFY_* in der env.")
        out.append(f"""<form method="post" action="/einstellungen" autocomplete="off">
<input type="hidden" name="csrf" value="{e(self.csrf)}">
<div class="card"><h2>Pushover</h2>
<label class="on"><input type="checkbox" name="channels" value="pushover" {checked("pushover")}> Pushover aktiv</label>
<div class="grid">
<label class="f">API-Token der Anwendung<input type="password" name="pushover_token" placeholder="{secret_ph('pushover_token')}" autocomplete="new-password"></label>
<label class="f">User-Key<input type="text" name="pushover_user" value="{val('pushover_user')}"></label>
</div>
<div class="hint">Malware-Funde kommen mit hoher Priorität. Letzter Versand: {last("pushover")}</div></div>

<div class="card"><h2>E-Mail (SMTP)</h2>
<label class="on"><input type="checkbox" name="channels" value="smtp" {checked("smtp")}> E-Mail aktiv</label>
<div class="grid">
<label class="f">SMTP-Server<input type="text" name="smtp_host" value="{val('smtp_host')}" placeholder="smtp.example.com"></label>
<label class="f">Port<input type="number" name="smtp_port" value="{val('smtp_port')}" min="1" max="65535"></label>
<label class="f">Verschlüsselung<select name="smtp_security">{security}</select></label>
<label class="f">Benutzer<input type="text" name="smtp_user" value="{val('smtp_user')}"></label>
<label class="f">Passwort<input type="password" name="smtp_password" placeholder="{secret_ph('smtp_password')}" autocomplete="new-password"></label>
<label class="f">Absender (leer = Benutzer)<input type="text" name="smtp_from" value="{val('smtp_from')}"></label>
<label class="f">Empfänger (kommagetrennt)<input type="text" name="smtp_to" value="{val('smtp_to')}"></label>
</div>
<div class="hint">Letzter Versand: {last("smtp")}</div></div>

<div class="actions"><button type="submit" name="action" value="save">Speichern</button>
<button class="sec" type="submit" name="action" value="test">Speichern &amp; Testnachricht senden</button></div>
</form>
<div class="card"><h2>Was gemeldet wird</h2><div class="hint" style="padding-top:14px">{rules}</div></div>
{self._mcp_card()}""")
        return _page("Einstellungen – DockAngel", "".join(out), self._status_line())

    def _mcp_card(self) -> str:
        if not self.cfg.mcp_token:
            body = ("Aus. Mit der Umgebungsvariable <code>MCP_TOKEN</code> (mind. 24 Zeichen) kann ein "
                    "KI-Assistent wie Claude Code die Ergebnisse direkt abfragen.")
        else:
            url = (self.cfg.dashboard_url or "http://&lt;server&gt;:&lt;port&gt;") + "/mcp"
            body = ("Aktiv. Einrichten in Claude Code (Token = Wert von <code>MCP_TOKEN</code>):<br>"
                    f'<code>claude mcp add --transport http dockangel {url} --header '
                    '"Authorization: Bearer &lt;MCP_TOKEN&gt;"</code><br>'
                    "Nur lesender Zugriff auf Scan-Ergebnisse, plus „Scan anstoßen“. Zugangsdaten werden nie herausgegeben.")
        return f'<div class="card"><h2>KI-Zugang (MCP)</h2><div class="hint" style="padding-top:14px">{body}</div></div>'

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
            errors.append("Der SMTP-Port muss eine Zahl zwischen 1 und 65535 sein.")
        security = field("smtp_security")
        new["smtp_security"] = security if security in SECURITY_MODES else "starttls"
        if "pushover" in new["channels"] and not (new["pushover_token"] and new["pushover_user"]):
            errors.append("Für Pushover werden API-Token und User-Key gebraucht.")
        if "smtp" in new["channels"]:
            if not (new["smtp_host"] and new["smtp_to"]):
                errors.append("Für E-Mail werden SMTP-Server und Empfänger gebraucht.")
            if not (new["smtp_from"] or new["smtp_user"]):
                errors.append("Für E-Mail wird ein Absender oder Benutzer gebraucht.")
        if not errors:
            self.notifier.save(new)
            self.state.log(None, "info", "Benachrichtigungs-Einstellungen gespeichert ("
                           + (", ".join(LABELS[c] for c in new["channels"]) or "keine aktiv") + ")")
        return new, errors

    def _activity(self, items) -> str:
        out = ['<div class="card"><h2>Aktivität</h2><div class="scroll"><table>']
        for a in items:
            who = f'<a href="/c/{quote(a["container"])}">{e(a["container"])}</a>' if a["container"] else "–"
            out.append(f'<tr><td class="num muted">{e(fmt_local(a["ts"]))}</td><td>{who}</td>'
                       f'<td class="lvl-{e(a["level"])}">{e(a["message"])}</td></tr>')
        if not items:
            out.append('<tr><td class="muted">Noch nichts passiert.</td></tr>')
        out.append("</table></div></div>")
        return "".join(out)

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

        info = f"""<div class="card"><h2>{e(name)}</h2><dl>
<dt>Image</dt><dd><code>{e(c['image_ref'])}</code> <span class="muted mono">{e(short_id(c['image_id']))}</span></dd>
<dt>Vorheriges Image</dt><dd class="mono">{e(short_id(c['prev_image_id'])) or '–'}</dd>
<dt>Compose-Projekt</dt><dd>{project_txt}</dd>
<dt>Zustand</dt><dd>{e(c['state'])}{' (entfernt ' + e(fmt_local(c['removed_at'])) + ')' if c['removed_at'] else ''}</dd>
<dt>Basis-OS</dt><dd>{e(scan['os'] if scan and scan['os'] else '–')}{' <span class="badge b-warn">End of Life – keine Sicherheitsupdates mehr</span>' if scan and scan['eosl'] else ''}</dd>
<dt>Erstmals gesehen</dt><dd>{e(fmt_local(c['first_seen']))}</dd>
<dt>Letztes Update</dt><dd>{e(fmt_local(c['updated_at']))}</dd>
<dt>CVE-Scan</dt><dd>{e(fmt_local(scan['scanned_at']) if scan else '–')}{(' · <span class="lvl-error">' + e(scan['error']) + '</span>') if scan and scan['error'] else ''}</dd>
</dl></div>"""

        mal_rows = []
        for m in self.state.malware_history(name, 10):
            hits = self.state.malware_hits(m)
            hit_txt = "<br>".join(
                f'<code>{e(h.path)}</code> → <b>{e(h.signature)}</b>{" <span class=muted>(ignoriert)</span>" if h.ignored else ""}'
                for h in hits[:20]) or (f'<span class="lvl-error">{e(m["error"])}</span>' if m["error"] else "–")
            sig = (m["db_version"] or "").split("/")
            mal_rows.append(
                f'<tr><td class="num">{e(fmt_local(m["finished_at"]))}</td><td>{e(REASON.get(m["reason"], m["reason"]))}</td>'
                f'<td>{_malware_badge(m)}</td><td class="num">{fmt_int(m["files"])} · {e(fmt_bytes(m["bytes"]))}'
                f'{" · " + fmt_int(m["skipped"]) + " übersprungen" if m["skipped"] else ""}</td>'
                f'<td class="num mono">{e(sig[1] if len(sig) > 1 else "–")}</td><td>{hit_txt}</td></tr>')
        malware = ('<div class="card"><h2>Malware-Scans (ClamAV, Container-Dateisystem)</h2><div class="scroll"><table>'
                   '<tr><th>Zeit</th><th>Anlass</th><th>Ergebnis</th><th>Geprüft</th><th>Signaturen</th><th>Funde</th></tr>'
                   + ("".join(mal_rows) or '<tr><td colspan="6" class="muted">Noch kein Malware-Scan.</td></tr>')
                   + "</table></div></div>")

        def flink(label: str, params: str) -> str:
            current = "&".join(f"{k}={v[0]}" for k, v in sorted(query.items()))
            cls = "on" if current == params else ""
            return f'<a class="{cls}" href="/c/{quote(name)}{"?" + params if params else ""}">{e(label)}</a>'

        filters = ('<div class="filters">' + flink("Alle", "") + flink("ab Medium", "min=MEDIUM")
                   + flink("ab High", "min=HIGH") + flink("nur Critical", "min=CRITICAL")
                   + flink("nur mit Fix", "fix=1") + flink("aktiv ausgenutzt (KEV)", "kev=1") + "</div>")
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
                tags += ' <span class="badge b-bad">☠ Schadpaket</span>'
            elif f.kind == "secret":
                tags += ' <span class="badge b-warn">Secret</span>'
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
            frows.append(f'<tr><td colspan="7" class="muted">… {len(shown) - 2000} weitere (Filter nutzen)</td></tr>')
        vulns = (f'<div class="card"><h2>Schwachstellen ({len(shown)} von {len(findings)})</h2>{filters}<div class="scroll"><table>'
                 '<tr><th>Schwere</th><th>ID</th><th>Paket / Fundort</th><th>Installiert</th><th>Fix in</th><th>Titel</th><th>Bekannt seit</th></tr>'
                 + ("".join(frows) or '<tr><td colspan="7" class="muted">Keine Einträge.</td></tr>')
                 + "</table></div></div>")
        activity = self._activity(self.state.activity(30, container=name))
        return _page(f"{name} – DockAngel", info + malware + vulns + activity, self._status_line())


def _same(given: str, expected: str) -> bool:
    return hmac.compare_digest(given.encode("utf-8", "surrogateescape"), expected.encode("utf-8"))


def make_handler(app: Dashboard, cfg: Config):
    expected = None
    if cfg.dashboard_password:
        token = base64.b64encode(f"{cfg.dashboard_user}:{cfg.dashboard_password}".encode()).decode()
        expected = f"Basic {token}"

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
                        return self._send(404, _page("Nicht gefunden", "<p>Container unbekannt.</p>"))
                    return self._send(200, page)
                if url.path == "/einstellungen":
                    return self._send(200, app.settings_page())
                if url.path == "/api/status":
                    return self._json(200, app.status_json())
            except Exception:  # noqa: BLE001
                log.exception("Fehler beim Rendern von %s", url.path)
                return self._send(500, b"Interner Fehler", "text/plain")
            return self._send(404, b"Nicht gefunden", "text/plain")

        do_HEAD = do_GET

        def do_POST(self):  # noqa: N802
            url = urlparse(self.path)
            if url.path == "/mcp":
                return self._mcp()
            if not self._authorized():
                return None
            if url.path == "/einstellungen":
                return self._post_settings()
            if url.path != "/api/scan":
                return self._send(404, b"Nicht gefunden", "text/plain")
            # Nur JSON annehmen: Browser schicken das cross-origin nicht ohne CORS-Preflight (CSRF-Schutz)
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._json(415, {"error": "Content-Type application/json erforderlich"})
            try:
                length = min(int(self.headers.get("Content-Length", "0")), 65536)
                data = json.loads(self.rfile.read(length) or b"{}")
                targets = tuple(str(t) for t in data.get("targets") or [])
                malware = bool(data.get("malware"))
            except (ValueError, TypeError, AttributeError):
                return self._json(400, {"error": "ungültiges JSON"})
            app.engine.submit(Job("manual", targets=targets, malware=malware, reason="api"))
            return self._json(202, {"queued": True, "targets": list(targets) or "alle", "malware": malware})

        def _mcp(self):
            if not cfg.mcp_token:
                return self._send(404, b"MCP ist aus (MCP_TOKEN setzen)", "text/plain")
            # Schutz vor DNS-Rebinding: Browser-Anfragen fremder Seiten ablehnen
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc != self.headers.get("Host", ""):
                return self._send(403, b"Fremde Herkunft abgelehnt", "text/plain")
            if not _same(self.headers.get("Authorization", ""), f"Bearer {cfg.mcp_token}"):
                self.send_response(HTTPStatus.UNAUTHORIZED)
                self.send_header("WWW-Authenticate", 'Bearer realm="DockAngel MCP"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._send(415, b"Content-Type application/json erforderlich", "text/plain")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= 1_048_576:
                return self._send(413, b"Anfrage leer oder zu gross", "text/plain")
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

        def _post_settings(self):
            # Formular kam von einer fremden Seite? (Browser schicken Origin bei POST mit)
            origin = self.headers.get("Origin")
            if origin and origin != "null" and urlparse(origin).netloc != self.headers.get("Host", ""):
                return self._send(403, b"Fremde Herkunft abgelehnt", "text/plain")
            try:
                length = min(int(self.headers.get("Content-Length", "0")), 65536)
                form = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
            except (ValueError, UnicodeDecodeError):
                return self._send(400, b"Ungueltiges Formular", "text/plain")
            if not _same((form.get("csrf") or [""])[0], app.csrf):
                return self._send(403, b"Formular abgelaufen - Seite neu laden", "text/plain")
            values, errors = app.save_settings(form)
            if errors:
                notices = [("bad", e(err)) for err in errors]
                return self._send(400, app.settings_page(values, notices))
            notices = [("ok", "Gespeichert.")]
            if (form.get("action") or [""])[0] == "test":
                if not values["channels"]:
                    notices.append(("warn", "Kein Kanal aktiv – es wurde nichts gesendet."))
                for channel, error in app.notifier.test().items():
                    if error:
                        notices.append(("bad", f"{LABELS[channel]}: Fehler – {e(error)}"))
                    else:
                        notices.append(("ok", f"{LABELS[channel]}: Testnachricht gesendet."))
            return self._send(200, app.settings_page(notices=notices))

    return Handler


def serve(cfg: Config, state: State, engine: Engine, notifier: Notifier,
          stop: threading.Event) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("0.0.0.0", cfg.dashboard_port),
                                 make_handler(Dashboard(cfg, state, engine, notifier), cfg))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, name="web", daemon=True)
    thread.start()
    if not cfg.dashboard_password:
        log.warning("Dashboard ohne Passwort (DASHBOARD_PASSWORD) – nur lokal binden oder Passwort setzen")
    log.info("Dashboard auf Port %d", cfg.dashboard_port)
    return server
