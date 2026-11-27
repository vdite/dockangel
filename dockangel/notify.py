"""Benachrichtigungen per Pushover und/oder E-Mail (SMTP).

Die Zugangsdaten werden im Dashboard unter „Einstellungen“ eingetragen und in der
Datenbank im Datenverzeichnis gespeichert. Beim allerersten Start werden – falls
gesetzt – PUSHOVER_* / SMTP_* aus der Umgebung als Startwerte übernommen.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from . import __version__
from .i18n import tr
from .report import Message
from .util import now_iso

log = logging.getLogger(__name__)

SETTINGS_KEY = "notify_settings"
STATUS_KEY = "notify_status"
CHANNELS = ("pushover", "smtp")
SECRETS = ("pushover_token", "smtp_password")
SECURITY_MODES = ("starttls", "ssl", "none")
DEFAULTS = {
    "channels": [],
    "pushover_token": "", "pushover_user": "",
    "smtp_host": "", "smtp_port": 587, "smtp_security": "starttls",
    "smtp_user": "", "smtp_password": "", "smtp_from": "", "smtp_to": "",
}
PUSHOVER_URL = "https://api.pushover.net/1/messages.json"
PUSHOVER_MAX = 1024


class NotifyError(RuntimeError):
    pass


def _defaults() -> dict:
    """Frische Kopie (DEFAULTS enthält eine Liste, die nicht geteilt werden darf)."""
    return {**DEFAULTS, "channels": []}


def settings_from_env(env) -> dict | None:
    """Startwerte aus PUSHOVER_* / SMTP_* (gleiche Namen wie beim rank-tracker)."""
    s = _defaults()
    s["pushover_token"] = env.get("PUSHOVER_TOKEN", "").strip()
    s["pushover_user"] = env.get("PUSHOVER_USER", "").strip()
    s["smtp_host"] = env.get("SMTP_HOST", "").strip()
    try:
        s["smtp_port"] = int(env.get("SMTP_PORT", "587").strip() or 587)
    except ValueError:
        s["smtp_port"] = 587
    security = env.get("SMTP_SECURITY", "starttls").strip().lower()
    s["smtp_security"] = security if security in SECURITY_MODES else "starttls"
    for key in ("smtp_user", "smtp_password", "smtp_from", "smtp_to"):
        s[key] = env.get(key.upper(), "").strip()
    if s["pushover_token"] and s["pushover_user"]:
        s["channels"].append("pushover")
    if s["smtp_host"] and s["smtp_to"]:
        s["channels"].append("smtp")
    return s if s["channels"] else None


def to_plain(markdown: str) -> str:
    """Die Meldungen sind leichtes Markdown; Pushover und E-Mail bekommen Klartext."""
    text = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r"\1: \2", markdown)
    return text.replace("**", "").replace("`", "")


def send_pushover(s: dict, msg: Message, url: str) -> None:
    if not (s["pushover_token"] and s["pushover_user"]):
        raise NotifyError(tr("API-Token oder User-Key fehlt", "API token or user key missing"))
    text = to_plain(msg.body) or msg.title
    if len(text) > PUSHOVER_MAX:
        text = text[:PUSHOVER_MAX - 40].rsplit("\n", 1)[0] + "\n… " + tr("(gekürzt, Details im Dashboard)",
                                                                    "(truncated, details in the dashboard)")
    data = {
        "token": s["pushover_token"], "user": s["pushover_user"],
        "title": msg.title[:250], "message": text,
        # Malware-Funde mit hoher Priorität (umgeht Ruhezeiten in der Pushover-App)
        "priority": "1" if msg.level == "failure" else "0",
    }
    if url:
        data["url"], data["url_title"] = url, tr("Dashboard öffnen", "Open dashboard")
    req = urllib.request.Request(PUSHOVER_URL, data=urllib.parse.urlencode(data).encode(),
                                 headers={"User-Agent": f"dockangel/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - feste https-URL
            answer = json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            errors = json.loads(exc.read() or b"{}").get("errors") or []
        except ValueError:
            errors = []
        raise NotifyError(f"HTTP {exc.code}: {'; '.join(errors) or exc.reason}") from None
    except (urllib.error.URLError, OSError) as exc:
        raise NotifyError(tr("nicht erreichbar", "not reachable") + f": {exc}") from None
    if answer.get("status") != 1:
        raise NotifyError("; ".join(answer.get("errors") or [tr("unbekannte Antwort", "unknown response")]))


def send_smtp(s: dict, msg: Message, url: str) -> None:
    recipients = [a.strip() for a in s["smtp_to"].replace(";", ",").split(",") if a.strip()]
    sender = s["smtp_from"] or s["smtp_user"]
    if not s["smtp_host"] or not recipients:
        raise NotifyError(tr("SMTP-Server oder Empfänger fehlt", "SMTP server or recipient missing"))
    if not sender:
        raise NotifyError(tr("Absender fehlt (Absender oder Benutzer eintragen)",
                             "Sender missing (enter a sender or user)"))
    mail = EmailMessage()
    mail["Subject"] = msg.title
    mail["From"] = sender
    mail["To"] = ", ".join(recipients)
    mail["Date"] = formatdate(localtime=True)
    mail["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[-1] if "@" in sender else None)
    text = to_plain(msg.body)
    if url and url not in text:
        text += f"\n\nDashboard: {url}"
    mail.set_content(text + f"\n\n-- \nDockAngel {__version__}\n")
    port = int(s["smtp_port"] or 587)
    context = ssl.create_default_context()
    try:
        if s["smtp_security"] == "ssl":
            server = smtplib.SMTP_SSL(s["smtp_host"], port, timeout=30, context=context)
        else:
            server = smtplib.SMTP(s["smtp_host"], port, timeout=30)
        with server:
            server.ehlo()
            if s["smtp_security"] == "starttls":
                server.starttls(context=context)
                server.ehlo()
            if s["smtp_user"]:
                server.login(s["smtp_user"], s["smtp_password"])
            server.send_message(mail)
    except (smtplib.SMTPException, OSError) as exc:
        raise NotifyError(str(exc) or exc.__class__.__name__) from None


SENDERS = {"pushover": send_pushover, "smtp": send_smtp}
def label(channel: str) -> str:
    return {"pushover": "Pushover", "smtp": tr("E-Mail", "Email")}.get(channel, channel)


class Notifier:
    def __init__(self, state, dashboard_url: str = "", env=None, dedupe_hours: int = 24):
        self.state = state
        self.dashboard_url = dashboard_url
        self._dedupe_seconds = dedupe_hours * 3600
        self._sent: dict[str, float] = {}
        self._lock = threading.Lock()
        self.seeded_from_env = False
        if state.meta_get(SETTINGS_KEY) is None:
            seed = settings_from_env(os.environ if env is None else env)
            if seed:
                self.save(seed)
                self.seeded_from_env = True
                log.info("Notification settings taken from the environment: %s", ", ".join(seed["channels"]))
        if not self.channels:
            log.warning("No notifications configured – set them up in the dashboard under Settings")

    # ------------------------------------------------------------ Einstellungen
    def settings(self) -> dict:
        try:
            saved = json.loads(self.state.meta_get(SETTINGS_KEY) or "{}")
        except ValueError:
            saved = {}
        return {**_defaults(), **{k: v for k, v in saved.items() if k in DEFAULTS}}

    def save(self, settings: dict) -> None:
        clean = {**_defaults(), **{k: v for k, v in settings.items() if k in DEFAULTS}}
        clean["channels"] = [c for c in clean["channels"] if c in CHANNELS]
        self.state.meta_set(SETTINGS_KEY, json.dumps(clean, ensure_ascii=False))

    @property
    def channels(self) -> list[str]:
        return self.settings()["channels"]

    def status(self) -> dict:
        try:
            return json.loads(self.state.meta_get(STATUS_KEY) or "{}")
        except ValueError:
            return {}

    def _record(self, channel: str, error: str) -> None:
        status = self.status()
        status[channel] = {"ts": now_iso(), "ok": not error, "error": error}
        self.state.meta_set(STATUS_KEY, json.dumps(status, ensure_ascii=False))

    # ------------------------------------------------------------------ Senden
    def _is_duplicate(self, msg: Message) -> bool:
        key = hashlib.sha256(f"{msg.title}\n{msg.body}".encode()).hexdigest()
        now = time.time()
        with self._lock:
            self._sent = {k: t for k, t in self._sent.items() if now - t < self._dedupe_seconds}
            if key in self._sent:
                return True
            self._sent[key] = now
        return False

    def deliver(self, msg: Message, channels: list[str] | None = None) -> dict[str, str]:
        """Schickt an die angegebenen (Standard: alle aktiven) Kanäle. Ergebnis: Kanal -> Fehlertext ("" = ok)."""
        settings = self.settings()
        results = {}
        for channel in channels if channels is not None else settings["channels"]:
            try:
                SENDERS[channel](settings, msg, self.dashboard_url)
                results[channel] = ""
            except NotifyError as exc:
                results[channel] = str(exc)
                log.error("%s notification failed: %s", channel, exc)
            self._record(channel, results[channel])
        return results

    def send(self, msg: Message | None, dedupe: bool = True) -> bool:
        if msg is None:
            return False
        if dedupe and self._is_duplicate(msg):
            log.info("Identical message was sent recently, skipped: %s", msg.title)
            return False
        log.log(logging.WARNING if msg.level in ("warning", "failure") else logging.INFO,
                "Message: %s\n%s", msg.title, msg.body)
        if not self.channels:
            return False
        results = self.deliver(msg)
        return bool(results) and not any(results.values())

    def test(self) -> dict[str, str]:
        msg = Message("✅ DockAngel " + tr("Testmeldung", "test message"),
                      tr("Wenn du das liest, kommen die Benachrichtigungen an.",
                         "If you can read this, notifications are working."), "success")
        return self.deliver(msg)
