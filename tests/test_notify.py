import base64
import http.client
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from dataclasses import replace
from http.server import ThreadingHTTPServer
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="dgtest"))

from dockangel import notify, web  # noqa: E402
from dockangel.config import Config  # noqa: E402
from dockangel.report import Message  # noqa: E402
from dockangel.state import State  # noqa: E402
from dockangel import i18n  # noqa: E402


def setUpModule():
    # Diese Tests prüfen die deutschen Texte; Englisch wird in test_i18n getestet
    i18n.set_language("de")


def make_state() -> State:
    return State(os.path.join(tempfile.mkdtemp(prefix="dgnotify"), "t.db"))


PUSHOVER = {**notify.DEFAULTS, "channels": ["pushover"], "pushover_token": "tok", "pushover_user": "usr"}
SMTP = {**notify.DEFAULTS, "channels": ["smtp"], "smtp_host": "mail.example.com", "smtp_port": 587,
        "smtp_security": "starttls", "smtp_user": "me@example.com", "smtp_password": "geheim",
        "smtp_to": "a@example.com; b@example.com"}


class SettingsTests(unittest.TestCase):
    def test_env_seed_only_first_start(self):
        state = make_state()
        env = {"PUSHOVER_TOKEN": "t", "PUSHOVER_USER": "u", "SMTP_HOST": "h", "SMTP_TO": "x@y.z", "SMTP_PORT": "abc"}
        n = notify.Notifier(state, env=env)
        self.assertTrue(n.seeded_from_env)
        self.assertEqual(n.channels, ["pushover", "smtp"])
        self.assertEqual(n.settings()["smtp_port"], 587)
        n.save({**n.settings(), "channels": []})
        n2 = notify.Notifier(state, env=env)  # Neustart: Dashboard-Werte haben Vorrang
        self.assertFalse(n2.seeded_from_env)
        self.assertEqual(n2.channels, [])

    def test_no_seed_without_env(self):
        self.assertIsNone(notify.settings_from_env({}))
        self.assertEqual(notify.Notifier(make_state(), env={}).channels, [])

    def test_to_plain(self):
        text = notify.to_plain("**web** · `nginx:1`\n[Details](http://nas:8091/c/web)")
        self.assertEqual(text, "web · nginx:1\nDetails: http://nas:8091/c/web")


class SenderTests(unittest.TestCase):
    def test_pushover_payload(self):
        captured = {}

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout):
            captured.update(urllib.parse.parse_qs(req.data.decode()))
            return Resp(b'{"status":1}')

        msg = Message("🚨 Malware gefunden: x", "zeile\n" * 400, "failure")
        with mock.patch.object(notify.urllib.request, "urlopen", fake_urlopen):
            notify.send_pushover(PUSHOVER, msg, "http://nas:8091")
        self.assertEqual(captured["priority"], ["1"])
        self.assertLessEqual(len(captured["message"][0]), notify.PUSHOVER_MAX)
        self.assertIn("gekürzt", captured["message"][0])
        self.assertEqual(captured["url"], ["http://nas:8091"])

    def test_pushover_error_message(self):
        err = notify.urllib.error.HTTPError(notify.PUSHOVER_URL, 400, "Bad Request", {},
                                            io.BytesIO(b'{"status":0,"errors":["user identifier is invalid"]}'))
        with mock.patch.object(notify.urllib.request, "urlopen", side_effect=err):
            with self.assertRaisesRegex(notify.NotifyError, "user identifier is invalid"):
                notify.send_pushover(PUSHOVER, Message("t", "b", "info"), "")

    def test_smtp_starttls_login_send(self):
        with mock.patch.object(notify.smtplib, "SMTP") as smtp:
            server = smtp.return_value.__enter__.return_value = smtp.return_value
            notify.send_smtp(SMTP, Message("Titel", "**fett** [Details](http://x)", "info"), "http://x")
        smtp.assert_called_once_with("mail.example.com", 587, timeout=30)
        server.starttls.assert_called_once()
        server.login.assert_called_once_with("me@example.com", "geheim")
        mail = server.send_message.call_args[0][0]
        self.assertEqual(mail["To"], "a@example.com, b@example.com")
        self.assertEqual(mail["From"], "me@example.com")
        self.assertIn("fett", mail.get_content())
        self.assertNotIn("**", mail.get_content())

    def test_smtp_missing_sender(self):
        with self.assertRaisesRegex(notify.NotifyError, "Absender"):
            notify.send_smtp({**SMTP, "smtp_user": "", "smtp_from": ""}, Message("t", "b", "info"), "")

    def test_notifier_records_status(self):
        n = notify.Notifier(make_state(), env={})
        n.save(PUSHOVER)
        with mock.patch.dict(notify.SENDERS, {"pushover": mock.Mock(side_effect=notify.NotifyError("kaputt"))}):
            self.assertFalse(n.send(Message("t", "b", "info")))
        self.assertEqual(n.status()["pushover"]["error"], "kaputt")
        # identische Meldung innerhalb von 24 h wird nicht erneut verschickt
        with mock.patch.dict(notify.SENDERS, {"pushover": mock.Mock()}) as senders:
            self.assertFalse(n.send(Message("t", "b", "info")))
            senders["pushover"].assert_not_called()


class FakeEngine:
    status = "bereit"
    next_daily = None

    def databases(self):
        return {"trivy": None, "clamav": {"updated_at": None}, "kev": None, "osv": {"malicious_packages": True, "python_vulnerabilities": True}}

    def submit(self, job):
        pass


class SettingsPageTests(unittest.TestCase):
    def setUp(self):
        with mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="dgweb")}):
            cfg = Config.from_env()
        self.cfg = replace(cfg, dashboard_password="pw", dashboard_user="admin")
        self.state = make_state()
        self.notifier = notify.Notifier(self.state, env={})
        self.notifier.save({**SMTP, "channels": []})
        self.app = web.Dashboard(self.cfg, self.state, FakeEngine(), self.notifier)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.app, self.cfg))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.auth = "Basic " + base64.b64encode(b"admin:pw").decode()

    def tearDown(self):
        self.server.shutdown()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        h = {"Authorization": self.auth, **(headers or {})}
        if body is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        result = resp.status, resp.read().decode()
        conn.close()
        return result

    def form(self, **fields):
        base = {"csrf": self.app.csrf, "smtp_host": "mail.example.com", "smtp_port": "587",
                "smtp_security": "ssl", "smtp_user": "me@example.com", "smtp_to": "a@example.com"}
        base.update(fields)
        return urllib.parse.urlencode(base, doseq=True)

    def test_requires_auth(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        conn.request("GET", "/einstellungen")
        self.assertEqual(conn.getresponse().status, 401)
        conn.close()

    def test_secret_not_rendered(self):
        status, page = self.request("GET", "/einstellungen")
        self.assertEqual(status, 200)
        self.assertNotIn("geheim", page)
        self.assertIn("gespeichert – leer lassen zum Behalten", page)

    def test_csrf_and_origin(self):
        status, _ = self.request("POST", "/einstellungen", self.form(csrf="falsch"))
        self.assertEqual(status, 403)
        status, _ = self.request("POST", "/einstellungen", self.form(), {"Origin": "http://evil.example"})
        self.assertEqual(status, 403)

    def test_save_keeps_secret_and_validates(self):
        status, page = self.request("POST", "/einstellungen", self.form(channels="smtp", action="save"))
        self.assertEqual(status, 200, page)
        s = self.notifier.settings()
        self.assertEqual((s["channels"], s["smtp_password"], s["smtp_security"]), (["smtp"], "geheim", "ssl"))
        status, page = self.request("POST", "/einstellungen", self.form(channels="pushover"))
        self.assertEqual(status, 400)
        self.assertIn("API-Token und User-Key", page)
        self.assertEqual(self.notifier.settings()["channels"], ["smtp"])  # nichts gespeichert

    def test_test_button_reports_result(self):
        with mock.patch.dict(notify.SENDERS, {"smtp": mock.Mock(side_effect=notify.NotifyError("535 auth failed"))}):
            status, page = self.request("POST", "/einstellungen", self.form(channels="smtp", action="test"))
        self.assertEqual(status, 200)
        self.assertIn("E-Mail: Fehler – 535 auth failed", page)

    def test_overview_hint_without_channels(self):
        status, page = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Noch keine Benachrichtigung eingerichtet", page)


if __name__ == "__main__":
    unittest.main()
