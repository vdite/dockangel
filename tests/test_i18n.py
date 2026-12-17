import os
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="dgtest"))

from dockangel import i18n, report, web  # noqa: E402
from dockangel.config import Config, ConfigError  # noqa: E402
from dockangel.models import ContainerReport, MalwareResult  # noqa: E402
from dockangel.notify import Notifier  # noqa: E402
from dockangel.state import State  # noqa: E402
from dockangel.util import fmt_bytes, fmt_int  # noqa: E402


def make_state() -> State:
    return State(os.path.join(tempfile.mkdtemp(prefix="dgi18n"), "t.db"))


def make_cfg(**env) -> Config:
    with mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="dgi18ncfg"), **env}):
        return Config.from_env()


class FakeEngine:
    status = "ready"
    next_daily = None

    def databases(self):
        return {"trivy": None, "clamav": {"updated_at": None}, "kev": None, "osv": {"malicious_packages": True, "python_vulnerabilities": True}}

    def submit(self, job):
        pass


class LanguageSettingTests(unittest.TestCase):
    def tearDown(self):
        i18n.set_language("en")

    def test_parse(self):
        self.assertEqual(i18n.parse(""), "")
        self.assertEqual(i18n.parse("DE"), "de")
        self.assertEqual(i18n.parse("de_DE.UTF-8"), "de")
        self.assertEqual(i18n.parse("en:de"), "en")
        with self.assertRaises(ValueError):
            i18n.parse("fr")

    def test_config(self):
        self.assertEqual(make_cfg().language, "")
        self.assertEqual(make_cfg(LANGUAGE="de").language, "de")
        with self.assertRaisesRegex(ConfigError, "LANGUAGE"):
            make_cfg(LANGUAGE="klingon")

    def test_new_installation_starts_in_english(self):
        state = make_state()
        self.assertEqual(i18n.resolve("", state), "en")
        self.assertEqual(state.meta_get(i18n.DEFAULT_KEY), "en")
        # später initialisiert: die gespeicherte Wahl bleibt
        state.meta_set("initialized", "2026-11-27T10:00:00+00:00")
        self.assertEqual(i18n.resolve("", state), "en")

    def test_existing_installation_stays_german(self):
        state = make_state()
        state.meta_set("initialized", "2026-11-27T10:00:00+00:00")  # lief schon mit 0.1.3
        self.assertEqual(i18n.resolve("", state), "de")
        self.assertEqual(i18n.language(), "de")

    def test_env_wins(self):
        state = make_state()
        state.meta_set("initialized", "2026-11-27T10:00:00+00:00")
        self.assertEqual(i18n.resolve("en", state), "en")


class EnglishOutputTests(unittest.TestCase):
    def setUp(self):
        i18n.set_language("en")

    def test_formatting(self):
        self.assertEqual(fmt_int(1234567), "1,234,567")
        self.assertEqual(fmt_bytes(5 * 1024 * 1024), "5.0 MB")
        i18n.set_language("de")
        self.assertEqual(fmt_int(1234567), "1.234.567")
        self.assertEqual(fmt_bytes(5 * 1024 * 1024), "5,0 MB")
        i18n.set_language("en")

    def test_report(self):
        cfg = make_cfg()
        rep = ContainerReport(name="a", image_ref="x", image_id="1", reason="updated", prev_image_id="0",
                              counts={"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "fixable": 0, "kev": 0},
                              malware=MalwareResult(status="clean", files=1234, bytes=5 * 1024 * 1024,
                                                    db_version="ClamAV 1.4.6/27830/x"))
        msg = report.build("update", [rep], cfg)
        self.assertEqual(msg.title, "🔄 Update checked: a")
        self.assertIn("no findings – 1,234 files, 5.0 MB (signatures 27830)", msg.body)
        self.assertIn("No known vulnerabilities", msg.body)

    def test_pages(self):
        cfg = replace(make_cfg(), dashboard_password="pw")
        state = make_state()
        app = web.Dashboard(cfg, state, FakeEngine(), Notifier(state, env={}))
        overview = app.overview().decode()
        self.assertIn('<html lang="en">', overview)
        self.assertIn('<a href="/settings">Settings</a>', overview)
        self.assertIn("No notifications set up yet", overview)
        self.assertNotIn("Übersicht", overview)
        settings = app.settings_page().decode()
        self.assertIn("What gets reported", settings)
        self.assertIn('action="/settings"', settings)


if __name__ == "__main__":
    unittest.main()
