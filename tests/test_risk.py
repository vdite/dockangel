"""Risiko akzeptiert (pro Container) und KEV-Zählung nach Lücken statt Paketen."""

import base64
import http.client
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

from dockangel import i18n, notify, web  # noqa: E402
from dockangel.config import Config  # noqa: E402
from dockangel.engine import Engine  # noqa: E402
from dockangel.models import ContainerInfo, Finding  # noqa: E402
from dockangel.state import State  # noqa: E402

TOKEN = "t" * 32
OLD = "sha256:" + "o" * 64
NEW = "sha256:" + "n" * 64
T = "abc (debian 12.12)"


def setUpModule():
    i18n.set_language("en")


class FakeEngine:
    status = "ready"
    next_daily = None

    def databases(self):
        return {"trivy": None, "clamav": {"updated_at": None}, "kev": None, "osv": {"malicious_packages": True, "python_vulnerabilities": True}}

    def submit(self, job):
        pass


def make_cfg() -> Config:
    with mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="dgriskcfg")}):
        return Config.from_env()


def seeded_state() -> State:
    state = State(os.path.join(tempfile.mkdtemp(prefix="dgrisk"), "t.db"))
    state.sync_containers([
        ContainerInfo("id1", "uptimekuma", "louislam/uptime-kuma:2.0.2", OLD, "running"),
        ContainerInfo("id2", "web", "nginx:1", NEW, "running"),
    ])
    state.save_image_scan(OLD, "x", "debian 12.12", False, [
        # eine Lücke in zwei Paketen = eine aktiv ausgenutzte Lücke
        Finding("CVE-2026-11645", "chromium", "144", "149", "HIGH", "V8", "", T, "fixed", kev=True),
        Finding("CVE-2026-11645", "chromium-common", "144", "149", "HIGH", "V8", "", T, "fixed", kev=True),
        Finding("CVE-2026-123158", "openssh-client", "10.0", "", "LOW", "ssh", "", T, "affected", kev=True),
        Finding("CVE-2026-7", "libfoo", "1", "2", "CRITICAL", "foo", "", T, "fixed"),
    ])
    state.save_image_scan(NEW, "y", "alpine 3.24", False, [
        Finding("CVE-2026-8", "libbar", "1", "2", "CRITICAL", "bar", "", T, "fixed"),
    ])
    return state


class KevCountTests(unittest.TestCase):
    def test_kev_counts_vulnerabilities_not_packages(self):
        counts = seeded_state().counts(OLD)
        self.assertEqual(counts["kev"], 2)  # CVE-2026-11645 (2 Pakete) + CVE-2026-123158
        self.assertEqual(counts["HIGH"], 2)  # Schweregrade zählen weiter pro Paket


class RiskStateTests(unittest.TestCase):
    def test_accept_and_revoke(self):
        state = seeded_state()
        self.assertIsNone(state.risk_accepted("uptimekuma"))
        state.set_risk_accepted("uptimekuma", True, "x" * 500)
        self.assertEqual(len(state.risk_accepted("uptimekuma")["note"]), 200)
        self.assertEqual(list(state.risk_accepted_map()), ["uptimekuma"])
        state.set_risk_accepted("uptimekuma", False)
        self.assertIsNone(state.risk_accepted("uptimekuma"))

    def test_only_kev_and_malware_are_relevant_when_accepted(self):
        state = seeded_state()
        cfg = make_cfg()
        eng = Engine(cfg, state, None, None, None, None, None, None)
        findings = state.findings(OLD)
        # normal: CRITICAL, HIGH-KEV und LOW-KEV sind relevant
        self.assertEqual(len(state.update_baseline("uptimekuma", findings, eng.relevance("uptimekuma")).new_relevant), 4)
        state.set_risk_accepted("uptimekuma", True)
        accepted = eng.relevance("uptimekuma")
        self.assertFalse(accepted(Finding("CVE-2026-7", "libfoo", severity="CRITICAL", fixed="2")))
        self.assertTrue(accepted(Finding("CVE-1", "x", severity="LOW", kev=True)))
        self.assertTrue(accepted(Finding("MAL-1", "evil", severity="CRITICAL", kind="malicious-pkg")))
        # NOTIFY_KEV=false gilt auch hier
        eng.cfg = replace(cfg, notify_kev=False)
        self.assertFalse(eng.relevance("uptimekuma")(Finding("CVE-1", "x", severity="LOW", kev=True)))


class RiskWebTests(unittest.TestCase):
    def setUp(self):
        self.cfg = replace(make_cfg(), dashboard_password="pw", mcp_token=TOKEN)
        self.state = seeded_state()
        self.app = web.Dashboard(self.cfg, self.state, FakeEngine(), notify.Notifier(self.state, env={}))
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.app, self.cfg))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.auth = "Basic " + base64.b64encode(b"admin:pw").decode()

    def tearDown(self):
        self.server.shutdown()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        h = {"Authorization": self.auth, **(headers or {})}
        if body is not None and "Content-Type" not in h:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        result = resp.status, resp.getheader("Location"), resp.read().decode()
        conn.close()
        return result

    def mcp(self, tool, args):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": tool, "arguments": args}})
        status, _, text = self.request("POST", "/mcp", body, {"Authorization": f"Bearer {TOKEN}",
                                                              "Content-Type": "application/json"})
        self.assertEqual(status, 200)
        return json.loads(json.loads(text)["result"]["content"][0]["text"])

    def accept(self, **extra):
        body = urllib.parse.urlencode({"csrf": self.app.csrf, "action": "accept", "note": "update breaks it",
                                       **extra})
        return self.request("POST", "/c/uptimekuma/risk", body)

    def test_accept_via_form(self):
        status, location, _ = self.accept()
        self.assertEqual((status, location), (303, "/c/uptimekuma"))
        self.assertEqual(self.state.risk_accepted("uptimekuma")["note"], "update breaks it")
        _, _, page = self.request("GET", "/c/uptimekuma")
        self.assertIn("Risk accepted since", page)
        self.assertIn("Notify normally again", page)
        # Übersicht: Summen ohne den Container, Hinweis + Markierung
        _, _, overview = self.request("GET", "/")
        self.assertIn('<div class="n crit">1</div>', overview)  # nur noch CVE-2026-8 aus "web"
        self.assertIn("Excluding 1 container(s) with accepted risk", overview)
        self.assertIn("<tr class=acc>", overview)
        # zurücknehmen
        body = urllib.parse.urlencode({"csrf": self.app.csrf, "action": "revoke"})
        self.assertEqual(self.request("POST", "/c/uptimekuma/risk", body)[0], 303)
        self.assertIsNone(self.state.risk_accepted("uptimekuma"))

    def test_form_protection(self):
        self.assertEqual(self.accept(csrf="falsch")[0], 403)
        body = urllib.parse.urlencode({"csrf": self.app.csrf, "action": "accept"})
        self.assertEqual(self.request("POST", "/c/uptimekuma/risk", body, {"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.request("POST", "/c/gibtsnicht/risk", body)[0], 404)
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        conn.request("POST", "/c/uptimekuma/risk", body=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(conn.getresponse().status, 401)
        conn.close()
        self.assertIsNone(self.state.risk_accepted("uptimekuma"))

    def test_mcp(self):
        self.accept()
        data = self.mcp("get_overview", {})
        self.assertEqual(data["totals"]["risk_accepted_containers"], 1)
        self.assertEqual((data["totals"]["CRITICAL"], data["totals"]["kev"]), (1, 0))
        kuma = next(c for c in data["containers"] if c["name"] == "uptimekuma")
        self.assertEqual(kuma["risk_accepted"]["note"], "update breaks it")
        self.assertEqual(kuma["counts"]["kev"], 2)

    def test_mcp_only_kev_includes_low_severity(self):
        data = self.mcp("list_findings", {"container": "uptimekuma", "only_kev": True})
        self.assertEqual(sorted({f["id"] for f in data["findings"]}), ["CVE-2026-11645", "CVE-2026-123158"])
        data = self.mcp("list_findings", {"container": "uptimekuma", "only_kev": True, "min_severity": "HIGH"})
        self.assertEqual({f["id"] for f in data["findings"]}, {"CVE-2026-11645"})

    def test_legacy_settings_path(self):
        self.assertEqual(self.request("GET", "/einstellungen")[0], 200)
        self.assertEqual(self.request("GET", "/settings")[0], 200)


if __name__ == "__main__":
    unittest.main()
