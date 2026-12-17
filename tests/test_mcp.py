import http.client
import json
import os
import tempfile
import threading
import unittest
from dataclasses import replace
from http.server import ThreadingHTTPServer
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="dgtest"))

from dockangel import notify, web  # noqa: E402
from dockangel.config import Config, ConfigError  # noqa: E402
from dockangel.models import ContainerInfo, Finding, MalwareHit, MalwareResult  # noqa: E402
from dockangel.state import State  # noqa: E402
from dockangel import i18n  # noqa: E402


def setUpModule():
    # Diese Tests prüfen die deutschen Texte; Englisch wird in test_i18n getestet
    i18n.set_language("de")


TOKEN = "t" * 32
IMG = "sha256:" + "a" * 64


class FakeEngine:
    status = "bereit"
    next_daily = None

    def databases(self):
        return {"trivy": None, "clamav": {"updated_at": None}, "kev": None, "osv": {"malicious_packages": True, "python_vulnerabilities": True}}

    def __init__(self):
        self.jobs = []

    def submit(self, job):
        self.jobs.append(job)


def seeded_state() -> State:
    state = State(os.path.join(tempfile.mkdtemp(prefix="dgmcp"), "t.db"))
    containers = [
        ContainerInfo("id1", "doory-api", "ghcr.io/x/doory-backend:0.3.1", IMG, "running",
                      {"com.docker.compose.project": "custom__abc"}),
        ContainerInfo("id2", "doory-web", "ghcr.io/x/doory-frontend:0.3.1", IMG, "running",
                      {"com.docker.compose.project": "custom__abc"}),
    ]
    state.sync_containers(containers)
    t = "aaaaaaaaaaaa (debian 13.8)"
    state.save_image_scan(IMG, "x", "debian 13.8", False, [
        Finding("CVE-2026-6653", "libxml2", "2.9.14", "", "CRITICAL", "libxml2 UAF", "https://x", t, "affected"),
        Finding("CVE-2026-1", "openssl", "3.5.9", "3.5.10", "HIGH", "ossl", "", t, "fixed", kev=True),
        Finding("CVE-2026-2", "zlib", "1.3", "", "LOW", "zlib", "", t, "will_not_fix"),
        Finding("MAL-2026-9", "evil-pkg", "1.0.0", "", "CRITICAL", "Schadpaket", "", "app/node_modules/evil-pkg",
                kind="malicious-pkg"),
    ])
    state.add_malware_scan(containers[0], "initial", "2026-11-27T09:00:00+00:00",
                           MalwareResult(status="infected", files=10, hits=[MalwareHit("/tmp/x", "Eicar")]))
    return state


class MCPTests(unittest.TestCase):
    def setUp(self):
        with mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="dgmcpcfg")}):
            cfg = Config.from_env()
        self.cfg = replace(cfg, mcp_token=TOKEN, dashboard_password="pw")
        self.state = seeded_state()
        self.notifier = notify.Notifier(self.state, env={})
        self.notifier.save({**notify.DEFAULTS, "channels": ["smtp"], "smtp_host": "h", "smtp_to": "a@b.c",
                            "smtp_user": "u", "smtp_password": "SUPERGEHEIM"})
        self.engine = FakeEngine()
        self.start(self.cfg)

    def start(self, cfg):
        app = web.Dashboard(cfg, self.state, self.engine, self.notifier)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(app, cfg))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()

    def raw(self, method="POST", body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        h = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json",
             "Accept": "application/json, text/event-stream"}
        h.update(headers or {})
        conn.request(method, "/mcp", body=json.dumps(body) if body is not None else None, headers=h)
        resp = conn.getresponse()
        result = resp.status, resp.read().decode()
        conn.close()
        return result

    def rpc(self, method, params=None, mid=1):
        status, text = self.raw(body={"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})
        self.assertEqual(status, 200, text)
        return json.loads(text)

    def call(self, tool, **arguments):
        result = self.rpc("tools/call", {"name": tool, "arguments": arguments})["result"]
        text = result["content"][0]["text"]
        return result["isError"], (json.loads(text) if not result["isError"] else text)

    # ----------------------------------------------------------- Transport/Auth
    def test_auth_and_transport(self):
        self.assertEqual(self.raw(headers={"Authorization": "Bearer falsch"}, body={})[0], 401)
        self.assertEqual(self.raw(headers={"Authorization": "Basic YWRtaW46cHc="}, body={})[0], 401)
        self.assertEqual(self.raw(headers={"Authorization": "Bearer ä"}, body={})[0], 401)
        self.assertEqual(self.raw(headers={"Content-Type": "text/plain"}, body={})[0], 415)
        self.assertEqual(self.raw(headers={"Origin": "http://evil.example"}, body={})[0], 403)
        self.assertEqual(self.raw("GET")[0], 405)
        status, _ = self.raw(body={"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(status, 202)

    def test_disabled_without_token(self):
        self.server.shutdown()
        self.start(replace(self.cfg, mcp_token=""))
        self.assertEqual(self.raw(body={})[0], 404)

    def test_short_token_rejected(self):
        with mock.patch.dict(os.environ, {"MCP_TOKEN": "zu-kurz"}):
            with self.assertRaises(ConfigError):
                Config.from_env()

    # ---------------------------------------------------------------- Protokoll
    def test_initialize_and_list(self):
        init = self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                       "clientInfo": {"name": "test", "version": "1"}})["result"]
        self.assertEqual(init["protocolVersion"], "2025-06-18")
        self.assertEqual(init["serverInfo"]["name"], "dockangel")
        self.assertIn("tools", init["capabilities"])
        newer = self.rpc("initialize", {"protocolVersion": "2099-01-01"})["result"]
        self.assertEqual(newer["protocolVersion"], "2025-11-25")
        tools = {t["name"] for t in self.rpc("tools/list")["result"]["tools"]}
        self.assertEqual(tools, {"get_overview", "get_container", "list_findings", "find_vulnerability",
                                 "get_activity", "scan_update", "trigger_scan"})
        self.assertEqual(self.rpc("ping")["result"], {})
        self.assertEqual(self.rpc("nope")["error"]["code"], -32601)

    def test_batch(self):
        status, text = self.raw(body=[{"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                      {"jsonrpc": "2.0", "method": "notifications/initialized"}])
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(text)), 1)

    # ---------------------------------------------------------------- Werkzeuge
    def test_overview(self):
        err, data = self.call("get_overview")
        self.assertFalse(err)
        self.assertEqual(data["totals"]["containers"], 2)
        self.assertEqual(data["totals"]["malware_infected"], 1)
        self.assertEqual(data["containers"][0]["group"], "doory")
        self.assertEqual(data["notifications"], ["smtp"])

    def test_container_and_findings(self):
        err, data = self.call("get_container", name="doory-api")
        self.assertFalse(err)
        self.assertEqual(data["malware"]["hits"][0]["signature"], "Eicar")
        self.assertEqual(data["important_findings"][0]["id"], "MAL-2026-9")  # Schadpakete zuerst
        err, data = self.call("list_findings", container="doory-api", min_severity="critical")
        self.assertEqual([f["id"] for f in data["findings"]], ["MAL-2026-9", "CVE-2026-6653"])
        self.assertEqual(data["findings"][1]["fix_status"], "affected")
        self.assertNotIn("location", data["findings"][1])          # OS-Paket
        self.assertEqual(data["findings"][0]["location"], "app/node_modules/evil-pkg")
        err, data = self.call("list_findings", container="doory-api", min_severity="LOW", only_kev=True)
        self.assertEqual([f["id"] for f in data["findings"]], ["CVE-2026-1"])
        err, data = self.call("list_findings", container="doory-api", min_severity="LOW", limit=1)
        self.assertEqual((data["total_matching"], data["returned"]), (4, 1))

    def test_errors_are_tool_errors(self):
        err, text = self.call("get_container", name="gibtsnicht")
        self.assertTrue(err)
        self.assertIn("doory-api", text)
        err, text = self.call("list_findings", container="doory-api", limit=9999)
        self.assertTrue(err)
        self.assertEqual(self.rpc("tools/call", {"name": "rm_rf"})["error"]["code"], -32602)

    def test_find_vulnerability(self):
        err, data = self.call("find_vulnerability", query="cve-2026-6653")
        self.assertEqual(data["affected_containers"], ["doory-api", "doory-web"])
        err, data = self.call("find_vulnerability", query="openss")
        self.assertTrue(all(r["kev"] for r in data["results"]))

    def test_search_page(self):
        app = web.Dashboard(self.cfg, self.state, self.engine, self.notifier)
        page = app.search("cve-2026-6653").decode()
        self.assertIn("2 Treffer in 2 Container(n)", page)
        self.assertIn('href="/c/doory-api"', page)
        self.assertIn('value="cve-2026-6653"', page)  # Suchfeld behält die Eingabe
        self.assertIn("Nichts gefunden", app.search("gibtsnicht_%").decode())
        self.assertIn("Paketnamen", app.search("  ").decode())
        self.assertNotIn("<script>", app.search("<script>").decode())
        self.assertIn('action="/search"', app.overview().decode())

    def test_trigger_scan_and_activity(self):
        err, data = self.call("trigger_scan", containers=["doory-web"], malware=True)
        self.assertFalse(err)
        job = self.engine.jobs[-1]
        self.assertEqual((job.kind, job.targets, job.malware), ("manual", ("doory-web",), True))
        err, _ = self.call("trigger_scan", containers=["unbekannt"])
        self.assertTrue(err)
        err, data = self.call("get_activity", limit=5)
        self.assertIn("Scan per MCP angestoßen", data["activity"][0]["message"])

    def test_no_secrets_leak(self):
        for name, args in (("get_overview", {}), ("get_container", {"name": "doory-api"}),
                           ("get_activity", {})):
            status, text = self.raw(body={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                          "params": {"name": name, "arguments": args}})
            self.assertNotIn("SUPERGEHEIM", text)


if __name__ == "__main__":
    unittest.main()
