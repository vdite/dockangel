"""Update-Prüfung: Registry-Client, Kandidaten, Vorab-Prüfung und Übernahme beim echten Update."""

import base64
import contextlib
import gzip
import hashlib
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

from dockangel import i18n, notify, report, web  # noqa: E402
from dockangel.clamav import ClamAV  # noqa: E402
from dockangel.config import Config  # noqa: E402
from dockangel.engine import Engine, Job  # noqa: E402
from dockangel.models import ContainerInfo, Finding  # noqa: E402
from dockangel.registry import INDEX_TYPES, MANIFEST_TYPES, Registry, RegistryError, parse_ref  # noqa: E402
from dockangel.state import State  # noqa: E402
from dockangel.trivy import TrivyReport  # noqa: E402
from dockangel.updates import (Candidate, UpdateChecker, candidate_key, compare, github_repo,  # noqa: E402
                               layer_chunks, merge_malware, version_tuple)
from test_core import FakeClamd, make_tar  # noqa: E402

OLD = "sha256:" + "a" * 64


def setUpModule():
    i18n.set_language("en")


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class FakeResp(io.BytesIO):
    def __init__(self, data: bytes, headers: dict):
        super().__init__(data)
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeRegistry(Registry):
    """Registry im Speicher: Tags -> Index -> Manifest -> Config/Layer."""

    def __init__(self):
        super().__init__()
        self.tags: dict[tuple[str, str], str] = {}
        self.manifests: dict[str, tuple[str, bytes]] = {}
        self.blobs: dict[str, bytes] = {}
        self.calls: list[tuple[str, str]] = []

    def add_image(self, repo: str, tag: str, layers: list[bytes], labels: dict | None = None) -> str:
        config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Labels": labels or {}},
                             "rootfs": {"type": "layers", "diff_ids": []}}).encode()
        self.blobs[sha(config)] = config
        layer_desc = []
        for data in layers:
            blob = gzip.compress(data)
            self.blobs[sha(blob)] = blob
            layer_desc.append({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha(blob),
                               "size": len(blob)})
        manifest = json.dumps({"schemaVersion": 2, "mediaType": MANIFEST_TYPES[0],
                               "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                                          "digest": sha(config), "size": len(config)},
                               "layers": layer_desc}).encode()
        self.manifests[sha(manifest)] = (MANIFEST_TYPES[0], manifest)
        index = json.dumps({"schemaVersion": 2, "mediaType": INDEX_TYPES[0], "manifests": [
            {"mediaType": MANIFEST_TYPES[0], "digest": sha(manifest), "size": len(manifest),
             "platform": {"os": "linux", "architecture": "amd64"}},
            {"mediaType": MANIFEST_TYPES[0], "digest": "sha256:" + "f" * 64, "size": 1,
             "platform": {"os": "unknown", "architecture": "unknown"}},
        ]}).encode()
        self.manifests[sha(index)] = (INDEX_TYPES[0], index)
        self.tags[(repo, tag)] = sha(index)
        return sha(index)

    def _open(self, method, ref, path, accept=None):
        self.calls.append((method, f"{ref.repository}/{path}"))
        kind, _, reference = path.partition("/")
        if kind == "manifests":
            digest = reference if reference.startswith("sha256:") else self.tags.get((ref.repository, reference))
            if digest not in self.manifests:
                raise RegistryError("HTTP 404 Not Found")
            media_type, raw = self.manifests[digest]
            return FakeResp(b"" if method == "HEAD" else raw, {"Docker-Content-Digest": digest, "Content-Type": media_type})
        if reference not in self.blobs:
            raise RegistryError("HTTP 404 Not Found")
        return FakeResp(self.blobs[reference], {})


class FakeDocker:
    def __init__(self, images: dict):
        self.images = images

    def inspect_image(self, image_id):
        return self.images[image_id]

    def arch(self):
        return "amd64"


class FakeGitHub:
    def __init__(self, releases: dict):
        self.data = releases

    def releases(self, repo):
        return [{"tag": t, "url": f"https://github.com/{repo}/releases/tag/{t}"} for t in self.data.get(repo, [])]


class FakeClam(ClamAV):
    @contextlib.contextmanager
    def session(self):
        yield self


class FakeTrivy:
    def __init__(self, findings):
        self.findings = findings
        self.dirs = []

    def scan_layout(self, directory):
        self.dirs.append(directory)
        assert os.path.exists(os.path.join(directory, "index.json"))
        return TrivyReport(os="alpine 3.24", findings=[replace(f) for f in self.findings])


class FakeKEV:
    def refresh(self):
        pass

    def contains(self, cve):
        return cve == "CVE-2026-9"


class FakeOSV:
    error = None

    def check(self, packages, known=(), include_unfixed=True):
        if self.error:
            raise self.error
        return []


def make_cfg(**overrides) -> Config:
    with mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="dgupd")}):
        cfg = Config.from_env()
    os.makedirs(cfg.tmp_dir, exist_ok=True)
    return replace(cfg, **overrides)


class HelperTests(unittest.TestCase):
    def test_parse_ref(self):
        self.assertEqual(str(parse_ref("postgres:16-alpine")), "postgres:16-alpine")
        r = parse_ref("postgres")
        self.assertEqual((r.registry, r.repository, r.tag), ("registry-1.docker.io", "library/postgres", "latest"))
        r = parse_ref("ghcr.io/vdite/dockangel:0.1.5")
        self.assertEqual((r.registry, r.repository, r.tag), ("ghcr.io", "vdite/dockangel", "0.1.5"))
        r = parse_ref("localhost:5000/app")
        self.assertEqual((r.registry, r.repository, r.tag), ("localhost:5000", "app", "latest"))
        self.assertIsNone(parse_ref("sha256:abc"))
        self.assertEqual(parse_ref("louislam/uptime-kuma:2.0.2@sha256:" + "1" * 64).tag, "2.0.2")

    def test_versions_and_github(self):
        self.assertEqual(version_tuple("v2.4.1.1_stable_2026-11-25-ls320"), (2, 4, 1, 1))
        self.assertIsNone(version_tuple("main"))
        self.assertIsNone(version_tuple("latest"))
        self.assertEqual(github_repo("https://github.com/0x2E/fusion"), "0x2E/fusion")
        self.assertEqual(github_repo("https://github.com/x/y.git"), "x/y")
        self.assertEqual(github_repo("https://github.com/x/y/tree/main/sub"), "x/y")
        self.assertIsNone(github_repo("https://gitlab.com/x/y"))


class RegistryTests(unittest.TestCase):
    def test_resolve_and_layout(self):
        reg = FakeRegistry()
        digest = reg.add_image("library/app", "1.0", [make_tar({"bin/app": b"hello"})], {"x": "1"})
        self.assertEqual(reg.head_digest(parse_ref("app:1.0")), digest)
        img = reg.resolve(parse_ref("app:1.0"), digest, "amd64")
        self.assertEqual(img.labels, {"x": "1"})
        with self.assertRaises(RegistryError):
            reg.resolve(parse_ref("app:1.0"), digest, "riscv64")
        out = tempfile.mkdtemp()
        reg.write_oci_layout(img, out)
        index = json.load(open(os.path.join(out, "index.json")))
        self.assertEqual(index["manifests"][0]["digest"], img.manifest_digest)
        for blob in [img.manifest_digest, img.config_digest] + [layer.digest for layer in img.layers]:
            data = open(os.path.join(out, "blobs", "sha256", blob.split(":")[1]), "rb").read()
            self.assertEqual(sha(data), blob)

    def test_tampered_layer_is_rejected(self):
        reg = FakeRegistry()
        digest = reg.add_image("library/app", "1.0", [make_tar({"a": b"x"})])
        img = reg.resolve(parse_ref("app:1.0"), digest, "amd64")
        reg.blobs[img.layers[0].digest] = gzip.compress(b"manipuliert")
        with self.assertRaisesRegex(RegistryError, "digest mismatch"):
            reg.write_oci_layout(img, tempfile.mkdtemp())


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.reg = FakeRegistry()
        self.old = self.reg.add_image("louislam/uptime-kuma", "2.0.2", [b"old"])
        self.reg.add_image("louislam/uptime-kuma", "2.0.9", [b"2.0.9"])
        self.reg.add_image("louislam/uptime-kuma", "3.1.0", [b"3.1.0"])
        self.reg.add_image("library/postgres", "16-alpine", [b"new pg"], {"org.opencontainers.image.version": "16.11"})
        self.docker = FakeDocker({
            "kuma": {"Config": {"Labels": {"org.opencontainers.image.source": "https://github.com/louislam/uptime-kuma"}},
                     "RepoDigests": [f"louislam/uptime-kuma@{self.old}"]},
            "pg": {"Config": {"Labels": {}}, "RepoDigests": ["postgres@sha256:" + "0" * 64]},
            "local": {"Config": {"Labels": {}}, "RepoDigests": []},
        })
        self.gh = FakeGitHub({"louislam/uptime-kuma": ["2.0.2", "2.0.9", "3.1.0", "3.2.0"]})
        self.checker = UpdateChecker(self.docker, self.reg, self.gh)

    def test_pinned_version_gets_newest_and_same_major(self):
        c = ContainerInfo("1", "uptimekuma", "louislam/uptime-kuma:2.0.2", "kuma", "running")
        got = {(x.kind, x.version, x.major) for x in self.checker.candidates_for(c)}
        # 3.2.0 hat noch kein Image -> nur Hinweis; daneben das neueste 2.x
        self.assertEqual(got, {("release", "3.2.0", True), ("version", "2.0.9", False)})

    def test_moving_tag_with_new_image(self):
        c = ContainerInfo("2", "db", "postgres:16-alpine", "pg", "running")
        [cand] = self.checker.candidates_for(c)
        self.assertEqual((cand.kind, cand.ref, cand.version), ("digest", "postgres:16-alpine", "16.11"))

    def _republished(self, index: str) -> str:
        """Dieselbe Image-Liste mit geänderter fremder Plattform: neuer Index-Digest, gleiches amd64-Image."""
        media_type, raw = self.reg.manifests[index]
        data = json.loads(raw)
        data["manifests"][1]["digest"] = "sha256:" + "e" * 64
        other = json.dumps(data).encode()
        self.reg.manifests[sha(other)] = (media_type, other)
        return sha(other)

    def test_republished_image_list_is_no_update(self):
        current = self.reg.add_image("library/alpine", "3.22", [b"alpine 3.22.8"])
        old_index = self._republished(current)
        config = self.reg.resolve(parse_ref("alpine:3.22"), current, "amd64").config_digest
        # Klassischer Image-Store: Image-ID = Config-Digest
        self.docker.images[config] = {"Config": {"Labels": {}}, "RepoDigests": [f"alpine@{old_index}"]}
        c = ContainerInfo("4", "doorway", "alpine:3.22", config, "running")
        self.assertEqual(self.checker.candidates_for(c), [])
        # containerd-Image-Store: Image-ID = Index-Digest, Abgleich über die alte Liste
        self.docker.images[old_index] = {"Config": {"Labels": {}}, "RepoDigests": [f"alpine@{old_index}"]}
        c = ContainerInfo("5", "doorway", "alpine:3.22", old_index, "running")
        self.assertEqual(self.checker.candidates_for(c), [])

    def test_rebuilt_image_behind_same_tag_is_an_update(self):
        old = self.reg.add_image("library/alpine", "3.22", [b"old build"])
        new = self.reg.add_image("library/alpine", "3.22", [b"new build"])
        self.docker.images[old] = {"Config": {"Labels": {}}, "RepoDigests": [f"alpine@{old}"]}
        c = ContainerInfo("6", "doorway", "alpine:3.22", old, "running")
        [cand] = self.checker.candidates_for(c)
        self.assertEqual((cand.kind, cand.digest), ("digest", new))

    def test_local_image_is_never_looked_up(self):
        c = ContainerInfo("3", "creator-crm", "creator-crm:test", "local", "running")
        self.assertEqual(self.checker.candidates_for(c), [])
        self.assertEqual(self.reg.calls, [])


class FakeNotifier:
    def __init__(self):
        self.sent = []
        self.channels = []

    def send(self, msg, dedupe=True):
        self.sent.append(msg)
        return True


class PrecheckTests(unittest.TestCase):
    def setUp(self):
        self.sockdir = tempfile.mkdtemp(prefix="dg", dir="/tmp")
        self.server = FakeClamd(os.path.join(self.sockdir, "c.sock"))
        self.server.start()
        self.cfg = make_cfg()
        self.state = State(os.path.join(tempfile.mkdtemp(prefix="dgupdst"), "t.db"))
        self.reg = FakeRegistry()
        self.old = self.reg.add_image("library/app", "1.0", [b"old"])
        self.new = self.reg.add_image("library/app", "1.1", [make_tar({"bin/app": b"hello"}),
                                                              make_tar({"tmp/evil": b"BAD thing"})])
        self.container = ContainerInfo("id1", "app", "app:1.0", OLD, "running")
        self.state.sync_containers([self.container])
        self.state.save_image_scan(OLD, "app:1.0", "alpine 3.20", False, [
            Finding("CVE-2026-1", "openssl", "3.0", "3.1", "HIGH"),
            Finding("CVE-2026-2", "zlib", "1.2", "1.3", "CRITICAL"),
        ])
        self.trivy = FakeTrivy([Finding("CVE-2026-1", "openssl", "3.0", "3.1", "HIGH"),
                                Finding("CVE-2026-9", "busybox", "1.36", "", "LOW")])
        self.docker = FakeDocker({OLD: {"Config": {"Labels": {}}, "RepoDigests": [f"app@{self.old}"]}})
        self.notifier = FakeNotifier()
        self.engine = Engine(self.cfg, self.state, self.docker, self.trivy,
                             FakeClam(self.cfg, socket_path=os.path.join(self.sockdir, "c.sock")),
                             FakeKEV(), FakeOSV(), self.notifier, registry=self.reg)
        self.cand = Candidate("app", "version", "app:1.1", self.new, "1.1", "1.0", False, "https://x/releases/1.1")
        self.state.set_updates("app", [self.cand])

    def tearDown(self):
        self.server.close()

    def test_scan_compare_and_cleanup(self):
        self.engine._update_scan(Job("update_scan", targets=("app",), digest=self.new))
        row = self.state.update_scan(self.new)
        self.assertEqual((row["status"], row["malware_status"]), ("done", "infected"))
        self.assertEqual(json.loads(row["malware_hits"])[0]["path"], "/tmp/evil")
        self.assertFalse(os.path.exists(self.trivy.dirs[0]))  # Download wieder gelöscht
        cmp = compare(self.state, OLD, candidate_key(self.new))
        self.assertEqual(([f.vuln_id for f in cmp.added], [f.vuln_id for f in cmp.removed], cmp.new_kev),
                         (["CVE-2026-9"], ["CVE-2026-2"], ["CVE-2026-9"]))
        self.assertEqual(report.update_verdict(row, cmp)[0], "danger")
        self.assertIn("do not install", self.notifier.sent[-1].title)

    def test_result_is_reused_after_update(self):
        self.reg.tags[("library/app", "1.1")] = self.new
        self.engine._update_scan(Job("update_scan", targets=("app",), digest=self.new))
        new_id = "sha256:" + "b" * 64
        self.docker.images[new_id] = {"RepoDigests": [f"app@{self.new}"]}
        updated = ContainerInfo("id2", "app", "app:1.1", new_id, "running")
        rep = report.ContainerReport(name="app", image_ref="app:1.1", image_id=new_id, reason="updated")
        self.assertTrue(self.engine._reuse_precheck(rep, updated))
        self.assertEqual(rep.malware.status, "infected")
        self.assertEqual(self.state.last_malware_scan("app")["reason"], "precheck")

    def test_osv_failure_fails_the_check(self):
        from dockangel.intel import OSVError
        self.engine.osv.error = OSVError("OSV query failed: timeout")
        self.engine._update_scan(Job("update_scan", targets=("app",), digest=self.new))
        row = self.state.update_scan(self.new)
        self.assertEqual(row["status"], "error")  # nicht grün, obwohl OSV-Funde fehlen würden
        self.assertIn("OSV", report.update_verdict(row, None)[1])
        self.assertFalse(os.path.exists(self.trivy.dirs[0]))

    def test_failed_download_is_reported(self):
        bad = Candidate("app", "version", "app:2.0", "sha256:" + "9" * 64, "2.0", "1.0", True, "")
        self.state.set_updates("app", [self.cand, bad])
        self.engine._update_scan(Job("update_scan", targets=("app",), digest=bad.digest))
        row = self.state.update_scan(bad.digest)
        self.assertEqual(row["status"], "error")
        self.assertEqual(report.update_verdict(row, None)[0], "error")

    def test_update_check_notifies_once(self):
        class Checker:
            def check(_self, live):
                return {"app": [self.cand]}
        self.engine.checker = Checker()
        self.engine.docker.list_containers = lambda include_stopped: [self.container]
        self.state.set_updates("app", [])
        self.engine._update_check()
        self.engine._update_check()
        self.assertEqual(len(self.notifier.sent), 1)
        self.assertIn("Update available: app 1.1", self.notifier.sent[0].title)


class WebTests(unittest.TestCase):
    def setUp(self):
        self.cfg = replace(make_cfg(), dashboard_password="pw")
        self.state = State(os.path.join(tempfile.mkdtemp(prefix="dgupdweb"), "t.db"))
        self.state.sync_containers([ContainerInfo("id1", "app", "app:1.0", OLD, "running")])
        self.state.save_image_scan(OLD, "app:1.0", "alpine", False, [])
        self.digest = "sha256:" + "c" * 64
        self.state.set_updates("app", [Candidate("app", "version", "app:1.1", self.digest, "1.1", "1.0", False, "")])

        class Engine_:
            status, next_daily, jobs = "ready", None, []

            def submit(_self, job):
                _self.jobs.append(job)

            def databases(_self):
                return {"trivy": None, "clamav": {"updated_at": None}, "kev": None, "osv": {"malicious_packages": True, "python_vulnerabilities": True}}
        self.engine = Engine_()
        self.app = web.Dashboard(self.cfg, self.state, self.engine, notify.Notifier(self.state, env={}))
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.app, self.cfg))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()

    def post(self, path, **fields):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        conn.request("POST", path, body=urllib.parse.urlencode({"csrf": self.app.csrf, **fields}),
                     headers={"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode(),
                              "Content-Type": "application/x-www-form-urlencoded"})
        status = conn.getresponse().status
        conn.close()
        return status

    def test_badge_card_and_button(self):
        self.assertIn("⬆ 1.1", self.app.overview().decode())
        self.assertIn("Check new image", self.app.container("app", {}).decode())
        self.assertEqual(self.post("/c/app/update-scan", digest="sha256:" + "d" * 64), 404)  # nur eigene Kandidaten
        self.assertEqual(self.post("/c/app/update-scan", digest=self.digest), 303)
        self.assertEqual([(j.kind, j.digest) for j in self.engine.jobs], [("update_scan", self.digest)])
        self.assertIn("Check running", self.app.container("app", {}).decode())
        self.assertEqual(self.post("/c/app/update-scan", digest=self.digest, csrf="x"), 403)


    def test_check_now_button(self):
        page = self.app.settings_page().decode()
        self.assertIn('action="/settings/update-check"', page)
        self.assertIn("Check now", page)
        self.assertIn('id="databases"', page)
        self.assertEqual(self.post("/settings/update-check"), 303)
        self.assertEqual([j.kind for j in self.engine.jobs], ["update_check"])
        self.assertEqual(self.post("/settings/update-check", csrf="x"), 403)

class LayerTests(unittest.TestCase):
    def test_layer_chunks_and_merge(self):
        path = os.path.join(tempfile.mkdtemp(), "layer")
        tar = make_tar({"a": b"x" * 5000})
        with open(path, "wb") as fh:
            fh.write(gzip.compress(tar))
        self.assertEqual(b"".join(layer_chunks(path)), tar)
        with open(path, "wb") as fh:
            fh.write(b"\x28\xb5\x2f\xfd" + b"zstd")
        with self.assertRaises(RegistryError):
            list(layer_chunks(path))
        from dockangel.models import MalwareHit, MalwareResult
        merged = merge_malware([MalwareResult("clean", files=2), MalwareResult("error", files=1, error="x"),
                                MalwareResult("infected", files=1, hits=[MalwareHit("/x", "Bad")])])
        self.assertEqual((merged.status, merged.files, merged.error), ("infected", 4, "x"))


if __name__ == "__main__":
    unittest.main()
