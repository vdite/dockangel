import io
import os
import socket
import struct
import tarfile
import tempfile
import threading
import unittest
from dataclasses import replace
from datetime import datetime
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="dgtest"))

from dockangel import intel, report  # noqa: E402
from dockangel.clamav import ClamAV, IterStream, ScanAborted  # noqa: E402
from dockangel.config import Config, ConfigError  # noqa: E402
from dockangel.engine import Engine, next_daily_run  # noqa: E402
from dockangel.models import ContainerInfo, ContainerReport, Finding, MalwareHit, MalwareResult  # noqa: E402
from dockangel.state import State  # noqa: E402
from dockangel.trivy import parse_report  # noqa: E402
from dockangel import i18n  # noqa: E402


def setUpModule():
    # Diese Tests prüfen die deutschen Texte; Englisch wird in test_i18n getestet
    i18n.set_language("de")


TRIVY_SAMPLE = {
    "Metadata": {"OS": {"Family": "debian", "Name": "10.13", "EOSL": True}},
    "Results": [
        {
            "Target": "img (debian 10.13)", "Type": "debian",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2026-0001", "PkgName": "openssl", "InstalledVersion": "1.1.1n",
                 "FixedVersion": "1.1.1w", "Severity": "CRITICAL", "Title": "Böse Lücke",
                 "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2026-0001"},
                {"VulnerabilityID": "CVE-2026-0002", "PkgName": "zlib", "InstalledVersion": "1.2",
                 "Severity": "LOW", "Description": "Erste Zeile\nZweite"},
            ],
            "Packages": [{"Name": "openssl", "Version": "1.1.1n"}],
        },
        {
            "Target": "app/node_modules/x/package.json", "Type": "node-pkg",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2026-0001", "PkgName": "openssl", "InstalledVersion": "1.1.1n",
                 "Severity": "MEDIUM"},
            ],
            "Packages": [{"Name": "left-pad", "Version": "1.3.0", "FilePath": "app/node_modules/left-pad/package.json"}],
        },
    ],
}


def make_cfg(**overrides) -> Config:
    with mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp(prefix="dgtest")}, clear=False):
        cfg = Config.from_env()
    return replace(cfg, **overrides)


class ConfigTests(unittest.TestCase):
    def test_defaults(self):
        cfg = make_cfg()
        self.assertEqual(cfg.vuln_scan_times, ("03:30",))
        self.assertEqual(cfg.notify_min_severity, "HIGH")

    def test_invalid_time(self):
        with mock.patch.dict(os.environ, {"VULN_SCAN_TIMES": "25:00"}):
            with self.assertRaises(ConfigError):
                Config.from_env()

    def test_times_normalized(self):
        with mock.patch.dict(os.environ, {"VULN_SCAN_TIMES": "3:05, 15:30,03:05"}):
            self.assertEqual(Config.from_env().vuln_scan_times, ("03:05", "15:30"))


class TrivyParseTests(unittest.TestCase):
    def test_parse(self):
        rep = parse_report(TRIVY_SAMPLE)
        self.assertEqual(rep.os, "debian 10.13")
        self.assertTrue(rep.eosl)
        by_key = {f.vkey: f for f in rep.findings}
        self.assertEqual(len(by_key), 2)  # CVE-2026-0001/openssl zusammengefasst
        self.assertEqual(by_key["CVE-2026-0001|openssl"].severity, "CRITICAL")
        self.assertEqual(by_key["CVE-2026-0002|zlib"].title, "Erste Zeile")
        self.assertIn(("node-pkg", "left-pad", "1.3.0", "app/node_modules/left-pad/package.json"), rep.packages)

    def test_empty(self):
        rep = parse_report({"Results": None})
        self.assertEqual(rep.findings, [])


class StateTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="dgstate")
        self.state = State(os.path.join(self.dir, "t.db"))

    def c(self, name, image, cid="c1"):
        return ContainerInfo(id=cid, name=name, image_ref="nginx:latest", image_id=image, state="running",
                             labels={"com.docker.compose.project": "web"})

    def test_sync_detects_new_update_removed(self):
        changes, removed = self.state.sync_containers([self.c("web", "sha256:aaa"), self.c("db", "sha256:bbb")])
        self.assertEqual(sorted(ch.kind for ch in changes), ["new", "new"])
        changes, removed = self.state.sync_containers([self.c("web", "sha256:aaa"), self.c("db", "sha256:bbb")])
        self.assertEqual(changes, [])
        changes, removed = self.state.sync_containers([self.c("web", "sha256:ccc", cid="c2")])
        self.assertEqual([(ch.container.name, ch.kind, ch.prev_image_id) for ch in changes],
                         [("web", "updated", "sha256:aaa")])
        self.assertEqual(removed, ["db"])
        # Container kommt mit gleichem Image zurück: kein neuer Scan nötig
        changes, _ = self.state.sync_containers([self.c("web", "sha256:ccc"), self.c("db", "sha256:bbb")])
        self.assertEqual(changes, [])
        self.assertIsNone(self.state.container("db")["removed_at"])

    def test_baseline_transitions(self):
        def relevant(f):
            return f.kev or f.rank >= 3  # ab HIGH

        f_high = Finding("CVE-1", "openssl", severity="HIGH")
        f_low = Finding("CVE-2", "zlib", severity="LOW")
        d = self.state.update_baseline("web", [f_high, f_low], relevant)
        self.assertEqual([f.vuln_id for f in d.new_relevant], ["CVE-1"])
        self.assertEqual((d.new_total, d.resolved_total), (2, 0))
        # Nichts Neues -> nichts melden
        d = self.state.update_baseline("web", [f_high, f_low], relevant)
        self.assertEqual(d.new_relevant, [])
        # CVE-2 landet in KEV -> jetzt relevant -> melden
        d = self.state.update_baseline("web", [f_high, Finding("CVE-2", "zlib", severity="LOW", kev=True)], relevant)
        self.assertEqual([f.vuln_id for f in d.new_relevant], ["CVE-2"])
        # Update behebt CVE-1
        d = self.state.update_baseline("web", [Finding("CVE-2", "zlib", severity="LOW", kev=True)], relevant)
        self.assertEqual((d.new_total, d.resolved_total), (0, 1))

    def test_image_scan_and_counts(self):
        findings = parse_report(TRIVY_SAMPLE).findings + [
            Finding("MAL-2026-1", "evil", installed="1.0", severity="CRITICAL", kind="malicious-pkg")]
        self.state.save_image_scan("sha256:aaa", "nginx", "debian 10", True, findings)
        counts = self.state.counts("sha256:aaa")
        self.assertEqual((counts["CRITICAL"], counts["LOW"], counts["fixable"], counts["malicious"]), (1, 1, 1, 1))
        self.state.save_image_scan_error("sha256:aaa", "nginx", "kaputt")
        self.assertEqual(self.state.image_scan("sha256:aaa")["error"], "kaputt")
        self.assertIsNotNone(self.state.image_scan("sha256:aaa")["scanned_at"])

    def test_malware_scans_and_prune(self):
        c = self.c("web", "sha256:aaa")
        self.state.sync_containers([c])
        res = MalwareResult(status="infected", files=3, hits=[MalwareHit("/x", "Eicar")])
        self.state.add_malware_scan(c, "new", "2026-01-01T00:00:00+00:00", res)
        row = self.state.last_malware_scan("web")
        self.assertEqual(row["status"], "infected")
        self.assertEqual(self.state.malware_hits(row)[0].signature, "Eicar")
        self.state.prune()
        self.assertIsNotNone(self.state.last_malware_scan("web"))


class FakeClamd(threading.Thread):
    """Minimaler clamd: meldet jede Datei mit dem Inhalt BAD als infiziert."""

    def __init__(self, path):
        super().__init__(daemon=True)
        self.path = path
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen(16)

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _recv_exact(conn, n):
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise ConnectionError
            buf += chunk
        return buf

    def handle(self, conn):
        with conn:
            cmd = b""
            while not cmd.endswith(b"\0"):
                cmd += conn.recv(1)
            if cmd == b"zVERSION\0":
                conn.sendall(b"ClamAV 1.4.6/27830/Thu Nov 26 2026\0")
            elif cmd == b"zPING\0":
                conn.sendall(b"PONG\0")
            elif cmd == b"zINSTREAM\0":
                data = b""
                while True:
                    (n,) = struct.unpack("!L", self._recv_exact(conn, 4))
                    if n == 0:
                        break
                    data += self._recv_exact(conn, n)
                reply = b"stream: Test.Bad FOUND\0" if data.startswith(b"BAD") else b"stream: OK\0"
                conn.sendall(reply)

    def close(self):
        self.sock.close()


def make_tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("etc/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tar.addfile(link)
    return buf.getvalue()


def chunked(data: bytes, size: int = 7000):
    for i in range(0, len(data), size):
        yield data[i:i + size]


class ClamAVTests(unittest.TestCase):
    def setUp(self):
        self.sockdir = tempfile.mkdtemp(prefix="dg", dir="/tmp")
        self.sock_path = os.path.join(self.sockdir, "c.sock")
        self.server = FakeClamd(self.sock_path)
        self.server.start()

    def tearDown(self):
        self.server.close()

    def test_scan_tar(self):
        cfg = make_cfg(clamav_max_file_mb=1, clamav_ignore_paths=("/opt/tests/*",))
        clam = ClamAV(cfg, socket_path=self.sock_path)
        tar = make_tar({
            "./bin/ok": b"hello" * 1000,
            "usr/bin/evil": b"BAD stuff",
            "opt/tests/eicar.txt": b"BAD but ignored",
            "big.bin": b"x" * (2 * 1024 * 1024),
            "empty": b"",
            ".hidden": b"BAD hidden",
        })
        res = clam.scan_tar(chunked(tar))
        self.assertEqual(res.status, "infected")
        self.assertEqual(sorted(h.path for h in res.active_hits), ["/.hidden", "/usr/bin/evil"])
        self.assertEqual([h.path for h in res.hits if h.ignored], ["/opt/tests/eicar.txt"])
        self.assertEqual(res.files, 4)
        self.assertEqual(res.skipped, 1)
        self.assertIn("27830", res.db_version)

    def test_clean_and_truncated_stream(self):
        cfg = make_cfg()
        clam = ClamAV(cfg, socket_path=self.sock_path)
        tar = make_tar({"a": b"fine", "b": b"also fine"})
        self.assertEqual(clam.scan_tar(chunked(tar)).status, "clean")
        res = clam.scan_tar(chunked(tar[:700]))  # Stream bricht mitten in einer Datei ab
        self.assertEqual(res.status, "error")

    def test_clamd_temp_dir_is_on_the_data_volume(self):
        # /tmp im Container ist ein 64-MB-tmpfs: clamd darf seine Zwischendateien dort nicht ablegen
        cfg = make_cfg()
        clam = ClamAV(cfg, socket_path=self.sock_path)
        clam.write_configs()
        with open(clam.clamd_conf, encoding="utf-8") as fh:
            conf = fh.read()
        expected = os.path.join(cfg.data_dir, "tmp", "clamd")
        self.assertIn(f"TemporaryDirectory {expected}\n", conf)
        self.assertTrue(os.path.isdir(expected))

    def test_scan_aborts_when_result_is_no_longer_needed(self):
        cfg = make_cfg()
        clam = ClamAV(cfg, socket_path=self.sock_path)
        tar = make_tar({"a": b"fine", "b": b"also fine", "c": b"BAD"})
        with self.assertRaises(ScanAborted):
            clam.scan_tar(chunked(tar), keep_going=lambda: False, check_every=0)
        # Solange der Container noch da ist, läuft der Scan normal durch
        res = clam.scan_tar(chunked(tar), keep_going=lambda: True, check_every=0)
        self.assertEqual(res.status, "infected")
        self.assertEqual(res.files, 3)

    def test_iterstream(self):
        stream = io.BufferedReader(IterStream(iter([b"ab", b"", b"cde"])))
        self.assertEqual(stream.read(), b"abcde")


class OSVTests(unittest.TestCase):
    def test_only_mal_ids_and_mapping(self):
        osv = intel.OSV(malware=True)
        packages = [("node-pkg", "evil-pkg", "1.0.0", "/app/node_modules/evil-pkg/package.json"),
                    ("node-pkg", "evil-pkg", "1.0.0", "/other"),
                    ("python-pkg", "requests", "2.0", "/usr/lib/python3/requests"),
                    ("debian", "openssl", "3.0", "debian")]
        fake = {"results": [{"vulns": [{"id": "MAL-2026-42"}, {"id": "GHSA-xxxx"}]}, {}]}
        with mock.patch.object(intel, "_http_json", return_value=fake) as http:
            findings = osv.check(packages)
        sent = http.call_args[0][1]["queries"]
        self.assertEqual(len(sent), 2)  # dedupliziert, OS-Pakete nicht gesendet
        self.assertEqual([(f.vuln_id, f.pkg, f.kind) for f in findings], [("MAL-2026-42", "evil-pkg", "malicious-pkg")])


    def test_python_vulns_from_osv(self):
        cache = os.path.join(tempfile.mkdtemp(), "osv.json")
        osv = intel.OSV(malware=True, vulns=True, cache_path=cache)
        packages = [("python-pkg", "orjson", "3.11.0", "/usr/lib/python3/site-packages/orjson"),
                    ("python-pkg", "Jinja2", "3.1.0", "/app/jinja2"),
                    ("node-pkg", "lodash", "4.17.0", "/app/node_modules/lodash")]
        batch = {"results": [
            {"vulns": [{"id": "PYSEC-2026-4406", "modified": "m1"}, {"id": "GHSA-hx9q-6w63-j58v", "modified": "m2"},
                       {"id": "PYSEC-2026-107", "modified": "m3"}, {"id": "PYSEC-2026-1", "modified": "m4"}]},
            {"vulns": [{"id": "PYSEC-2026-9", "modified": "m5"}]},
            {"vulns": [{"id": "GHSA-npm-only", "modified": "m6"}]},  # npm: nur Schadpakete, keine Lücken
        ]}
        rng = lambda *ev: [{"type": "ECOSYSTEM", "events": list(ev)}]  # noqa: E731
        details = {
            "PYSEC-2026-4406": {"aliases": ["CVE-2026-120506", "GHSA-x24x-6cph-g679"], "summary": "Heap overflow",
                                "affected": [{"package": {"name": "orjson"},
                                              "ranges": rng({"introduced": "3.10.6"}, {"last_affected": "3.13.0"})}]},
            "GHSA-hx9q-6w63-j58v": {"aliases": ["CVE-2025-67221", "PYSEC-2026-107"], "summary": "Recursion",
                                    "database_specific": {"severity": "HIGH"},
                                    "affected": [{"package": {"name": "orjson"},
                                                  "ranges": rng({"introduced": "0"}, {"fixed": "3.11.6"})}]},
            "PYSEC-2026-107": {"aliases": ["CVE-2025-67221", "GHSA-hx9q-6w63-j58v"],
                               "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
                               "affected": [{"package": {"name": "orjson"},
                                             "ranges": rng({"introduced": "0"}, {"fixed": "3.11.5"})}]},
            "PYSEC-2026-1": {"aliases": [], "withdrawn": "2026-12-01", "affected": []},
            "PYSEC-2026-9": {"aliases": ["CVE-2026-9"], "details": "Known to Trivy already\nmore",
                             "affected": [{"package": {"name": "jinja2"}, "ranges": rng({"introduced": "0"}, {"fixed": "3.1.5"})}]},
        }

        def fake(url, payload=None, timeout=60):
            return batch if payload is not None else details[url.rsplit("/", 1)[1]]

        known = [Finding("CVE-2026-9", "jinja2", "3.1.0")]  # Trivy hat sie schon (Name anders geschrieben)
        with mock.patch.object(intel, "_http_json", side_effect=fake) as http:
            found = {f.vuln_id: f for f in osv.check(packages, known)}
        self.assertEqual(set(found), {"CVE-2026-120506", "CVE-2025-67221"})
        new = found["CVE-2026-120506"]
        self.assertEqual((new.pkg, new.installed, new.fixed, new.status, new.severity, new.kind),
                         ("orjson", "3.11.0", "", "affected", "UNKNOWN", "vuln"))
        self.assertTrue(new.url.endswith("/PYSEC-2026-4406") and intel.is_osv_vuln(new))
        old = found["CVE-2025-67221"]  # PYSEC + GHSA zusammengeführt
        self.assertEqual((old.severity, old.fixed, old.status), ("HIGH", "3.11.6", "fixed"))
        self.assertEqual(http.call_count, 1 + 5)

        # Zweiter Lauf: Details kommen aus dem Cache, ohne Fix-lose Lücken bei TRIVY_IGNORE_UNFIXED
        osv2 = intel.OSV(malware=True, vulns=True, cache_path=cache)
        with mock.patch.object(intel, "_http_json", side_effect=fake) as http:
            found = [f.vuln_id for f in osv2.check(packages, known, include_unfixed=False)]
        self.assertEqual(found, ["CVE-2025-67221"])
        self.assertEqual(http.call_count, 1)

    def test_cvss3_and_severity(self):
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"), 7.5)
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(intel.cvss3_score("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"), 0.0)
        self.assertIsNone(intel.cvss3_score("CVSS:4.0/AV:N/AC:L"))
        self.assertEqual(intel.osv_severity({"database_specific": {"severity": "MODERATE"}}), "MEDIUM")
        self.assertEqual(intel.primary_id("PYSEC-1", ["GHSA-b", "CVE-2026-2", "CVE-2026-1"]), "CVE-2026-1")


    def test_pagination_and_partial_failure(self):
        osv = intel.OSV(malware=True, vulns=True)
        packages = [("python-pkg", "evil", "1.0", "/a"), ("python-pkg", "orjson", "3.11.0", "/b")]
        pages = [
            {"results": [{"vulns": [{"id": "MAL-2026-1"}]}, {"vulns": [{"id": "PYSEC-1"}], "next_page_token": "p2"}]},
            {"results": [{"vulns": [{"id": "PYSEC-2"}]}]},
        ]
        sent = []

        def fake(url, payload=None, timeout=60):
            if payload is None:
                raise OSError("detail timeout")
            sent.append(payload["queries"])
            return pages[len(sent) - 1]

        with mock.patch.object(intel, "_http_json", side_effect=fake):
            with self.assertRaises(intel.OSVError) as ctx:
                osv.check(packages)
        self.assertEqual(sent[1], [{"package": {"ecosystem": "PyPI", "name": "orjson"}, "version": "3.11.0",
                                    "page_token": "p2"}])
        self.assertEqual([f.vuln_id for f in ctx.exception.partial], ["MAL-2026-1"])  # Schadpaket bleibt erhalten

    def test_failed_follow_up_page_keeps_found_malicious_packages(self):
        # Seite 1 meldet ein Schadpaket, die Folgeseite scheitert: das Schadpaket darf nicht verloren gehen
        osv = intel.OSV(malware=True, vulns=True)
        packages = [("python-pkg", "evil", "1.0", "/a"), ("python-pkg", "orjson", "3.11.0", "/b")]
        calls = []

        def fake(url, payload=None, timeout=60):
            calls.append(payload)
            if len(calls) == 1:
                return {"results": [{"vulns": [{"id": "MAL-2026-7"}]},
                                    {"vulns": [{"id": "PYSEC-1"}], "next_page_token": "p2"}]}
            raise OSError("page 2 timeout")

        with mock.patch.object(intel, "_http_json", side_effect=fake):
            with self.assertRaises(intel.OSVError) as ctx:
                osv.check(packages)
        self.assertIn("query failed", str(ctx.exception))
        self.assertEqual([f.vuln_id for f in ctx.exception.partial], ["MAL-2026-7"])

    def test_pep440_fix_versions(self):
        v = intel._version
        self.assertLess(v("1.2rc1"), v("1.2"))
        self.assertLess(v("1.0.dev1"), v("1.0a1"))
        self.assertLess(v("1.2"), v("1.2.post1"))
        self.assertEqual(v("1.2"), v("1.2.0"))
        self.assertLess(v("2.0b2"), v("2.0rc1"))
        self.assertGreater(v("1!0.1"), v("9.9"))
        affected = [{"package": {"name": "pkg"}, "ranges": [{"type": "ECOSYSTEM", "events": [
            {"introduced": "0"}, {"fixed": "1.2"}, {"introduced": "2.0"}, {"fixed": "2.0.1"}]}]}]
        self.assertEqual(intel.fixed_version(affected, "pkg", "1.2rc1"), "1.2")
        self.assertEqual(intel.fixed_version(affected, "pkg", "2.0"), "2.0.1")


class TrivyDbTests(unittest.TestCase):
    def test_db_info(self):
        from dockangel.trivy import Trivy
        cfg = make_cfg()
        trivy = Trivy(cfg)
        self.assertIsNone(trivy.db_info())
        os.makedirs(os.path.join(cfg.trivy_cache_dir, "db"))
        with open(os.path.join(cfg.trivy_cache_dir, "db", "metadata.json"), "w") as fh:
            fh.write('{"Version":2,"NextUpdate":"2026-12-18T06:28:36.373537484Z",'
                     '"UpdatedAt":"2026-12-17T06:28:36.373537484Z","DownloadedAt":"0001-01-01T00:00:00Z"}')
        self.assertEqual(trivy.db_info(), {"updated_at": "2026-12-17T06:28:36+00:00",
                                           "next_update": "2026-12-18T06:28:36+00:00", "downloaded_at": None})

class ReportTests(unittest.TestCase):
    def test_update_with_malware(self):
        cfg = make_cfg(dashboard_url="http://nas:8080")
        rep = ContainerReport(
            name="immich_server", image_ref="ghcr.io/immich-app/immich-server:release", image_id="sha256:" + "b" * 64,
            reason="updated", prev_image_id="sha256:" + "a" * 64,
            counts={"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 5, "fixable": 3, "kev": 1},
            new_relevant=[Finding("CVE-2026-1", "openssl", "3.0.1", "3.0.2", "CRITICAL", kev=True)],
            new_total=2, resolved_total=4,
            malware=MalwareResult(status="infected", files=10, hits=[MalwareHit("/tmp/x`y", "Multios.Coinminer")]),
        )
        msg = report.build("update", [rep], cfg)
        self.assertEqual(msg.level, "failure")
        self.assertIn("Malware gefunden", msg.title)
        self.assertIn("+2 neu, −4 behoben", msg.body)
        self.assertIn("CVE-2026-1 ⚡KEV", msg.body)
        self.assertIn("`/tmp/x'y`", msg.body)
        self.assertIn("http://nas:8080/c/immich_server", msg.body)

    def test_daily_quiet_when_nothing_new(self):
        cfg = make_cfg()
        rep = ContainerReport(name="a", image_ref="x", image_id="sha256:1", reason="daily",
                              counts={"CRITICAL": 3, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "fixable": 0, "kev": 0})
        self.assertIsNone(report.build("daily", [rep], cfg))

    def test_clean_update(self):
        cfg = make_cfg()
        rep = ContainerReport(name="a", image_ref="x", image_id="sha256:1", reason="updated", prev_image_id="sha256:0",
                              counts={"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "fixable": 0, "kev": 0},
                              malware=MalwareResult(status="clean", files=1234, bytes=5 * 1024 * 1024,
                                                    db_version="ClamAV 1.4.6/27830/x"))
        msg = report.build("update", [rep], cfg)
        self.assertEqual(msg.level, "success")
        self.assertIn("keine Funde – 1.234 Dateien, 5,0 MB (Signaturen 27830)", msg.body)
        self.assertIsNone(report.build("update", [rep], replace(cfg, notify_clean_updates=False)))

    def test_initial_summary(self):
        cfg = make_cfg()
        reps = [ContainerReport(name=f"c{i}", image_ref="x", image_id="sha256:1", reason="initial",
                                counts={"CRITICAL": i, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "fixable": 0, "kev": 0},
                                malware=MalwareResult(status="clean")) for i in range(3)]
        msg = report.build("initial", reps, cfg)
        self.assertIn("3 Container geprüft", msg.title)
        self.assertIn("3 Critical", msg.body)
        self.assertIn("3 von 3 Containern sauber", msg.body)


class EngineRuleTests(unittest.TestCase):
    def test_relevance(self):
        cfg = make_cfg(notify_min_severity="HIGH", notify_only_fixable=True)
        eng = Engine(cfg, None, None, None, None, None, None, None)
        self.assertTrue(eng.is_relevant(Finding("C", "p", severity="HIGH", fixed="1")))
        self.assertFalse(eng.is_relevant(Finding("C", "p", severity="HIGH")))
        self.assertTrue(eng.is_relevant(Finding("C", "p", severity="LOW", kev=True)))
        self.assertTrue(eng.is_relevant(Finding("MAL", "p", severity="LOW", kind="malicious-pkg")))
        self.assertFalse(eng.is_relevant(Finding("C", "p", severity="MEDIUM", fixed="1")))

    def test_next_daily(self):
        now = datetime(2026, 11, 27, 4, 0)
        self.assertEqual(next_daily_run(("03:30",), now), datetime(2026, 11, 28, 3, 30))
        self.assertEqual(next_daily_run(("03:30", "15:00"), now), datetime(2026, 11, 27, 15, 0))


class EngineScanFlowTests(unittest.TestCase):
    def container(self, image="sha256:aaa"):
        return ContainerInfo(id="c1", name="web", image_ref="nginx:latest", image_id=image, state="running")

    def engine(self, docker, clam=None, state=None):
        return Engine(make_cfg(), state or mock.Mock(), docker, None, clam or mock.Mock(), mock.Mock(),
                      None, mock.Mock())

    def test_malware_scan_skipped_when_container_is_gone(self):
        docker = mock.Mock()
        docker.container_image_id.return_value = None
        eng = self.engine(docker)
        self.assertIsNone(eng._malware_scan(self.container(), "updated"))
        eng.clam.scan_tar.assert_not_called()
        eng.state.add_malware_scan.assert_not_called()

    def test_malware_scan_aborted_when_container_is_recreated(self):
        docker = mock.Mock()
        docker.container_image_id.return_value = "sha256:aaa"
        clam = mock.Mock()
        clam.scan_tar.side_effect = ScanAborted()
        eng = self.engine(docker, clam)
        self.assertIsNone(eng._malware_scan(self.container(), "updated"))
        eng.state.add_malware_scan.assert_not_called()  # kein "Fehler" im Verlauf für ein wertloses Ergebnis

    def test_image_change_queues_update_check(self):
        state = State(os.path.join(tempfile.mkdtemp(prefix="dgstate"), "t.db"))
        self.addCleanup(lambda: getattr(state._local, "conn", None) and state._local.conn.close())
        docker = mock.Mock()
        eng = self.engine(docker, state=state)
        eng._process = lambda *a, **k: []
        docker.list_containers.return_value = [self.container("sha256:aaa")]
        eng._reconcile()  # Erstlauf: registriert nur
        self.assertTrue(eng.queue.empty())
        docker.list_containers.return_value = [self.container("sha256:bbb")]
        eng._reconcile()
        self.assertEqual([j.kind for j in eng._drain()], ["update_check"])


if __name__ == "__main__":
    unittest.main()
