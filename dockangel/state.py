"""Persistenter Zustand in SQLite (Container, Scan-Ergebnisse, Benachrichtigungs-Baseline)."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .models import ContainerInfo, Finding, MalwareHit, MalwareResult
from .util import now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS containers (
    name          TEXT PRIMARY KEY,
    container_id  TEXT NOT NULL,
    image_ref     TEXT NOT NULL,
    image_id      TEXT NOT NULL,
    prev_image_id TEXT,
    project       TEXT,
    state         TEXT,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    updated_at    TEXT,
    removed_at    TEXT
);
CREATE TABLE IF NOT EXISTS image_scans (
    image_id   TEXT PRIMARY KEY,
    image_ref  TEXT,
    scanned_at TEXT,
    os         TEXT,
    eosl       INTEGER NOT NULL DEFAULT 0,
    error      TEXT,
    error_at   TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    image_id  TEXT NOT NULL,
    vkey      TEXT NOT NULL,
    vuln_id   TEXT NOT NULL,
    pkg       TEXT NOT NULL,
    installed TEXT,
    fixed     TEXT,
    severity  TEXT NOT NULL,
    title     TEXT,
    url       TEXT,
    target    TEXT,
    status    TEXT,
    kind      TEXT NOT NULL,
    kev       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (image_id, vkey)
);
CREATE TABLE IF NOT EXISTS baseline (
    container  TEXT NOT NULL,
    vkey       TEXT NOT NULL,
    severity   TEXT NOT NULL,
    relevant   INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    PRIMARY KEY (container, vkey)
);
CREATE TABLE IF NOT EXISTS malware_scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    container    TEXT NOT NULL,
    container_id TEXT,
    image_id     TEXT,
    reason       TEXT,
    started_at   TEXT NOT NULL,
    finished_at  TEXT NOT NULL,
    status       TEXT NOT NULL,
    files        INTEGER NOT NULL DEFAULT 0,
    bytes        INTEGER NOT NULL DEFAULT 0,
    skipped      INTEGER NOT NULL DEFAULT 0,
    db_version   TEXT,
    hits         TEXT,
    error        TEXT
);
CREATE INDEX IF NOT EXISTS idx_malware_container ON malware_scans (container, id);
CREATE TABLE IF NOT EXISTS activity (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    container TEXT,
    level     TEXT NOT NULL,
    message   TEXT NOT NULL
);
-- Container, deren Risiko bewusst akzeptiert ist: nur Malware/Schadpakete/KEV werden gemeldet
CREATE TABLE IF NOT EXISTS risk_accepted (
    container TEXT PRIMARY KEY,
    since     TEXT NOT NULL,
    note      TEXT
);
-- Gefundene Updates (Digest-Vergleich oder neuere GitHub-Release)
CREATE TABLE IF NOT EXISTS updates (
    container       TEXT NOT NULL,
    kind            TEXT NOT NULL,
    ref             TEXT NOT NULL,
    digest          TEXT NOT NULL,
    version         TEXT NOT NULL,
    current_version TEXT,
    major           INTEGER NOT NULL DEFAULT 0,
    release_url     TEXT,
    found_at        TEXT NOT NULL,
    PRIMARY KEY (container, kind, ref, digest, version)
);
-- Vorab-Prüfung neuer Images; Schwachstellen liegen in findings unter "update:<digest>"
CREATE TABLE IF NOT EXISTS update_scans (
    digest         TEXT PRIMARY KEY,
    ref            TEXT NOT NULL,
    status         TEXT NOT NULL,
    started_at     TEXT NOT NULL,
    finished_at    TEXT,
    size           INTEGER NOT NULL DEFAULT 0,
    error          TEXT,
    malware_status TEXT,
    malware_files  INTEGER NOT NULL DEFAULT 0,
    malware_bytes  INTEGER NOT NULL DEFAULT 0,
    malware_skipped INTEGER NOT NULL DEFAULT 0,
    malware_db     TEXT,
    malware_hits   TEXT,
    malware_error  TEXT
);
"""


@dataclass
class Change:
    container: ContainerInfo
    kind: str  # new | updated
    prev_image_id: str | None


@dataclass
class BaselineDiff:
    new_relevant: list[Finding]
    new_total: int
    resolved_total: int


class State:
    def __init__(self, path: str):
        self.path = path
        self._local = threading.local()
        self._write_lock = threading.Lock()
        self._conn().executescript(SCHEMA)

    # ------------------------------------------------------------------ basics
    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=30000")
            self._local.conn = conn
        return conn

    @contextmanager
    def tx(self):
        conn = self._conn()
        with self._write_lock:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    def rows(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        return self._conn().execute(sql, args).fetchall()

    def row(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        return self._conn().execute(sql, args).fetchone()

    # -------------------------------------------------------------------- meta
    def meta_get(self, key: str) -> str | None:
        r = self.row("SELECT value FROM meta WHERE key = ?", (key,))
        return r["value"] if r else None

    def meta_set(self, key: str, value: str) -> None:
        with self.tx() as db:
            db.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    # -------------------------------------------------------------- activity
    def log(self, container: str | None, level: str, message: str) -> None:
        with self.tx() as db:
            db.execute(
                "INSERT INTO activity (ts, container, level, message) VALUES (?, ?, ?, ?)",
                (now_iso(), container, level, message),
            )

    def activity(self, limit: int = 30, container: str | None = None) -> list[sqlite3.Row]:
        if container:
            return self.rows(
                "SELECT * FROM activity WHERE container = ? ORDER BY id DESC LIMIT ?", (container, limit)
            )
        return self.rows("SELECT * FROM activity ORDER BY id DESC LIMIT ?", (limit,))

    # ------------------------------------------------------------ containers
    def sync_containers(self, live: list[ContainerInfo]) -> tuple[list[Change], list[str]]:
        """Gleicht die laufenden Container mit dem gespeicherten Stand ab.

        Ein Container wird über seinen Namen identifiziert (docker compose erzeugt
        bei einem Update einen neuen Container mit gleichem Namen). Ändert sich die
        Image-ID, gilt das als Update.
        """
        now = now_iso()
        changes: list[Change] = []
        removed: list[str] = []
        with self.tx() as db:
            known = {r["name"]: r for r in db.execute("SELECT * FROM containers")}
            seen = set()
            for c in live:
                seen.add(c.name)
                r = known.get(c.name)
                if r is None:
                    db.execute(
                        "INSERT INTO containers (name, container_id, image_ref, image_id, project, state, "
                        "first_seen, last_seen, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (c.name, c.id, c.image_ref, c.image_id, c.project, c.state, now, now, now),
                    )
                    changes.append(Change(c, "new", None))
                elif r["image_id"] != c.image_id:
                    db.execute(
                        "UPDATE containers SET container_id = ?, image_ref = ?, image_id = ?, prev_image_id = ?, "
                        "project = ?, state = ?, last_seen = ?, updated_at = ?, removed_at = NULL WHERE name = ?",
                        (c.id, c.image_ref, c.image_id, r["image_id"], c.project, c.state, now, now, c.name),
                    )
                    changes.append(Change(c, "updated", r["image_id"]))
                else:
                    db.execute(
                        "UPDATE containers SET container_id = ?, image_ref = ?, project = ?, state = ?, "
                        "last_seen = ?, removed_at = NULL WHERE name = ?",
                        (c.id, c.image_ref, c.project, c.state, now, c.name),
                    )
            for name, r in known.items():
                if name not in seen and r["removed_at"] is None:
                    db.execute("UPDATE containers SET removed_at = ? WHERE name = ?", (now, name))
                    removed.append(name)
        return changes, removed

    def containers(self, include_removed: bool = False) -> list[sqlite3.Row]:
        where = "" if include_removed else "WHERE removed_at IS NULL"
        return self.rows(f"SELECT * FROM containers {where} ORDER BY project, name")

    def container(self, name: str) -> sqlite3.Row | None:
        return self.row("SELECT * FROM containers WHERE name = ?", (name,))

    # ---------------------------------------------------------- image scans
    def image_scan(self, image_id: str) -> sqlite3.Row | None:
        return self.row("SELECT * FROM image_scans WHERE image_id = ?", (image_id,))

    def save_image_scan(self, image_id: str, image_ref: str, os_name: str, eosl: bool,
                        findings: list[Finding]) -> None:
        now = now_iso()
        with self.tx() as db:
            db.execute("DELETE FROM findings WHERE image_id = ?", (image_id,))
            db.executemany(
                "INSERT INTO findings (image_id, vkey, vuln_id, pkg, installed, fixed, severity, title, url, "
                "target, status, kind, kev) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (image_id, f.vkey, f.vuln_id, f.pkg, f.installed, f.fixed, f.severity, f.title, f.url,
                     f.target, f.status, f.kind, int(f.kev))
                    for f in findings
                ],
            )
            db.execute(
                "INSERT INTO image_scans (image_id, image_ref, scanned_at, os, eosl, error, error_at) "
                "VALUES (?, ?, ?, ?, ?, NULL, NULL) ON CONFLICT(image_id) DO UPDATE SET "
                "image_ref = excluded.image_ref, scanned_at = excluded.scanned_at, os = excluded.os, "
                "eosl = excluded.eosl, error = NULL, error_at = NULL",
                (image_id, image_ref, now, os_name, int(eosl)),
            )

    def save_image_scan_error(self, image_id: str, image_ref: str, error: str) -> None:
        with self.tx() as db:
            db.execute(
                "INSERT INTO image_scans (image_id, image_ref, error, error_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(image_id) DO UPDATE SET error = excluded.error, error_at = excluded.error_at",
                (image_id, image_ref, error[:2000], now_iso()),
            )

    def search_findings(self, query: str, limit: int = 200) -> tuple[list[sqlite3.Row], bool]:
        """Funde aller aktuellen Container: ID exakt (auch PYSEC/GHSA hinter dem Link) oder Paketname als Teilwort."""
        query = query.strip()
        upper = query.upper()
        if upper.startswith(("CVE-", "GHSA-", "MAL-", "GO-", "PYSEC-", "SECRET:")):
            where, args = "(UPPER(f.vuln_id) = ? OR UPPER(f.url) LIKE ? ESCAPE '\\')", (
                upper, "%/" + upper.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
        else:
            pattern = query.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where, args = "LOWER(f.pkg) LIKE ? ESCAPE '\\'", (f"%{pattern}%",)
        rows = self.rows(
            "SELECT c.name, c.image_ref, s.os, f.vuln_id, f.pkg, f.installed, f.fixed, f.status, f.severity, f.kev, "
            "f.title, f.url, f.target, f.kind FROM findings f JOIN containers c ON c.image_id = f.image_id "
            "LEFT JOIN image_scans s ON s.image_id = f.image_id "
            f"WHERE c.removed_at IS NULL AND {where} ORDER BY c.name, f.vuln_id LIMIT ?", args + (limit + 1,))
        return rows[:limit], len(rows) > limit

    def findings(self, image_id: str) -> list[Finding]:
        out = []
        for r in self.rows("SELECT * FROM findings WHERE image_id = ?", (image_id,)):
            out.append(Finding(
                vuln_id=r["vuln_id"], pkg=r["pkg"], installed=r["installed"] or "", fixed=r["fixed"] or "",
                severity=r["severity"], title=r["title"] or "", url=r["url"] or "", target=r["target"] or "",
                status=r["status"] or "", kind=r["kind"], kev=bool(r["kev"]),
            ))
        return out

    def counts(self, image_id: str) -> dict:
        result = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0,
                  "fixable": 0, "kev": 0, "malicious": 0, "secrets": 0}
        for r in self.rows(
            "SELECT severity, kind, COUNT(*) AS n, SUM(fixed IS NOT NULL AND fixed != '') AS fx, SUM(kev) AS k "
            "FROM findings WHERE image_id = ? GROUP BY severity, kind",
            (image_id,),
        ):
            if r["kind"] == "malicious-pkg":
                result["malicious"] += r["n"]
                continue
            if r["kind"] == "secret":
                result["secrets"] += r["n"]
            result[r["severity"]] = result.get(r["severity"], 0) + r["n"]
            result["fixable"] += r["fx"] or 0
        # Aktiv ausgenutzte Lücken zählen, nicht Pakete (chromium + chromium-common = 1 Lücke)
        kev = self.row("SELECT COUNT(DISTINCT vuln_id) AS n FROM findings "
                       "WHERE image_id = ? AND kev = 1 AND kind != 'malicious-pkg'", (image_id,))
        result["kev"] = kev["n"] if kev else 0
        return result

    # --------------------------------------------------------- risk accepted
    def risk_accepted(self, container: str) -> sqlite3.Row | None:
        return self.row("SELECT * FROM risk_accepted WHERE container = ?", (container,))

    def risk_accepted_map(self) -> dict[str, sqlite3.Row]:
        return {r["container"]: r for r in self.rows("SELECT * FROM risk_accepted")}

    def set_risk_accepted(self, container: str, accepted: bool, note: str = "") -> None:
        with self.tx() as db:
            if accepted:
                db.execute("INSERT INTO risk_accepted (container, since, note) VALUES (?, ?, ?) "
                           "ON CONFLICT(container) DO UPDATE SET note = excluded.note",
                           (container, now_iso(), note[:200]))
            else:
                db.execute("DELETE FROM risk_accepted WHERE container = ?", (container,))

    # -------------------------------------------------------------- baseline
    def update_baseline(self, container: str, findings: list[Finding], is_relevant) -> BaselineDiff:
        """Vergleicht die aktuellen Findings mit dem, was für diesen Container schon bekannt war.

        Gemeldet wird ein Finding genau dann, wenn es *jetzt* relevant ist und es vorher
        nicht war (neu aufgetaucht, Schweregrad hochgestuft oder neu in der KEV-Liste).
        """
        now = now_iso()
        with self.tx() as db:
            old = {r["vkey"]: r for r in db.execute("SELECT * FROM baseline WHERE container = ?", (container,))}
            current = {f.vkey: f for f in findings}
            new_relevant = []
            for key, f in current.items():
                relevant = is_relevant(f)
                previous = old.get(key)
                if relevant and (previous is None or not previous["relevant"]):
                    new_relevant.append(f)
            new_total = sum(1 for key in current if key not in old)
            resolved_total = sum(1 for key in old if key not in current)
            db.execute("DELETE FROM baseline WHERE container = ?", (container,))
            db.executemany(
                "INSERT INTO baseline (container, vkey, severity, relevant, first_seen) VALUES (?, ?, ?, ?, ?)",
                [
                    (container, key, f.severity, int(is_relevant(f)),
                     old[key]["first_seen"] if key in old else now)
                    for key, f in current.items()
                ],
            )
        new_relevant.sort(key=lambda f: (f.kind != "malicious-pkg", not f.kev, -f.rank, f.vuln_id))
        return BaselineDiff(new_relevant, new_total, resolved_total)

    def first_seen_map(self, container: str) -> dict[str, str]:
        return {r["vkey"]: r["first_seen"] for r in
                self.rows("SELECT vkey, first_seen FROM baseline WHERE container = ?", (container,))}

    # --------------------------------------------------------------- malware
    def add_malware_scan(self, c: ContainerInfo, reason: str, started_at: str, res: MalwareResult) -> None:
        hits = json.dumps([h.__dict__ for h in res.hits], ensure_ascii=False)
        with self.tx() as db:
            db.execute(
                "INSERT INTO malware_scans (container, container_id, image_id, reason, started_at, finished_at, "
                "status, files, bytes, skipped, db_version, hits, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (c.name, c.id, c.image_id, reason, started_at, now_iso(), res.status, res.files, res.bytes,
                 res.skipped, res.db_version, hits, res.error[:2000] if res.error else None),
            )

    def last_malware_scan(self, container: str, successful_only: bool = False) -> sqlite3.Row | None:
        extra = "AND status != 'error'" if successful_only else ""
        return self.row(
            f"SELECT * FROM malware_scans WHERE container = ? {extra} ORDER BY id DESC LIMIT 1", (container,)
        )

    def malware_history(self, container: str, limit: int = 10) -> list[sqlite3.Row]:
        return self.rows("SELECT * FROM malware_scans WHERE container = ? ORDER BY id DESC LIMIT ?",
                         (container, limit))

    @staticmethod
    def malware_hits(row: sqlite3.Row) -> list[MalwareHit]:
        try:
            return [MalwareHit(**h) for h in json.loads(row["hits"] or "[]")]
        except (TypeError, ValueError):
            return []

    # --------------------------------------------------------------- updates
    def set_updates(self, container: str, candidates: list) -> list:
        """Ersetzt die Updates eines Containers. Ergebnis: die Kandidaten, die neu dazugekommen sind."""
        now = now_iso()
        key = lambda c: (c.kind, c.ref, c.digest, c.version)  # noqa: E731
        with self.tx() as db:
            old = {(r["kind"], r["ref"], r["digest"], r["version"]): r for r in
                   db.execute("SELECT * FROM updates WHERE container = ?", (container,))}
            db.execute("DELETE FROM updates WHERE container = ?", (container,))
            db.executemany(
                "INSERT INTO updates (container, kind, ref, digest, version, current_version, major, release_url, "
                "found_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(container, c.kind, c.ref, c.digest, c.version, c.current_version, int(c.major), c.release_url,
                  old[key(c)]["found_at"] if key(c) in old else now) for c in candidates],
            )
        return [c for c in candidates if key(c) not in old]

    def updates(self, container: str | None = None) -> list:
        from .updates import Candidate

        sql = "SELECT * FROM updates" + (" WHERE container = ?" if container else "") + " ORDER BY container, major, kind"
        return [Candidate(r["container"], r["kind"], r["ref"], r["digest"], r["version"], r["current_version"] or "",
                          bool(r["major"]), r["release_url"] or "")
                for r in self.rows(sql, (container,) if container else ())]

    def update_candidate(self, container: str, digest: str):
        return next((c for c in self.updates(container) if c.digest == digest and c.scannable), None)

    def update_scan(self, digest: str) -> sqlite3.Row | None:
        return self.row("SELECT * FROM update_scans WHERE digest = ?", (digest,))

    def start_update_scan(self, digest: str, ref: str) -> None:
        with self.tx() as db:
            db.execute("INSERT INTO update_scans (digest, ref, status, started_at) VALUES (?, ?, 'running', ?) "
                       "ON CONFLICT(digest) DO UPDATE SET ref = excluded.ref, status = 'running', "
                       "started_at = excluded.started_at, finished_at = NULL, error = NULL",
                       (digest, ref, now_iso()))

    def finish_update_scan(self, digest: str, size: int, malware: MalwareResult | None, error: str = "") -> None:
        m = malware or MalwareResult(status="")
        with self.tx() as db:
            db.execute(
                "UPDATE update_scans SET status = ?, finished_at = ?, size = ?, error = ?, malware_status = ?, "
                "malware_files = ?, malware_bytes = ?, malware_skipped = ?, malware_db = ?, malware_hits = ?, "
                "malware_error = ? WHERE digest = ?",
                ("error" if error else "done", now_iso(), size, error[:2000] or None, m.status or None, m.files,
                 m.bytes, m.skipped, m.db_version, json.dumps([h.__dict__ for h in m.hits], ensure_ascii=False),
                 (m.error or "")[:2000] or None, digest))

    def update_scan_malware(self, row: sqlite3.Row) -> MalwareResult:
        try:
            hits = [MalwareHit(**h) for h in json.loads(row["malware_hits"] or "[]")]
        except (TypeError, ValueError):
            hits = []
        return MalwareResult(status=row["malware_status"] or "error", files=row["malware_files"],
                             bytes=row["malware_bytes"], skipped=row["malware_skipped"], hits=hits,
                             db_version=row["malware_db"] or "", error=row["malware_error"] or "")

    def update_scan_for(self, digests) -> sqlite3.Row | None:
        """Fertige Vorab-Prüfung für eines der Digests (RepoDigests eines frisch aktualisierten Images)."""
        digests = list(digests)
        if not digests:
            return None
        marks = ",".join("?" * len(digests))
        return self.row(f"SELECT * FROM update_scans WHERE status = 'done' AND digest IN ({marks}) "
                        "ORDER BY finished_at DESC LIMIT 1", tuple(digests))

    # ----------------------------------------------------------- housekeeping
    def prune(self, removed_days: int = 30, activity_days: int = 90, malware_keep: int = 20) -> None:
        now = datetime.now(timezone.utc)
        removed_cutoff = (now - timedelta(days=removed_days)).isoformat(timespec="seconds")
        activity_cutoff = (now - timedelta(days=activity_days)).isoformat(timespec="seconds")
        with self.tx() as db:
            gone = [r["name"] for r in db.execute(
                "SELECT name FROM containers WHERE removed_at IS NOT NULL AND removed_at < ?", (removed_cutoff,))]
            for name in gone:
                db.execute("DELETE FROM containers WHERE name = ?", (name,))
                db.execute("DELETE FROM baseline WHERE container = ?", (name,))
                db.execute("DELETE FROM malware_scans WHERE container = ?", (name,))
                db.execute("DELETE FROM risk_accepted WHERE container = ?", (name,))
                db.execute("DELETE FROM updates WHERE container = ?", (name,))
            # Scan-Ergebnisse für Images, die kein bekannter Container mehr nutzt
            # Vorab-Prüfungen: behalten, solange das Update noch ansteht, sonst 14 Tage
            update_cutoff = (now - timedelta(days=14)).isoformat(timespec="seconds")
            db.execute("DELETE FROM update_scans WHERE digest NOT IN (SELECT digest FROM updates) "
                       "AND COALESCE(finished_at, started_at) < ?", (update_cutoff,))
            keep = ("(SELECT image_id FROM containers UNION SELECT prev_image_id FROM containers "
                    "WHERE prev_image_id IS NOT NULL UNION SELECT 'update:' || digest FROM update_scans)")
            db.execute(f"DELETE FROM findings WHERE image_id NOT IN {keep}")
            db.execute(f"DELETE FROM image_scans WHERE image_id NOT IN {keep}")
            db.execute(
                "DELETE FROM malware_scans WHERE id NOT IN (SELECT id FROM (SELECT id, ROW_NUMBER() OVER "
                "(PARTITION BY container ORDER BY id DESC) AS rn FROM malware_scans) WHERE rn <= ?)",
                (malware_keep,),
            )
            db.execute("DELETE FROM activity WHERE ts < ?", (activity_cutoff,))
