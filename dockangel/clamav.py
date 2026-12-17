"""Malware-Scan von Container-Dateisystemen mit ClamAV.

clamd wird nur für die Dauer eines Scans gestartet (spart ~1 GB RAM im Leerlauf).
Das Dateisystem wird als Tar-Stream aus der Docker API gelesen und jede Datei per
INSTREAM an clamd geschickt – es wird nichts auf die Platte entpackt.
"""

from __future__ import annotations

import fnmatch
import io
import logging
import os
import socket
import struct
import subprocess
import tarfile
import tempfile
import threading
import time
from collections.abc import Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager

from .config import Config
from .i18n import tr
from .models import MalwareHit, MalwareResult
from .util import short_error

log = logging.getLogger(__name__)

CHUNK = 1 << 20


class ScanAborted(Exception):
    """Der Scan wurde abgebrochen, weil sein Ergebnis niemand mehr braucht (Container weg oder neues Image)."""


class ClamAVError(RuntimeError):
    pass


class IterStream(io.RawIOBase):
    """Macht aus einem Iterator von Byte-Blöcken ein lesbares Dateiobjekt."""

    def __init__(self, chunks: Iterable[bytes]):
        self._source = chunks
        self._it: Iterator[bytes] = iter(chunks)
        self._buf = b""
        self._pos = 0

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        while self._pos >= len(self._buf):
            try:
                self._buf = next(self._it)
            except StopIteration:
                return 0
            self._pos = 0
        n = min(len(b), len(self._buf) - self._pos)
        b[:n] = self._buf[self._pos:self._pos + n]
        self._pos += n
        return n

    def close(self) -> None:
        closer = getattr(self._source, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception:  # noqa: BLE001
                pass
        super().close()


class ByteBudget:
    """Begrenzt, wie viele Bytes gleichzeitig im Speicher auf den Scan warten."""

    def __init__(self, limit: int):
        self.limit = limit
        self.used = 0
        self._cv = threading.Condition()

    def acquire(self, n: int) -> int:
        n = min(n, self.limit)
        with self._cv:
            while self.used and self.used + n > self.limit:
                self._cv.wait()
            self.used += n
        return n

    def release(self, n: int) -> None:
        with self._cv:
            self.used -= n
            self._cv.notify_all()


def _clean_path(name: str) -> str:
    if name.startswith("./"):
        name = name[2:]
    path = "/" + name.lstrip("/")
    return path.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


class ClamAV:
    def __init__(self, cfg: Config, socket_path: str | None = None):
        self.cfg = cfg
        tmp = tempfile.gettempdir()
        self.socket_path = socket_path or os.path.join(tmp, "dockangel-clamd.sock")
        self.clamd_conf = os.path.join(tmp, "dockangel-clamd.conf")
        self.freshclam_conf = os.path.join(tmp, "dockangel-freshclam.conf")
        self.temp_dir = os.path.join(cfg.tmp_dir, "clamd")
        self._stamp = os.path.join(cfg.clamav_db_dir, ".dockangel-last-update")
        self._proc: subprocess.Popen | None = None
        self._lock = threading.RLock()
        self._last_update_attempt = 0.0
        self.scan_timeout = 300

    # ------------------------------------------------------------ Konfiguration
    def write_configs(self) -> None:
        os.makedirs(self.cfg.clamav_db_dir, exist_ok=True)
        # clamd schreibt jeden gestreamten Inhalt erst in eine Zwischendatei. Standard ist /tmp, im Container
        # ein kleines tmpfs (64 MB): Bei großen Dateien und mehreren Threads lief es voll, und clamd meldete
        # "No space left on device" statt eines Ergebnisses. Deshalb auf das Daten-Volume.
        os.makedirs(self.temp_dir, exist_ok=True)
        mb = self.cfg.clamav_max_file_mb
        clamd = f"""\
LocalSocket {self.socket_path}
LocalSocketMode 600
FixStaleSocket yes
Foreground yes
LogTime yes
DatabaseDirectory {self.cfg.clamav_db_dir}
TemporaryDirectory {self.temp_dir}
MaxThreads {self.cfg.clamav_threads + 1}
MaxQueue 200
ReadTimeout 300
CommandReadTimeout 30
IdleTimeout 120
StreamMaxLength {mb}M
MaxFileSize {mb}M
MaxScanSize {max(4 * mb, 400)}M
MaxRecursion 17
MaxFiles 10000
ConcurrentDatabaseReload no
Bytecode yes
DetectPUA {"yes" if self.cfg.clamav_detect_pua else "no"}
AlertExceedsMax no
"""
        freshclam = f"""\
DatabaseDirectory {self.cfg.clamav_db_dir}
DatabaseMirror database.clamav.net
DNSDatabaseInfo current.cvd.clamav.net
Foreground yes
LogTime yes
ConnectTimeout 30
ReceiveTimeout 0
Bytecode yes
"""
        for path, content in ((self.clamd_conf, clamd), (self.freshclam_conf, freshclam)):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)

    # ------------------------------------------------------------- Signaturen
    def _db_present(self) -> bool:
        try:
            files = set(os.listdir(self.cfg.clamav_db_dir))
        except FileNotFoundError:
            return False
        return bool({"main.cvd", "main.cld"} & files) and bool({"daily.cvd", "daily.cld"} & files)

    def db_age_hours(self) -> float | None:
        try:
            return (time.time() - os.path.getmtime(self._stamp)) / 3600
        except OSError:
            return None

    def update_db(self, force: bool = False) -> None:
        """Aktualisiert die Signaturen mit freshclam, wenn sie älter als konfiguriert sind."""
        age = self.db_age_hours()
        if not force and self._db_present() and age is not None and age < self.cfg.clamav_db_max_age_hours:
            return
        # Nach einem Fehlschlag nicht sofort wieder anfragen (die ClamAV-Mirrors drosseln sonst)
        if self._db_present() and time.time() - self._last_update_attempt < 3600 and not force:
            return
        self._last_update_attempt = time.time()
        log.info("Updating ClamAV signatures (freshclam) ...")
        try:
            proc = subprocess.run(
                ["freshclam", f"--config-file={self.freshclam_conf}", "--stdout"],
                capture_output=True, text=True, timeout=3600,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            proc = None
            detail = str(exc)
        else:
            detail = "\n".join((proc.stdout + proc.stderr).strip().splitlines()[-6:])
        if proc is not None and proc.returncode in (0, 1) and self._db_present():
            with open(self._stamp, "w", encoding="utf-8") as fh:
                fh.write(str(time.time()))
            log.info("ClamAV signatures up to date")
            if self.running:
                try:
                    self._command(b"RELOAD", timeout=10)
                except OSError:
                    pass
            return
        if self._db_present():
            log.warning("freshclam failed, using existing signatures: %s", detail)
            return
        raise ClamAVError(tr("Keine ClamAV-Signaturen vorhanden und freshclam fehlgeschlagen",
                             "No ClamAV signatures available and freshclam failed") + f": {detail}")

    # ------------------------------------------------------------------- clamd
    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start(self) -> None:
        if self.running:
            return
        try:
            os.unlink(self.socket_path)
        except FileNotFoundError:
            pass
        log.info("Starting clamd (loading signatures takes 20 s to 2 min depending on the hardware) ...")
        t0 = time.monotonic()
        # stdout enthält nur das ausführliche Start-Log; Fehler kommen über stderr
        self._proc = subprocess.Popen(["clamd", f"--config-file={self.clamd_conf}"], stdout=subprocess.DEVNULL)
        deadline = t0 + self.cfg.clamav_start_timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                code = self._proc.returncode
                self._proc = None
                raise ClamAVError(tr(f"clamd ist beim Start abgestürzt (Code {code}) – genug RAM frei?",
                                     f"clamd crashed on start (code {code}) – enough RAM free?"))
            try:
                if self._command(b"PING", timeout=5) == "PONG":
                    log.info("clamd ready after %.0f s (%s)", time.monotonic() - t0, self.db_version())
                    return
            except OSError:
                pass
            time.sleep(2)
        self.stop()
        raise ClamAVError(tr(f"clamd war nach {self.cfg.clamav_start_timeout} s nicht bereit",
                             f"clamd was not ready after {self.cfg.clamav_start_timeout} s"))

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None or proc.poll() is not None:
            return
        try:
            self._command(b"SHUTDOWN", timeout=5)
        except OSError:
            proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.info("clamd stopped")

    @contextmanager
    def session(self):
        with self._lock:
            self.write_configs()
            self.update_db()
            self.start()
            try:
                yield self
            finally:
                if not self.cfg.clamav_keep_running:
                    self.stop()

    # ----------------------------------------------------------- Protokoll
    @staticmethod
    def _recv(sock: socket.socket) -> str:
        data = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if data.endswith(b"\0"):
                break
        return data.rstrip(b"\0").decode("utf-8", "replace").strip()

    def _connect(self, timeout: float) -> socket.socket:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(self.socket_path)
        except OSError:
            sock.close()
            raise
        return sock

    def _command(self, command: bytes, timeout: float = 30) -> str:
        with self._connect(timeout) as sock:
            sock.sendall(b"z" + command + b"\0")
            return self._recv(sock)

    def db_version(self) -> str:
        try:
            return self._command(b"VERSION", timeout=10)
        except OSError:
            return ""

    def scan_bytes(self, data: bytes) -> str:
        with self._connect(self.scan_timeout) as sock:
            try:
                sock.sendall(b"zINSTREAM\0")
                view = memoryview(data)
                for offset in range(0, len(view), CHUNK):
                    part = view[offset:offset + CHUNK]
                    sock.sendall(struct.pack("!L", len(part)))
                    sock.sendall(part)
                sock.sendall(struct.pack("!L", 0))
            except (BrokenPipeError, ConnectionResetError):
                # clamd bricht ab, wenn StreamMaxLength überschritten wird, und schickt vorher eine Meldung
                reply = self._recv(sock)
                if reply:
                    return reply
                raise
            return self._recv(sock)

    # ----------------------------------------------------------------- Scan
    def _ignored(self, path: str, signature: str) -> bool:
        return any(fnmatch.fnmatchcase(signature, p) for p in self.cfg.clamav_ignore_signatures) or any(
            fnmatch.fnmatchcase(path, p) for p in self.cfg.clamav_ignore_paths
        )

    def scan_tar(self, chunks: Iterable[bytes], progress=None, keep_going=None,
                 check_every: float = 30.0) -> MalwareResult:
        """Scannt alle regulären Dateien eines Tar-Streams (z. B. `docker export`).

        ``keep_going`` wird höchstens alle ``check_every`` Sekunden gefragt. Liefert es False, bricht der Scan
        mit ScanAborted ab.
        """
        t0 = time.monotonic()
        next_check = t0 + check_every
        aborted = False
        result = MalwareResult(status="clean", db_version=self.db_version())
        max_bytes = self.cfg.clamav_max_file_mb * 1024 * 1024
        budget = ByteBudget(max(2 * max_bytes, 256 * 1024 * 1024))

        def work(path: str, data: bytes) -> tuple[str, int, str]:
            try:
                return path, len(data), self.scan_bytes(data)
            except OSError as exc:
                return path, len(data), f"ERROR {exc}"

        def collect(fut: Future) -> None:
            path, size, reply = fut.result()
            result.files += 1
            result.bytes += size
            if reply.endswith(" FOUND"):
                signature = reply.removeprefix("stream:").removesuffix(" FOUND").strip()
                hit = MalwareHit(path=path, signature=signature, ignored=self._ignored(path, signature))
                result.hits.append(hit)
                log.warning("ClamAV finding%s: %s -> %s", " (ignored)" if hit.ignored else "", path, signature)
            elif reply.endswith(" OK"):
                pass
            elif "size limit" in reply.lower():
                result.skipped += 1
            else:
                result.errors += 1
                log.debug("clamd error for %s: %s", path, reply)
            if progress and result.files % 5000 == 0:
                progress(result.files)

        stream = io.BufferedReader(IterStream(chunks), buffer_size=CHUNK)
        pending: list[Future] = []
        read_error: Exception | None = None
        with ThreadPoolExecutor(max_workers=self.cfg.clamav_threads, thread_name_prefix="clamscan") as pool:
            try:
                with tarfile.open(fileobj=stream, mode="r|") as tar:
                    for member in tar:
                        if keep_going is not None and time.monotonic() >= next_check:
                            next_check = time.monotonic() + check_every
                            if not keep_going():
                                aborted = True
                                break
                        if not member.isreg() or member.size == 0:
                            continue
                        path = _clean_path(member.name)
                        if member.size > max_bytes:
                            result.skipped += 1
                            log.debug("Skipped (larger than %d MB): %s", self.cfg.clamav_max_file_mb, path)
                            continue
                        fh = tar.extractfile(member)
                        data = fh.read() if fh else b""
                        reserved = budget.acquire(len(data))
                        fut = pool.submit(work, path, data)
                        fut.add_done_callback(lambda _f, n=reserved: budget.release(n))
                        pending.append(fut)
                        if len(pending) >= 512:
                            still = []
                            for f in pending:
                                if f.done():
                                    collect(f)
                                else:
                                    still.append(f)
                            pending = still
            except Exception as exc:  # noqa: BLE001 - Lesefehler des Export-Streams
                read_error = exc
            finally:
                stream.close()
            if aborted:
                for f in pending:
                    f.cancel()
                raise ScanAborted()
            for f in pending:
                collect(f)

        result.duration = time.monotonic() - t0
        if read_error is not None:
            result.error = tr("Container-Dateisystem nicht lesbar", "Container filesystem not readable") + f": {short_error(read_error)}"
        elif result.errors > max(10, result.files // 20):
            result.error = tr(f"clamd meldete Fehler bei {result.errors} von {result.files} Dateien",
                              f"clamd reported errors for {result.errors} of {result.files} files")
        # Ein Fund zählt immer – auch wenn der Scan danach abgebrochen ist
        if result.active_hits:
            result.status = "infected"
        elif result.error:
            result.status = "error"
        return result
