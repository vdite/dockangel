"""Einstiegspunkt: `python -m dockangel [run|scan|status|health|test-notify]`."""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import shutil
import signal
import sys
import threading
import urllib.error
import urllib.request

from . import __version__
from .config import Config, ConfigError

log = logging.getLogger("dockangel")


def _load_config() -> Config:
    try:
        return Config.from_env()
    except ConfigError as exc:
        print(f"Konfigurationsfehler: {exc}", file=sys.stderr)
        sys.exit(2)


def _setup_logging(level: str) -> None:
    logging.basicConfig(level=getattr(logging, level, logging.INFO),
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    for noisy in ("urllib3", "docker"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _prepare_dirs(cfg: Config) -> None:
    for path in (cfg.data_dir, cfg.trivy_cache_dir, cfg.clamav_db_dir, cfg.tmp_dir):
        os.makedirs(path, exist_ok=True)
    # Reste eines abgebrochenen Trivy-Laufs (Image-Exporte) wegräumen
    for entry in os.listdir(cfg.tmp_dir):
        path = os.path.join(cfg.tmp_dir, entry)
        try:
            shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.unlink(path)
        except OSError:
            pass


def cmd_run() -> int:
    cfg = _load_config()
    _setup_logging(cfg.log_level)

    from .clamav import ClamAV
    from .dockerapi import DockerAPI
    from .engine import Engine, Job, scheduler
    from .intel import KEV, OSVMalware
    from .notify import Notifier
    from .state import State
    from .trivy import Trivy
    from .web import serve

    # Datenbank enthält die Zugangsdaten für Pushover/SMTP -> nur für den Dienst lesbar
    os.umask(0o077)
    _prepare_dirs(cfg)
    stop = threading.Event()

    def on_signal(signum, _frame):
        log.info("Signal %s empfangen, fahre herunter ...", signum)
        stop.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    state = State(cfg.db_path)
    trivy = Trivy(cfg)
    clam = ClamAV(cfg)
    clam.write_configs()
    notifier = Notifier(state, cfg.dashboard_url)
    engine = Engine(
        cfg, state, DockerAPI(cfg.docker_host), trivy, clam,
        KEV(cfg.kev_cache, cfg.kev_enabled), OSVMalware(cfg.osv_malware_check), notifier,
    )
    log.info("DockAngel %s startet (%s, CVE-Scan täglich um %s, Malware-Scan bei Updates: %s)",
             __version__, trivy.version(), ", ".join(cfg.vuln_scan_times), "ja" if cfg.malware_on_update else "nein")
    server = serve(cfg, state, engine, notifier, stop)

    events_api = DockerAPI(cfg.docker_host)  # eigene Verbindung für den langlebigen Event-Stream
    if not events_api.wait_until_ready(stop):
        server.shutdown()
        return 0

    def on_container_start(name: str) -> None:
        log.debug("Container gestartet: %s", name)
        engine.submit(Job("reconcile", reason=f"start {name}"))

    threads = [
        threading.Thread(target=engine.run, args=(stop,), name="worker", daemon=True),
        threading.Thread(target=events_api.watch_events, args=(stop, on_container_start), name="events", daemon=True),
        threading.Thread(target=scheduler, args=(engine, cfg, state, stop), name="scheduler", daemon=True),
    ]
    for t in threads:
        t.start()
    stop.wait()
    server.shutdown()
    clam.stop()
    threads[0].join(timeout=5)
    log.info("Beendet")
    return 0


def _api(cfg: Config, method: str, path: str, payload: dict | None = None):
    url = f"http://127.0.0.1:{cfg.dashboard_port}{path}"
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if cfg.dashboard_password:
        token = base64.b64encode(f"{cfg.dashboard_user}:{cfg.dashboard_password}".encode()).decode()
        req.add_header("Authorization", f"Basic {token}")
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - nur localhost
        return json.loads(resp.read())


def cmd_scan(containers: list[str], malware: bool) -> int:
    cfg = _load_config()
    try:
        result = _api(cfg, "POST", "/api/scan", {"targets": containers, "malware": malware})
    except (urllib.error.URLError, OSError) as exc:
        print(f"DockAngel-Dienst nicht erreichbar: {exc}", file=sys.stderr)
        return 1
    what = ", ".join(containers) if containers else "alle Container"
    print(f"Scan eingeplant für {what} (Malware: {'ja' if result.get('malware') else 'nein'}). "
          "Ergebnis kommt per Benachrichtigung und im Dashboard.")
    return 0


def cmd_status() -> int:
    cfg = _load_config()
    try:
        data = _api(cfg, "GET", "/api/status")
    except (urllib.error.URLError, OSError) as exc:
        print(f"DockAngel-Dienst nicht erreichbar: {exc}", file=sys.stderr)
        return 1
    print(f"Status: {data['status']}   letzter Tagesscan: {data.get('last_daily') or '–'}")
    print(f"{'CONTAINER':<32} {'CRIT':>5} {'HIGH':>5} {'MED':>5} {'KEV':>4}  MALWARE")
    for c in data["containers"]:
        n = c["counts"] or {}
        mal = (c["malware"] or {}).get("status", "–")
        print(f"{c['name'][:32]:<32} {n.get('CRITICAL', '–'):>5} {n.get('HIGH', '–'):>5} "
              f"{n.get('MEDIUM', '–'):>5} {n.get('kev', '–'):>4}  {mal}")
    return 0


def cmd_health() -> int:
    port = os.environ.get("DASHBOARD_PORT", "8080").strip() or "8080"
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:  # noqa: S310
            return 0 if resp.status == 200 else 1
    except (urllib.error.URLError, OSError):
        return 1


def cmd_test_notify() -> int:
    cfg = _load_config()
    _setup_logging(cfg.log_level)
    from .notify import LABELS, Notifier
    from .state import State

    notifier = Notifier(State(cfg.db_path), cfg.dashboard_url)
    if not notifier.channels:
        print("Keine Benachrichtigung eingerichtet – im Dashboard unter Einstellungen eintragen.", file=sys.stderr)
        return 1
    results = notifier.test()
    for channel, error in results.items():
        print(f"{LABELS[channel]}: {'gesendet' if not error else 'FEHLER – ' + error}")
    return 0 if not any(results.values()) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dockangel", description="CVE- und Malware-Scanner für Docker-Container")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("run", help="Dienst starten (Standard)")
    p_scan = sub.add_parser("scan", help="Scan sofort anstoßen (im laufenden Dienst)")
    p_scan.add_argument("containers", nargs="*", help="Containernamen (leer = alle)")
    p_scan.add_argument("--malware", action="store_true", help="zusätzlich mit ClamAV auf Malware prüfen")
    sub.add_parser("status", help="Kurzübersicht ausgeben")
    sub.add_parser("health", help="Healthcheck für Docker")
    sub.add_parser("test-notify", help="Testbenachrichtigung senden")
    args = parser.parse_args(argv)

    if args.cmd in (None, "run"):
        return cmd_run()
    if args.cmd == "scan":
        return cmd_scan(args.containers, args.malware)
    if args.cmd == "status":
        return cmd_status()
    if args.cmd == "health":
        return cmd_health()
    if args.cmd == "test-notify":
        return cmd_test_notify()
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
