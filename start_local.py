"""Launch only the local bundled dashboard, then open its verified version."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import threading
import time
import urllib.request
import webbrowser

ROOT = Path(__file__).resolve().parent
BUILD = "sentiel-xdr-ia-v4"
HOST = "127.0.0.1"
PREFERRED_PORT = 8001


def reserve_port(port: int = PREFERRED_PORT) -> socket.socket:
    """Hold the loopback port until it has been handed to the server."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if os.name == "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((HOST, port))
        except OSError:
            sock.bind((HOST, 0))
        sock.listen(socket.SOMAXCONN)
        return sock
    except BaseException:
        sock.close()
        raise


def wait_for_build(url: str, stop: threading.Event) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 90
    while not stop.is_set() and time.monotonic() < deadline:
        try:
            with opener.open(url + "/api/health", timeout=2) as response:
                health = json.load(response)
            with opener.open(url + "/", timeout=2) as response:
                page = response.read().decode("utf-8")
            if (
                health.get("build") == BUILD
                and health.get("models", {}).get("official") is True
                and f'content="{BUILD}"' in page
            ):
                return True
        except (OSError, ValueError):
            pass
        stop.wait(0.3)
    return False


def open_when_ready(url: str, stop: threading.Event, no_browser: bool) -> None:
    if wait_for_build(url, stop):
        fresh_url = f"{url}/?build={BUILD}&session={time.time_ns()}"
        print(f"\nInterface v4 verifiee : {fresh_url}\n", flush=True)
        if not no_browser:
            try:
                if not webbrowser.open(fresh_url, new=2):
                    print("Ouvre cette adresse manuellement.", flush=True)
            except Exception:
                print("Ouvre cette adresse manuellement.", flush=True)
    elif not stop.is_set():
        print("La version attendue n'a pas pu etre verifiee. Consulte les erreurs du serveur.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-browser", action="store_true", help="Ne pas ouvrir le navigateur (test local).")
    args = parser.parse_args()

    os.chdir(ROOT)
    os.environ.pop("SENTINEL_ARTIFACTS", None)
    import uvicorn
    import app as local_app

    if Path(local_app.__file__).resolve() != ROOT / "app.py":
        raise RuntimeError("Le module app importe ne correspond pas au dossier du projet.")
    if f'content="{BUILD}"' not in (ROOT / "static" / "index.html").read_text(encoding="utf-8"):
        raise RuntimeError("La nouvelle interface est absente : extrais le ZIP complet.")
    with reserve_port() as sock:
        port = sock.getsockname()[1]
        url = f"http://{HOST}:{port}"
        if port != PREFERRED_PORT:
            print(f"Port {PREFERRED_PORT} occupe ; utilisation du port {port}.", flush=True)
        print(f"Dossier servi : {ROOT}\nAdresse locale : {url}", flush=True)
        config = uvicorn.Config(local_app.app, host=HOST, port=port, log_level="info")
        server = uvicorn.Server(config)
        stop = threading.Event()
        threading.Thread(target=open_when_ready, args=(url, stop, args.no_browser), daemon=True).start()
        try:
            server.run(sockets=[sock])
        finally:
            stop.set()


if __name__ == "__main__":
    main()
