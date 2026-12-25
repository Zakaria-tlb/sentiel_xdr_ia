"""Test the real local launcher from a different working directory."""
from pathlib import Path
import os
import queue
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check_launcher(occupied=False):
    blocker = None
    if occupied:
        blocker = socket.socket()
        if os.name != "nt":
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 8001))
        blocker.listen()
    proc = None
    try:
        with tempfile.TemporaryDirectory() as cwd:
            proc = subprocess.Popen(
                [sys.executable, str(ROOT / "start_local.py"), "--no-browser"],
                cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace"
            )
            q = queue.Queue()
            def read_lines():
                for line in proc.stdout:
                    q.put(line)
            threading.Thread(target=read_lines, daemon=True).start()
            deadline = time.monotonic() + 100
            url = None
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    line = q.get(timeout=0.5)
                except queue.Empty:
                    continue
                print(line, end="")
                match = re.search(r"Interface v4 verifiee : (http://127\.0\.0\.1:\d+/\?\S+)", line)
                if match:
                    url = match.group(1)
                    break
            assert url, "No verification marker from the launcher"
            base = url.split("/?")[0]
            if occupied:
                assert not base.endswith(":8001"), "Did not avoid occupied port"
            else:
                assert base.endswith(":8001"), base
            with opener.open(url, timeout=5) as r:
                page = r.read().decode()
                assert r.headers["Cache-Control"] == "no-store"
                analysis = page.split('<section id="analyse"')[1].split('<section id="benchmark"')[0]
                assert 'id="method"' in analysis and 'id="analysis-fp-count"' in analysis
                assert 'id="dataset"' not in analysis and 'id="profile"' not in analysis
                assert 'sentiel-xdr-ia-v4' in page
            with opener.open(base + "/static/app.js?v=4", timeout=5) as r:
                assert r.headers["Cache-Control"] == "no-store"
                js = r.read().decode()
                assert 'const ANALYSIS_DATASET = "official"' in js
                assert 'const ANALYSIS_PROFILE = "soc"' in js
            print("Launcher and correct interface verified:", base)
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if blocker is not None:
            blocker.close()


if __name__ == "__main__":
    check_launcher(occupied=True)
    check_launcher()
