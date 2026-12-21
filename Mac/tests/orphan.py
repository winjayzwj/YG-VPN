"""Check that losing the GUI process closes a real loopback-only core."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def wait_for(condition):
    until = time.monotonic() + 5
    while time.monotonic() < until:
        if condition():
            return
        time.sleep(0.04)
    raise AssertionError("timed out waiting for the local proxy lifecycle")


def live(port):
    with socket.socket() as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", port)) == 0


def parent(guard, core, root, port):
    config = {"mode": "rule", "bind-address": "127.0.0.1", "allow-lan": False,
              "log-level": "silent", "mixed-port": int(port),
              "tun": {"enable": False}, "rules": ["MATCH,REJECT"]}
    process = subprocess.Popen([guard, core, root], stdin=subprocess.PIPE)
    process.stdin.write(json.dumps(config).encode() + b"\n")
    process.stdin.flush()
    print(process.pid, flush=True)
    sys.stdin.read()


def check_invalid_requests(guard, core):
    with tempfile.TemporaryDirectory(dir="/private/tmp") as root:
        for args, data in [
            ([], b""),
            (["relative", root], b"{}\n"),
            ([core, "relative"], b"{}\n"),
            ([core, root], b"{}"),
            ([core, root], b"x" * (2 * 1024 * 1024 + 1) + b"\n"),
        ]:
            run = subprocess.run([guard, *args], input=data, capture_output=True, timeout=5)
            assert run.returncode > 0 and not run.stdout
        assert not any(Path(root).iterdir()), "invalid request started the core"
        print("PASS · watchdog rejected five invalid requests")


def check_core_dies_first(guard):
    # A short-lived process cannot hold the guard open, even while the parent
    # retains stdin. A large frame forces a broken pipe when the reader exits.
    with tempfile.TemporaryDirectory(dir="/private/tmp") as root:
        for size in (2, 256 * 1024):
            with subprocess.Popen([guard, "/usr/bin/true", root], stdin=subprocess.PIPE) as app:
                app.stdin.write(b" " * size + b"\n")
                app.stdin.flush()
                assert app.wait(timeout=4) == 0
        print("PASS · watchdog released after early core exits")


def check(guard, core, method):
    assert Path(guard).is_file() and Path(core).is_file(), "build the guard and core first"
    with tempfile.TemporaryDirectory(dir="/private/tmp") as root:
        with socket.socket() as tmp:
            tmp.bind(("127.0.0.1", 0))
            port = tmp.getsockname()[1]
        app = subprocess.Popen([sys.executable, __file__, "--owner", guard, core, root, str(port)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            assert int(app.stdout.readline()) > 0
            wait_for(lambda: live(port))
            if method == "EOF":
                app.stdin.close()
            elif method == "SIGTERM":
                app.terminate()
            else:
                app.kill()
            app.wait(timeout=2)
            wait_for(lambda: not live(port))
            print(f"PASS · owner {method} released local listener")
        finally:
            if app.poll() is None:
                app.kill()
                app.wait(timeout=2)


if __name__ == "__main__":
    if sys.argv[1] == "--owner":
        parent(*sys.argv[2:])
    else:
        guard, core = map(os.path.abspath, sys.argv[1:3])
        check_invalid_requests(guard, core)
        check_core_dies_first(guard)
        for method in ("SIGKILL", "SIGTERM", "EOF"):
            check(guard, core, method)
