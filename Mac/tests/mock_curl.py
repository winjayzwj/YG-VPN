"""Offline command double for Rust library unit tests. No socket imports."""
import json
import sys
from pathlib import Path

base = Path(sys.argv[1])
assert base.parent == Path("/private/tmp")
args = sys.argv[2:]
assert args[0] == "-q" and "=https" in args and "--location" not in args
assert "--connect-timeout" in args and "--max-time" in args and "--max-filesize" in args


def reply(body, status=200):
    if not isinstance(body, str):
        body = json.dumps(body)
    sys.stdout.write(body+str(status))
    sys.exit(0)


if "--proxy" in args and "--config" not in args:
    assert "--noproxy" in args and "-4" in args
    addr = args[args.index("--proxy") + 1]
    assert not addr or addr.startswith("http://127.0.0.1:")
    assert args[-1] in ("https://api.ipify.org", "https://ipv4.icanhazip.com")
    scene = "local" if addr else "tun"
    site = "first" if "ipify" in args[-1] else "second"
    path = base / f"{scene}-{site}"
    value = path.read_text() if path.exists() else "8.8.4.4"
    if value == "timeout":
        sys.exit(28)
    if value == "fail":
        sys.exit(1)
    print(value)
    sys.exit(0)

assert args[-2:] == ["--config", "-"]
config = {}
for line in sys.stdin:
    name, value = line.rstrip().split(" = ", 1)
    config.setdefault(name, []).append(json.loads(value))
url, = config["url"]
if not url.startswith("https://"):
    sys.exit(1)
if url == "https://sub.example.test/current":
    reply("first.test:80\nsecond.test:443\n")
if url == "https://sub.example.test/bad":
    reply("not an address")
if url == "https://sub.example.test/limit":
    reply("x" * 129)
if url == "https://sub.example.test/unavailable":
    reply("", 503)
sys.exit(1)
