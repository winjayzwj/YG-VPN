"""Scripted local OS responses. Never run the input as a command."""
from pathlib import Path
import sys

program, base, *args = sys.argv[1:]
root = Path(base)
assert root.parent == Path("/private/tmp")
def read(name, default):
    path = root / name
    return path.read_text() if path.exists() else default

if program == "/usr/sbin/scutil":
    assert args == ["--proxy"]
    answer = read("proxy", "<dictionary> {\n  HTTPEnable : 0\n}")
    if answer == "fail":
        sys.exit(1)
    print(answer)
elif program == "/sbin/route":
    assert args[:2] == ["-n", "get"]
    assert args[-1] in ["1.1.1.1", "208.67.222.222", "2606:4700:4700::1111"]
    assert args[-2] == ("-inet6" if ":" in args[-1] else "-inet")
    started = (root / "started").exists()
    interface = read(args[-1], "utun9") if started else read("before", "en0")
    if interface == "none":
        print("route: not in table", file=sys.stderr)
        sys.exit(1)
    if interface == "unknown":
        print("route: unexpected failure", file=sys.stderr)
        sys.exit(1)
    print("  interface: " + interface)
elif program == "/usr/bin/codesign":
    assert args[0] == "-dv"
    print("TeamIdentifier=" + read("team", "EXAMPLE"), file=sys.stderr)
elif program == "/usr/bin/osascript":
    assert args[0] == "-" and Path(args[1]).parent == root
    assert "helper-daemon" in args[2] and "ProgramArguments" in args[2]
    script = sys.stdin.read()
    assert "administrator privileges" in script
    if "/usr/bin/install" in script:
        assert "set plistData to quoted form of (item 2 of argv)" in script
        assert " & plistData & " in script
    assert "/bin/launchctl bootstrap system" in script
    (root / "requested").write_text(script)
    if read("authorize", "no") != "yes":
        sys.exit(1)
else:
    raise AssertionError("unexpected command")
