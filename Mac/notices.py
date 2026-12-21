"""Build a local list of the locked macOS packages and their license texts."""
import json
from pathlib import Path
import sys

meta = json.load(sys.stdin)
reachable = {n["id"] for n in meta["resolve"]["nodes"]}
seen = {}
for pkg in sorted(meta["packages"], key=lambda p: p["name"]):
    if pkg["id"] not in reachable or not pkg.get("source"):
        continue
    name = pkg["name"] + " " + pkg["version"]
    print(name, " · ", pkg.get("license") or "see license file")
    base = Path(pkg["manifest_path"]).parent
    for entry in sorted(base.iterdir()):
        if (entry.name.upper().startswith(("LICENSE", "COPYING", "NOTICE"))
                and entry.is_file() and not entry.is_symlink() and entry.stat().st_size < 256000):
            text = entry.read_text(errors="replace").strip()
            if text:
                seen.setdefault(text, []).append(name)
for text, names in seen.items():
    print("\n\n" + ", ".join(names) + "\n\n" + text)
