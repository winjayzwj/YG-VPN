"""Measure the Mac Rust client in a new directory. Requires llvm-tools-preview."""
import argparse
import json
import os
from pathlib import Path
import plistlib
import shutil
from subprocess import check_output, run
import sys

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT.parent / "Vendor/Mihomo/yg-mihomo"


def desktop(out, binary):
    name = "YG Coverage"
    bundle = out / (name + ".app")
    contents = bundle / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "Resources").mkdir()
    home = out / "home"
    home.mkdir()
    plist = plistlib.loads((ROOT / "Info.plist").read_bytes())
    plist.update(CFBundleIdentifier="com.winjay.personalvpn.mac.offline",
                 CFBundleName=name, CFBundleDisplayName=name, CFBundleExecutable=name)
    (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
    shutil.copy2(ROOT.parent / "Assets/YGVPN.icns", contents / "Resources")
    executable = shutil.copy2(binary, contents / "MacOS" / name)
    run(["codesign", "--force", "--sign", "-", "--timestamp=none", bundle], check=True)
    print("仅操作空窗口和菜单栏，⌘Q 退出后统计。不要连接、授权、登录或保存。", flush=True)
    run([executable], env=dict(os.environ, HOME=str(home)), check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for this run")
    parser.add_argument("--window", action="store_true", help="include interactive macOS launch")
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args()
    out = args.output.resolve()
    os.chdir(ROOT)
    tools = Path(check_output(["rustc", "--print", "sysroot"], text=True).strip())
    tools /= "lib/rustlib/aarch64-apple-darwin/bin"
    if not CORE.is_file() or not (tools / "llvm-cov").is_file():
        sys.exit("Prepare the bundled arm64 core and matching rustup llvm-tools-preview first.")
    out.mkdir(parents=True)
    raw, guarded, screens = (out / name for name in ["raw", "guarded", "screens"])
    for d in [raw, guarded, screens]:
        d.mkdir()
    wrapper = out / "instrument"
    with os.fdopen(os.open(wrapper, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700), "w") as script:
        script.write('#!/bin/sh\nexec "$@" -C instrument-coverage\n')
    os.environ.update(CARGO_NET_OFFLINE="true", RUSTC_WORKSPACE_WRAPPER=str(wrapper),
                      LLVM_PROFILE_FILE=str(raw / "%m-%p.profraw"))
    os.environ.setdefault("CARGO_BUILD_JOBS", "2")
    snapshot = {f: f.read_bytes() for f in (ROOT / "src").rglob("*.rs")}
    objects = set()
    binaries = {}
    for task, flags in [("test", ["--all-targets", "--", "--test-threads=1"]), ("build", ["--bins"])]:
        log = out / (task + ".log")
        with log.open("w") as fp:
            run(["cargo", task, "--offline", "--locked", "--all-features", "--message-format=json",
                 *flags], stdout=fp, check=True)
        for line in log.read_text().splitlines():
            if line.startswith("test result:"):
                print(line)
            if line.startswith("{"):
                record = json.loads(line)
                if record.get("executable"):
                    exe = Path(record["executable"])
                    objects.add(exe)
                    binaries[record["target"]["name"]] = exe
    for binary in [binaries["network"], binaries["yg-guard"], CORE]:
        shutil.copy2(binary, guarded / binary.name)
    # The guarded process clears the environment. Capture its default profiles too.
    run([guarded / binaries["network"].name, "--test-threads=1"], cwd=raw, check=True)
    run([sys.executable, ROOT / "tests/orphan.py", binaries["yg-guard"], CORE], cwd=raw, check=True)
    run([binaries["yg-vpn"], "--render-test"], env=dict(os.environ, YG_SCREEN_DIR=str(screens)), check=True)
    if args.window:
        desktop(out, binaries["yg-vpn"])
    if snapshot != {f: f.read_bytes() for f in (ROOT / "src").rglob("*.rs")}:
        sys.exit("source changed while recording")
    data, lcov = out / "mac.profdata", out / "lcov.info"
    run([tools / "llvm-profdata", "merge", "-sparse", *sorted(raw.glob("*.profraw")), "-o", data], check=True)
    with lcov.open("w") as fp:
        run([tools / "llvm-cov", "export", "-format=lcov", "-instr-profile=" + str(data),
             *(x for exe in sorted(objects) for x in ("-object", exe))], stdout=fp, check=True)
    flags = ["--require-complete"] if args.require_complete else []
    check = run([sys.executable, ROOT / "quality/coverage.py", lcov, out, *flags])
    sys.exit(check.returncode)


if __name__ == "__main__":
    main()
