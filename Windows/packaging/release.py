#!/usr/bin/env python3
"""Prepare pinned inputs, then package Windows releases serially on Apple Silicon."""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

PKG = Path(__file__).resolve().parent
WIN = PKG.parent
ROOT = WIN.parent
CACHE = WIN / ".cache"
DOWNLOAD = CACHE / "downloads"
TOOLS = CACHE / "tools"
NSIS = TOOLS / "makensis/3.13"
COMMIT = "0455d0d28c4526937380505153e65a843d8612e8"
RELEASE = "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/"
BOTTLE = "02605964f5fb05003331867c10cf89dbfa0bf4eeeca7ee397787a4d8084837ac"
PINS = {
    "amd64.zip": (RELEASE + "mihomo-windows-amd64-v1-v1.19.34.zip", "703e325bfeee582f874b06d054eaae55ab7c194645d1835411685aafa85da5ea"),
    "arm64.zip": (RELEASE + "mihomo-windows-arm64-v1.19.34.zip", "076cb04a21377675bcf009b8d1dd83006ce2464aa537e37bce1faf6d3504f554"),
    "wintun.zip": ("https://www.wintun.net/builds/wintun-0.14.1.zip", "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"),
    "mihomo-source.zip": ("https://codeload.github.com/MetaCubeX/mihomo/zip/" + COMMIT, "186e8fe5efccedeb01a0545fc27eff152ec196d70a9ecc030d5d06f105d3cab9"),
    "makensis.tar.gz": ("https://ghcr.io/v2/homebrew/core/makensis/blobs/sha256:" + BOTTLE, BOTTLE),
}
MACHINE = {"amd64": 0x8664, "arm64": 0xaa64}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fetch(offline):
    DOWNLOAD.mkdir(parents=True, exist_ok=True)
    for name, (url, expected) in PINS.items():
        path = DOWNLOAD / name
        if not path.exists() and not offline:
            headers = []
            if name == "makensis.tar.gz":
                token = subprocess.check_output(["curl", "-fsSL", "https://ghcr.io/token?scope=repository:homebrew/core/makensis:pull&service=ghcr.io"])
                headers = ["-H", "Authorization: Bearer " + json.loads(token)["token"]]
            with tempfile.NamedTemporaryFile(dir=DOWNLOAD) as f:
                subprocess.run(["curl", "--proto", "=https", "--proto-redir", "=https", "-fsSL", "--retry", "2", *headers, url, "-o", f.name], check=True)
                if digest(Path(f.name)) != expected:
                    raise SystemExit("Incorrect SHA-256 from " + url)
                shutil.copyfile(f.name, path)
        if not path.is_file() or digest(path) != expected:
            raise SystemExit("Missing or corrupt pinned input: " + str(path))
    TOOLS.mkdir(exist_ok=True)
    if not (offline and (NSIS / "bin/makensis").is_file()):
        subprocess.run(["tar", "-xzf", DOWNLOAD / "makensis.tar.gz", "-C", TOOLS], check=True)


def extract(archive, member, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(DOWNLOAD / archive) as z, z.open(member) as src, dest.open("wb") as dst:
        shutil.copyfileobj(src, dst)


def check_pe(path, arch):
    data = path.read_bytes()
    if len(data) < 64 or data[:2] != b"MZ":
        raise SystemExit(f"Invalid {arch} PE: {path.name}")
    offset = struct.unpack_from("<I", data, 60)[0]
    if offset + 6 > len(data) or data[offset:offset+4] != b"PE\0\0" or struct.unpack_from("<H", data, offset+4)[0] != MACHINE[arch]:
        raise SystemExit(f"Invalid {arch} PE: {path.name}")


def input_files(arch, payload):
    assets = payload / "assets"
    # Explicitly enumerate every input; the tree includes private provisioned nodes.
    families = ["Ubuntu-Regular.ttf", "Ubuntu-Medium.ttf", "Ubuntu-Bold.ttf",
                "UbuntuMono-Regular.ttf", "UbuntuMono-Bold.ttf", "UFL.txt"]
    files = ["ThirdPartyNotices.txt"]
    files += ["GeoData/" + n for n in ["geosite.dat", "geoip.metadb", "country.mmdb"]]
    files += ["Fonts/" + n for n in families]
    for name in files:
        out = assets / name
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "Assets" / name, out)
    shutil.copyfile(ROOT / "ProxyEngine/ai-policy.json", assets / "ai-policy.json")
    for file in ["YG-VPN.ico", "NOTICE.txt"]:
        shutil.copyfile(PKG / file, assets / file)
    shutil.copyfile(PKG / "maintenance.ps1", payload / "maintenance.ps1")
    with zipfile.ZipFile(DOWNLOAD / (arch + ".zip")) as z:
        members = z.namelist()
        if len(members) != 1 or not re.fullmatch(r"mihomo-windows-[\w-]+\.exe", members[0]):
            raise SystemExit("Unexpected Mihomo archive layout")
    extract(arch + ".zip", members[0], assets / "mihomo.exe")
    extract("wintun.zip", f"wintun/bin/{arch}/wintun.dll", assets / "wintun.dll")
    extract("wintun.zip", "wintun/LICENSE.txt", assets / "licenses/Wintun.txt")
    extract("mihomo-source.zip", f"mihomo-{COMMIT}/LICENSE", assets / "licenses/Mihomo.txt")
    for name in ["mihomo.exe", "wintun.dll"]:
        check_pe(assets / name, arch)


def build(version, arch):
    out = WIN / "dist"
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="package-", dir=CACHE) as temp:
        tmp = Path(temp)
        src = tmp / "src"
        shutil.copytree(WIN, src, ignore=shutil.ignore_patterns(".cache", "dist", "packaging", "*.syso", "*.exe", ".git"))
        payload = tmp / "payload"
        input_files(arch, payload)
        env = dict(os.environ, CGO_ENABLED="0", GOOS="windows", GOARCH=arch, GOWORK="off",
                   GOPATH=str(CACHE / "go-path"), GOENV="off", GOFLAGS="", GOPROXY="off", GOMODCACHE=str(CACHE / "go-mod"), GOTOOLCHAIN="local", GOCACHE=str(CACHE / "go-build"))
        subprocess.run(["go", "mod", "download"], cwd=src, env=env, check=True)
        # The app manifest declares asInvoker, including when opened from Explorer.
        embed_icon(src, arch)
        subprocess.run(["go", "build", "-p", "1", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags",
                        "-H=windowsgui -buildid= -X main.version=" + version, "-o", payload / "YG-VPN.exe", "."],
                       cwd=src, env=env, check=True)
        check_pe(payload / "YG-VPN.exe", arch)
        metadata = subprocess.check_output(["go", "version", "-m", payload / "YG-VPN.exe"], text=True)
        for line in metadata.splitlines():
            fields = line.strip().split()
            if fields[:1] != ["dep"]:
                continue
            module, revision = fields[1:3]
            mod = json.loads(subprocess.check_output(["go", "mod", "download", "-json", module+"@"+revision],
                                                     cwd=src, env=env, text=True))
            moddir = Path(mod["Dir"])
            legal = [p for p in moddir.iterdir() if p.is_file() and p.name.upper().startswith(("LICENSE", "COPYING", "NOTICE"))]
            if not legal:
                raise SystemExit("No redistribution notice found for " + module)
            dest = payload / "assets/licenses/Go" / (module + "@" + revision)
            dest.mkdir(parents=True, exist_ok=True)
            for notice in legal:
                shutil.copyfile(notice, dest / notice.name)
        (payload / "architecture.txt").write_text(arch + "\n", encoding="ascii")
        inventory = sorted(p.relative_to(payload).as_posix() for p in payload.rglob("*"))
        (payload / "installed-files.txt").write_text("\n".join([*inventory, "installed-files.txt"]) + "\n", encoding="utf-8")
        name = "YG-VPN-Windows-" + arch + "-Setup.exe"
        subprocess.run([NSIS / "bin/makensis", "-NOCONFIG", "-V2", "-DARCH=" + arch, "-DVERSION=" + version,
                        "-DPAYLOAD=" + str(payload), "-DOUTPUT=" + str(tmp / name), PKG / "setup.nsi"],
                       env=dict(os.environ, NSISDIR=str(NSIS / "share/nsis")), check=True)
        os.replace(tmp / name, out / name)
        print(digest(out / name), name, flush=True)


def embed_icon(src, arch):
    # One standard COFF .rsrc section, with image-relative relocations to its
    # section symbol. Go's internal Windows linker consumes this directly.
    ico = (PKG / "YG-VPN.ico").read_bytes()
    count = struct.unpack_from("<H", ico, 4)[0]
    group = bytearray(ico[:6])
    items = []
    for i in range(count):
        pos = 6 + i*16
        size, offset = struct.unpack_from("<II", ico, pos+8)
        group += ico[pos:pos+12] + struct.pack("<H", i+1)
        items.append(ico[offset:offset+size])
    resources = {3: items, 14: [bytes(group)], 24: [(PKG / "app.manifest").read_bytes()]}
    data = bytearray()
    relocations = []

    def directory(entries):
        position = len(data)
        data.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries)))
        for key in entries:
            data.extend(struct.pack("<II", key, 0))
        return [position + 20 + 8*i for i in range(len(entries))]

    def point(field, child=False):
        struct.pack_into("<I", data, field, len(data) | (0x80000000 if child else 0))

    type_fields = directory(resources)
    for field, blobs in zip(type_fields, resources.values()):
        point(field, child=True)
        icon_fields = directory(range(1, len(blobs)+1))
        for icon_field, blob in zip(icon_fields, blobs):
            point(icon_field, child=True)
            language, = directory([1033])
            point(language)
            relocations.append(len(data))
            data.extend(struct.pack("<IIII", len(data)+16, len(blob), 0, 0))
            data.extend(blob)
            data.extend(bytes(-len(data) % 4))
    reloc_type = {"amd64": 3, "arm64": 2}[arch]  # ADDR32NB
    reloc = b"".join(struct.pack("<IIH", pos, 0, reloc_type) for pos in relocations)
    start = 20 + 40
    symbol_pos = start + len(data) + len(reloc)
    header = struct.pack("<HHIIIHH", MACHINE[arch], 1, 0, symbol_pos, 1, 0, 0)
    section = struct.pack("<8sIIIIIIHHI", b".rsrc", 0, 0, len(data), start, start+len(data),
                          0, len(relocations), 0, 0x40300040)
    symbol = struct.pack("<8sIhHBB", b".rsrc", 0, 1, 0, 3, 0)
    (src / f"brand_windows_{arch}.syso").write_bytes(header + section + data + reloc + symbol + struct.pack("<I", 4))


def write_channel(version, notes, force_update):
    out = WIN / "dist"
    channel = out / "channel"
    channel.mkdir(exist_ok=True)
    assets = {}
    with tempfile.TemporaryDirectory(dir=channel) as tmp:
        stage = Path(tmp)
        packages = []
        for arch in MACHINE:
            exe = out / f"YG-VPN-Windows-{arch}-Setup.exe"
            if not 0 < exe.stat().st_size <= 512 << 20:
                raise SystemExit(f"Invalid installer size: {exe.name}")
            dest = stage / f"YG-VPN-Windows-v{version}-{arch}.zip"
            sha = hashlib.sha256()
            size = 0
            with zipfile.ZipFile(dest, "w") as archive, exe.open("rb") as src:
                with archive.open(zipfile.ZipInfo(exe.name), "w") as member:
                    while chunk := src.read(1024 * 1024):
                        member.write(chunk)
                        sha.update(chunk)
                        size += len(chunk)
            assets[arch] = {"sha256": sha.hexdigest(), "size": size}
            packages.append(dest)
        manifest = {"platform": "windows", "version": version, "notes": notes,
                    "forceUpdate": force_update, "assets": assets}
        data = json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(data) >= 65536:
            raise SystemExit("release.json must be under 64 KiB")
        index = stage / "YG-VPN-Windows-Channel.zip"
        version_manifest = stage / f"YG-VPN-Windows-v{version}-release.json"
        version_manifest.write_bytes(data)
        with zipfile.ZipFile(index, "w") as archive:
            archive.writestr(zipfile.ZipInfo("release.json"), data)
        for src in [*packages, version_manifest, index]:
            os.replace(src, channel / src.name)
            print("channel/" + src.name, flush=True)


def write_acceptance_files():
    out = WIN / "dist"
    script = out / "accept-windows.ps1"
    shutil.copyfile(PKG / script.name, script)
    files = [out / f"YG-VPN-Windows-{arch}-Setup.exe" for arch in MACHINE] + [script]
    lines = [f"{digest(path)}  {path.name}" for path in files]
    (out / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "package"])
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--arch", choices=["all", *MACHINE], default="all")
    parser.add_argument("--notes", default="")
    parser.add_argument("--force-update", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){2}", args.version) or max(map(int,args.version.split("."))) > 65535:
        parser.error("version must be a numeric Windows major.minor.patch (each <= 65535)")
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        parser.error("the pinned NSIS host tool requires Apple Silicon macOS")
    fetch(offline=args.action == "package")
    for arch in MACHINE if args.arch == "all" else [args.arch]:
        if args.action == "package":
            build(args.version, arch)
        else:
            with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
                input_files(arch, Path(tmp))
            print(f"verified {arch} inputs")
    if args.action == "package" and args.arch == "all":
        write_channel(args.version, args.notes, args.force_update)
        write_acceptance_files()
    if args.action == "prepare":
        # Resolve modules in a private module copy so preparation never edits go.sum.
        with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
            for name in ["go.mod", "go.sum"]:
                shutil.copyfile(WIN / name, Path(tmp) / name)
            existing = Path(subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip())
            proxy = (existing / "cache/download").as_uri() + ",https://proxy.golang.org"
            subprocess.run(["go", "mod", "download"], cwd=tmp, check=True,
                           env=dict(os.environ, GOWORK="off", GOPROXY=proxy, GOPATH=str(CACHE / "go-path"),
                                    GOTOOLCHAIN="local", GOMODCACHE=str(CACHE / "go-mod")))
        print("prepared module cache; packaging is offline")


if __name__ == "__main__":
    main()
