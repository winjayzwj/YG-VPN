"""Build YG's Windows-only routing and path verification changes from the pinned Mihomo archive."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

REVISION = "0455d0d28c4526937380505153e65a843d8612e8"
ARCHIVE_SHA = "186e8fe5efccedeb01a0545fc27eff152ec196d70a9ecc030d5d06f105d3cab9"
VERSION = "v1.19.34-yg.4"


def adapt(src):
    # The bundled patch is relative to the pinned archive, never to the caller's checkout.
    patch = Path(__file__).resolve().with_name("mihomo.patch")
    subprocess.run(["patch", "-p1", "-F", "0", "-f", "-i", str(patch)],
                   cwd=src, check=True, stdout=subprocess.DEVNULL)


def build(cache, os_name, arch, dest, prepare=False):
    archive = cache / "downloads/mihomo-source.zip"
    if hashlib.sha256(archive.read_bytes()).hexdigest() != ARCHIVE_SHA:
        raise ValueError("Unexpected Mihomo source archive")
    env = dict(os.environ, GOOS=os_name, GOARCH=arch, CGO_ENABLED="0", GOWORK="off",
               GOTOOLCHAIN="local", GOENV="off", GOFLAGS="", GOMAXPROCS="2",
               GOPATH=str(cache / "core-path"), GOMODCACHE=str(cache / "core-mod"),
               GOCACHE=str(cache / "core-cache"), GOPROXY="https://proxy.golang.org" if prepare else "off")
    with tempfile.TemporaryDirectory(dir=cache) as work:
        with zipfile.ZipFile(archive) as z:
            z.extractall(work)
        src = Path(work) / ("mihomo-" + REVISION)
        adapt(src)
        if prepare:
            subprocess.run(["go", "list", "-deps", "-mod=readonly", "-tags", "with_gvisor", "."],
                           env=env, cwd=src, stdout=subprocess.DEVNULL, check=True)
            return
        subprocess.run(["go", "build", "-p", "2", "-trimpath", "-buildvcs=false", "-mod=readonly",
                        "-tags", "with_gvisor", "-ldflags", "-s -w -buildid= -X github.com/metacubex/mihomo/constant.Version=" + VERSION,
                        "-o", str(dest.resolve()), "."], env=env, cwd=src, check=True)
