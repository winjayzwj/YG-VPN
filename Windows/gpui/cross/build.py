"""Build GPUI for Windows from macOS with llvm-mingw, without changing the Cargo registry."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
APP = HERE.parent
CACHE = APP.parent / ".cache"
D3D = "gpui-pre-d3d11-0.3.16"

def renderer():
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    archive = next((home / "registry/cache").glob(f"index.crates.io-*/{D3D}.crate"))
    if hashlib.sha256(archive.read_bytes()).hexdigest() != "12b6dcd2d72f51b62968b5824ffd44bc14ad6de8ee5c4dcf24e35f2d8c72942c":
        raise ValueError("Unexpected GPUI D3D11 archive")
    dest = CACHE / D3D
    with tarfile.open(archive) as files:
        for name in ["Cargo.toml", "LICENSE-APACHE", "src/gpui_d3d11.rs", "src/directx_atlas.rs",
                     "src/directx_devices.rs", "src/directx_renderer.rs", "src/shaders.hlsl"]:
            data = files.extractfile(f"{D3D}/{name}").read()
            if name == "src/directx_renderer.rs":
                src = data.decode()
                start = src.index("    macro_rules! compiled_shader")
                end = src.index("    pub(crate) fn shader_bytes", start)
                data = (src[:start] + (HERE / "compile.rs").read_text() + src[end:]).encode()
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists() or path.read_bytes() != data:
                path.write_bytes(data)
    entries = re.findall(r'compiled_shader!\("(\w+)"\)', (dest / "src/directx_renderer.rs").read_text())
    source = (dest / "src/shaders.hlsl").read_text()
    if len(set(entries)) != 16 or not all(n[:-3] + ("_vertex(" if n.endswith("_vs") else "_fragment(") in source for n in entries):
        raise ValueError("Incompatible GPUI shader set")
    build = dest / "build.rs"
    if not build.exists() or build.read_text() != "fn main() {}\n":
        build.write_text("fn main() {}\n")
    return dest

if __name__ == "__main__":
    for cpu in sys.argv[1:] or ["x86_64", "aarch64"]:
        if cpu not in ("x86_64", "aarch64"):
            raise ValueError("expected x86_64 or aarch64")
        target = cpu + "-pc-windows-gnullvm"
        key = target.upper().replace("-", "_")
        env = dict(os.environ, CARGO_TARGET_DIR=str(CACHE / "target"))
        env["CARGO_TARGET_" + key + "_LINKER"] = cpu + "-w64-mingw32-clang"
        args = ["cargo", "build", "-j", "2", "--release", "--locked", "--offline", "--target", target]
        if not env.get("GPUI_SHADERS_DIR"):
            args.extend(["--config", "paths = " + json.dumps([str(renderer())])])
        subprocess.run(args, check=True, cwd=APP, env=env)
