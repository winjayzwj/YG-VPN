use std::{env, fs, path::PathBuf, process::Command};
fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut avatars = String::from("match path {\n");
    for i in 1..=30 {
        avatars.push_str(&format!("\"A{i:02}.jpg\" => include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"),\"/../account/avatars/A{i:02}.jpg\")) as &[u8],\n"));
    }
    avatars.push_str("_=>return assets::AllAssets.load(path),\n}");
    fs::write(out.join("avatars.rs"), avatars).unwrap();
    println!("cargo:rerun-if-changed=../account/avatars");
    println!("cargo:rerun-if-changed=../packaging/YG-VPN.ico");
    let target = env::var("TARGET").unwrap();
    if target.ends_with("windows-gnullvm") {
        let cpu = target.split('-').next().unwrap();
        let rc = out.join("app.rc");
        let obj = out.join("app.res.o");
        fs::write(&rc, "1 ICON \"YG-VPN.ico\"\n").unwrap();
        let result = Command::new(format!("{cpu}-w64-mingw32-windres"))
            .arg("-I")
            .arg("../packaging")
            .arg("-i")
            .arg(rc)
            .arg("-o")
            .arg(&obj)
            .arg("-O")
            .arg("coff")
            .status()
            .expect("llvm-mingw windres is required");
        assert!(result.success(), "failed to embed Windows app icon");
        println!("cargo:rustc-link-arg={}", obj.display());
    }
}
