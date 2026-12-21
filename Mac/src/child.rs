//! Shared by the client and the standalone watchdog. Keep this std-only.
use std::{
    path::Path,
    process::{Command, Stdio},
};

pub fn isolated(bin: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

pub fn core(bin: &Path, dir: &Path) -> Command {
    let mut cmd = isolated(bin);
    cmd.env("HOME", dir).arg("-d").arg(dir).args(["-f", "-"]);
    cmd
}
