//! OS boundaries are fixed at compile time. Production never reads test overrides.
use anyhow::Context;
use std::{path::PathBuf, process::Command};

pub fn command(executable: &str) -> Command {
    Command::new(executable)
}

pub fn system_path(path: &str) -> PathBuf {
    path.into()
}

pub const fn system_uid() -> u32 {
    0
}

pub fn home() -> anyhow::Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("未找到用户目录")
}
pub fn bundled(name: &str) -> std::io::Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name(name))
}

pub(crate) use crate::account_http::send as send_account;
pub(crate) use crate::device::fingerprint as device_fingerprint;
pub(crate) use crate::device::os_version;
pub(crate) use security_framework::passwords::get_generic_password as lookup_device;
pub(crate) const DEVICE_KEY: &str = "ygAuthDeviceFingerprint";
