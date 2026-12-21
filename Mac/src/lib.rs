mod account_http;
mod child;
pub mod config;
#[cfg(feature = "desktop")]
#[path = "desktop.rs"]
pub mod desktop;
mod device;
pub mod engine;
pub mod helper;
pub mod library;
pub mod profile;
pub mod sources;
pub mod state;
pub mod storage;

use std::process::Command;

pub(crate) fn https(connect_secs: u8, total_secs: u8, limit: usize) -> Command {
    let mut cmd = native::command("/usr/bin/curl");
    cmd.env_clear()
        .args(["-q", "-sS", "-g", "--proto", "=https"])
        .args(["--connect-timeout", &connect_secs.to_string()])
        .args(["--max-time", &total_secs.to_string()])
        .args(["--max-filesize", &limit.to_string()]);
    cmd
}

#[cfg(not(test))]
mod native;

#[cfg(test)]
#[path = "../tests/support/offline.rs"]
mod native;

#[cfg(test)]
#[path = "../tests/support/tun.rs"]
mod tun_tests;
