//! Only the existing, signed YG helper launches privileged cores. We never
//! request system proxy ownership, including at shutdown.
use crate::native::{command, system_path, system_uid};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{self, Stdio},
    sync::atomic::AtomicBool,
    time::Duration,
};

pub const SOCKET: &str = "/var/run/com.winjay.personalvpn.helper.sock";
const LABEL: &str = "com.winjay.personalvpn.helper";
const PLIST: &str = "/Library/LaunchDaemons/com.winjay.personalvpn.helper.plist";
const EXEC: &str = "/Library/PrivilegedHelperTools/com.winjay.personalvpn.helper";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Reply {
    ok: bool,
    running: bool,
    version: Option<String>,
    owner_pid: Option<u32>,
    config_path: Option<PathBuf>,
    pid: Option<u32>,
}
fn request(socket: &Path, msg: Value) -> Result<Reply> {
    let owner = system_uid();
    let meta = fs::symlink_metadata(socket).context("请先到设置启用 TUN 服务")?;
    ensure!(
        meta.file_type().is_socket() && meta.uid() == owner,
        "TUN 服务套接字异常"
    );
    let stream = UnixStream::connect(socket).context("无法连接 TUN 服务，请在设置中启用")?;
    stream.set_read_timeout(Some(Duration::from_secs(14)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut line = Vec::new();
    writeln!(&stream, "{msg}")?;
    BufReader::new(stream.take(65537)).read_until(b'\n', &mut line)?;
    ensure!(
        line.len() <= 65536 && line.ends_with(b"\n"),
        "TUN 服务响应异常"
    );
    let reply: Reply = serde_json::from_slice(&line).context("无法识别 TUN 服务响应")?;
    ensure!(
        reply.ok,
        "TUN 服务拒绝了请求，请检查应用位置、签名和服务版本"
    );
    Ok(reply)
}
pub fn ready() -> Result<String> {
    let ping = request(&system_path(SOCKET), json!({"action":"ping"}))?;
    let v = ping.version.unwrap_or_default();
    ensure!(matches!(v.as_str(), "3" | "4"), "TUN 服务协议不兼容");
    ensure!(!ping.running, "已有 YG 隧道运行中，请先在原客户端断开");
    Ok(v)
}

pub(crate) struct Lease {
    socket: PathBuf,
    config: PathBuf,
    pid: Option<u32>,
    active: bool,
}
impl Lease {
    pub(crate) fn new(config: PathBuf) -> Self {
        Self {
            socket: system_path(SOCKET),
            config,
            pid: None,
            active: false,
        }
    }
    fn owns(&self, reply: &Reply) -> bool {
        reply.running
            && reply.owner_pid == Some(process::id())
            && reply.config_path.as_ref() == Some(&self.config)
            && reply.pid.is_some_and(|p| p > 0)
            && self.pid.is_none_or(|v| Some(v) == reply.pid)
    }
    pub(crate) fn start(
        &mut self,
        bin: &Path,
        dir: &Path,
        control: &Path,
        cancel: &AtomicBool,
    ) -> Result<()> {
        ensure!(control.as_os_str().len() <= 103, "TUN 控制路径过长");
        let status = request(&self.socket, json!({"action":"status"}))?;
        ensure!(!status.running, "已有其他 YG 隧道，未进行切换");
        crate::engine::check_cancel(cancel)?;
        self.active = true;
        let reply = request(
            &self.socket,
            json!({"action":"start","ifIdle":true,"ownerPid":process::id(),"mihomoPath":bin,
            "configPath":self.config,"workDir":dir,"controlSocket":control}),
        )?;
        ensure!(self.owns(&reply), "无法确认隧道归属");
        self.pid = reply.pid;
        Ok(())
    }
    pub(crate) fn exited(&self) -> Result<bool> {
        let state = request(&self.socket, json!({"action":"status"}))?;
        ensure!(
            !state.running || self.owns(&state),
            "隧道归属已变化，请停止上传"
        );
        Ok(!state.running)
    }
    pub(crate) fn stop(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        let state = request(&self.socket, json!({"action":"status"}))?;
        if self.owns(&state) {
            let stopped = request(
                &self.socket,
                json!({"action":"stop","ownerPid":process::id(),"expectedPid":state.pid,"configPath":self.config}),
            )?;
            ensure!(!stopped.running, "隧道仍在运行，请重试断开");
        }
        self.active = false;
        Ok(())
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

// Run only when the user explicitly confirms in Settings. An installed
// service may be bootstrapped but is never overwritten, disabled or removed.
pub fn enable() -> Result<()> {
    let socket = system_path(SOCKET);
    if fs::symlink_metadata(&socket).is_ok() {
        return ready().map(drop);
    }
    let binary = crate::native::bundled("yg-tunnel")?;
    let exists = |p: &str| fs::symlink_metadata(system_path(p)).is_ok();
    let script = match (exists(EXEC), exists(PLIST)) {
        (true, true) => {
            for p in [EXEC, PLIST] {
                let m = fs::symlink_metadata(system_path(p))?;
                ensure!(
                    m.is_file() && m.uid() == system_uid() && m.mode() & 0o022 == 0,
                    "现有服务文件不安全，已取消启用"
                );
            }
            let info = command("/usr/bin/plutil")
                .args(["-extract", "ProgramArguments", "json", "-o", "-"])
                .arg(system_path(PLIST))
                .output()?;
            ensure!(
                info.status.success()
                    && serde_json::from_slice::<Value>(&info.stdout)?
                        == json!([EXEC, "helper-daemon"]),
                "已有服务配置与本版不符，未更改"
            );
            format!(
                "do shell script \"/bin/launchctl bootstrap system {PLIST}\" with prompt \"启用已安装的 YG VPN 后台服务，以创建全局网络隧道。\" with administrator privileges"
            )
        }
        (false, false) => {
            ensure!(binary.is_file(), "请从完整的 YG VPN.app 运行");
            let sig = command("/usr/bin/codesign")
                .args(["-dv"])
                .arg(&binary)
                .output()?;
            let team = String::from_utf8_lossy(&sig.stderr);
            ensure!(
                sig.status.success()
                    && team
                        .lines()
                        .filter_map(|l| l.strip_prefix("TeamIdentifier="))
                        .any(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_alphanumeric())),
                "首次安装需要 Apple 签名版本"
            );
            format!(
                r#"on run argv
set src to quoted form of (item 1 of argv)
set plistData to quoted form of (item 2 of argv)
set cmd to "set -e; /usr/bin/codesign --verify --strict " & src & "; /bin/mkdir -p /Library/PrivilegedHelperTools; test ! -e '{EXEC}'; test ! -e '{PLIST}'; /usr/bin/install -o root -g wheel -m 755 " & src & " {EXEC}; /usr/bin/printf '%s' " & plistData & " > {PLIST}; /bin/chmod 644 {PLIST}; /bin/launchctl bootstrap system {PLIST}"
do shell script cmd with prompt "安装 YG VPN 后台服务，用于启动和停止全局网络隧道。" with administrator privileges
end run"#
            )
        }
        _ => bail!("已有服务安装不完整，未覆盖原文件"),
    };
    let mut proc = command("/usr/bin/osascript")
        .arg("-")
        .arg(binary)
        .arg(include_str!("../helper.plist"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = proc.stdin.take().unwrap().write_all(script.as_bytes());
    ensure!(
        proc.wait()?.success() && sent.is_ok(),
        "管理员授权已取消或服务启动失败"
    );
    for _ in 0..30 {
        if socket.exists() {
            return ready().map(drop);
        }
        std::thread::sleep(Duration::from_millis(100))
    }
    bail!("服务 {LABEL} 尚未响应，请检查 macOS 后台项目")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    fn mock(
        messages: Vec<(&'static str, Value)>,
        socket: &Path,
    ) -> std::thread::JoinHandle<Vec<Value>> {
        let listener = UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            let mut received = vec![];
            for (action, reply) in messages {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(request["action"], action);
                received.push(request);
                writeln!(stream, "{reply}").unwrap();
            }
            received
        })
    }
    fn running(pid: u32) -> Value {
        json!({"running":true,"ok":true,"pid":pid,"configPath":"/fixture/config","ownerPid":process::id()})
    }
    #[test]
    fn guards_are_sent_and_never_request_system_proxy_changes() {
        let d = tempfile::tempdir_in("/private/tmp").unwrap();
        let path = d.path().join("s");
        let idle = json!({"ok":true,"running":false});
        let server = mock(
            vec![
                ("status", idle.clone()),
                ("start", running(7)),
                ("status", running(7)),
                ("stop", idle),
            ],
            &path,
        );
        let mut lease = Lease::new("/fixture/config".into());
        lease.socket = path;
        lease
            .start(
                Path::new("/fixture/core"),
                d.path(),
                &d.path().join("c"),
                &AtomicBool::new(false),
            )
            .unwrap();
        lease.stop().unwrap();
        lease.stop().unwrap();
        let requests = server.join().unwrap();
        assert_eq!(requests[1]["ifIdle"], true);
        assert_eq!(requests[3]["expectedPid"], 7);
        assert_eq!(requests[3]["configPath"], "/fixture/config");
        assert_eq!(requests[3]["ownerPid"], process::id());
    }
    #[test]
    fn other_instances_and_changed_sessions_are_left_alone() {
        let d = tempfile::tempdir_in("/private/tmp").unwrap();
        let path = d.path().join("s");
        let server = mock(vec![("status", running(1)), ("status", running(2))], &path);
        let mut lease = Lease::new("/fixture/config".into());
        lease.socket = path;
        assert!(
            lease
                .start(
                    Path::new("/fixture/core"),
                    d.path(),
                    &d.path().join("c"),
                    &AtomicBool::new(false)
                )
                .is_err()
        );
        lease.active = true;
        lease.pid = Some(1);
        lease.stop().unwrap();
        assert_eq!(server.join().unwrap().len(), 2);
    }
    #[test]
    fn diagnostics_do_not_echo_daemon_output() {
        let d = tempfile::tempdir_in("/private/tmp").unwrap();
        let path = d.path().join("s");
        let server = mock(
            vec![(
                "ping",
                json!({"running":false,"ok":false,"error":"private-output"}),
            )],
            &path,
        );
        let err = request(&path, json!({"action":"ping"}))
            .err()
            .unwrap()
            .to_string();
        assert!(!err.contains("private-output"));
        server.join().unwrap();
    }

    #[test]
    fn startup_requires_a_positive_pid_even_before_the_first_reply_is_observed() {
        let mut lease = Lease::new("/fixture/config".into());
        for pid in [None, Some(0), Some(1), Some(7), Some(u32::MAX)] {
            let mut r: Reply = serde_json::from_value(running(7)).unwrap();
            r.pid = pid;
            for known in [None, Some(1), Some(7)] {
                lease.pid = known;
                assert_eq!(
                    lease.owns(&r),
                    pid.is_some_and(|p| p != 0 && known.unwrap_or(p) == p)
                );
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn ownership_requires_matching_peer_config_and_live_pid(
            pid in 1u32..1000000,
            flags in 0u8..32,
        ) {
            let mut lease = Lease::new("/fixture/config".into());
            lease.pid = Some(pid);
            let mut r: Reply = serde_json::from_value(running(pid)).unwrap();
            if flags & 1 != 0 {
                r.running = false
            }
            if flags & 2 != 0 {
                r.pid = Some(pid + 1)
            }
            if flags & 4 != 0 {
                r.owner_pid = Some(process::id() + 1)
            }
            if flags & 8 != 0 {
                r.config_path = Some("/other".into())
            }
            if flags & 16 != 0 {
                r.pid = None
            }
            proptest::prop_assert_eq!(lease.owns(&r), flags == 0);
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/service.rs"]
mod service_tests;
