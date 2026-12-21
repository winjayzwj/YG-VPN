use crate::{
    child,
    config::{Mode, Settings, compile},
    helper::{self, Lease},
    profile::{Proxy, expected_ip},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{
    fs,
    io::{Error as IoError, ErrorKind, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::Child,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

pub(crate) fn check_cancel(cancel: &AtomicBool) -> Result<()> {
    ensure!(!cancel.load(Ordering::Acquire), "已取消连接");
    Ok(())
}
pub fn core_path() -> Result<PathBuf> {
    let mut path = crate::native::bundled("yg-mihomo")?;
    if cfg!(debug_assertions) && !path.is_file() {
        path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Vendor/Mihomo/yg-mihomo");
    }
    ensure!(path.is_file(), "缺少网络核心，请从完整应用打开");
    Ok(path)
}
fn parse_proxy(text: &str) -> Result<bool> {
    let mut active = false;
    for line in text.lines().map(str::trim) {
        let name = line
            .split(|c: char| !c.is_ascii_alphanumeric())
            .next()
            .unwrap_or_default();
        if matches!(
            name,
            "HTTPEnable"
                | "HTTPSEnable"
                | "SOCKSEnable"
                | "ProxyAutoConfigEnable"
                | "ProxyAutoDiscoveryEnable"
        ) {
            match line[name.len()..]
                .trim_start()
                .strip_prefix(':')
                .map(str::trim)
            {
                Some("1") => active = true,
                Some("0") => (),
                _ => bail!("无法获取系统代理状态"),
            }
        }
    }
    Ok(active)
}
pub fn system_proxy(text: &str) -> bool {
    parse_proxy(text).unwrap_or(true)
}
fn proxy_report() -> Result<String> {
    let p = crate::native::command("/usr/sbin/scutil")
        .arg("--proxy")
        .output()?;
    let raw = String::from_utf8(p.stdout)?;
    let data = raw.trim();
    ensure!(
        p.status.success() && data.starts_with("<dictionary> {") && data.ends_with('}'),
        "无法获取系统代理状态"
    );
    Ok(raw)
}

pub fn proxy_in_use() -> Result<bool> {
    parse_proxy(&proxy_report()?)
}

fn guard_tun() -> Result<()> {
    ensure!(
        !proxy_in_use()?,
        "系统代理正在运行。请先手动暂停系统代理，或切换为本地代理模式。"
    );
    Ok(())
}
fn route(host: &str) -> Result<Option<String>> {
    let family = if host.contains(':') {
        "-inet6"
    } else {
        "-inet"
    };
    let p = crate::native::command("/sbin/route")
        .env("LC_ALL", "C")
        .args(["-n", "get", family, host])
        .output()?;
    parse_route(p.status.success(), &p.stdout, &p.stderr)
}
fn parse_route(success: bool, out: &[u8], err: &[u8]) -> Result<Option<String>> {
    if !success {
        let msg = String::from_utf8_lossy(err).to_ascii_lowercase();
        ensure!(
            ["not in table", "network is unreachable", "no route to host"]
                .iter()
                .any(|s| msg.trim().ends_with(s)),
            "无法确认系统路由"
        );
        return Ok(None);
    }
    let mut lines = std::str::from_utf8(out)?
        .lines()
        .filter_map(|l| l.trim().strip_prefix("interface:").map(str::trim));
    let dev = lines.next().context("未找到路由网卡")?;
    ensure!(!dev.is_empty() && lines.next().is_none(), "路由网卡无效");
    Ok(Some(dev.to_owned()))
}
pub fn check_routes(v4: &str, v6: Option<&str>, device: &str) -> Result<()> {
    ensure!(
        device
            .strip_prefix("utun")
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<u32>().is_ok())
            && v4 == device,
        "全局 IPv4 路由未由当前隧道接管"
    );
    ensure!(
        v6.is_none_or(|d| d == device),
        "IPv6 仍有其他出口，已停止验证"
    );
    Ok(())
}
pub fn verify_ip(body: &str, expected: Option<IpAddr>) -> Result<IpAddr> {
    let ip = expected_ip(body)
        .ok()
        .flatten()
        .context("出口检测未返回有效的公网 IPv4")?;
    ensure!(
        expected.is_none_or(|want| ip == want),
        "实际公网 IP 与固定出口不符，暂勿提包"
    );
    Ok(ip)
}
#[derive(Clone, Copy)]
pub struct Egress {
    pub ip: IpAddr,
    pub sites: [Option<IpAddr>; 2],
    pub at: Instant,
    pub ms: u64,
}
impl Egress {
    pub const MAX_AGE: Duration = Duration::from_secs(90);
    pub fn check(sites: [Option<IpAddr>; 2], expected: Option<IpAddr>) -> Result<Self> {
        let ip = sites[0]
            .or(sites[1])
            .context("无法验证出口，请检查代理认证、地址和网络")?;
        ensure!(
            sites.iter().flatten().all(|v| *v == ip),
            "两处检测的公网 IP 不一致，请暂停提包"
        );
        ensure!(
            expected.is_none_or(|want| ip == want),
            "实际公网 IP 与固定出口不符，请暂停提包"
        );
        Ok(Self {
            ip,
            sites,
            at: Instant::now(),
            ms: 0,
        })
    }
    pub fn confirm_path(&self, before: IpAddr) -> Result<()> {
        ensure!(
            self.ip == before,
            "全局出口和代理预检结果不一致，请确认节点是否使用动态 IP"
        );
        Ok(())
    }
    pub fn consistent(&self, expected: Option<IpAddr>, global: bool, age: Duration) -> bool {
        global
            && expected == Some(self.ip)
            && self.sites == [Some(self.ip); 2]
            && age <= Self::MAX_AGE
    }
}
fn query_ip(proxy: Option<u16>, expected: Option<IpAddr>) -> Result<Egress> {
    let addr = proxy
        .map(|port| format!("http://127.0.0.1:{port}"))
        .unwrap_or_default();
    let probe = |url: &str| {
        let mut cmd = crate::https(4, 7, 96);
        cmd.args(["-4", "-f", "--noproxy", "", "--proxy", &addr, url]);
        cmd
    };
    let mut first = probe("https://api.ipify.org");
    let mut second = probe("https://ipv4.icanhazip.com");
    let start = Instant::now();
    let responses = thread::scope(|scope| {
        let a = scope.spawn(move || first.output().ok());
        let b = second.output().ok();
        [a.join().ok().flatten(), b]
    });
    // curl exits with 28 on a timeout. Do not classify a mismatch or
    // authentication failure as transient just because the other site timed out.
    if responses
        .iter()
        .all(|r| r.as_ref().and_then(|v| v.status.code()) == Some(28))
    {
        return Err(IoError::new(ErrorKind::TimedOut, "出口检测超时").into());
    }
    let sites = responses.map(|r| {
        let output = r.filter(|v| v.status.success())?;
        verify_ip(&String::from_utf8_lossy(&output.stdout), None).ok()
    });
    let mut e = Egress::check(sites, expected)?;
    e.ms = start.elapsed().as_millis() as u64;
    Ok(e)
}
fn workdir(parent: &Path) -> Result<TempDir> {
    Ok(tempfile::Builder::new()
        .prefix("ys-")
        .rand_bytes(8)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?)
}
fn feed(child: &mut Child, cfg: &Value, guarded: bool) -> Result<()> {
    let input = child.stdin.as_mut().context("缺少核心输入管道")?;
    serde_json::to_writer(&mut *input, cfg)?;
    if guarded {
        // The watchdog also uses the pipe's lifetime to detect a lost owner.
        input.write_all(b"\n")?;
    } else {
        child.stdin.take();
    }
    Ok(())
}
pub fn validate_core(bin: &Path, cfg: &Value) -> Result<()> {
    let d = workdir(Path::new("/private/tmp"))?;
    let mut child = child::core(bin, d.path())
        .arg("-t")
        .spawn()
        .context("网络核心无法启动")?;
    let written = feed(&mut child, cfg, false);
    let status = child.wait()?;
    ensure!(
        written.is_ok() && status.success(),
        "核心未接受节点配置，请核对协议和参数"
    );
    Ok(())
}

#[derive(Default, Clone, Copy, Debug, Deserialize)]
pub struct Totals {
    #[serde(rename = "downloadTotal", alias = "downTotal")]
    pub download: u64,
    #[serde(rename = "uploadTotal", alias = "upTotal")]
    pub upload: u64,
}

// One HTTP/1.0 stream gives constant-size counters without collecting
// every connection's process name, domain and address on each UI tick.
pub struct Traffic {
    socket: UnixStream,
    pending: Vec<u8>,
    header: bool,
    last: Instant,
}
fn read_pending(reader: &mut impl Read, pending: &mut Vec<u8>) -> Result<()> {
    let mut bytes = [0u8; 1024];
    loop {
        match reader.read(&mut bytes) {
            Ok(0) => bail!("流量监测连接已关闭"),
            Ok(n) => pending.extend_from_slice(&bytes[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
        ensure!(pending.len() <= 64 * 1024, "监测消息过长");
    }
    Ok(())
}
impl Traffic {
    pub fn poll(&mut self) -> Result<Option<Totals>> {
        read_pending(&mut self.socket, &mut self.pending)?;
        let mut latest = None;
        if let Some(end) = self.pending.iter().rposition(|&b| b == b'\n') {
            let complete = &self.pending[..=end];
            if self.header {
                if let Some(body) = header_end(complete)? {
                    self.header = false;
                    latest = last_frame(&complete[body..])?
                }
            } else {
                latest = last_frame(complete)?
            }
            if !self.header {
                self.pending.drain(..=end);
            }
        }
        if latest.is_some() {
            self.last = Instant::now()
        }
        ensure!(self.last.elapsed() < Duration::from_secs(3), "流量监测超时");
        Ok(latest)
    }
}
fn last_frame(data: &[u8]) -> Result<Option<Totals>> {
    data.rsplit(|&b| b == b'\n')
        .find(|s| !s.is_empty())
        .map(serde_json::from_slice)
        .transpose()
        .context("流量计数格式异常")
}
fn header_end(data: &[u8]) -> Result<Option<usize>> {
    let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    ensure!(
        matches!(data.get(..9), Some(b"HTTP/1.0 " | b"HTTP/1.1 "))
            && matches!(
                data.get(9..13),
                Some([b'2', b'0'..=b'9', b'0'..=b'9', b' ' | b'\r'])
            ),
        "核心接口不可用"
    );
    Ok(Some(i + 4))
}

/// The controller can respond before it has applied the listener configuration.
pub fn listeners_ready(conf: &Value, local_port: Option<u16>) -> Result<bool> {
    let tun = conf["tun"]["enable"].as_bool().context("缺少隧道状态")?;
    let mixed = conf["mixed-port"].as_u64().context("缺少本地端口状态")?;
    let target = u64::from(local_port.unwrap_or_default());
    let extra = ["port", "socks-port", "redir-port", "tproxy-port"];
    ensure!(
        conf["allow-lan"] == false
            && conf["mode"] == "rule"
            && extra
                .iter()
                .all(|&key| conf.get(key).is_none_or(|p| p == 0))
            && (mixed == 0 || mixed == target)
            && (!tun || local_port.is_none()),
        "核心的监听范围或路由模式与配置不符"
    );
    Ok(tun == local_port.is_none() && mixed == target)
}

pub enum Verification {
    Online(Egress),
    Blocked(String),
}
enum Owner {
    Local(Child),
    Tun(Lease),
}
pub struct Session {
    owner: Option<Owner>,
    _dir: TempDir,
    socket: PathBuf,
    pub mode: Mode,
    pub port: Option<u16>,
    pub device: String,
    expected: Option<IpAddr>,
    rejected: bool,
    pub started: Instant,
}
impl Session {
    pub fn local(bin: &Path, node: &Proxy, settings: &Settings) -> Result<Self> {
        ensure!(settings.mode == Mode::Local, "本地核心不允许设置路由");
        let cfg = compile(node, settings)?;
        Self::start_local(bin, node, settings, &cfg, &AtomicBool::new(false))
    }

    fn start_local(
        bin: &Path,
        node: &Proxy,
        settings: &Settings,
        cfg: &Value,
        cancel: &AtomicBool,
    ) -> Result<Self> {
        let port = settings.port;
        ensure!(
            node.port() != port
                || !(matches!(node.host(), "localhost" | "::1")
                    || node
                        .host()
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| ip.to_canonical() == std::net::Ipv4Addr::LOCALHOST)),
            "代理入口不能指向自身"
        );
        let dir = workdir(Path::new("/private/tmp"))?;
        let socket = dir.path().join("c");
        // Catch occupied ports before launch. After launch also verify the
        // engine's configured listener and a real TCP connection.
        drop(TcpListener::bind(("127.0.0.1", port)).context("本地端口被占用，请在设置中更换端口")?);
        let guard = crate::native::bundled("yg-guard")?;
        let guarded = guard.is_file();
        // The distribution always includes the dedicated watchdog. A direct
        // child is allowed only for standalone debug / integration tests.
        let mut child = if guarded {
            child::isolated(&guard)
                .arg(bin.canonicalize()?)
                .arg(dir.path())
                .spawn()?
        } else {
            ensure!(cfg!(debug_assertions), "缺少本地连接守护组件");
            child::core(bin, dir.path())
                .arg("-ext-ctl-unix")
                .arg(&socket)
                .spawn()?
        };
        // Ensure drop owns the process even if the input pipe failed.
        let written = feed(&mut child, cfg, guarded);
        let mut s = Self::new(Owner::Local(child), dir, socket, node, settings);
        written?;
        s.wait_ready(cancel)?;
        Ok(s)
    }
    fn new(owner: Owner, dir: TempDir, socket: PathBuf, node: &Proxy, settings: &Settings) -> Self {
        Self {
            owner: Some(owner),
            _dir: dir,
            socket,
            mode: settings.mode,
            port: (!settings.mode.tun()).then_some(settings.port),
            device: String::new(),
            expected: node.expected,
            rejected: false,
            started: Instant::now(),
        }
    }
    fn tun(
        bin: &Path,
        node: &Proxy,
        settings: &Settings,
        cfg: &Value,
        cancel: &AtomicBool,
    ) -> Result<Self> {
        guard_tun()?;
        helper::ready()?;
        let base = crate::storage::base_dir()?;
        let dir = workdir(&base)?;
        let socket = dir.path().join("c");
        // Protocols 3 and 4 require a regular file beneath Application Support.
        // Keep it private and unlink it as soon as the helper has read it.
        let mut config = tempfile::NamedTempFile::new_in(dir.path())?;
        serde_json::to_writer(config.as_file_mut(), cfg)?;
        config.as_file_mut().flush()?;
        let mut lease = Lease::new(config.path().to_owned());
        let before = route("1.1.1.1")?;
        lease.start(bin, dir.path(), &socket, cancel)?;
        config.close()?;
        let mut s = Self::new(Owner::Tun(lease), dir, socket, node, settings);
        let conf = s.wait_ready(cancel)?;
        let claimed = conf["tun"]["device"].as_str().unwrap_or_default();
        for _ in 0..20 {
            check_cancel(cancel)?;
            if let Some(active) = route("1.1.1.1")?
                && Some(&active) != before.as_ref()
                && (claimed.is_empty() || claimed == "utun" || claimed == active)
                && active.starts_with("utun")
            {
                s.device = active;
                break;
            }
            thread::sleep(Duration::from_millis(80));
        }
        s.routes_ok()?;
        Ok(s)
    }
    fn check_owner(&self) -> Result<()> {
        if let Owner::Tun(lease) = self.owner.as_ref().context("会话已结束")? {
            ensure!(!lease.exited()?, "隧道核心已停止");
        }
        Ok(())
    }
    fn pinned(&self) -> bool {
        self.expected.is_some() && self.mode != Mode::Apps
    }
    // A selector does not govern traffic when the core has switched to direct mode.
    fn policy_matches(&self, reject: bool) -> Result<bool> {
        self.check_owner()?;
        let selected = if self.pinned() {
            let target = if reject { "REJECT" } else { "YG-EXIT" };
            self.control::<Value>("/proxies/YG-GUARD")?["now"] == target
        } else {
            !reject
        };
        Ok(selected && listeners_ready(&self.control("/configs")?, self.port)?)
    }
    pub fn routes_ok(&self) -> Result<()> {
        ensure!(self.policy_matches(false)?, "运行中的代理策略已改变");
        if self.mode.tun() {
            guard_tun()?;
            let v6 = route("2606:4700:4700::1111")?;
            for h in ["1.1.1.1", "208.67.222.222"] {
                let v4 = route(h)?.unwrap_or_default();
                check_routes(&v4, v6.as_deref(), &self.device)?
            }
        }
        Ok(())
    }
    pub fn due(&self, manual: bool, since: Duration) -> bool {
        self.mode != Mode::Apps
            && (manual || self.expected.is_some() && since >= Duration::from_secs(60))
    }
    fn observed(&self) -> Result<Egress> {
        ensure!(
            self.mode != Mode::Apps,
            "指定应用模式请在所选应用内复核出口"
        );
        self.routes_ok()?;
        let ip = query_ip(self.port, self.expected)?;
        self.routes_ok()?;
        Ok(ip)
    }
    fn enforce(&mut self, check: Result<Egress>, cancel: &AtomicBool) -> Result<Verification> {
        match check {
            Ok(ip) => Ok(Verification::Online(ip)),
            Err(e) => self.reject(e, cancel).map(Verification::Blocked),
        }
    }
    pub(crate) fn reject(&mut self, error: anyhow::Error, cancel: &AtomicBool) -> Result<String> {
        if !self.pinned() || cancel.load(Ordering::Acquire) {
            return Err(error);
        }
        self.block()
            .context("核验失败，无法确认阻断，系统可能直连")?;
        Ok(error.to_string())
    }
    pub(crate) fn exited(&mut self) -> Result<bool> {
        match &mut self.owner {
            Some(Owner::Tun(lease)) => lease.exited(),
            Some(Owner::Local(child)) => Ok(child.try_wait()?.is_some()),
            None => Ok(true),
        }
    }
    pub fn verify(
        &mut self,
        baseline: Option<IpAddr>,
        cancel: &AtomicBool,
    ) -> Result<Verification> {
        check_cancel(cancel)?;
        if self.rejected {
            self.keep_blocked()?;
            return Ok(Verification::Blocked("出口已阻断，请断开后重连".into()));
        }
        let result = self.observed().and_then(|r| {
            if let Some(ip) = baseline {
                r.confirm_path(ip)?
            }
            Ok(r)
        });
        check_cancel(cancel)?;
        self.enforce(result, cancel)
    }
    pub fn probe(bin: &Path, node: &Proxy) -> Result<Egress> {
        let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
        let settings = Settings {
            mode: Mode::Local,
            port,
            ..Default::default()
        };
        let mut probe = Self::local(bin, node, &settings)?;
        let ip = probe.observed()?;
        probe.stop()?;
        Ok(ip)
    }
    pub fn connect(
        node: &Proxy,
        settings: &Settings,
        cancel: &AtomicBool,
        progress: impl Fn(&'static str),
    ) -> Result<(Self, Verification)> {
        let stage = |message| {
            check_cancel(cancel)?;
            progress(message);
            check_cancel(cancel)
        };
        check_cancel(cancel)?;
        let bin = core_path()?;
        let cfg = compile(node, settings)?;
        if settings.mode.tun() {
            guard_tun()?;
            helper::ready()?;
        }
        validate_core(&bin, &cfg)?;
        check_cancel(cancel)?;
        let (mut session, preflight) = if settings.mode.tun() {
            stage("预检节点出口")?;
            let ip = Self::probe(&bin, node)?;
            stage("正在建立隧道")?;
            (Self::tun(&bin, node, settings, &cfg, cancel)?, Some(ip))
        } else {
            (Self::start_local(&bin, node, settings, &cfg, cancel)?, None)
        };
        let result = if settings.mode == Mode::Apps {
            Verification::Online(preflight.context("缺少节点预检结果")?)
        } else {
            stage("正在核对公网 IP")?;
            session.verify(preflight.map(|p| p.ip), cancel)?
        };
        check_cancel(cancel)?;
        session.started = Instant::now();
        Ok((session, result))
    }
    fn wait_ready(&mut self, cancel: &AtomicBool) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut pause = Duration::from_millis(2);
        while Instant::now() < deadline {
            check_cancel(cancel)?;
            if matches!(self.owner, Some(Owner::Local(_))) {
                ensure!(!self.exited()?, "核心提前退出，请检查代理配置")
            }
            if let Ok(conf) = self.control("/configs")
                && listeners_ready(&conf, self.port)?
                && self
                    .port
                    .is_none_or(|p| TcpStream::connect(("127.0.0.1", p)).is_ok())
            {
                return Ok(conf);
            }
            thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(25));
        }
        Err(IoError::new(ErrorKind::TimedOut, "网络核心或代理端口启动超时").into())
    }
    pub fn blocked(&self) -> Result<bool> {
        self.policy_matches(true)
    }
    pub fn block(&mut self) -> Result<()> {
        ensure!(self.pinned(), "未启用固定 IP 保护");
        self.check_owner()?;
        self.http("PUT", "/proxies/YG-GUARD", r#"{"name":"REJECT"}"#)?;
        self.http("DELETE", "/connections", "")?;
        ensure!(self.blocked()?, "无法确认阻断策略");
        self.rejected = true;
        Ok(())
    }
    pub(crate) fn keep_blocked(&mut self) -> Result<()> {
        if !self.blocked().unwrap_or(false) {
            self.block()
                .context("阻断状态已失效，系统可能直连，请停止提包")?;
        }
        Ok(())
    }
    fn control<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        Ok(serde_json::from_slice(&self.http("GET", path, "")?)?)
    }
    fn open(&self, method: &str, path: &str, body: &str) -> Result<UnixStream> {
        let mut connection = UnixStream::connect(&self.socket)?;
        connection.set_read_timeout(Some(Duration::from_millis(1200)))?;
        connection.set_write_timeout(Some(Duration::from_millis(500)))?;
        let request = format!(
            "{method} {path} HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        connection.write_all(request.as_bytes())?;
        Ok(connection)
    }
    pub fn traffic(&self) -> Result<Traffic> {
        let socket = self.open("GET", "/traffic", "")?;
        socket.set_nonblocking(true)?;
        Ok(Traffic {
            socket,
            pending: Vec::with_capacity(384),
            header: true,
            last: Instant::now(),
        })
    }
    fn http(&self, method: &str, path: &str, body: &str) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        self.open(method, path, body)?
            .take(8 * 1024 * 1024 + 1)
            .read_to_end(&mut data)?;
        ensure!(data.len() <= 8 * 1024 * 1024, "核心响应过大");
        let start = header_end(&data)?.context("核心响应不完整")?;
        Ok(data.split_off(start))
    }
    pub fn totals(&mut self) -> Result<Totals> {
        if matches!(self.owner, Some(Owner::Local(_))) {
            ensure!(!self.exited()?, "本地核心已停止")
        }
        self.control("/connections")
    }
    pub fn stop(&mut self) -> Result<()> {
        match self.owner.as_mut() {
            Some(Owner::Local(c)) => {
                if c.stdin.take().is_some() {
                    c.wait()?;
                } else if c.try_wait()?.is_none() {
                    c.kill()?;
                    c.wait()?;
                }
            }
            Some(Owner::Tun(lease)) => lease.stop()?,
            None => return Ok(()),
        }
        self.owner = None;
        Ok(())
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    fn pair() -> (UnixStream, Traffic) {
        let (writer, socket) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        (
            writer,
            Traffic {
                socket,
                pending: vec![],
                header: true,
                last: Instant::now(),
            },
        )
    }
    proptest! {
        #[test]
        fn traffic_is_independent_of_frame_boundaries(
            up in any::<u64>(),
            down in any::<u64>(),
            chunk in 1usize..130,
        ) {
            let (mut writer, mut stream) = pair();
            let raw = format!(
                "HTTP/1.0 200 OK\r\nX: x\r\n\r\n{{\"downTotal\":9,\"upTotal\":3}}\n{{\"downTotal\":{down},\"upTotal\":{up}}}\n"
            );
            let mut current = None;
            for slice in raw.as_bytes().chunks(chunk) {
                writer.write_all(slice).unwrap();
                current = stream.poll().unwrap().or(current)
            }
            let t = current.unwrap();
            prop_assert_eq!((t.download, t.upload), (down, up));
            prop_assert!(stream.poll().unwrap().is_none());
            drop(writer);
            prop_assert!(stream.poll().is_err());
        }
        #[test]
        fn partial_and_malformed_success_codes_cannot_confirm_a_control_request(
            code in prop::sample::select(vec!["2", "20", "2ab", "2000", "2-0", "200OK"]),
            protocol in prop::sample::select(vec!["1.0", "1.1"]),
        ) {
            let raw = format!("HTTP/{protocol} {code} Invalid\r\n\r\n");
            prop_assert!(header_end(raw.as_bytes()).is_err());
        }

        #[test]
        fn malformed_or_non_success_responses_never_yield_a_sample(code in 300u16..600) {
            let (mut writer, mut stream) = pair();
            write!(
                writer,
                "HTTP/1.1 {code} Error\r\n\r\n{{\"downTotal\":9,\"upTotal\":3}}\n"
            )
            .unwrap();
            prop_assert!(stream.poll().is_err())
        }
    }
    #[test]
    fn retry_interrupted_reads_only_and_report_resets() {
        struct Source(Vec<ErrorKind>);
        impl Read for Source {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(self.0.pop().unwrap().into())
            }
        }
        for next in [ErrorKind::WouldBlock, ErrorKind::ConnectionReset] {
            let mut src = Source(vec![next, ErrorKind::Interrupted]);
            let mut bytes = b"partial".to_vec();
            assert_eq!(
                read_pending(&mut src, &mut bytes).is_ok(),
                next == ErrorKind::WouldBlock
            );
            assert_eq!(bytes, b"partial");
            assert!(src.0.is_empty());
        }
    }
    #[test]
    fn silence_and_excess_input_are_bounded() {
        let (mut w, mut t) = pair();
        t.last = Instant::now() - Duration::from_secs(4);
        assert!(t.poll().is_err());
        t.last = Instant::now();
        for _ in 0..16 {
            w.write_all(&[b'X'; 4096]).unwrap();
            assert!(t.poll().unwrap().is_none())
        }
        w.write_all(b"X").unwrap();
        assert!(t.poll().is_err())
    }
}

#[cfg(test)]
mod session_properties {
    use super::*;
    fn fixture() -> Session {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        Session {
            owner: None,
            socket: dir.path().join("c"),
            _dir: dir,
            mode: Mode::Global,
            port: None,
            device: String::new(),
            expected: None,
            rejected: false,
            started: Instant::now(),
        }
    }

    fn controller(socket: &Path, replies: Vec<Value>) -> thread::JoinHandle<()> {
        use std::{
            io::{BufRead, BufReader},
            os::unix::net::UnixListener,
        };
        let listener = UnixListener::bind(socket).unwrap();
        thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                    line.clear()
                }
                write!(stream, "HTTP/1.0 200 OK\r\n\r\n{reply}").unwrap();
            }
        })
    }

    #[test]
    fn controller_responding_before_listeners_does_not_finish_startup() {
        use serde_json::json;
        for mode in [Mode::Local, Mode::Global, Mode::Apps] {
            for pending in [1, 2, 4] {
                let mut s = fixture();
                s.mode = mode;
                let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
                let port = listener.local_addr().unwrap().port();
                s.port = (mode == Mode::Local).then_some(port);
                let mut responses = vec![
                    json!({"mode":"rule","mixed-port":0, "allow-lan":false, "tun":{"enable":false}});
                    pending
                ];
                let final_config = json!({"mode":"rule","port":0,"socks-port":0,"mixed-port": s.port.unwrap_or_default(), "allow-lan":false, "tun":{"enable": mode.tun()}});
                responses.push(final_config.clone());
                let server = controller(&s.socket, responses);
                assert_eq!(s.wait_ready(&AtomicBool::new(false)).unwrap(), final_config);
                server.join().unwrap();
            }
        }
    }

    #[test]
    fn implicit_listeners_or_an_unknown_routing_mode_never_publish_a_tunnel() {
        use serde_json::json;
        for (key, bad) in [
            ("port", json!(8080)),
            ("socks-port", json!(1080)),
            ("redir-port", json!(6789)),
            ("tproxy-port", json!(9999)),
            ("mixed-port", json!(1)),
            ("mode", json!("direct")),
            ("mode", Value::Null),
            ("allow-lan", json!(true)),
        ] {
            let mut conf =
                json!({"tun":{"enable":true}, "allow-lan":false, "mode":"rule", "mixed-port":0});
            conf[key] = bad;
            let mut s = fixture();
            let server = controller(&s.socket, vec![conf]);
            let result = s.wait_ready(&AtomicBool::new(false));
            server.join().unwrap();
            assert!(result.is_err(), "unexpected {key} was accepted");
        }
    }

    #[test]
    fn mismatched_listener_and_unexpected_network_modes_are_never_ready() {
        use serde_json::json;
        for (port, lan, tun) in [
            (8081, false, false),
            (8080, true, false),
            (8080, false, true),
        ] {
            let mut s = fixture();
            s.mode = Mode::Local;
            s.port = Some(8080);
            let server = controller(
                &s.socket,
                vec![json!({"mode":"rule","mixed-port":port,"allow-lan":lan,"tun":{"enable":tun}})],
            );
            assert!(s.wait_ready(&AtomicBool::new(false)).is_err());
            server.join().unwrap();
        }
    }

    #[test]
    fn only_a_double_timeout_has_the_transient_exit_error_type() {
        use crate::native::setting;
        crate::native::reset();
        let good = "8.8.4.4";
        let bad = "1.1.1.1";
        let pin = Some(good.parse().unwrap());
        let replies = [good, bad, "timeout", "fail", "127.0.0.1"];
        for a in replies {
            for b in replies {
                setting("tun-first", a);
                setting("tun-second", b);
                let result = query_ip(None, pin);
                let sites = [a, b];
                assert_eq!(
                    result.is_ok(),
                    sites.contains(&good) && !sites.contains(&bad)
                );
                match result {
                    Ok(v) => {
                        assert_eq!(v.consistent(pin, true, Duration::ZERO), sites == [good; 2])
                    }
                    Err(e) => assert_eq!(
                        e.downcast_ref::<std::io::Error>().map(std::io::Error::kind),
                        (sites == ["timeout"; 2]).then_some(ErrorKind::TimedOut)
                    ),
                }
            }
        }
    }

    #[test]
    fn local_start_probe_recheck_and_mismatch_use_only_the_test_transport() {
        assert_eq!(crate::https(4, 7, 96).get_program(), "/usr/bin/python3");
        let active = AtomicBool::new(false);
        let bin = core_path().unwrap();
        let mut node = crate::profile::parse("127.0.0.1:1080", "")
            .unwrap()
            .remove(0);
        let good: IpAddr = "8.8.4.4".parse().unwrap();
        let other: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(Session::probe(&bin, &node).unwrap().ip, good);
        for expected in [Some(good), Some(other), None] {
            node.expected = expected;
            let port = TcpListener::bind(("127.0.0.1", 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let settings = Settings {
                mode: Mode::Local,
                port,
                ..Default::default()
            };
            let progress = std::cell::RefCell::new(vec![]);
            let (mut session, status) =
                Session::connect(&node, &settings, &active, |m| progress.borrow_mut().push(m))
                    .unwrap();
            assert_eq!(progress.into_inner(), ["正在核对公网 IP"]);
            if expected == Some(other) {
                assert!(matches!(status, Verification::Blocked(_)));
                assert!(session.blocked().unwrap());
            } else {
                let Verification::Online(report) = status else {
                    panic!("valid local session was blocked")
                };
                assert_eq!(report.sites, [Some(good); 2]);
                assert!(matches!(
                    session.verify(Some(good), &active),
                    Ok(Verification::Online(_))
                ));
                let mismatch = session.verify(Some(other), &active);
                if expected.is_some() {
                    assert!(matches!(mismatch, Ok(Verification::Blocked(_))));
                } else {
                    assert!(mismatch.is_err() && session.block().is_err());
                }
            }
            session.stop().unwrap();
            assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
        }
    }

    #[test]
    fn verification_schedule_is_exact_in_every_mode() {
        let mut s = fixture();
        for mode in [Mode::Local, Mode::Apps, Mode::Global] {
            s.mode = mode;
            for pinned in [false, true] {
                s.expected = pinned.then(|| "8.8.4.4".parse().unwrap());
                assert_eq!(s.pinned(), pinned && mode != Mode::Apps);
                for cancelled in [true, false] {
                    if !s.pinned() || cancelled {
                        let error = s
                            .reject(
                                anyhow::anyhow!("original failure"),
                                &AtomicBool::new(cancelled),
                            )
                            .unwrap_err();
                        assert_eq!(error.to_string(), "original failure");
                    }
                }
                for manual in [false, true] {
                    for ns in [0, 59_999_999_999, 60_000_000_000, 60_000_000_001, u64::MAX] {
                        let due = mode != Mode::Apps && (manual || pinned && ns >= 60_000_000_000);
                        assert_eq!(s.due(manual, Duration::from_nanos(ns)), due);
                    }
                }
            }
        }
    }
    #[test]
    fn verification_never_publishes_an_unconfirmed_fixed_exit() {
        let core = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Vendor/Mihomo/yg-mihomo");
        let a = "8.8.4.4".parse().unwrap();
        let b = "1.1.1.1".parse().unwrap();
        for pinned in [true, false] {
            for observation in [Some(a), Some(b), None] {
                let mut p = crate::profile::parse("127.0.0.1:1080", "")
                    .unwrap()
                    .remove(0);
                p.expected = pinned.then_some(a);
                let port = TcpListener::bind(("127.0.0.1", 0))
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port();
                let settings = Settings {
                    port,
                    mode: Mode::Local,
                    ..Default::default()
                };
                let mut s = Session::local(&core, &p, &settings).unwrap();
                let verdict = s.enforce(
                    Egress::check([observation; 2], p.expected),
                    &AtomicBool::new(false),
                );
                match (pinned, observation) {
                    (true, Some(ip)) if ip == a => {
                        assert!(matches!(verdict, Ok(Verification::Online(_))))
                    }
                    (true, _) => {
                        assert!(matches!(verdict, Ok(Verification::Blocked(_))));
                        assert!(s.blocked().unwrap())
                    }
                    (false, Some(_)) => assert!(matches!(verdict, Ok(Verification::Online(_)))),
                    (false, None) => assert!(verdict.is_err()),
                }
                s.stop().unwrap();
            }
        }
    }
}

#[cfg(test)]
mod route_properties {
    use super::*;
    #[test]
    fn unknown_route_output_is_not_proof_ipv6_is_unavailable() {
        for err in [
            "permission denied",
            "invalid argument",
            "unexpected failure",
            "",
        ] {
            assert!(parse_route(false, b"", err.as_bytes()).is_err());
        }
        for bad in [
            "",
            "gateway: router",
            "interface:   ",
            "interface: utun1\ninterface: utun2",
        ] {
            assert!(parse_route(true, bad.as_bytes(), b"").is_err())
        }
        assert_eq!(
            parse_route(
                false,
                b"",
                b"route: writing to routing socket: not in table\n"
            )
            .unwrap(),
            None
        );
        assert_eq!(
            parse_route(false, b"", b"route: Network is unreachable\n").unwrap(),
            None
        );
    }
    proptest::proptest! {
        #[test]
        fn route_fixture_handles_indentation(number in 0u32..65535, pad in 0usize..18) {
            let device = format!("utun{number}");
            let text = format!(
                "gateway: 127.0.0.1\n{}interface: {device}\n flags: <UP>",
                " ".repeat(pad)
            );
            proptest::prop_assert_eq!(
                parse_route(true, text.as_bytes(), b"").unwrap(),
                Some(device)
            )
        }
    }
}
