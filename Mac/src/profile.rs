//! A source is data. Never pass a subscription's listeners, paths, rules or
//! providers to an elevated engine.
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
};
use uuid::Uuid;

pub const MAX_INPUT: usize = 2 * 1024 * 1024;
pub const MAX_NODES: usize = 1000;
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Protocol {
    #[default]
    Socks5,
    Http,
    Https,
}
impl Protocol {
    pub const ALL: [Self; 3] = [Self::Socks5, Self::Http, Self::Https];
    pub fn label(self) -> &'static str {
        match self {
            Self::Socks5 => "SOCKS5",
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
        }
    }
}
#[derive(Default, Clone)]
pub struct Draft {
    pub name: String,
    pub host: String,
    pub port: String,
    pub protocol: Protocol,
    pub user: String,
    pub password: String,
    pub expected: String,
    pub udp: bool,
}
impl Draft {
    pub fn build(&self) -> Result<Proxy> {
        let host = self.host.trim();
        let port = port(&self.port)?;
        ensure!(
            self.user.is_empty() == self.password.is_empty(),
            "用户名与密码需要同时填写，免认证请都留空"
        );
        ensure!(
            !self.user.contains(':')
                && [&self.user, &self.password]
                    .iter()
                    .all(|s| s.len() <= 255 && !s.chars().any(char::is_control)),
            "认证信息含有不支持的字符或过长"
        );
        let socks = self.protocol == Protocol::Socks5;
        let mut data = json!({"server":host,"port":port,"type":if socks {"socks5"}else{"http"},"udp":socks && self.udp});
        if !self.user.is_empty() {
            data["username"] = json!(self.user);
            data["password"] = json!(self.password);
        }
        if self.protocol == Protocol::Https {
            data["tls"] = json!(true);
        }
        let mut p = Proxy::new(&self.name, data)?;
        p.expected = expected_ip(&self.expected)?;
        Ok(p)
    }
}

pub fn expected_ip(raw: &str) -> Result<Option<IpAddr>> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let ip: Ipv4Addr = raw
        .trim()
        .parse()
        .ok()
        .context("请填写固定的公网 IPv4，或留空自动检测")?;
    ensure!(
        !ip.is_private()
            && !ip.is_link_local()
            && !ip.is_loopback()
            && !ip.is_documentation()
            && !matches!(ip.octets(),
                [0 | 224..=255, ..] | [100, 64..=127, ..] | [198, 18 | 19, ..]
                | [192, 0, 0, 0..=8 | 11..=255] | [192, 88, 99, 2]),
        "固定出口必须是公网 IPv4"
    );
    Ok(Some(IpAddr::V4(ip)))
}
fn clean_host(raw: &str) -> Result<String> {
    let s = raw.trim();
    let h = s
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(s);
    if let Ok(ip) = h.parse::<IpAddr>() {
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast() && ip != IpAddr::V4(Ipv4Addr::BROADCAST),
            "请填写可连接的服务器 IP"
        );
        return Ok(ip.to_string());
    }
    ensure!(
        s.len() <= 253
            && !s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && s.split('.').all(|p| !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')),
        "服务器应为有效 IP 或域名，端口请单独填写"
    );
    Ok(s.to_ascii_lowercase())
}
fn port(s: &str) -> Result<u16> {
    s.trim()
        .parse::<u16>()
        .ok()
        .filter(|&v| v > 0 && s.trim().bytes().all(|b| b.is_ascii_digit()))
        .context("端口范围为 1–65535")
}
pub fn clean_name(name: &str) -> Result<String> {
    let s = name.trim();
    ensure!(
        !s.is_empty()
            && s.chars().count() <= 64
            && !s
                .chars()
                .any(|c| c.is_control()
                    || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')),
        "名称需要 1–64 个可见字符"
    );
    Ok(s.to_owned())
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct Proxy {
    pub id: Uuid,
    pub name: String,
    pub data: Value,
    pub expected: Option<IpAddr>,
    pub favorite: bool,
    pub source: Option<Uuid>,
}
#[derive(PartialEq, Eq)]
pub struct Identity<'a>(&'a Value, Option<Uuid>, Option<IpAddr>);
impl std::hash::Hash for Identity<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let Identity(data, source, pin) = self;
        // Common endpoints need no sorting. Hash all options for authenticated
        // nodes so a shared address does not force a quadratic equality scan.
        let (mut server, mut port) = (None, None);
        if let Some(fields) = data.as_object() {
            for (key, value) in fields {
                match key.as_str() {
                    "server" => server = value.as_str(),
                    "port" => port = value.as_u64(),
                    "type" | "udp" => {}
                    _ => return (data, source, pin).hash(state),
                }
            }
        }
        (server, port, source, pin).hash(state);
    }
}
impl Proxy {
    fn new(name: &str, mut data: Value) -> Result<Self> {
        let host = clean_host(data["server"].as_str().unwrap_or_default())?;
        let name = clean_name(if name.trim().is_empty() { &host } else { name })?;
        data["server"] = json!(host);
        if data["type"] == "wireguard" {
            for key in ["private-key", "public-key"] {
                wg_key(data[key].as_str().unwrap_or_default())?;
            }
            if let Some(value) = data["pre-shared-key"].as_str() {
                wg_key(value)?;
            }
            ensure!(wg_allows(&data, "0.0.0.0/0"), "仅支持全局 WireGuard 节点");
            data["udp"] = json!(true);
        }
        Ok(Self {
            id: Uuid::new_v4(),
            name,
            data,
            expected: None,
            favorite: false,
            source: None,
        })
    }
    pub fn identity(&self) -> Identity<'_> {
        Identity(&self.data, self.source, self.expected)
    }
    pub fn editable(&self) -> bool {
        self.protocol().is_some()
            && self.source.is_none()
            && self.data.as_object().is_some_and(|fields| {
                fields.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "server" | "port" | "type" | "tls" | "udp" | "username" | "password"
                    )
                })
            })
    }
    pub fn host(&self) -> &str {
        self.data["server"].as_str().unwrap_or_default()
    }
    pub fn port(&self) -> u16 {
        self.data["port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .unwrap_or_default()
    }
    pub fn endpoint(&self) -> String {
        if self.host().contains(':') {
            format!("[{}]:{}", self.host(), self.port())
        } else {
            format!("{}:{}", self.host(), self.port())
        }
    }
    pub fn kind(&self) -> &str {
        match self.data["type"].as_str().unwrap_or_default() {
            "http" if self.data["tls"] == true => "https",
            other => other,
        }
    }
    pub fn protocol(&self) -> Option<Protocol> {
        match self.kind() {
            "socks5" => Some(Protocol::Socks5),
            "http" => Some(Protocol::Http),
            "https" => Some(Protocol::Https),
            _ => None,
        }
    }
    pub fn udp(&self) -> bool {
        self.data["udp"] == true && self.data["type"] != "http"
    }
}

fn decode(s: &str) -> Result<String> {
    percent_decode_str(s)
        .decode_utf8()
        .map(|s| s.into_owned())
        .ok()
        .context("链接转义字符无效")
}
fn address(raw: &str, name: &str) -> Result<Proxy> {
    ensure!(
        raw.len() < 4096 && !raw.chars().any(char::is_control),
        "地址过长或存在非法字符"
    );
    let mut d = Draft {
        name: name.to_owned(),
        ..Draft::default()
    };
    if raw
        .split_once(':')
        .is_some_and(|(_, s)| s.starts_with("//"))
    {
        let url = url::Url::parse(raw).ok().context("无法识别代理链接")?;
        d.protocol = match url.scheme() {
            "http" => Protocol::Http,
            "https" => Protocol::Https,
            "socks" | "socks5" | "socks5h" => Protocol::Socks5,
            _ => bail!("支持 SOCKS5、HTTP 和 HTTPS 代理链接"),
        };
        ensure!(
            url.query().is_none() && (url.path().is_empty() || url.path() == "/"),
            "请粘贴代理地址，订阅链接请在订阅页添加"
        );
        if let Some(f) = url.fragment() {
            d.name = decode(f)?;
        }
        d.user = decode(url.username())?;
        d.password = decode(url.password().unwrap_or_default())?;
        d.host = url.host_str().unwrap_or_default().to_string();
        d.port = url.port_or_known_default().unwrap_or_default().to_string();
    } else {
        let (host, rest) = if raw.starts_with('[') {
            raw.split_once("]:").map(|(h, r)| (&h[1..], r))
        } else {
            ensure!(
                raw.parse::<IpAddr>().is_err(),
                "还需要代理端口，IPv6 请写成 [地址]:端口"
            );
            raw.split_once(':')
        }
        .context("还需要代理端口，格式为 IP:端口")?;
        let mut fields = rest.splitn(3, ':');
        d.host = host.to_string();
        d.port = fields.next().unwrap_or_default().to_string();
        d.user = fields.next().unwrap_or_default().to_string();
        d.password = fields.next().unwrap_or_default().to_string();
    }
    d.build()
}
pub(crate) fn wg_allows(data: &Value, route: &str) -> bool {
    data["allowed-ips"]
        .as_array()
        .is_none_or(|ips| ips.iter().any(|ip| ip == route))
}
fn wg_key(v: &str) -> Result<()> {
    ensure!(
        STANDARD
            .decode(v)
            .is_ok_and(|v| v.len() == 32 && v.iter().any(|&n| n != 0)),
        "WireGuard 密钥格式不正确"
    );
    Ok(())
}
fn wg(text: &str, name: &str) -> Result<Proxy> {
    let mut section = "";
    let mut fields = BTreeMap::new();
    let mut addrs = Vec::new();
    let mut allowed = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = match (section, line.to_ascii_lowercase().as_str()) {
                ("", "[interface]") => "interface",
                ("interface", "[peer]") => "peer",
                _ => bail!("仅支持一个 Interface 和一个 Peer 的 WireGuard 配置"),
            };
            continue;
        }
        let (k, v) = line.split_once('=').context("WireGuard 配置缺少等号")?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        match (section, k.as_str()) {
            ("interface", "address") => addrs.extend(v.split(',').map(str::trim)),
            ("peer", "allowedips") => allowed.extend(v.split(',').map(str::trim)),
            ("interface", "dns" | "listenport") => {}
            ("interface", "privatekey" | "mtu")
            | ("peer", "publickey" | "presharedkey" | "endpoint" | "persistentkeepalive") => {
                ensure!(fields.insert(k, v).is_none(), "WireGuard 配置字段重复");
            }
            _ => bail!("配置含有不支持的指令，仅接受标准 WireGuard 单节点配置"),
        }
    }
    let get = |key: &str| {
        fields
            .get(key)
            .copied()
            .ok_or_else(|| anyhow!("WireGuard 缺少 {key}"))
    };
    let endpoint = get("endpoint")?;
    let (host, p) = endpoint.rsplit_once(':').context("Endpoint 缺少端口")?;
    let mut data = json!({"type":"wireguard", "server":host, "port":port(p)?,
        "private-key":get("privatekey")?, "public-key":get("publickey")?});
    if let Some(psk) = fields.get("presharedkey") {
        data["pre-shared-key"] = json!(psk);
    }
    for (input, field) in [
        ("mtu", "mtu"),
        ("persistentkeepalive", "persistent-keepalive"),
    ] {
        if let Some(v) = fields.get(input) {
            data[field] = json!(v.parse::<u16>().ok().context("WireGuard 数值不正确")?)
        }
    }
    for a in addrs {
        let (addr, mask) = a.split_once('/').map_or((a, None), |(h, b)| (h, Some(b)));
        let ip: IpAddr = addr.parse().ok().context("WireGuard 本机地址无效")?;
        let key = if ip.is_ipv4() { "ip" } else { "ipv6" };
        ensure!(
            data[key].is_null()
                && mask.is_none_or(|m| m
                    .parse::<u8>()
                    .is_ok_and(|n| n <= if ip.is_ipv4() { 32 } else { 128 })),
            "WireGuard 地址重复或掩码无效"
        );
        data[key] = json!(ip);
    }
    ensure!(
        data["ip"].is_string() && allowed.contains(&"0.0.0.0/0"),
        "需要 IPv4 地址和允许全局转发的 AllowedIPs"
    );
    if !allowed.contains(&"::/0") {
        data.as_object_mut().unwrap().remove("ipv6");
    }
    data["allowed-ips"] = if data["ipv6"].is_string() {
        json!(["0.0.0.0/0", "::/0"])
    } else {
        json!(["0.0.0.0/0"])
    };
    Proxy::new(name, data)
}

fn plain(v: &Value) -> bool {
    v.as_str().is_some_and(|s| !s.chars().any(char::is_control))
}
fn transport(v: &Value) -> bool {
    v.as_object().is_some_and(|opts| {
        opts.iter().all(|(key, val)| match key.as_str() {
            "path" | "grpc-service-name" | "public-key" | "short-id" | "early-data-header-name" => {
                plain(val)
            }
            "headers" => val.as_object().is_some_and(|h| {
                h.len() == 1
                    && h.iter()
                        .all(|(k, v)| k.eq_ignore_ascii_case("host") && plain(v))
            }),
            _ => false,
        })
    })
}
fn yaml_field(k: &str, v: &Value) -> Result<()> {
    const FLAGS: &str = "udp tls tfo xudp global-padding authenticated-length remote-dns-resolve";
    const TEXT: &str = "username password cipher uuid sni servername obfs obfs-password flow token \
        network client-fingerprint ip ipv6 private-key public-key pre-shared-key packet-encoding \
        congestion-controller udp-relay-mode up down encryption";
    match k {
        "alterId" | "alter-id" | "mtu" | "persistent-keepalive" => {
            ensure!(v.is_u64(), "节点数值字段无效")
        }
        "alpn" | "allowed-ips" | "reserved" | "dns" => ensure!(
            v.as_array()
                .is_some_and(|a| a.len() <= 32 && a.iter().all(|x| x.is_string() || x.is_u64())),
            "节点列表字段无效"
        ),
        "ws-opts" | "grpc-opts" | "reality-opts" => ensure!(transport(v), "传输选项超出支持范围"),
        _ if FLAGS.split_ascii_whitespace().any(|name| name == k) => {
            ensure!(v.is_boolean(), "节点开关格式无效")
        }
        _ if TEXT.split_ascii_whitespace().any(|name| name == k) => ensure!(
            v.as_str().is_some_and(|s| s.len() < 4096) && plain(v),
            "节点属性需要字符串"
        ),
        _ => bail!("节点含有不支持的扩展字段，请检查节点配置"),
    }
    Ok(())
}
fn yaml_node(item: &Value) -> Result<Proxy> {
    let obj = item.as_object().context("节点格式不正确")?;
    let typ = item["type"].as_str().unwrap_or_default();
    const TYPES: &str = "socks5 http trojan ss vless vmess hysteria2 tuic wireguard";
    ensure!(
        TYPES.split_ascii_whitespace().any(|t| t == typ),
        "订阅包含不支持的节点类型"
    );
    let port = match &item["port"] {
        Value::String(s) => port(s)?,
        n => n
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
            .context("端口范围为 1–65535")?,
    };
    let mut data = json!({"type":typ,"server":item["server"],"port":port});
    for (key, val) in obj {
        match key.as_str() {
            "name" | "server" | "type" | "port" => continue,
            "skip-cert-verify" => ensure!(val == false, "仅支持校验证书的节点"),
            k => {
                yaml_field(k, val)?;
                data[key] = val.clone()
            }
        }
    }
    Proxy::new(item["name"].as_str().unwrap_or_default(), data)
}

fn yaml_nodes(items: &[Value]) -> Result<Vec<Proxy>> {
    ensure!(
        (1..=MAX_NODES).contains(&items.len()),
        "配置应含有 1–1000 个节点"
    );
    items
        .iter()
        .enumerate()
        .map(|(i, n)| yaml_node(n).map_err(|e| anyhow!("第 {} 个节点 · {e}", i + 1)))
        .collect()
}
pub(crate) fn package(v: &Value, name: &str) -> Result<Vec<Proxy>> {
    if let Some(items) = v["proxies"].as_array() {
        return yaml_nodes(items);
    }
    ensure!(
        v["version"].is_null() || v["version"] == 1,
        "不支持此节点包版本"
    );
    if v["relay"].is_null()
        && let Some(w) = v["wireGuardConfig"]
            .as_str()
            .filter(|x| !x.trim().is_empty())
    {
        return Ok(vec![wg(w, v["name"].as_str().unwrap_or(name))?]);
    }
    if let Some(raw) = v["extraProxiesYAML"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        let raw = if raw.trim_start().starts_with('-') {
            format!("proxies:\n{raw}")
        } else {
            raw.to_string()
        };
        let extra: Value = serde_yaml_ng::from_str(&raw)
            .ok()
            .context("节点包代理字段无效")?;
        let items = extra["proxies"].as_array().context("缺少代理节点")?;
        return yaml_nodes(items);
    }
    bail!("未找到可用节点，暂不支持仅含中继的配置")
}

pub fn parse(input: &str, name: &str) -> Result<Vec<Proxy>> {
    ensure!(input.len() <= MAX_INPUT, "单次导入不能超过 2 MiB");
    let s = input.trim_start_matches('\u{feff}').trim();
    ensure!(!s.is_empty(), "请先粘贴地址或选择文件");
    if s.lines()
        .any(|v| v.trim().eq_ignore_ascii_case("[interface]"))
    {
        return Ok(vec![wg(s, name)?]);
    }
    if s.starts_with('{') || s.lines().any(|v| v.trim().starts_with("proxies:")) {
        let v: Value = serde_yaml_ng::from_str(s)
            .ok()
            .context("无法解析配置文件，请检查格式和重复字段")?;
        return package(&v, name);
    }
    let lines: Vec<_> = s
        .lines()
        .map(str::trim)
        .filter(|v| !v.is_empty() && !v.starts_with('#'))
        .collect();
    ensure!(
        !lines.is_empty() && lines.len() <= MAX_NODES,
        "一次可导入 1–1000 个节点"
    );
    lines
        .iter()
        .enumerate()
        .map(|(i, l)| {
            address(l, if lines.len() == 1 { name } else { "" })
                .map_err(|e| anyhow!("第 {} 行 · {e}", i + 1))
        })
        .collect()
}
