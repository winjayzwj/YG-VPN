use crate::profile::Proxy;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Default, Copy, Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Global,
    Apps,
    Local,
}
impl Mode {
    pub const ALL: [Self; 3] = [Self::Global, Self::Apps, Self::Local];
    fn titles(self) -> (&'static str, &'static str) {
        match self {
            Self::Global => ("全局", "全局代理"),
            Self::Apps => ("指定应用", "应用分流"),
            Self::Local => ("本地代理", "本地代理"),
        }
    }
    pub fn label(self) -> &'static str {
        self.titles().0
    }
    pub fn overview(self) -> &'static str {
        self.titles().1
    }
    pub fn tun(self) -> bool {
        self != Self::Local
    }
}
#[derive(Default, Serialize, Deserialize, PartialEq, Clone, Copy)]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub mode: Mode,
    pub port: u16,
    pub apps: Vec<String>,
    pub appearance: Appearance,
    pub accent: usize,
    pub hide_addresses: bool,
    pub reconnect: bool,
    pub keep_in_tray: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Global,
            port: 7897,
            accent: 0,
            apps: vec![],
            appearance: Appearance::System,
            hide_addresses: false,
            reconnect: false,
            keep_in_tray: true,
        }
    }
}
pub fn check_apps(apps: &[String]) -> Result<()> {
    ensure!(
        !apps.is_empty() && apps.len() <= 64,
        "请选择 1–64 个需要代理的应用进程"
    );
    for app in apps {
        ensure!(
            app.len() <= 128
                && !app.trim().is_empty()
                && app == app.trim()
                && !app.chars().any(|c| c.is_control() || ",()/|*".contains(c)),
            "请填写进程名，每行一个，如 Safari"
        );
    }
    Ok(())
}
pub fn check_port(port: u16) -> Result<()> {
    ensure!(
        port >= 1024 && port != 7890,
        "请使用 1024–65535 中的空闲端口，避开 7890"
    );
    Ok(())
}
pub fn compile(node: &Proxy, settings: &Settings) -> Result<Value> {
    let tun = settings.mode.tun();
    let mut proxy = node.data.clone();
    let fields = proxy
        .as_object_mut()
        .context("无法读取节点配置，请重新导入")?;
    ensure!(
        !node.kind().is_empty() && !node.host().is_empty() && node.port() != 0,
        "节点缺少有效的协议、地址或端口"
    );
    fields.insert("name".into(), json!("YG-EXIT"));
    // Single-peer Mihomo derives allowed families from the local addresses.
    let wg = node.kind() == "wireguard";
    if wg && !crate::profile::wg_allows(&node.data, "::/0") {
        fields.remove("ipv6");
    }
    let ipv4_only = node.expected.is_some() || (wg && proxy["ipv6"].is_null());
    let mut rules: Vec<String> = vec![];
    if settings.mode == Mode::Apps {
        check_apps(&settings.apps)?;
        let matches = settings
            .apps
            .iter()
            .map(|n| format!("(PROCESS-NAME,{n})"))
            .collect::<Vec<_>>()
            .join(",");
        rules.push(format!("NOT,((OR,({matches}))),DIRECT"));
    }
    if ipv4_only {
        rules.push("IP-CIDR6,::/0,REJECT,no-resolve".into());
    }
    if !node.udp() {
        rules.push("NETWORK,UDP,REJECT".into());
    }
    // Mihomo may skip a rule if its outbound lacks UDP support.
    let pinned = node.expected.is_some() && settings.mode != Mode::Apps;
    let target = if pinned { "YG-GUARD" } else { "YG-EXIT" };
    rules.extend([format!("MATCH,{target}"), "MATCH,REJECT".into()]);
    let mut config = json!({
        "mode":"rule","log-level":"silent","ipv6":true,"allow-lan":false,"bind-address":"127.0.0.1",
        "find-process-mode":if settings.mode==Mode::Apps{"strict"}else{"off"},
        "profile":{"store-selected":false,"store-fake-ip":false},"geo-auto-update":false,
        "proxies":[proxy],"rules":rules,
        "tun":{"enable":false}
    });
    if pinned {
        config["proxy-groups"] =
            json!([{"name":"YG-GUARD","type":"select","proxies":["YG-EXIT","REJECT"]}]);
    }
    if tun {
        // Keep IPv6 routes captured even when the selected exit is IPv4-only.
        config["tun"] = json!({"enable":true,"auto-route":true,"auto-detect-interface":true,
            "stack":"mixed","strict-route":true,"dns-mode":"native","dns-hijack":["any:53","tcp://any:53"],
            "inet6-address":["fdfe:dcba:9876::1/126"],"mtu":1400});
        config["dns"] = json!({"enable":true,"ipv6":!ipv4_only,"enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16",
            "fake-ip-filter":["+.local","localhost"], "respect-rules":true,
            "default-nameserver":["1.1.1.1","9.9.9.9"],
            "proxy-server-nameserver":["system"],
            "nameserver":[format!("https://1.1.1.1/dns-query#{target}"),format!("https://1.0.0.1/dns-query#{target}")]});
    } else {
        check_port(settings.port)?;
        config["mixed-port"] = json!(settings.port);
    }
    Ok(config)
}
