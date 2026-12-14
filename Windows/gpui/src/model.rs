use serde_json::{Value, json};
use std::collections::VecDeque;

pub fn string<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
pub fn on(v: &Value, k: &str) -> bool {
    v[k].as_bool().unwrap_or(false)
}
pub fn num(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or(0)
}
pub fn clock(s: u64) -> String {
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}
pub fn units(bytes: u64) -> (String, &'static str) {
    let mut amount = bytes as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if amount < 1024. || unit == "TB" {
            return (
                if unit == "B" {
                    bytes.to_string()
                } else {
                    format!("{amount:.2}")
                },
                unit,
            );
        }
        amount /= 1024.;
    }
    unreachable!()
}
pub fn protocol(s: &Value) -> String {
    if let Some(proto) = s["protocols"]
        .as_array()
        .and_then(|ps| ps.first())
        .and_then(Value::as_str)
    {
        return proto.into();
    }
    match string(s, "format") {
        "conf" => "WireGuard",
        "yaml" => "Clash",
        "ygnode" => "YG Node",
        _ => "—",
    }
    .into()
}
pub const SOURCES: [&str; 4] = ["全部", "账号同步", "远程订阅", "本地导入"];
pub fn source_kind(s: &Value) -> usize {
    if string(s, "kind") == "node" || string(s, "kind") == "cloud" {
        1
    } else if on(s, "remote") || string(s, "kind") == "url" {
        2
    } else {
        3
    }
}
pub fn takeover(tun: bool, enabled: bool) -> Value {
    if tun {
        json!({"tunEnabled":enabled})
    } else {
        json!({"systemProxyEnabled":enabled})
    }
}
pub fn health(st: &Value) -> (&'static str, &'static str) {
    if !on(st, "running") {
        return match string(st, "phase") {
            "failed" => ("连接失败", "异常"),
            "starting" => ("连接中", "启动中"),
            _ => ("未连接", "未连接"),
        };
    }
    match string(&st["evidence"], "reason") {
        "network_unavailable" => return ("等待网络", "网络不可用"),
        "direct_selection" => return ("策略直连", "策略组直连"),
        "route_unknown" | "route_changed" => return ("路径待确认", "出口未验证"),
        _ => (),
    }
    match string(st, "health") {
        "healthy" if on(st, "exitVerified") => match string(st, "label") {
            "已连接" => ("已连接", "出口已验证"),
            "直连模式" => ("直连模式", "仅验证节点"),
            "代理已让出" => ("代理已让出", "仅本地代理"),
            _ => ("仅本地代理", "仅本地代理"),
        },
        "degraded" => ("网络波动", "出口未验证"),
        "unreachable" => ("网络异常", "不可用"),
        _ => ("验证中", "正在探测"),
    }
}
#[derive(Default)]
pub struct History {
    session: String,
    last: u64,
    pub samples: VecDeque<(f64, f64)>,
}
impl History {
    pub fn push(&mut self, st: &Value, elapsed: u64) {
        let key = string(st, "startedAt");
        if self.session != key
            || !on(st, "running")
            || elapsed < self.last
            || elapsed - self.last >= 60
        {
            self.samples.clear();
            self.session = key.into();
        }
        if !on(st, "running") {
            return;
        }
        if !self.samples.is_empty() {
            if elapsed == self.last {
                self.samples.pop_back();
            } else {
                for _ in 1..elapsed - self.last {
                    self.samples.push_back((0., 0.))
                }
            }
        }
        self.samples
            .push_back((num(st, "rxRate") as f64, num(st, "txRate") as f64));
        while self.samples.len() > 60 {
            self.samples.pop_front();
        }
        self.last = elapsed;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_verified_connections_look_healthy() {
        assert_ne!(health(&json!({"running":true})).0, "已连接");
        assert_ne!(
            health(&json!({"running":true,"health":"unavailable","exitIP":"192.0.2.1"})).0,
            "已连接"
        );
        assert_eq!(
            health(&json!({"running":false,"health":"healthy"})).0,
            "未连接"
        );
    }
    #[test]
    fn uncertain_group_does_not_look_connected() {
        for (reason, label) in [
            ("direct_selection", "策略直连"),
            ("route_changed", "路径待确认"),
            ("route_unknown", "路径待确认"),
        ] {
            let st = json!({"running":true,"health":"degraded","evidence":{"reason":reason}});
            assert_eq!(health(&st).0, label);
        }
    }
    #[test]
    fn system_switch_does_not_change_listeners() {
        assert_eq!(takeover(false, true), json!({"systemProxyEnabled":true}));
        assert_eq!(takeover(false, false), json!({"systemProxyEnabled":false}));
    }
    #[test]
    fn history_does_not_cross_sessions() {
        let mut h = History::default();
        let mut s = json!({"running":true,"startedAt":"a","rxRate":17});
        for t in 0..88 {
            h.push(&s, t)
        }
        assert_eq!(h.samples.len(), 60);
        s["startedAt"] = json!("b");
        h.push(&s, 0);
        h.push(&s, 0);
        assert_eq!(h.samples.len(), 1);
        h.push(&s, 120);
        assert_eq!(h.samples.len(), 1);
        h.push(&Value::Null, 0);
        assert!(h.samples.is_empty());
    }
}

#[cfg(test)]
mod coexistence {
    use super::*;
    #[test]
    fn a_tun_switch_never_grants_wininet_consent() {
        assert_eq!(takeover(true, false), json!({"tunEnabled":false}));
        assert_eq!(takeover(true, true), json!({"tunEnabled":true}));
    }
    #[test]
    fn missing_proof_does_not_look_online() {
        for st in [
            json!({"running":true,"latencyMS":20}),
            json!({"running":true,"exitIP":"192.0.2.10"}),
            json!({"running":true,"health":"healthy","systemProxy":false,"tun":false}),
            json!({"running":true,"health":"healthy","systemProxy":true,"mode":"direct"}),
        ] {
            assert_ne!(health(&st).0, "已连接")
        }
    }
}
