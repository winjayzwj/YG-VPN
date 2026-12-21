use crate::{
    library::Library,
    profile::{MAX_INPUT, MAX_NODES, Proxy, clean_name, parse},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    io::Write,
    process::Stdio,
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;
use uuid::Uuid;

#[path = "traffic.rs"]
pub(crate) mod traffic;

#[derive(Clone, Serialize, Deserialize)]
pub struct Source {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub cloud: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_traffic: Option<u64>,
    pub updated: u64,
}
impl Source {
    fn pending(id: Option<Uuid>, name: &str) -> Result<Self> {
        Ok(Self {
            id: id.unwrap_or_else(Uuid::new_v4),
            name: clean_name(name)?,
            url: String::new(),
            cloud: None,
            monthly_traffic: None,
            updated: 0,
        })
    }
    pub fn new(name: &str, input: &str) -> Result<Self> {
        let url = subscription_url(input)?;
        let title = if name.trim().is_empty() {
            url.host_str().unwrap_or("订阅")
        } else {
            name
        };
        let mut source = Self::pending(None, title)?;
        source.url = url.into();
        Ok(source)
    }
    pub fn refresh(&self, lib: &mut Library) -> Result<usize> {
        ensure!(self.cloud.is_none(), "请在账号页同步分配的节点");
        let url = subscription_url(&self.url)?;
        let (status, data) = request(url.as_str(), MAX_INPUT)?;
        ensure!((200..300).contains(&status), "订阅下载失败，HTTP {status}");
        let nodes = parse(
            std::str::from_utf8(&data).context("订阅需要 UTF-8 编码")?,
            "",
        )?;
        let n = nodes.len();
        lib.replace(self.clone(), nodes)?;
        Ok(n)
    }
}
pub fn subscription_url(input: &str) -> Result<Url> {
    ensure!(
        input.len() <= 4096 && !input.chars().any(char::is_control),
        "无效订阅链接"
    );
    let u = Url::parse(input.trim()).map_err(|_| anyhow!("请输入完整的 HTTPS 订阅地址"))?;
    ensure!(
        u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.domain()
                .is_some_and(|h| h.contains('.') && !h.trim_end_matches('.').ends_with(".local")),
        "请使用无内嵌账号密码的 HTTPS 域名订阅地址"
    );
    Ok(u)
}

// Only a one-to-one match may carry the ID, favourite and fixed exit.
// A unique name permits server rotation. Ties need a unique endpoint.
fn reconcile(old: &[&Proxy], new: &mut [Proxy]) {
    fn join<'a, K: Eq + std::hash::Hash>(
        old: &[&'a Proxy],
        new: &'a [Proxy],
        key: impl Fn(&'a Proxy) -> K,
    ) -> Vec<Option<usize>> {
        let mut table = HashMap::with_capacity(old.len());
        for (i, p) in old.iter().enumerate() {
            table
                .entry(key(p))
                .and_modify(|entry| *entry = None)
                .or_insert(Some((i, None)));
        }
        for (i, p) in new.iter().enumerate() {
            if let Some(entry) = table.get_mut(&key(p)) {
                *entry = match *entry {
                    Some((k, None)) => Some((k, Some(i))),
                    _ => None,
                };
            }
        }
        let mut matches = vec![None; new.len()];
        for (before, after) in table.into_values().flatten() {
            if let Some(j) = after {
                matches[j] = Some(before)
            }
        }
        matches
    }
    let mut ids = join(old, new, |p| (p.name.as_str(), p.kind()));
    if ids.iter().any(Option::is_none) {
        let exact = join(old, new, |p| {
            (p.name.as_str(), p.kind(), p.host(), p.port())
        });
        for (slot, exact) in ids.iter_mut().zip(exact) {
            *slot = slot.or(exact)
        }
    }
    for (p, id) in new.iter_mut().zip(ids) {
        if let Some(i) = id {
            let prev = old[i];
            (p.id, p.favorite, p.expected) = (prev.id, prev.favorite, prev.expected)
        }
    }
}

impl Library {
    pub fn replace(&mut self, source: Source, nodes: Vec<Proxy>) -> Result<()> {
        self.update_sources(HashSet::from([source.id]), vec![(source, nodes)])
    }

    fn update_sources(
        &mut self,
        retired: HashSet<Uuid>,
        mut updates: Vec<(Source, Vec<Proxy>)>,
    ) -> Result<()> {
        let mut old: HashMap<_, Vec<_>> = HashMap::new();
        for p in self.nodes.iter() {
            if let Some(id) = p.source.filter(|s| retired.contains(s)) {
                old.entry(id).or_default().push(p)
            }
        }
        let remaining = self.nodes.len() - old.values().map(Vec::len).sum::<usize>();
        let next = remaining + updates.iter().map(|(_, nodes)| nodes.len()).sum::<usize>();
        ensure!(
            next <= MAX_NODES && updates.iter().all(|(_, nodes)| !nodes.is_empty()),
            "订阅为空或超出节点数量限制"
        );
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        for (src, nodes) in &mut updates {
            src.updated = now;
            if let Some(prev) = old.get(&src.id) {
                reconcile(prev, nodes)
            }
            for p in nodes {
                p.source = Some(src.id)
            }
        }
        let auto = self.can_autoselect();
        // A full refresh discards the old list. Do not clone it only to filter it out.
        if remaining == 0 {
            self.nodes = Default::default();
        }
        self.remove_sources(&retired);
        for (src, nodes) in updates {
            self.sources.push(src);
            self.nodes.extend(nodes)
        }
        self.reselect(auto);
        Ok(())
    }
    fn remove_sources(&mut self, ids: &HashSet<Uuid>) {
        if ids.is_empty() {
            return;
        }
        self.sources.retain(|s| !ids.contains(&s.id));
        self.nodes
            .retain(|n| n.source.is_none_or(|id| !ids.contains(&id)));
    }
    pub fn remove_source(&mut self, id: Uuid) -> Result<()> {
        ensure!(
            self.sources.iter().any(|s| s.id == id && s.cloud.is_none()),
            "无法移除此订阅"
        );
        self.forget(HashSet::from([id]));
        Ok(())
    }
    fn forget(&mut self, ids: HashSet<Uuid>) {
        let auto = self.can_autoselect();
        self.remove_sources(&ids);
        self.reselect(auto)
    }
    pub fn forget_account(&mut self) {
        // Older archives have no server IDs. Unbound bytes may never outlive that login.
        self.pending_traffic.retain(|d| d.target.owner.is_some());
        self.forget(
            self.sources
                .iter()
                .filter(|s| s.cloud.is_some())
                .map(|s| s.id)
                .collect(),
        );
        self.account = None
    }
}

const ORIGINS: [&str; 2] = [
    "https://vpn.zelya.ai",
    "https://yg-vpn.juvymark1.workers.dev",
];
#[derive(Serialize, Deserialize, Clone)]
pub struct Account {
    access: String,
    refresh: String,
    #[serde(default)]
    owner: Option<traffic::Owner>,
    pub username: String,
    pub devices: usize,
    pub traffic: u64,
    pub synced: String,
}
use crate::account_http::{Failure, Route};

// Like YGAuthClient, try the primary origin directly first. A failed system
// route is not repeated on the alternate domain. No HTTP redirects are followed.
fn api(path: &str, token: Option<&str>, body: Option<Value>) -> Result<(u16, Value)> {
    api_until(path, token, body, None)
}
fn api_until(
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
    deadline: Option<std::time::Instant>,
) -> Result<(u16, Value)> {
    ensure!(
        token.is_none_or(|v| !v.chars().any(char::is_control)),
        "账号凭据格式无效"
    );
    let payload = body
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()?
        .map(zeroize::Zeroizing::new);
    let payload = payload.as_ref().map(|v| v.as_slice());
    let mut system = crate::engine::proxy_in_use().unwrap_or(false);
    let mut last = None;
    for origin in ORIGINS {
        let url = format!("{origin}/api/v1/{path}");
        for route in [Route::Direct, Route::System] {
            if route == Route::System && !system {
                continue;
            }
            // Leave time for a fallback route if a direct connection stalls.
            let attempt = deadline
                .map(|end| end.min(std::time::Instant::now() + std::time::Duration::from_secs(2)));
            let (status, data) =
                match crate::native::send_account(&url, route, token, payload, attempt) {
                    Ok(response) => response,
                    Err(err) => {
                        if route == Route::System {
                            system = false
                        }
                        if !err.retryable() || (payload.is_some() && err.uploaded) {
                            return Err(transport_error(path, route, err));
                        }
                        last = Some(transport_error(path, route, err));
                        continue;
                    }
                };
            if status == 204 && data.is_empty() {
                return Ok((status, Value::Null));
            }
            let parsed = serde_json::from_slice::<Value>(&data).ok();
            let known = parsed
                .as_ref()
                .and_then(|v| v["error"]["code"].as_str())
                .is_some_and(|s| !s.trim().is_empty());
            if parsed.is_none() || (matches!(status, 401 | 403) && !known) {
                let err = anyhow!("账号服务响应异常（HTTP {status}），请检查网络或代理");
                if payload.is_some() {
                    return Err(err);
                }
                last = Some(err);
                if route == Route::System {
                    system = false
                }
                continue;
            }
            return Ok((status, parsed.unwrap_or_default()));
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("账号服务不可用")))
}

fn transport_error(path: &str, route: Route, failure: Failure) -> anyhow::Error {
    let step = match path {
        "auth/login" => "登录",
        "auth/refresh" => "更新会话",
        "auth/logout" => "退出",
        "client/traffic" => "上报流量",
        _ => "同步",
    };
    let via = match route {
        Route::Direct => "直连",
        Route::System => "系统代理",
    };
    let message = match failure.code {
        -1003 | -1006 => "域名解析失败",
        -1004 | -1009 => "无法连接服务",
        -1001 => "连接超时",
        -1005 => "连接中断",
        -1200 => "无法建立安全连接",
        -1206..=-1201 => "证书验证失败",
        -1103 => "响应过大",
        _ => "请求失败",
    };
    let detail = format!("{step}时{message}（{via}，macOS {}）", failure.code);
    anyhow::Error::new(failure).context(detail)
}

// Subscription URLs stay on stdin. Never expose them in process listings or errors.
fn request(url: &str, limit: usize) -> Result<(u16, Vec<u8>)> {
    ensure!(!url.chars().any(char::is_control), "请求包含无效字符");
    let opts = format!("url = {}\n", serde_json::to_string(url)?);
    let mut child = crate::https(5, 20, limit)
        .args([
            "--user-agent",
            "YG-VPN/macOS",
            "--write-out",
            "%{http_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child.stdin.take().unwrap().write_all(opts.as_bytes());
    let mut out = child.wait_with_output()?;
    ensure!(
        sent.is_ok()
            && out.status.success()
            && out.stdout.len() >= 3
            && out.stdout.len() <= limit + 3,
        "订阅下载失败或响应过大"
    );
    let code = out.stdout.split_off(out.stdout.len() - 3);
    Ok((std::str::from_utf8(&code)?.parse()?, out.stdout))
}

fn credentials(v: &Value) -> Result<(String, String)> {
    let get = |k: &str| {
        v[k].as_str()
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
            .map(String::from)
            .context("登录会话无效")
    };
    Ok((get("accessToken")?, get("refreshToken")?))
}
pub fn login(lib: &mut Library, user: &str, password: &str) -> Result<()> {
    login_with(lib, user, password, api)
}
fn login_with(
    lib: &mut Library,
    user: &str,
    password: &str,
    api: impl FnOnce(&str, Option<&str>, Option<Value>) -> Result<(u16, Value)>,
) -> Result<()> {
    let user = user.trim();
    ensure!(!user.is_empty() && !password.is_empty(), "请填写账号和密码");
    let device = match lib.device {
        Some(id) if lib.mac_device => format!("mac-{id}"),
        Some(id) => id.to_string(),
        None => crate::native::device_fingerprint()?,
    };
    let raw = device.strip_prefix("mac-");
    let id = Uuid::parse_str(raw.unwrap_or(&device)).context("本机设备标识无效")?;
    let (status, data) = api(
        "auth/login",
        None,
        Some(
            json!({"identifier":user,"password":password,"deviceName":"YG VPN · Mac","deviceFingerprint":device,"osVersion":crate::native::os_version(),"clientType":"macos"}),
        ),
    )?;
    if !(200..300).contains(&status) {
        let detail = &data["error"];
        let code = detail["code"]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        match code.as_str() {
            "invalid_credentials" | "wrong_password" | "invalid_password" => {
                if let Some(remaining) = detail["remainingAttempts"].as_u64().filter(|&n| n <= 5) {
                    bail!("账号或密码不正确，还可尝试 {remaining} 次")
                }
                bail!("账号或密码不正确，请检查后重试")
            }
            "account_locked" => bail!("账号暂时锁定，请稍后再试"),
            "device_quota_exceeded" | "max_devices_exceeded" | "device_limit_reached" => {
                bail!("登录设备数已达上限，请先在账号中移除不用的设备")
            }
            "account_disabled" | "user_disabled" | "suspended" => {
                bail!("此账号已停用，请联系管理员")
            }
            "account_expired" | "user_expired" => bail!("此账号已过期，请联系管理员续期"),
            "admin_account_not_for_vpn" => {
                bail!("请使用 VPN 成员账号登录，管理后台账号不能登录客户端")
            }
            _ if status == 429 => bail!("登录次数过多，请稍后再试"),
            _ if status == 403 => bail!("此账号或设备无法登录，请检查账号状态或设备数"),
            _ if status >= 500 => bail!("认证服务暂时不可用（HTTP {status}）"),
            _ => bail!("登录失败，HTTP {status}"),
        }
    }
    let (access, refresh) = credentials(&data)?;
    lib.forget_account();
    lib.device = Some(id);
    lib.mac_device = raw.is_some();
    lib.account = Some(Account {
        access,
        refresh,
        owner: traffic::Owner::from_response(&data),
        username: data["user"]["username"]
            .as_str()
            .unwrap_or(user)
            .to_string(),
        traffic: 0,
        devices: 0,
        synced: String::new(),
    });
    Ok(())
}
pub fn logout(lib: &mut Library) -> bool {
    let revoked = lib.account.as_ref().is_some_and(|a| {
        api("auth/logout", Some(&a.access), Some(json!({})))
            .is_ok_and(|(s, _)| (200..300).contains(&s))
    });
    lib.forget_account();
    revoked
}
pub fn sync(lib: &mut Library) -> Result<usize> {
    sync_with(lib, api)
}
impl Account {
    fn check_owner(&self, data: &Value) -> Result<()> {
        if let Some(owner) = &self.owner {
            ensure!(
                traffic::Owner::from_response(data).as_ref() == Some(owner),
                "账号或设备与当前会话不符"
            );
        }
        Ok(())
    }
    fn refresh_with(
        &mut self,
        api: impl FnOnce(&str, Option<&str>, Option<Value>) -> Result<(u16, Value)>,
    ) -> Result<bool> {
        let (s, d) = api(
            "auth/refresh",
            None,
            Some(json!({"refreshToken":self.refresh})),
        )?;
        if matches!(s, 401 | 403) {
            return Ok(false);
        }
        ensure!((200..300).contains(&s), "会话刷新失败");
        self.check_owner(&d)?;
        (self.access, self.refresh) = credentials(&d)?;
        Ok(true)
    }
}
fn sync_with(
    lib: &mut Library,
    mut api: impl FnMut(&str, Option<&str>, Option<Value>) -> Result<(u16, Value)>,
) -> Result<usize> {
    let a = lib.account.as_mut().context("请先登录")?;
    let (mut status, mut data) = api("client/sync", Some(&a.access), None)?;
    if status == 401 {
        if !a.refresh_with(&mut api)? {
            lib.forget_account();
            bail!("登录已过期，请重新登录")
        }
        (status, data) = api("client/sync", Some(&a.access), None)?;
    }
    if matches!(status, 401 | 403) {
        lib.forget_account();
        bail!("授权失效，请重新登录")
    }
    ensure!((200..300).contains(&status), "同步失败，HTTP {status}");
    a.check_owner(&data)?;
    let skipped = apply_sync(lib, &data)?;
    let a = lib.account.as_mut().context("未找到同步账号")?;
    if a.owner.is_none() {
        a.owner = traffic::Owner::from_response(&data);
        for delta in &mut lib.pending_traffic {
            if delta.target.owner.is_none() {
                delta.target.owner.clone_from(&a.owner);
            }
        }
    }
    a.devices = data["devices"].as_array().map_or(0, Vec::len);
    a.traffic = data["monthlyTraffic"]["totalBytes"]
        .as_u64()
        .unwrap_or_default();
    a.synced = data["syncedAt"].as_str().unwrap_or_default().to_owned();
    Ok(skipped)
}
pub fn apply_sync(lib: &mut Library, data: &Value) -> Result<usize> {
    let old: HashMap<_, _> = lib
        .sources
        .iter()
        .filter_map(|s| Some((s.cloud.as_deref()?, s.id)))
        .collect();
    let mut retire = old.values().copied().collect::<HashSet<_>>();
    let mut seen = HashSet::new();
    let mut updates = vec![];
    let mut skipped = 0;
    for (key, kind) in [("nodes", "node"), ("subscriptions", "sub")] {
        let list = data[key]
            .as_array()
            .context("账号数据不完整，已保留此前节点")?;
        for item in list {
            let raw = match &item["id"] {
                Value::Number(n) if n.is_i64() => n.to_string(),
                Value::String(id) if !id.trim().is_empty() => id.clone(),
                _ => bail!("云端节点编号无效"),
            };
            let id = format!("{kind}/{raw}");
            ensure!(seen.insert(id.clone()), "云端来源编号重复");
            if matches!(
                item["status"].as_str(),
                Some("offline" | "maintenance" | "disabled")
            ) {
                skipped += 1;
                continue;
            }
            let name = item["name"].as_str().unwrap_or("云端节点");
            let prev = old.get(id.as_str()).copied();
            let parsed = if kind == "node" {
                crate::profile::package(item, name)
            } else {
                parse(item["rawYaml"].as_str().unwrap_or(""), name)
            };
            let Ok(nodes) = parsed else {
                // Still assigned, but its latest payload is unusable. Revocations
                // are handled separately from failed refreshes.
                if let Some(p) = prev {
                    retire.remove(&p);
                }
                skipped += 1;
                continue;
            };
            let mut src = Source::pending(prev, name)?;
            src.cloud = Some(id);
            src.monthly_traffic = item["monthlyTraffic"]["totalBytes"].as_u64();
            updates.push((src, nodes));
        }
    }
    lib.update_sources(retire, updates)?;
    Ok(skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Library {
        let mut lib = Library {
            account: Some(Account {
                access: "first".into(),
                refresh: "fixture".into(),
                owner: None,
                username: "local".into(),
                devices: 3,
                traffic: 20,
                synced: "previous".into(),
            }),
            ..Default::default()
        };
        lib.import(parse("manual.test:1080", "").unwrap()).unwrap();
        let data = json!({"nodes":[], "subscriptions":[{"id":2, "rawYaml":"assigned.test:8080"}]});
        apply_sync(&mut lib, &data).unwrap();
        lib
    }

    #[test]
    fn auth_and_subscriptions_round_trip_through_the_offline_transport() {
        assert_eq!(crate::https(6, 20, 128).get_program(), "/usr/bin/python3");
        let mut lib = Library::default();
        let sub = Source::new("", "https://sub.example.test/current").unwrap();
        assert_eq!(sub.name, "sub.example.test");
        assert_eq!(sub.refresh(&mut lib).unwrap(), 2);
        let saved = serde_json::to_vec(&lib).unwrap();
        for path in ["bad", "unavailable"] {
            let failed = Source {
                url: format!("https://sub.example.test/{path}"),
                ..sub.clone()
            };
            assert!(failed.refresh(&mut lib).is_err());
            assert!(saved == serde_json::to_vec(&lib).unwrap());
        }
        assert!(request("https://sub.example.test/limit", 128).is_err());
        login(&mut lib, "local", "fixture\"\\测试").unwrap();
        let account = lib.account.as_mut().unwrap();
        assert_eq!((account.devices, account.traffic), (0, 0));
        account.devices = 7;
        account.traffic = 123;
        assert_eq!(sync(&mut lib).unwrap(), 0);
        let account = lib.account.as_ref().unwrap();
        assert_eq!((account.devices, account.traffic), (0, 0));
        assert_eq!(lib.nodes.len(), 3);
        let cloud = lib
            .sources
            .iter()
            .find(|s| s.cloud.is_some())
            .unwrap()
            .clone();
        assert!(cloud.refresh(&mut lib).is_err());
        assert!(lib.remove_source(cloud.id).is_err());
        assert!(logout(&mut lib));
        assert!(lib.account.is_none());
        assert_eq!(lib.sources.len(), 1);
        assert_eq!(lib.sources[0].id, sub.id);
        assert_eq!(lib.nodes.len(), 2);
        assert!(!logout(&mut lib));
    }

    #[test]
    fn rejected_login_never_changes_the_user_device_or_node_library() {
        for code in [200, 204, 302, 400, 401, 403, 429, 500] {
            let mut lib = fixture();
            let before = serde_json::to_vec(&lib).unwrap();
            let result = login_with(&mut lib, " test ", "example", |path, auth, body| {
                assert_eq!(path, "auth/login");
                assert!(auth.is_none());
                let body = body.unwrap();
                assert_eq!(body["identifier"], "test");
                assert!(body["deviceFingerprint"].is_string());
                Ok((code, json!({"error":"not for display"})))
            });
            assert!(!result.unwrap_err().to_string().contains("not for display"));
            assert!(serde_json::to_vec(&lib).unwrap() == before);
        }
    }

    #[test]
    fn login_changes_only_the_account_and_reuses_the_device() {
        let mut lib = fixture();
        lib.device = Some(Uuid::new_v4());
        for named in [false, true] {
            let existing = lib.device;
            login_with(&mut lib, " user ", "fixture", |_, _, body| {
                if let Some(id) = existing {
                    assert_eq!(body.unwrap()["deviceFingerprint"], json!(id));
                }
                let mut data = json!({"accessToken":"first","refreshToken":"second"});
                if named {
                    data["user"] = json!({"username":"display"})
                }
                Ok((200, data))
            })
            .unwrap();
            assert!(lib.device.is_some());
            assert_eq!(lib.nodes.len(), 1);
            assert_eq!(lib.active().unwrap().host(), "manual.test");
            assert_eq!(
                lib.account.as_ref().unwrap().username,
                if named { "display" } else { "user" }
            );
        }
        assert!(login(&mut lib, "", "fixture").is_err());
        assert!(login(&mut lib, "user", "").is_err());
    }

    #[test]
    fn request_rejects_controls_and_plaintext_before_transmitting() {
        for bad in ["\n", "\t", "\r", "\0"] {
            let url = format!("https://127.0.0.1:0/{bad}");
            assert!(request(&url, 1).is_err());
            assert!(api("client/sync", Some(bad), None).is_err());
        }
        let err = request("http://127.0.0.1:0/fixture", 128).unwrap_err();
        assert!(!err.to_string().contains("fixture"));
    }

    #[test]
    fn sync_refreshes_once_and_preserves_manual_nodes_under_all_responses() {
        for refreshed in [200, 401, 403, 429, 503] {
            for retry in [200, 401, 403, 429, 503] {
                let mut lib = fixture();
                let mut calls = 0;
                let result = sync_with(&mut lib, |route, auth, body| {
                    calls += 1;
                    match calls {
                        1 => {
                            assert_eq!(route, "client/sync");
                            assert!(auth == Some("first") && body.is_none());
                            Ok((401, Value::Null))
                        }
                        2 => {
                            assert_eq!(route, "auth/refresh");
                            assert!(auth.is_none() && body.unwrap()["refreshToken"] == "fixture");
                            Ok((
                                refreshed,
                                json!({"accessToken":"second","refreshToken":"updated"}),
                            ))
                        }
                        3 => {
                            assert_eq!(route, "client/sync");
                            assert!(auth == Some("second") && body.is_none());
                            Ok((
                                retry,
                                json!({"nodes":[], "subscriptions":[], "devices":[{},{}],
                                "monthlyTraffic":{"totalBytes":42}, "syncedAt":"new"}),
                            ))
                        }
                        _ => panic!("unbounded account retry"),
                    }
                });
                let success = refreshed == 200 && retry == 200;
                let revoked = matches!(refreshed, 401 | 403)
                    || refreshed == 200 && matches!(retry, 401 | 403);
                assert_eq!(calls, if refreshed == 200 { 3 } else { 2 });
                assert_eq!(result.is_ok(), success);
                assert_eq!(lib.account.is_none(), revoked);
                assert_eq!(lib.active().unwrap().host(), "manual.test");
                assert_eq!(lib.nodes.len(), if success || revoked { 1 } else { 2 });
                if let Some(account) = lib.account {
                    assert_eq!(account.traffic, if success { 42 } else { 20 });
                    assert_eq!(account.devices, if success { 2 } else { 3 });
                    assert_eq!(account.synced, if success { "new" } else { "previous" });
                    assert_eq!(account.refresh == "updated", refreshed == 200);
                }
            }
        }
    }

    #[test]
    fn incomplete_sync_or_invalid_refresh_keeps_the_previous_catalogue() {
        for payload in [
            json!({}),
            json!({"nodes":[]}),
            json!({"accessToken":"","refreshToken":"ok"}),
            json!({"accessToken":"bad\nvalue","refreshToken":"ok"}),
            json!({"accessToken":"ok","refreshToken":""}),
        ] {
            let mut lib = fixture();
            let snapshot = serde_json::to_vec(&lib).unwrap();
            let result = sync_with(&mut lib, |route, _, _| {
                if route == "client/sync" && payload.get("accessToken").is_some() {
                    return Ok((401, Value::Null));
                }
                Ok((200, payload.clone()))
            });
            assert!(result.is_err());
            assert!(serde_json::to_vec(&lib).unwrap() == snapshot);
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/account.rs"]
mod account_transport;
