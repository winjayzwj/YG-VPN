use super::*;
use crate::{
    config::{check_apps, check_port},
    state::Event,
};
use anyhow::{Context as _, Result as Outcome, ensure};

impl Client {
    pub fn val(&self, f: Field, cx: &App) -> String {
        self.fields[f as usize].read(cx).text().to_string()
    }
    fn put(&self, f: Field, v: impl Into<String>, w: &mut Window, cx: &mut Context<Self>) {
        self.fields[f as usize].update(cx, |s, cx| {
            if FIELDS[f as usize].1 {
                s.set_masked(true, w, cx)
            }
            s.set_value(v.into(), w, cx)
        })
    }
    pub fn sync_settings(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.mode = self.lib.settings.mode;
        self.put(F::LocalPort, self.lib.settings.port.to_string(), w, cx);
        self.apps.update(cx, |s, cx| {
            s.set_value(self.lib.settings.apps.join("\n"), w, cx)
        });
    }
    pub fn error(&mut self, s: impl Into<String>) {
        self.message = Some((s.into(), true))
    }
    fn notice(&mut self, s: impl Into<String>) {
        let text = s.into();
        self.message = (!text.is_empty()).then_some((text, false))
    }
    fn reset_form(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        for f in [F::Name, F::Host, F::Port, F::User, F::Password, F::Expected] {
            self.put(f, "", w, cx)
        }
        self.paste.update(cx, |s, cx| s.set_value("", w, cx));
        self.protocol = Protocol::Socks5;
        self.udp = false
    }
    pub(super) fn watch_environment(
        &mut self,
        cx: &mut Context<Self>,
        read: impl Fn() -> (Option<bool>, bool) + Clone + Send + 'static,
    ) {
        let (tx, requests) = async_channel::bounded(1);
        self.inspector = Some(tx);
        self.inspect();
        cx.spawn(async move |this, cx| {
            while requests.recv().await.is_ok() {
                let read = read.clone();
                let (proxy, helper) = cx.background_spawn(async move { read() }).await;
                // One pending refresh supersedes this result, even during a long helper check.
                if !requests.is_empty() {
                    continue;
                }
                let _ = this.update(cx, |s, cx| {
                    s.proxy_active = proxy;
                    s.helper_ok = Some(helper);
                    cx.notify();
                });
            }
        })
        .detach();
    }
    pub(super) fn inspect(&self) {
        if let Some(tx) = &self.inspector {
            let _ = tx.try_send(());
        }
    }
    // The same model is observed by the menu panel. Complete on the window
    // that initiated the operation even after the panel disappears.
    pub(super) fn complete_in<T: 'static>(
        w: &Window,
        cx: &mut Context<Self>,
        task: impl Future<Output = T> + 'static,
        apply: impl FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
    ) {
        let main = w.window_handle();
        cx.spawn(async move |this, cx| {
            let value = task.await;
            let _ = main.update(cx, |_, w, c| {
                this.update(c, |s, c| {
                    apply(s, value, w, c);
                    c.notify()
                })
            });
        })
        .detach()
    }

    fn job<T: Send + 'static>(
        &mut self,
        w: &Window,
        cx: &mut Context<Self>,
        kind: Work,
        work: impl FnOnce() -> Outcome<T> + Send + 'static,
        apply: impl FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if !self.ready || self.busy.is_some() {
            return;
        }
        self.busy = Some(kind);
        let task = cx.background_spawn(async move { work() });
        Self::complete_in(w, cx, task, move |s, result, w, cx| {
            s.busy = None;
            match result {
                Ok(value) => apply(s, value, w, cx),
                Err(e) => {
                    match kind {
                        Work::Save(_) => s.quitting = false,
                        Work::Probe(id) if s.lib.selected == Some(id) => s.latencies.clear(),
                        _ => {}
                    }
                    s.error(e.to_string());
                }
            }
            if s.flush_requested {
                s.flush_traffic(cx);
            }
            s.quit_when_ready(cx);
        });
    }
    fn commit(
        &mut self,
        title: &'static str,
        w: &Window,
        cx: &mut Context<Self>,
        work: impl FnOnce(&mut Library) -> Outcome<String> + Send + 'static,
    ) {
        self.commit_then(title, w, cx, work, Self::saved)
    }

    fn commit_then(
        &mut self,
        title: &'static str,
        w: &Window,
        cx: &mut Context<Self>,
        work: impl FnOnce(&mut Library) -> Outcome<String> + Send + 'static,
        after: impl FnOnce(&mut Self, (Library, String), &mut Window, &mut Context<Self>) + 'static,
    ) {
        // A report can rotate the refresh token and update the encrypted queue.
        // Snapshot the library only after that write completes, without blocking
        // navigation, sampling or the disconnect button on network I/O.
        if let Some(done) = self.reporting.clone() {
            self.busy = Some(Work::Save(title));
            Self::complete_in(
                w,
                cx,
                async move {
                    let _ = done.recv().await;
                },
                move |s, (), w, cx| {
                    s.busy = None;
                    if s.flush_requested {
                        s.flush_traffic(cx);
                    }
                    s.commit_then(title, w, cx, work, after);
                },
            );
            return;
        }
        let mut library = self.lib.clone();
        let store = self.vault.clone();
        self.job(
            w,
            cx,
            Work::Save(title),
            move || {
                let message = work(&mut library)?;
                match store {
                    Some(vault) => vault.lock().ok().context("节点库正忙")?.save(&library)?,
                    None => ensure!(cfg!(feature = "render-tests"), "尚未解锁节点库"),
                }
                Ok((library, message))
            },
            after,
        )
    }
    fn saved(&mut self, (lib, msg): (Library, String), w: &mut Window, cx: &mut Context<Self>) {
        if !lib.same_active(&self.lib) {
            self.meter = Meter::default();
            self.latencies.clear()
        }
        lib.nodes.retain_tests(&self.lib.nodes, &mut self.tests);
        let preferences_changed = self.lib.settings != lib.settings;
        let theme_changed = self.lib.settings.appearance != lib.settings.appearance
            || self.lib.settings.accent != lib.settings.accent;
        self.lib = lib;
        if theme_changed {
            self.set_theme(cx)
        }
        if self.tab == Page::Routing {
            self.sync_settings(w, cx)
        }
        // A preference can be saved from the menu bar while a form is open.
        if preferences_changed {
            return self.notice(msg);
        }
        if matches!(
            self.dialog,
            Some(Editor::Add | Editor::Import | Editor::Edit(_))
        ) {
            self.reset_form(w, cx);
            self.put(F::Filter, "", w, cx);
            self.only_star = false;
            self.list_page = 0;
        }
        if self.tab == Page::Subscriptions {
            self.put(F::Url, "", w, cx);
            self.put(F::Title, "", w, cx);
        }
        self.put(F::Secret, "", w, cx);
        self.close_editor();
        if let Some(msg) = msg.strip_prefix('!') {
            self.error(msg)
        } else {
            self.notice(msg)
        }
    }
    fn close_editor(&mut self) {
        self.dialog = (self.tab == Page::Nodes && self.lib.nodes.is_empty()).then_some(Editor::Add);
    }
    fn edit_node(&mut self, id: Uuid, w: &mut Window, cx: &mut Context<Self>) {
        self.reset_form(w, cx);
        if let Some(n) = self.lib.node(id) {
            if n.editable() {
                self.protocol = n.protocol().unwrap_or_default();
                self.udp = n.udp();
                self.put(F::Host, n.host(), w, cx);
                self.put(F::Port, n.port().to_string(), w, cx);
                for (field, key) in [(F::User, "username"), (F::Password, "password")] {
                    self.put(field, n.data[key].as_str().unwrap_or_default(), w, cx);
                }
            }
            if n.source.is_none() {
                self.put(F::Name, n.name.as_str(), w, cx);
            }
            self.put(
                F::Expected,
                n.expected.map(|ip| ip.to_string()).unwrap_or_default(),
                w,
                cx,
            );
            self.dialog = Some(Editor::Edit(id))
        }
    }
    fn save_node(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let dialog = self.dialog;
        let d = Draft {
            name: self.val(F::Name, cx),
            host: self.val(F::Host, cx),
            port: self.val(F::Port, cx),
            user: self.val(F::User, cx),
            password: self.val(F::Password, cx),
            expected: self.val(F::Expected, cx),
            protocol: self.protocol,
            udp: self.udp,
        };
        self.commit("正在保存", w, cx, move |l| {
            if let Some(Editor::Edit(id)) = dialog {
                l.edit(id, &d)?;
                return Ok("已保存节点".into());
            }
            let p = d.build()?;
            if let Some(old) = l.nodes.iter().find(|n| n.identity() == p.identity()) {
                l.select(old.id)?;
                return Ok("节点已存在，已选中".into());
            }
            l.import(vec![p])?;
            Ok("已添加节点，可先测试出口".into())
        })
    }
    pub(super) fn import(
        &mut self,
        file: Option<std::path::PathBuf>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        use std::{io::Read, os::unix::fs::OpenOptionsExt};
        let paste = self.paste.read(cx).text().clone();
        self.commit("正在导入", w, cx, move |l| {
            let nodes = if let Some(path) = file {
                let file = std::fs::File::options()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)?;
                let meta = file.metadata()?;
                let limit = profile::MAX_INPUT as u64;
                ensure!(
                    meta.is_file() && meta.len() <= limit,
                    "请选择不超过 2 MiB 的配置文件"
                );
                let mut text = String::with_capacity(meta.len() as usize);
                file.take(limit + 1)
                    .read_to_string(&mut text)
                    .context("无法读取文件或编码不是 UTF-8")?;
                let name = path.file_stem().unwrap_or_default().to_string_lossy();
                profile::parse(&text, &name)?
            } else {
                profile::parse(&paste.to_string(), "")?
            };
            let count = l.import(nodes)?;
            Ok(if count == 0 {
                "相同节点已存在".into()
            } else {
                format!("已导入 {count} 个节点")
            })
        })
    }
    fn probe(&mut self, id: Uuid, w: &Window, cx: &mut Context<Self>) {
        let Some(n) = self.lib.node(id).cloned() else {
            return;
        };
        self.tests.remove(&id);
        self.job(
            w,
            cx,
            Work::Probe(id),
            move || Session::probe(&engine::core_path()?, &n),
            move |s, report, _, _| {
                let (ip, ms) = (report.ip, report.ms);
                s.tests.insert(id, (ip, ms));
                if s.lib.selected == Some(id) {
                    s.record_latency(ms)
                }
                s.notice(format!("节点可用 · 出口 {} · {ms} ms", s.address(ip)))
            },
        )
    }
    fn record_latency(&mut self, ms: u64) {
        if ms == 0 {
            return;
        }
        if self.latencies.len() == 60 {
            self.latencies.pop_front();
        }
        self.latencies.push_back(ms)
    }
    pub(super) fn flush_traffic(&mut self, cx: &mut Context<Self>) {
        if self.reporting.is_some() || matches!(self.busy, Some(Work::Save(_))) {
            self.flush_requested |= !self.unreported.is_empty()
                || (self.reporting.is_none() && traffic::has_pending(&self.lib));
            return;
        }
        self.flush_requested = false;
        for d in self.unreported.drain(..) {
            d.enqueue(&mut self.lib);
        }
        if !traffic::has_pending(&self.lib) {
            return;
        }
        let mut lib = self.lib.clone();
        let vault = self.vault.clone();
        let (finished, done) = async_channel::bounded(1);
        self.reporting = Some(done);
        let job = cx.background_spawn(async move {
            let result = traffic::flush(&mut lib, |snapshot| match &vault {
                Some(v) => v.lock().ok().context("节点库正忙")?.save(snapshot),
                None if cfg!(feature = "render-tests") => Ok(()),
                None => anyhow::bail!("尚未解锁节点库"),
            });
            (lib, result)
        });
        cx.spawn(async move |this, cx| {
            let (lib, result) = job.await;
            let _ = this.update(cx, |s, cx| {
                s.reporting = None;
                s.lib = lib;
                s.message.take_if(|(text, _)| text == traffic::DEFERRED);
                if let Err(e) = result
                    && !matches!(s.message, Some((_, true)))
                {
                    s.error(e.to_string());
                }
                if s.flush_requested {
                    s.flush_traffic(cx);
                }
                s.quit_when_ready(cx);
                cx.notify();
            });
            drop(finished);
        })
        .detach();
    }

    fn sample_traffic(&mut self, elapsed: Duration, t: engine::Totals) {
        let delta = self.meter.capture(elapsed, t);
        if let Some(target) = &self.billing {
            target.add(&mut self.unreported, delta);
        }
    }
    pub(super) fn receive_updates(
        generation: u64,
        events: async_channel::Receiver<Update>,
        cx: &mut Context<Self>,
    ) {
        cx.spawn(async move |this, cx| {
            loop {
                let event = events
                    .recv()
                    .await
                    .unwrap_or_else(|_| Update::Stopped(Some("连接进程意外结束".into())));
                let terminal = matches!(event, Update::Stopped(_));
                let result = this.update(cx, |s, c| s.update_link(generation, event, c));
                if terminal || result.is_err() {
                    break;
                }
            }
        })
        .detach()
    }
    fn power(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.link.phase != Phase::Idle {
            if let Some(conn) = &self.connection {
                self.link.cancel();
                conn.cancel();
                self.stage = "正在断开"
            }
        } else if !self.ready || self.busy.is_some() {
            return;
        } else if let Some(n) = self.lib.active() {
            if self.dialog.is_some() {
                return self.error("请先保存或关闭配置，再连接已选择的节点");
            }
            let n = n.clone();
            self.message = None;
            let Some(generation) = self.link.begin() else {
                return self.error("连接序号已用尽，请重新打开应用");
            };
            self.meter = Meter::default();
            self.billing = traffic::Target::active(&self.lib);
            self.exit = None;
            self.device.clear();
            self.stage = "准备连接";
            let (conn, events) = Connection::start(n, self.lib.settings.clone());
            self.connection = Some(conn);
            Self::receive_updates(generation, events, cx);
        } else {
            if self.tab != Page::Nodes {
                self.navigate(Page::Nodes, w, cx);
            }
            if !self.lib.nodes.is_empty() {
                self.dialog = None;
                self.error("原节点已移除，请重新选择并核对固定出口");
                return;
            }
            if !matches!(self.dialog, Some(Editor::Import)) {
                self.dialog = Some(Editor::Add);
                self.fields[F::Host as usize].update(cx, |s, cx| s.focus(w, cx));
            }
            self.notice("请先保存一个出口节点")
        }
        self.sync_tray()
    }
    pub(super) fn sync_tray(&self) {
        if let Some(t) = &self.tray {
            t.update(self.link.phase)
        }
    }
    pub(super) fn update_link(&mut self, generation: u64, event: Update, cx: &mut Context<Self>) {
        const STALLED: &str = "网络核心暂未响应，正在复核";
        let before = self.link.phase;
        // Cancellation suppresses UI telemetry. Still account for the worker's
        // last snapshot, but never accept it from a previous connection.
        if self.link.current(generation)
            && matches!(before, Phase::Stopping | Phase::Blocked)
            && let Update::Sample(elapsed, t) = event
        {
            self.sample_traffic(elapsed, t);
            self.meter.rate = Default::default();
            return;
        }
        let kind = match &event {
            Update::Online(..) => Event::Connected,
            Update::Stage(_) => Event::Progress,
            Update::Recovering => Event::Recovering,
            Update::Blocked(_) => Event::Blocked,
            Update::Stopped(_) => Event::Stopped,
            Update::Verifying | Update::Verified(_) | Update::Sample(..) | Update::Stalled => {
                Event::Telemetry
            }
        };
        if !self.link.accept(generation, kind) {
            return;
        }
        if matches!(
            event,
            Update::Blocked(_) | Update::Recovering | Update::Stalled | Update::Stopped(Some(_))
        ) {
            self.latencies.clear();
            if let Some(id) = self.lib.selected {
                self.tests.remove(&id);
            }
        }
        if !self.link.online() {
            self.exit = None;
            self.checking = false;
            self.device.clear();
            self.meter.rate = Default::default();
        }
        match event {
            Update::Online(ip, dev) => {
                self.record_latency(ip.ms);
                self.exit = Some(ip);
                self.device = dev;
                self.billing = traffic::Target::active(&self.lib);
                self.meter.restart_core();
                self.message = None;
            }
            Update::Stage(stage) => self.stage = stage,
            Update::Recovering => {
                self.flush_traffic(cx);
                self.stage = "正在重连";
                self.error("连接意外中断，网络可能恢复直连");
            }
            Update::Sample(elapsed, t) => {
                self.sample_traffic(elapsed, t);
                if !self.meter.stalled {
                    self.message.take_if(|(text, _)| text == STALLED);
                }
            }
            Update::Verifying => self.checking = true,
            Update::Verified(ip) => {
                self.record_latency(ip.ms);
                self.exit = Some(ip);
                self.checking = false;
                self.notice("已重新核对公网 IP")
            }
            Update::Blocked(m) => {
                self.flush_traffic(cx);
                self.stage = "已阻断";
                self.error(format!("{m}。已阻断当前隧道流量，断开后恢复原网络。"))
            }
            Update::Stalled => {
                self.meter.rate = Default::default();
                self.meter.stalled = true;
                self.error(STALLED)
            }
            Update::Stopped(error) => {
                self.connection = None;
                self.billing = None;
                self.flush_traffic(cx);
                self.stage = "";
                if let Some(e) = error {
                    self.error(e)
                } else {
                    self.notice("已断开连接")
                }
                if self.quitting {
                    self.quit_when_ready(cx);
                } else {
                    self.inspect()
                }
            }
        }
        if before != self.link.phase {
            self.sync_tray();
        }
        cx.notify()
    }
    fn enable_service(&mut self, w: &Window, cx: &mut Context<Self>) {
        self.dialog = None;
        self.job(w, cx, Work::Enable, helper::enable, |s, (), _, _| {
            s.notice("TUN 服务已就绪");
            s.inspect()
        })
    }
    fn navigate(&mut self, p: Page, w: &mut Window, cx: &mut Context<Self>) {
        if self.tab == Page::Account {
            self.put(F::Secret, "", w, cx)
        }
        if self.tab == Page::Subscriptions {
            self.put(F::Url, "", w, cx)
        }
        if self.dialog.is_some() {
            self.reset_form(w, cx)
        }
        self.tab = p;
        self.close_editor();
        if p == Page::Routing {
            self.sync_settings(w, cx)
        }
        if matches!(p, Page::Routing | Page::Settings | Page::Check) {
            self.inspect()
        }
    }
    fn back(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.dialog.is_some() {
            self.reset_form(w, cx)
        }
        if self.dialog == Some(Editor::Add) && self.lib.nodes.is_empty() {
            self.tab = Page::Overview
        }
        self.close_editor();
    }
    fn paste_nodes(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|i| i.text()) {
            if text.len() > profile::MAX_INPUT {
                self.error("剪贴板内容超过 2 MiB");
                return;
            }
            self.paste.update(cx, |s, cx| s.set_value(text, w, cx));
        } else {
            self.error("剪贴板里没有文本")
        }
    }
    pub(super) fn proxy_label(&self, active: &'static str) -> &'static str {
        if self.proxy_active == Some(true) {
            active
        } else {
            "未接管"
        }
    }
    pub(super) fn tun_active(&self) -> bool {
        self.lib.settings.mode.tun() && matches!(self.link.phase, Phase::Online | Phase::Blocked)
    }
    pub(super) fn helper_available(&self) -> bool {
        self.tun_active() || self.helper_ok == Some(true)
    }
    pub(super) fn current_exit(&self) -> Option<engine::Egress> {
        self.exit.filter(|_| self.link.online())
    }
    pub(super) fn exit_verified(&self, pin: Option<IpAddr>, now: std::time::Instant) -> bool {
        !self.checking
            && !self.meter.stalled
            && self.current_exit().is_some_and(|report| {
                report.consistent(
                    pin,
                    self.lib.settings.mode == Mode::Global,
                    now.duration_since(report.at),
                )
            })
    }
    fn verify_exit(&mut self) {
        if self.link.online()
            && !self.checking
            && self.lib.settings.mode != Mode::Apps
            && let Some(c) = &self.connection
        {
            self.checking = true;
            c.verify()
        }
    }
    fn choose_file(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let picker = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择配置文件".into()),
        });
        Self::complete_in(w, cx, picker, |s, result, w, cx| {
            if s.link.phase == Phase::Idle
                && s.dialog == Some(Editor::Import)
                && let Ok(Ok(Some(paths))) = result
                && let Some(path) = paths.into_iter().next()
            {
                s.import(Some(path), w, cx)
            }
        });
    }
    fn confirm_edit(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        match self.dialog {
            Some(Editor::Remove(id)) => self.commit("正在移除", w, cx, move |l| {
                l.remove(id)?;
                Ok("已移除节点".into())
            }),
            Some(Editor::RemoveSource(id)) => self.commit("正在移除", w, cx, move |l| {
                l.remove_source(id)?;
                Ok("已移除订阅".into())
            }),
            Some(Editor::Enable) => self.enable_service(w, cx),
            Some(Editor::Logout) => {
                self.flush_traffic(cx);
                self.commit("正在退出", w, cx, |l| {
                    Ok(if sources::logout(l) {
                        "已退出账号"
                    } else {
                        "!已清除此设备的会话，服务器端注销未确认"
                    }
                    .into())
                })
            }
            _ => {}
        }
    }
    fn save_routes(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let mode = self.mode;
        let port = self.val(F::LocalPort, cx);
        let apps = self.apps.read(cx).text().to_string();
        self.commit("正在保存", w, cx, move |l| {
            if mode == Mode::Apps {
                let mut names: Vec<_> = apps
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                names.sort();
                names.dedup();
                check_apps(&names)?;
                l.settings.apps = names;
            }
            if mode == Mode::Local {
                let p = port.trim().parse().context("请输入正确的本地端口")?;
                check_port(p)?;
                l.settings.port = p;
            }
            l.settings.mode = mode;
            Ok(format!("已切换至{}模式", mode.label()))
        })
    }
    fn login(&mut self, w: &Window, cx: &mut Context<Self>) {
        let user = self.val(F::Login, cx);
        let pass = zeroize::Zeroizing::new(self.val(F::Secret, cx));
        self.commit_then(
            "正在登录",
            w,
            cx,
            move |lib| {
                sources::login(lib, &user, &pass)?;
                Ok("登录成功".into())
            },
            |s, value, w, cx| {
                // Commit the authenticated session before attempting catalogue sync.
                s.saved(value, w, cx);
                if !s.quitting {
                    s.sync_account(true, w, cx)
                }
            },
        )
    }

    fn sync_account(&mut self, first: bool, w: &Window, cx: &mut Context<Self>) {
        self.commit_then(
            if first {
                "已登录，正在同步节点"
            } else {
                "正在同步账号"
            },
            w,
            cx,
            move |lib| {
                Ok(match sources::sync(lib) {
                    Ok(0) => "云端节点已同步".into(),
                    Ok(n) => format!("!已同步，{n} 个来源不可用或暂不支持"),
                    Err(e) if first && lib.account.is_some() => {
                        format!("!已登录，节点同步未完成 · {e}")
                    }
                    Err(e) => format!("!{e}"),
                })
            },
            |s, value, w, cx| {
                s.saved(value, w, cx);
                s.flush_traffic(cx);
            },
        )
    }
    fn preference(
        &mut self,
        w: &Window,
        cx: &mut Context<Self>,
        apply: impl FnOnce(&mut crate::config::Settings) + Send + 'static,
    ) {
        self.commit("正在保存", w, cx, move |l| {
            apply(&mut l.settings);
            Ok(String::new())
        })
    }
    pub(super) fn local_address(&self) -> String {
        format!("127.0.0.1:{}", self.lib.settings.port)
    }
    fn copy(&mut self, action: Act, cx: &mut Context<Self>) {
        let (text, notice) = if matches!(action, Act::Copy) {
            let Some(exit) = self.current_exit() else {
                return;
            };
            (exit.ip.to_string(), "已复制出口 IP")
        } else {
            let addr = self.local_address();
            let text = if matches!(action, Act::CopyShell) {
                format!(
                    "export http_proxy=http://{addr} https_proxy=http://{addr} all_proxy=socks5h://{addr}"
                )
            } else {
                addr
            };
            (text, "已复制到剪贴板")
        };
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.notice(notice)
    }
    pub(super) fn toggle_panel(&self, w: &Window, cx: &mut Context<Self>) {
        tray::Panel::toggle(self.tray.as_ref().and_then(tray::Tray::anchor), w, cx)
    }
    fn quit_when_ready(&self, cx: &App) {
        if self.quitting
            && self.connection.is_none()
            && self.reporting.is_none()
            && !matches!(self.busy, Some(Work::Save(_)))
        {
            cx.quit();
        }
    }
    pub fn act(&mut self, action: Act, w: &mut Window, cx: &mut Context<Self>) {
        cx.notify();
        match action {
            Act::Close if self.lib.settings.keep_in_tray && self.tray.is_some() => {
                return cx.hide();
            }
            Act::Close | Act::Quit => {
                self.quitting = true;
                if self.connection.is_some() {
                    self.power(w, cx);
                } else {
                    self.flush_traffic(cx);
                }
                return self.quit_when_ready(cx);
            }
            _ if self.quitting => return,
            Act::Power => return self.power(w, cx),
            _ if !self.ready || self.busy.is_some() => return,
            _ => self.message = None,
        }
        match action {
            Act::Panel => self.toggle_panel(w, cx),
            Act::Page(p) => self.navigate(p, w, cx),
            Act::Back => self.back(w, cx),
            Act::Protocol(p) => {
                self.protocol = p;
                self.udp = false
            }
            Act::Udp => self.udp = !self.udp,
            Act::Paste => self.paste_nodes(w, cx),
            Act::Favorite(id) => self.commit("正在保存", w, cx, move |l| {
                let p = l.get_mut(id)?;
                p.favorite = !p.favorite;
                Ok(String::new())
            }),
            Act::Favorites => {
                self.only_star = !self.only_star;
                self.list_page = 0
            }
            Act::ListPage(p) => self.list_page = p,
            Act::Ports => {
                self.navigate(Page::Routing, w, cx);
                self.mode = Mode::Local;
            }
            Act::Verify => self.verify_exit(),
            Act::Copy | Act::CopyLocal | Act::CopyShell => self.copy(action, cx),
            Act::Mode(m) => self.mode = m,
            Act::Theme(t) => self.preference(w, cx, move |s| s.appearance = t),
            Act::Accent(i) => self.preference(w, cx, move |s| s.accent = i),
            Act::Mask => self.preference(w, cx, |s| s.hide_addresses = !s.hide_addresses),
            Act::Tray => self.preference(w, cx, |s| s.keep_in_tray = !s.keep_in_tray),
            Act::Reconnect => self.commit("正在保存", w, cx, |l| {
                l.settings.reconnect = !l.settings.reconnect;
                Ok("下次连接时生效".into())
            }),
            Act::RefreshEnv => {
                self.inspect();
                self.notice("已请求重新检测网络环境")
            }
            Act::Find => {
                self.navigate(Page::Nodes, w, cx);
                if self.dialog.is_none() {
                    self.fields[F::Filter as usize].update(cx, |input, cx| input.focus(w, cx))
                }
            }
            Act::Dismiss | Act::Close | Act::Power | Act::Quit => {}
            _ if self.link.phase != Phase::Idle => self.error("请先断开连接，再更改出口或节点配置"),
            Act::Dialog(Editor::Edit(id)) => self.edit_node(id, w, cx),
            Act::Dialog(dialog) => {
                if matches!(dialog, Editor::Add | Editor::Import)
                    && !matches!(self.dialog, Some(Editor::Add | Editor::Import))
                {
                    self.navigate(Page::Nodes, w, cx)
                }
                self.dialog = Some(dialog)
            }
            Act::Save => match self.dialog {
                Some(Editor::Add | Editor::Edit(_)) => self.save_node(w, cx),
                Some(Editor::Import) => self.import(None, w, cx),
                None if self.tab == Page::Routing => self.save_routes(w, cx),
                _ => {}
            },
            Act::ChooseFile => self.choose_file(w, cx),
            Act::Select(id) => self.commit("正在切换", w, cx, move |l| {
                l.select(id)?;
                Ok(String::new())
            }),
            Act::Probe(id) => self.probe(id, w, cx),
            Act::Confirm => self.confirm_edit(w, cx),
            Act::Subscribe => {
                let name = self.val(F::Title, cx);
                let url = self.val(F::Url, cx);
                self.commit("正在下载订阅", w, cx, move |l| {
                    let src = Source::new(&name, &url)?;
                    ensure!(
                        !l.sources.iter().any(|n| n.url == src.url),
                        "已存在相同订阅"
                    );
                    Ok(format!("已添加 {} 个节点", src.refresh(l)?))
                })
            }
            Act::Refresh(id) => self.commit("正在更新", w, cx, move |l| {
                let source = l
                    .sources
                    .iter()
                    .find(|n| n.id == id)
                    .context("订阅已移除")?
                    .clone();
                Ok(format!("已更新 {} 个节点", source.refresh(l)?))
            }),
            Act::ModeNow(m) => {
                if m == Mode::Apps && self.lib.settings.apps.is_empty() {
                    if self.dialog.is_some() {
                        return self.error("请先保存或关闭当前配置，再设置应用分流");
                    }
                    self.navigate(Page::Routing, w, cx);
                    self.mode = m;
                    return;
                }
                if self.lib.settings.mode != m {
                    self.commit("正在切换", w, cx, move |l| {
                        l.settings.mode = m;
                        Ok(String::new())
                    });
                }
            }
            Act::Login => self.login(w, cx),
            Act::Sync => self.sync_account(false, w, cx),
        }
    }
}
