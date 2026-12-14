use super::*;
use bridge::{Request, Response};
use gpui_kit::component::{WindowExt, input::InputEvent};

impl Client {
    pub(super) fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        sender: async_channel::Sender<Request>,
    ) -> Self {
        let mut field = |prompt: &'static str, secret: bool| {
            cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(prompt)
                    .masked(secret)
            })
        };
        let query = field("搜索节点或协议", false);
        let identifier = field("用户名或邮箱", false);
        let password = field("密码", true);
        let subscription = field("订阅地址（HTTPS）", true);
        cx.subscribe(&query, |this, cx_input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.filter = cx_input.read(cx).value().trim().to_lowercase();
                this.start = 0;
                cx.notify();
            }
        })
        .detach();
        cx.observe_window_appearance(window, |this, w, cx| this.appearance(w, cx))
            .detach();
        cx.observe_window_activation(window, |this, w, _| this.activity_changed(w))
            .detach();
        cx.observe_window_visibility(window, |this, _, w, _| this.activity_changed(w))
            .detach();
        Self {
            sender,
            page: Page::Overview,
            query,
            identifier,
            password,
            subscription,
            state: json!({}),
            history: History::default(),
            latency: Default::default(),
            scope: 0,
            start: 0,
            filter: String::new(),
            busy: None,
            polling: false,
            active: window.is_window_active() && window.is_visible(),
            refresh_task: None,
            cancelled_probes: 0,
            show_ip: false,
            night: false,
            diagnostics: String::new(),
            probes: Default::default(),
            probe_id: None,
            sort_desc: false,
            groups: Value::Null,
            last_full: Instant::now(),
        }
    }
    pub(super) fn start(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (sender, rx) = bridge::start();
        Self::with_bridge(window, cx, sender, rx)
    }

    fn with_bridge(
        window: &mut Window,
        cx: &mut Context<Self>,
        sender: async_channel::Sender<Request>,
        rx: async_channel::Receiver<Response>,
    ) -> Self {
        let mut ui = Self::new(window, cx, sender);
        ui.refresh(true);
        cx.spawn_in(window, async move |this, cx| {
            while let Ok(reply) = rx.recv().await {
                if this
                    .update_in(cx, |s, w, cx| s.receive(reply, w, cx))
                    .is_err()
                {
                    return;
                }
            }
            // EOF means the parent (including its tray and session) has gone away.
            let _ = cx.update(|_, cx| cx.quit());
        })
        .detach();
        ui
    }
    fn activity_changed(&mut self, w: &Window) {
        let active = w.is_window_active() && w.is_visible();
        if self.active == active {
            return;
        }
        self.active = active;
        self.refresh_task = None;
        if active {
            self.refresh(true);
        }
    }
    fn schedule_refresh(&mut self, cx: &mut Context<Self>) {
        self.refresh_task = None;
        if !self.active || self.busy.is_some() || self.polling {
            return;
        }
        let seconds = match self.page {
            Page::Overview if self.online() => 1,
            Page::Overview | Page::Nodes | Page::Rules | Page::Diagnostics => 4,
            _ => return,
        };
        self.refresh_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_secs(seconds))
                .await;
            let _ = this.update(cx, |s, _| {
                // A pulse cannot report account sync or edits from the advanced window.
                s.refresh(
                    s.state.get("sources").is_none()
                        || s.last_full.elapsed() >= Duration::from_secs(15),
                );
            });
        }));
    }
    fn appearance(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let night = match string(&self.state, "appearance") {
            "light" => false,
            "dark" => true,
            _ => ThemeMode::from(w.appearance()) == ThemeMode::Dark,
        };
        if self.night != night {
            self.night = night;
            apply_theme(cx, night);
        }
    }
    fn refresh(&mut self, full: bool) {
        if self.polling || self.busy.is_some() {
            return;
        }
        self.refresh_task = None;
        let action = if full { "state" } else { "pulse" };
        self.polling = self.sender.try_send(Request::empty(action)).is_ok();
    }
    pub(super) fn send(&mut self, action: &'static str, body: Value, cx: &mut Context<Self>) {
        if action == "disconnect" {
            self.cancel_probes();
        }
        if self.busy.is_some() {
            return;
        }
        let elevate = match action {
            "connect" | "reconnect" => on(self.opts(), "tunEnabled"),
            "settings" => on(&body, "tunEnabled") && !on(self.opts(), "tunEnabled"),
            _ => false,
        };
        match self.sender.try_send(Request {
            action,
            body,
            elevate,
        }) {
            Ok(()) => (),
            Err(async_channel::TrySendError::Closed(_)) => return,
            Err(async_channel::TrySendError::Full(req)) => {
                // busy reserves the next slot for this action without blocking the UI.
                let sender = self.sender.clone();
                cx.spawn(async move |_, _| {
                    let _ = sender.send(req).await;
                })
                .detach();
            }
        }
        self.refresh_task = None;
        self.busy = Some(action);
        cx.notify();
    }
    fn accept(&mut self, state: Value, w: &mut Window, cx: &mut Context<Self>) -> bool {
        if !state["traffic"].is_object() {
            w.push_notification("本机状态格式异常", cx);
            return false;
        }
        let first = self.state.get("traffic").is_none();
        let new_session = state["traffic"]["startedAt"] != self.st()["startedAt"]
            || state["selected"] != self.state["selected"];
        if new_session {
            self.show_ip = false;
            self.diagnostics.clear();
            self.groups = Value::Null;
        }
        let full = state.get("sources").is_some();
        let mut redraw = first || new_session;
        let mut sources_changed = false;
        let Value::Object(fields) = state else {
            unreachable!()
        };
        if full {
            self.last_full = Instant::now();
            self.state.as_object_mut().unwrap().retain(|k, _| {
                let keep = fields.contains_key(k);
                redraw |= !keep;
                keep
            });
        } else if new_session && self.active {
            self.refresh(true);
        }
        for (key, value) in fields {
            if self.state.get(&key) == Some(&value) {
                continue;
            }
            redraw |= match key.as_str() {
                "elapsed" | "wanted" => self.page == Page::Overview,
                "traffic" => match self.page {
                    Page::Overview => true,
                    Page::Nodes => {
                        health(self.st()) != health(&value)
                            || self.st()["latencyMS"] != value["latencyMS"]
                    }
                    Page::Diagnostics => {
                        health(self.st()) != health(&value)
                            || self.st()["lastError"] != value["lastError"]
                    }
                    Page::Rules => self.online() != on(&value, "running"),
                    _ => false,
                },
                _ => true,
            };
            sources_changed |= key == "sources";
            self.state[key] = value;
        }
        if full {
            self.appearance(w, cx);
            if first && !string(&self.state, "identifier").is_empty() {
                let id = string(&self.state, "identifier").to_owned();
                self.identifier
                    .update(cx, |input, cx| input.set_value(id, w, cx));
            }
            if sources_changed && !self.latency.is_empty() {
                let ids: std::collections::HashSet<_> = self.state["sources"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|r| string(r, "id"))
                    .collect();
                self.latency.retain(|id, _| ids.contains(id.as_str()));
            }
        }
        self.history
            .push(&self.state["traffic"], num(&self.state, "elapsed"));
        redraw
    }
    fn receive(&mut self, reply: Response, w: &mut Window, cx: &mut Context<Self>) {
        let action = reply.action;
        let poll = matches!(action, "pulse" | "state");
        if poll {
            self.polling = false;
            // A poll sent before the cancelled probe cannot interrupt it.
            if self.cancelled_probes > 0 {
                self.refresh(false);
            }
            if action == "pulse" && !self.active {
                return;
            }
        } else if action == "source/probe" && self.cancelled_probes > 0 {
            self.cancelled_probes -= 1;
            return;
        } else {
            self.busy = None;
        }
        if let Some(state) = reply.state {
            self.accept(state, w, cx);
        }
        if let Ok(data) = &reply.result
            && let Some(warning) = data["warning"].as_str()
        {
            w.push_notification(warning.to_owned(), cx)
        }
        if action == "source/probe" {
            if let Some(id) = self.probe_id.take() {
                self.latency
                    .insert(id, reply.result.as_ref().map_or(0, |v| num(v, "latencyMs")));
            }
            if self.start_probe() {
                return;
            }
        }
        let mut redraw = !poll;
        match reply.result {
            Err(e) => {
                if action != "source/probe" {
                    w.push_notification(e, cx)
                }
            }
            Ok(mut data) => match action {
                "state" | "pulse" => redraw = self.accept(data, w, cx) && self.active,
                "source/select" | "account/login" => self.page = Page::Overview,
                "file" | "source/import" => {
                    self.page = Page::Nodes;
                    self.scope = 0;
                    self.start = 0;
                    self.query
                        .update(cx, |input, cx| input.set_value("", w, cx));
                    w.push_notification("导入成功", cx)
                }
                "engine/probe" if self.page == Page::Diagnostics => {
                    self.send("engine/diagnostics", json!({}), cx)
                }
                "engine/diagnostics" => self.diagnostics = string(&data, "report").to_owned(),
                "account/sync" | "source/refresh" => w.push_notification("已更新节点库", cx),
                "update/check" if !on(&data, "available") => {
                    w.push_notification("未发现新版本", cx)
                }
                "engine/groups" | "preview" => self.groups = data.take(),
                "engine/select" | "preview/select" => self.fetch_groups(cx),
                _ => (),
            },
        }
        self.schedule_refresh(cx);
        if redraw {
            cx.notify();
        }
    }
    pub(super) fn navigate(&mut self, page: Page, cx: &mut Context<Self>) {
        self.page = page;
        if self.busy == Some("source/probe")
            && matches!(
                page,
                Page::Preferences | Page::Subscriptions | Page::Account
            )
        {
            return self.stop_probes(cx);
        }
        self.cancel_probes();
        if page == Page::Diagnostics {
            self.send("engine/diagnostics", json!({}), cx)
        }
        if page == Page::Rules {
            self.fetch_groups(cx)
        }
        self.schedule_refresh(cx);
        cx.notify()
    }
    pub(super) fn fetch_groups(&mut self, cx: &mut Context<Self>) {
        self.groups = Value::Null;
        if !self.selected().is_null() {
            self.send(
                if self.online() {
                    "engine/groups"
                } else {
                    "preview"
                },
                json!({}),
                cx,
            )
        }
    }
    fn cancel_probes(&mut self) {
        self.probes.clear();
        self.probe_id = None;
        if self.busy == Some("source/probe") {
            self.cancelled_probes += 1;
            self.busy = None;
        }
    }
    pub(super) fn stop_probes(&mut self, cx: &mut Context<Self>) {
        self.cancel_probes();
        // Any new request interrupts the parent's probe. Its reply still arrives first.
        self.refresh(false);
        cx.notify();
    }
    fn start_probe(&mut self) -> bool {
        let Some(id) = self.probes.pop_front() else {
            return false;
        };
        let req = Request {
            action: "source/probe",
            body: json!({"id":id}),
            elevate: false,
        };
        if self.sender.try_send(req).is_err() {
            self.probes.clear();
            return false;
        }
        self.refresh_task = None;
        self.busy = Some("source/probe");
        self.probe_id = Some(id);
        true
    }
    pub(super) fn probe_next(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_none() && self.start_probe() {
            cx.notify();
        }
    }
    pub(super) fn pick_file(&mut self, cx: &mut Context<Self>) {
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择 .conf、.ygnode 或 Clash YAML".into()),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = picked.await
                && let Some(path) = paths.first()
            {
                let _ = this.update(cx, |s, cx| s.send("file", json!({"path":path}), cx));
            }
        })
        .detach();
    }
    pub(super) fn opts(&self) -> &Value {
        &self.state["settings"]
    }
    pub(super) fn st(&self) -> &Value {
        &self.state["traffic"]
    }
    pub(super) fn online(&self) -> bool {
        on(self.st(), "running")
    }
    pub(super) fn sources(&self) -> &[Value] {
        self.state["sources"].as_array().map_or(&[], Vec::as_slice)
    }
    pub(super) fn selected(&self) -> &Value {
        self.sources()
            .iter()
            .find(|s| s["id"] == self.state["selected"])
            .unwrap_or(&Value::Null)
    }
    pub(super) fn latency(&self, s: &Value) -> Option<u64> {
        if self.online() && self.state["selected"] == s["id"] {
            match self.st()["latencyMS"].as_i64() {
                Some(value) => return Some(value.max(0) as u64),
                None => return None,
            }
        }
        self.latency
            .get(string(s, "id"))
            .copied()
            .or_else(|| s["latencyMs"].as_u64())
    }
}

#[cfg(all(test, feature = "preview"))]
mod tests {
    use super::{Client, Page, Request, Response};
    use gpui_kit::{AppContext, TestAppContext, TestDispatcher};
    use serde_json::{Value, json};
    use std::{cell::Cell, rc::Rc, time::Duration};

    fn state() -> Value {
        json!({"traffic":{"running":true,"startedAt":"a"},"elapsed":10,"selected":"a",
            "sources":[{"id":"a"},{"id":"b"}],"settings":{}})
    }

    fn reply(action: &'static str, data: Value) -> Response {
        Response {
            action,
            result: Ok(data),
            state: None,
        }
    }

    fn window_test(
        test: impl FnOnce(
            &mut gpui_kit::VisualTestContext,
            gpui_kit::Entity<Client>,
            async_channel::Receiver<Request>,
            async_channel::Sender<Response>,
            Rc<Cell<usize>>,
        ),
    ) {
        let mut app = TestAppContext::build(TestDispatcher::new(0), None);
        app.update(gpui_kit::init);
        let cx = app.add_empty_window();
        let (submit, requests) = crate::bridge::request_channel();
        let (responses, rx) = async_channel::bounded(2);
        let ui = cx.update(|w, cx| cx.new(|cx| Client::with_bridge(w, cx, submit, rx)));
        cx.update(|w, _| w.activate_window());
        cx.run_until_parked();
        assert_eq!(requests.try_recv().unwrap().action, "state");
        responses.try_send(reply("state", state())).unwrap();
        cx.run_until_parked();
        let redraws = Rc::new(Cell::new(0));
        let n = redraws.clone();
        cx.update(|_, cx| cx.observe(&ui, move |_, _| n.set(n.get() + 1)).detach());
        test(cx, ui, requests, responses, redraws);
    }

    #[test]
    fn blur_parks_until_activation() {
        window_test(|cx, _, requests, _responses, _| {
            cx.deactivate_window();
            for _ in 0..8 {
                cx.background_executor.advance_clock(Duration::from_secs(1));
                cx.run_until_parked();
                assert!(requests.is_empty(), "idle ping");
            }
            cx.update(|w, _| w.activate_window());
            cx.run_until_parked();
            assert_eq!(requests.try_recv().unwrap().action, "state");
        });
    }

    #[test]
    fn no_repaint_for_duplicate_state_or_invisible_metrics() {
        window_test(|cx, ui, requests, responses, redraws| {
            let mut full = state();
            full["sources"] = json!((0..1024).map(|i| json!({"id":i})).collect::<Vec<_>>());
            ui.update(cx, |s, cx| s.navigate(Page::Nodes, cx));
            cx.run_until_parked();
            responses.try_send(reply("state", full.clone())).unwrap();
            cx.run_until_parked();
            redraws.set(0);
            responses.try_send(reply("state", full.clone())).unwrap();
            cx.run_until_parked();
            assert_eq!(redraws.get(), 0, "duplicate state");
            full["elapsed"] = json!(11);
            full["traffic"]["rxRate"] = json!(200);
            responses.try_send(reply("state", full.clone())).unwrap();
            cx.run_until_parked();
            assert_eq!(redraws.get(), 0, "invisible traffic");
            full["sources"][0]["name"] = json!("changed");
            responses.try_send(reply("state", full)).unwrap();
            cx.run_until_parked();
            assert_eq!(redraws.get(), 1, "real node change");
            drop(requests);
        });
    }

    #[test]
    fn static_page_parks_and_live_overview_samples() {
        window_test(|cx, ui, requests, responses, _| {
            cx.background_executor.advance_clock(Duration::from_secs(1));
            cx.run_until_parked();
            assert_eq!(requests.try_recv().unwrap().action, "pulse");
            ui.update(cx, |s, cx| s.navigate(Page::Preferences, cx));
            responses
                .try_send(reply(
                    "pulse",
                    json!({"traffic":{"running":true,"startedAt":"a"},"elapsed":11,"selected":"a"}),
                ))
                .unwrap();
            cx.run_until_parked();
            assert!(
                !cx.dispatcher.advance_clock_to_next_timer(),
                "unneeded timer"
            );
        });
    }

    #[test]
    fn stopping_probes_accepts_disconnect_and_ignores_late_reply() {
        window_test(|cx, ui, requests, responses, _| {
            ui.update(cx, |s, cx| {
                s.page = Page::Nodes;
                s.probes = ["a".into(), "b".into()].into();
                s.probe_next(cx);
                assert_eq!(requests.try_recv().unwrap().action, "source/probe");
                s.probes.clear();
                s.probe_id = None;
                s.navigate(Page::Overview, cx);
                s.send("disconnect", json!({}), cx);
            });
            assert_eq!(requests.try_recv().unwrap().action, "disconnect");
            responses
                .try_send(reply("source/probe", json!({"latencyMs":42})))
                .unwrap();
            cx.run_until_parked();
            ui.update(cx, |s, _| {
                assert!(s.latency.is_empty());
                assert_eq!(s.busy, Some("disconnect"));
            });
            assert!(requests.is_empty());
        });
    }

    #[test]
    fn explicit_stop_signals_parent_and_new_batch_ignores_old_reply() {
        window_test(|cx, ui, requests, responses, _| {
            ui.update(cx, |s, cx| {
                s.page = Page::Nodes;
                s.probes = ["a".into(), "b".into()].into();
                s.probe_next(cx);
                assert_eq!(requests.try_recv().unwrap().action, "source/probe");
                s.stop_probes(cx);
                assert_eq!(requests.try_recv().unwrap().action, "pulse");
                assert!(s.busy.is_none());
                s.probes = ["c".into()].into();
                s.probe_next(cx);
                assert_eq!(requests.try_recv().unwrap().body["id"], "c");
            });
            responses
                .try_send(reply("source/probe", json!({"latencyMs":99})))
                .unwrap();
            responses
                .try_send(reply(
                    "pulse",
                    json!({"traffic":{"running":true,"startedAt":"a"},"elapsed":11,"selected":"a"}),
                ))
                .unwrap();
            cx.run_until_parked();
            ui.update(cx, |s, _| {
                assert!(s.latency.is_empty());
                assert_eq!(s.probe_id.as_deref(), Some("c"));
            });
            responses
                .try_send(reply("source/probe", json!({"latencyMs":55})))
                .unwrap();
            cx.run_until_parked();
            ui.update(cx, |s, _| assert_eq!(s.latency["c"], 55));
            assert!(requests.is_empty());
        });
    }

    #[test]
    fn offline_overview_uses_a_slow_pulse_then_refreshes_on_session_change() {
        window_test(|cx, ui, requests, responses, _| {
            let mut full = state();
            full["traffic"] = json!({"running":false});
            responses.try_send(reply("state", full)).unwrap();
            cx.run_until_parked();
            ui.update(cx, |s, _| s.last_full -= Duration::from_secs(5));
            cx.background_executor.advance_clock(Duration::from_secs(4));
            cx.run_until_parked();
            assert_eq!(requests.try_recv().unwrap().action, "pulse");
            responses
                .try_send(reply(
                    "pulse",
                    json!({"traffic":{"running":true,"startedAt":"b"},"elapsed":0,"selected":"b"}),
                ))
                .unwrap();
            cx.run_until_parked();
            assert_eq!(requests.try_recv().unwrap().action, "state");
            ui.update(cx, |s, _| assert_eq!(s.sources().len(), 2));
        });
    }

    #[test]
    fn stopping_during_an_earlier_poll_still_interrupts_probe() {
        window_test(|cx, ui, requests, responses, _| {
            ui.update(cx, |s, cx| {
                s.page = Page::Nodes;
                s.refresh(true);
                s.probes = ["a".into()].into();
                s.probe_next(cx);
                s.stop_probes(cx);
            });
            assert_eq!(requests.try_recv().unwrap().action, "state");
            assert_eq!(requests.try_recv().unwrap().action, "source/probe");
            responses.try_send(reply("state", state())).unwrap();
            cx.run_until_parked();
            assert_eq!(requests.try_recv().unwrap().action, "pulse");
        });
    }

    #[test]
    fn stop_then_disconnect_does_not_drop_the_disconnect() {
        window_test(|cx, ui, requests, _responses, _| {
            ui.update(cx, |s, cx| {
                s.page = Page::Nodes;
                s.probes = ["a".into()].into();
                s.probe_next(cx);
                s.stop_probes(cx);
                s.navigate(Page::Overview, cx);
                s.send("disconnect", json!({}), cx);
            });
            cx.run_until_parked();
            for expected in ["source/probe", "pulse", "disconnect"] {
                assert_eq!(requests.try_recv().unwrap().action, expected);
            }
        });
    }

    #[test]
    fn disconnect_survives_a_full_queue_after_rapid_restarts() {
        window_test(|cx, ui, requests, _responses, _| {
            ui.update(cx, |s, cx| {
                s.page = Page::Nodes;
                for _ in 0..2 {
                    s.probes = ["a".into()].into();
                    s.probe_next(cx);
                    s.stop_probes(cx);
                }
                s.send("disconnect", json!({}), cx);
            });
            cx.run_until_parked();
            for expected in ["source/probe", "pulse", "source/probe", "disconnect"] {
                assert_eq!(requests.try_recv().unwrap().action, expected);
                cx.run_until_parked();
            }
        });
    }

    #[test]
    fn probe_batch_does_not_repaint_and_resort_per_node() {
        window_test(|cx, ui, requests, responses, redraws| {
            ui.update(cx, |s, cx| {
                s.page = Page::Nodes;
                s.probes = (0..128).map(|i| i.to_string()).collect();
                s.probe_next(cx);
            });
            for i in 0..128 {
                let req = requests.try_recv().unwrap();
                assert_eq!(req.body["id"], i.to_string());
                responses
                    .try_send(reply("source/probe", json!({"latencyMs":42})))
                    .unwrap();
                cx.run_until_parked();
            }
            assert_eq!(redraws.get(), 2, "only start and completion");
            ui.update(cx, |s, _| assert_eq!(s.latency.len(), 128));
        });
    }
}
