use super::*;
use crate::engine::Totals;
use gpui_kit::TestSupportExt;

fn tiny(t: impl Into<SharedString>, color: Hsla) -> Div {
    strong(t, 10.5)
        .text_color(color)
        .rounded(px(5.))
        .px(px(6.))
        .py(px(1.))
        .bg(color.opacity(0.095))
}
fn chart(c: Ink, data: Vec<Totals>, one: bool) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, win, _| {
            let width = f32::from(b.size.width);
            let height = f32::from(b.size.height) - 3.;
            let max = data
                .iter()
                .map(|p| p.download.max(p.upload))
                .max()
                .unwrap_or_default()
                .max(if one { 120 } else { 1024 }) as f32;
            let pos = |x: f32, y: f32| point(b.left() + px(x), b.top() + px(y));
            let mut grid = PathBuilder::stroke(px(0.7));
            for i in 1..=2 {
                for j in (0..width as usize).step_by(6) {
                    let y = height * i as f32 / 3.;
                    grid.move_to(pos(j as f32, y));
                    grid.line_to(pos(j as f32 + 3., y))
                }
            }
            let paint = |win: &mut Window, builder: PathBuilder, color: Background| {
                let _ = builder.build().map(|p| win.paint_path(p, color));
            };
            paint(win, grid, c.edge.into());
            if data.is_empty() {
                return;
            }
            for up in [true, false] {
                if up && one {
                    continue;
                }
                let color = if one {
                    c.good
                } else if up {
                    rgb(0x08a3a8).into()
                } else {
                    c.button
                };
                let mut path = PathBuilder::stroke(px(1.8));
                let mut area = PathBuilder::fill();
                let x0 = width * (60 - data.len()) as f32 / 59.;
                let mut last = pos(x0, 0.);
                area.move_to(pos(x0, height));
                for (i, t) in data.iter().enumerate() {
                    let v = if up { t.upload } else { t.download };
                    let p = pos(
                        x0 + i as f32 * width / 59.,
                        height - (v as f32 / max) * height * 0.9,
                    );
                    if i == 0 {
                        path.move_to(p)
                    } else {
                        path.line_to(p)
                    }
                    area.line_to(p);
                    last = p
                }
                area.line_to(pos(width, height));
                area.close();
                paint(
                    win,
                    area,
                    blend(color.opacity(0.18), color.opacity(0.01), 180.),
                );
                paint(win, path, color.into());
                win.paint_quad(
                    fill(
                        Bounds::new(
                            point(last.x - px(2.), last.y - px(2.)),
                            size(px(4.), px(4.)),
                        ),
                        color,
                    )
                    .corner_radii(px(2.)),
                );
            }
        },
    )
    .size_full()
}
pub fn mode_picker(current: Mode, c: Ink, cx: &mut Context<Client>) -> Div {
    row(1.)
        .p(px(2.))
        .rounded_full()
        .bg(c.fill)
        .border_1()
        .border_color(c.edge)
        .children(Mode::ALL.into_iter().enumerate().map(|(i, mode)| {
            let active = current == mode;
            hit(("quick-mode", i), mode.overview(), Act::ModeNow(mode), cx)
                .w(px(69.))
                .h(px(22.))
                .rounded_full()
                .when(active, |e| e.bg(c.paint()).text_color(rgb(0xffffff)))
                .when(!active, |e| e.hover(|e| e.bg(c.hover)))
                .child(tab_label(mode.overview(), 11.5, active))
        }))
}
impl Client {
    pub(super) fn status(&self) -> &'static str {
        match self.link.phase {
            Phase::Online if self.checking => "正在核验",
            Phase::Online if self.lib.settings.mode == Mode::Local => "本地代理运行中",
            Phase::Online => "已连接",
            Phase::Idle => "未连接",
            Phase::Blocked => "已阻断",
            _ => self.stage,
        }
    }
    pub(super) fn safe_name<'a>(&self, n: &'a Proxy) -> &'a str {
        if self.lib.settings.hide_addresses && n.name == n.host() {
            "已隐藏地址"
        } else {
            n.name.as_str()
        }
    }
    pub(super) fn latency(&self) -> Option<u64> {
        self.latencies
            .back()
            .copied()
            .or_else(|| self.tests.get(&self.lib.selected?).map(|v| v.1))
    }
    fn orb(&self, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let blocked = self.link.phase == Phase::Blocked;
        let active = self.link.online();
        let busy = matches!(self.link.phase, Phase::Starting | Phase::Stopping);
        let tint = if blocked { c.risk } else { c.accent };
        let glow = if active { 0x7869ff6e } else { 0x826cff24 };
        let hint = match self.link.phase {
            Phase::Idle => "连接",
            Phase::Starting | Phase::Stopping => "取消连接",
            _ => "断开连接",
        };
        let icon = if busy {
            svg()
                .path(I::LoaderCircle.path())
                .text_color(tint)
                .size(px(28.))
                .when(!cx.reduce_motion(), |e| {
                    e.with_timed_transformation(TimedTransformation::rotation(
                        Duration::from_millis(960),
                        Transformation::default(),
                    ))
                })
                .into_any_element()
        } else {
            glyph(if blocked { I::ShieldAlert } else { I::Power }, 29.).into_any_element()
        };
        let power = hit("power", hint, Act::Power, cx)
            .size(px(76.))
            .rounded_full()
            .bg(if active { c.paint() } else { c.veil() })
            .text_color(if active { rgb(0xffffff).into() } else { tint })
            .hover(|e| e.shadow(vec![shadow(0., 10., 0x7359ee72)]))
            .active(|e| e.opacity(0.6))
            .child(icon);
        let ring = |size| center().size(px(size)).rounded_full();
        let rim = if active || busy {
            c.paint()
        } else {
            blend(c.button.opacity(0.25), c.end.opacity(0.42), 140.)
        };
        let button = ring(88.)
            .bg(rim)
            .shadow(vec![shadow(0., 9., glow)])
            .child(ring(84.).bg(c.bg).child(power));
        center().size(px(92.)).flex_shrink_0().child(button)
    }
    fn takeover(&self, tun: bool, compact: bool, cx: &mut Context<Self>) -> Hit {
        let c = self.ink;
        let on = tun && self.tun_active();
        let (key, name, icon) = if tun {
            ("tun-info", "Tun 虚拟网卡", I::ShieldHalf)
        } else {
            ("system-info", "系统代理", I::Globe)
        };
        let (subtitle, short, badge) = match (tun, on, self.helper_ok) {
            (true, true, _) => ("通过虚拟网卡接管流量", "已接管流量", "已启用"),
            (true, _, Some(false)) => ("点击授权启用服务", "点击授权", "启用服务"),
            (true, _, ready) => (
                "全局代理和应用分流",
                "全局与分流",
                if ready.is_some() {
                    "已就绪"
                } else {
                    "待检测"
                },
            ),
            _ if self.proxy_active == Some(true) => {
                ("现有代理由其他应用管理", "其他应用管理", "外部管理")
            }
            _ => ("保留 macOS 系统代理设置", "保留系统设置", "未接管"),
        };
        let action = if tun && !on && self.helper_ok == Some(false) {
            Act::Dialog(Editor::Enable)
        } else {
            Act::Page(Page::Routing)
        };
        hit(key, name, action, cx)
            .flex_1()
            .min_w_0()
            .justify_start()
            .gap(px(if compact { 4. } else { 7. }))
            .px(px(if compact { 5. } else { 7. }))
            .h(px(44.))
            .rounded(px(11.))
            .bg(c.fill)
            .border_1()
            .border_color(if on { c.end.opacity(0.5) } else { c.edge })
            .when(on, |e| e.bg(c.veil()))
            .hover(|e| e.border_color(c.button.opacity(0.45)))
            .child(
                center()
                    .size(px(if compact { 24. } else { 28. }))
                    .flex_shrink_0()
                    .rounded(px(8.))
                    .bg(c.muted.opacity(0.09))
                    .when(on, |e| e.bg(c.paint()))
                    .child(glyph(icon, 14.).text_color(if on {
                        rgb(0xffffff).into()
                    } else {
                        c.muted
                    })),
            )
            .child(
                col(0.)
                    .flex_1()
                    .min_w_0()
                    .child(
                        strong(name, 12.)
                            .id(("service-title", usize::from(tun)))
                            .test_support()
                            .text_color(if on { c.accent } else { c.ink }),
                    )
                    .child(
                        self.muted(if compact { short } else { subtitle }, 10.5)
                            .truncate(),
                    ),
            )
            .child(tiny(badge, if on { c.good } else { c.muted }))
    }
    fn console(&self, compact: bool, p: Option<&Proxy>, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let active = self.link.online();
        let mode = self.lib.settings.mode;
        let msg = if let Some(n) = p {
            let host = if active && mode.tun() {
                self.device.clone()
            } else if active {
                self.local_address()
            } else {
                "等待连接".into()
            };
            format!("{}  ·  {}  ·  {host}", self.safe_name(n), mode.overview())
        } else {
            "添加或导入节点，设置此 Mac 的出口 IP".to_owned()
        };
        let check = match (active, mode) {
            (true, Mode::Apps) => Act::Page(Page::Check),
            (true, _) => Act::Verify,
            _ => p.map_or(Act::RefreshEnv, |n| Act::Probe(n.id)),
        };
        let dot = match self.link.phase {
            Phase::Online => c.good,
            Phase::Blocked => c.risk,
            _ => c.muted.opacity(0.68),
        };
        let body = col(5.)
            .justify_center()
            .min_w_0()
            .flex_1()
            .child(
                row(8.)
                    .child(div().size(px(7.)).rounded_full().bg(dot))
                    .child(strong(self.status(), 17.))
                    .when(active, |e| {
                        e.child(tiny(elapsed(self.meter.elapsed), c.accent))
                    }),
            )
            .child(
                row(6.)
                    .when_some(p, |r, n| r.child(tiny(n.kind().to_uppercase(), c.muted)))
                    .child(self.muted(msg, 12.).truncate()),
            )
            .child(
                row(6.).child(mode_picker(mode, c, cx)).child(
                    icon_btn("quick-test", I::RotateCw, "检测出口", check, cx)
                        .size(px(26.))
                        .rounded_full()
                        .border_1()
                        .border_color(c.edge)
                        .bg(c.bg),
                ),
            );
        let b = c
            .tile()
            .size_full()
            .px(px(12.))
            .py(px(16.))
            .justify_between()
            .child(row(14.).child(self.orb(cx)).child(body))
            .child(
                row(8.)
                    .child(self.takeover(true, compact, cx))
                    .child(self.takeover(false, compact, cx)),
            );
        col(0.)
            .min_w_0()
            .h(px(186.))
            .rounded(px(14.))
            .bg(if active { c.paint() } else { c.veil() })
            .p(px(if active { 1.5 } else { 1. }))
            .shadow(vec![shadow(
                1.,
                7.,
                if active { 0x4757ee30 } else { 0x4358c111 },
            )])
            .child(b)
    }
    fn throughput(&self) -> Div {
        let c = self.ink;
        let m = &self.meter;
        let current = |dir: I, value: u64, color: Hsla| {
            row(3.)
                .child(glyph(dir, 12.).text_color(color))
                .child(strong(format!("{}/s", bytes(value)), 11.5))
        };
        c.tile()
            .min_w_0()
            .h(px(186.))
            .py(px(10.))
            .px(px(12.))
            .gap(px(4.))
            .child(
                row(7.)
                    .child(strong("实时吞吐", 12.).text_color(c.muted))
                    .child(gap())
                    .child(current(I::ArrowDown, m.rate.download, c.accent))
                    .child(current(I::ArrowUp, m.rate.upload, rgb(0x079c99).into())),
            )
            .child(div().flex_1().min_h_0().child(chart(
                c,
                m.history.iter().copied().collect(),
                false,
            )))
            .child(
                row(0.)
                    .justify_between()
                    .child(self.muted(format!("累计下行 {}", bytes(m.accumulated.download)), 11.))
                    .child(self.muted(format!("累计上行 {}", bytes(m.accumulated.upload)), 11.)),
            )
    }
    fn route_track(&self, n: Option<&Proxy>, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let online = self.link.online();
        let point_view = |i: I, title: String, desc: String| {
            col(1.)
                .items_center()
                .w(px(124.))
                .flex_shrink_0()
                .child(
                    center()
                        .size(px(32.))
                        .mb(px(1.))
                        .rounded_full()
                        .border_1()
                        .border_color(c.button.opacity(0.65))
                        .bg(c.veil())
                        .text_color(c.accent)
                        .shadow(vec![shadow(1., 5., 0x734bff18)])
                        .child(glyph(i, 16.)),
                )
                .child(strong(title, 11.5).max_w_full().truncate())
                .child(self.muted(desc, 10.5).max_w_full().truncate())
        };
        let track = |tag: String, title: &'static str, good: bool| {
            let dots = [c.button, c.button, c.end, c.end].map(|color| {
                div()
                    .size(px(5.))
                    .rounded_full()
                    .bg(color)
                    .shadow(vec![shadow(0., 5., 0x6270ed73)])
            });
            let line = row(0.)
                .w_full()
                .absolute()
                .h(px(3.))
                .justify_between()
                .bg(if online { c.paint() } else { c.veil() })
                .rounded_full()
                .children(dots);
            let badge = center()
                .h(px(20.))
                .px(px(9.))
                .rounded_full()
                .border_1()
                .border_color(c.edge)
                .bg(c.bg)
                .shadow(vec![shadow(1., 4., 0x2238550e)])
                .child(strong(tag, 11.).text_color(if good { c.good } else { c.muted }));
            let stripe = center()
                .relative()
                .w_full()
                .h(px(21.))
                .child(line)
                .child(badge);
            col(10.)
                .flex_1()
                .min_w_0()
                .items_center()
                .pt(px(6.))
                .child(stripe)
                .child(label(title, 10.5).text_color(c.muted.opacity(0.8)))
        };
        let exit = self.current_exit();
        let matched = self.exit_verified(n.and_then(|p| p.expected), std::time::Instant::now());
        let check = if matched {
            "一致"
        } else if exit.is_some() {
            "已检测"
        } else {
            "—"
        };
        let ms = self.latency();
        let title = if self.lib.settings.mode == Mode::Apps {
            "节点出口"
        } else {
            "出口"
        };
        let destination = exit.map_or("—".into(), |v| self.address(v.ip));
        let jump = hit("check-shortcut", "查看出口核验", Page::Check, cx);
        c.tile().h(px(86.)).justify_center().child(
            row(0.)
                .items_start()
                .child(point_view(I::Laptop, "本机".into(), self.status().into()))
                .child(track(
                    ms.map_or("—".into(), |v| format!("{v} ms")),
                    "检测耗时",
                    ms.is_some(),
                ))
                .child(point_view(
                    I::Server,
                    n.map_or_else(|| "待选节点".into(), |v| self.safe_name(v).to_string()),
                    n.map_or_else(|| "—".into(), |v| v.kind().to_uppercase()),
                ))
                .child(track(check.into(), "出口核验", matched))
                .child(jump.child(point_view(I::Globe, title.into(), destination))),
        )
    }
    fn quick_nodes(&self, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let nodes = &self.lib.nodes;
        let bar = row(7.)
            .child(strong("常用节点快切", 12.).text_color(c.muted))
            .child(tiny(format!("{} 个节点", nodes.len()), c.muted))
            .child(gap())
            .child(
                hit("all", "全部节点", Page::Nodes, cx)
                    .gap(px(3.))
                    .text_color(c.accent)
                    .child(strong("全部节点", 11.5))
                    .child(glyph(I::ChevronRight, 12.)),
            );
        let mut items = row(8.).w_full();
        if nodes.is_empty() {
            items = items
                .child(
                    hit("new-home", "添加节点", Editor::Add, cx)
                        .gap(px(6.))
                        .px(px(15.))
                        .h(px(35.))
                        .rounded(px(9.))
                        .text_color(rgb(0xffffff))
                        .bg(c.paint())
                        .active(|s| s.opacity(0.75))
                        .child(glyph(I::Plus, 15.))
                        .child(strong("添加节点", 12.)),
                )
                .child(self.import_button("import-home", cx).h(px(34.)))
                .child(
                    self.muted("支持 SOCKS5、HTTP(S)、WireGuard 和 Clash YAML", 11.5)
                        .ml(px(6.)),
                );
        } else {
            for (k, n) in self.lib.quick_nodes().enumerate() {
                let active = Some(n.id) == self.lib.selected;
                let name = SharedString::from(self.safe_name(n).to_owned());
                items = items.child(
                    hit(("quick", k), name.clone(), Act::Select(n.id), cx)
                        .flex_1()
                        .min_w_0()
                        .max_w(relative(0.245))
                        .justify_start()
                        .gap(px(6.))
                        .h(px(36.))
                        .px(px(9.))
                        .rounded(px(9.))
                        .border_1()
                        .border_color(c.edge)
                        .bg(c.fill)
                        .when(active, |s| {
                            s.bg(c.veil())
                                .border_color(c.end.opacity(0.7))
                                .text_color(c.accent)
                        })
                        .hover(|s| s.border_color(c.button))
                        .child(glyph(if n.favorite { I::StarFill } else { I::Server }, 13.))
                        .child(strong(name, 12.).truncate().flex_1())
                        .when_some(self.tests.get(&n.id), |e, (_, ms)| {
                            e.child(strong(format!("{ms} ms"), 11.).text_color(c.good))
                        }),
                )
            }
        }
        c.tile()
            .h(px(79.))
            .px(px(12.))
            .py(px(9.))
            .justify_between()
            .child(bar)
            .child(items)
    }
    fn details(&self, n: Option<&Proxy>, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let cfg = &self.lib.settings;
        let local = cfg.mode == Mode::Local && self.link.online();
        let addr = self.local_address();
        let link = |id, t: &'static str, a, cx: &mut Context<Self>| {
            hit(id, t, a, cx)
                .gap(px(2.))
                .text_color(c.accent)
                .child(strong(t, 11.5))
                .child(glyph(I::ChevronRight, 11.))
        };
        let panel = || {
            c.tile()
                .flex_1()
                .min_w_0()
                .h_full()
                .px(px(12.))
                .py(px(10.))
                .justify_between()
        };
        let field = |name, value: Div| {
            row(0.)
                .child(self.muted(name, 12.))
                .child(gap())
                .child(value)
        };
        let copy = icon_btn(
            "copy-local",
            I::Copy,
            "复制本地代理地址",
            Act::CopyLocal,
            cx,
        )
        .size(px(22.))
        .text_color(c.muted);
        let left = panel()
            .child(
                row(6.)
                    .child(strong("本地代理端口", 12.).text_color(c.muted))
                    .child(tiny(
                        if local { "监听中" } else { "未监听" },
                        if local { c.good } else { c.muted },
                    ))
                    .child(gap())
                    .child(link("ports", "端口设置", Act::Ports, cx)),
            )
            .child(
                field(
                    "混合代理",
                    mono(addr, 14.).font_weight(FontWeight::SEMIBOLD),
                )
                .child(copy),
            )
            .child(self.line())
            .child(
                row(0.)
                    .child(self.muted("协议   HTTP · SOCKS5", 11.5))
                    .child(gap())
                    .child(
                        hit("copy-shell", "复制终端命令", Act::CopyShell, cx)
                            .gap(px(5.))
                            .rounded_full()
                            .px(px(9.))
                            .h(px(23.))
                            .border_1()
                            .border_color(c.edge)
                            .hover(|s| s.bg(c.hover))
                            .child(glyph(I::Terminal, 12.))
                            .child(label("复制终端命令", 11.)),
                    ),
            );
        let ip = n
            .and_then(|p| p.expected)
            .map_or_else(|| "未设置".into(), |ip| self.address(ip));
        let name = n.map_or("当前节点", |p| self.safe_name(p)).to_owned();
        let origin = match n {
            None => "未选择",
            Some(p) if p.source.is_some() => "订阅节点",
            Some(_) => "本地配置",
        };
        let note = if cfg.mode == Mode::Apps {
            "仅指定应用走代理"
        } else {
            "提包前请核对实际出口"
        };
        let right = panel()
            .child(
                row(6.)
                    .child(strong(name, 12.).truncate().flex_1())
                    .child(self.muted(origin, 11.)),
            )
            .child(field("固定出口 IPv4", mono(ip, 13.)))
            .child(self.line())
            .child(
                row(0.)
                    .h(px(23.))
                    .child(self.muted(note, 11.5))
                    .child(gap())
                    .child(link("inspect-exit", "出口核验", Act::Page(Page::Check), cx)),
            );
        row(10.).w_full().h(px(112.)).child(left).child(right)
    }
    pub fn overview(&self, compact: bool, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let active = self.lib.active();
        let latency = self.latency();
        let history = self
            .latencies
            .iter()
            .map(|v| Totals {
                download: *v,
                upload: 0,
            })
            .collect();
        let lat = c
            .tile()
            .h(px(123.))
            .px(px(12.))
            .py(px(9.))
            .gap(px(4.))
            .child(
                row(0.)
                    .child(strong("出口检测耗时", 12.).text_color(c.muted))
                    .child(gap())
                    .when_some(latency, |e, v| {
                        e.child(strong(format!("{v} ms"), 12.).text_color(c.good))
                    })
                    .when(latency.is_none(), |e| e.child(self.muted("暂无样本", 11.))),
            )
            .child(div().flex_1().min_h_0().child(chart(c, history, true)));
        col(10.)
            .w_full()
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .w_full()
                    .gap(px(10.))
                    .child(
                        self.console(compact, active, cx)
                            .id("connection-card")
                            .test_support(),
                    )
                    .child(self.throughput().id("traffic-card").test_support()),
            )
            .child(self.route_track(active, cx))
            .child(self.quick_nodes(cx))
            .child(self.details(active, cx))
            .child(lat)
    }
}
