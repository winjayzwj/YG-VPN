use super::*;

impl Client {
    pub fn page(&mut self, w: &Window, cx: &mut Context<Self>) -> Div {
        match self.dialog {
            Some(e) => self.editor(e, cx),
            None => match self.tab {
                Page::Overview => self.overview(w.bounds().size.width < px(WIDTH), cx),
                Page::Version => self.version_page(cx),
                Page::Nodes => self.nodes(cx),
                Page::Subscriptions => self.subscriptions(cx),
                Page::Routing => self.routing(cx),
                Page::Settings => self.settings(cx),
                Page::Check => self.check_page(cx),
                Page::Account => self.account(cx),
            },
        }
    }
    fn title(&self, t: &'static str) -> Div {
        row(9.).h(px(32.)).child(strong(t, 16.))
    }
    fn input(&self, f: Field, t: &'static str) -> Div {
        let input = Input::new(&self.fields[f as usize])
            .h(px(39.))
            .aria_label(t)
            .disabled(self.busy.is_some())
            .when(matches!(f, F::Password | F::Secret), |i| i.mask_toggle());
        col(6.).min_w_0().child(strong(t, 13.)).child(input)
    }
    pub(super) fn card(&self) -> Div {
        self.ink.tile().px(px(14.))
    }
    fn section(&self, rows: impl IntoIterator<Item = Div>) -> Div {
        rows.into_iter()
            .enumerate()
            .fold(self.card(), |card, (i, item)| {
                card.when(i > 0, |c| c.child(self.line())).child(item)
            })
    }
    fn information<T: Into<SharedString>>(
        &self,
        entries: impl IntoIterator<Item = (I, &'static str, T)>,
    ) -> Div {
        self.section(
            entries
                .into_iter()
                .map(|(icon, title, value)| self.option(icon, title, value, div())),
        )
    }
    fn private_action(&self, note: &'static str, button: Hit) -> Div {
        row(7.)
            .text_color(self.ink.muted)
            .child(glyph(I::LockKeyhole, 14.))
            .child(label(note, 12.))
            .child(gap())
            .child(button)
    }
    pub(super) fn import_button(&self, id: &'static str, cx: &mut Context<Self>) -> Hit {
        self.btn(id, I::FileUp, "导入配置", Editor::Import, false, cx)
    }
    fn heading(&self, t: &'static str, subtitle: &'static str) -> Div {
        col(5.)
            .child(self.title(t))
            .child(self.muted(subtitle, 13.))
    }
    fn option(
        &self,
        i: I,
        title: &'static str,
        desc: impl Into<SharedString>,
        control: impl IntoElement,
    ) -> Div {
        row(12.)
            .w_full()
            .min_h(px(50.))
            .py(px(8.))
            .child(glyph(i, 18.).text_color(self.ink.muted))
            .child(
                col(3.)
                    .min_w_0()
                    .flex_1()
                    .child(strong(title, 13.))
                    .child(self.muted(desc, 12.)),
            )
            .child(control)
    }
    pub(super) fn line(&self) -> Div {
        div().h(px(1.)).bg(self.ink.edge)
    }
    fn group(
        &self,
        items: impl IntoIterator<Item = (&'static str, bool, Act)>,
        key: &'static str,
        cx: &mut Context<Self>,
    ) -> Div {
        let c = self.ink;
        row(2.)
            .w_full()
            .p(px(3.))
            .rounded(px(10.))
            .bg(c.fill)
            .children(items.into_iter().enumerate().map(|(k, (t, on, a))| {
                hit((key, k), t, a, cx)
                    .flex_1()
                    .h(px(32.))
                    .rounded(px(8.))
                    .text_color(if on { c.accent } else { c.muted })
                    .when(on, |e| e.bg(c.bg).shadow(vec![shadow(1., 4., 0x193e501b)]))
                    .when(!on, |e| e.hover(|e| e.text_color(c.ink).bg(c.hover)))
                    .child(strong(t, 13.))
            }))
    }
    fn node_form(&self, editing: Option<&Proxy>, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let mut head = self
            .title(if editing.is_some() {
                "编辑节点"
            } else {
                "添加节点"
            })
            .child(gap());
        if editing.is_none() {
            head = head.child(
                hit("to-import", "导入配置", Editor::Import, cx)
                    .gap(px(6.))
                    .h(px(32.))
                    .px(px(8.))
                    .rounded(px(8.))
                    .hover(|s| s.bg(c.soft))
                    .text_color(c.accent)
                    .child(glyph(I::FileUp, 16.))
                    .child(strong("快速导入", 13.)),
            )
        }
        head = head.child(icon_btn("close-form", I::X, "关闭表单", Act::Back, cx));
        let mut form = col(15.).w_full().child(head);
        let read_only = editing.filter(|n| !n.editable());
        if let Some(n) = read_only {
            if n.source.is_none() {
                form = form.child(self.input(F::Name, "节点名称"))
            }
            form = form
                .child(self.card().child(self.option(
                    I::Server,
                    "配置来源",
                    format!("{}   ·   {}", n.name, n.kind().to_uppercase()),
                    div(),
                )))
                .child(self.muted("要更改协议或认证参数，请更新原订阅或重新导入配置。", 13.));
        } else {
            form = form
                .child(
                    self.group(
                        Protocol::ALL
                            .into_iter()
                            .map(|p| (p.label(), p == self.protocol, Act::Protocol(p))),
                        "proto",
                        cx,
                    ),
                )
                .child(self.input(F::Name, "节点名称"))
                .child(
                    row(14.)
                        .child(self.input(F::Host, "代理服务器").flex_1())
                        .child(self.input(F::Port, "端口").w(px(114.))),
                )
                .child(
                    row(14.)
                        .child(self.input(F::User, "用户名").flex_1())
                        .child(self.input(F::Password, "密码").flex_1()),
                );
        }
        form = form
            .child(self.input(F::Expected, "固定出口 IPv4（选填）"))
            .child(
                row(7.)
                    .text_color(c.muted)
                    .child(glyph(I::ShieldCheck, 15.))
                    .child(label("全局模式每分钟复核，发现不一致时阻断隧道流量。", 12.)),
            );
        if read_only.is_none() {
            form = form.child(
                row(9.)
                    .min_h(px(32.))
                    .when(self.protocol == Protocol::Socks5, |r| {
                        r.child(strong("UDP 转发", 13.))
                            .child(self.muted("仅在服务商支持时开启", 12.))
                            .child(gap())
                            .child(self.toggle("udp", "UDP 转发", self.udp, Act::Udp, cx))
                    })
                    .when(self.protocol != Protocol::Socks5, |r| {
                        r.child(glyph(I::Info, 15.).text_color(c.muted))
                            .child(self.muted(
                                if self.protocol == Protocol::Http {
                                    "HTTP 不加密代理认证，建议使用 HTTPS。UDP 将被阻止。"
                                } else {
                                    "HTTPS 验证服务器证书，不支持的 UDP 流量会被阻止。"
                                },
                                12.,
                            ))
                    }),
            );
        }
        form.child(self.line()).child(self.private_action(
            "仅在此 Mac 加密保存",
            self.btn("save-node", I::Check, "保存节点", Act::Save, true, cx),
        ))
    }
    fn import_page(&self, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let import = self.btn("import", I::FileUp, "导入节点", Act::Save, true, cx);
        col(19.)
            .child(
                self.title("快速导入")
                    .child(gap())
                    .child(self.btn("to-add", I::Pencil, "手动填写", Editor::Add, false, cx))
                    .child(icon_btn("close-import", I::X, "关闭", Act::Back, cx)),
            )
            .child(
                hit("choose", "选择文件", Act::ChooseFile, cx)
                    .on_drop(cx.listener(|s, paths: &ExternalPaths, w, cx| {
                        if let [path] = paths.paths() {
                            s.import(Some(path.clone()), w, cx)
                        } else {
                            s.error("请一次拖入一份配置文件");
                            cx.notify()
                        }
                    }))
                    .rounded(px(14.))
                    .py(px(18.))
                    .gap(px(14.))
                    .bg(c.soft)
                    .border_1()
                    .border_color(c.edge)
                    .hover(|e| e.border_color(c.accent))
                    .text_color(c.accent)
                    .child(glyph(I::FolderOpen, 26.))
                    .child(
                        col(3.)
                            .child(strong("选择或拖入配置文件", 15.))
                            .child(self.muted("WireGuard · .ygnode · Clash YAML", 12.)),
                    ),
            )
            .child(
                col(7.)
                    .child(
                        row(0.)
                            .child(strong("粘贴地址或配置", 14.))
                            .child(gap())
                            .child(
                                hit("paste", "粘贴", Act::Paste, cx)
                                    .px(px(6.))
                                    .h(px(28.))
                                    .rounded(px(7.))
                                    .gap(px(5.))
                                    .text_color(c.accent)
                                    .hover(|e| e.bg(c.soft))
                                    .child(glyph(I::ClipboardPaste, 14.))
                                    .child(strong("粘贴", 13.)),
                            ),
                    )
                    .child(
                        Textarea::new(&self.paste)
                            .aria_label("代理配置")
                            .h(px(172.)),
                    ),
            )
            .child(
                col(5.)
                    .text_color(c.muted)
                    .child(mono("IP:端口:用户名:密码", 13.))
                    .child(mono("socks5://user:password@host:port", 13.))
                    .child(label(
                        "纯地址默认 SOCKS5。仅导入节点，不执行文件中的脚本或规则。",
                        12.,
                    )),
            )
            .child(row(0.).justify_end().child(import))
    }
    fn node_card(&self, i: usize, n: &Proxy, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let selected = Some(n.id) == self.lib.selected;
        let address = if self.lib.settings.hide_addresses {
            "••••••".into()
        } else {
            n.endpoint()
        };
        let name = self.safe_name(n).to_owned();
        let section = hit(("node", i), name.clone(), Act::Select(n.id), cx)
            .w_full()
            .items_start()
            .flex_col()
            .px(px(10.))
            .h(px(55.))
            .gap(px(3.))
            .hover(|e| e.text_color(c.accent))
            .child(
                row(5.)
                    .w_full()
                    .child(strong(name, 13.).truncate().flex_1())
                    .when(selected, |e| {
                        e.child(glyph(I::CircleCheck, 14.).text_color(c.accent))
                    }),
            )
            .child(self.muted(address, 11.5).max_w_full().truncate());
        let mut button = |key: &'static str, icon, title, act| {
            icon_btn((key, i), icon, title, act, cx).size(px(23.))
        };
        let star = if n.favorite { I::StarFill } else { I::Star };
        let edit = Editor::Edit(n.id).into();
        let remove = Editor::Remove(n.id).into();
        let foot = row(2.)
            .px(px(6.))
            .h(px(28.))
            .text_color(c.muted)
            .child(label(n.kind().to_uppercase(), 10.5).ml(px(4.)))
            .when_some(self.tests.get(&n.id), |e, (_, v)| {
                e.child(
                    strong(format!("{v} ms"), 10.5)
                        .ml(px(3.))
                        .text_color(c.good),
                )
            })
            .child(gap())
            .child(
                button("favorite", star, "收藏节点", Act::Favorite(n.id))
                    .when(n.favorite, |b| b.text_color(rgb(0xc2850d))),
            )
            .child(button("edit", I::Pencil, "编辑节点", edit))
            .when(n.source.is_none(), |e| {
                e.child(button("remove", I::Trash, "移除节点", remove))
            });

        c.tile()
            .flex_1()
            .min_w_0()
            .pb(px(4.))
            .when(selected, |e| {
                e.bg(c.soft).border_color(c.accent).text_color(c.accent)
            })
            .child(section)
            .child(foot)
    }
    fn nodes(&mut self, cx: &mut Context<Self>) -> Div {
        const BATCH: usize = 24;
        let c = self.ink;
        let query = self.fields[F::Filter as usize].read(cx).value();
        let filtered = self.search.indices(&self.lib.nodes, &query, self.only_star);
        let total = filtered.len();
        let pages = total.div_ceil(BATCH).max(1);
        let index = self.list_page.min(pages - 1);
        let visible: Vec<_> = filtered[index * BATCH..]
            .iter()
            .take(BATCH)
            .map(|&i| (i, &self.lib.nodes[i]))
            .collect();
        let mode = self.lib.settings.mode;
        let mut page = col(12.).w_full().child(
            self.title("代理节点")
                .child(self.muted(self.lib.nodes.len().to_string(), 13.))
                .child(gap())
                .child(self.import_button("new-import", cx).h(px(32.)))
                .child(
                    self.btn("new", I::Plus, "添加节点", Editor::Add, true, cx)
                        .h(px(32.)),
                ),
        );
        let subtitle = match mode {
            Mode::Global if self.proxy_active == Some(true) && !self.link.online() => {
                "系统代理已开启，请先手动暂停".to_string()
            }
            Mode::Global if self.helper_ok == Some(false) && !self.tun_active() => {
                "请先在设置中启用 TUN 服务".to_string()
            }
            Mode::Global => "接管此 Mac 的公网流量".into(),
            Mode::Apps => format!("已选择 {} 个应用进程", self.lib.settings.apps.len()),
            Mode::Local => format!("{} · 仅手动指定代理的应用", self.local_address()),
        };
        page = page.child(
            hit("mode-link", "路由模式", Page::Routing, cx)
                .w_full()
                .justify_between()
                .rounded(px(12.))
                .px(px(14.))
                .py(px(12.))
                .bg(c.fill)
                .gap(px(10.))
                .hover(|e| e.bg(c.hover))
                .child(glyph(I::Route, 18.).text_color(c.accent))
                .child(strong(format!("{}模式", mode.label()), 13.))
                .child(gap())
                .child(self.muted(subtitle, 12.).truncate())
                .child(glyph(I::ChevronRight, 15.).text_color(c.muted)),
        );
        page = page.child(
            row(10.)
                .child(
                    div().flex_1().min_w_0().child(
                        Input::new(&self.fields[F::Filter as usize])
                            .prefix(glyph(I::Search, 15.).text_color(c.muted))
                            .h(px(37.))
                            .aria_label("搜索节点")
                            .cleanable(true),
                    ),
                )
                .child(
                    hit("favorites", "只看收藏", Act::Favorites, cx)
                        .gap(px(6.))
                        .h(px(37.))
                        .px(px(12.))
                        .rounded(px(9.))
                        .border_1()
                        .border_color(c.edge)
                        .hover(|e| e.bg(c.hover))
                        .when(self.only_star, |e| e.bg(c.soft).text_color(c.accent))
                        .child(glyph(
                            if self.only_star { I::StarFill } else { I::Star },
                            15.,
                        ))
                        .child(strong("收藏", 13.)),
                ),
        );
        let mut list = col(8.);
        for rows in visible.chunk_by(|a, b| a.1.source == b.1.source) {
            let source = rows[0]
                .1
                .source
                .and_then(|id| self.lib.sources.iter().find(|s| s.id == id));
            let (icon, title) = source.map_or((I::Server, "本地节点"), |s| {
                (I::Layers, s.name.as_str())
            });
            let header = row(6.)
                .child(glyph(icon, 14.).text_color(c.muted))
                .child(strong(title.to_owned(), 12.))
                .child(self.muted(rows.len().to_string(), 11.));
            let cards = rows.chunks(4).map(|chunk| {
                row(8.)
                    .w_full()
                    .children(chunk.iter().map(|&(i, n)| self.node_card(i, n, cx)))
                    .children((chunk.len()..4).map(|_| gap()))
            });
            list = list.child(col(8.).child(header).children(cards));
        }
        if pages > 1 {
            let mut jump = |id: &'static str, icon, label, page| {
                icon_btn(id, icon, label, Act::ListPage(page), cx)
            };
            let pager = row(8.)
                .child(self.muted(format!("{total} 个结果"), 12.))
                .child(gap())
                .when(index > 0, |r| {
                    r.child(jump("prev-page", I::ChevronLeft, "上一页", index - 1))
                })
                .child(strong(format!("{} / {pages}", index + 1), 12.))
                .when(index + 1 < pages, |r| {
                    r.child(jump("next-page", I::ChevronRight, "下一页", index + 1))
                });
            page = page.child(pager);
        }
        if total == 0 {
            list = list.child(
                center()
                    .h(px(116.))
                    .child(self.muted("没有符合条件的节点", 14.)),
            )
        }
        if let Some(n) = self.lib.active() {
            let desc = match (n.expected, self.tests.get(&n.id)) {
                (Some(ip), _) => format!("固定出口  {}", self.address(ip)),
                (_, Some((ip, _))) => format!("上次测试  {}", self.address(*ip)),
                _ if n.udp() => "TCP + UDP".into(),
                _ => "仅 TCP · 阻止 UDP".into(),
            };
            let selected = row(9.)
                .child(
                    strong(self.safe_name(n).to_owned(), 13.)
                        .truncate()
                        .max_w(px(235.)),
                )
                .child(self.muted(desc, 12.).truncate())
                .child(gap());
            let mut action =
                |id: &'static str, icon, text, act: Act| self.btn(id, icon, text, act, false, cx);
            page = page.child(match self.link.phase {
                Phase::Idle => {
                    selected.child(action("probe", I::Activity, "测试出口", Act::Probe(n.id)))
                }
                Phase::Online if mode == Mode::Apps => {
                    selected.child(self.muted("请在指定应用内核对出口", 12.))
                }
                Phase::Online => {
                    selected.child(action("verify", I::RefreshCw, "复核出口", Act::Verify))
                }
                _ => selected,
            });
        }
        page.child(list)
    }
    fn subscriptions(&self, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let mut page = col(18.)
            .child(self.heading(
                "订阅",
                "从 HTTPS 地址导入节点。更新失败时保留上次的可用配置。",
            ))
            .child(self.input(F::Title, "名称"))
            .child(self.input(F::Url, "订阅链接"))
            .child(
                self.private_action(
                    "链接加密保存",
                    self.btn("subscribe", I::Plus, "添加订阅", Act::Subscribe, true, cx),
                )
                .gap(px(6.)),
            )
            .child(self.line());
        if self.lib.sources.is_empty() {
            page = page.child(
                col(9.)
                    .items_center()
                    .pt(px(23.))
                    .text_color(c.muted)
                    .child(
                        center()
                            .size(px(55.))
                            .rounded_full()
                            .bg(c.soft)
                            .text_color(c.accent)
                            .child(glyph(I::Rss, 23.)),
                    )
                    .child(strong("暂无订阅", 15.).text_color(c.ink))
                    .child(label("也可以登录 YG 账号，同步分配的节点。", 13.))
                    .child(
                        hit("go-login", "前往账号", Page::Account, cx)
                            .gap(px(4.))
                            .text_color(c.accent)
                            .child(strong("前往账号", 13.))
                            .child(glyph(I::ArrowRight, 14.)),
                    ),
            )
        }
        let mut counts = HashMap::new();
        for id in self.lib.nodes.iter().filter_map(|n| n.source) {
            *counts.entry(id).or_insert(0usize) += 1
        }
        for (i, s) in self.lib.sources.iter().enumerate() {
            let n = counts.get(&s.id).copied().unwrap_or_default();
            let (icon, origin, refresh) = if s.cloud.is_some() {
                (I::Cloud, "账号同步", Act::Sync)
            } else {
                (I::Rss, "远程订阅", Act::Refresh(s.id))
            };
            let info = col(3.)
                .min_w_0()
                .flex_1()
                .child(strong(s.name.clone(), 14.).text_color(c.ink).truncate())
                .child(label(format!("{origin}   ·   {n} 个节点"), 12.));
            let source = row(9.)
                .h(px(68.))
                .text_color(c.muted)
                .child(glyph(icon, 18.))
                .child(info)
                .child(icon_btn(("refresh", i), I::RefreshCw, "刷新", refresh, cx))
                .when(s.cloud.is_none(), |r| {
                    let remove = Editor::RemoveSource(s.id);
                    r.child(icon_btn(("forget", i), I::Trash, "移除订阅", remove, cx))
                });
            page = page.child(self.card().child(source));
        }
        page
    }
    fn routing(&self, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let mode = self.mode;
        let using = self.muted(format!("当前使用  {}", self.lib.settings.mode.label()), 13.);
        let modes = Mode::ALL.map(|m| (m.label(), m == mode, Act::Mode(m)));
        let mut page = col(17.)
            .child(self.title("分流").child(gap()).child(using))
            .child(self.group(modes, "mode", cx));
        let (i, desc) = match mode {
            Mode::Global => (
                I::Globe,
                "通过 TUN 接管公网流量。连接后检查系统路由和实际公网 IPv4。",
            ),
            Mode::Apps => (
                I::AppWindow,
                "仅列出的进程使用节点，其余直连。出口需在对应应用内核对。",
            ),
            Mode::Local => (
                I::Laptop,
                "在 127.0.0.1 提供 HTTP 和 SOCKS5 代理，需要在应用内填写端口。",
            ),
        };
        page = page.child(self.card().child(self.option(i, mode.label(), desc, div())));
        if mode == Mode::Apps {
            page = page.child(
                col(6.)
                    .child(strong("进程名称 · 每行一个", 13.))
                    .child(Textarea::new(&self.apps).aria_label("指定进程").h(px(95.))),
            )
        }
        if mode == Mode::Local {
            page = page.child(self.input(F::LocalPort, "本地端口"))
        } else {
            let (status, tint) = match self.proxy_active {
                Some(true) => ("请手动暂停现有代理，避免产生双重出口。", c.warn),
                Some(false) => ("未发现已启用的代理或 PAC", c.muted),
                None => ("尚未检测", c.muted),
            };
            let refresh = icon_btn("refresh-env", I::RefreshCw, "重新检测", Act::RefreshEnv, cx)
                .text_color(tint);
            let (help, control) = if self.helper_available() {
                (
                    "服务已就绪",
                    glyph(I::CircleCheck, 19.)
                        .text_color(c.accent)
                        .into_any_element(),
                )
            } else {
                let enable = self.btn("enable", I::ShieldCheck, "启用", Editor::Enable, false, cx);
                ("首次启用需管理员授权", enable.into_any_element())
            };
            page = page.child(self.section([
                self.option(I::Network, "系统代理", status, refresh),
                self.option(I::Shield, "TUN 后台服务", help, control),
            ]))
        }
        page.child(
            row(7.)
                .text_color(c.muted)
                .child(glyph(I::Info, 14.))
                .child(label("断开后恢复原网络，不提供系统级断网保护。", 12.).flex_1())
                .child(self.btn("save-mode", I::Check, "保存路由", Act::Save, true, cx)),
        )
    }
    fn version_page(&self, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let check = self.btn(
            "check-build",
            I::Activity,
            "网络诊断",
            Page::Check,
            false,
            cx,
        );
        col(12.)
            .child(self.title("版本"))
            .child(
                self.card().child(
                    row(14.)
                        .h(px(93.))
                        .child(img("brand.svg").size(px(52.)))
                        .child(col(3.).child(strong("意构加速", 19.)).child(self.muted(
                            format!("版本 {}   ·   Apple Silicon", env!("CARGO_PKG_VERSION")),
                            12.,
                        )))
                        .child(gap())
                        .child(check),
                ),
            )
            .child(self.information([
                (
                    I::ShieldCheck,
                    "固定出口核验",
                    "手动配置固定 IPv4，连接前后检查出口并定期复核。",
                ),
                (
                    I::Server,
                    "代理与订阅",
                    "添加自己的代理，或从 WireGuard、Clash YAML、YG 节点包导入。",
                ),
                (
                    I::LockKeyhole,
                    "本机安全存储",
                    "配置使用 AES-256-GCM 加密，密钥由 macOS 钥匙串保存。",
                ),
            ]))
            .child(
                label(
                    "本地预览版   ·   Rust / GPUI   ·   不自动下载或安装旧版更新",
                    12.,
                )
                .text_color(c.muted),
            )
    }
    fn settings(&self, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let s = &self.lib.settings;
        let mut themes = row(17.);
        for (i, (name, appearance)) in [
            ("自动", Appearance::System),
            ("浅色", Appearance::Light),
            ("深色", Appearance::Dark),
        ]
        .into_iter()
        .enumerate()
        {
            let selected = s.appearance == appearance;
            let swatch = |light: u32, dark: u32| match appearance {
                Appearance::Light => rgb(light).into(),
                Appearance::Dark => rgb(dark).into(),
                Appearance::System => linear_gradient(
                    145.,
                    linear_color_stop(rgb(light), 0.493),
                    linear_color_stop(rgb(dark), 0.507),
                ),
            };
            themes = themes.child(
                hit(("theme", i), name, Act::Theme(appearance), cx)
                    .flex_col()
                    .gap(px(4.))
                    .child(
                        row(0.)
                            .items_end()
                            .justify_center()
                            .rounded(px(10.))
                            .border_2()
                            .border_color(if selected { c.button } else { c.edge })
                            .w(px(74.))
                            .h(px(48.))
                            .bg(swatch(0xb6d6f1, 0x1c2a49))
                            .child(
                                row(0.)
                                    .w(px(51.))
                                    .h(px(35.))
                                    .rounded_t(px(5.))
                                    .bg(swatch(0xffffff, 0x171824))
                                    .child(div().w(px(13.)).h_full().bg(rgba(0x8cabb92a))),
                            ),
                    )
                    .child(label(name, 12.).text_color(if selected { c.ink } else { c.muted })),
            )
        }
        let mut accents = row(13.);
        for (i, (a, b, t)) in SWATCHES.into_iter().enumerate() {
            accents = accents.child(
                hit(("accent", i), t, Act::Accent(i), cx)
                    .size(px(23.))
                    .rounded_full()
                    .bg(blend(rgb(a).into(), rgb(b).into(), 120.))
                    .border_1()
                    .border_color(c.edge)
                    .hover(|e| e.shadow(vec![shadow(0., 6., 0x4b65df80)]))
                    .when(s.accent == i, |e| {
                        e.child(div().size(px(6.)).rounded_full().bg(rgb(0xffffff)))
                            .shadow(vec![shadow(0., 5., 0x656fff9a)])
                    }),
            )
        }
        accents = accents.child(self.muted(SWATCHES.get(s.accent).unwrap_or(&SWATCHES[0]).2, 12.));
        let hdr = |title| strong(title, 12.).text_color(c.muted).ml(px(6.)).mt(px(5.));
        let appearance = |title, height, control: Div| {
            row(0.)
                .h(px(height))
                .justify_between()
                .child(label(title, 13.))
                .child(control)
        };
        let retry_note = "核心停止时最多尝试两次，恢复期间系统可能直连。";
        let general = [
            (
                "reconnect",
                "意外断开时自动重连",
                retry_note,
                s.reconnect,
                Act::Reconnect,
            ),
            (
                "tray",
                "关闭主窗口后留在菜单栏",
                "",
                s.keep_in_tray,
                Act::Tray,
            ),
            (
                "privacy",
                "隐藏节点地址与出口 IP",
                "",
                s.hide_addresses,
                Act::Mask,
            ),
        ]
        .map(|(id, title, description, on, action)| {
            let text = col(0.)
                .flex_1()
                .child(label(title, 13.))
                .when(!description.is_empty(), |v| {
                    v.child(self.muted(description, 11.5))
                });
            row(10.)
                .h(px(if description.is_empty() { 39. } else { 52. }))
                .child(text)
                .child(self.toggle(id, title, on, action, cx))
        });
        let (id, icon, caption, action, desc) = if self.helper_available() {
            (
                "go-route",
                I::Route,
                "分流设置",
                Act::Page(Page::Routing),
                "后台服务就绪",
            )
        } else {
            (
                "enable-service",
                I::Shield,
                "启用服务",
                Act::Dialog(Editor::Enable),
                "全局代理和应用分流需要管理员授权",
            )
        };
        let service = self.btn(id, icon, caption, action, false, cx);
        let proxy = self.proxy_label("外部管理");
        let port = hit("port-settings", "端口设置", Act::Ports, cx)
            .gap(px(7.))
            .text_color(c.accent)
            .child(mono(s.port.to_string(), 14.))
            .child(glyph(I::ChevronRight, 13.));
        col(7.)
            .child(self.title("设置"))
            .child(hdr("外观与主题"))
            .child(self.section([
                appearance("外观", 90., themes),
                appearance("强调色", 45., accents),
            ]))
            .child(hdr("通用"))
            .child(self.section(general))
            .child(hdr("代理"))
            .child(self.section([
                self.option(I::ShieldHalf, "Tun 虚拟网卡", desc, service.h(px(28.))),
                self.option(
                    I::Globe,
                    "系统代理",
                    "只读取状态，保留 macOS 当前设置。",
                    self.muted(proxy, 12.),
                ),
                self.option(
                    I::Server,
                    "混合端口",
                    "HTTP 与 SOCKS5 共用，仅本地代理模式监听。",
                    port,
                ),
            ]))
            .child(
                row(0.)
                    .mt(px(4.))
                    .child(self.muted(format!("意构加速  {}", env!("CARGO_PKG_VERSION")), 11.5))
                    .child(gap())
                    .child(
                        self.btn("quit", I::LogOut, "退出应用", Act::Quit, false, cx)
                            .h(px(28.)),
                    ),
            )
    }
    fn account(&self, cx: &mut Context<Self>) -> Div {
        if let Some(a) = &self.lib.account {
            return col(19.)
                .child(self.title("YG 账号"))
                .child(self.information([
                    (I::CircleUserRound, "当前账号", a.username.clone()),
                    (I::Monitor, "已登录设备", format!("{} 台", a.devices)),
                    (I::Activity, "本月流量", bytes(a.traffic)),
                    (
                        I::Clock,
                        "上次同步",
                        if a.synced.is_empty() {
                            "尚未同步".to_owned()
                        } else {
                            a.synced.clone()
                        },
                    ),
                ]))
                .child(
                    row(8.)
                        .child(self.btn("logout", I::LogOut, "退出账号", Editor::Logout, false, cx))
                        .child(gap())
                        .child(self.btn("sync", I::RefreshCw, "同步节点", Act::Sync, true, cx)),
                );
        }
        col(20.)
            .child(self.heading(
                "登录 YG 账号",
                "登录后同步账号分配的节点和订阅，手动添加的节点仍只保存在本机。",
            ))
            .child(self.input(F::Login, "账号"))
            .child(self.input(F::Secret, "密码"))
            .child(self.private_action(
                "不保存账号密码",
                self.btn("login", I::LogIn, "登录并同步", Act::Login, true, cx),
            ))
            .child(self.line())
            .child(self.option(
                I::Server,
                "使用自己的代理",
                "无需登录，可直接配置 IP 和端口。",
                self.btn("own", I::Plus, "添加节点", Editor::Add, false, cx),
            ))
    }
    fn check_page(&self, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let pin = self.lib.active().and_then(|n| n.expected);
        let global = self.lib.settings.mode == Mode::Global;
        let blocked = self.link.phase == Phase::Blocked;
        let online = self.link.online();
        let report = self.current_exit();
        let now = std::time::Instant::now();
        let passed = self.exit_verified(pin, now);
        let (title, desc) = if blocked {
            (
                "已阻断隧道流量",
                "出口核验失败。断开会恢复原网络，暂勿提包。",
            )
        } else if !global {
            (
                "当前不是全局模式",
                "切换到全局模式后，才能核对此 Mac 的公网出口。",
            )
        } else if !online {
            (
                "等待连接",
                "连接后将检查系统路由、固定 IP 和两个检测服务的结果。",
            )
        } else if self.checking {
            ("正在复核", "正在向两个独立服务查询出口 IPv4。")
        } else if pin.is_none() {
            (
                "未指定固定 IP",
                "请在节点编辑页填入期望的公网 IPv4，再重新连接。",
            )
        } else if passed {
            (
                "固定出口一致",
                "最近一次核验时，两处检测结果均与指定 IPv4 一致。",
            )
        } else {
            (
                "尚未通过核验",
                "结果已过期或检测服务未响应。请复核后再提包。",
            )
        };
        let color = if passed {
            c.accent
        } else if blocked {
            c.risk
        } else {
            c.warn
        };
        let details = |title: &'static str, value: String, ok: bool| {
            row(10.)
                .h(px(46.))
                .child(
                    glyph(if ok { I::CircleCheck } else { I::CircleDashed }, 15.)
                        .text_color(if ok { c.accent } else { c.muted }),
                )
                .child(strong(title, 13.))
                .child(gap())
                .child(label(value, 13.).text_color(c.muted))
        };
        let site = |k: usize| report.and_then(|v| v.sites[k]);
        let ip_text = |v: Option<IpAddr>| v.map_or_else(|| "—".to_owned(), |ip| self.address(ip));
        let route = if online && global {
            format!("{}  ·  全局", self.device)
        } else {
            self.lib.settings.mode.label().to_string()
        };
        let elapsed = report.map(|r| now.duration_since(r.at));
        let age = elapsed.map_or_else(
            || "尚未核验".to_string(),
            |dt| format!("{} 秒前", dt.as_secs()),
        );
        col(16.).child(self.title("诊断 · 出口核验").child(gap()).when(online,|b|b.child(icon_btn("copy-exit",I::Copy,"复制出口 IP",Act::Copy,cx)))
            .when(online&&global,|b|b.child(self.btn("recheck",I::RefreshCw,"立即复核",Act::Verify,true,cx))))
            .child(row(14.).rounded(px(15.)).px(px(17.)).py(px(18.)).bg(if passed{c.soft}else{c.fill})
                .child(glyph(if passed{I::ShieldCheck}else{I::ShieldAlert},28.).text_color(color))
                .child(col(4.).flex_1().child(strong(title,17.).text_color(color)).child(self.muted(desc,13.))))
            .child(self.card()
                .child(details("系统路由",route,online&&global)).child(self.line())
                .child(details("固定 IPv4",pin.map_or_else(||"未设置".to_string(),|v|self.address(v)),pin.is_some())).child(self.line())
                .child(details("ipify",ip_text(site(0)),site(0).is_some()&&pin==site(0))).child(self.line())
                .child(details("icanhazip",ip_text(site(1)),site(1).is_some()&&pin==site(1))).child(self.line())
                .child(details("最近检测",age,elapsed.is_some_and(|dt|dt<=engine::Egress::MAX_AGE))))
            .child(row(8.).child(glyph(I::Info,15.).text_color(c.muted))
                .child(self.muted("核验结果有效期 90 秒。IP 检测服务会看到出口地址。隧道关闭或崩溃后，系统可能恢复直连。",12.).flex_1()))
            .when(!global,|p|p.child(row(0.).justify_end().child(self.btn("check-route",I::Route,"前往路由",Page::Routing,false,cx))))
            .when(global&&!online&&!blocked,|p|p.child(row(0.).justify_end().child(self.btn("check-nodes",I::Server,"选择节点",Page::Nodes,false,cx))))
    }
    fn editor(&self, e: Editor, cx: &mut Context<Self>) -> Div {
        let (t, desc, button) = match e {
            Editor::Remove(_) => (
                "移除此节点？",
                "此操作会从本机节点库移除该配置及认证信息。",
                "移除节点",
            ),
            Editor::RemoveSource(_) => (
                "移除此订阅？",
                "此订阅及其节点将从本机移除。其他订阅和手动节点不受影响。",
                "移除订阅",
            ),
            Editor::Enable => (
                "启用 TUN 后台服务？",
                "macOS 会请求管理员授权。已有的 YG 服务将被启动，新设备会安装随附的后台服务。本操作不会直接发起连接。",
                "继续授权",
            ),
            Editor::Logout => (
                "退出 YG 账号？",
                "将清除此设备上的登录会话和云端节点，保留手动配置的节点与订阅。",
                "退出账号",
            ),
            Editor::Add => return self.node_form(None, cx),
            Editor::Import => return self.import_page(cx),
            Editor::Edit(id) => return self.node_form(self.lib.node(id), cx),
        };
        col(21.).pt(px(20.)).child(self.heading(t, desc)).child(
            row(10.)
                .justify_end()
                .child(self.btn("cancel", I::X, "取消", Act::Back, false, cx))
                .child(
                    self.btn("confirm", I::Check, button, Act::Confirm, true, cx)
                        .when(e != Editor::Enable, |b| b.bg(rgb(0xba4436))),
                ),
        )
    }
}
