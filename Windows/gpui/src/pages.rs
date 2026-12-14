use super::*;

impl Client {
    pub(super) fn nodes(&self, cx: &Context<Self>) -> Div {
        let mut data: Vec<_> = self
            .sources()
            .iter()
            .filter(|s| {
                (self.scope == 0 || source_kind(s) == self.scope)
                    && (self.filter.is_empty()
                        || string(s, "name").to_lowercase().contains(&self.filter)
                        || protocol(s).to_lowercase().contains(&self.filter))
            })
            .collect();
        data.sort_by_key(|row| match self.latency(row) {
            Some(v) if v > 0 => {
                if self.sort_desc {
                    u64::MAX - v
                } else {
                    v
                }
            }
            _ => u64::MAX,
        });
        let filtered: Vec<_> = data.iter().map(|s| string(s, "id").to_owned()).collect();
        let total = data.len();
        let start = self.start.min(total.saturating_sub(1) / 7 * 7);
        let has_pages = total > 7;
        let busy = self.busy.is_some();
        let table_header = TableRow::new().h(px(32.)).children(
            [
                ("节点名称", 200.),
                ("来源", 108.),
                ("协议", 119.),
                ("延迟", 127.),
                ("操作", 118.),
            ]
            .map(|(s, w)| {
                let h = TableHead::new().w(px(w));
                if s == "延迟" {
                    h.child(
                        Button::new("sort")
                            .ghost()
                            .xsmall()
                            .label(if self.sort_desc {
                                "延迟 ↓"
                            } else {
                                "延迟 ↑"
                            })
                            .on_click(cx.listener(|s, _, _, cx| {
                                s.sort_desc = !s.sort_desc;
                                s.start = 0;
                                cx.notify()
                            })),
                    )
                } else {
                    h.child(faint(s, 12., cx))
                }
            }),
        );
        let rows = data
            .into_iter()
            .enumerate()
            .skip(start)
            .take(7)
            .map(|(i, row)| {
                let current = row["id"] == self.state["selected"];
                let id = string(row, "id").to_owned();
                let select = move |s: &mut Client,
                                   _: &ClickEvent,
                                   _: &mut Window,
                                   cx: &mut Context<Client>| {
                    if current {
                        s.navigate(Page::Overview, cx)
                    } else {
                        s.send("source/select", json!({"id":id}), cx)
                    }
                };
                let label = string(row, "name").to_owned();
                TableRow::new()
                    .h(px(if has_pages { 42. } else { 47. }))
                    .when(current, |r| r.bg(cx.theme().sidebar_accent))
                    .child(
                        TableCell::new().w(px(200.)).child(
                            h_flex()
                                .id(("pick", i))
                                .gap_2()
                                .cursor_pointer()
                                .child(flag(string(row, "regionCode")))
                                .child(heavy(label, 14.).max_w(px(151.)).truncate())
                                .on_click(cx.listener(select.clone())),
                        ),
                    )
                    .child(
                        TableCell::new()
                            .w(px(108.))
                            .child(text(SOURCES[source_kind(row)], 13.)),
                    )
                    .child(
                        TableCell::new()
                            .w(px(119.))
                            .child(text(protocol(row), 13.).max_w(px(102.)).truncate()),
                    )
                    .child(TableCell::new().w(px(127.)).child(match self.latency(row) {
                        Some(0) => faint("未响应", 12., cx),
                        Some(v) => delay(v as i32, cx),
                        None => faint("—", 13., cx),
                    }))
                    .child(TableCell::new().w(px(118.)).child(if current {
                        let label = if self.online() {
                            health(self.st()).0
                        } else {
                            "已选中"
                        };
                        if label == "已连接" {
                            Tag::success().outline().child(label).into_any_element()
                        } else {
                            Tag::secondary().child(label).into_any_element()
                        }
                    } else {
                        Button::new(("node", i))
                            .small()
                            .ghost()
                            .label(if self.online() { "切换" } else { "选择" })
                            .disabled(busy)
                            .on_click(cx.listener(select))
                            .into_any_element()
                    }))
            });
        let selected = string(self.selected(), "name");
        let subtitle = if selected.is_empty() {
            format!("{total} 个节点")
        } else {
            format!(
                "{total} 个节点   ·   {}  {selected}",
                if self.online() {
                    "当前线路"
                } else {
                    "已选线路"
                }
            )
        };
        let probing = self.probe_id.is_some();
        v_flex()
            .size_full()
            .px(px(PAD))
            .pt(px(33.))
            .gap(px(14.))
            .child(
                h_flex()
                    .w_full()
                    .justify_between()
                    .child(
                        v_flex()
                            .gap(px(2.))
                            .child(heavy("节点库", 22.))
                            .child(faint(subtitle, 13., cx).max_w(px(380.)).truncate()),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("probe")
                                    .icon(Sym::Gauge)
                                    .label(if probing {
                                        "停止测速"
                                    } else {
                                        "全部测速"
                                    })
                                    .disabled(!probing && (total == 0 || busy))
                                    .on_click(cx.listener(move |s, _, _, cx| {
                                        if probing {
                                            s.stop_probes(cx)
                                        } else {
                                            s.probes = filtered.clone().into();
                                            s.probe_next(cx)
                                        }
                                    })),
                            )
                            .child(
                                Button::new("add")
                                    .icon(Sym::Plus)
                                    .label("导入节点")
                                    .primary()
                                    .disabled(busy)
                                    .on_click(cx.listener(|s, _, _, cx| s.pick_file(cx))),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .justify_between()
                    .child(
                        ButtonGroup::new("source")
                            .children(SOURCES.iter().enumerate().map(|(ix, n)| {
                                Button::new(("filter", ix))
                                    .label(*n)
                                    .selected(self.scope == ix)
                            }))
                            .on_click(cx.listener(|s, sel: &Vec<usize>, _, cx| {
                                if let Some(i) = sel.first() {
                                    s.scope = *i;
                                    s.start = 0;
                                    cx.notify()
                                }
                            })),
                    )
                    .child(
                        div().w(px(193.)).child(Input::new(&self.query).prefix(
                            icon(Sym::Search, 15.).text_color(cx.theme().muted_foreground),
                        )),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .border_1()
                    .border_color(cx.theme().border)
                    .rounded(cx.theme().radius_lg)
                    .overflow_hidden()
                    .child(
                        Table::new()
                            .id("nodes")
                            .child(TableHeader::new().child(table_header))
                            .child(TableBody::new().children(rows)),
                    ),
            )
            .when(total == 0, |d| {
                d.child(
                    v_flex()
                        .gap_3()
                        .p_5()
                        .items_center()
                        .child(faint(
                            if self.sources().is_empty() {
                                "登录同步线路，或导入 .conf、.ygnode、Clash YAML"
                            } else {
                                "没有匹配的节点"
                            },
                            14.,
                            cx,
                        ))
                        .child(Button::new("manage").label("订阅管理").on_click(
                            cx.listener(|s, _, _, cx| s.navigate(Page::Subscriptions, cx)),
                        )),
                )
            })
            .when(has_pages, |d| {
                d.child(
                    h_flex()
                        .gap_2()
                        .justify_end()
                        .child(
                            Button::new("prev")
                                .small()
                                .label("上一页")
                                .disabled(start == 0)
                                .on_click(cx.listener(move |s, _, _, cx| {
                                    s.start = start.saturating_sub(7);
                                    cx.notify()
                                })),
                        )
                        .child(text(
                            format!("{} / {}", start / 7 + 1, total.div_ceil(7)),
                            13.,
                        ))
                        .child(
                            Button::new("next")
                                .small()
                                .label("下一页")
                                .disabled(start + 7 >= total)
                                .on_click(cx.listener(move |s, _, _, cx| {
                                    s.start = start + 7;
                                    cx.notify()
                                })),
                        ),
                )
            })
    }

    fn action(&self, label: &'static str, action: &'static str, cx: &Context<Self>) -> Button {
        Button::new(action)
            .label(label)
            .disabled(self.busy.is_some())
            .loading(self.busy == Some(action))
            .on_click(cx.listener(move |s, _, _, cx| s.send(action, json!({}), cx)))
    }
    pub(super) fn extra(&self, cx: &Context<Self>) -> Div {
        let logged = on(&self.state, "loggedIn");
        let busy = self.busy.is_some();
        let mut body = v_flex().w_full().gap_4().pb_5();
        let title = match self.page {
            Page::Subscriptions => {
                body = body
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().child(Input::new(&self.subscription)))
                            .child(
                                Button::new("import-url")
                                    .primary()
                                    .label("添加订阅")
                                    .disabled(busy)
                                    .on_click(cx.listener(|s, _, w, cx| {
                                        let url = s.subscription.read(cx).value().trim().to_owned();
                                        if url.is_empty() {
                                            w.push_notification("请填写订阅地址", cx);
                                            return;
                                        }
                                        s.subscription
                                            .update(cx, |input, cx| input.set_value("", w, cx));
                                        s.send("source/import", json!({"url":url}), cx)
                                    })),
                            )
                            .child(
                                Button::new("file")
                                    .label("导入文件")
                                    .disabled(busy)
                                    .on_click(cx.listener(|s, _, _, cx| s.pick_file(cx))),
                            ),
                    )
                    .child(faint(
                        "支持 WireGuard .conf、YG .ygnode 和 Clash YAML。",
                        13.,
                        cx,
                    ))
                    .child(if logged {
                        self.action("同步账号线路", "account/sync", cx)
                    } else {
                        Button::new("sign-in")
                            .label("登录同步线路")
                            .on_click(cx.listener(|s, _, _, cx| s.navigate(Page::Account, cx)))
                    });
                for (i, row) in self
                    .sources()
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| on(r, "remote"))
                {
                    let id = row["id"].clone();
                    body = body.child(
                        h_flex()
                            .justify_between()
                            .w_full()
                            .child(
                                text(string(row, "name").to_owned(), 14.)
                                    .truncate()
                                    .max_w(px(420.)),
                            )
                            .child(
                                Button::new(("refresh", i))
                                    .label("刷新")
                                    .disabled(busy)
                                    .on_click(cx.listener(move |s, _, _, cx| {
                                        s.send("source/refresh", json!({"id":id}), cx)
                                    })),
                            ),
                    );
                }
                "订阅管理"
            }
            Page::Account => {
                if logged {
                    body = body
                        .child(heavy(string(&self.state, "username").to_owned(), 18.))
                        .child(
                            h_flex()
                                .gap_3()
                                .child(self.action("同步线路", "account/sync", cx).primary())
                                .child(self.action("退出账号", "account/logout", cx)),
                        );
                } else {
                    let login=Button::new("login").primary().label("登录并同步").loading(self.busy==Some("account/login")).disabled(busy).on_click(cx.listener(|s,_,w,cx|{
 let user=s.identifier.read(cx).value().trim().to_owned();
 let pass=s.password.read(cx).value();
 if user.is_empty()||pass.is_empty(){w.push_notification("请输入账号和密码",cx);return}
 s.password.update(cx,|v,cx|v.set_value("",w,cx));
 s.send("account/login",json!({"identifier":user,"password":pass.as_ref(),"remember":false}),cx);
 }));
                    body = body.child(
                        v_flex()
                            .w(px(360.))
                            .gap_3()
                            .child(text("账号", 14.))
                            .child(Input::new(&self.identifier))
                            .child(text("密码", 14.))
                            .child(Input::new(&self.password))
                            .child(login),
                    );
                }
                body = body
                    .child(faint(
                        format!("意构加速 Windows  {}", string(&self.state, "version")),
                        13.,
                        cx,
                    ))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(self.action("检查更新", "update/check", cx))
                            .when(on(&self.state["update"], "available"), |d| {
                                d.child(self.action("下载并安装更新", "update/install", cx))
                            })
                            .child(self.action("退出客户端", "quit", cx)),
                    );
                "我的账号"
            }
            Page::Diagnostics => {
                body = body
                    .child(
                        h_flex()
                            .gap_2()
                            .child(self.action("刷新报告", "engine/diagnostics", cx))
                            .when(self.online(), |d| {
                                d.child(self.action("检测连接", "engine/probe", cx))
                            }),
                    )
                    .child(text(format!("当前状态　{}", health(self.st()).0), 15.))
                    .child(text(self.diagnostics.clone(), 14.));
                if let Some(err) = self.st()["lastError"].as_str() {
                    body = body.child(text(err.to_owned(), 13.).text_color(cx.theme().danger))
                }
                "网络诊断"
            }
            Page::Rules => {
                body = body
                    .child(
                        h_flex().gap_3().child(self.mode(cx)).child(
                            Button::new("refresh-groups")
                                .label("刷新代理组")
                                .disabled(busy)
                                .on_click(cx.listener(|s, _, _, cx| s.fetch_groups(cx))),
                        ),
                    )
                    .child(
                        Switch::new("ai")
                            .label("AI 应用按内置策略走代理")
                            .checked(on(self.opts(), "aiAppsViaVPN"))
                            .disabled(busy)
                            .on_change(cx.listener(|s, v: &bool, _, cx| {
                                s.send("settings", json!({"aiAppsViaVPN":v}), cx)
                            })),
                    );
                let profile = self.state["selected"].clone();
                let online = self.online();
                let groups: Vec<_> = if online {
                    self.groups
                        .as_object()
                        .map(|m| m.values().collect())
                        .unwrap_or_default()
                } else {
                    self.groups["groups"]
                        .as_array()
                        .map(|v| v.iter().collect())
                        .unwrap_or_default()
                };
                for (i, g) in groups.iter().enumerate() {
                    if on(g, "hidden") || !matches!(string(g, "type"), "select" | "Selector") {
                        continue;
                    }
                    let name = string(g, "name");
                    let current = if online {
                        string(g, "now")
                    } else {
                        string(&self.groups["selections"], name)
                    };
                    let mut buttons = h_flex().flex_wrap().gap_2();
                    for (j, item) in g["all"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .enumerate()
                    {
                        let payload = if online {
                            json!({"group":name,"proxy":item,"profileID":profile})
                        } else {
                            json!({"id":profile,"group":name,"proxy":item})
                        };
                        buttons = buttons.child(
                            Button::new(SharedString::from(format!("choice-{i}-{j}")))
                                .label(item.to_owned())
                                .selected(item == current)
                                .disabled(busy)
                                .on_click(cx.listener(move |s, _, _, cx| {
                                    s.send(
                                        if online {
                                            "engine/select"
                                        } else {
                                            "preview/select"
                                        },
                                        payload.clone(),
                                        cx,
                                    )
                                })),
                        );
                    }
                    body = body.child(heavy(name.to_owned(), 15.)).child(buttons);
                }
                "分流规则"
            }
            _ => unreachable!(),
        };
        v_flex()
            .size_full()
            .px(px(PAD))
            .pt(px(35.))
            .gap_4()
            .child(
                h_flex()
                    .w_full()
                    .justify_between()
                    .child(heavy(title, 22.))
                    .child(
                        self.action("打开高级面板", "advanced", cx)
                            .icon(Sym::ArrowUpRight),
                    ),
            )
            .child(
                div()
                    .id("scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(body),
            )
    }
}
