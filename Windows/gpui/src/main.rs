#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
mod bridge;
mod client;
mod model;
mod pages;
#[cfg(feature = "preview")]
mod preview;
use gpui_kit::component::{
    ActiveTheme, Icon, Selectable, Sizable, Theme, ThemeMode,
    avatar::Avatar,
    button::*,
    chart::AreaChart,
    h_flex,
    input::{Input, InputState},
    sidebar::*,
    switch::Switch,
    table::*,
    tag::Tag,
    v_flex,
};
use gpui_kit::component::{Disableable, TitleBar, WindowExt};
use gpui_kit::{assets::IconName as Sym, prelude::*, *};
use model::*;
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

const W: f32 = 860.;
const H: f32 = 540.;
const SIDE: f32 = 146.;
const PAD: f32 = 20.;
const HERO: f32 = 184.;

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Overview,
    Nodes,
    Preferences,
    Subscriptions,
    Rules,
    Diagnostics,
    Account,
}

struct Client {
    page: Page,
    night: bool,
    query: Entity<InputState>,
    identifier: Entity<InputState>,
    password: Entity<InputState>,
    subscription: Entity<InputState>,
    state: Value,
    history: History,
    latency: HashMap<String, u64>,
    scope: usize,
    start: usize,
    filter: String,
    busy: Option<&'static str>,
    polling: bool,
    active: bool,
    refresh_task: Option<Task<()>>,
    cancelled_probes: usize,
    show_ip: bool,
    diagnostics: String,
    groups: Value,
    probes: VecDeque<String>,
    probe_id: Option<String>,
    sort_desc: bool,
    last_full: Instant,
    sender: async_channel::Sender<bridge::Request>,
}
struct Resources;
impl AssetSource for Resources {
    fn load(&self, path: &str) -> gpui_kit::Result<Option<Cow<'static, [u8]>>> {
        let image: &'static [u8] = match path {
            "dawn.png" => include_bytes!("../media/dawn.png"),
            "night.png" => include_bytes!("../media/night.png"),
            "yg-vpn-logo.svg" => include_bytes!("../media/yg-vpn-logo.svg"),
            "yg-vpn-logo-white.svg" => include_bytes!("../media/yg-vpn-logo-white.svg"),
            "jp.svg" => include_bytes!("../media/jp.svg"),
            "sg.svg" => include_bytes!("../media/sg.svg"),
            "gb.svg" => include_bytes!("../media/gb.svg"),
            "us.svg" => include_bytes!("../media/us.svg"),
            "de.svg" => include_bytes!("../media/de.svg"),
            "fr.svg" => include_bytes!("../media/fr.svg"),
            _ => include!(concat!(env!("OUT_DIR"), "/avatars.rs")),
        };
        Ok(Some(Cow::Borrowed(image)))
    }
    fn list(&self, path: &str) -> gpui_kit::Result<Vec<SharedString>> {
        assets::AllAssets.list(path)
    }
}
fn color(hex: u32) -> Hsla {
    rgb(hex).into()
}
fn icon(sym: Sym, n: f32) -> Icon {
    Icon::new(sym).size(px(n))
}
fn text(s: impl Into<SharedString>, n: f32) -> Div {
    div()
        .text_size(px(n))
        .line_height(px((n * 1.45).round()))
        .child(s.into())
}
fn heavy(s: impl Into<SharedString>, n: f32) -> Div {
    text(s, n).font_weight(FontWeight::SEMIBOLD)
}
fn faint(s: impl Into<SharedString>, n: f32, cx: &App) -> Div {
    text(s, n).text_color(cx.theme().muted_foreground)
}
fn flag(code: &str) -> AnyElement {
    let id = code.to_ascii_lowercase();
    if !matches!(id.as_str(), "jp" | "us" | "fr" | "de" | "gb" | "sg") {
        return icon(Sym::Globe, 18.).into_any_element();
    }
    div()
        .flex_shrink_0()
        .w(px(24.))
        .h(px(16.))
        .rounded(px(2.))
        .overflow_hidden()
        .shadow_sm()
        .child(
            img(format!("{id}.svg"))
                .size_full()
                .rounded(px(2.))
                .object_fit(ObjectFit::Fill),
        )
        .into_any_element()
}
fn delay(value: i32, cx: &App) -> Div {
    let c = if value > 170 {
        cx.theme().warning
    } else {
        cx.theme().success
    };
    h_flex()
        .gap(px(6.))
        .child(h_flex().items_end().gap(px(2.)).children((0..4).map(|i| {
            div()
                .w(px(2.5))
                .h(px(4. + 3. * i as f32))
                .rounded(px(1.))
                .bg(
                    if i >= if value < 80 {
                        4
                    } else if value < 170 {
                        3
                    } else {
                        2
                    } {
                        cx.theme().border
                    } else {
                        c
                    },
                )
        })))
        .child(text(format!("{} ms", value), 13.).font_weight(FontWeight::MEDIUM))
}

fn group(id: &'static str, entries: &[(&'static str, Sym)], selected: usize) -> ButtonGroup {
    ButtonGroup::new(id).children(entries.iter().enumerate().map(|(i, (n, ic))| {
        Button::new((id, i))
            .label(*n)
            .icon(*ic)
            .selected(i == selected)
    }))
}
fn apply_theme(cx: &mut App, night: bool) {
    Theme::change(
        if night {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        None,
        cx,
    );
    Theme::update(cx, |t| {
        let ink = |light, dark| color(if night { dark } else { light });
        t.primary = ink(0x2563de, 0x3777ec);
        t.primary_foreground = color(0xffffff);
        t.button_primary = t.primary;
        t.button_primary_foreground = t.primary_foreground;
        t.button_active = ink(0xd9e7ff, 0x2d4a78);
        t.button = ink(0xffffff, 0x182438);
        t.button_foreground = ink(0x172339, 0xe6efff);
        t.switch_thumb = color(0xffffff);
        t.switch = ink(0xbbc6d4, 0x56667b);
        t.table = ink(0xffffff, 0x101827);
        t.table_head = ink(0xf6f8fc, 0x182438);
        t.table_row_border = ink(0xe4e9f1, 0x2a374b);
        t.group_box_foreground = ink(0x152138, 0xeff5ff);
        t.background = ink(0xffffff, 0x101827);
        t.foreground = ink(0x152138, 0xeff5ff);
        t.sidebar = ink(0xf2f5fa, 0x151f31);
        t.sidebar_foreground = ink(0x2d3c51, 0xd9e5f9);
        t.sidebar_accent = ink(0xdfeaff, 0x243d60);
        t.sidebar_accent_foreground = ink(0x1d54c2, 0x9bc7ff);
        t.sidebar_border = ink(0xdde4ee, 0x28364c);
        t.border = ink(0xe0e6ef, 0x2a374b);
        t.muted_foreground = ink(0x5d6a7d, 0xabbad0);
        t.success = ink(0x06795c, 0x39dcae);
    });
}
fn main() {
    #[cfg(feature = "preview")]
    match std::env::args().nth(1).as_deref() {
        Some("--render-test") => return preview::run(),
        Some("--pipe-test") => return preview::pipe_test(),
        _ => (),
    }
    application().with_assets(Resources).run(|cx| {
        init(cx);
        gpui_kit::component::set_locale("zh-CN");
        apply_theme(cx, false);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit()
            }
        })
        .detach();
        let frame = size(px(W), px(H));
        let opts = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, frame, cx))),
            window_min_size: Some(frame),
            ..TitleBar::window_options()
        };
        let task = gpui_kit::open_window(opts, cx, |w, cx| {
            w.set_window_title("意构加速");
            cx.new(|cx| Client::start(w, cx))
        });
        cx.spawn(async move |cx| {
            if task.await.is_err() {
                std::process::exit(1)
            }
            cx.update(|cx| cx.activate(true))
        })
        .detach();
    })
}
impl Render for Client {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match self.page {
            Page::Overview => self.overview(cx),
            Page::Nodes => self.nodes(cx),
            Page::Preferences => self.preferences(cx),
            _ => self.extra(cx),
        };
        h_flex()
            .relative()
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.sidebar(cx))
            .child(div().h_full().flex_1().min_w_0().child(content))
            .child(
                div().absolute().left_0().top_0().w_full().child(
                    TitleBar::new()
                        .h(px(29.))
                        .bg(transparent_black())
                        .border_b_0(),
                ),
            )
    }
}
impl Client {
    fn sidebar(&self, cx: &Context<Self>) -> impl IntoElement + use<> {
        let menu = SidebarMenu::new().children(
            [
                ("概览", Sym::LayoutGrid, Page::Overview),
                ("节点库", Sym::Globe, Page::Nodes),
                ("订阅管理", Sym::CloudDownload, Page::Subscriptions),
                ("分流规则", Sym::Route, Page::Rules),
                ("网络诊断", Sym::Activity, Page::Diagnostics),
            ]
            .into_iter()
            .map(|(title, ic, p)| {
                SidebarMenuItem::new(title)
                    .id(title)
                    .icon(ic)
                    .active(self.page == p)
                    .on_click(cx.listener(move |s, _, _, cx| s.navigate(p, cx)))
            }),
        );
        let brand = h_flex()
            .w_full()
            .h(px(32.))
            .px(px(3.))
            .gap(px(6.))
            .child(
                img(if self.night {
                    "yg-vpn-logo-white.svg"
                } else {
                    "yg-vpn-logo.svg"
                })
                .size(px(30.)),
            )
            .child(heavy("意构加速", 17.));
        let username = string(&self.state, "username");
        let signed = on(&self.state, "loggedIn");
        let avatar = string(&self.state, "avatar");
        let picture = Avatar::new()
            .with_size(px(28.))
            .when(signed, |a| a.name(username.to_owned()))
            .when(
                signed
                    && avatar.len() == 3
                    && avatar.starts_with("A")
                    && avatar[1..]
                        .parse::<u8>()
                        .is_ok_and(|v| (1..=30).contains(&v)),
                |a| a.src(format!("{avatar}.jpg")),
            );
        let foot = v_flex()
            .w_full()
            .gap_2()
            .child(
                Button::new("settings")
                    .icon(Sym::Settings)
                    .label("设置")
                    .ghost()
                    .selected(self.page == Page::Preferences)
                    .w_full()
                    .justify_start()
                    .on_click(cx.listener(|s, _, _, cx| s.navigate(Page::Preferences, cx))),
            )
            .child(
                h_flex()
                    .id("identity")
                    .w_full()
                    .border_t_1()
                    .border_color(cx.theme().sidebar_border)
                    .px(px(3.))
                    .pt_2()
                    .gap_2()
                    .cursor_pointer()
                    .child(picture)
                    .child(
                        v_flex()
                            .min_w_0()
                            .flex_1()
                            .child(
                                heavy(
                                    if signed {
                                        username.to_owned()
                                    } else {
                                        "登录账号".to_owned()
                                    },
                                    13.,
                                )
                                .truncate(),
                            )
                            .child(faint(
                                if signed {
                                    "我的账号"
                                } else {
                                    "同步线路"
                                },
                                12.,
                                cx,
                            )),
                    )
                    .child(icon(Sym::ChevronsUpDown, 14.).text_color(cx.theme().muted_foreground))
                    .on_click(cx.listener(|s, _, _, cx| s.navigate(Page::Account, cx))),
            );
        Sidebar::new("nav")
            .w(px(SIDE))
            .header(brand)
            .child(menu)
            .footer(foot)
    }
    fn hero(&self, cx: &Context<Self>) -> Div {
        let online = self.online();
        let selected = self.selected();
        let pending = on(&self.state, "wanted") && !online && on(&self.state, "autoReconnect");
        let stopping = online || pending;
        let label = match self.busy {
            Some("connect" | "reconnect" | "source/select") => "连接中",
            Some("disconnect") => "断开中",
            _ if pending => "等待重连",
            _ if self.state["traffic"].is_null() => "加载中",
            _ => health(self.st()).0,
        };
        let mut actions = h_flex().gap_2().child(
            Button::new("power")
                .primary()
                .icon(Sym::Power)
                .w(px(118.))
                .h(px(34.))
                .label(if online {
                    "断开连接"
                } else if pending {
                    "取消重连"
                } else if selected.is_null() {
                    "添加节点"
                } else {
                    "立即连接"
                })
                .disabled(self.busy.is_some() || self.state["traffic"].is_null())
                .on_click(cx.listener(move |s, _, _, cx| {
                    if !stopping && s.selected().is_null() {
                        s.navigate(Page::Subscriptions, cx)
                    } else {
                        s.send(
                            if stopping { "disconnect" } else { "connect" },
                            json!({}),
                            cx,
                        )
                    }
                })),
        );
        if online {
            actions = actions.child(
                Button::new("restart")
                    .tooltip("重新连接")
                    .icon(Sym::RefreshCw)
                    .h(px(34.))
                    .w(px(34.))
                    .disabled(self.busy.is_some())
                    .on_click(cx.listener(|s, _, _, cx| s.send("reconnect", json!({}), cx))),
            )
        }
        let name = if selected.is_null() {
            "选择节点".to_owned()
        } else {
            string(selected, "name").to_owned()
        };
        v_flex()
            .w_full()
            .h(px(HERO))
            .flex_shrink_0()
            .pt(px(29.))
            .pl(px(2.))
            .child(
                h_flex()
                    .gap(px(9.))
                    .child(div().size(px(10.)).rounded_full().bg(match label {
                        "已连接" => color(0x0abd8a),
                        "网络异常" | "连接失败" => cx.theme().danger,
                        "网络波动" | "等待重连" | "验证中" => cx.theme().warning,
                        _ => cx.theme().muted_foreground,
                    }))
                    .child(heavy(label, 29.))
                    .when(online, |d| {
                        d.child(
                            text(clock(num(&self.state, "elapsed")), 15.)
                                .ml_1()
                                .font_weight(FontWeight::MEDIUM),
                        )
                    }),
            )
            .child(
                h_flex()
                    .gap(px(9.))
                    .mt(px(5.))
                    .mb(px(14.))
                    .child(
                        h_flex()
                            .id("change-node")
                            .gap_2()
                            .cursor_pointer()
                            .child(flag(string(selected, "regionCode")))
                            .child(heavy(name, 16.).max_w(px(230.)).truncate())
                            .child(icon(Sym::ChevronDown, 15.))
                            .on_click(cx.listener(|s, _, _, cx| s.navigate(Page::Nodes, cx))),
                    )
                    .when_some(self.latency(selected).filter(|v| *v > 0), |d, v| {
                        d.child(div().ml_2().child(delay(v as i32, cx)))
                    }),
            )
            .child(actions)
            .when(!online && !string(self.st(), "lastError").is_empty(), |d| {
                d.child(
                    text(string(self.st(), "lastError").to_owned(), 12.)
                        .mt_1()
                        .max_w(px(430.))
                        .truncate(),
                )
            })
    }
    fn mode(&self, cx: &Context<Self>) -> ButtonGroup {
        let modes = ["rule", "all", "direct"];
        let index = match string(self.opts(), "mode") {
            "all" | "global" => 1,
            "direct" => 2,
            _ => 0,
        };
        group(
            "route-mode",
            &[
                ("规则", Sym::Route),
                ("全局", Sym::Globe),
                ("直连", Sym::ArrowUpRight),
            ],
            index,
        )
        .disabled(self.busy.is_some() || self.opts().is_null())
        .on_click(cx.listener(move |s, sel: &Vec<usize>, _, cx| {
            if let Some(&i) = sel.first()
                && i != index
            {
                s.send("settings", json!({"mode":modes[i]}), cx)
            }
        }))
    }
    fn takeover_switch(&self, tun: bool, cx: &Context<Self>) -> Switch {
        let key = if tun {
            "tunEnabled"
        } else {
            "systemProxyEnabled"
        };
        Switch::new(key)
            .accessibility_label(if tun { "TUN 模式" } else { "系统代理" })
            .checked(if self.online() {
                on(self.st(), if tun { "tun" } else { "systemProxy" })
            } else {
                on(self.opts(), key)
            })
            .disabled(self.busy.is_some() || self.opts().is_null())
            .on_change(cx.listener(move |s, checked: &bool, w, cx| {
                if tun && *checked {
                    let confirm = w.prompt(
                        PromptLevel::Warning,
                        "启用 TUN 模式？",
                        Some("将请求系统授权。关闭 TUN 时恢复原模式，保留其他程序的代理设置。"),
                        &["取消", "启用 TUN"],
                        cx,
                    );
                    cx.spawn(async move |this, cx| {
                        if let Ok(1) = confirm.await {
                            let _ = this
                                .update(cx, |s, cx| s.send("settings", takeover(true, true), cx));
                        }
                    })
                    .detach();
                } else {
                    s.send("settings", takeover(tun, *checked), cx)
                }
            }))
    }
    fn modes(&self, cx: &Context<Self>) -> Div {
        let divider = || div().h(px(24.)).w(px(1.)).bg(cx.theme().border);
        h_flex()
            .h(px(58.))
            .w_full()
            .flex_shrink_0()
            .justify_between()
            .px(px(15.))
            .bg(cx.theme().background.opacity(0.95))
            .rounded(cx.theme().radius_lg)
            .border_1()
            .border_color(cx.theme().border)
            .shadow_sm()
            .child(
                h_flex()
                    .gap(px(10.))
                    .child(heavy("代理模式", 14.))
                    .child(self.mode(cx)),
            )
            .child(divider())
            .child(
                h_flex()
                    .gap(px(13.))
                    .child(
                        v_flex()
                            .child(heavy("系统代理", 14.))
                            .when(
                                !self.online() && on(self.opts(), "systemProxyEnabled"),
                                |s| s.child(faint("优先保留原代理", 11., cx)),
                            )
                            .when(
                                self.online()
                                    && on(self.opts(), "systemProxyEnabled")
                                    && !on(self.st(), "systemProxy"),
                                |s| s.child(faint("已让出", 11., cx)),
                            ),
                    )
                    .child(self.takeover_switch(false, cx)),
            )
            .child(divider())
            .child(
                h_flex()
                    .gap(px(13.))
                    .child(heavy("TUN 模式", 14.))
                    .child(self.takeover_switch(true, cx)),
            )
    }
    fn traffic(&self, cx: &Context<Self>) -> Div {
        let blue = if self.night {
            color(0x70b0ff)
        } else {
            color(0x3278f1)
        };
        let purple = if self.night {
            color(0xb490ff)
        } else {
            color(0x9061ec)
        };
        let online = self.online();
        let samples = &self.history.samples;
        let data = (0..60).map(|i| {
            let (down, up) = if i + samples.len() < 60 {
                (0., 0.)
            } else {
                samples[i + samples.len() - 60]
            };
            (i, down, up)
        });
        let peak = samples.iter().fold(1024_f64, |m, (d, u)| m.max(*d).max(*u));
        let fill = |c: Hsla| {
            linear_gradient(
                180.,
                linear_color_stop(c.opacity(0.26), 0.),
                linear_color_stop(c.opacity(0.02), 1.),
            )
        };
        let chart = AreaChart::new(data)
            .x(|v| v.0.to_string())
            .y(|v| v.1)
            .stroke(blue)
            .fill(fill(blue))
            .natural()
            .y(|v| v.2)
            .stroke(purple)
            .fill(fill(purple))
            .natural()
            .x_axis(false)
            .y_axis(false)
            .grid(true)
            .grid_dashed(true)
            .appear(false)
            .y_domain(0., peak * 1.12);
        let metric = |title: &'static str, field: &'static str, icon_id, c| {
            let (rate, unit) = units(if online { num(self.st(), field) } else { 0 });
            v_flex()
                .flex_1()
                .child(
                    h_flex()
                        .gap_1()
                        .child(icon(icon_id, 15.).text_color(c))
                        .child(faint(title, 13., cx)),
                )
                .child(
                    h_flex()
                        .gap(px(5.))
                        .items_baseline()
                        .child(heavy(rate, 24.))
                        .child(faint(format!("{unit}/s"), 13., cx)),
                )
        };
        let total = |title: &'static str, field: &'static str, c: Hsla| {
            let (n, u) = units(if online { num(self.st(), field) } else { 0 });
            h_flex()
                .gap(px(6.))
                .child(div().rounded_full().size(px(6.)).bg(c))
                .child(faint(title, 12., cx))
                .child(heavy(format!("{n} {u}"), 12.))
        };
        v_flex()
            .flex_1()
            .pr(px(18.))
            .gap(px(9.))
            .child(
                h_flex()
                    .h(px(27.))
                    .justify_between()
                    .child(heavy("实时流量", 17.))
                    .child(faint("最近 60 秒", 12., cx)),
            )
            .child(
                h_flex()
                    .w_full()
                    .child(metric("下载", "rxRate", Sym::ArrowDown, blue))
                    .child(metric("上传", "txRate", Sym::ArrowUp, purple)),
            )
            .child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .child(div().h(px(103.)).w_full().child(chart))
                    .child(h_flex().w_full().justify_between().children(
                        ["60 秒前", "45 秒", "30 秒", "15 秒", "现在"].map(|t| faint(t, 11., cx)),
                    )),
            )
            .child(
                h_flex()
                    .w_full()
                    .justify_between()
                    .child(total("已下载", "rxBytes", blue))
                    .child(total("已上传", "txBytes", purple)),
            )
    }
    fn details(&self, cx: &Context<Self>) -> Div {
        let mut details = v_flex()
            .w(px(244.))
            .border_l_1()
            .border_color(cx.theme().border)
            .pl(px(18.))
            .child(
                h_flex()
                    .w_full()
                    .h(px(27.))
                    .mb(px(5.))
                    .justify_between()
                    .child(heavy("连接详情", 17.))
                    .child(
                        Button::new("more")
                            .ghost()
                            .small()
                            .icon(Sym::ChevronRight)
                            .tooltip("网络诊断")
                            .on_click(cx.listener(|s, _, _, cx| s.navigate(Page::Diagnostics, cx))),
                    ),
            );
        let st = self.st();
        let (label, state) = health(st);
        let ok = label == "已连接";
        let ip = string(st, "exitIP");
        let port = ["mixedPort", "httpPort", "socksPort"]
            .map(|k| num(st, k))
            .into_iter()
            .find(|v| *v > 0);
        let addr = port
            .filter(|_| self.online())
            .map(|p| format!("127.0.0.1:{p}"))
            .unwrap_or_else(|| "—".into());
        let rule = match string(self.opts(), "mode") {
            "global" | "all" => "全局代理",
            "direct" => "直连",
            _ => match string(self.opts(), "ruleSource") {
                "clashSnapshot" => "规则快照",
                "custom" => "自定义",
                _ => "内置规则",
            },
        };
        for (idx, (i, key, value)) in [
            (Sym::Activity, "网络状态", state.to_string()),
            (Sym::ShieldCheck, "连接协议", protocol(self.selected())),
            (
                Sym::Earth,
                "节点出口",
                if !self.online() || !on(st, "exitVerified") || ip.is_empty() {
                    "—"
                } else if self.show_ip {
                    ip
                } else {
                    "•••.•••.•••.••"
                }
                .to_string(),
            ),
            (Sym::Monitor, "本地代理", addr),
            (Sym::Route, "分流规则", rule.to_owned()),
        ]
        .into_iter()
        .enumerate()
        {
            let mut val = h_flex().gap_1().child(
                text(value, 13.)
                    .font_weight(FontWeight::MEDIUM)
                    .truncate()
                    .max_w(px(if idx == 2 { 120. } else { 140. })),
            );
            if idx == 2 && self.online() && !ip.is_empty() {
                val = val.child(
                    Button::new("ip")
                        .ghost()
                        .xsmall()
                        .icon(if self.show_ip { Sym::EyeOff } else { Sym::Eye })
                        .tooltip(if self.show_ip {
                            ip.to_owned()
                        } else {
                            "显示出口 IP".into()
                        })
                        .on_click(cx.listener(|s, _, _, cx| {
                            s.show_ip = !s.show_ip;
                            cx.notify()
                        })),
                )
            }
            details = details.child(
                h_flex()
                    .w_full()
                    .h(px(42.))
                    .justify_between()
                    .when(idx > 0, |s| s.border_t_1().border_color(cx.theme().border))
                    .child(
                        h_flex()
                            .gap_2()
                            .text_color(cx.theme().muted_foreground)
                            .child(icon(i, 15.))
                            .child(text(key, 13.)),
                    )
                    .when(idx == 0 && ok, |s| {
                        s.child(Tag::success().outline().child("出口已验证"))
                    })
                    .when(idx != 0 || !ok, |s| s.child(val)),
            );
        }
        details
    }
    fn overview(&self, cx: &Context<Self>) -> Div {
        let bg = cx.theme().background;
        v_flex()
            .relative()
            .size_full()
            .child(
                img(if self.night { "night.png" } else { "dawn.png" })
                    .absolute()
                    .inset_0()
                    .w_full()
                    .h(px(248.))
                    .object_fit(ObjectFit::Fill),
            )
            .when(self.night, |view| {
                let sky = color(0x030c24);
                view.child(div().absolute().top_0().left_0().right_0().h(px(48.)).bg(
                    linear_gradient(
                        180.,
                        linear_color_stop(sky.opacity(0.56), 0.),
                        linear_color_stop(sky.opacity(0.), 1.),
                    ),
                ))
            })
            .child(
                div()
                    .absolute()
                    .top(px(146.))
                    .left_0()
                    .right_0()
                    .h(px(103.))
                    .bg(linear_gradient(
                        180.,
                        linear_color_stop(bg.opacity(0.), 0.),
                        linear_color_stop(bg, 1.),
                    )),
            )
            .child(
                v_flex()
                    .size_full()
                    .px(px(PAD))
                    .child(self.hero(cx))
                    .child(self.modes(cx))
                    .child(
                        h_flex()
                            .items_start()
                            .w_full()
                            .mt(px(20.))
                            .child(self.traffic(cx))
                            .child(self.details(cx)),
                    ),
            )
    }

    fn preferences(&self, cx: &Context<Self>) -> Div {
        use gpui_kit::component::group_box::{GroupBox, GroupBoxVariants};
        let row = |i: Sym, n: &'static str, description: &'static str, control: AnyElement| {
            h_flex()
                .w_full()
                .h(px(43.))
                .gap_3()
                .child(icon(i, 18.).text_color(cx.theme().muted_foreground))
                .child(
                    v_flex()
                        .flex_1()
                        .gap(px(2.))
                        .child(heavy(n, 14.))
                        .when(!description.is_empty(), |el| {
                            el.child(faint(description, 12., cx))
                        }),
                )
                .child(control)
        };
        let toggle = |id: &'static str, label: &'static str| {
            Switch::new(id)
                .accessibility_label(label)
                .checked(on(&self.state, id))
                .disabled(self.busy.is_some())
                .on_change(cx.listener(move |s, val: &bool, _, cx| {
                    if id == "autostart" {
                        s.send("autostart", json!({"enabled":val}), cx)
                    } else {
                        s.send("preferences", json!({(id):val}), cx)
                    }
                }))
                .into_any_element()
        };
        let appearance = match string(&self.state, "appearance") {
            "light" => 1,
            "dark" => 2,
            _ => 0,
        };
        let theme = group(
            "theme",
            &[
                ("跟随系统", Sym::Monitor),
                ("浅色", Sym::Sun),
                ("深色", Sym::Moon),
            ],
            appearance,
        )
        .disabled(self.busy.is_some())
        .on_click(cx.listener(|s, sel: &Vec<usize>, _, cx| {
            if let Some(&i) = sel.first() {
                s.send(
                    "preferences",
                    json!({"appearance":(["system","light","dark"][i])}),
                    cx,
                )
            }
        }));
        v_flex()
            .size_full()
            .px(px(PAD))
            .pt(px(29.))
            .gap(px(12.))
            .child(heavy("设置", 22.))
            .child(
                GroupBox::new()
                    .outline()
                    .gap(px(8.))
                    .content_style(
                        StyleRefinement::default()
                            .gap(px(12.))
                            .px(px(14.))
                            .py(px(13.)),
                    )
                    .id("appearance-card")
                    .title(heavy("外观", 14.))
                    .child(row(Sym::Palette, "主题", "", theme.into_any_element()))
                    .child(row(
                        Sym::Activity,
                        "托盘显示延迟",
                        "在托盘显示当前节点的延迟",
                        toggle("trayLatency", "托盘显示延迟"),
                    )),
            )
            .child(
                GroupBox::new()
                    .outline()
                    .gap(px(8.))
                    .content_style(
                        StyleRefinement::default()
                            .gap(px(12.))
                            .px(px(14.))
                            .py(px(13.)),
                    )
                    .id("startup-card")
                    .title(heavy("启动与连接", 14.))
                    .child(row(
                        Sym::AppWindow,
                        "开机启动",
                        "登录 Windows 后自动启动意构加速",
                        toggle("autostart", "开机启动"),
                    ))
                    .child(row(
                        Sym::Power,
                        "启动时自动连接",
                        "使用上次选择的节点",
                        toggle("connectOnLaunch", "启动时自动连接"),
                    ))
                    .child(row(
                        Sym::CloudSync,
                        "启动时同步账号",
                        "更新账号分配的节点与订阅",
                        toggle("autoSyncOnLaunch", "启动时同步账号"),
                    ))
                    .child(row(
                        Sym::RefreshCw,
                        "断线自动重连",
                        "连接意外中断时尝试恢复",
                        toggle("autoReconnect", "断线自动重连"),
                    )),
            )
    }
}
