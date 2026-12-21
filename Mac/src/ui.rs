use super::*;
use gpui_kit::{TestSupportExt, base::ObservedElement, component::Icon};

pub fn row(spacing: f32) -> Div {
    div().flex().items_center().gap(px(spacing))
}
pub fn col(spacing: f32) -> Div {
    div().flex().flex_col().gap(px(spacing))
}
pub fn center() -> Div {
    row(0.).justify_center()
}
pub fn label(s: impl Into<SharedString>, size: f32) -> Div {
    div()
        .text_size(px(size))
        .line_height(px((size * 1.45).round()))
        .child(s.into())
}
pub fn tab_label(text: &'static str, size: f32, active: bool) -> Div {
    label(text, size).font_weight(if active {
        FontWeight::SEMIBOLD
    } else {
        FontWeight::MEDIUM
    })
}
pub fn strong(s: impl Into<SharedString>, size: f32) -> Div {
    label(s, size).font_weight(FontWeight::SEMIBOLD)
}
pub fn glyph(i: I, n: f32) -> Icon {
    Icon::new(i).size(px(n)).flex_shrink_0()
}
pub fn mono(t: impl Into<SharedString>, n: f32) -> Div {
    label(t, n).font_family("Ubuntu Mono")
}
pub fn gap() -> Div {
    div().flex_1()
}
pub fn bytes(v: u64) -> String {
    let labels = ["B", "KB", "MB", "GB", "TB"];
    let mut x = v as f64;
    let mut i = 0;
    while x >= 1024. && i < 4 {
        x /= 1024.;
        i += 1
    }
    let precision = usize::from(i != 0 && x < 100.);
    format!("{x:.precision$} {}", labels[i])
}
pub fn elapsed(d: Duration) -> String {
    let t = d.as_secs();
    format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60)
}
pub fn shadow(dy: f32, r: f32, color: u32) -> BoxShadow {
    BoxShadow::new(px(0.), px(dy), rgba(color).into()).blur_radius(px(r))
}

pub const SWATCHES: [(u32, u32, &str); 7] = [
    (0x3968e5, 0xa05bf2, "极光紫"),
    (0x086ada, 0x4395ff, "海蓝"),
    (0x26272c, 0x575964, "石墨"),
    (0x0c756b, 0x0da699, "青绿"),
    (0x4e44e3, 0x8276ff, "靛蓝"),
    (0xbf560b, 0xea922d, "琥珀"),
    (0xbe1447, 0xf15180, "玫红"),
];
pub fn blend(a: Hsla, b: Hsla, angle: f32) -> Background {
    linear_gradient(angle, linear_color_stop(a, 0.), linear_color_stop(b, 1.))
}
#[derive(Clone, Copy)]
pub struct Ink {
    pub night: bool,
    pub bg: Hsla,
    pub ink: Hsla,
    pub muted: Hsla,
    pub edge: Hsla,
    pub fill: Hsla,
    pub accent: Hsla,
    pub soft: Hsla,
    pub hover: Hsla,
    pub warn: Hsla,
    pub risk: Hsla,
    pub button: Hsla,
    pub end: Hsla,
    pub good: Hsla,
    pub canvas: Hsla,
}
impl Ink {
    pub fn new(dark: bool, index: usize) -> Self {
        let c = |a: u32, b: u32| rgb(if dark { b } else { a }).into();
        let (start, end, _) = SWATCHES.get(index).copied().unwrap_or(SWATCHES[0]);
        let accent = if index == 0 {
            c(0x2b4ecc, 0xadbeff)
        } else if dark {
            rgb(end).blend(rgba(0xffffff72)).into()
        } else {
            rgb(start).into()
        };
        let bg: Hsla = c(0xfefeff, 0x181e30);
        Self {
            night: dark,
            bg,
            ink: c(0x232429, 0xf5f6ff),
            muted: c(0x71747b, 0xa8afc4),
            edge: c(0xe7e9ef, 0x30384e),
            fill: c(0xf4f5fa, 0x212a41),
            accent,
            soft: if dark {
                rgb(0x1a2035).blend(rgba((end << 8) | 0x32)).into()
            } else {
                rgb(0xffffff).blend(rgba((start << 8) | 0x19)).into()
            },
            hover: c(0xedeff8, 0x2a3350),
            warn: c(0xa55c08, 0xffc471),
            risk: c(0xbc3133, 0xff978e),
            button: rgb(start).into(),
            end: rgb(end).into(),
            good: c(0x15753f, 0x51d897),
            canvas: c(0xf3f6fc, 0x0c101b),
        }
    }
    pub fn paint(self) -> Background {
        blend(self.button, self.end, 120.)
    }
    pub fn veil(self) -> Background {
        blend(self.button.opacity(0.115), self.end.opacity(0.12), 115.)
    }
    pub fn tile(self) -> Div {
        col(0.)
            .bg(self.bg)
            .rounded(px(13.))
            .border_1()
            .border_color(self.edge)
            .shadow(vec![shadow(1., 8., 0x2b335509)])
    }
}
pub type Hit = ObservedElement<Stateful<Div>>;
pub fn hit(
    id: impl Into<ElementId>,
    name: impl Into<SharedString>,
    a: impl Into<Act>,
    cx: &mut Context<Client>,
) -> Hit {
    let a = a.into();
    center()
        .id(id)
        .test_support()
        .role(Role::Button)
        .aria_label(name)
        .tab_index(0)
        .cursor_pointer()
        .flex_shrink_0()
        .focus_visible(|e| e.shadow(vec![shadow(0., 5., 0x6285ffbc)]))
        .on_click(cx.listener(move |s: &mut Client, _, w, cx| {
            cx.stop_propagation();
            s.act(a, w, cx)
        }))
        .on_key_down(
            cx.listener(move |s: &mut Client, ev: &KeyDownEvent, w, cx| {
                if matches!(ev.keystroke.key.as_str(), "enter" | "space") {
                    cx.stop_propagation();
                    s.act(a, w, cx)
                }
            }),
        )
}
pub fn icon_btn(
    id: impl Into<ElementId>,
    i: I,
    name: &'static str,
    a: impl Into<Act>,
    cx: &mut Context<Client>,
) -> Hit {
    hit(id, name, a, cx)
        .size(px(31.))
        .rounded(px(8.))
        .hover(|e| e.bg(rgba(0x7894a429)))
        .active(|e| e.bg(rgba(0x7894a449)))
        .child(glyph(i, 16.))
}

impl Client {
    pub fn address(&self, ip: IpAddr) -> String {
        if self.lib.settings.hide_addresses {
            "•••• ••••".to_string()
        } else {
            ip.to_string()
        }
    }
    pub fn set_theme(&mut self, cx: &mut Context<Self>) {
        let dark = match self.lib.settings.appearance {
            Appearance::System => self.os_dark,
            Appearance::Dark => true,
            Appearance::Light => false,
        };
        self.ink = Ink::new(dark, self.lib.settings.accent);
        Theme::change(
            if dark {
                ThemeMode::Dark
            } else {
                ThemeMode::Light
            },
            None,
            cx,
        );
        let t = self.ink;
        Theme::update(cx, |theme| {
            theme.foreground = t.ink;
            theme.background = t.bg;
            theme.muted_foreground = t.muted;
            theme.border = t.edge;
            theme.caret = t.accent;
            theme.input = t.edge;
            theme.ring = t.accent;
            theme.primary = t.accent;
            theme.radius = px(9.);
        });
        cx.notify()
    }
    pub fn muted(&self, s: impl Into<SharedString>, n: f32) -> Div {
        label(s, n).text_color(self.ink.muted)
    }
    pub fn btn(
        &self,
        id: impl Into<ElementId>,
        i: I,
        title: &'static str,
        a: impl Into<Act>,
        primary: bool,
        cx: &mut Context<Self>,
    ) -> Hit {
        let c = self.ink;
        hit(id, title, a, cx)
            .px(px(15.))
            .h(px(38.))
            .rounded(px(10.))
            .gap(px(7.))
            .when(primary, |e| {
                e.bg(c.paint())
                    .text_color(rgb(0xffffff))
                    .shadow(vec![shadow(2., 5., 0x4362d127)])
                    .hover(|e| e.opacity(0.88))
                    .active(|e| e.opacity(0.73))
            })
            .when(!primary, |e| {
                e.bg(c.bg)
                    .border_1()
                    .border_color(c.edge)
                    .text_color(c.ink)
                    .hover(|e| e.bg(c.hover))
                    .active(|e| e.bg(c.soft))
            })
            .child(glyph(i, 16.))
            .child(strong(title, 13.))
    }
    pub fn toggle(
        &self,
        id: &'static str,
        title: &'static str,
        on: bool,
        a: Act,
        cx: &mut Context<Self>,
    ) -> Hit {
        hit(id, title, a, cx)
            .w(px(32.))
            .h(px(18.))
            .px(px(2.))
            .rounded_full()
            .when(on, |s| s.justify_end().bg(self.ink.paint()))
            .when(!on, |s| {
                s.justify_start().bg(if self.ink.night {
                    rgb(0x41515f)
                } else {
                    rgb(0xc1cdd3)
                })
            })
            .active(|s| s.opacity(0.7))
            .child(
                div()
                    .size(px(14.))
                    .rounded_full()
                    .shadow(vec![shadow(1., 2., 0x0c243535)])
                    .bg(rgb(0xffffff)),
            )
    }

    fn navbar(&self, cx: &mut Context<Self>) -> Div {
        let c = self.ink;
        let account = self.lib.account.as_ref().map_or("登录", |_| "账号");
        let mut bar = row(1.)
            .h(px(32.))
            .p(px(3.))
            .rounded_full()
            .bg(c.bg)
            .border_1()
            .border_color(c.edge)
            .shadow(vec![shadow(1., 9., 0x3646820d)]);
        for (k, (p, t, i)) in [
            (Page::Overview, "概览", I::Gauge),
            (Page::Subscriptions, "订阅", I::Layers),
            (Page::Nodes, "代理", I::ArrowUpDown),
            (Page::Routing, "分流", I::GitFork),
            (Page::Check, "诊断", I::Activity),
            (Page::Version, "版本", I::ClockFading),
            (Page::Settings, "设置", I::Settings),
        ]
        .into_iter()
        .enumerate()
        {
            let on = self.tab == p;
            bar = bar.child(
                hit(("tab", k), t, p, cx)
                    .rounded_full()
                    .w(px(63.))
                    .h(px(26.))
                    .gap(px(5.))
                    .when(on, |b| {
                        b.bg(c.paint())
                            .text_color(rgb(0xffffff))
                            .shadow(vec![shadow(1., 4., 0x596ee628)])
                    })
                    .when(!on, |b| b.hover(|e| e.bg(c.hover)).text_color(c.ink))
                    .child(glyph(i, 13.))
                    .child(tab_label(t, 12., on)),
            )
        }
        row(0.)
            .h(px(48.))
            .w_full()
            .flex_shrink_0()
            .child(
                row(5.)
                    .flex_1()
                    .child(img("brand.svg").ml(px(80.)).size(px(23.)))
                    .child(strong("意构加速", 14.)),
            )
            .child(bar)
            .child(
                row(0.).flex_1().justify_end().child(
                    hit("account", "账号", Page::Account, cx)
                        .mr(px(16.))
                        .gap(px(6.))
                        .h(px(28.))
                        .px(px(10.))
                        .rounded_full()
                        .bg(c.veil())
                        .text_color(c.accent)
                        .border_1()
                        .border_color(c.button.opacity(0.35))
                        .hover(|e| e.bg(c.soft))
                        .child(glyph(I::CircleUserRound, 15.))
                        .child(strong(account, 12.)),
                ),
            )
    }
}
impl Render for Client {
    fn render(&mut self, w: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.ink;
        let page = if !self.ready {
            center().size_full().child(self.muted(
                if self.message.is_some() {
                    "节点库未打开"
                } else {
                    "正在读取节点库…"
                },
                14.,
            ))
        } else {
            self.page(w, cx)
        };
        let sheet = self.dialog.is_some() || self.tab == Page::Account;
        let content = if sheet {
            row(0.).items_start().justify_center().w_full().child(
                c.tile()
                    .max_w(px(595.))
                    .w_full()
                    .px(px(25.))
                    .py(px(19.))
                    .child(page),
            )
        } else {
            page
        };
        let msg = self
            .busy
            .map(|job| match job {
                Work::Save(title) => title,
                Work::Probe(_) => "正在测试节点出口",
                Work::Enable => "等待 macOS 授权",
            })
            .map(|title| (title.to_string(), false))
            .or_else(|| self.message.clone());
        let mut root = col(0.)
            .size_full()
            .relative()
            .bg(c.canvas)
            .font_family("Ubuntu")
            .text_size(px(13.))
            .text_color(c.ink)
            .child(div().absolute().w_full().top_0().h(px(325.)).bg(blend(
                c.button.opacity(0.085),
                c.end.opacity(0.085),
                110.,
            )))
            .child(div().absolute().top_0().w_full().h(px(326.)).bg(blend(
                c.canvas.opacity(0.),
                c.canvas,
                180.,
            )))
            .child(self.navbar(cx))
            .child(
                div()
                    .id(("content", self.tab as usize * 2 + usize::from(sheet)))
                    .min_h_0()
                    .flex_1()
                    .overflow_y_scroll()
                    .px(px(19.))
                    .pt(px(5.))
                    .pb(px(16.))
                    .child(content),
            );
        if let Some((text, error)) = msg {
            root = root.child(
                row(7.)
                    .flex_shrink_0()
                    .min_h(px(37.))
                    .px(px(20.))
                    .py(px(4.))
                    .border_t_1()
                    .border_color(c.edge)
                    .text_color(if error { c.risk } else { c.accent })
                    .bg(c.bg)
                    .child(glyph(
                        if error {
                            I::CircleAlert
                        } else if self.busy.is_some() {
                            I::LoaderCircle
                        } else {
                            I::CircleCheck
                        },
                        15.,
                    ))
                    .child(label(text, 12.).flex_1())
                    .when(self.busy.is_none() && self.ready, |b| {
                        b.child(icon_btn("dismiss", I::X, "关闭提示", Act::Dismiss, cx))
                    }),
            )
        }
        root
    }
}
