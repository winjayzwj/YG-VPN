use super::*;
use gpui_kit::TestSupportExt;
use objc2::{AnyThread, DefinedClass, MainThreadOnly, define_class, msg_send, rc::Retained, sel};
use objc2_app_kit::{NSImage, NSStatusBar, NSStatusBarButton, NSStatusItem};
use objc2_foundation::{
    MainThreadMarker, NSData, NSObject, NSObjectProtocol, NSSize, NSString, ns_string,
};

const PANEL_W: f32 = 276.;
const PANEL_H: f32 = 274.;
define_class!(
    // SAFETY: NSObject allows subclassing. Only AppKit's main thread can
    // invoke this target and it posts an event instead of re-entering GPUI.
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[ivars = async_channel::Sender<()>]
    struct YGMenuReceiver;
    unsafe impl NSObjectProtocol for YGMenuReceiver {}
    impl YGMenuReceiver{
        #[unsafe(method(ygSelected:))]
        fn picked(&self,_:&NSStatusBarButton){let _=self.ivars().try_send(());}
    }
);
pub struct Tray {
    item: Retained<NSStatusItem>,
    _target: Retained<YGMenuReceiver>,
    button: Retained<NSStatusBarButton>,
}
impl Drop for Tray {
    fn drop(&mut self) {
        NSStatusBar::systemStatusBar().removeStatusItem(&self.item);
    }
}
impl Tray {
    pub fn install(w: &Window, cx: &mut Context<Client>) -> Option<Self> {
        let mt = MainThreadMarker::new()?;
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(-1.);
        let (tx, events) = async_channel::bounded(1);
        let target = YGMenuReceiver::alloc(mt).set_ivars(tx);
        // SAFETY: NSObject's init returns the initialized retained target.
        let target: Retained<YGMenuReceiver> = unsafe { msg_send![super(target), init] };
        let button = item.button(mt)?;
        // SAFETY: this target is retained for the entire status-item lifetime,
        // and the button supplies itself to the one-argument selector.
        unsafe {
            button.setTarget(Some(&target));
            button.setAction(Some(sel!(ygSelected:)));
        }
        Self::listen(w, cx, events);
        Some(Self {
            item,
            _target: target,
            button,
        })
    }
    pub(super) fn listen(
        w: &Window,
        cx: &mut Context<Client>,
        events: async_channel::Receiver<()>,
    ) {
        let main = w.window_handle();
        cx.spawn(async move |this, cx| {
            while events.recv().await.is_ok() {
                let _ = main.update(cx, |_, w, c| this.update(c, |s, c| s.toggle_panel(w, c)));
            }
        })
        .detach();
    }
    pub(super) fn anchor(&self) -> Option<(DisplayId, Bounds<Pixels>)> {
        let window = self.button.window()?;
        let status = window.frame();
        let screen = window.screen()?;
        let frame = screen.frame();
        let num = screen
            .deviceDescription()
            .objectForKey(ns_string!("NSScreenNumber"))?;
        // SAFETY: AppKit defines NSScreenNumber as an NSNumber containing CGDirectDisplayID.
        let screen_id: u32 = unsafe { msg_send![&*num, unsignedIntValue] };
        let x = (status.origin.x - frame.origin.x + status.size.width * 0.5) as f32 - PANEL_W * 0.5;
        let y = (frame.origin.y + frame.size.height - status.origin.y) as f32 + 5.;
        let x = x.clamp(4., (frame.size.width as f32 - PANEL_W - 4.).max(4.));
        Some((
            DisplayId::new(screen_id as u64),
            Bounds::new(point(px(x), px(y)), size(px(PANEL_W), px(PANEL_H))),
        ))
    }
    pub(super) fn image(phase: Phase) -> (Option<Retained<NSImage>>, &'static str) {
        let (symbol, title) = match phase {
            Phase::Idle => ("shield", "未连接"),
            Phase::Starting => ("ellipsis.circle", "正在连接"),
            Phase::Blocked => ("exclamationmark.shield.fill", "已阻断"),
            Phase::Online => ("checkmark.shield.fill", "已连接"),
            Phase::Stopping => ("ellipsis.circle", "正在断开"),
        };
        let icon = if phase == Phase::Idle {
            NSImage::initWithData(
                NSImage::alloc(),
                &NSData::with_bytes(include_bytes!("../../Assets/YGMenu.png")),
            )
        } else {
            NSImage::imageWithSystemSymbolName_accessibilityDescription(
                &NSString::from_str(symbol),
                Some(ns_string!("意构加速")),
            )
        }
        .inspect(|image| {
            image.setTemplate(true);
            image.setSize(NSSize::new(16., 16.));
        });
        (icon, title)
    }
    pub fn update(&self, phase: Phase) {
        let (icon, title) = Self::image(phase);
        self.button
            .setTitle(&NSString::from_str(icon.as_ref().map_or("YG", |_| "")));
        self.button.setImage(icon.as_deref());
        self.button
            .setToolTip(Some(&NSString::from_str(&format!("意构加速 · {title}"))));
    }
}

pub struct Panel {
    model: Entity<Client>,
    main: AnyWindowHandle,
}
impl Panel {
    pub(super) fn toggle(
        anchor: Option<(DisplayId, Bounds<Pixels>)>,
        w: &Window,
        cx: &mut Context<Client>,
    ) {
        if let Some(panel) = find_window::<Self>(cx) {
            let _ = panel.update(cx, |_, win, _| win.remove_window());
            return;
        }
        let main = w.window_handle();
        let model = cx.entity();
        let task = anchor.map(|(id, bounds)| {
            cx.open_window(
                WindowOptions {
                    titlebar: None,
                    kind: WindowKind::PopUp,
                    is_movable: false,
                    is_resizable: false,
                    is_minimizable: false,
                    display_id: Some(id),
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                move |w, cx| cx.new(|cx| Self::new(model, main, w, cx)),
            )
        });
        cx.spawn(async move |_, cx| {
            let opened = match task {
                Some(open) => open.await.is_ok(),
                None => false,
            };
            if !opened {
                cx.update(show_main)
            }
        })
        .detach()
    }
    pub fn new(
        model: Entity<Client>,
        main: AnyWindowHandle,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        cx.observe(&model, |_, _, cx| cx.notify()).detach();
        cx.observe_window_activation(w, |_, w, _| {
            if !w.is_window_active() {
                w.remove_window()
            }
        })
        .detach();
        Self { model, main }
    }
    fn dispatch(&self, action: Act, w: &mut Window, cx: &mut Context<Self>) {
        let s = self.model.read(cx);
        let show = matches!(action, Act::Page(_) | Act::Dialog(_))
            || matches!(action, Act::Power)
                && s.link.phase == Phase::Idle
                && s.lib.active().is_none()
            || matches!(action, Act::ModeNow(Mode::Apps)) && s.lib.settings.apps.is_empty();
        let ui = self.model.clone();
        let main = self.main;
        if show {
            w.remove_window()
        }
        cx.defer(move |cx| {
            let _ = main.update(cx, |_, w, cx| {
                if show {
                    cx.activate(true);
                    w.activate_window()
                }
                ui.update(cx, |s, cx| s.act(action, w, cx));
            });
        });
    }
}
impl Render for Panel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let s = self.model.read(cx);
        let c = s.ink;
        let active = s.link.online();
        let node = s.lib.active();
        let mode = s.lib.settings.mode;
        let tun = s.tun_active();
        let tap = |id: &'static str, name: &'static str, a: Act| {
            center()
                .id(id)
                .test_support()
                .role(Role::Button)
                .aria_label(name)
                .cursor_pointer()
                .rounded(px(7.))
                .hover(|e| e.bg(c.hover))
                .active(|e| e.opacity(0.65))
                .on_click(cx.listener(move |panel, _, w, cx| panel.dispatch(a, w, cx)))
        };
        let (status, dot) = if active {
            (elapsed(s.meter.elapsed), c.good)
        } else {
            (s.status().to_owned(), c.muted)
        };
        let power = if s.link.phase == Phase::Blocked {
            I::ShieldAlert
        } else {
            I::Power
        };
        let title = node.map_or("添加节点", |n| s.safe_name(n)).to_owned();
        let head = row(9.)
            .px(px(8.))
            .h(px(56.))
            .rounded(px(12.))
            .bg(c.bg)
            .border_1()
            .border_color(c.edge)
            .child(
                tap("panel-power", "连接或断开", Act::Power)
                    .size(px(41.))
                    .rounded_full()
                    .bg(c.paint())
                    .shadow(vec![shadow(1., 7., 0x6264ff6b)])
                    .child(glyph(power, 19.).text_color(rgb(0xffffff))),
            )
            .child(
                col(1.)
                    .flex_1()
                    .min_w_0()
                    .child(strong(title, 13.).truncate())
                    .child(
                        row(4.)
                            .child(div().size(px(6.)).rounded_full().bg(dot))
                            .child(s.muted(status, 11.)),
                    ),
            )
            .when_some(s.latency(), |e, v| {
                e.child(strong(format!("{v} ms"), 12.).text_color(c.good))
            });
        let item = |id, title: &'static str, value: &'static str, on: bool| {
            tap(id, title, Act::Page(Page::Routing))
                .gap(px(5.))
                .flex_1()
                .min_w_0()
                .h(px(29.))
                .px(px(7.))
                .rounded(px(8.))
                .border_1()
                .bg(c.bg)
                .border_color(c.edge)
                .when(on, |e| e.bg(c.veil()).border_color(c.button.opacity(0.5)))
                .child(div().size(px(5.)).rounded_full().bg(if on {
                    c.good
                } else {
                    c.muted.opacity(0.4)
                }))
                .child(strong(title, 11.).flex_1().truncate())
                .child(label(value, 10.).text_color(if on { c.good } else { c.muted }))
        };
        let traffic = |i, v, color| {
            center()
                .flex_1()
                .gap(px(6.))
                .h(px(30.))
                .bg(c.bg)
                .rounded(px(8.))
                .child(glyph(i, 13.).text_color(color))
                .child(strong(format!("{}/s", bytes(v)), 12.))
        };
        let modes = row(0.).p(px(2.)).rounded(px(8.)).bg(c.edge).children(
            [
                ("p-global", Mode::Global, "全局"),
                ("p-apps", Mode::Apps, "分流"),
                ("p-local", Mode::Local, "本地"),
            ]
            .into_iter()
            .map(|(id, m, t)| {
                tap(id, t, Act::ModeNow(m))
                    .flex_1()
                    .h(px(23.))
                    .when(mode == m, |e| {
                        e.bg(c.bg)
                            .text_color(c.accent)
                            .shadow(vec![shadow(1., 3., 0x1221631d)])
                    })
                    .child(strong(t, 11.5))
            }),
        );
        let detail = |id, title: &'static str, v: String, copy| {
            row(6.)
                .px(px(10.))
                .h(px(30.))
                .child(s.muted(title, 11.5))
                .child(gap())
                .child(mono(v, 13.))
                .child(
                    tap(id, "复制", copy)
                        .size(px(20.))
                        .child(glyph(I::Copy, 12.).text_color(c.muted)),
                )
        };
        let destination = s.current_exit().map_or("—".into(), |e| s.address(e.ip));
        let footer = if let Some((msg, true)) = &s.message {
            tap("panel-notice", "打开主窗口", Act::Page(Page::Overview))
                .h(px(24.))
                .w_full()
                .child(label(msg.clone(), 11.).text_color(c.risk).truncate())
                .into_any_element()
        } else {
            let refresh = if active && mode != Mode::Apps {
                Act::Verify
            } else {
                Act::RefreshEnv
            };
            let controls = [
                ("panel-refresh", "刷新", refresh),
                ("panel-show", "打开", Act::Page(Page::Overview)),
                ("panel-quit", "退出", Act::Quit),
            ];
            row(0.)
                .h(px(24.))
                .justify_between()
                .children(controls.map(|(id, label_text, action)| {
                    tap(id, label_text, action)
                        .w(px(50.))
                        .h_full()
                        .child(label(label_text, 12.))
                }))
                .into_any_element()
        };
        let tun_label = if tun { "已开启" } else { "未启用" };
        col(6.)
            .size_full()
            .p(px(8.))
            .font_family("Ubuntu")
            .text_size(px(12.))
            .text_color(c.ink)
            .bg(blend(
                c.canvas.blend(c.button.opacity(0.075)),
                c.canvas.blend(c.end.opacity(0.09)),
                110.,
            ))
            .child(head)
            .child(
                row(6.)
                    .child(item("p-tun", "Tun 虚拟网卡", tun_label, tun))
                    .child(item("p-sys", "系统代理", s.proxy_label("外部"), false)),
            )
            .child(
                row(6.)
                    .child(traffic(I::ArrowDown, s.meter.rate.download, c.accent))
                    .child(traffic(I::ArrowUp, s.meter.rate.upload, c.good)),
            )
            .child(modes)
            .child(
                col(0.)
                    .bg(c.bg)
                    .rounded(px(9.))
                    .child(detail("p-exit", "出口 IP", destination, Act::Copy))
                    .child(s.line())
                    .child(detail(
                        "p-local-addr",
                        "代理",
                        s.local_address(),
                        Act::CopyLocal,
                    )),
            )
            .child(footer)
    }
}
