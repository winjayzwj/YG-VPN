#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod client;
mod connection;
#[cfg(all(test, feature = "render-tests"))]
mod desktop_tests;
mod overview;
mod pages;
#[cfg(feature = "render-tests")]
mod preview;
mod tray;
mod ui;
use crate::{
    config::{Appearance, Mode},
    engine::{self, Session},
    helper,
    library::Library,
    profile::{self, Draft, Protocol, Proxy},
    sources::{self, Source, traffic},
    state::{Link, Meter, Phase},
    storage::Vault,
};
use connection::{Connection, Update};
use gpui::{prelude::*, *};
use gpui_kit::{
    assets::{AllAssets, IconName as I},
    component::{
        Theme, ThemeMode,
        input::{Input, InputEvent, InputState, Textarea, TextareaState},
    },
};
use std::{
    borrow::Cow,
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use ui::*;
use uuid::Uuid;
const WIDTH: f32 = 1024.;
const HEIGHT: f32 = 740.;
fn launch_size(visible: Size<Pixels>) -> Size<Pixels> {
    let fit = |space: Pixels, min: f32, ideal: f32| {
        space.min((space - px(24.)).clamp(px(min), px(ideal)))
    };
    size(
        fit(visible.width, 800., WIDTH),
        fit(visible.height, 580., HEIGHT),
    )
}

struct Assets;
impl AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        let bytes: &'static [u8] = match path {
            "brand.svg" => include_bytes!("../../Assets/Brand/yg-vpn-logo-aurora.svg"),
            _ => return AllAssets.load(path),
        };
        Ok(Some(Cow::Borrowed(bytes)))
    }
    fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
        AllAssets.list(path)
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Page {
    Overview,
    Version,
    Nodes,
    Subscriptions,
    Routing,
    Settings,
    Check,
    Account,
}
#[derive(Clone, Copy, PartialEq)]
enum Editor {
    Add,
    Import,
    Edit(Uuid),
    Remove(Uuid),
    RemoveSource(Uuid),
    Enable,
    Logout,
}
#[derive(Clone, Copy)]
enum Act {
    Page(Page),
    Dialog(Editor),
    Back,
    Power,
    Save,
    Confirm,
    Protocol(Protocol),
    Udp,
    ChooseFile,
    Paste,
    Select(Uuid),
    Favorite(Uuid),
    Favorites,
    Probe(Uuid),
    Verify,
    Copy,
    Mask,
    Subscribe,
    Refresh(Uuid),
    Mode(Mode),
    Theme(Appearance),
    Reconnect,
    Tray,
    Login,
    Sync,
    RefreshEnv,
    Dismiss,
    Quit,
    Close,
    Find,
    Panel,
    Ports,
    ListPage(usize),
    ModeNow(Mode),
    Accent(usize),
    CopyLocal,
    CopyShell,
}
impl From<Page> for Act {
    fn from(page: Page) -> Self {
        Self::Page(page)
    }
}
impl From<Editor> for Act {
    fn from(editor: Editor) -> Self {
        Self::Dialog(editor)
    }
}
// One declaration keeps input order, placeholders and masking in sync.
macro_rules! fields {
    ($($field:ident => ($hint:literal, $masked:literal)),+ $(,)?) => {
        #[derive(Clone, Copy)]
        enum Field { $($field),+ }
        const FIELDS: [(&str,bool); [$(Field::$field),+].len()] = [$(($hint,$masked)),+];
    };
}
fields! {
    Name => ("例如 东京工作专线", false),
    Host => ("IP 地址或域名", false),
    Port => ("1080", false),
    User => ("选填", false),
    Password => ("选填", true),
    Expected => ("留空自动检测", false),
    Filter => ("搜索名称、地址或协议", false),
    Title => ("订阅名称（选填）", false),
    Url => ("https://", true),
    Login => ("用户名或邮箱", false),
    Secret => ("密码", true),
    LocalPort => ("7897", false),
}
use Field as F;

#[derive(Clone, Copy)]
enum Work {
    Save(&'static str),
    Probe(Uuid),
    Enable,
}

struct Client {
    tab: Page,
    dialog: Option<Editor>,
    fields: [Entity<InputState>; FIELDS.len()],
    paste: Entity<TextareaState>,
    apps: Entity<TextareaState>,
    protocol: Protocol,
    udp: bool,
    only_star: bool,
    search: crate::library::NodeSearch,
    list_page: usize,
    mode: Mode,
    lib: Library,
    vault: Option<Arc<Mutex<Vault>>>,
    ready: bool,
    busy: Option<Work>,
    message: Option<(String, bool)>,
    ink: Ink,
    os_dark: bool,
    inspector: Option<async_channel::Sender<()>>,
    proxy_active: Option<bool>,
    helper_ok: Option<bool>,
    link: Link,
    connection: Option<Connection>,
    stage: &'static str,
    device: String,
    exit: Option<engine::Egress>,
    latencies: std::collections::VecDeque<u64>,
    quitting: bool,
    checking: bool,
    meter: Meter,
    billing: Option<traffic::Target>,
    unreported: Vec<traffic::Delta>,
    reporting: Option<async_channel::Receiver<()>>,
    flush_requested: bool,
    tests: HashMap<Uuid, (IpAddr, u64)>,
    tray: Option<tray::Tray>,
}
fn dark_window(w: &Window) -> bool {
    matches!(
        w.appearance(),
        WindowAppearance::Dark | WindowAppearance::VibrantDark
    )
}
impl Client {
    fn new(w: &mut Window, cx: &mut Context<Self>) -> Self {
        let fields = FIELDS.map(|(hint, masked)| {
            cx.new(|cx| InputState::new(w, cx).placeholder(hint).masked(masked))
        });
        cx.subscribe(&fields[F::Filter as usize], |s, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                s.list_page = 0;
                cx.notify()
            }
        })
        .detach();
        for f in [F::Login, F::Secret] {
            cx.subscribe_in(
                &fields[f as usize],
                w,
                move |s, _, event: &InputEvent, w, cx| {
                    if matches!(
                        event,
                        InputEvent::PressEnter {
                            secondary: false,
                            shift: false
                        }
                    ) && s.tab == Page::Account
                        && s.dialog.is_none()
                        && s.lib.account.is_none()
                        && s.busy.is_none()
                    {
                        if matches!(f, F::Login) {
                            s.fields[F::Secret as usize].update(cx, |input, cx| input.focus(w, cx))
                        } else {
                            s.act(Act::Login, w, cx)
                        }
                    }
                },
            )
            .detach();
        }
        let mut multiline = |rows, hint: &'static str| {
            cx.new(|cx| TextareaState::new(w, cx).rows(rows).placeholder(hint))
        };
        let paste = multiline(7, "每行一个代理地址，或粘贴完整节点配置");
        let apps = multiline(3, "每行一个进程名，例如 Safari");
        cx.observe_window_appearance(w, |s, w, cx| {
            s.os_dark = dark_window(w);
            s.set_theme(cx)
        })
        .detach();
        Self {
            tab: Page::Overview,
            dialog: None,
            fields,
            paste,
            apps,
            protocol: Protocol::Socks5,
            udp: false,
            only_star: false,
            search: Default::default(),
            list_page: 0,
            mode: Mode::Global,
            lib: Library::default(),
            vault: None,
            ready: false,
            busy: None,
            message: None,
            ink: Ink::new(false, 0),
            os_dark: dark_window(w),
            inspector: None,
            proxy_active: None,
            helper_ok: None,
            link: Link::default(),
            connection: None,
            stage: "",
            device: String::new(),
            exit: None,
            latencies: Default::default(),
            quitting: false,
            checking: false,
            meter: Meter::default(),
            billing: None,
            unreported: Vec::new(),
            reporting: None,
            flush_requested: false,
            tests: HashMap::new(),
            tray: None,
        }
    }
    fn launch(w: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut s = Self::new(w, cx);
        let me = cx.weak_entity();
        w.on_window_should_close(cx, move |win, cx| {
            me.update(cx, |s, cx| {
                s.act(Act::Close, win, cx);
                false
            })
            .unwrap_or(true)
        });
        cx.on_app_quit(|s, cx| {
            let stopped = s.connection.as_ref().map(Connection::cancel);
            // macOS can terminate the app without dispatching our Quit action.
            // GPUI's short shutdown window permits a checkpoint, not a network wait.
            let pending = std::mem::take(&mut s.unreported);
            let checkpoint = s
                .vault
                .clone()
                .filter(|_| !pending.is_empty())
                .map(|vault| {
                    cx.background_spawn(async move {
                        if let Ok(mut vault) = vault.lock()
                            && vault.checkpoint_shutdown(pending).is_err()
                        {
                            eprintln!("退出时未能保存待上报流量");
                        }
                    })
                });
            async move {
                if let Some(save) = checkpoint {
                    save.await;
                }
                if let Some(done) = stopped {
                    let _ = done.recv().await;
                }
            }
        })
        .detach();
        s.tray = tray::Tray::install(w, cx);
        s.sync_tray();
        s.set_theme(cx);
        let loading = cx.background_spawn(async { Vault::open() });
        Self::complete_in(w, cx, loading, |s, res, w, cx| match res {
            Ok((v, lib)) => {
                s.vault = Some(Arc::new(Mutex::new(v)));
                s.loaded(lib, w, cx);
                s.watch_environment(cx, || {
                    (engine::proxy_in_use().ok(), helper::ready().is_ok())
                });
            }
            Err(e) => s.error(e.to_string()),
        });
        s
    }
    fn loaded(&mut self, lib: Library, w: &mut Window, cx: &mut Context<Self>) {
        self.ready = true;
        self.lib = lib;
        self.set_theme(cx);
        self.sync_settings(w, cx);
        self.flush_traffic(cx);
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(60))
                    .await;
                if this
                    .update(cx, |s, cx| {
                        if !s.quitting {
                            s.flush_traffic(cx);
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }
}

fn init(cx: &mut App) {
    gpui_kit::init(cx);
    let _ = cx.text_system().add_fonts(vec![
        Cow::Borrowed(include_bytes!("../../Assets/Fonts/Ubuntu-Regular.ttf")),
        Cow::Borrowed(include_bytes!("../../Assets/Fonts/Ubuntu-Medium.ttf")),
        Cow::Borrowed(include_bytes!("../../Assets/Fonts/Ubuntu-Bold.ttf")),
        Cow::Borrowed(include_bytes!("../../Assets/Fonts/UbuntuMono-Regular.ttf")),
        Cow::Borrowed(include_bytes!("../../Assets/Fonts/UbuntuMono-Bold.ttf")),
    ]);
}
// Declare each shortcut once. GPUI holds the sending window while dispatching,
// so re-enter the main window after the event, even if the panel has focus.
macro_rules! shortcuts {
    ($($key:literal => $ty:ident, $action:expr);+ $(;)?) => {
        actions!(yg, [Show, HideApp, $($ty),+]);
        fn bind_actions(cx: &mut App, win: AnyWindowHandle, view: Entity<Client>) {
            cx.bind_keys([KeyBinding::new("cmd-h", HideApp, None), $(KeyBinding::new($key, $ty, None)),+]);
            $(
                let ui = view.downgrade();
                cx.on_action(move |_: &$ty, cx| {
                    let ui = ui.clone();
                    cx.defer(move |cx| {
                        let _ = win.update(cx, |_, w, cx| ui.update(cx, |s, cx| s.act($action, w, cx)));
                    });
                });
            )+
            cx.on_action(|_: &HideApp, cx| cx.hide());
            cx.on_action(|_: &Show, cx| cx.defer(show_main));
        }
    };
}
shortcuts! {
    "cmd-q" => Quit, Act::Quit;
    "cmd-n" => NewNode, Act::Dialog(Editor::Add);
    "cmd-enter" => Power, Act::Power;
    "cmd-," => SettingsPage, Act::Page(Page::Settings);
    "cmd-w" => CloseWindow, Act::Close;
    "escape" => Back, Act::Back;
    "cmd-s" => Save, Act::Save;
    "cmd-f" => Find, Act::Find;
    "cmd-shift-m" => ShowPanel, Act::Panel;
}

fn find_window<T: Render>(cx: &App) -> Option<AnyWindowHandle> {
    cx.windows()
        .into_iter()
        .find(|w| w.downcast::<T>().is_some())
}
fn show_main(cx: &mut App) {
    cx.activate(true);
    if let Some(main) = find_window::<gpui_kit::base::Root>(cx) {
        let _ = main.update(cx, |_, w, _| w.activate_window());
    }
}

fn finish_launch(cx: &mut App, result: gpui::Result<(AnyWindowHandle, Entity<Client>)>) {
    let Ok((win, view)) = result else {
        eprintln!("YG VPN 无法创建主窗口");
        return cx.quit();
    };
    cx.activate(true);
    bind_actions(cx, win, view);
    cx.set_menus(vec![
        Menu {
            name: "YG VPN".into(),
            items: vec![
                MenuItem::action("显示主窗口", Show),
                MenuItem::action("菜单栏面板", ShowPanel),
                MenuItem::action("设置…", SettingsPage),
                MenuItem::separator(),
                MenuItem::action("隐藏 YG VPN", HideApp),
                MenuItem::action("退出 YG VPN", Quit),
            ],
            disabled: false,
        },
        Menu {
            name: "连接".into(),
            items: vec![
                MenuItem::action("连接或断开", Power),
                MenuItem::action("添加节点", NewNode),
                MenuItem::action("搜索节点", Find),
                MenuItem::action("保存", Save),
                MenuItem::action("关闭窗口", CloseWindow),
            ],
            disabled: false,
        },
    ]);
}

pub fn run() {
    #[cfg(feature = "render-tests")]
    if std::env::args().nth(1).as_deref() == Some("--render-test") {
        return preview::run();
    }
    let app = gpui_kit::application().with_assets(Assets);
    app.on_reopen(show_main);
    app.run(|cx| {
        init(cx);
        gpui_kit::component::set_locale("zh-CN");
        let display = cx.active_display().or_else(|| cx.primary_display());
        let id = display.as_ref().map(|d| d.id());
        let frame = display.map_or(size(px(WIDTH), px(HEIGHT)), |d| {
            launch_size(d.visible_bounds().size)
        });
        let opt = WindowOptions {
            display_id: id,
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(id, frame, cx))),
            window_min_size: Some(size(px(800.), px(580.)).min(&frame)),
            titlebar: Some(TitlebarOptions {
                title: None,
                appears_transparent: true,
                traffic_light_position: Some(point(px(16.), px(17.))),
            }),
            ..Default::default()
        };
        let task = gpui_kit::open_window(opt, cx, |w, cx| {
            w.set_window_title("YG VPN");
            cx.new(|cx| Client::launch(w, cx))
        });
        cx.spawn(async move |cx| {
            let result = task.await;
            cx.update(|cx| finish_launch(cx, result))
        })
        .detach();
    })
}

#[cfg(test)]
mod window_tests {
    use super::{HEIGHT, WIDTH};
    use proptest::{prop_assert, prop_assert_eq, proptest};
    #[test]
    fn overview_with_a_status_notice_fits_at_launch() {
        let content = 48. + 5. + 186. + 86. + 79. + 112. + 123. + 4. * 10. + 16. + 39.;
        assert!(std::hint::black_box(HEIGHT) >= content);
        assert!(std::hint::black_box(WIDTH) > 960.);
    }
    proptest! {
        #[test]
        fn requested_size_is_clamped_to_the_active_display(w in 480u16..6000, h in 350u16..4200) {
            let size = super::launch_size(gpui::size(gpui::px(w as f32), gpui::px(h as f32)));
            let (width, height) = (f32::from(size.width), f32::from(size.height));
            prop_assert!(width <= w as f32 && height <= h as f32);
            prop_assert!(width >= 800f32.min(w as f32) && height >= 580f32.min(h as f32));
            if w >= 1100 && h >= 800 {
                prop_assert_eq!((width, height), (WIDTH, HEIGHT))
            }
        }
    }
}
