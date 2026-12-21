//! Native command bindings with synthetic inputs and a memory-only catalogue.
use super::{Act, Client, Duration, Editor, F, Field, Library, Mode, Protocol, Update, engine};
use gpui::AppContext;
use gpui_kit::base::Root;

fn with_client<T>(
    cx: &mut gpui::TestAppContext,
    window: gpui::WindowHandle<Root>,
    ui: &gpui::Entity<Client>,
    f: impl FnOnce(&mut Client, &mut gpui::Window, &mut gpui::Context<Client>) -> T,
) -> T {
    window
        .update(cx, |_, w, c| ui.update(c, |s, c| f(s, w, c)))
        .unwrap()
}

fn desktop(cx: &mut gpui::TestAppContext) -> (gpui::WindowHandle<Root>, gpui::Entity<Client>) {
    desktop_size(cx, super::WIDTH, super::HEIGHT)
}

fn desktop_size(
    cx: &mut gpui::TestAppContext,
    width: f32,
    height: f32,
) -> (gpui::WindowHandle<Root>, gpui::Entity<Client>) {
    cx.update(gpui_kit::init);
    let mut model = None;
    let window = cx.open_window(gpui::size(gpui::px(width), gpui::px(height)), |w, cx| {
        let view = cx.new(|c| {
            let mut s = Client::new(w, c);
            s.loaded(Library::default(), w, c);
            s
        });
        model = Some(view.clone());
        Root::new(view, w, cx)
    });
    (window, model.unwrap())
}

#[gpui::test]
fn new_node_isolated_from_existing_nodes_and_accounts(cx: &mut gpui::TestAppContext) {
    let (window, ui) = desktop(cx);
    with_client(cx, window, &ui, |s, w, c| {
        for remote in [false, true] {
            let mut p = super::profile::parse("a.test:1080:fixture:example", "")
                .unwrap()
                .remove(0);
            if remote {
                p.source = Some(super::Uuid::new_v4())
            }
            let id = p.id;
            s.lib.nodes.push(p);
            s.act(Act::Dialog(Editor::Edit(id)), w, c);
            assert_eq!(s.val(F::Password, c).is_empty(), remote);
            s.act(Act::Dialog(Editor::Add), w, c);
            assert!(s.dialog == Some(Editor::Add));
            for f in [F::Name, F::Host, F::Port, F::User, F::Password, F::Expected] {
                assert!(
                    s.val(f, c).is_empty(),
                    "new node inherited an existing configuration"
                );
            }
        }
        for (page, field) in [
            (super::Page::Account, F::Secret),
            (super::Page::Subscriptions, F::Url),
        ] {
            s.act(Act::Page(page), w, c);
            s.fields[field as usize].update(c, |i, c| i.set_value("fixture", w, c));
            s.act(Act::Dialog(Editor::Add), w, c);
            assert!(
                s.val(field, c).is_empty(),
                "shortcut did not clear a private field"
            );
        }
        s.fields[F::Host as usize].update(c, |i, c| i.set_value("draft.test", w, c));
        for _ in 0..3 {
            s.act(Act::Dialog(Editor::Import), w, c);
            s.act(Act::Dialog(Editor::Add), w, c);
            assert_eq!(s.val(F::Host, c), "draft.test");
        }
    })
}

#[gpui::test]
fn command_sequences_are_transactional(cx: &mut gpui::TestAppContext) {
    let (window, ui) = desktop(cx);
    let act = |action, cx: &mut gpui::TestAppContext| {
        with_client(cx, window, &ui, |s, w, c| s.act(action, w, c));
        cx.run_until_parked();
    };
    let put = |field: Field, value: &str, cx: &mut gpui::TestAppContext| {
        with_client(cx, window, &ui, |s, w, c| {
            s.fields[field as usize].update(c, |i, c| i.set_value(value.to_owned(), w, c))
        });
    };
    act(Act::Power, cx);
    assert!(ui.read_with(cx, |s, _| s.dialog == Some(Editor::Add)));
    for proto in Protocol::ALL {
        act(Act::Protocol(proto), cx);
        act(Act::Udp, cx);
        put(F::Host, "local.example.test", cx);
        for port in ["", "-1", "0", "65536", "9.5"] {
            put(F::Port, port, cx);
            act(Act::Save, cx);
            assert!(ui.read_with(cx, |s, _| s.lib.nodes.is_empty()
                && matches!(s.message, Some((_, true)))));
        }
    }
    put(F::Port, "8123", cx);
    act(Act::Save, cx);
    let id = ui.read_with(cx, |s, _| s.lib.selected.unwrap());
    for _ in 0..2 {
        act(Act::Favorite(id), cx);
        act(Act::Mask, cx);
        act(Act::Reconnect, cx);
        act(Act::Tray, cx);
        act(Act::Favorites, cx);
    }
    assert!(ui.read_with(cx, |s, _| !s.lib.settings.hide_addresses
        && !s.lib.nodes[0].favorite
        && !s.lib.settings.reconnect
        && s.lib.settings.keep_in_tray));
    ui.update(cx, |s, _| {
        s.tests.insert(id, ("203.0.113.6".parse().unwrap(), 31));
        s.latencies.push_back(31);
        s.meter.record(
            Duration::from_secs(1),
            engine::Totals {
                upload: 7,
                download: 9,
            },
        );
    });
    act(Act::Dialog(Editor::Edit(id)), cx);
    put(F::Name, "kept", cx);
    act(Act::Save, cx);
    assert_eq!(
        ui.read_with(cx, |s, _| s.lib.active().unwrap().name.clone()),
        "kept"
    );
    assert!(ui.read_with(cx, |s, _| s.latency() == Some(31)
        && s.meter.totals.upload == 7));
    act(Act::Dialog(Editor::Edit(id)), cx);
    put(F::Port, "8124", cx);
    act(Act::Save, cx);
    assert!(
        ui.read_with(cx, |s, _| s.lib.selected == Some(id)
            && s.latency().is_none()
            && s.tests.is_empty()
            && s.meter.history.is_empty()),
        "a new endpoint cannot inherit measurements from the old endpoint"
    );
    act(Act::Dialog(Editor::Import), cx);
    with_client(cx, window, &ui, |s, w, c| {
        s.paste
            .update(c, |i, c| i.set_value("a.test:1200\nb.test:1300", w, c))
    });
    act(Act::Save, cx);
    act(Act::ListPage(9), cx);
    act(Act::Find, cx);
    act(Act::Select(id), cx);
    assert_eq!(ui.read_with(cx, |s, _| s.lib.nodes.len()), 3);
    act(Act::ModeNow(Mode::Apps), cx);
    act(Act::Save, cx);
    assert!(ui.read_with(cx, |s, _| s.lib.settings.mode == Mode::Global));
    with_client(cx, window, &ui, |s, w, c| {
        s.apps
            .update(c, |i, c| i.set_value("Safari\nSafari\nFinder", w, c))
    });
    act(Act::Save, cx);
    assert_eq!(
        ui.read_with(cx, |s, _| s.lib.settings.apps.clone()),
        ["Finder", "Safari"]
    );
    act(Act::Ports, cx);
    put(F::LocalPort, "7890", cx);
    act(Act::Save, cx);
    assert!(ui.read_with(cx, |s, _| s.lib.settings.mode == Mode::Apps));
    put(F::LocalPort, "17998", cx);
    act(Act::Save, cx);
    assert!(ui.read_with(cx, |s, _| s.lib.settings.mode == Mode::Local
        && s.lib.settings.port == 17998));
    act(Act::ModeNow(Mode::Global), cx);
    let snapshot = ui.read_with(cx, |s, _| serde_json::to_vec(&s.lib).unwrap());
    let report = engine::Egress::check([Some("203.0.113.5".parse().unwrap()); 2], None).unwrap();
    let step = |u, cx: &mut gpui::TestAppContext| {
        ui.update(cx, |s, c| s.update_link(1, u, c));
        cx.run_until_parked()
    };
    ui.update(cx, |s, _| assert!(s.link.begin().is_some()));
    for event in [
        Update::Stage("准备连接"),
        Update::Online(report, "utun1".into()),
        Update::Sample(
            Duration::from_secs(1),
            engine::Totals {
                upload: 1,
                download: 3,
            },
        ),
        Update::Verifying,
        Update::Verified(report),
        Update::Stalled,
        Update::Recovering,
        Update::Online(report, "utun2".into()),
        Update::Blocked("test".into()),
    ] {
        step(event, cx);
        for action in [
            Act::Select(id),
            Act::ModeNow(Mode::Local),
            Act::Dialog(Editor::Remove(id)),
            Act::Save,
            Act::Confirm,
        ] {
            act(action, cx);
            assert!(ui.read_with(cx, |s, _| matches!(s.message, Some((_, true)))));
        }
        assert_eq!(
            ui.read_with(cx, |s, _| serde_json::to_vec(&s.lib).unwrap()),
            snapshot
        );
    }
    // Both views must hide a positive verdict throughout a pending check,
    // after the precise expiry instant, or while off the global route.
    ui.update(cx, |s, _| {
        let pin = Some(report.ip);
        for phase in [
            super::Phase::Idle,
            super::Phase::Starting,
            super::Phase::Online,
            super::Phase::Blocked,
            super::Phase::Stopping,
        ] {
            s.link.phase = phase;
            s.exit = Some(report);
            for mode in [Mode::Global, Mode::Local, Mode::Apps] {
                s.lib.settings.mode = mode;
                for checking in [true, false] {
                    s.checking = checking;
                    for ns in [
                        0,
                        89_999_999_999,
                        90_000_000_000,
                        90_000_000_001,
                        90_999_999_999,
                    ] {
                        let now = report.at + Duration::from_nanos(ns);
                        assert_eq!(
                            s.exit_verified(pin, now),
                            phase == super::Phase::Online
                                && mode == Mode::Global
                                && !checking
                                && ns <= 90_000_000_000
                        );
                        assert!(!s.exit_verified(None, now));
                    }
                }
            }
        }
        s.lib.settings.mode = Mode::Global;
    });
    step(Update::Stopped(None), cx);
    act(Act::Dialog(Editor::Remove(id)), cx);
    act(Act::Confirm, cx);
    assert!(ui.read_with(cx, |s, _| s.lib.nodes.len() == 2
        && s.lib.selected != Some(id)));
}

#[gpui::test]
fn browsing_and_cancelling_never_changes_the_node_library(cx: &mut gpui::TestAppContext) {
    use super::Page::*;
    let (window, ui) = desktop(cx);
    with_client(cx, window, &ui, |s, w, c| {
        let raw = (0..53)
            .map(|i| format!("n{i}.test:1080"))
            .collect::<Vec<_>>()
            .join("\n");
        s.lib
            .import(super::profile::parse(&raw, "").unwrap())
            .unwrap();
        let id = s.lib.selected.unwrap();
        let original = serde_json::to_vec(&s.lib).unwrap();
        for page in [
            Overview,
            Version,
            Nodes,
            Subscriptions,
            Routing,
            Settings,
            Check,
            Account,
        ] {
            for dialog in [
                Editor::Remove(id),
                Editor::Enable,
                Editor::Logout,
                Editor::RemoveSource(id),
                Editor::Edit(id),
            ] {
                s.act(Act::Page(page), w, c);
                let _ = s.page(w, c);
                s.act(Act::Dialog(dialog), w, c);
                let _ = s.page(w, c);
                s.act(Act::Back, w, c);
                assert!(s.dialog.is_none() && s.tab == page);
                assert_eq!(serde_json::to_vec(&s.lib).unwrap(), original);
            }
        }
        s.act(Act::Page(Nodes), w, c);
        for favorites in [false, true] {
            s.only_star = favorites;
            for i in [0, 1, 2, 3, usize::MAX] {
                s.act(Act::ListPage(i), w, c);
                let _ = s.page(w, c);
                assert_eq!(s.lib.selected, Some(id));
            }
        }
    });
}

#[gpui::test]
fn tray_settings_do_not_discard_a_node_draft(cx: &mut gpui::TestAppContext) {
    let (window, ui) = desktop(cx);
    let act = |action, cx: &mut gpui::TestAppContext| {
        with_client(cx, window, &ui, |s, w, c| s.act(action, w, c));
        cx.run_until_parked();
    };
    act(Act::Dialog(Editor::Add), cx);
    with_client(cx, window, &ui, |s, w, c| {
        s.fields[F::Host as usize].update(c, |f, c| f.set_value("draft.test", w, c));
    });
    for action in [
        Act::ModeNow(Mode::Local),
        Act::ModeNow(Mode::Global),
        Act::ModeNow(Mode::Apps),
        Act::Theme(super::Appearance::Dark),
        Act::Accent(2),
        Act::RefreshEnv,
        Act::Dismiss,
    ] {
        act(action, cx);
        assert!(
            ui.read_with(cx, |s, c| s.dialog == Some(Editor::Add)
                && s.val(F::Host, c) == "draft.test"),
            "a tray or preference command erased a pending node"
        );
    }
    assert!(ui.read_with(cx, |s, _| s.ink.night
        && s.lib.settings.accent == 2
        && s.lib.nodes.is_empty()));
}

#[gpui::test]
fn clipboard_actions_only_use_current_session_data(cx: &mut gpui::TestAppContext) {
    use super::{ClipboardItem, Phase};
    let (window, ui) = desktop(cx);
    with_client(cx, window, &ui, |s, w, c| {
        let read = |c: &gpui::App| c.read_from_clipboard().and_then(|i| i.text()).unwrap();
        s.act(Act::CopyLocal, w, c);
        assert_eq!(read(c), "127.0.0.1:7897");
        s.act(Act::CopyShell, w, c);
        assert!(read(c).ends_with("all_proxy=socks5h://127.0.0.1:7897"));
        s.act(Act::Dialog(Editor::Import), w, c);
        c.write_to_clipboard(ClipboardItem::new_string("example.test:1000".to_owned()));
        s.act(Act::Paste, w, c);
        assert_eq!(s.paste.read(c).value().as_ref(), "example.test:1000");
        c.write_to_clipboard(ClipboardItem::new_string(
            "x".repeat(super::profile::MAX_INPUT + 1),
        ));
        s.act(Act::Paste, w, c);
        assert!(matches!(s.message, Some((_, true))));
        assert_eq!(s.paste.read(c).value().as_ref(), "example.test:1000");
        s.act(Act::Back, w, c);
        let ip = "203.0.113.5".parse().unwrap();
        s.exit = Some(engine::Egress::check([Some(ip); 2], None).unwrap());
        for phase in [
            Phase::Online,
            Phase::Stopping,
            Phase::Idle,
            Phase::Blocked,
            Phase::Starting,
        ] {
            s.link.phase = phase;
            c.write_to_clipboard(ClipboardItem::new_string("unchanged".to_owned()));
            s.act(Act::Copy, w, c);
            let expected = if phase == Phase::Online {
                "203.0.113.5"
            } else {
                "unchanged"
            };
            assert_eq!(read(c), expected, "the tray copied an inactive exit");
        }
    });
}

#[gpui::test]
fn launch_layout_keeps_primary_actions_in_view(cx: &mut gpui::TestAppContext) {
    use gpui::px;
    use gpui_kit::test::TestWindowExt;
    let (window, ui) = desktop(cx);
    for (page, id) in [
        (super::Page::Overview, "inspect-exit"),
        (super::Page::Nodes, "save-node"),
        (super::Page::Routing, "save-mode"),
        (super::Page::Settings, "quit"),
        (super::Page::Account, "login"),
    ] {
        with_client(cx, window, &ui, |s, w, c| {
            s.act(Act::Page(page), w, c);
            s.error("测试 · 应保留底部提示区域");
        });
        cx.run_until_parked();
        cx.update_window(window.into(), |_, w, c| {
            w.render_frame(c);
            let button = w.find(id);
            let rect = button.bounds();
            let message = w.find("dismiss").bounds();
            assert!(button.visible() && rect.size.width > px(0.) && rect.size.height > px(0.));
            assert!(rect.left() >= px(0.) && rect.right() <= px(super::WIDTH));
            assert!(
                rect.top() >= px(48.) && rect.bottom() < message.top(),
                "{id} at {rect:?}, message at {message:?}"
            );
            let tabs = (0usize..7)
                .map(|i| w.find(("tab", i)).bounds())
                .collect::<Vec<_>>();
            assert!(tabs.windows(2).all(|r| r[0].right() <= r[1].left()));
            assert!(tabs.last().unwrap().right() < w.find("account").bounds().left());
        })
        .unwrap();
    }
}

#[gpui::test]
fn menu_panel_dispatches_to_the_same_main_window(cx: &mut gpui::TestAppContext) {
    use gpui_kit::test::TestWindowExt;
    let (window, ui) = desktop(cx);
    let panel = cx.open_window(gpui::size(gpui::px(276.), gpui::px(274.)), |w, c| {
        super::tray::Panel::new(ui.clone(), window.into(), w, c)
    });
    cx.run_until_parked();
    for (button, mode) in [("p-local", Mode::Local), ("p-global", Mode::Global)] {
        cx.update_window(panel.into(), |_, w, c| w.click(button, c))
            .unwrap();
        cx.run_until_parked();
        assert!(ui.read_with(cx, |s, _| s.lib.settings.mode == mode
            && s.connection.is_none()));
    }
    cx.update_window(panel.into(), |_, w, c| w.click("panel-power", c))
        .unwrap();
    cx.run_until_parked();
    assert!(ui.read_with(cx, |s, _| s.dialog == Some(Editor::Add)
        && s.connection.is_none()));
}

#[gpui::test]
fn overview_cards_split_the_usable_width_equally(cx: &mut gpui::TestAppContext) {
    use gpui::px;
    use gpui_kit::test::TestWindowExt;
    for width in [800., 801., 960., super::WIDTH, 1257., 1600.] {
        let (window, ui) = desktop_size(cx, width, 740.);
        for mode in [Mode::Global, Mode::Apps, Mode::Local] {
            for phase in [
                super::Phase::Idle,
                super::Phase::Online,
                super::Phase::Blocked,
            ] {
                ui.update(cx, |s, c| {
                    if s.lib.nodes.is_empty() {
                        s.lib
                            .import(
                                super::profile::parse("example.test:1080", &"长".repeat(64))
                                    .unwrap(),
                            )
                            .unwrap();
                    }
                    s.link.phase = phase;
                    s.lib.settings.mode = mode;
                    s.helper_ok = Some(false);
                    s.proxy_active = Some(true);
                    s.meter.elapsed = Duration::from_secs(360_000);
                    s.meter.rate = engine::Totals {
                        upload: u64::MAX,
                        download: u64::MAX,
                    };
                    c.notify();
                });
                cx.update_window(window.into(), |_, w, c| {
                    w.render_frame(c);
                    let left = w.find("connection-card").bounds();
                    let right = w.find("traffic-card").bounds();
                    let a = f32::from(left.size.width);
                    let b = f32::from(right.size.width);
                    assert!(
                        (a - b).abs() <= 1.,
                        "window {width}: connected {a}, traffic {b}"
                    );
                    assert_eq!(left.top(), right.top());
                    assert_eq!(left.bottom(), right.bottom());
                    assert_eq!(right.left() - left.right(), px(10.));
                    assert!(left.left() >= px(18.) && right.right() <= px(width - 18.));
                    for i in 0usize..2 {
                        let title = w.find(("service-title", i)).bounds();
                        assert!(
                            title.size.height <= px(19.)
                                && title.size.width >= px(if i == 1 { 70. } else { 48. }),
                            "title wrapped: width={width}, title={title:?}"
                        );
                    }
                    for key in ["quick-test", "power", "tun-info", "system-info"] {
                        let item = w.find(key).bounds();
                        assert!(
                            item.left() >= left.left() && item.right() <= left.right(),
                            "{width} {key} escaped {left:?}: {item:?}"
                        );
                    }
                })
                .unwrap();
            }
        }
    }
}

#[gpui::test]
fn recovery_retires_the_previous_device_and_a_block_uses_the_existing_service(
    cx: &mut gpui::TestAppContext,
) {
    use gpui_kit::test::TestWindowExt;
    let (window, ui) = desktop(cx);
    let report = engine::Egress::check([Some("203.0.113.7".parse().unwrap()); 2], None).unwrap();
    for mode in [Mode::Global, Mode::Apps] {
        let generation = ui.update(cx, |s, c| {
            s.lib.settings.mode = mode;
            s.helper_ok = Some(false);
            s.tab = super::Page::Settings;
            let generation = s.link.begin().unwrap();
            s.update_link(generation, Update::Online(report, "utun3".into()), c);
            s.update_link(generation, Update::Verifying, c);
            s.update_link(generation, Update::Recovering, c);
            assert!(
                s.device.is_empty() && s.exit.is_none() && !s.checking,
                "recovery kept stale device"
            );
            s.update_link(generation, Update::Online(report, "utun5".into()), c);
            s.update_link(generation, Update::Blocked("mismatch".into()), c);
            generation
        });
        cx.update_window(window.into(), |_, w, c| {
            w.render_frame(c);
            assert!(w.try_find("enable-service").is_none());
            assert!(w.try_find("go-route").is_some());
        })
        .unwrap();
        ui.update(cx, |s, c| {
            s.update_link(generation, Update::Stopped(None), c)
        });
    }
}

#[gpui::test]
fn account_and_subscription_actions_are_scoped_to_their_owner(cx: &mut gpui::TestAppContext) {
    use super::{Page, Source, profile, sources};
    use gpui_kit::test::TestWindowExt;
    use serde_json::json;
    let (window, ui) = desktop(cx);
    ui.update(cx, |s, c| {
        s.lib.import(profile::parse("manual.test:5000", "manual").unwrap()).unwrap();
        let source = Source::new("example", "https://subscription.test/").unwrap();
        s.lib.replace(source, profile::parse("sub.test:8080", "sub").unwrap()).unwrap();
        let msg = json!({"nodes":[], "subscriptions":[{"id":1, "name":"sync","rawYaml":"remote.test:8081"}]});
        sources::apply_sync(&mut s.lib, &msg).unwrap();
        s.lib.account = Some(serde_json::from_value(json!({
            "access":"","refresh":"","username":"fixture","devices":2,"traffic":4096,"synced":""
        })).unwrap());
        s.tab = Page::Account;
        c.notify();
    });
    let click = |id, cx: &mut gpui::TestAppContext| {
        cx.update_window(window.into(), |_, w, c| w.click(id, c))
            .unwrap();
        cx.run_until_parked();
    };
    click(gpui::ElementId::from("logout"), cx);
    assert!(ui.read_with(cx, |s, _| s.dialog == Some(Editor::Logout)));
    click("cancel".into(), cx);
    click(("tab", 1usize).into(), cx);
    cx.update_window(window.into(), |_, w, c| {
        w.render_frame(c);
        assert!(w.try_find(("forget", 0usize)).is_some());
        assert!(w.try_find(("forget", 1usize)).is_none());
        assert!(w.try_find(("refresh", 1usize)).is_some());
    })
    .unwrap();
    click(("forget", 0usize).into(), cx);
    click("confirm".into(), cx);
    assert!(ui.read_with(cx, |s, _| s.lib.sources.len() == 1
        && s.lib.sources[0].cloud.is_some()
        && s.lib.account.is_some()
        && s.lib.nodes.len() == 2
        && s.lib.active().unwrap().host() == "manual.test"));
}

#[gpui::test]
fn power_shortcut_clears_private_fields_without_starting_a_session(cx: &mut gpui::TestAppContext) {
    use super::Page;
    let (window, ui) = desktop(cx);
    with_client(cx, window, &ui, |s, w, c| {
        for missing_selection in [false, true] {
            if missing_selection {
                s.lib
                    .import(super::profile::parse("manual.test:9000", "").unwrap())
                    .unwrap();
                s.lib.selected = None;
            }
            for (page, field) in [(Page::Account, F::Secret), (Page::Subscriptions, F::Url)] {
                s.act(Act::Page(page), w, c);
                s.fields[field as usize].update(c, |f, c| f.set_value("fixture", w, c));
                s.act(Act::Power, w, c);
                assert!(s.connection.is_none() && s.tab == Page::Nodes);
                assert!(
                    s.val(field, c).is_empty(),
                    "the connection shortcut left a hidden field populated"
                );
                assert_eq!(s.dialog.is_none(), missing_selection);
                if missing_selection {
                    assert!(matches!(s.message, Some((_, true))))
                }
            }
        }
    });
}

#[gpui::test]
fn import_from_disk_is_atomic_and_never_replaces_a_draft_on_error(cx: &mut gpui::TestAppContext) {
    let (window, ui) = desktop(cx);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("Test.txt");
    let import = |cx: &mut gpui::TestAppContext| {
        with_client(cx, window, &ui, |s, w, c| {
            s.act(Act::Dialog(Editor::Import), w, c);
            s.import(Some(file.clone()), w, c);
        });
        cx.run_until_parked();
    };
    for bad in [
        vec![],
        vec![0xff],
        vec![b'x'; super::profile::MAX_INPUT + 1],
    ] {
        std::fs::write(&file, bad).unwrap();
        import(cx);
        assert!(ui.read_with(cx, |s, _| s.lib.nodes.is_empty()
            && matches!(s.message, Some((_, true)))
            && s.dialog == Some(Editor::Import)));
    }
    std::fs::write(&file, "host.test:4040").unwrap();
    for _ in 0..2 {
        import(cx);
        assert!(ui.read_with(cx, |s, _| s.lib.nodes.len() == 1
            && s.lib.active().unwrap().name == "Test"
            && s.dialog.is_none()));
    }
}

#[gpui::test]
fn account_and_subscription_failures_leave_manual_nodes_untouched(cx: &mut gpui::TestAppContext) {
    let (window, ui) = desktop(cx);
    let missing = super::Uuid::new_v4();
    ui.update(cx, |s, _| {
        s.lib
            .import(super::profile::parse("manual.test:1079", "").unwrap())
            .unwrap();
    });
    let prior = ui.read_with(cx, |s, _| serde_json::to_vec(&s.lib).unwrap());
    // Missing credentials, URLs and source IDs fail before any HTTP operation.
    for action in [
        Act::Login,
        Act::Sync,
        Act::Subscribe,
        Act::Refresh(missing),
        Act::Select(missing),
        Act::Favorite(missing),
    ] {
        with_client(cx, window, &ui, |s, w, c| s.act(action, w, c));
        cx.run_until_parked();
        assert!(ui.read_with(cx, |s, _| s.busy.is_none()
            && matches!(s.message, Some((_, true)))));
        assert!(ui.read_with(cx, |s, _| serde_json::to_vec(&s.lib).unwrap() == prior));
    }
}

#[gpui::test]
fn environment_refresh_coalesces_bursts_and_does_not_publish_stale_results(
    cx: &mut gpui::TestAppContext,
) {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    let (_window, ui) = desktop(cx);
    let reads = Arc::new(AtomicUsize::new(0));
    let requested = Arc::new(Mutex::new(None::<async_channel::Sender<()>>));
    let observed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen = observed.clone();
    let _watch = cx.update(|c| {
        c.observe(&ui, move |view, c| {
            let s = view.read(c);
            if let Some(helper) = s.helper_ok {
                seen.borrow_mut().push((s.proxy_active, helper));
            }
        })
    });
    ui.update(cx, |s, c| {
        let operations = reads.clone();
        let slot = requested.clone();
        s.watch_environment(c, move || {
            let first = operations.fetch_add(1, Ordering::SeqCst) == 0;
            if first {
                let guard = slot.lock().unwrap();
                let sender = guard.as_ref().unwrap();
                for _ in 0..100 {
                    let _ = sender.try_send(());
                }
            }
            (Some(!first), first)
        });
        *requested.lock().unwrap() = s.inspector.clone();
        for _ in 0..100 {
            s.inspect();
        }
    });
    cx.run_until_parked();
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert_eq!(observed.borrow().as_slice(), &[(Some(true), false)]);
    ui.update(cx, |s, _| s.inspect());
    cx.run_until_parked();
    assert_eq!(reads.load(Ordering::SeqCst), 3);
}

#[gpui::test]
fn cancelling_starts_from_the_desktop_never_leaves_a_connection(cx: &mut gpui::TestAppContext) {
    use super::Phase;
    let (window, ui) = desktop(cx);
    ui.update(cx, |s, _| {
        s.lib
            .import(super::profile::parse("127.0.0.1:1080", "").unwrap())
            .unwrap();
        // Compilation of a zero local listener fails before launching any core.
        s.lib.settings.mode = Mode::Local;
        s.lib.settings.port = 0;
    });
    for _ in 0..8 {
        let done = with_client(cx, window, &ui, |s, w, c| {
            s.act(Act::Dialog(Editor::Add), w, c);
            s.act(Act::Power, w, c);
            assert!(s.connection.is_none() && matches!(s.message, Some((_, true))));
            s.act(Act::Back, w, c);
            s.act(Act::Power, w, c);
            assert!(s.link.phase == Phase::Starting);
            s.act(Act::Power, w, c);
            assert!(s.link.phase == Phase::Stopping);
            s.connection.as_ref().unwrap().cancel()
        });
        done.recv_blocking().unwrap();
        cx.run_until_parked();
        assert!(ui.read_with(cx, |s, _| s.connection.is_none()
            && s.link.phase == Phase::Idle
            && s.current_exit().is_none()));
    }
}

#[gpui::test]
fn privacy_and_diagnostics_reflect_only_the_active_mode(cx: &mut gpui::TestAppContext) {
    use super::{Page, Phase};
    use gpui_kit::test::TestWindowExt;
    let (window, ui) = desktop(cx);
    let ip = "203.0.113.9".parse().unwrap();
    let report = engine::Egress::check([Some(ip); 2], None).unwrap();
    ui.update(cx, |s, _| {
        s.lib
            .import(super::profile::parse("192.0.2.4:1080", "").unwrap())
            .unwrap();
        s.lib.settings.hide_addresses = true;
        assert!(!s.address(ip).contains("203.0.113.9"));
        assert!(!s.safe_name(s.lib.active().unwrap()).contains("192.0.2.4"));
    });
    for mode in [Mode::Global, Mode::Local, Mode::Apps] {
        for phase in [
            Phase::Online,
            Phase::Starting,
            Phase::Stopping,
            Phase::Blocked,
            Phase::Idle,
        ] {
            for pinned in [false, true] {
                ui.update(cx, |s, c| {
                    s.lib.settings.mode = mode;
                    s.lib.nodes[0].expected = pinned.then_some(ip);
                    s.link.phase = phase;
                    s.exit = Some(report);
                    s.tab = Page::Check;
                    s.checking = !pinned;
                    c.notify();
                });
                cx.update_window(window.into(), |_, w, c| {
                    w.render_frame(c);
                    let online = phase == Phase::Online;
                    assert_eq!(w.try_find("copy-exit").is_some(), online);
                    assert_eq!(
                        w.try_find("recheck").is_some(),
                        online && mode == Mode::Global
                    );
                    assert_eq!(w.try_find("check-route").is_some(), mode != Mode::Global);
                    assert_eq!(
                        w.try_find("check-nodes").is_some(),
                        mode == Mode::Global && !online && phase != Phase::Blocked
                    );
                })
                .unwrap();
            }
        }
    }
}

#[gpui::test]
fn quitting_during_save_waits_for_success_and_preserves_failed_edits(
    cx: &mut gpui::TestAppContext,
) {
    for valid in [false, true] {
        let (window, ui) = desktop(cx);
        with_client(cx, window, &ui, |s, w, c| {
            s.act(Act::Dialog(Editor::Add), w, c);
            for (f, value) in [
                (F::Host, "save.test"),
                (F::Port, if valid { "1080" } else { "65536" }),
            ] {
                s.fields[f as usize].update(c, |i, c| i.set_value(value, w, c));
            }
            s.act(Act::Save, w, c);
            assert!(s.busy.is_some());
            s.act(Act::Quit, w, c);
            assert!(
                s.quitting && s.busy.is_some(),
                "quit bypassed a pending save"
            );
            s.act(Act::Quit, w, c);
        });
        cx.run_until_parked();
        ui.read_with(cx, |s, c| {
            assert!(s.busy.is_none());
            assert_eq!(s.quitting, valid);
            assert_eq!(s.lib.active().is_some(), valid);
            if !valid {
                assert!(s.dialog == Some(Editor::Add) && matches!(s.message, Some((_, true))));
                assert_eq!(s.val(F::Host, c), "save.test");
            }
        });
    }
}

#[gpui::test]
fn picker_cancel_reopen_and_real_encrypted_save_are_atomic(cx: &mut gpui::TestAppContext) {
    use super::{Page, Vault};
    use std::sync::{Arc, Mutex};
    let root = crate::native::reset();
    assert!(crate::storage::base_dir().unwrap().starts_with(&root));
    let (window, ui) = desktop(cx);
    let (vault, _) = Vault::open().unwrap();
    ui.update(cx, |s, _| s.vault = Some(Arc::new(Mutex::new(vault))));
    let file = root.join("office.txt");
    std::fs::write(&file, "office.test:1080").unwrap();
    let act = |a, cx: &mut gpui::TestAppContext| {
        with_client(cx, window, &ui, |s, w, c| s.act(a, w, c));
        cx.run_until_parked();
    };
    for action in [0, 1, 2] {
        act(Act::Dialog(Editor::Import), cx);
        act(Act::ChooseFile, cx);
        assert!(cx.did_prompt_for_paths());
        if action == 1 {
            act(Act::Page(Page::Overview), cx);
        }
        cx.simulate_path_prompt_response(|opts| {
            assert!(opts.files && !opts.directories && !opts.multiple);
            (action != 0).then(|| vec![file.clone()])
        });
        cx.run_until_parked();
        assert_eq!(
            ui.read_with(cx, |s, _| s.lib.nodes.len()),
            usize::from(action == 2)
        );
    }
    let selected = ui.read_with(cx, |s, _| s.lib.selected.unwrap());
    act(Act::Dialog(Editor::Add), cx);
    with_client(cx, window, &ui, |s, w, c| {
        for (f, value) in [(F::Host, "office.test"), (F::Port, "1080")] {
            s.fields[f as usize].update(c, |i, c| i.set_value(value, w, c));
        }
    });
    act(Act::Save, cx);
    assert!(ui.read_with(cx, |s, _| s.lib.nodes.len() == 1
        && s.lib.selected == Some(selected)));
    ui.update(cx, |s, _| s.vault = None);
    let (_, reopened) = Vault::open().unwrap();
    assert_eq!(reopened.selected, Some(selected));
}

#[gpui::test]
fn network_commands_are_exercised_only_against_offline_fixtures(cx: &mut gpui::TestAppContext) {
    use super::Page;
    let _rig = crate::tun_tests::Rig::new();
    assert_eq!(crate::https(6, 20, 32).get_program(), "/usr/bin/python3");
    let (window, ui) = desktop(cx);
    let act = |a, cx: &mut gpui::TestAppContext| {
        with_client(cx, window, &ui, |s, w, c| s.act(a, w, c));
        cx.run_until_parked();
    };
    let type_into = |f: Field, t: &str, cx: &mut gpui::TestAppContext| {
        with_client(cx, window, &ui, |s, w, c| {
            s.fields[f as usize].update(c, |i, c| i.set_value(t.to_owned(), w, c))
        });
    };
    act(Act::Dialog(Editor::Enable), cx);
    act(Act::Confirm, cx);
    assert!(ui.read_with(cx, |s, _| matches!(s.message, Some((_, false)))));
    act(Act::Page(Page::Subscriptions), cx);
    for _ in 0..2 {
        type_into(F::Url, "https://sub.example.test/current", cx);
        act(Act::Subscribe, cx);
    }
    assert!(ui.read_with(cx, |s, _| s.lib.sources.len() == 1
        && matches!(s.message, Some((_, true)))));
    let (source, selected) =
        ui.read_with(cx, |s, _| (s.lib.sources[0].id, s.lib.selected.unwrap()));
    act(Act::Refresh(source), cx);
    assert_eq!(ui.read_with(cx, |s, _| s.lib.selected), Some(selected));
    // Use a numeric loopback address even though the probes are synthetic.
    ui.update(cx, |s, _| {
        for p in s.lib.nodes.iter_mut() {
            p.data["server"] = serde_json::json!("127.0.0.1");
        }
        s.latencies.extend(0..60);
    });
    act(Act::Probe(super::Uuid::new_v4()), cx);
    act(Act::Probe(selected), cx);
    assert!(ui.read_with(cx, |s, _| s.tests.contains_key(&selected)
        && s.latencies.len() == 60
        && s.latencies[0] == 1));
    act(Act::Page(Page::Account), cx);
    for _ in 0..2 {
        type_into(F::Login, "local", cx);
        type_into(F::Secret, "fixture\"\\测试", cx);
        act(Act::Login, cx);
        assert!(ui.read_with(cx, |s, c| s.lib.account.is_some()
            && s.lib.nodes.len() == 3
            && s.val(F::Secret, c).is_empty()));
        crate::native::setting("partial", "yes");
        act(Act::Sync, cx);
        assert!(ui.read_with(cx, |s, _| matches!(s.message, Some((_, true)))
            && s.lib.nodes.len() == 3));
        std::fs::remove_file(crate::native::root().join("partial")).unwrap();
        act(Act::Dialog(Editor::Logout), cx);
        act(Act::Confirm, cx);
        assert!(ui.read_with(cx, |s, _| s.lib.account.is_none()
            && s.lib.sources.len() == 1
            && s.lib.nodes.len() == 2));
        crate::native::setting("deny-logout", "yes");
    }
    assert!(ui.read_with(cx, |s, _| matches!(s.message, Some((_, true)))));
}

#[gpui::test]
fn switches_and_read_only_editors_follow_the_current_mode(cx: &mut gpui::TestAppContext) {
    use super::{Appearance, Page, Phase};
    use gpui_kit::test::TestWindowExt;
    let (window, ui) = desktop(cx);
    let show = |cx: &mut gpui::TestAppContext, control: &'static str| {
        cx.update_window(window.into(), |_, w, c| {
            w.render_frame(c);
            assert!(w.try_find(control).is_some(), "missing {control}");
        })
        .unwrap()
    };
    let id = ui.update(cx, |s, c| {
        let mut p = crate::tun_tests::node(true);
        p.data["type"] = serde_json::json!("trojan");
        p.data["udp"] = true.into();
        let id = p.id;
        s.lib.import(vec![p]).unwrap();
        s.lib.settings.appearance = Appearance::Light;
        s.lib.settings.accent = 2;
        s.set_theme(c);
        s.tab = Page::Nodes;
        id
    });
    for source in [None, Some(super::Uuid::new_v4())] {
        ui.update(cx, |s, c| {
            s.lib.nodes[0].source = source;
            s.dialog = Some(Editor::Edit(id));
            c.notify()
        });
        show(cx, "save-node");
    }
    ui.update(cx, |s, _| {
        s.lib.nodes[0].source = None;
        s.lib.nodes[0].expected = None;
        s.dialog = None;
    });
    for mode in [Mode::Global, Mode::Local, Mode::Apps] {
        for phase in [
            Phase::Idle,
            Phase::Starting,
            Phase::Stopping,
            Phase::Online,
            Phase::Blocked,
        ] {
            for proxy in [true, false] {
                ui.update(cx, |s, c| {
                    s.link.phase = phase;
                    s.proxy_active = Some(proxy);
                    s.helper_ok = Some(false);
                    s.lib.settings.mode = mode;
                    s.tab = Page::Nodes;
                    s.exit = Some(
                        engine::Egress::check([Some("8.8.4.4".parse().unwrap()), None], None)
                            .unwrap(),
                    );
                    s.stage = "正在连接";
                    c.notify()
                });
                show(cx, "new");
                ui.update(cx, |s, c| {
                    s.tab = Page::Overview;
                    c.notify()
                });
                show(cx, "power");
                ui.update(cx, |s, c| {
                    s.tab = Page::Check;
                    c.notify()
                });
                show(cx, "account");
            }
        }
    }
    ui.update(cx, |s, c| {
        s.link.phase = Phase::Idle;
        s.proxy_active = Some(true);
        s.lib.settings.mode = Mode::Global;
        s.tab = Page::Routing;
        c.notify()
    });
    with_client(cx, window, &ui, |s, w, c| {
        s.act(Act::Mode(Mode::Global), w, c)
    });
    show(cx, "save-mode");
}

fn until(cx: &mut gpui::TestAppContext, ready: impl Fn(&gpui::TestAppContext) -> bool) {
    let start = std::time::Instant::now();
    loop {
        cx.run_until_parked();
        if ready(cx) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "window did not receive the expected worker event"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[gpui::test]
fn loopback_commands_advance_the_view_and_quit_waits_for_teardown(cx: &mut gpui::TestAppContext) {
    use super::{Page, Phase};
    use std::net::{TcpListener, TcpStream};
    // This test waits for real loopback child processes and OS worker threads.
    cx.executor().allow_parking();
    assert_eq!(crate::https(4, 7, 96).get_program(), "/usr/bin/python3");
    let (window, ui) = desktop(cx);
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    ui.update(cx, |s, _| {
        s.lib.import(vec![crate::tun_tests::node(true)]).unwrap();
        s.lib.settings.mode = Mode::Local;
        s.lib.settings.port = port;
    });
    let act =
        |a, cx: &mut gpui::TestAppContext| with_client(cx, window, &ui, |s, w, c| s.act(a, w, c));
    act(Act::Power, cx);
    until(cx, |c| ui.read_with(c, |s, _| s.link.online()));
    assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
    act(Act::Page(Page::Check), cx);
    act(Act::Verify, cx);
    act(Act::Verify, cx);
    assert!(ui.read_with(cx, |s, _| s.checking));
    until(cx, |c| {
        ui.read_with(c, |s, _| !s.checking && s.latencies.len() == 2)
    });
    act(Act::Quit, cx);
    until(cx, |c| ui.read_with(c, |s, _| s.link.phase == Phase::Idle));
    assert!(ui.read_with(cx, |s, _| s.connection.is_none()
        && s.quitting
        && s.exit.is_none()));
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}

#[gpui::test]
fn non_ready_busy_and_missing_operations_cannot_commit_or_connect(cx: &mut gpui::TestAppContext) {
    use super::{Page, Work};
    use gpui_kit::test::TestWindowExt;
    let (window, ui) = desktop(cx);
    let act =
        |a, cx: &mut gpui::TestAppContext| with_client(cx, window, &ui, |s, w, c| s.act(a, w, c));
    for status in [
        Some(Work::Probe(super::Uuid::new_v4())),
        Some(Work::Enable),
        None,
    ] {
        ui.update(cx, |s, c| {
            s.busy = status;
            s.ready = status.is_some();
            s.message = None;
            c.notify()
        });
        act(Act::Power, cx);
        act(Act::Page(Page::Routing), cx);
        with_client(cx, window, &ui, |s, w, c| s.import(None, w, c));
        cx.update_window(window.into(), |_, w, c| w.render_frame(c))
            .unwrap();
        assert!(ui.read_with(cx, |s, _| s.link.phase == super::Phase::Idle
            && s.tab == Page::Overview
            && s.lib.nodes.is_empty()));
    }
    ui.update(cx, |s, c| {
        s.error("locked");
        c.notify()
    });
    cx.update_window(window.into(), |_, w, c| w.render_frame(c))
        .unwrap();
    ui.update(cx, |s, _| {
        s.ready = true;
        s.message = None;
    });
    act(Act::Confirm, cx);
    act(Act::Save, cx);
    act(Act::Panel, cx);
    act(Act::Verify, cx);
    act(Act::Dialog(Editor::Edit(super::Uuid::new_v4())), cx);
    assert!(ui.read_with(cx, |s, _| s.dialog.is_none()));
    act(Act::Dialog(Editor::Import), cx);
    act(Act::Paste, cx);
    assert!(ui.read_with(cx, |s, _| matches!(s.message, Some((_, true)))));
    act(Act::Power, cx);
    assert!(ui.read_with(cx, |s, _| s.dialog == Some(Editor::Import)));
}

#[gpui::test]
fn real_filter_edit_resets_pagination_and_same_mode_is_a_noop(cx: &mut gpui::TestAppContext) {
    use super::Page;
    use gpui_kit::test::TestWindowExt;
    let (win, ui) = desktop(cx);
    ui.update(cx, |s, _| {
        s.lib
            .import(
                (0..30)
                    .map(|i| {
                        super::profile::parse(&format!("h{i}.test:8080"), "")
                            .unwrap()
                            .remove(0)
                    })
                    .collect(),
            )
            .unwrap();
        s.tab = Page::Nodes;
        s.list_page = 1;
    });
    ui.update(cx, |s, c| {
        s.fields[F::Filter as usize].update(c, |_, c| c.emit(super::InputEvent::Focus))
    });
    assert_eq!(ui.read_with(cx, |s, _| s.list_page), 1);
    with_client(cx, win, &ui, |s, w, c| {
        s.act(Act::ModeNow(Mode::Global), w, c);
        assert!(s.busy.is_none());
        s.fields[F::Filter as usize].update(c, |i, c| i.focus(w, c));
    });
    cx.run_until_parked();
    cx.simulate_input(win.into(), "h23");
    cx.run_until_parked();
    assert_eq!(ui.read_with(cx, |s, _| s.list_page), 0);
    cx.update_window(win.into(), |_, w, c| {
        w.render_frame(c);
        assert!(w.try_find(("node", 23usize)).is_some());
        assert!(w.try_find(("node", 12usize)).is_none());
    })
    .unwrap();
}

#[gpui::test]
fn dropping_multiple_files_is_rejected_before_any_node_is_added(cx: &mut gpui::TestAppContext) {
    use gpui::{ExternalPaths, FileDropEvent, VisualTestContext};
    use gpui_kit::test::TestWindowExt;
    let (window, ui) = desktop(cx);
    let file = crate::native::reset().join("manual.txt");
    std::fs::write(&file, "127.0.0.1:8181").unwrap();
    with_client(cx, window, &ui, |s, w, c| {
        s.act(Act::Dialog(Editor::Import), w, c)
    });
    cx.run_until_parked();
    let mut events = VisualTestContext::from_window(window.into(), cx);
    for n in [2, 1] {
        let position = cx
            .update_window(window.into(), |_, w, c| {
                w.render_frame(c);
                w.find("choose").bounds().center()
            })
            .unwrap();
        let paths = ExternalPaths((0..n).map(|_| file.clone()).collect());
        events.simulate_event(FileDropEvent::Entered { position, paths });
        events.simulate_event(FileDropEvent::Pending { position });
        events.simulate_event(FileDropEvent::Submit { position });
        cx.run_until_parked();
        assert_eq!(
            ui.read_with(cx, |s, _| s.lib.nodes.len()),
            usize::from(n == 1)
        );
        assert_eq!(
            ui.read_with(cx, |s, _| matches!(s.message, Some((_, true)))),
            n == 2
        );
    }
}

#[gpui::test]
fn starting_with_a_locked_or_missing_archive_never_opens_an_unprotected_library(
    cx: &mut gpui::TestAppContext,
) {
    use gpui::AssetSource;
    use gpui_kit::test::TestWindowExt;
    let path = crate::native::reset();
    let _ = super::Assets.list("/");
    cx.update(gpui_kit::init);
    let mut sessions = Vec::new();
    for index in 0..2 {
        let window = cx.open_window(
            gpui::size(gpui::px(super::WIDTH), gpui::px(super::HEIGHT)),
            |w, c| {
                let view = c.new(|c| Client::launch(w, c));
                sessions.push(view.clone());
                Root::new(view, w, c)
            },
        );
        cx.run_until_parked();
        let view = &sessions[index];
        assert_eq!(view.read_with(cx, |s, _| s.ready), index == 0);
        if index == 1 {
            assert!(view.read_with(cx, |s, _| s.vault.is_none()
                && matches!(s.message, Some((_, true)))));
            cx.update_window(window.into(), |_, w, c| w.render_frame(c))
                .unwrap();
            let mut events = gpui::VisualTestContext::from_window(window.into(), cx);
            assert!(!events.simulate_close());
            assert!(view.read_with(cx, |s, _| s.quitting));
        }
    }
    assert!(
        !path
            .join("Library/Application Support/YG VPN/GPUI/library.sealed")
            .exists()
    );
}

#[gpui::test]
fn offline_launch_shutdown_reaps_an_active_loopback_child(cx: &mut gpui::TestAppContext) {
    use std::net::{TcpListener, TcpStream};
    cx.executor().allow_parking();
    crate::native::reset();
    cx.update(gpui_kit::init);
    let mut view = None;
    let window = cx.add_window(|w, c| {
        let main = c.new(|c| Client::launch(w, c));
        view = Some(main.clone());
        Root::new(main, w, c)
    });
    let ui = view.unwrap();
    cx.run_until_parked();
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    with_client(cx, window, &ui, |s, w, c| {
        s.lib.import(vec![crate::tun_tests::node(true)]).unwrap();
        s.lib.settings.mode = Mode::Local;
        s.lib.settings.port = port;
        s.act(Act::Power, w, c);
    });
    until(cx, |cx| ui.read_with(cx, |s, _| s.link.online()));
    assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
    cx.quit();
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}

#[gpui::test]
fn reopen_targets_the_main_root_even_if_the_menu_panel_has_focus(cx: &mut gpui::TestAppContext) {
    let (window, ui) = desktop(cx);
    let main: gpui::AnyWindowHandle = window.into();
    cx.update(|c| super::finish_launch(c, Ok((main, ui.clone()))));
    let panel = cx.open_window(gpui::size(gpui::px(276.), gpui::px(274.)), |w, c| {
        super::tray::Panel::new(ui.clone(), main, w, c)
    });
    cx.update_window(panel.into(), |_, w, _| w.activate_window())
        .unwrap();
    cx.run_until_parked();
    cx.dispatch_action(panel.into(), super::Show);
    cx.run_until_parked();
    assert_eq!(cx.read(|c| c.active_window()), Some(main));
    assert!(ui.read_with(cx, |s, _| s.connection.is_none()
        && s.tab == super::Page::Overview));
}

#[gpui::test]
fn failed_window_creation_is_handled_by_the_app(cx: &mut gpui::TestAppContext) {
    cx.update(super::show_main);
    cx.update(|c| super::finish_launch(c, Err(anyhow::anyhow!("offline window error"))));
    assert!(cx.windows().is_empty());
}

#[gpui::test]
fn panel_status_tracks_blocking_and_dismisses_on_focus_loss(cx: &mut gpui::TestAppContext) {
    use gpui_kit::test::TestWindowExt;
    let (window, ui) = desktop(cx);
    let panel = cx.add_window(|w, c| super::tray::Panel::new(ui.clone(), window.into(), w, c));
    ui.update(cx, |s, c| {
        let generation = s.link.begin().unwrap();
        s.update_link(generation, Update::Blocked("guard".into()), c);
    });
    cx.update_window(panel.into(), |_, w, c| {
        w.activate_window();
        w.render_frame(c);
        assert!(w.try_find("panel-notice").is_some());
        assert!(w.try_find("panel-refresh").is_none());
    })
    .unwrap();
    cx.run_until_parked();
    let mut events = gpui::VisualTestContext::from_window(panel.into(), cx);
    events.deactivate_window();
    assert!(!cx.windows().contains(&panel.into()));
    assert!(ui.read_with(cx, |s, _| s.link.phase == super::Phase::Blocked));
}

#[gpui::test]
fn a_disappearing_selection_and_failed_probe_do_not_expose_old_results(
    cx: &mut gpui::TestAppContext,
) {
    use super::Page;
    crate::native::reset();
    let (window, ui) = desktop(cx);
    let id = ui.update(cx, |s, _| {
        s.lib.import(vec![crate::tun_tests::node(true)]).unwrap();
        let id = s.lib.selected.unwrap();
        s.tests.insert(id, ("8.8.4.4".parse().unwrap(), 25));
        s.latencies.extend([12, 25]);
        id
    });
    crate::native::setting("local-first", "1.1.1.1");
    with_client(cx, window, &ui, |s, w, c| s.act(Act::Probe(id), w, c));
    cx.run_until_parked();
    assert!(ui.read_with(cx, |s, _| matches!(s.message, Some((_, true)))
        && !s.tests.contains_key(&id)));
    assert!(
        ui.read_with(cx, |s, _| s.latency().is_none()),
        "stale green delay after failed recheck"
    );
    with_client(cx, window, &ui, |s, w, c| {
        s.lib.selected = None;
        s.tab = Page::Nodes;
        s.act(Act::Power, w, c);
        assert!(s.connection.is_none() && s.dialog.is_none());
    });
}

#[gpui::test]
fn repeated_menu_requests_close_the_existing_panel_and_handle_missing_anchors(
    cx: &mut gpui::TestAppContext,
) {
    use super::tray::{Panel, Tray};
    use gpui::{Bounds, point, px, size};
    let (window, ui) = desktop(cx);
    let (sender, events) = async_channel::bounded(1);
    with_client(cx, window, &ui, |_, w, c| Tray::listen(w, c, events));
    let count = |cx: &gpui::TestAppContext| {
        cx.windows()
            .iter()
            .filter(|p| p.downcast::<Panel>().is_some())
            .count()
    };
    let id = cx.read(|c| c.primary_display().unwrap().id());
    let bounds = Bounds::new(point(px(4.), px(8.)), size(px(276.), px(274.)));
    for n in [1, 0, 1, 0] {
        with_client(cx, window, &ui, |_, w, c| {
            Panel::toggle(Some((id, bounds)), w, c)
        });
        cx.run_until_parked();
        assert_eq!(count(cx), n);
    }
    sender.try_send(()).unwrap();
    cx.run_until_parked();
    assert!(sender.is_empty(), "click not consumed");
    assert_eq!(count(cx), 0);
    assert_eq!(cx.read(|c| c.active_window()), Some(window.into()));
    with_client(cx, window, &ui, |s, w, c| s.act(Act::Mask, w, c));
    cx.run_until_parked();
    assert!(
        ui.read_with(cx, |s, _| s.busy.is_none() && s.lib.settings.hide_addresses),
        "save callback lost its main window"
    );
}

#[gpui::test]
fn non_selected_probe_failure_preserves_selected_delay_and_unconfirmed_stop_is_visible(
    cx: &mut gpui::TestAppContext,
) {
    let root = crate::native::reset();
    let (window, ui) = desktop(cx);
    let other = ui.update(cx, |s, _| {
        s.lib
            .import(super::profile::parse("127.0.0.1:1080\n127.0.0.1:9000", "").unwrap())
            .unwrap();
        s.latencies.push_back(28);
        s.lib.nodes[1].id
    });
    std::fs::write(root.join("local-first"), "fail").unwrap();
    std::fs::write(root.join("local-second"), "fail").unwrap();
    with_client(cx, window, &ui, |s, w, c| s.act(Act::Probe(other), w, c));
    cx.run_until_parked();
    ui.update(cx, |s, c| {
        assert!(matches!(s.message, Some((_, true))) && s.latency() == Some(28));
        let generation = s.link.begin().unwrap();
        s.update_link(generation, Update::Stopped(Some("stop failed".into())), c);
        assert!(matches!(&s.message,Some((text,true)) if text=="stop failed"));
        assert!(s.latency().is_none());
    });
}

#[gpui::test]
fn keyboard_activate_and_navigation_keep_the_data_unchanged(cx: &mut gpui::TestAppContext) {
    use gpui_kit::test::TestWindowExt;
    let (window, ui) = desktop(cx);
    cx.update(|c| super::bind_actions(c, window.into(), ui.clone()));
    let press = |key: &str, cx: &mut gpui::TestAppContext| {
        cx.update_window(window.into(), |_, w, c| w.press(key, c))
            .unwrap();
        cx.run_until_parked();
    };
    press("tab", cx);
    press("right", cx);
    press("space", cx);
    press("cmd-n", cx);
    press("escape", cx);
    assert!(ui.read_with(cx, |s, _| s.lib.nodes.is_empty() && s.connection.is_none()));
}

#[test]
fn every_phase_has_a_distinct_status_title_and_renderable_menu_icon() {
    use super::Phase::*;
    let mut titles = std::collections::HashSet::new();
    for phase in [Idle, Starting, Online, Blocked, Stopping] {
        let (image, title) = super::tray::Tray::image(phase);
        let icon = image.unwrap_or_else(|| panic!("missing status image for {title}"));
        assert!(icon.isTemplate());
        assert_eq!(icon.size(), objc2_foundation::NSSize::new(16., 16.));
        assert!(!title.is_empty() && titles.insert(title));
    }
}

#[gpui::test]
fn worker_channel_loss_stops_only_its_own_generation(cx: &mut gpui::TestAppContext) {
    use super::{Link, Page, Phase};
    let (window, ui) = desktop(cx);
    let (old, active) = ui.update(cx, |s, c| {
        let old = s.link.begin().unwrap();
        s.update_link(old, Update::Stopped(None), c);
        (old, s.link.begin().unwrap())
    });
    for generation in [old, active] {
        let (tx, rx) = async_channel::unbounded();
        drop(tx);
        ui.update(cx, |_, c| Client::receive_updates(generation, rx, c));
        cx.run_until_parked();
        assert_eq!(
            ui.read_with(cx, |s, _| s.link.phase == Phase::Idle),
            generation == active
        );
    }
    assert!(ui.read_with(
        cx,
        |s, _| matches!(&s.message,Some((text,true)) if text.contains("意外结束"))
    ));
    with_client(cx, window, &ui, |s, w, c| {
        s.lib.import(vec![crate::tun_tests::node(true)]).unwrap();
        s.link = Link::exhausted();
        s.act(Act::Power, w, c);
        assert!(
            s.connection.is_none()
                && matches!(&s.message,Some((text,true)) if text.contains("序号"))
        );
        s.link.phase = Phase::Stopping;
        s.act(Act::Power, w, c);
        assert!(s.connection.is_none());
        s.link.phase = Phase::Idle;
        s.act(Act::Back, w, c);
        assert!(s.tab == Page::Overview);
    });
}

#[gpui::test]
fn source_groups_and_expired_and_unverified_states_render_without_positive_verdict(
    cx: &mut gpui::TestAppContext,
) {
    use super::{Page, Phase, Source};
    use gpui_kit::test::TestWindowExt;
    let (window, ui) = desktop(cx);
    let mut report = engine::Egress::check([Some("8.8.4.4".parse().unwrap()); 2], None).unwrap();
    report.at -= Duration::from_secs(91);
    ui.update(cx, |s, c| {
        s.lib
            .replace(
                Source::new("shared", "https://sub.example.test/current").unwrap(),
                vec![crate::tun_tests::node(true)],
            )
            .unwrap();
        s.proxy_active = Some(true);
        s.link.phase = Phase::Online;
        s.exit = Some(report);
        assert!(!s.exit_verified(Some(report.ip), std::time::Instant::now()));
        c.notify();
    });
    for page in [Page::Check, Page::Settings, Page::Nodes] {
        with_client(cx, window, &ui, |s, w, c| s.act(Act::Page(page), w, c));
        cx.update_window(window.into(), |_, w, c| {
            w.render_frame(c);
            if page == Page::Nodes {
                assert!(w.find(("node", 0usize)).visible());
                assert!(w.try_find(("remove", 0usize)).is_none());
            }
        })
        .unwrap();
    }
    let panel = cx.add_window(|w, c| super::tray::Panel::new(ui.clone(), window.into(), w, c));
    cx.update_window(panel.into(), |_, w, c| {
        w.render_frame(c);
        assert!(w.try_find("p-sys").is_some());
    })
    .unwrap();
    with_client(cx, window, &ui, |s, w, c| {
        s.lib = Library::default();
        s.link = Default::default();
        s.act(Act::Find, w, c);
        assert!(s.dialog == Some(Editor::Add));
    });
}

#[gpui::test]
fn probe_of_another_node_does_not_override_the_active_measurement(cx: &mut gpui::TestAppContext) {
    crate::native::reset();
    let (window, ui) = desktop(cx);
    let second = ui.update(cx, |s, _| {
        s.lib
            .import(super::profile::parse("127.0.0.1:1080\n127.0.0.1:8080", "").unwrap())
            .unwrap();
        s.latencies.push_back(33);
        s.lib.nodes[1].id
    });
    with_client(cx, window, &ui, |s, w, c| s.act(Act::Probe(second), w, c));
    cx.run_until_parked();
    assert!(ui.read_with(cx, |s, _| s.latency() == Some(33)
        && s.tests.contains_key(&second)));
}

#[gpui::test]
fn closing_an_unconnected_window_never_creates_a_node_archive(cx: &mut gpui::TestAppContext) {
    let root = crate::native::reset();
    cx.update(gpui_kit::init);
    let window = cx.add_window(|w, c| {
        let view = c.new(|c| Client::launch(w, c));
        Root::new(view, w, c)
    });
    cx.run_until_parked();
    assert!(cx.windows().contains(&window.into()));
    cx.quit();
    assert!(
        !root
            .join("Library/Application Support/YG VPN/GPUI/library.sealed")
            .exists()
    );
}

#[gpui::test]
fn missed_traffic_invalidates_live_rates_and_only_clears_its_own_warning_on_recovery(
    cx: &mut gpui::TestAppContext,
) {
    let (_window, ui) = desktop(cx);
    let pin = Some("8.8.4.4".parse().unwrap());
    let mut report = engine::Egress::check([pin; 2], pin).unwrap();
    report.ms = 24;
    ui.update(cx, |s, c| {
        let gen_id = s.link.begin().unwrap();
        s.update_link(gen_id, Update::Online(report, "utun9".into()), c);
        let sample = |seconds| {
            Update::Sample(
                Duration::from_secs(seconds),
                engine::Totals {
                    download: seconds * 3456,
                    upload: seconds * 123,
                },
            )
        };
        s.update_link(gen_id, sample(1), c);
        assert_eq!(s.latency(), Some(24));
        assert!(s.exit_verified(pin, report.at));
        for second in 2..=4 {
            s.update_link(gen_id, Update::Stalled, c);
            assert!(!s.exit_verified(pin, report.at));
            assert_eq!(s.meter.rate.download, 0);
            assert_eq!(s.meter.rate.upload, 0);
            assert!(s.latency().is_none());
            let last = s.meter.elapsed;
            for nanos in [0, 1, 49_999_999] {
                let elapsed = last + Duration::from_nanos(nanos);
                s.update_link(
                    gen_id,
                    Update::Sample(elapsed, engine::Totals::default()),
                    c,
                );
                assert!(s.message.as_ref().is_some_and(|m| m.1));
                assert!(s.meter.stalled);
                assert_eq!(s.meter.elapsed, last);
                assert!(!s.exit_verified(pin, report.at));
            }
            if second > 2 {
                s.error("尚未写入");
            }
            s.update_link(gen_id, sample(second), c);
            assert_eq!(s.meter.rate.download, 3456);
            assert!(s.exit_verified(pin, report.at));
            assert!(!s.exit_verified(pin, report.at + Duration::from_secs(91)));
            assert_eq!(
                s.message.as_ref().map(|m| m.0.as_str()),
                (second > 2).then_some("尚未写入")
            );
        }
    });
}

#[gpui::test]
fn login_is_persisted_before_first_sync_and_return_submits_once(cx: &mut gpui::TestAppContext) {
    use super::{Page, Vault};
    use std::sync::{Arc, Mutex};
    let root = crate::native::reset();
    let (window, ui) = desktop(cx);
    let (v, _) = Vault::open().unwrap();
    ui.update(cx, |s, _| s.vault = Some(Arc::new(Mutex::new(v))));
    crate::native::setting("network", "sync-unavailable");
    with_client(cx, window, &ui, |s, w, c| {
        s.act(Act::Page(Page::Account), w, c);
        for (field, text) in [(F::Login, "local"), (F::Secret, "fixture\"\\测试")] {
            s.fields[field as usize].update(c, |i, c| i.set_value(text, w, c));
        }
        for field in [F::Login, F::Secret, F::Secret] {
            s.fields[field as usize].update(c, |_, c| {
                c.emit(super::InputEvent::PressEnter {
                    secondary: false,
                    shift: false,
                })
            });
        }
    });
    cx.run_until_parked();
    ui.read_with(cx, |s, c| {
        assert!(
            s.lib.account.is_some(),
            "Return did not submit the account form"
        );
        assert!(s.val(F::Secret, c).is_empty());
        assert!(matches!(&s.message,Some((m,true)) if m.contains("已登录") && m.contains("同步")));
    });
    let attempts = std::fs::read_to_string(root.join("attempts")).unwrap();
    assert_eq!(attempts.matches("/auth/login").count(), 1);
    assert!(attempts.contains("/client/sync"));
    ui.update(cx, |s, _| s.vault = None);
    let (_, lib) = Vault::open().unwrap();
    assert!(lib.account.is_some())
}

#[gpui::test]
fn quit_after_login_keeps_account_without_starting_another_request(cx: &mut gpui::TestAppContext) {
    let root = crate::native::reset();
    let (window, ui) = desktop(cx);
    with_client(cx, window, &ui, |s, w, c| {
        s.act(Act::Page(super::Page::Account), w, c);
        for (field, text) in [(F::Login, "local"), (F::Secret, "fixture\"\\测试")] {
            s.fields[field as usize].update(c, |i, c| i.set_value(text, w, c));
        }
        s.act(Act::Login, w, c);
        s.act(Act::Quit, w, c);
    });
    cx.run_until_parked();
    assert!(ui.read_with(cx, |s, _| s.lib.account.is_some() && s.quitting));
    assert_eq!(
        std::fs::read_to_string(root.join("attempts"))
            .unwrap()
            .lines()
            .count(),
        1
    );
}

#[path = "../tests/support/desktop_traffic.rs"]
mod desktop_traffic;
