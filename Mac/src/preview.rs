//! Metal-backed rendering smoke test. Compiled out of distributed builds.
use super::*;
use gpui_kit::test::TestWindowExt;
use gpui_kit::{base::Root, platform};
pub fn run() {
    let mut app = HeadlessAppContext::with_platform(
        platform::current_platform(true).text_system(),
        Arc::new(Assets),
        platform::current_headless_renderer,
    );
    app.update(|cx| {
        init(cx);
        gpui_kit::component::set_locale("zh-CN")
    });
    let mut ui = None;
    let legacy = std::env::args().any(|s| s == "--legacy-size");
    let (width, height) = if legacy {
        (960., 660.)
    } else {
        (WIDTH, HEIGHT)
    };
    let window = app
        .open_window(size(px(width), px(height)), |w, cx| {
            let s = cx.new(|cx| {
                let mut s = Client::new(w, cx);
                s.os_dark = false;
                s.loaded(Library::default(), w, cx);
                s
            });
            ui = Some(s.clone());
            cx.new(|cx| Root::new(s, w, cx))
        })
        .unwrap();
    let ui = ui.unwrap();
    app.update(|cx| bind_actions(cx, window.into(), ui.clone()));
    app.simulate_window_scale_factor_change(window.into(), 1.);
    let snap = |app: &mut HeadlessAppContext, name: &str| {
        let compact = name.starts_with("minimum");
        let window = if compact {
            app.open_window(size(px(800.), px(580.)), |w, cx| {
                cx.new(|cx| Root::new(ui.clone(), w, cx))
            })
            .unwrap()
        } else {
            window
        };
        if compact {
            app.simulate_window_scale_factor_change(window.into(), 1.);
        }
        for _ in 0..4 {
            app.run_until_parked();
            app.advance_clock(Duration::from_millis(100));
            app.update_window(window.into(), |_, w, cx| w.render_frame(cx))
                .unwrap();
        }
        let img = app.capture_screenshot(window.into()).unwrap();
        if let Ok(dir) = std::env::var("YG_SCREEN_DIR") {
            img.save(std::path::Path::new(&dir).join(format!("{name}.png")))
                .unwrap()
        }
        if compact {
            assert_eq!(img.dimensions(), (800, 580));
            app.update_window(window.into(), |_, w, _| w.remove_window())
                .unwrap();
        }
        println!("rendered {name}");
    };
    snap(&mut app, "first");
    snap(&mut app, "minimum");
    app.run_until_parked();
    let click = |a: &mut HeadlessAppContext, id: ElementId| {
        a.update_window(window.into(), |_, w, cx| w.click(id, cx))
            .unwrap()
    };
    let press = |a: &mut HeadlessAppContext, key: &str| {
        a.update_window(window.into(), |_, w, cx| w.press(key, cx))
            .unwrap()
    };
    press(&mut app, "cmd-n");
    app.run_until_parked();
    app.update(|cx| {
        assert!(
            ui.read(cx).dialog == Some(Editor::Add),
            "cmd-n must open the editor"
        )
    });
    press(&mut app, "cmd-s");
    app.run_until_parked();
    app.update(|cx| {
        assert!(
            matches!(ui.read(cx).message, Some((_, true))),
            "cmd-s must reject an invalid address"
        )
    });
    press(&mut app, "cmd-,");
    app.run_until_parked();
    app.update(|cx| assert!(ui.read(cx).tab == Page::Settings, "settings shortcut"));
    click(&mut app, ("tab", 0usize).into());
    app.run_until_parked();
    click(&mut app, "ports".into());
    app.run_until_parked();
    app.update(|cx| {
        assert!(
            ui.read(cx).mode == Mode::Local && ui.read(cx).lib.settings.mode == Mode::Global,
            "opening port settings must show the editable port without committing a mode change"
        )
    });
    click(&mut app, ("tab", 0usize).into());
    app.run_until_parked();
    click(&mut app, "new-home".into());
    snap(&mut app, "add");
    click(&mut app, "to-import".into());
    app.update(|cx| assert!(ui.read(cx).dialog == Some(Editor::Import)));
    snap(&mut app, "import");
    click(&mut app, "to-add".into());
    app.update_window(window.into(), |_, w, cx| {
        ui.update(cx, |s, cx| {
            for (f, v) in [
                (F::Name, "东京 · 工作专线"),
                (F::Host, "192.0.2.19"),
                (F::Port, "1080"),
                (F::User, "test"),
                (F::Password, "demo"),
            ] {
                s.fields[f as usize].update(cx, |input, cx| input.set_value(v, w, cx))
            }
        })
    })
    .unwrap();
    snap(&mut app, "filled");
    click(&mut app, "save-node".into());
    snap(&mut app, "saved");
    app.update(|cx| assert_eq!(ui.read(cx).lib.nodes.len(), 1));
    app.update(|cx| {
        ui.update(cx, |s, cx| {
            for (name, host) in [
                ("新加坡 · 中区", "https://sg.example.test:443"),
                ("法兰克福", "de.example.test:1080"),
                ("香港 · 九龙", "http://hk.example.test:8080"),
                ("洛杉矶", "us.example.test:1080"),
            ] {
                let p = profile::parse(host, name).unwrap().remove(0);
                s.lib.nodes.push(p)
            }
            s.lib.nodes[0].favorite = true;
            s.tests
                .insert(s.lib.nodes[0].id, ("192.0.2.19".parse().unwrap(), 48));
            s.message = None;
            s.proxy_active = Some(false);
            s.helper_ok = Some(true);
            cx.notify()
        })
    });
    snap(&mut app, "nodes");
    app.update(|cx| {
        ui.update(cx, |s, cx| {
            let raw = (0..48)
                .map(|v| format!("node-{v}.example.test:1080"))
                .collect::<Vec<_>>()
                .join("\n");
            s.lib.nodes.extend(profile::parse(&raw, "").unwrap());
            cx.notify();
        })
    });
    snap(&mut app, "many");
    app.update_window(window.into(), |_, w, cx| {
        assert!(w.try_find(("node", 24usize)).is_none());
        w.click("next-page", cx)
    })
    .unwrap();
    app.run_until_parked();
    app.update_window(window.into(), |_, w, cx| {
        assert!(w.try_find(("node", 24usize)).is_some());
        w.click("prev-page", cx)
    })
    .unwrap();
    app.update(|cx| {
        ui.update(cx, |s, cx| {
            s.lib.nodes.truncate(5);
            cx.notify()
        })
    });
    app.run_until_parked();
    click(&mut app, ("remove", 0usize).into());
    snap(&mut app, "confirm-delete");
    click(&mut app, "cancel".into());
    app.run_until_parked();
    app.update(|cx| assert_eq!(ui.read(cx).lib.nodes.len(), 5));
    click(&mut app, "favorites".into());
    app.run_until_parked();
    app.update_window(window.into(), |_, w, _| {
        assert!(w.try_find(("node", 1usize)).is_none())
    })
    .unwrap();
    click(&mut app, "favorites".into());
    app.run_until_parked();
    click(&mut app, ("node", 1usize).into());
    snap(&mut app, "selected");
    app.update(|cx| assert_eq!(ui.read(cx).lib.active().unwrap().host(), "sg.example.test"));
    for (i, name) in [
        (1, "subscriptions"),
        (3, "routing"),
        (5, "version"),
        (6, "settings"),
    ] {
        click(&mut app, ("tab", i as usize).into());
        snap(&mut app, name);
    }
    click(&mut app, ("theme", 2usize).into());
    app.run_until_parked();
    app.update(|cx| assert!(ui.read(cx).ink.night));
    click(&mut app, ("accent", 3usize).into());
    app.run_until_parked();
    app.update(|cx| assert_eq!(ui.read(cx).lib.settings.accent, 3));
    click(&mut app, ("accent", 0usize).into());
    app.run_until_parked();
    click(&mut app, ("theme", 0usize).into());
    app.run_until_parked();
    click(&mut app, "account".into());
    snap(&mut app, "account");
    click(&mut app, ("tab", 0usize).into());
    app.update(|cx| {
        ui.update(cx, |s, cx| {
            let n = s.link.begin().unwrap();
            s.link.accept(n, crate::state::Event::Connected);
            s.device = "utun9".into();
            let ip = "203.0.113.18".parse().unwrap();
            s.exit = Some(engine::Egress::check([Some(ip), Some(ip)], Some(ip)).unwrap());
            let id = s.lib.selected.unwrap();
            s.lib.get_mut(id).unwrap().expected = Some(ip);
            let mut totals = engine::Totals::default();
            for i in 0..60 {
                totals.download +=
                    ((i as f32 * 0.35).sin() * 3600000. + 4200000.) as u64 + (i * 217719) % 1888000;
                totals.upload += ((i as f32 * 0.45).cos() * 800000. + 1230000.) as u64;
                s.meter.record(Duration::from_secs(1500 + i), totals)
            }
            s.latencies.extend([
                54, 49, 41, 52, 57, 45, 47, 48, 43, 50, 44, 41, 39, 52, 45, 43, 40, 54, 47, 52, 46,
                49, 50, 42,
            ]);
            s.message = None;
            cx.notify()
        })
    });
    snap(&mut app, "connected");
    snap(&mut app, "minimum-connected");
    app.run_until_parked();
    let panel = app
        .open_window(size(px(276.), px(274.)), |w, cx| {
            cx.new(|cx| tray::Panel::new(ui.clone(), window.into(), w, cx))
        })
        .unwrap();
    app.simulate_window_scale_factor_change(panel.into(), 1.);
    app.run_until_parked();
    app.update_window(panel.into(), |_, w, cx| w.render_frame(cx))
        .unwrap();
    let png = app.capture_screenshot(panel.into()).unwrap();
    if let Ok(dir) = std::env::var("YG_SCREEN_DIR") {
        png.save(std::path::Path::new(&dir).join("panel.png"))
            .unwrap();
    }
    app.update_window(panel.into(), |_, w, _| w.remove_window())
        .unwrap();
    app.update(|cx| {
        ui.update(cx, |s, cx| {
            s.os_dark = true;
            s.set_theme(cx)
        })
    });
    snap(&mut app, "dark");
    click(&mut app, ("tab", 4usize).into());
    snap(&mut app, "check");
    app.update(|cx| {
        ui.update(cx, |s, cx| {
            s.update_link(
                1,
                Update::Blocked("实际公网 IP 与固定出口不一致".into()),
                cx,
            )
        })
    });
    snap(&mut app, "blocked");
    app.update(|cx| {
        let s = ui.read(cx);
        assert!(s.exit.is_none() && s.link.phase == Phase::Blocked);
    });
    // Events from an interrupted check must not repaint a blocked connection.
    let stale = engine::Egress::check([Some("203.0.113.5".parse().unwrap()), None], None).unwrap();
    app.update(|cx| {
        ui.update(cx, |s, cx| {
            for event in [
                Update::Verifying,
                Update::Verified(stale),
                Update::Stage("stale"),
                Update::Online(stale, "old".into()),
            ] {
                s.update_link(1, event, cx);
                assert!(
                    s.exit.is_none()
                        && !s.checking
                        && s.link.phase == Phase::Blocked
                        && s.stage == "已阻断",
                    "blocked session accepted a stale result"
                );
            }
            s.update_link(1, Update::Stopped(None), cx);
        })
    });
    app.run_until_parked();
    // Exercise every origin page and every confirmation kind; none of these
    // transitions may change a node, write to Keychain, or start a connection.
    for i in 0usize..7 {
        click(&mut app, ("tab", i).into());
        app.run_until_parked();
        press(&mut app, "cmd-n");
        app.run_until_parked();
        app.update(|cx| assert!(ui.read(cx).dialog == Some(Editor::Add)));
        press(&mut app, "cmd-s");
        app.run_until_parked();
        app.update(|cx| assert!(matches!(ui.read(cx).message, Some((_, true)))));
        press(&mut app, "escape");
        app.run_until_parked();
        app.update(|cx| assert!(ui.read(cx).dialog.is_none()));
        let id = app.update(|cx| ui.read(cx).lib.nodes[i % 5].id);
        for dialog in [
            Editor::Remove(id),
            Editor::RemoveSource(id),
            Editor::Logout,
            Editor::Enable,
        ] {
            app.update_window(window.into(), |_, w, cx| {
                ui.update(cx, |s, cx| s.act(Act::Dialog(dialog), w, cx))
            })
            .unwrap();
            app.run_until_parked();
            click(&mut app, "cancel".into());
            app.run_until_parked();
            app.update(|cx| {
                let s = ui.read(cx);
                assert!(s.dialog.is_none() && s.lib.nodes.len() == 5 && s.link.phase == Phase::Idle)
            });
        }
        click(&mut app, ("tab", 0usize).into());
        app.run_until_parked();
        click(&mut app, "ports".into());
        app.run_until_parked();
        app.update(|cx| {
            assert!(
                ui.read(cx).tab == Page::Routing
                    && ui.read(cx).mode == Mode::Local
                    && ui.read(cx).lib.settings.mode == Mode::Global
            )
        });
    }
    println!("checked actions across 7 pages and 28 confirmation paths");
}
