use super::*;
use gpui_kit::component::Root;
use gpui_kit::test::TestWindowExt;
use std::sync::Arc;

pub(super) fn run() {
    let mut app = HeadlessAppContext::with_platform(
        platform::current_platform(true).text_system(),
        Arc::new(Resources),
        platform::current_headless_renderer,
    );
    app.update(|cx| {
        init(cx);
        apply_theme(cx, false)
    });
    let (tx, rx) = async_channel::bounded(8);
    let mut view = None;
    let handle = app
        .open_window(size(px(W), px(H)), |w, cx| {
            let ui = cx.new(|cx| Client::new(w, cx, tx));
            view = Some(ui.clone());
            cx.new(|cx| Root::new(ui, w, cx))
        })
        .unwrap();
    let ui = view.unwrap();
    app.simulate_window_scale_factor_change(handle.into(), 1.0);
    let snap = |app: &mut HeadlessAppContext, name: &str| {
        for _ in 0..3 {
            app.run_until_parked();
            app.advance_clock(Duration::from_millis(160));
            app.update_window(handle.into(), |_, w, cx| w.render_frame(cx))
                .unwrap();
        }
        let png = app.capture_screenshot(handle.into()).unwrap();
        assert_eq!(png.dimensions(), (W as u32, H as u32));
        if let Ok(dir) = std::env::var("YG_SCREEN_DIR") {
            png.save(std::path::Path::new(&dir).join(format!("{name}.png")))
                .unwrap();
        }
    };
    app.update(|cx|ui.update(cx,|s,cx|{s.state=json!({"traffic":{"running":false,"phase":"stopped"},"settings":{"systemProxyEnabled":false,"mode":"rule"},"sources":[]});cx.notify()}));
    snap(&mut app, "empty");
    let mut state = json!({"traffic":{"running":true,"health":"healthy","label":"已连接","exitVerified":true,"latencyMS":38,"startedAt":"a","mixedPort":7897,"rxRate":1204000,"txRate":360000,"rxBytes":9000000,"txBytes":770000,"exitIP":"192.0.2.1","systemProxy":true},"elapsed":3600,
    "selected":"node:one","sources":[{"id":"node:one","kind":"node","name":"日本 · 东京 01","regionCode":"JP","protocols":["WireGuard"]},{"id":"local:two","name":"本地测试","format":"yaml"}],
    "loggedIn":true,"username":"Winjay","avatar":"A08","version":"1.0.18","settings":{"systemProxyEnabled":true,"mode":"rule","mixedPort":7897},"autoReconnect":true,"trayLatency":true,"autoSyncOnLaunch":true});
    app.update(|cx| {
        ui.update(cx, |s, cx| {
            for (i,n) in ["新加坡 01","美国 · 洛杉矶 01","德国 · 法兰克福 01","英国 · 伦敦 01","法国 · 巴黎 01"].into_iter().enumerate(){state["sources"].as_array_mut().unwrap().push(json!({"name":n,"regionCode":(["sg","us","de","gb","fr"][i]),"latencyMs":([63,156,192,207,214][i]),"id":format!("test:{i}"),"format":"yaml","remote":true}))}
 for i in 0..60 {
                state["traffic"]["rxRate"] = json!((1_200_000. + 600_000.*(i as f64 * 0.37).sin()+90_000.*((i*7)%11)as f64) as u64);
                s.history.push(&state["traffic"], 3541 + i);
            }
            s.state = state;
            cx.notify();
        })
    });
    snap(&mut app, "home");
    app.update_window(handle.into(), |_, w, cx| {
        assert_eq!(w.find("systemProxyEnabled").checked(), Some(true));
        w.click("power", cx);
    })
    .unwrap();
    assert_eq!(rx.try_recv().unwrap().action, "disconnect");
    for (name, p) in [
        ("nodes", Page::Nodes),
        ("preferences", Page::Preferences),
        ("account", Page::Account),
        ("rules", Page::Rules),
        ("subscriptions", Page::Subscriptions),
        ("diagnostics", Page::Diagnostics),
        ("night", Page::Overview),
    ] {
        app.update(|cx| {
            if name == "night" {
                apply_theme(cx, true)
            }
            ui.update(cx, |s, cx| {
                s.busy = None;
                s.page = p;
                s.night = name == "night";
                cx.notify()
            })
        });
        snap(&mut app, name);
        if name == "nodes" {
            app.update_window(handle.into(), |_, w, cx| w.click(("node", 1usize), cx))
                .unwrap();
            assert_eq!(rx.try_recv().unwrap().action, "source/select");
        }
        if name == "preferences" {
            app.update_window(handle.into(), |_, w, cx| w.click("autoReconnect", cx))
                .unwrap();
            let req = rx.try_recv().unwrap();
            assert_eq!(req.body, json!({"autoReconnect":false}));
        }
    }
}

pub(super) fn pipe_test() {
    let (tx, rx) = bridge::start();
    let request = |action, body| {
        tx.send_blocking(bridge::Request {
            action,
            body,
            elevate: false,
        })
        .unwrap();
        rx.recv_blocking().unwrap()
    };
    let first = request("state", json!({})).result.unwrap();
    assert_eq!(first["selected"], "");
    let imported = request(
        "source/import",
        json!({"name":"本地验证","content":"proxies:\n  - {name: Offline, type: socks5, server: 127.0.0.1, port: 12999}\n"}),
    );
    let selected = imported.result.unwrap()["id"].clone();
    assert!(selected.as_str().is_some_and(|id| id.starts_with("local:")));
    assert_eq!(imported.state.unwrap()["selected"], selected);
    let updated = request("preferences", json!({"trayLatency":true}))
        .state
        .unwrap();
    assert!(on(&updated, "trayLatency"));
    assert!(
        request("source/export", json!({"id":selected}))
            .result
            .is_err()
    );
    let small = request("pulse", json!({})).result.unwrap();
    assert_eq!(small["selected"], selected);
    assert!(small.get("sources").is_none());
}
