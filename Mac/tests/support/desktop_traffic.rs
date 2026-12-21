use super::*;
use crate::{native, sources, storage::Vault};

#[gpui::test]
fn cloud_traffic_reconciles_with_mock_monthly_totals(cx: &mut gpui::TestAppContext) {
    native::reset();
    native::setting("billing", "{}");
    let (_, ui) = desktop(cx);
    let local = ui.update(cx, |s, c| {
        sources::login(&mut s.lib, "alice", "fixture").unwrap();
        assert_eq!(sources::sync(&mut s.lib).unwrap(), 0);
        assert_eq!(s.lib.active().unwrap().name, "jp-1");
        let g = s.link.begin().unwrap();
        let ip = engine::Egress::check([Some("203.0.113.5".parse().unwrap()); 2], None).unwrap();
        s.update_link(g, Update::Online(ip, "utun1".into()), c);
        for (second, download, upload) in [(1, 500, 120), (2, 1024, 256), (3, 1024, 256)] {
            s.update_link(
                g,
                Update::Sample(
                    Duration::from_secs(second),
                    engine::Totals { download, upload },
                ),
                c,
            );
        }
        s.update_link(g, Update::Stopped(None), c);
        (s.meter.totals.download, s.meter.totals.upload)
    });
    cx.run_until_parked();
    assert_eq!(local, (1024, 256));
    assert_eq!(
        native::billing::totals("alice", "jp-1"),
        local,
        "mock monthly (rx, tx) vs local"
    );
    assert_eq!(
        ui.read_with(cx, |s, _| s.lib.account.as_ref().unwrap().traffic),
        1280
    );
}

fn connect_fixture(s: &mut Client, c: &mut gpui::Context<Client>, index: usize) -> u64 {
    s.lib.select(s.lib.nodes[index].id).unwrap();
    let g = s.link.begin().unwrap();
    let ip = engine::Egress::check([Some("203.0.113.5".parse().unwrap()); 2], None).unwrap();
    s.update_link(g, Update::Online(ip, "utun1".into()), c);
    g
}
fn sample(second: u64, download: u64, upload: u64) -> Update {
    Update::Sample(
        Duration::from_secs(second),
        engine::Totals { download, upload },
    )
}

#[gpui::test]
fn cloud_traffic_reset_recovery_and_late_samples_keep_their_node(cx: &mut gpui::TestAppContext) {
    native::reset();
    native::setting("billing", "{}");
    let (_, ui) = desktop(cx);
    let first = ui.update(cx, |s, c| {
        sources::login(&mut s.lib, "alice", "fixture").unwrap();
        sources::sync(&mut s.lib).unwrap();
        let g = connect_fixture(s, c, 0);
        for event in [
            sample(1, 800, 100),
            Update::Stalled,
            sample(3, 20, 140),
            sample(4, 30, 2),
            Update::Recovering,
        ] {
            s.update_link(g, event, c);
        }
        let ip = engine::Egress::check([Some("203.0.113.6".parse().unwrap()); 2], None).unwrap();
        s.update_link(g, Update::Online(ip, "utun2".into()), c);
        s.update_link(g, sample(1, 1000, 200), c);
        s.link.cancel();
        s.update_link(g, sample(2, 1020, 220), c);
        s.update_link(g, Update::Stopped(None), c);
        g
    });
    cx.run_until_parked();
    assert_eq!(native::billing::totals("alice", "jp-1"), (1850, 362));
    for index in [1, 2, 3] {
        ui.update(cx, |s, c| {
            if index == 3 {
                s.lib
                    .import(crate::profile::parse("manual.test:1080", "").unwrap())
                    .unwrap();
            }
            let g = connect_fixture(s, c, index);
            s.update_link(first, sample(5, 9000, 9000), c);
            s.update_link(g, sample(1, 40, 50), c);
            s.update_link(g, Update::Stopped(None), c);
        });
        cx.run_until_parked();
    }
    assert_eq!(native::billing::totals("alice", "jp-2"), (40, 50));
    assert_eq!(
        ui.read_with(cx, |s, _| s.lib.account.as_ref().unwrap().traffic),
        2302
    );
}

#[gpui::test]
fn cloud_traffic_timer_and_quit_drain_only_new_bytes(cx: &mut gpui::TestAppContext) {
    native::reset();
    native::setting("billing", "{}");
    let (window, ui) = desktop(cx);
    let g = ui.update(cx, |s, c| {
        sources::login(&mut s.lib, "alice", "fixture").unwrap();
        sources::sync(&mut s.lib).unwrap();
        let g = connect_fixture(s, c, 0);
        s.update_link(g, sample(1, 70000, 300), c);
        g
    });
    cx.run_until_parked();
    cx.executor().advance_clock(Duration::from_secs(60));
    cx.run_until_parked();
    assert_eq!(native::billing::totals("alice", "jp-1"), (70000, 300));
    with_client(cx, window, &ui, |s, w, c| {
        s.update_link(g, sample(61, 72000, 300), c);
        s.flush_traffic(c);
        s.update_link(g, sample(62, 74000, 400), c);
        s.act(Act::Quit, w, c);
        s.act(Act::Quit, w, c);
        assert!(s.reporting.is_some());
    });
    cx.run_until_parked();
    assert_eq!(native::billing::totals("alice", "jp-1"), (74000, 400));
    assert!(ui.read_with(cx, |s, _| s.reporting.is_none() && s.quitting));
}

#[gpui::test]
fn cloud_traffic_offline_restarts_and_switches_accounts_without_reassignment(
    cx: &mut gpui::TestAppContext,
) {
    use std::sync::{Arc, Mutex};
    native::reset();
    native::setting("billing", "{}");
    let (window, ui) = desktop(cx);
    let (vault, _) = Vault::open().unwrap();
    ui.update(cx, |s, c| {
        s.vault = Some(Arc::new(Mutex::new(vault)));
        sources::login(&mut s.lib, "alice", "fixture").unwrap();
        sources::sync(&mut s.lib).unwrap();
        native::setting("network", "url-1009");
        let g = connect_fixture(s, c, 0);
        s.update_link(g, sample(1, 100, 30), c);
        s.update_link(g, Update::Stopped(None), c);
    });
    cx.run_until_parked();
    assert_eq!(native::billing::totals("alice", "jp-1"), (0, 0));
    with_client(cx, window, &ui, |s, w, c| {
        s.dialog = Some(Editor::Logout);
        s.act(Act::Confirm, w, c);
    });
    cx.run_until_parked();
    ui.update(cx, |s, _| s.vault = None);
    let (vault, mut lib) = Vault::open().unwrap();
    assert!(lib.account.is_none());
    assert_eq!(lib.pending_traffic.len(), 1);
    native::setting("network", "");
    sources::login(&mut lib, "bob", "fixture").unwrap();
    sources::sync(&mut lib).unwrap();
    ui.update(cx, |s, c| {
        s.vault = Some(Arc::new(Mutex::new(vault)));
        s.lib = lib;
        let g = connect_fixture(s, c, 0);
        s.update_link(g, sample(1, 4, 1), c);
        s.update_link(g, Update::Stopped(None), c);
    });
    cx.run_until_parked();
    assert_eq!(native::billing::totals("bob", "jp-1"), (4, 1));
    assert_eq!(native::billing::totals("alice", "jp-1"), (0, 0));
    ui.update(cx, |s, c| {
        assert_eq!(s.lib.account.as_ref().unwrap().traffic, 5);
        sources::login(&mut s.lib, "alice", "fixture").unwrap();
        sources::sync(&mut s.lib).unwrap();
        s.flush_traffic(c);
    });
    cx.run_until_parked();
    ui.update(cx, |s, _| s.vault = None);
    let (_, lib) = Vault::open().unwrap();
    assert_eq!(lib.account.unwrap().traffic, 130);
    assert_eq!(lib.sources[0].monthly_traffic, Some(135));
    assert!(lib.pending_traffic.is_empty());
    assert_eq!(native::billing::totals("alice", "jp-1"), (100, 30));
}

#[gpui::test]
fn cloud_traffic_in_flight_refresh_and_selection_serialize(cx: &mut gpui::TestAppContext) {
    native::reset();
    native::setting("billing", "{}");
    let (window, ui) = desktop(cx);
    with_client(cx, window, &ui, |s, w, c| {
        sources::login(&mut s.lib, "alice", "fixture").unwrap();
        sources::sync(&mut s.lib).unwrap();
        let g = connect_fixture(s, c, 0);
        native::setting("network", "expired");
        s.update_link(g, sample(1, 12, 8), c);
        s.update_link(g, Update::Stopped(None), c);
        s.act(Act::Select(s.lib.nodes[1].id), w, c);
    });
    cx.run_until_parked();
    ui.update(cx, |s, c| {
        assert_eq!(s.lib.active().unwrap().name, "jp-2");
        let g = connect_fixture(s, c, 1);
        s.update_link(g, sample(1, 16, 2), c);
        s.update_link(g, Update::Stopped(None), c);
    });
    cx.run_until_parked();
    assert_eq!(native::billing::totals("alice", "jp-1"), (12, 8));
    assert_eq!(native::billing::totals("alice", "jp-2"), (16, 2));
    assert_eq!(
        std::fs::read_to_string(native::root().join("attempts"))
            .unwrap()
            .matches("/auth/refresh")
            .count(),
        1
    );
}

#[gpui::test]
fn cloud_traffic_platform_shutdown_saves_unsent_bytes_for_next_launch(
    cx: &mut gpui::TestAppContext,
) {
    native::reset();
    native::setting("billing", "{}");
    cx.update(gpui_kit::init);
    let mut view = None;
    cx.add_window(|w, c| {
        let main = c.new(|c| Client::launch(w, c));
        view = Some(main.clone());
        Root::new(main, w, c)
    });
    let ui = view.unwrap();
    cx.run_until_parked();
    ui.update(cx, |s, c| {
        sources::login(&mut s.lib, "alice", "fixture").unwrap();
        sources::sync(&mut s.lib).unwrap();
        s.vault
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .save(&s.lib)
            .unwrap();
        let g = connect_fixture(s, c, 0);
        s.update_link(g, sample(1, 212, 53), c);
    });
    cx.quit();
    ui.update(cx, |s, _| s.vault = None);
    drop(ui);
    let (mut vault, mut lib) = Vault::open().unwrap();
    assert_eq!(lib.pending_traffic.len(), 1);
    sources::traffic::flush(&mut lib, |l| vault.save(l)).unwrap();
    assert_eq!(native::billing::totals("alice", "jp-1"), (212, 53));
}

#[gpui::test]
fn cloud_traffic_retries_when_disconnected_after_network_returns(cx: &mut gpui::TestAppContext) {
    native::reset();
    native::setting("billing", "{}");
    let (_, ui) = desktop(cx);
    ui.update(cx, |s, c| {
        sources::login(&mut s.lib, "alice", "fixture").unwrap();
        sources::sync(&mut s.lib).unwrap();
        native::setting("network", "url-1009");
        let g = connect_fixture(s, c, 0);
        s.update_link(g, sample(2, 140, 22), c);
        s.link.cancel();
        s.update_link(
            g,
            Update::Sample(
                Duration::from_millis(2005),
                engine::Totals {
                    download: 155,
                    upload: 24,
                },
            ),
            c,
        );
        s.update_link(g, Update::Stopped(None), c);
        assert_eq!(
            (s.meter.accumulated.download, s.meter.accumulated.upload),
            (155, 24)
        );
    });
    cx.run_until_parked();
    assert_eq!(native::billing::totals("alice", "jp-1"), (0, 0));
    assert!(ui.read_with(
        cx,
        |s, _| matches!(&s.message, Some((message,true)) if message.contains("稍后自动重试"))
    ));
    native::setting("network", "");
    for _ in 0..2 {
        cx.executor().advance_clock(Duration::from_secs(60));
        cx.run_until_parked();
        assert_eq!(native::billing::totals("alice", "jp-1"), (155, 24));
        assert!(ui.read_with(cx, |s, _| s.message.is_none()));
        assert_eq!(
            ui.read_with(cx, |s, _| s.lib.account.as_ref().unwrap().traffic),
            179
        );
    }
}

#[gpui::test]
fn cloud_traffic_real_loopback_core_quit_reconciles_both_directions(cx: &mut gpui::TestAppContext) {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        thread,
        time::Instant,
    };
    fn header(stream: &mut TcpStream) -> String {
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut data = vec![];
        while !data.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            stream.read_exact(&mut b).unwrap();
            data.push(b[0]);
            assert!(data.len() < 4096);
        }
        String::from_utf8(data).unwrap()
    }
    cx.executor().allow_parking();
    native::reset();
    native::setting("billing", "{}");
    let (window, ui) = desktop(cx);
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = destination.local_addr().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    with_client(cx, window, &ui, |s, w, c| {
        sources::login(&mut s.lib, "alice", "fixture").unwrap();
        let addr = upstream.local_addr().unwrap();
        sources::apply_sync(
            &mut s.lib,
            &serde_json::json!({"nodes":[{"id":"jp-1","name":"local",
            "proxies":[{"name":"local","type":"http","server":"127.0.0.1","port":addr.port()}]}],
            "subscriptions":[]}),
        )
        .unwrap();
        s.lib.settings.mode = Mode::Local;
        s.lib.settings.port = port;
        s.act(Act::Power, w, c);
    });
    until(cx, |cx| ui.read_with(cx, |s, _| s.link.online()));
    let peer = thread::spawn(move || {
        upstream.set_nonblocking(true).unwrap();
        let start = Instant::now();
        let mut channel = loop {
            if let Ok((s, _)) = upstream.accept() {
                break s;
            }
            assert!(start.elapsed() < Duration::from_secs(4));
            thread::sleep(Duration::from_millis(5));
        };
        channel.set_nonblocking(false).unwrap();
        assert!(header(&mut channel).starts_with(&format!("CONNECT {target} ")));
        channel
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        let mut body = [0; 4096];
        channel.read_exact(&mut body).unwrap();
        assert!(body == [1; 4096]);
        channel.write_all(&[2; 8192]).unwrap();
    });
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        client,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )
    .unwrap();
    assert!(header(&mut client).contains("200"));
    client.write_all(&[1; 4096]).unwrap();
    let mut body = [0; 8192];
    client.read_exact(&mut body).unwrap();
    assert!(body == [2; 8192]);
    peer.join().unwrap();
    drop(client);
    with_client(cx, window, &ui, |s, w, c| s.act(Act::Quit, w, c));
    until(cx, |cx| {
        ui.read_with(cx, |s, _| s.connection.is_none() && s.reporting.is_none())
    });
    let local = ui.read_with(cx, |s, _| s.meter.accumulated);
    assert_eq!((local.download, local.upload), (8192, 4096));
    assert_eq!(
        native::billing::totals("alice", "jp-1"),
        (local.download, local.upload)
    );
    assert_eq!(
        ui.read_with(cx, |s, _| s.lib.account.as_ref().unwrap().traffic),
        12288
    );
}
