//! Generated regression cases. Inputs are local fixtures and contain no real accounts.
use proptest::{collection::vec, prelude::*, test_runner::RngSeed};
use serde_json::json;
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use yg_vpn::{
    config::{Mode, Settings, compile},
    engine::{Egress, Totals, check_routes},
    library::Library,
    profile::{MAX_NODES, Proxy, parse},
    sources::{Source, apply_sync},
    state::{Event, Link, Meter, Phase},
};

fn node(index: u16) -> Proxy {
    parse(&format!("n{index}.example.test:1080"), "")
        .unwrap()
        .pop()
        .unwrap()
}
fn pin(i: u8) -> IpAddr {
    Ipv4Addr::new(8, 8, 4, i).into()
}
fn source() -> Source {
    Source::new("generated", "https://nodes.example.test/list").unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        rng_seed: RngSeed::Fixed(0x7967_2026),
        failure_persistence: None,
        ..Default::default()
    })]

    #[test]
    fn batch_is_ordered_idempotent_and_auth_sensitive(
        xs in vec((0u16..16,0u8..4,0u8..4,any::<bool>()),1..96),
    ) {
        let mut nodes = vec![];
        let mut seen = HashSet::new();
        let mut ids = vec![];
        for &(i, u, p, pinned) in &xs {
            let mut n = node(i);
            n.data["username"] = json!(u.to_string());
            n.data["password"] = json!(p.to_string());
            if pinned {
                n.expected = Some(pin(1))
            }
            if seen.insert((i, u, p, pinned)) {
                ids.push(n.id)
            }
            nodes.push(n)
        }
        let mut l = Library::default();
        prop_assert_eq!(l.import(nodes.clone()).unwrap(), ids.len());
        prop_assert_eq!(
            l.nodes.iter().map(|p| p.id).collect::<Vec<_>>(),
            ids.clone()
        );
        let snapshot = l.clone();
        l.nodes[0].favorite = true;
        prop_assert_eq!(l.import(nodes).unwrap(), 0);
        prop_assert_eq!(l.selected, Some(ids[0]));
        prop_assert!(l.nodes[0].favorite && !snapshot.nodes[0].favorite);
        let raw = serde_json::to_value(&l).unwrap();
        prop_assert!(raw["nodes"].is_array());
        let restored: Library = serde_json::from_value(raw).unwrap();
        prop_assert!(l.nodes.iter().eq(restored.nodes.iter()));
    }

    #[test]
    fn single_node_import_agrees_with_a_duplicate_batch_and_preserves_a_missing_selection(
        n in 1u16..100, index in 0u16..102, held in any::<bool>(),
        pinned in any::<bool>(), changed_user in any::<bool>(),
    ) {
        let mut single = Library::default();
        single.import((0..n).map(node).collect()).unwrap();
        if held {
            single.selected = None;
            single.needs_selection = true;
        }
        let mut batch = single.clone();
        let mut input = node(index);
        if pinned { input.expected=Some(pin(2)); }
        if changed_user { input.data["username"]=json!("variant"); }
        let expected = usize::from(index>=n || pinned || changed_user);
        prop_assert_eq!(single.import(vec![input.clone()]).unwrap(),expected);
        prop_assert_eq!(batch.import(vec![input.clone(),input]).unwrap(),expected);
        prop_assert_eq!(single.selected,batch.selected);
        prop_assert_eq!(single.needs_selection, held && expected==0);
        prop_assert!(single.nodes.iter().eq(batch.nodes.iter()));
    }

    #[test]
    fn refresh_preserves_unique_identity_across_rotation(
        n in 2u16..45,
        selected in 0u16..45,
        shift in 0usize..50,
    ) {
        let src = source();
        let mut l = Library::default();
        l.replace(src.clone(), (0..n).map(node).collect()).unwrap();
        let selected = (selected % n) as usize;
        let id = l.nodes[selected].id;
        l.selected = Some(id);
        l.nodes[selected].favorite = true;
        l.nodes[selected].expected = Some(pin(2));
        let mut new = (0..n)
            .map(|i| {
                let mut p = node(i);
                p.data["server"] = json!(format!("changed{i}.test"));
                p
            })
            .collect::<Vec<_>>();
        new.rotate_left(shift % n as usize);
        l.replace(src.clone(), new).unwrap();
        let active = l.active().unwrap();
        prop_assert_eq!(active.id, id);
        prop_assert!(active.favorite);
        prop_assert_eq!(active.expected, Some(pin(2)));
        prop_assert_eq!(active.host(), format!("changed{selected}.test"));
        l.replace(src, vec![node(n + 1)]).unwrap();
        prop_assert!(l.selected.is_none());
    }

    #[test]
    fn indistinguishable_duplicates_cannot_inherit_a_pin(
        i in 10u16..500,
        reverse in any::<bool>(),
    ) {
        let src = source();
        let mut l = Library::default();
        let mut n = node(i);
        n.expected = Some(pin(1));
        n.favorite = true;
        l.replace(src.clone(), vec![n]).unwrap();
        let mut a = node(i);
        let mut b = node(i);
        a.data["username"] = json!("one");
        b.data["username"] = json!("two");
        let mut replacements = vec![a, b];
        if reverse {
            replacements.reverse()
        }
        l.replace(src, replacements).unwrap();
        prop_assert!(
            l.selected.is_none()
                && l.nodes.iter().all(|p| p.expected.is_none() && !p.favorite)
        );
    }

    #[test]
    fn same_source_twice_in_one_snapshot_is_rejected_atomically(id in 0..4096u32) {
        let mut l = Library::default();
        l.import(vec![node(0)]).unwrap();
        let old = serde_json::to_vec(&l).unwrap();
        let item = json!({"id":id,"name":"s","rawYaml":"example.test:1080"});
        let sync = json!({"nodes":[],"subscriptions":[item.clone(),item]});
        prop_assert!(apply_sync(&mut l, &sync).is_err());
        prop_assert_eq!(serde_json::to_vec(&l).unwrap(), old);
    }

    #[test]
    fn invalid_subscriptions_keep_last_known_configuration(i in 0u16..1000) {
        let mut l = Library::default();
        let first = json!({"nodes":[],"subscriptions":[{"id":i,"name":"sub","rawYaml":"a.test:1080"}]});
        apply_sync(&mut l, &first).unwrap();
        let old = l.selected;
        let invalid = json!({"nodes":[],"subscriptions":[{"id":i,"name":"sub","rawYaml":"proxies: []"}]});
        let _ = apply_sync(&mut l, &invalid);
        prop_assert!(l.active().is_some() && l.selected == old);
        apply_sync(&mut l, &json!({"nodes":[],"subscriptions":[]})).unwrap();
        prop_assert!(l.nodes.is_empty() && l.selected.is_none());
    }

    #[test]
    fn active_generation_is_the_only_writer(ops in vec((0u8..9,any::<bool>()),1..180)) {
        let mut link = Link::default();
        let mut generation = 0u64;
        let mut phase = Phase::Idle;
        for (op, late) in ops {
            let g = if late {
                generation.wrapping_sub(1)
            } else {
                generation
            };
            match op {
                0 => {
                    let start = link.begin();
                    if phase == Phase::Idle {
                        generation += 1;
                        phase = Phase::Starting;
                        prop_assert_eq!(start, Some(generation))
                    } else {
                        prop_assert!(start.is_none())
                    }
                }
                1 => {
                    link.cancel();
                    if phase != Phase::Idle {
                        phase = Phase::Stopping
                    }
                }
                _ => {
                    let event = match op {
                        2 => Event::Connected,
                        3 => Event::Blocked,
                        4 => Event::Recovering,
                        5 => Event::Telemetry,
                        6 => Event::Progress,
                        _ => Event::Stopped,
                    };
                    let next = match (phase, op) {
                        (Phase::Idle, _) => None,
                        (_, _) if late => None,
                        (Phase::Starting, 2) => Some(Phase::Online),
                        (Phase::Starting | Phase::Online, 3) => Some(Phase::Blocked),
                        (Phase::Online, 4) => Some(Phase::Starting),
                        (Phase::Online, 5) | (Phase::Starting, 6) => Some(phase),
                        (_, 7..) => Some(Phase::Idle),
                        _ => None,
                    };
                    prop_assert_eq!(link.accept(g, event), next.is_some());
                    if let Some(p) = next {
                        phase = p
                    }
                }
            }
            prop_assert!(phase == link.phase);
            prop_assert_eq!(link.online(), phase == Phase::Online);
            prop_assert_eq!(link.current(g), g == generation && phase != Phase::Idle);
        }
    }

    #[test]
    fn metering_uses_elapsed_time_and_saturates_on_resets(
        rows in vec((0u64..7000,0u64..5000000,0u64..5000000),1..170),
    ) {
        let mut m = Meter::default();
        let (mut at, mut last, mut up, mut down, mut count) = (0, 0, 0u64, 0u64, 0usize);
        for (dt, upload, download) in rows {
            at += dt;
            m.record(Duration::from_millis(at), Totals { upload, download });
            let elapsed = at - last;
            if elapsed >= 50 {
                let rate = |new: u64, old: u64| {
                    (new.saturating_sub(old) * 1000 + elapsed / 2) / elapsed
                };
                prop_assert_eq!(m.rate.download, rate(download, down));
                prop_assert_eq!(m.rate.upload, rate(upload, up));
                (last, up, down) = (at, upload, download);
                count += 1
            }
            prop_assert_eq!(m.elapsed.as_millis(), last as u128);
            prop_assert_eq!(m.history.len(), count.min(60));
            prop_assert_eq!(m.totals.download, down);
        }
    }

    #[test]
    fn dual_witness_and_age_gate(
        first in 0u8..4,
        second in 0u8..4,
        expected in 0u8..4,
        global in any::<bool>(),
        age_ms in 0u64..120000,
    ) {
        let get = |n| (n != 0).then(|| pin(n));
        let (a, b, target) = (get(first), get(second), get(expected));
        let ok = (first != 0 || second != 0)
            && (first == 0 || second == 0 || first == second)
            && (expected == 0 || expected == first.max(second));
        let res = Egress::check([a, b], target);
        prop_assert_eq!(res.is_ok(), ok);
        if let Ok(v) = res {
            prop_assert_eq!(
                v.consistent(target, global, Duration::from_millis(age_ms)),
                global && first == second && expected == first && age_ms <= 90000
            );
            prop_assert_eq!(v.confirm_path(pin(2)).is_ok(), first.max(second) == 2);
        }
    }
    #[test]
    fn only_the_requested_listener_can_become_ready(
        local in any::<bool>(), port in 1024u16..=65535, active in any::<bool>(),
        tun in any::<bool>(), lan in any::<bool>(), mode in 0..3u8,
        extra in 0..=4usize, unexpected in 1u16..=65535,
    ) {
        let mut conf=json!({
            "mode":(["rule","direct","global"][mode as usize]),
            "allow-lan":lan, "tun":{"enable":tun}, "mixed-port":if active {port}else{0},
            "port":0, "socks-port":0, "redir-port":0, "tproxy-port":0
        });
        if let Some(k) = ["port","socks-port","redir-port","tproxy-port"].get(extra) {
            conf[*k]=json!(unexpected);
        }
        let result = yg_vpn::engine::listeners_ready(&conf,local.then_some(port));
        let valid = mode == 0 && !lan && extra == 4 && !(tun && local) && (!active || local);
        prop_assert_eq!(result.is_ok(),valid);
        prop_assert_eq!(matches!(result,Ok(true)),valid && active==local && tun!=local);
    }

    #[test]
    fn routes_require_an_owned_interface_and_no_ipv6_bypass(
        i in 0..5000u16,
        wrong in any::<bool>(),
        v6 in 0..3u8,
    ) {
        let name = format!("utun{i}");
        let ipv6 = match v6 {
            0 => None,
            1 => Some(name.as_str()),
            _ => Some("en0"),
        };
        prop_assert_eq!(
            check_routes(if wrong { "en1" } else { &name }, ipv6, &name).is_ok(),
            !wrong && v6 != 2
        );
        let malformed = format!("utun+{i}");
        prop_assert!(check_routes(&malformed, None, &malformed).is_err());
    }
    #[test]
    fn route_rules_obey_mode_udp_and_pin(
        proto in 0u8..3,
        udp in any::<bool>(),
        pinned in any::<bool>(),
        mode in 0u8..3,
    ) {
        let mut p = node(0);
        p.data["type"] = json!(["socks5", "http", "trojan"][proto as usize]);
        p.data["udp"] = json!(udp);
        if pinned {
            p.expected = Some(pin(1))
        }
        let s = Settings {
            mode: [Mode::Global, Mode::Apps, Mode::Local][mode as usize],
            apps: vec!["Safari".into()],
            ..Default::default()
        };
        let cfg = compile(&p, &s).unwrap();
        let rules = cfg["rules"].as_array().unwrap();
        prop_assert_eq!(cfg["tun"]["enable"].as_bool(), Some(mode != 2));
        prop_assert_eq!(cfg.get("mixed-port").is_some(), mode == 2);
        prop_assert_eq!(
            rules
                .iter()
                .any(|r| r.as_str().unwrap().ends_with(",DIRECT")),
            mode == 1
        );
        prop_assert_eq!(
            rules.contains(&json!("NETWORK,UDP,REJECT")),
            !udp || proto == 1
        );
        prop_assert_eq!(
            rules.contains(&json!("IP-CIDR6,::/0,REJECT,no-resolve")),
            pinned
        );
        prop_assert_eq!(
            rules.contains(&json!("MATCH,YG-GUARD")),
            mode != 1 && pinned
        );
        prop_assert_eq!(rules.last(), Some(&json!("MATCH,REJECT")));
        prop_assert!(cfg.get("external-controller").is_none() && cfg["allow-lan"] == false);
    }
}

#[test]
fn full_catalog_can_replace_revoked_sources_without_exceeding_final_capacity() {
    let mut l = Library::default();
    let mut old = source();
    old.cloud = Some("sub/removed".into());
    l.replace(old, (0..MAX_NODES as u16).map(node).collect())
        .unwrap();
    let new =
        json!({"nodes":[],"subscriptions":[{"id":"added","name":"New","rawYaml":"a.test:3128"}]});
    assert!(apply_sync(&mut l, &new).is_ok());
    assert_eq!(l.nodes.len(), 1);
}

#[test]
fn exact_sampling_and_verification_boundaries() {
    let ip = Some(pin(4));
    let report = Egress::check([ip, ip], ip).unwrap();
    assert_eq!(report.ms, 0);
    assert!(report.consistent(ip, true, Duration::from_secs(90)));
    assert!(!report.consistent(ip, true, Duration::from_nanos(90_000_000_001)));
    let mut meter = Meter::default();
    for nanos in [0, 1, 49_999_999, 50_000_000] {
        meter.record(
            Duration::from_nanos(nanos),
            Totals {
                download: 1,
                upload: u64::MAX,
            },
        );
        assert_eq!(meter.history.len(), usize::from(nanos == 50_000_000))
    }
    assert_eq!(meter.rate.upload, u64::MAX);
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 192,
        rng_seed: RngSeed::Fixed(0x59475055),
        failure_persistence: None,
        ..Default::default()
    })]
    #[test]
    fn credentials_survive_provider_delimiters(
        user in "[a-z]{1,12}",
        prefix in "[a-z]{1,16}",
        part in "[a-z0-9]{1,12}",
        port in 1u16..=65535,
    ) {
        let pw = format!("{prefix}://{part}:suffix");
        let p = parse(&format!("proxy.example:{port}:{user}:{pw}"), "");
        prop_assert!(p.is_ok(), "valid provider address must parse");
        let p = &p.unwrap()[0];
        prop_assert_eq!(p.data["password"].as_str(), Some(pw.as_str()));
        prop_assert!(!p.name.contains("suffix") && !p.endpoint().contains("suffix"));
        let invalid = parse(&format!("proxy.example:0:{user}:{pw}"), "")
            .err()
            .unwrap();
        prop_assert!(!invalid.to_string().contains(&pw));
    }
    #[test]
    fn bracketed_ipv6_and_ports_do_not_alias(suffix in 1u16..=65535, p in 0u32..70000) {
        let addr = format!("2001:db8::{suffix:x}");
        let parsed = parse(&format!("[{addr}]:{p}"), "");
        prop_assert_eq!(parsed.is_ok(), (1..=65535).contains(&p));
        if let Ok(nodes) = parsed {
            prop_assert_eq!(nodes[0].endpoint(), format!("[{addr}]:{p}"))
        }
        prop_assert!(parse(&addr, "").is_err())
    }

    #[test]
    fn imports_cannot_replace_tls_or_controller_options(
        port in 1u16..=65535,
        key in prop::sample::select(vec!["interface-name","dialer-proxy","certificate","external-controller","skip-cert-verify","private-key-file","routing-mark"]),
    ) {
        let raw = format!(
            "proxies:\n  - {{name: hello, type: http, server: example.test, port: {port}, {key}: true}}"
        );
        prop_assert!(parse(&raw, "").is_err());
    }
    #[test]
    fn last_good_metrics_survive_only_non_network_changes(mode in 0u8..8, n in 1usize..40) {
        let mut l = Library::default();
        l.import((0..n as u16).map(node).collect()).unwrap();
        let mut probes: std::collections::HashMap<_, _> =
            l.nodes.iter().map(|p| (p.id, 1)).collect();
        let other = l.clone();
        let id = l.nodes[0].id;
        match mode {
            0 => l.settings.hide_addresses = true,
            1 => l.nodes[0].favorite = true,
            2 => l.nodes[0].name = "renamed".into(),
            3 => l.nodes[0].expected = Some(pin(1)),
            4 => l.nodes[0].data["port"] = json!(200),
            5 => l.nodes[0].source = Some(source().id),
            6 => l.nodes[0].data["password"] = json!("rotated"),
            _ => l.remove(id).unwrap(),
        }
        l.nodes.retain_tests(&other.nodes, &mut probes);
        prop_assert_eq!(l.same_active(&other), mode < 3);
        prop_assert_eq!(probes.contains_key(&id), mode < 3);
        prop_assert_eq!(probes.len(), n - usize::from(mode >= 3));
        prop_assert_eq!(other.nodes[0].port(), 1080);
    }
    #[test]
    fn invalid_app_names_cannot_add_an_extra_rule(
        s in "[a-z]{1,20}",
        bad in prop::sample::select(vec![",","/","|","*","(",")","\n","\t"]),
    ) {
        let app = format!("{s}{bad}test");
        let cfg = Settings {
            apps: vec![app],
            mode: Mode::Apps,
            ..Default::default()
        };
        prop_assert!(compile(&node(1), &cfg).is_err())
    }
}

proptest! {
    #[test]
    fn quick_switch_is_stable_selection_then_favorites(
        flags in vec(any::<bool>(),0..60),
        index in 0usize..65,
    ) {
        let mut lib = Library::default();
        for (i, flag) in flags.iter().enumerate() {
            let mut n = node(i as u16);
            n.favorite = *flag;
            lib.nodes.push(n)
        }
        lib.selected = lib.nodes.get(index).map(|n| n.id);
        let mut expected = lib.nodes.iter().collect::<Vec<_>>();
        expected.sort_by_key(|p| (Some(p.id) != lib.selected, !p.favorite));
        prop_assert!(
            lib.quick_nodes()
                .map(|p| p.id)
                .eq(expected.iter().take(4).map(|p| p.id))
        );
    }
}

#[test]
fn defaults_and_operating_modes_keep_their_public_contract() {
    let d = Settings::default();
    assert!(
        d.mode == Mode::Global
            && d.keep_in_tray
            && !d.reconnect
            && !d.hide_addresses
            && d.accent == 0
            && d.port == 7897
    );
    for (mode, short, full) in [
        (Mode::Apps, "指定应用", "应用分流"),
        (Mode::Global, "全局", "全局代理"),
        (Mode::Local, "本地代理", "本地代理"),
    ] {
        assert_eq!((mode.label(), mode.overview()), (short, full));
        for wg in [true, false] {
            for v6 in [true, false] {
                let mut p = node(1);
                if wg {
                    p.data["type"] = json!("wireguard");
                }
                if v6 {
                    p.data["ipv6"] = json!("fd00::5")
                }
                let s = Settings {
                    mode,
                    apps: vec!["Safari".into()],
                    ..Default::default()
                };
                let cfg = compile(&p, &s).unwrap();
                assert_eq!(
                    cfg["rules"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("IP-CIDR6,::/0,REJECT,no-resolve")),
                    wg && !v6
                );
                assert_eq!(
                    cfg["profile"],
                    json!({"store-selected":false,"store-fake-ip":false})
                );
                assert_eq!(cfg["geo-auto-update"], false);
                assert_eq!(cfg["ipv6"], true);
                if mode != Mode::Local {
                    for field in [
                        "auto-route",
                        "enable",
                        "auto-detect-interface",
                        "strict-route",
                    ] {
                        assert_eq!(cfg["tun"][field], true)
                    }
                    assert_eq!(cfg["dns"]["enable"], true);
                    assert_eq!(cfg["dns"]["respect-rules"], true);
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        rng_seed: RngSeed::Fixed(0xED1701),
        failure_persistence: None,
        ..Default::default()
    })]
    #[test]
    fn editing_an_imported_tls_proxy_keeps_tls(id in 1u16..4000, favorite in any::<bool>()) {
        let text = format!(
            "proxies:\n - {{name: a, type: socks5, server: n{id}.test, port: 1080, tls: true}}"
        );
        let mut p = parse(&text, "").unwrap().remove(0);
        p.favorite = favorite;
        let mut l = Library::default();
        l.import(vec![p.clone()]).unwrap();
        let d = yg_vpn::profile::Draft {
            name: "edited".into(),
            host: p.host().to_owned(),
            port: "1080".into(),
            ..Default::default()
        };
        l.edit(p.id, &d).unwrap();
        let after = l.active().unwrap();
        prop_assert_eq!(after.favorite, favorite);
        prop_assert_eq!(after.name.as_str(), "edited");
        prop_assert_eq!(after.id, p.id);
        prop_assert_eq!(after.data["tls"].as_bool(), Some(true))
    }

    #[test]
    fn invalid_edits_keep_prior_fields_and_source_identity(
        ix in 1u16..1024,
        is_remote in any::<bool>(),
    ) {
        let mut l = Library::default();
        let mut p = node(ix);
        if is_remote {
            p.source = Some(source().id)
        }
        l.import(vec![p.clone()]).unwrap();
        let before = serde_json::to_vec(&l).unwrap();
        let bad = yg_vpn::profile::Draft {
            name: "changed".into(),
            host: "abc.test".into(),
            port: "1080".into(),
            expected: "127.0.0.1".into(),
            ..Default::default()
        };
        prop_assert!(l.edit(p.id, &bad).is_err());
        prop_assert_eq!(serde_json::to_vec(&l).unwrap(), before)
    }
}

#[test]
fn every_supported_yaml_option_preserves_its_type() {
    let base = json!({"name":"named","type":"socks5","server":"example.test","port":"9876"});
    let cases = [
        (
            "udp tls tfo xudp global-padding authenticated-length remote-dns-resolve",
            json!(true),
        ),
        (
            "username password cipher uuid sni servername obfs obfs-password flow token network client-fingerprint ip ipv6 private-key public-key pre-shared-key packet-encoding congestion-controller udp-relay-mode up down encryption",
            json!("value"),
        ),
        ("alterId alter-id mtu persistent-keepalive", json!(10)),
        ("alpn allowed-ips reserved dns", json!(["a", 1])),
        (
            "ws-opts grpc-opts reality-opts",
            json!({"path":"/x","headers":{"Host":"example.test"}}),
        ),
    ];
    for (keys, good) in cases {
        for key in keys.split_ascii_whitespace() {
            let mut item = base.clone();
            item[key] = good.clone();
            let input = json!({"proxies":[item.clone()]}).to_string();
            let nodes = parse(&input, "").unwrap();
            assert_eq!(nodes[0].data[key], good);
            item[key] = serde_json::Value::Null;
            assert!(parse(&json!({"proxies":[item]}).to_string(), "").is_err())
        }
    }
}
#[test]
fn transport_headers_reject_controls_and_duplicate_hosts() {
    for option in [
        json!({"headers":{"Host":"x","host":"y"}}),
        json!({"headers":{"Host":"abc\nx"}}),
        json!({"public-key":"a\tb"}),
        json!({"headers":{"Other":"abc"}}),
        json!({"path":false}),
    ] {
        let packet = json!({"proxies":[{"type":"http","name":"one","server":"x.test","port":80,"ws-opts":option}]});
        assert!(parse(&packet.to_string(), "").is_err())
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 128,
        rng_seed: RngSeed::Fixed(0xC0FFEE),
        failure_persistence: None,
        ..Default::default()
    })]
    #[test]
    fn cached_search_is_equivalent_to_fresh_search(
        ops in vec((0u8..9, 0usize..6, any::<bool>()), 1..100),
    ) {
        let mut search = yg_vpn::library::NodeSearch::default();
        let mut l = Library::default();
        l.import((0..30).map(node).collect()).unwrap();
        let mut saved = l.clone();
        for (op, ix, star) in ops {
            let query = ["", " TEST ", "東京", "n1", "SOCKS5", "absent"][ix];
            match op {
                0 => l.nodes.reverse(),
                1 => {
                    if let Some(p) = l.nodes.get_mut(ix) {
                        p.name = "東京".into()
                    }
                }
                2 => {
                    if let Some(p) = l.nodes.get_mut(ix) {
                        p.favorite = !p.favorite
                    }
                }
                3 => {
                    l.nodes.pop();
                }
                4 => l.nodes.push(node(ix as u16)),
                5 => saved = l.clone(),
                6 => std::mem::swap(&mut l, &mut saved),
                7 => {
                    if let Some(p) = l.nodes.get_mut(ix) {
                        p.data["server"] = json!("changed.TEST")
                    }
                }
                _ => (),
            }
            let q = query.trim().to_lowercase();
            let expected = l
                .nodes
                .iter()
                .enumerate()
                .filter_map(|(i, n)| {
                    let matches = [n.name.as_str(), n.host(), n.kind()]
                        .iter()
                        .any(|s| s.to_lowercase().contains(&q));
                    (matches && (!star || n.favorite)).then_some(i)
                })
                .collect::<Vec<_>>();
            for _ in 0..2 {
                prop_assert_eq!(search.indices(&l.nodes, query, star), &expected);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        rng_seed: RngSeed::Fixed(0xF011),
        failure_persistence: None,
        ..Default::default()
    })]
    #[test]
    fn sync_capacity_is_based_on_the_final_set_and_preserves_snapshots(
        kept in 0usize..=24,
        obsolete in 1usize..=976,
        new_len in 975usize..=1000,
    ) {
        let mut lib = Library::default();
        lib.import((0..kept as u16).map(node).collect()).unwrap();
        let mut before = source();
        before.cloud = Some("sub/previous".to_owned());
        lib.replace(before, (100..100 + obsolete as u16).map(node).collect())
            .unwrap();
        let frozen = lib.clone();
        let ids: Vec<_> = lib.nodes.iter().map(|n| n.id).collect();
        let text = (0..new_len)
            .map(|i| format!("new{i}.test:8080"))
            .collect::<Vec<_>>()
            .join("\n");
        let message =
            json!({"nodes":[], "subscriptions":[{"id":"new","name":"next","rawYaml":text}]});
        let ok = apply_sync(&mut lib, &message).is_ok();
        prop_assert_eq!(ok, kept + new_len <= MAX_NODES);
        prop_assert!(frozen.nodes.iter().map(|n| n.id).eq(ids.iter().copied()));
        if ok {
            prop_assert_eq!(lib.nodes.len(), kept + new_len);
            prop_assert!(
                lib.nodes
                    .iter()
                    .take(kept)
                    .eq(frozen.nodes.iter().take(kept))
            );
            prop_assert!(lib.nodes.iter().skip(kept).all(|n| n.port() == 8080));
        } else {
            prop_assert_eq!(
                serde_json::to_vec(&lib).unwrap(),
                serde_json::to_vec(&frozen).unwrap()
            );
        }
    }
}

#[test]
fn edit_respects_subscription_ownership_and_transport_for_every_protocol_pair() {
    use yg_vpn::profile::{Draft, Protocol};
    for (original, tls) in [
        (Protocol::Socks5, false),
        (Protocol::Socks5, true),
        (Protocol::Http, false),
        (Protocol::Https, true),
    ] {
        for requested in Protocol::ALL {
            for remote in [false, true] {
                let mut lib = Library::default();
                let mut original_node = Draft {
                    host: "old.test".into(),
                    port: "1080".into(),
                    protocol: original,
                    ..Draft::default()
                }
                .build()
                .unwrap();
                original_node.data["tls"] = json!(tls);
                if remote {
                    lib.replace(source(), vec![original_node]).unwrap();
                } else {
                    lib.import(vec![original_node]).unwrap();
                }
                let before = lib.active().unwrap().clone();
                let draft = Draft {
                    host: "new.test".into(),
                    port: "9999".into(),
                    name: "changed".into(),
                    protocol: requested,
                    expected: "8.8.4.4".into(),
                    ..Draft::default()
                };
                lib.edit(before.id, &draft).unwrap();
                let now = lib.active().unwrap();
                assert_eq!(now.id, before.id);
                assert_eq!(now.expected, Some(pin(4)));
                assert_eq!(now.source, before.source);
                if remote {
                    assert_eq!(now.name, before.name);
                    assert!(now.data == before.data);
                } else {
                    assert_eq!(now.host(), "new.test");
                    assert_eq!(now.port(), 9999);
                    assert_eq!(now.kind(), requested.label().to_lowercase());
                    let preserve_tls = original == Protocol::Socks5 && requested == original && tls;
                    assert_eq!(
                        now.data["tls"] == true,
                        requested == Protocol::Https || preserve_tls
                    );
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 96,
        rng_seed: RngSeed::Fixed(0x510C),
        failure_persistence: None,
        ..Default::default()
    })]
    #[test]
    fn sync_reports_every_unavailable_source_and_preserves_manual_entries(
        states in vec(0u8..5, 1..24),
    ) {
        let mut lib = Library::default();
        let local = source();
        prop_assert_eq!(local.updated, 0);
        lib.replace(local.clone(), vec![node(0)]).unwrap();
        let selected = lib.selected;
        let entries = states
            .iter()
            .enumerate()
            .map(|(i, &state)| {
                let status = ["online", "offline", "maintenance", "disabled", "online"]
                    [state as usize];
                let raw = if state == 4 {
                    "proxies: []"
                } else {
                    "remote.test:8443"
                };
                json!({"id": i.to_string(), "status": status, "rawYaml": raw})
            })
            .collect::<Vec<_>>();
        let message = json!({"nodes":[], "subscriptions":entries});
        let skipped = states.iter().filter(|&&s| s != 0).count();
        for _ in 0..2 {
            prop_assert_eq!(apply_sync(&mut lib, &message).unwrap(), skipped);
            prop_assert_eq!(lib.sources.len(), states.len() - skipped + 1);
            prop_assert_eq!(lib.nodes.len(), lib.sources.len());
            prop_assert_eq!(lib.active().unwrap().source, Some(local.id));
            prop_assert_eq!(lib.selected, selected);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, rng_seed: RngSeed::Fixed(0xC010), failure_persistence: None, ..Default::default() })]
    #[test]
    fn lost_pin_never_redirects_after_empty_sync_or_relaunch(
        was_pinned in any::<bool>(), gap in 1..10usize, reload in any::<bool>()
    ) {
        let mut lib = Library::default();
        let assignment = |name: &str| json!({
            "nodes": [], "subscriptions": [{"id":name, "rawYaml":format!("{name}.test:1080")}]
        });
        apply_sync(&mut lib, &assignment("old")).unwrap();
        lib.nodes[0].expected = was_pinned.then(|| pin(3));
        for _ in 0..gap {
            apply_sync(&mut lib, &json!({"nodes":[],"subscriptions":[]})).unwrap();
            prop_assert!(lib.nodes.is_empty() && lib.selected.is_none());
            if reload {
                lib = serde_json::from_slice(&serde_json::to_vec(&lib).unwrap()).unwrap();
            }
        }
        for _ in 0..2 {
            apply_sync(&mut lib, &assignment("new")).unwrap();
            prop_assert_eq!(lib.active().is_none(), was_pinned);
        }
        let mut explicit = lib.clone();
        let selected = explicit.nodes[0].id;
        explicit.select(selected).unwrap();
        prop_assert_eq!(explicit.selected, Some(selected));
        prop_assert!(!explicit.needs_selection);
        let before = serde_json::to_vec(&explicit).unwrap();
        prop_assert!(explicit.select(uuid::Uuid::new_v4()).is_err());
        prop_assert!(before == serde_json::to_vec(&explicit).unwrap());
        lib.import(vec![node(5)]).unwrap();
        prop_assert!(!lib.needs_selection);
        prop_assert_eq!(lib.active().unwrap().host(), "n5.example.test");
        lib.remove(lib.selected.unwrap()).unwrap();
        prop_assert_eq!(lib.active().unwrap().host(), "new.test");
    }
}

#[test]
fn exit_ip_respects_special_purpose_ranges_and_anycast_exceptions() {
    use yg_vpn::engine::verify_ip;
    for octet in 0u8..=255 {
        let ip = format!("192.0.0.{octet}");
        assert_eq!(
            verify_ip(&ip, None).is_ok(),
            matches!(octet, 9 | 10),
            "{ip}"
        );
        for prefix in [
            "0.0.0",
            "169.254.1",
            "100.64.0",
            "100.127.255",
            "198.18.1",
            "198.19.2",
            "224.0.0",
            "240.0.0",
        ] {
            assert!(verify_ip(&format!("{prefix}.{octet}"), None).is_err());
        }
    }
    assert!(verify_ip("192.88.99.2", None).is_err());
    for value in [
        "100.63.255.255",
        "100.128.0.0",
        "198.17.255.255",
        "198.20.0.0",
    ] {
        assert!(verify_ip(value, None).is_ok());
    }
}

#[test]
fn wireguard_allowed_families_match_across_yaml_conf_and_stored_nodes() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    for has_v6 in [true, false] {
        for allowed_v6 in [false, true] {
            let key = STANDARD.encode([8; 32]);
            let v6 = if has_v6 { ",fd00::2/128" } else { "" };
            let routes = if allowed_v6 {
                "0.0.0.0/0,::/0"
            } else {
                "0.0.0.0/0"
            };
            let wg = format!(
                "[Interface]\nAddress=10.1.0.4/32{v6}\nPrivateKey={key}\n[Peer]\nPublicKey={key}\nEndpoint=example.test:51820\nAllowedIPs={routes}"
            );
            let from_file = parse(&wg, "node").unwrap().remove(0);
            let mut raw = from_file.data.clone();
            if has_v6 {
                raw["ipv6"] = json!("fd00::2");
            }
            raw["allowed-ips"] = json!(routes.split(',').collect::<Vec<_>>());
            let mut persisted = from_file.clone();
            persisted.data = raw.clone();
            let yaml = parse(&json!({"proxies":[raw]}).to_string(), "node")
                .unwrap()
                .remove(0);
            for mode in [Mode::Global, Mode::Apps, Mode::Local] {
                let settings = Settings {
                    mode,
                    apps: vec!["Safari".into()],
                    ..Default::default()
                };
                for node in [&from_file, &yaml, &persisted] {
                    let cfg = compile(node, &settings).unwrap();
                    let blocked = cfg["rules"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("IP-CIDR6,::/0,REJECT,no-resolve"));
                    assert_eq!(
                        blocked,
                        !(has_v6 && allowed_v6),
                        "{mode:?} {has_v6} {allowed_v6}"
                    );
                }
            }
            for bad in ["bad", "AAAA"] {
                raw["pre-shared-key"] = json!(bad);
                assert!(parse(&json!({"proxies":[raw]}).to_string(), "").is_err());
            }
        }
    }
}

#[test]
fn shared_endpoint_keeps_distinct_accounts_and_is_independent_of_json_key_order() {
    let mut batch = Vec::new();
    for i in 0..MAX_NODES {
        let mut p = node(0);
        match i % 4 {
            0 => p.data["password"] = json!(format!("value-{i}")),
            1 => p.data["uuid"] = json!(p.id),
            2 => p.expected = Some(pin((i / 4) as u8)),
            _ => p.source = Some(source().id),
        }
        batch.push(p);
    }
    let mut lib = Library::default();
    assert_eq!(lib.import(batch.clone()).unwrap(), MAX_NODES);
    let prior = serde_json::to_vec(&lib).unwrap();
    batch.reverse();
    for p in &mut batch {
        let fields = p
            .data
            .as_object()
            .unwrap()
            .iter()
            .rev()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        p.data = serde_json::Value::Object(fields);
        p.id = uuid::Uuid::new_v4();
    }
    assert_eq!(lib.import(batch).unwrap(), 0);
    assert!(lib.import(vec![node(5000)]).is_err());
    assert!(prior == serde_json::to_vec(&lib).unwrap());
}
