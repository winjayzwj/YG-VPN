//! Emit only finite, synthetic observations of the same code the Mac client calls.
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use yg_vpn::{
    config::{Mode, Settings, compile},
    engine::{Egress, check_routes, listeners_ready},
    library::Library,
    profile::parse,
    sources::Source,
    state::{Event, Link, Phase},
};

fn state(p: Phase) -> u8 {
    match p {
        Phase::Idle => 0,
        Phase::Starting => 1,
        Phase::Online => 2,
        Phase::Blocked => 3,
        Phase::Stopping => 4,
    }
}
fn transitions() -> Vec<Value> {
    let mut rows = vec![];
    for start in 0..5 {
        for op in 0..8 {
            for stale in [false, true] {
                let mut link = Link::default();
                let old = link.begin().unwrap();
                assert!(link.accept(old, Event::Stopped));
                let active = link.begin().unwrap();
                match start {
                    0 => assert!(link.accept(active, Event::Stopped)),
                    1 => {}
                    2 => assert!(link.accept(active, Event::Connected)),
                    3 => assert!(link.accept(active, Event::Blocked)),
                    4 => link.cancel(),
                    _ => unreachable!(),
                }
                assert_eq!(state(link.phase), start);
                let gen_id = if stale { old } else { active };
                let accepted = match op {
                    0 => link.begin().is_some(),
                    1 => {
                        link.cancel();
                        true
                    }
                    2 => link.accept(gen_id, Event::Connected),
                    3 => link.accept(gen_id, Event::Stopped),
                    4 => link.accept(gen_id, Event::Blocked),
                    5 => link.accept(gen_id, Event::Recovering),
                    6 => link.accept(gen_id, Event::Telemetry),
                    _ => link.accept(gen_id, Event::Progress),
                };
                rows.push(json!([
                    start,
                    op,
                    stale,
                    state(link.phase),
                    accepted,
                    link.online(),
                    link.current(old)
                ]))
            }
        }
    }
    rows
}
fn exits() -> Vec<Value> {
    let host = |i: u8| (i > 0).then_some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, i)));
    let mut rows = vec![];
    for a in 0..4 {
        for b in 0..4 {
            for target in 0..4 {
                let result = Egress::check([host(a), host(b)], host(target));
                for global in [false, true] {
                    for age in [0, 89_999_999_999, 90_000_000_000, 90_000_000_001, u64::MAX] {
                        let ok = result.as_ref().is_ok_and(|r| {
                            r.consistent(host(target), global, Duration::from_nanos(age))
                        });
                        rows.push(json!([a, b, target, global, age, result.is_ok(), ok]));
                    }
                }
            }
        }
    }
    rows
}
fn rules() -> Vec<Value> {
    let mut out = vec![];
    for (mode_id, mode) in [Mode::Global, Mode::Apps, Mode::Local]
        .into_iter()
        .enumerate()
    {
        for udp in [false, true] {
            for pin in [false, true] {
                for proto in ["socks5", "http", "wireguard"] {
                    let mut n = parse("example.test:1080", "").unwrap().remove(0);
                    n.data["type"] = json!(proto);
                    n.data["udp"] = json!(udp);
                    if pin {
                        n.expected = Some("8.8.8.8".parse().unwrap());
                    }
                    let settings = Settings {
                        mode,
                        apps: vec!["Safari".into()],
                        ..Default::default()
                    };
                    let c = compile(&n, &settings).unwrap();
                    let r = c["rules"].as_array().unwrap();
                    let has = |s: &str| r.contains(&json!(s));
                    let direct = r.iter().any(|v| v.as_str().unwrap().ends_with(",DIRECT"));
                    out.push(json!([
                        mode_id,
                        udp,
                        pin,
                        proto == "http",
                        proto == "wireguard",
                        c["tun"]["enable"],
                        direct,
                        c.get("mixed-port").is_some(),
                        has("NETWORK,UDP,REJECT"),
                        has("IP-CIDR6,::/0,REJECT,no-resolve"),
                        has("MATCH,YG-GUARD"),
                        r.last() == Some(&json!("MATCH,REJECT")),
                        c["allow-lan"] == false && c["bind-address"] == "127.0.0.1"
                    ]));
                }
            }
        }
    }
    out
}
fn listeners() -> Vec<Value> {
    let mut rows = Vec::new();
    for mask in 0..32u8 {
        let [local, tun, lan, rule, extra] = [1, 2, 4, 8, 16].map(|bit| mask & bit != 0);
        for (which, port) in [0, 7897, 8080].into_iter().enumerate() {
            let config = json!({
                "tun":{"enable":tun}, "allow-lan":lan, "mode":if rule {"rule"}else{"direct"},
                "socks-port":if extra {1080}else{0}, "mixed-port":port
            });
            let result = listeners_ready(&config, local.then_some(7897));
            rows.push(json!([
                local,
                tun,
                lan,
                rule,
                extra,
                which,
                result.is_ok(),
                matches!(result, Ok(true))
            ]));
        }
    }
    rows
}

fn routes() -> Vec<Value> {
    let mut out = vec![];
    for device in ["utun3", "en0", "utun", "utun+1", "utun4294967296"] {
        for same in [false, true] {
            for (k, v6) in [None, Some(device), Some("utun7")].into_iter().enumerate() {
                out.push(json!([
                    device == "utun3",
                    same,
                    k,
                    check_routes(if same { device } else { "utun8" }, v6, device).is_ok()
                ]));
            }
        }
    }
    out
}
// Each group uses one name and protocol. The two endpoints may each be
// absent, unique or repeated. Include changes of address and credential.
fn refreshes() -> Vec<Value> {
    let group = |a: usize, b: usize| {
        (0..a + b)
            .map(|i| {
                let host = if i < a { "a" } else { "b" };
                let s = format!("{host}.test:1080:account{i}:fixture");
                parse(&s, "same name").unwrap().remove(0)
            })
            .collect::<Vec<_>>()
    };
    let source = Source::new("fixture", "https://nodes.example.test/list").unwrap();
    let mut rows = vec![];
    for old_a in 0..=2 {
        for old_b in 0..=2 {
            let mut prev = Library::default();
            if old_a + old_b > 0 {
                let mut old = group(old_a, old_b);
                for (i, p) in old.iter_mut().enumerate() {
                    p.expected = Some(Ipv4Addr::new(8, 8, 8, i as u8 + 1).into());
                    p.favorite = true;
                }
                prev.replace(source.clone(), old).unwrap();
            }
            for new_a in 1..=2 {
                for new_b in 0..=2 {
                    let mut next = prev.clone();
                    next.replace(source.clone(), group(new_a, new_b)).unwrap();
                    let first = &next.nodes[0];
                    let previous = prev.nodes.iter().find(|n| n.id == first.id);
                    let unique = next
                        .nodes
                        .iter()
                        .map(|p| p.id)
                        .collect::<std::collections::HashSet<_>>();
                    rows.push(json!([
                        old_a,
                        old_b,
                        new_a,
                        new_b,
                        previous.is_some(),
                        first.expected == previous.and_then(|n| n.expected),
                        first.favorite,
                        unique.len() == next.nodes.len(),
                        next.nodes.iter().all(|n| n.source == Some(source.id)),
                        next.selected.is_none()
                            || next.selected == prev.selected
                            || prev.nodes.is_empty(),
                        next.active().is_some() == next.selected.is_some()
                    ]));
                }
            }
        }
    }
    rows
}

fn imports() -> Vec<Value> {
    let original = parse("node.test:1080:account:fixture", "existing").unwrap();
    let mut lib = Library::default();
    lib.import(original).unwrap();
    let mut rows = vec![];
    for mask in 0u32..64 {
        let changed = |bit: u32| (mask & (1u32 << bit)) != 0;
        let mut copy = lib.clone();
        let mut p = parse("node.test:1080:account:fixture", "existing")
            .unwrap()
            .remove(0);
        if changed(0) {
            p.name = "alias".into()
        }
        if changed(1) {
            p.favorite = true
        }
        if changed(2) {
            p.data["password"] = json!("different")
        }
        if changed(3) {
            p.data["username"] = json!("other")
        }
        if changed(4) {
            p.source = Some(uuid::Uuid::new_v4())
        }
        if changed(5) {
            p.expected = Some("8.8.4.4".parse().unwrap())
        }
        let id = p.id;
        let count = copy.import(vec![p.clone(), p]).unwrap();
        rows.push(json!([
            changed(0),
            changed(1),
            changed(2),
            changed(3),
            changed(4),
            changed(5),
            count,
            copy.selected == Some(id),
            copy.nodes.len(),
            copy.nodes[0] == lib.nodes[0]
        ]));
    }
    rows
}

// One empty, automatic or explicit transition after a provider revokes an exit.
// Repeating an empty transition is also covered by the inductive hold rule.
fn selection() -> Vec<Value> {
    use yg_vpn::sources::apply_sync;
    let assigned =
        |id| json!({"nodes":[], "subscriptions":[{"id":id, "rawYaml":"host.test:1080"}]});
    let empty = json!({"nodes":[], "subscriptions":[]});
    let mut rows = vec![];
    for pinned in [false, true] {
        for reload in [false, true] {
            for add in [false, true] {
                for choose in [false, true] {
                    let mut lib = Library::default();
                    apply_sync(&mut lib, &assigned(1)).unwrap();
                    lib.nodes[0].expected = pinned.then(|| "8.8.4.4".parse().unwrap());
                    apply_sync(&mut lib, &empty).unwrap();
                    if reload {
                        lib = serde_json::from_value(serde_json::to_value(lib).unwrap()).unwrap()
                    }
                    let hold = lib.needs_selection;
                    let input = if add { assigned(2) } else { empty.clone() };
                    apply_sync(&mut lib, &input).unwrap();
                    let automatic = lib.active().is_some();
                    if choose && let Some(n) = lib.nodes.first() {
                        lib.select(n.id).unwrap()
                    }
                    rows.push(json!([
                        pinned,
                        reload,
                        add,
                        choose,
                        hold,
                        automatic,
                        lib.active().is_some(),
                        lib.needs_selection
                    ]));
                }
            }
        }
    }
    rows
}

fn wireguard() -> Vec<Value> {
    let mut rows = vec![];
    for present in [false, true] {
        for permitted in [false, true] {
            for fixed in [false, true] {
                let mut p = parse("node.test:1080", "fixture").unwrap().remove(0);
                p.data["type"] = json!("wireguard");
                if present {
                    p.data["ipv6"] = json!("fd00::4")
                }
                p.data["allowed-ips"] = if permitted {
                    json!(["0.0.0.0/0", "::/0"])
                } else {
                    json!(["0.0.0.0/0"])
                };
                p.expected = fixed.then(|| "8.8.4.4".parse().unwrap());
                let c = compile(&p, &Settings::default()).unwrap();
                let reject = c["rules"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("IP-CIDR6,::/0,REJECT,no-resolve"));
                rows.push(json!([
                    present,
                    permitted,
                    fixed,
                    reject,
                    c["dns"]["ipv6"],
                    c["proxies"][0]["ipv6"].is_string()
                ]));
            }
        }
    }
    rows
}

fn main() {
    let initial = Link::default();
    println!(
        "{}",
        json!({
            "initial": [[state(initial.phase),initial.online(),initial.current(0)]],
            "state": transitions(),
            "exits": exits(),
            "rules": rules(),
            "routes": routes(),
            "listeners": listeners(),
            "refresh": refreshes(),
            "imports": imports(), "selection":selection(), "wireguard":wireguard()
        })
    )
}
