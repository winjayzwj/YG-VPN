use serde_json::json;
use std::net::IpAddr;
use yg_vpn::{
    config::{Mode, Settings, compile},
    library::Library,
    profile::{Draft, Protocol, Proxy, parse},
};

fn one(s: &str) -> Proxy {
    parse(s, "东京").unwrap().remove(0)
}

#[test]
fn addresses_are_not_proxies() {
    for v in [
        "",
        "203.0.113.6",
        "999.0.0.1:80",
        "a.test:0",
        "foo:65536",
        "a:55:u",
        "http://x:91/path",
        "x.test:123\nrules:",
        "socks5://bob:abc@host:1080?x",
        "http://user@host:80",
    ] {
        assert!(parse(v, "").is_err(), "invalid proxy accepted");
    }
}
#[test]
fn paste_supported_provider_addresses_without_showing_password() {
    let n = one("socks5://dev%40a:p%3Aa%23ss@[2001:db8::100]:1080#Tokyo%2001");
    assert_eq!(n.name, "Tokyo 01");
    assert_eq!(n.host(), "2001:db8::100");
    assert_eq!(n.endpoint(), "[2001:db8::100]:1080");
    assert_eq!(n.kind(), "socks5");
    assert_eq!(n.data["username"], "dev@a");
    assert_eq!(n.data["password"], "p:a#ss");
    let plain = one("203.0.113.77:1080:dev:pass:word");
    assert_eq!(plain.data["password"], "pass:word");
    assert_eq!(one("https://foo.test:443").kind(), "https");
    assert_eq!(one("http://foo.test:80").port(), 80);
    assert_eq!(one("socks5://key:abc@foo.test:65535").port(), 65535);
    assert!(
        !parse("socks5://x:private@host:0", "")
            .err()
            .unwrap()
            .to_string()
            .contains("private")
    );
}
#[test]
fn optional_pin_is_a_public_ip_not_endpoint() {
    let mut d = Draft {
        host: "proxy.test".into(),
        port: "3128".into(),
        protocol: Protocol::Http,
        ..Default::default()
    };
    let p = d.build().unwrap();
    assert_eq!(p.name, "proxy.test");
    assert_eq!(p.expected, None);
    d.expected = "127.0.0.1".into();
    assert!(d.build().is_err());
    d.expected = "8.8.4.4".into();
    assert_eq!(
        d.build().unwrap().expected,
        Some("8.8.4.4".parse::<IpAddr>().unwrap())
    );
    d.user = "id".into();
    assert!(d.build().is_err());
    d.password = "  hello  ".into();
    assert_eq!(d.build().unwrap().data["password"], "  hello  ");
}
#[test]
fn wg_keys_do_not_leak_and_partial_tunnels_are_rejected() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let key = STANDARD.encode([41u8; 32]);
    let text = format!(
        "[Interface]\r\nAddress = 10.1.1.2/32, fd00::3/128\nPrivateKey = {key}\n[Peer]\nPublicKey = {}\nEndpoint = [2001:db8::2]:51820\nAllowedIPs=0.0.0.0/0, ::/0\nPersistentKeepalive = 15",
        STANDARD.encode([5u8; 32])
    );
    let n = one(&text);
    assert_eq!(n.kind(), "wireguard");
    assert_eq!(n.data["ip"], "10.1.1.2");
    assert_eq!(n.data["ipv6"], "fd00::3");
    assert_eq!(n.data["persistent-keepalive"], 15);
    for bad in [
        text.replace("0.0.0.0/0", "10.0.0.0/8"),
        format!("{text}\n[Peer]"),
        text.replace(&key, "bad"),
        format!("{text}\nPostUp = ignored"),
    ] {
        assert!(!parse(&bad, "").err().unwrap().to_string().contains(&key));
    }
    let package = json!({"version":1,"name":"大阪","wireGuardConfig":text});
    assert_eq!(one(&package.to_string()).name, "大阪");
}
#[test]
fn imported_sources_cannot_replace_the_global_route_or_inject_local_files() {
    let input = "port: 9999\nexternal-controller: 0.0.0.0:1234\nrules: [MATCH,DIRECT]\nproxies:\n - {name: 'DIRECT', type: socks5, server: a.test, port: 8080}\n - {name: B, type: trojan, server: b.test, port: 443, password: test}";
    let nodes = parse(input, "").unwrap();
    assert_eq!(nodes.len(), 2);
    let cfg = compile(&nodes[0], &Settings::default()).unwrap();
    assert_eq!(cfg["proxies"][0]["name"], "YG-EXIT");
    assert!(cfg.get("external-controller").is_none());
    assert!(!cfg.to_string().contains("DIRECT"));
    for extra in [
        "dialer-proxy: DIRECT",
        "interface-name: en0",
        "certificate: /private/tmp/file",
        "skip-cert-verify: true",
        "type: direct",
    ] {
        let s =
            format!("proxies:\n - {{name: a, type: socks5, server: a.test, port: 443, {extra}}}");
        assert!(parse(&s, "").is_err(), "{extra}");
    }
}
#[test]
fn tcp_only_never_falls_back_to_direct_and_local_has_no_tun() {
    let n = one("http://proxy.test:80");
    let mut s = Settings::default();
    let g = compile(&n, &s).unwrap();
    assert_eq!(
        g["rules"],
        json!(["NETWORK,UDP,REJECT", "MATCH,YG-EXIT", "MATCH,REJECT"])
    );
    assert_eq!(g["tun"]["enable"], true);
    assert_eq!(g["tun"]["auto-route"], true);
    assert_eq!(g["ipv6"], true);
    assert_eq!(g["dns"]["respect-rules"], true);
    assert!(g.get("mixed-port").is_none());
    assert_eq!(g["allow-lan"], false);
    s.mode = Mode::Local;
    let local = compile(&n, &s).unwrap();
    assert_eq!(local["tun"]["enable"], false);
    assert_eq!(local["bind-address"], "127.0.0.1");
    s.port = 7890;
    assert!(compile(&n, &s).is_err());
}
#[test]
fn duplicate_import_keeps_identity_favorite_and_selection() {
    let mut lib = Library::default();
    let first = lib.import(vec![one("a.test:100")]).unwrap();
    assert_eq!(first, 1);
    lib.nodes[0].favorite = true;
    let id = lib.selected.unwrap();
    assert_eq!(lib.import(vec![one("a.test:100")]).unwrap(), 0);
    assert!(lib.nodes[0].favorite);
    assert_eq!(lib.selected, Some(id));
    lib.import(vec![one("b.test:210")]).unwrap();
    lib.remove(id).unwrap();
    assert_eq!(lib.active().unwrap().port(), 210);
    lib.remove(lib.selected.unwrap()).unwrap();
    assert!(lib.active().is_none());
}

#[test]
fn malformed_or_oversize_imports_leave_out_private_fields() {
    use yg_vpn::profile::{MAX_INPUT, MAX_NODES, clean_name};
    for bad in ["", "\t", "left\u{202e}right", "x\nfixture", &"x".repeat(65)] {
        assert!(clean_name(bad).is_err());
    }
    for input in [
        "# no nodes",
        "ftp://example.test:1234",
        "socks5://fixture:%FF@host:82",
        "server.test:not-a-port",
        "0.0.0.0:80",
        "255.255.255.255:81",
        "[::]:83",
        "host:1080:one:fi\txture",
        "proxies: [",
        "{}",
        "{\"version\": 200}",
        "{\"extraProxiesYAML\":\"other: []\"}",
        "proxies: [not an object]",
        &"x".repeat(MAX_INPUT + 1),
        &"x".repeat(4096),
        &"host.test:8999\n".repeat(MAX_NODES + 1),
    ] {
        let failure = parse(input, "").err().expect("invalid import was accepted");
        assert!(!failure.to_string().contains("fixture"));
    }
    let node = one(&json!({"version":1,"extraProxiesYAML":"- {name: test,type: trojan,server: example.test,port: 8123,password: fixture}"}).to_string());
    assert!(node.protocol().is_none());
    let mut lib = Library::default();
    let id = node.id;
    let original = node.data.clone();
    lib.import(vec![node]).unwrap();
    lib.edit(
        id,
        &Draft {
            name: "after".into(),
            expected: "8.8.4.4".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(lib.active().unwrap().name, "after");
    assert!(lib.active().unwrap().data == original);
}

#[test]
fn wireguard_fields_are_single_valued_and_diagnostics_are_redacted() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let key = STANDARD.encode([11u8; 32]);
    let text = format!(
        "[Interface]\n# fixture\nPrivateKey = {key}\nListenPort = 4999\nDNS = 127.0.0.1\nAddress = 10.2.3.4/32\nMTU = 1280\n[Peer]\nPublicKey = {key}\nPresharedKey = {key}\nEndpoint = example.test:51820\nAllowedIPs = 0.0.0.0/0"
    );
    let p = one(&text);
    assert_eq!(p.data["mtu"], 1280);
    assert!(p.data["pre-shared-key"] == key);
    for invalid in [
        text.replace("MTU = 1280", "MTU = bad"),
        text.replace("/32", "/33"),
        text.replace("10.2.3.4/32", "10.2.3.4/32,10.9.8.7/32"),
        text.replace("10.2.3.4/32", "invalid"),
        text.replace("PrivateKey =", "PrivateKey "),
        text.replace("example.test:51820", "example.test"),
        text.replace(&format!("PublicKey = {key}"), ""),
        format!("{text}\nEndpoint = other.test:1080"),
    ] {
        let failure = parse(&invalid, "")
            .err()
            .expect("invalid WireGuard config was accepted");
        assert!(!failure.to_string().contains(&key));
    }
}

#[test]
fn previous_library_json_keeps_the_user_selection_and_network_settings() {
    let mut old = Library::default();
    old.import(vec![one("host.test:1080")]).unwrap();
    old.settings.hide_addresses = true;
    old.settings.mode = Mode::Local;
    old.settings.port = 19081;
    let mut raw = serde_json::to_value(&old).unwrap();
    raw.as_object_mut().unwrap().remove("needs_selection");
    let restored: Library = serde_json::from_value(raw).unwrap();
    assert!(
        !restored.needs_selection
            && restored.settings == old.settings
            && restored.same_active(&old)
    );
}

#[test]
fn damaged_legacy_node_data_is_an_error_not_a_panic() {
    let valid = one("manual.test:1080");
    for invalid in [
        json!("obsolete"),
        json!(true),
        json!(1),
        json!([]),
        json!(null),
        json!({}),
        json!({"type":"socks5", "server":"example.test","port":0}),
        json!({"type":"socks5", "server":"example.test","port":65537}),
    ] {
        let mut proxy = valid.clone();
        proxy.data = invalid;
        assert!(compile(&proxy, &Settings::default()).is_err());
    }
}

#[test]
fn stale_payloads_and_malformed_fields_fail_at_their_expected_boundaries() {
    use std::collections::HashSet;
    for user in ["a:b".to_owned(), "x".repeat(256), "a\tb".to_owned()] {
        let draft = Draft {
            user,
            password: "fixture".to_owned(),
            host: "s.test".into(),
            port: "1080".into(),
            ..Draft::default()
        };
        let err = draft.build().err().unwrap();
        assert!(err.to_string().contains("认证信息"));
    }
    let mut legacy = one("example.test:8181");
    legacy.data = json!("legacy");
    assert_eq!(
        HashSet::from([legacy.identity(), legacy.identity()]).len(),
        1
    );
    let input = json!({"proxies":[{"name":"x","type":"trojan","port":443,"server":"x.test","ws-opts":{"unknown":true}}]});
    assert!(
        parse(&input.to_string(), "")
            .err()
            .unwrap()
            .to_string()
            .contains("传输选项")
    );
    let bad = "[Interface]\nAddress 10.2.3.4/32\n[Peer]";
    assert!(parse(bad, "").err().unwrap().to_string().contains("等号"));
}
