use serde_json::json;
use yg_vpn::{
    library::Library,
    profile::parse,
    sources::{Source, apply_sync, subscription_url},
};
#[test]
fn subscriptions_need_https_and_no_embedded_credentials() {
    for s in [
        "http://foo.test",
        "file:///abc",
        "https://user:password@example.com/path",
        "https://foo.test/a\nb",
        "https://foo.test:12/#bad",
        "https://127.0.0.1",
    ] {
        assert!(subscription_url(s).is_err())
    }
    assert!(subscription_url("https://sub.example.test/path?query=test").is_ok());
}
#[test]
fn source_refresh_keeps_identity_and_invalid_input_never_erases_current_nodes() {
    let mut l = Library::default();
    let sub = Source::new("节点", "https://test.example/a").unwrap();
    let id = sub.id;
    l.replace(sub.clone(), parse("a.test:80\nb.test:80", "").unwrap())
        .unwrap();
    let prev = l.nodes[1].id;
    l.nodes[1].favorite = true;
    l.selected = Some(prev);
    l.replace(sub.clone(), parse("b.test:80\nc.test:80", "").unwrap())
        .unwrap();
    assert_eq!(l.selected, Some(prev));
    assert!(l.nodes[0].favorite);
    assert!(l.replace(sub, vec![]).is_err());
    assert_eq!(l.nodes.len(), 2);
    l.remove_source(id).unwrap();
    assert!(l.nodes.is_empty() && l.selected.is_none());
}
#[test]
fn revoked_cloud_nodes_never_replace_or_remove_local_proxies() {
    let mut l = Library::default();
    l.import(parse("127.0.0.1:8080", "manual").unwrap())
        .unwrap();
    let id = l.selected;
    let data = json!({"nodes":[{"name":"Cloud","id":"n1","status":"online","extraProxiesYAML":"proxies:\n  - {name: remote, server: host.test, port: 8118, type: http}"}],"subscriptions":[]});
    apply_sync(&mut l, &data).unwrap();
    assert_eq!(l.nodes.len(), 2);
    assert_eq!(l.selected, id);
    assert!(apply_sync(&mut l, &json!({"unexpected":""})).is_err());
    assert_eq!(l.nodes.len(), 2);
    apply_sync(&mut l, &json!({"nodes":[],"subscriptions":[]})).unwrap();
    assert_eq!(l.nodes.len(), 1);
    assert_eq!(l.selected, id);
}

#[test]
fn refresh_keeps_the_selected_pin_on_server_rotation_and_never_implicitly_unpins() {
    let src = Source::new("stable", "https://test.example/address").unwrap();
    let mut l = Library::default();
    l.replace(
        src.clone(),
        parse("socks5://old.test:123#primary\nb.test:123", "").unwrap(),
    )
    .unwrap();
    let id = l.selected.unwrap();
    let ip = Some("8.8.4.4".parse().unwrap());
    l.get_mut(id).unwrap().expected = ip;
    l.replace(
        src.clone(),
        parse("b.test:123\nsocks5://new.test:123#primary", "").unwrap(),
    )
    .unwrap();
    assert_eq!(l.selected, Some(id));
    assert_eq!(l.active().unwrap().expected, ip);
    assert_eq!(l.active().unwrap().host(), "new.test");
    l.replace(src, parse("b.test:123", "").unwrap()).unwrap();
    assert!(
        l.active().is_none(),
        "removing a pinned endpoint must not silently pick an unpinned one"
    );
}
#[test]
fn ambiguous_duplicate_names_cannot_inherit_a_fixed_ip() {
    let src = Source::new("stable", "https://test.example/other").unwrap();
    let mut l = Library::default();
    l.replace(
        src.clone(),
        parse("socks5://old.test:123#primary", "").unwrap(),
    )
    .unwrap();
    l.nodes[0].expected = Some("8.8.8.8".parse().unwrap());
    l.replace(
        src,
        parse(
            "socks5://a.test:123#primary\nsocks5://b.test:123#primary",
            "",
        )
        .unwrap(),
    )
    .unwrap();
    assert!(l.active().is_none());
    assert!(l.nodes.iter().all(|n| n.expected.is_none()))
}

#[test]
fn a_sync_without_assigned_sources_does_not_copy_manual_nodes() {
    let mut lib = Library::default();
    lib.import(parse("local.test:1234", "").unwrap()).unwrap();
    let previous = lib.clone();
    apply_sync(&mut lib, &json!({"nodes":[],"subscriptions":[]})).unwrap();
    assert!(std::ptr::eq(&lib.nodes[0], &previous.nodes[0]));
    lib.forget_account();
    assert!(std::ptr::eq(&lib.nodes[0], &previous.nodes[0]));
}

#[test]
fn invalid_or_duplicate_identity_never_erases_the_last_usable_assignment() {
    let mut lib = Library::default();
    let good = json!({"id": 1,"rawYaml":"working.test:1080"});
    apply_sync(&mut lib, &json!({"nodes":[],"subscriptions":[good]})).unwrap();
    let prior = serde_json::to_vec(&lib).unwrap();
    for invalid in [
        json!({}),
        json!({"id":true}),
        json!({"id":1.5}),
        json!({"id":" "}),
        json!({"id":"1"}),
    ] {
        let result = apply_sync(
            &mut lib,
            &json!({"nodes":[],"subscriptions":[good,invalid]}),
        );
        assert!(result.is_err());
        assert!(serde_json::to_vec(&lib).unwrap() == prior);
    }
}

#[test]
fn duplicate_old_endpoints_never_assign_a_favorite_or_a_pin_by_order() {
    let source = Source::new("repeat", "https://nodes.test/").unwrap();
    let mut lib = Library::default();
    let old = parse(
        "socks5://a:fixture@host.test:8888#same\nsocks5://b:fixture@host.test:8888#same",
        "",
    )
    .unwrap();
    lib.replace(source.clone(), old).unwrap();
    lib.nodes[0].favorite = true;
    lib.nodes[0].expected = Some("8.8.4.4".parse().unwrap());
    let old_ids: Vec<_> = lib.nodes.iter().map(|p| p.id).collect();
    lib.replace(
        source,
        parse("socks5://a:fixture@host.test:8888#same", "").unwrap(),
    )
    .unwrap();
    assert!(lib.active().is_none() && lib.needs_selection);
    assert!(!lib.nodes[0].favorite && lib.nodes[0].expected.is_none());
    assert!(!old_ids.contains(&lib.nodes[0].id));
}
