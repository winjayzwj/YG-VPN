//! Offline client API scenarios. No external connections or user accounts.
use super::*;
use crate::native;
const LOCAL: &str = "<dictionary> {\nHTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 17777\n}";
fn scenario(name: &str, proxy: bool) {
    native::reset();
    native::setting("network", name);
    if proxy {
        native::setting("proxy", LOCAL)
    }
}
fn attempts() -> Vec<String> {
    std::fs::read_to_string(native::root().join("attempts"))
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
}
fn sign_in(l: &mut Library) -> Result<()> {
    login(l, "local", "fixture\"\\测试")
}

#[test]
fn login_uses_the_same_primary_origin_as_the_native_clients() {
    scenario("legacy-fails", false);
    let mut lib = Library::default();
    sign_in(&mut lib).unwrap();
    assert_eq!(sync(&mut lib).unwrap(), 0);
    assert!(logout(&mut lib));
    let tries = attempts();
    assert_eq!(tries.len(), 3);
    assert!(tries.iter().all(|r| r.starts_with("vpn.zelya.ai direct ")));
}

#[test]
fn login_works_when_only_the_local_https_proxy_can_connect() {
    scenario("proxy-only", true);
    let mut lib = Library::default();
    sign_in(&mut lib).unwrap();
    sync(&mut lib).unwrap();
    let tries = attempts();
    assert_eq!(
        tries,
        [
            "vpn.zelya.ai direct /api/v1/auth/login",
            "vpn.zelya.ai system /api/v1/auth/login",
            "vpn.zelya.ai direct /api/v1/client/sync",
            "vpn.zelya.ai system /api/v1/client/sync"
        ]
    );
}

#[test]
fn fallback_is_bounded_and_does_not_replay_credentials() {
    for (name, count) in [
        ("backup-only", 2),
        ("direct-only", 1),
        ("primary-proxy-failed", 3),
    ] {
        scenario(name, name != "backup-only");
        sign_in(&mut Library::default()).unwrap();
        assert_eq!(attempts().len(), count, "{name}");
    }
    for (name, msg) in [
        ("auth-refused", "账号或密码"),
        ("sent-timeout", "超时"),
        ("url-1103", "过大"),
        ("url-1202", "证书"),
        ("url-1003", "解析"),
        ("url-1004", "连接"),
        ("url-1001", "超时"),
    ] {
        scenario(name, true);
        let mut lib = Library::default();
        let err = sign_in(&mut lib).unwrap_err().to_string();
        assert!(
            err.contains(msg) && !err.contains("fixture"),
            "{name}: {err}"
        );
        assert!(lib.account.is_none());
        let expected = if matches!(name, "url-1003" | "url-1004" | "url-1001") {
            3
        } else {
            1
        };
        assert_eq!(attempts().len(), expected, "{name}");
    }
}

#[test]
fn non_api_unauthorized_page_does_not_erase_the_account() {
    scenario("legacy-fails", false);
    let mut lib = Library::default();
    sign_in(&mut lib).unwrap();
    let before = serde_json::to_vec(&lib).unwrap();
    native::setting("network", "gateway");
    let err = sync(&mut lib).unwrap_err().to_string();
    assert!(!err.contains("private-upstream"));
    assert!(before == serde_json::to_vec(&lib).unwrap());
}

#[test]
fn macos_proxy_resolution_is_delegated_to_the_native_session() {
    for (raw, enabled) in [
        ("HTTPSEnable : 0", false),
        ("SOCKSEnable : 1", true),
        ("HTTPSEnable : 1", true),
        ("ProxyAutoConfigEnable : 1", true),
        ("ProxyAutoDiscoveryEnable : 1", true),
    ] {
        scenario("proxy-only", false);
        native::setting("proxy", &format!("<dictionary> {{\n{raw}\n}}"));
        assert_eq!(sign_in(&mut Library::default()).is_ok(), enabled);
        assert_eq!(attempts().iter().any(|v| v.contains(" system ")), enabled)
    }
}

#[test]
fn login_and_refresh_never_replay_on_uncertain_status_or_return_upstream_text() {
    for failure in [
        "no-receipt",
        "sent-timeout",
        "gateway",
        "gateway-json",
        "gateway-bad-status",
        "html",
        "url-1000",
        "url-1202",
        "zero",
    ] {
        scenario(failure, true);
        let mut lib = Library::default();
        let err = sign_in(&mut lib).unwrap_err().to_string();
        assert!(!err.contains("fixture") && !err.contains("private-upstream"));
        assert_eq!(attempts().len(), 1, "{failure}");
        assert!(lib.account.is_none());
        if matches!(failure, "sent-timeout" | "no-receipt") {
            assert!(
                api(
                    "auth/refresh",
                    None,
                    Some(json!({"refreshToken":"fixture"}))
                )
                .is_err()
            );
            assert_eq!(attempts().len(), 2)
        }
    }
}

#[test]
fn account_denials_are_specific_and_never_echo_arbitrary_responses() {
    for (code, expected) in [
        ("device_quota_exceeded", "设备数"),
        ("account_disabled", "已停用"),
        ("account_expired", "已过期"),
        ("admin_account_not_for_vpn", "成员账号"),
        ("other", "账号状态"),
    ] {
        let mut lib = Library::default();
        let err = login_with(&mut lib, "local", "test", |_, _, _| {
            Ok((
                403,
                json!({"error":{"code":code,"message":"private server output"}}),
            ))
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains(expected) && !err.contains("private"));
        assert!(lib.account.is_none());
    }
}

#[test]
fn interrupted_transfers_use_bounded_fallback_without_losing_existing_data() {
    for (code, description) in [
        (-1005, "连接中断"),
        (-1009, "无法连接"),
        (-1200, "安全连接"),
        (-1011, "请求失败"),
        (-2000, "请求失败"),
    ] {
        scenario(&format!("url{code}"), true);
        let mut lib = Library::default();
        lib.import(parse("saved.test:1080", "manual").unwrap())
            .unwrap();
        let before = serde_json::to_vec(&lib).unwrap();
        assert!(
            sign_in(&mut lib)
                .unwrap_err()
                .to_string()
                .contains(description)
        );
        let routes = attempts();
        assert_eq!(routes.len(), 3);
        assert_eq!(routes.iter().collect::<HashSet<_>>().len(), 3);
        assert!(before == serde_json::to_vec(&lib).unwrap());
    }
}

#[test]
fn direct_is_first_and_unneeded_system_proxy_is_not_used() {
    scenario("direct-only", true);
    sign_in(&mut Library::default()).unwrap();
    assert_eq!(attempts(), ["vpn.zelya.ai direct /api/v1/auth/login"]);
}

#[test]
fn retry_after_an_uncertain_login_does_not_register_the_mac_twice() {
    native::reset();
    let mut lib = Library::default();
    let mut devices = HashSet::new();
    for _ in 0..3 {
        login_with(&mut lib, "member", "test", |_, _, body| {
            let request = body.unwrap();
            devices.insert(request["deviceFingerprint"].as_str().unwrap().to_owned());
            anyhow::bail!("simulated response loss")
        })
        .unwrap_err();
    }
    assert_eq!(
        devices.len(),
        1,
        "each request must reuse this installation"
    );
    assert!(devices.iter().all(|s| s.starts_with("mac-")));
    assert!(lib.account.is_none());
}

#[test]
fn mac_client_recognizes_the_same_server_errors_as_swift() {
    for (status, code, expected) in [
        (401, "invalid_credentials", "还可尝试 2 次"),
        (429, "account_locked", "锁定"),
        (403, "max_devices_exceeded", "设备数"),
        (403, "user_expired", "过期"),
        (500, "internal_error", "暂时不可用"),
    ] {
        let message = login_with(&mut Library::default(), "member", "test", |_, _, _| {
            Ok((
                status,
                json!({"error":{"code":code,"remainingAttempts":2,"message":"not public"}}),
            ))
        })
        .unwrap_err()
        .to_string();
        assert!(
            message.contains(expected) && !message.contains("not public"),
            "{code}: {message}"
        );
    }
}

#[test]
fn existing_and_mac_style_identity_are_stable_across_save_and_reopen() {
    for prefixed in [true, false] {
        native::reset();
        let expected = Uuid::new_v4();
        let id = if prefixed {
            format!("mac-{expected}")
        } else {
            expected.to_string()
        };
        native::setting("device", &id);
        let mut lib = Library::default();
        for _ in 0..2 {
            login_with(&mut lib, "test", "example", |_, _, body| {
                assert!(body.unwrap()["deviceFingerprint"] == id);
                Ok((200, json!({"accessToken":"first","refreshToken":"second"})))
            })
            .unwrap();
            lib.forget_account();
            let data = serde_json::to_value(&lib).unwrap();
            assert_eq!(data["device"], json!(expected));
            lib = serde_json::from_value(data).unwrap();
            native::setting("device", "different");
        }
    }
}

#[test]
fn wrong_gateway_responses_do_not_revoke_or_duplicate_a_session() {
    for failure in ["gateway", "gateway-json", "html", "url-1009"] {
        scenario("direct-only", true);
        let mut lib = Library::default();
        sign_in(&mut lib).unwrap();
        let before = serde_json::to_vec(&lib).unwrap();
        native::setting("network", failure);
        let message = sync(&mut lib).unwrap_err().to_string();
        assert!(!message.contains("private-upstream"));
        assert!(serde_json::to_vec(&lib).unwrap() == before);
        assert!(!logout(&mut lib));
        assert!(lib.account.is_none());
    }
}

#[test]
fn first_login_can_use_a_previous_mac_id_without_a_second_preference_lookup() {
    native::reset();
    native::setting("device", "invalid");
    let mut lib = Library::default();
    assert!(sign_in(&mut lib).is_err());
    assert!(!native::root().join("attempts").exists());
    let device = Uuid::new_v4();
    native::setting("device", &format!("mac-{device}"));
    sign_in(&mut lib).unwrap();
    assert!(lib.mac_device && lib.device == Some(device));
    assert!(logout(&mut lib));
    native::setting("device", "unusable");
    sign_in(&mut lib).unwrap();
    assert!(lib.mac_device && lib.device == Some(device))
}
