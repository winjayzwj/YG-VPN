//! Test-only OS boundary. Never run network tools or contact a real service.
use std::{
    cell::RefCell,
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

thread_local! {
    static ROOT: RefCell<TempDir> = RefCell::new(tempfile::tempdir_in("/private/tmp").unwrap());
}

pub fn root() -> PathBuf {
    ROOT.with(|d| d.borrow().path().to_path_buf())
}

pub fn reset() -> PathBuf {
    ROOT.with(|d| *d.borrow_mut() = tempfile::tempdir_in("/private/tmp").unwrap());
    root()
}

pub fn system_path(path: &str) -> PathBuf {
    root().join(Path::new(path).file_name().unwrap())
}

pub fn system_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    root().metadata().unwrap().uid()
}

pub fn home() -> anyhow::Result<PathBuf> {
    Ok(root())
}

pub fn command(path: &str) -> Command {
    let base = root();
    let mut child = Command::new("/usr/bin/python3");
    child.args(["-I", "-c"]);
    match path {
        "/usr/bin/curl" => {
            child.arg(include_str!("../mock_curl.py")).arg(base);
        }
        "/usr/sbin/scutil" | "/sbin/route" | "/usr/bin/osascript" | "/usr/bin/codesign" => {
            child.arg(include_str!("native.py")).arg(path).arg(base);
        }
        "/usr/bin/plutil" => return Command::new(path),
        other => panic!("unexpected command {other}"),
    }
    child
}

pub fn setting(key: &str, value: &str) {
    fs::write(root().join(key), value).unwrap();
}
pub fn bundled(name: &str) -> std::io::Result<PathBuf> {
    Ok(root().join(name))
}

pub(crate) fn device_fingerprint() -> anyhow::Result<String> {
    let path = root().join("device");
    if !path.exists() {
        setting("device", &format!("mac-{}", uuid::Uuid::new_v4()))
    }
    Ok(fs::read_to_string(path)?)
}

pub(crate) fn os_version() -> String {
    "macOS 15.1".into()
}

pub(crate) fn send_account(
    url: &str,
    route: crate::account_http::Route,
    token: Option<&str>,
    body: Option<&[u8]>,
    _deadline: Option<std::time::Instant>,
) -> crate::account_http::Reply {
    use crate::account_http::{Failure, Route};
    use serde_json::json;
    use std::io::Write;
    let uri = url::Url::parse(url).unwrap();
    let primary = match uri.host_str().unwrap() {
        "vpn.zelya.ai" => true,
        "yg-vpn.juvymark1.workers.dev" => false,
        _ => panic!("unknown account host"),
    };
    assert_eq!(uri.scheme(), "https");
    let system = route == Route::System;
    let name = if system { "system" } else { "direct" };
    writeln!(
        fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(root().join("attempts"))
            .unwrap(),
        "{} {name} {}",
        uri.host_str().unwrap(),
        uri.path()
    )
    .unwrap();
    let mode = fs::read_to_string(root().join("network")).unwrap_or_default();
    let refused = |code| {
        Err(Failure {
            code,
            uploaded: false,
        })
    };
    match mode.as_str() {
        "legacy-fails" if !primary => return refused(-1003),
        "proxy-only" if !system => return refused(-1001),
        "backup-only" if primary => return refused(-1004),
        "direct-only" if system => return refused(-1004),
        "primary-proxy-failed" if primary => return refused(-1200),
        "auth-refused" => {
            return Ok((401, br#"{"error":{"code":"invalid_credentials"}}"#.to_vec()));
        }
        "gateway" => return Ok((401, b"<html>private-upstream</html>".to_vec())),
        "gateway-json" => return Ok((403, br#"{"message":"private-upstream"}"#.to_vec())),
        "gateway-bad-status" => return refused(-1000),
        "html" => return Ok((200, b"<html>private-upstream</html>".to_vec())),
        "no-receipt" | "sent-timeout" => {
            return Err(Failure {
                code: -1001,
                uploaded: true,
            });
        }
        "zero" => return Ok((204, vec![])),
        "sync-unavailable" if uri.path().ends_with("/client/sync") => return refused(-1004),
        m if m.starts_with("url-") => return refused(m[3..].parse().unwrap()),
        _ => {}
    }
    let json_body = |value| Ok((200, serde_json::to_vec(&value).unwrap()));
    if root().join("billing").exists() {
        return billing::serve(uri.path(), token, body, &mode);
    }
    match uri.path() {
        "/api/v1/auth/login" => {
            assert!(token.is_none());
            let request: serde_json::Value = serde_json::from_slice(body.unwrap()).unwrap();
            assert!(request["identifier"] == "local" && request["password"] == "fixture\"\\测试");
            assert!(request["clientType"] == "macos" && request["osVersion"] == "macOS 15.1");
            json_body(json!({"accessToken":"first","refreshToken":"second"}))
        }
        "/api/v1/client/sync" => {
            assert!(token == Some("first") && body.is_none());
            let payload = if root().join("partial").exists() {
                "bad"
            } else {
                "test.example:3000"
            };
            json_body(
                json!({"nodes":[],"subscriptions":[{"id":7,"rawYaml":payload}],"syncedAt":"now"}),
            )
        }
        "/api/v1/auth/logout" => {
            assert!(token == Some("first"));
            if root().join("deny-logout").exists() {
                return Ok((403, br#"{"error":{"code":"forbidden"}}"#.to_vec()));
            }
            json_body(json!({"ok":true}))
        }
        _ => panic!("unexpected route"),
    }
}

pub(crate) fn lookup_device(_: &str, _: &str) -> security_framework::base::Result<Vec<u8>> {
    Err(security_framework::base::Error::from_code(-25308))
}

pub(crate) const DEVICE_KEY: &str = "YGTestIsolatedNoExternalAccess";

#[path = "billing.rs"]
pub(crate) mod billing;
