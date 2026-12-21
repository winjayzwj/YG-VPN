//! Exercise authorisation plumbing only with private paths and inert commands.
use super::*;
use crate::{native, tun_tests::Rig};
use std::os::unix::net::UnixListener;
use std::thread;

fn ping_once(path: &Path) {
    let listener = UnixListener::bind(path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok((mut stream, _)) = listener.accept() {
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"action":"ping"})
            );
            writeln!(
                stream,
                "{}",
                json!({"ok":true,"version":"4","running":false})
            )
            .unwrap();
            return;
        }
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(4));
    }
}

#[test]
fn enable_refuses_unsafe_partial_and_wrong_installations_without_escalation() {
    let root = native::reset();
    assert!(system_path(EXEC).starts_with(&root));
    assert_eq!(
        command("/usr/bin/osascript").get_program(),
        "/usr/bin/python3"
    );
    assert!(enable().is_err());
    fs::write(system_path(EXEC), "fixture").unwrap();
    assert!(enable().unwrap_err().to_string().contains("不完整"));
    fs::write(system_path(PLIST), "<plist><dict/></plist>").unwrap();
    assert!(enable().unwrap_err().to_string().contains("不符"));
    fs::remove_file(system_path(EXEC)).unwrap();
    std::os::unix::fs::symlink(root.join("missing"), system_path(EXEC)).unwrap();
    assert!(enable().unwrap_err().to_string().contains("不安全"));
    assert!(!root.join("requested").exists());
}

#[test]
fn new_and_existing_service_actions_are_distinct_and_require_post_start_ping() {
    for installed in [true, false] {
        let root = native::reset();
        if installed {
            fs::write(system_path(EXEC), "installed fixture").unwrap();
            fs::write(system_path(PLIST), include_str!("../../helper.plist")).unwrap();
        } else {
            fs::write(root.join("yg-tunnel"), "signed test fixture").unwrap();
        }
        let requested = root.join("requested");
        let socket = system_path(SOCKET);
        native::setting("authorize", "yes");
        let server = thread::spawn(move || {
            let until = std::time::Instant::now() + Duration::from_secs(4);
            while !requested.exists() {
                if std::time::Instant::now() >= until {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            thread::sleep(Duration::from_millis(140));
            ping_once(&socket);
        });
        let result = enable();
        server.join().unwrap();
        result.unwrap();
        let script = fs::read_to_string(root.join("requested")).unwrap();
        assert_eq!(script.contains("/usr/bin/install"), !installed);
        assert!(!script.contains("system-proxy"));
    }
}

#[test]
fn active_or_unresponsive_helper_is_not_reinstalled() {
    let rig = Rig::new();
    assert!(enable().is_ok());
    native::setting("started", "yes");
    assert!(ready().is_err());
    assert!(!rig.root.join("requested").exists());
    assert_eq!(rig.counts(), (0, 0));
}

#[test]
fn denied_or_timed_out_authorization_never_reports_readiness() {
    let root = native::reset();
    fs::write(root.join("yg-tunnel"), "inert").unwrap();
    native::setting("team", "not set");
    assert!(enable().unwrap_err().to_string().contains("签名"));
    native::setting("team", "EXAMPLE");
    assert!(enable().unwrap_err().to_string().contains("取消"));
    native::setting("authorize", "yes");
    assert!(enable().unwrap_err().to_string().contains("尚未响应"));
}

#[test]
fn helper_framing_limits_and_cancel_before_dispatch() {
    for raw in [vec![b'a'; 65537], b"{}\n".to_vec(), b"{}\r".to_vec()] {
        let root = native::reset();
        let socket = root.join("helper");
        let server = UnixListener::bind(&socket).unwrap();
        let peer = thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            let mut command = String::new();
            BufReader::new(&stream).read_line(&mut command).unwrap();
            let _ = stream.write_all(&raw);
        });
        assert!(request(&socket, json!({"action":"ping"})).is_err());
        peer.join().unwrap();
    }
    let rig = Rig::new();
    let mut lease = Lease::new(rig.root.join("config"));
    let cancel = AtomicBool::new(true);
    assert!(
        lease
            .start(
                Path::new("inert"),
                &rig.root,
                &rig.root.join("ctl"),
                &cancel
            )
            .is_err()
    );
    assert!(
        lease
            .start(
                Path::new("inert"),
                &rig.root,
                &rig.root.join("x".repeat(120)),
                &cancel
            )
            .is_err()
    );
    assert!(!lease.active);
    assert_eq!(rig.counts(), (0, 0));
}

#[test]
fn empty_signing_identity_cannot_trigger_an_authorization_request() {
    let root = native::reset();
    fs::write(root.join("yg-tunnel"), "inert").unwrap();
    for id in ["", " ", "not set"] {
        native::setting("team", id);
        let error = enable().unwrap_err();
        assert!(error.to_string().contains("签名"));
        assert!(!root.join("requested").exists());
    }
}

#[test]
fn regular_files_and_linked_helper_paths_are_not_service_sockets() {
    let root = native::reset();
    let socket = system_path(SOCKET);
    fs::write(&socket, []).unwrap();
    assert!(ready().unwrap_err().to_string().contains("套接字"));
    fs::remove_file(&socket).unwrap();
    let target = root.join("other");
    let _listener = UnixListener::bind(&target).unwrap();
    std::os::unix::fs::symlink(target, socket).unwrap();
    assert!(ready().unwrap_err().to_string().contains("套接字"));
}
