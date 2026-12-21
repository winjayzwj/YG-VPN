//! A private Unix helper and control socket. Nothing here creates an interface,
//! installs a daemon, contacts a network endpoint or consumes user data.
use crate::{
    config::{Mode, Settings},
    engine::{Session, Verification},
    helper, native,
    profile::{self, Proxy},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    os::unix::{
        fs::MetadataExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

#[derive(Default)]
pub(crate) struct Seen {
    pub starts: usize,
    pub stops: usize,
    pub config: PathBuf,
    pub controls: Vec<String>,
    pub rejected: bool,
}

pub(crate) struct Rig {
    pub root: PathBuf,
    pub seen: Arc<Mutex<Seen>>,
    done: Arc<AtomicBool>,
    server: Option<thread::JoinHandle<()>>,
}
fn value(root: &Path, name: &str, fallback: &str) -> String {
    fs::read_to_string(root.join(name)).unwrap_or_else(|_| fallback.into())
}

fn accept(listener: &UnixListener) -> Option<UnixStream> {
    match listener.accept() {
        Ok((s, _)) => {
            s.set_nonblocking(false).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            Some(s)
        }
        Err(e) if e.kind() == ErrorKind::WouldBlock => None,
        Err(e) => panic!("test socket failed: {e}"),
    }
}

fn control(root: &Path, stream: UnixStream, seen: &mut Seen) {
    let mut read = BufReader::new(&stream);
    let mut first = String::new();
    read.read_line(&mut first).unwrap();
    let method = first.trim().strip_suffix(" HTTP/1.0").unwrap();
    let mut size = 0;
    for line in read.by_ref().lines() {
        let line = line.unwrap();
        if line.is_empty() {
            break;
        }
        if let Some(s) = line.strip_prefix("Content-Length: ") {
            size = s.parse().unwrap()
        }
    }
    let mut body = vec![0u8; size];
    read.read_exact(&mut body).unwrap();
    seen.controls.push(method.to_owned());
    let mut code = 200;
    let payload = match method {
        "GET /configs" => {
            assert!(
                !seen.config.exists(),
                "startup configuration was not unlinked"
            );
            json!({"tun":{"enable":!root.join("unready").exists(),"device":value(root,"claimed","utun9")},
                "allow-lan":false,"mixed-port":if root.join("extra-port").exists(){8080}else{0},
                "mode":value(root,"mode","rule")})
        }
        "GET /traffic" => {
            // Compatibility fallback is exercised using GET /connections.
            code = 404;
            Value::Null
        }
        "GET /connections" if root.join("stats-down").exists() => {
            code = 503;
            Value::Null
        }
        "GET /connections" => json!({"uploadTotal":42,"downloadTotal":96}),
        "PUT /proxies/YG-GUARD" => {
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"name":"REJECT"})
            );
            if !root.join("ignore-reject").exists() {
                seen.rejected = true;
            }
            Value::Null
        }
        "DELETE /connections" => {
            if root.join("cannot-purge").exists() {
                code = 500;
            }
            Value::Null
        }
        "GET /proxies/YG-GUARD" if root.join("unreadable-selector").exists() => {
            code = 503;
            Value::Null
        }
        "GET /proxies/YG-GUARD" => json!({"now":if seen.rejected {"REJECT"}else{"YG-EXIT"}}),
        _ => panic!("unexpected control action {method}"),
    };
    let _ = write!(
        &stream,
        "HTTP/1.0 {code} Test\r\nConnection: close\r\n\r\n{payload}"
    );
}

impl Rig {
    pub fn new() -> Self {
        let root = native::reset();
        let listener = UnixListener::bind(native::system_path(helper::SOCKET)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Seen::default()));
        let (end, state, dir) = (done.clone(), seen.clone(), root.clone());
        let server = thread::spawn(move || {
            let mut ctl: Option<UnixListener> = None;
            let started = dir.join("started");
            while !end.load(Ordering::Acquire) {
                if let Some(stream) = accept(&listener) {
                    let mut raw = String::new();
                    BufReader::new(&stream).read_line(&mut raw).unwrap();
                    let req: Value = serde_json::from_str(&raw).unwrap();
                    let mut obs = state.lock().unwrap();
                    let running = started.exists();
                    let foreign = dir.join("foreign").exists();
                    let owner = if foreign {
                        process::id() + 1
                    } else {
                        process::id()
                    };
                    let status = |cfg: &Path| json!({"ok":true,"pid":42,"configPath":cfg,"ownerPid":owner,"running":true});
                    let reply = match req["action"].as_str().unwrap() {
                        "ping" => {
                            json!({"ok":true,"version":value(&dir,"version","4"),"running":running})
                        }
                        "status" if running => status(&obs.config),
                        "status" => json!({"ok":true,"running":false}),
                        "start" => {
                            assert!(
                                !running
                                    && req["ifIdle"] == true
                                    && req["ownerPid"] == process::id()
                            );
                            let file = PathBuf::from(req["configPath"].as_str().unwrap());
                            let work = PathBuf::from(req["workDir"].as_str().unwrap());
                            let socket = PathBuf::from(req["controlSocket"].as_str().unwrap());
                            assert!(
                                work.starts_with(&dir) && file.parent() == Some(work.as_path())
                            );
                            assert_eq!(socket, work.join("c"));
                            assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
                            assert_eq!(work.metadata().unwrap().mode() & 0o777, 0o700);
                            let cfg: Value =
                                serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
                            assert!(cfg["tun"]["enable"] == true && cfg["allow-lan"] == false);
                            obs.config = file;
                            obs.starts += 1;
                            obs.rejected = false;
                            let incoming = UnixListener::bind(socket).unwrap();
                            incoming.set_nonblocking(true).unwrap();
                            ctl = Some(incoming);
                            fs::write(&started, []).unwrap();
                            if dir.join("dropped-reply").exists() {
                                continue;
                            }
                            status(&obs.config)
                        }
                        "stop" => {
                            assert!(
                                !foreign && req["ownerPid"] == owner && req["expectedPid"] == 42
                            );
                            assert_eq!(req["configPath"], json!(obs.config));
                            if dir.join("refuse-stop").exists() {
                                status(&obs.config)
                            } else {
                                obs.stops += 1;
                                fs::remove_file(&started).unwrap();
                                ctl = None;
                                json!({"ok":true,"running":false})
                            }
                        }
                        other => panic!("unexpected helper action: {other}"),
                    };
                    let _ = writeln!(&stream, "{reply}");
                } else if let Some(stream) = ctl.as_ref().and_then(accept) {
                    control(&dir, stream, &mut state.lock().unwrap());
                } else {
                    thread::sleep(Duration::from_millis(1));
                }
            }
        });
        Self {
            root,
            seen,
            done,
            server: Some(server),
        }
    }
    pub fn counts(&self) -> (usize, usize) {
        let s = self.seen.lock().unwrap();
        (s.starts, s.stops)
    }
    fn clean(&self) {
        let state = self.seen.lock().unwrap();
        assert_eq!(state.starts, state.stops);
        assert!(!self.root.join("started").exists());
        if state.starts > 0 {
            assert!(!state.config.exists());
            assert!(!state.config.parent().unwrap().exists());
        }
    }
}
impl Drop for Rig {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(server) = self.server.take() {
            let joined = server.join();
            if !thread::panicking() {
                joined.unwrap();
            }
        }
    }
}
pub(crate) fn node(pinned: bool) -> Proxy {
    let mut node = profile::parse("127.0.0.1:1080", "fixture")
        .unwrap()
        .remove(0);
    node.expected = pinned.then(|| "8.8.4.4".parse().unwrap());
    node
}
pub(crate) fn settings(mode: Mode) -> Settings {
    Settings {
        mode,
        apps: vec!["Safari".to_owned()],
        ..Default::default()
    }
}
fn connect(mode: Mode, pinned: bool) -> anyhow::Result<(Session, Verification)> {
    Session::connect(
        &node(pinned),
        &settings(mode),
        &AtomicBool::new(false),
        |_| {},
    )
}

#[test]
fn tun_start_and_cleanup_cover_each_mode_and_both_protocols() {
    for (mode, protocol) in [(Mode::Global, "4"), (Mode::Apps, "3")] {
        let rig = Rig::new();
        native::setting("version", protocol);
        native::setting("2606:4700:4700::1111", "none");
        let (mut session, status) = connect(mode, true).unwrap();
        let Verification::Online(report) = status else {
            panic!("expected successful start")
        };
        assert_eq!(session.device, "utun9");
        assert_eq!(report.ip, node(true).expected.unwrap());
        assert!(session.port.is_none() && session.routes_ok().is_ok());
        if mode == Mode::Apps {
            assert!(session.verify(None, &AtomicBool::new(false)).is_err());
        }
        assert_eq!(rig.counts(), (1, 0));
        session.stop().unwrap();
        session.stop().unwrap();
        drop(session);
        rig.clean();
    }
}

#[test]
fn tun_start_never_proceeds_after_a_cancelled_stage() {
    for (stage, expected_starts) in [
        ("预检节点出口", 0),
        ("正在建立隧道", 0),
        ("正在核对公网 IP", 1),
    ] {
        let rig = Rig::new();
        let cancel = AtomicBool::new(false);
        let status = Session::connect(&node(true), &settings(Mode::Global), &cancel, |name| {
            if name == stage {
                cancel.store(true, Ordering::Release);
            }
        });
        assert!(status.is_err());
        assert_eq!(rig.counts(), (expected_starts, expected_starts), "{stage}");
        rig.clean();
    }
}

#[test]
fn preflight_rejects_occupied_services_bad_routes_and_lost_start_replies() {
    for (key, value, starts) in [
        ("proxy", "<dictionary> {\nHTTPEnable : 1\n}", 0),
        ("proxy", "fail", 0),
        ("version", "99", 0),
        ("local-first", "1.1.1.1", 0),
        ("before", "unknown", 0),
        ("208.67.222.222", "en0", 1),
        ("2606:4700:4700::1111", "unknown", 1),
        ("dropped-reply", "yes", 1),
        ("extra-port", "yes", 1),
        ("mode", "direct", 1),
    ] {
        let rig = Rig::new();
        native::setting(key, value);
        assert!(connect(Mode::Global, true).is_err(), "{key} {value}");
        assert_eq!(rig.counts(), (starts, starts));
        rig.clean();
    }
}

#[test]
fn fixed_exit_blocks_conflicts_and_does_not_claim_success_on_unconfirmed_reject() {
    for fail in [None, Some("ignore-reject"), Some("cannot-purge")] {
        let rig = Rig::new();
        native::setting("tun-second", "1.1.1.1");
        if let Some(key) = fail {
            native::setting(key, "1");
        }
        let started = connect(Mode::Global, true);
        if fail.is_some() {
            assert!(started.is_err());
        } else {
            let (session, status) = started.unwrap();
            assert!(matches!(status, Verification::Blocked(_)));
            assert!(session.blocked().unwrap());
            let actions = rig.seen.lock().unwrap().controls.clone();
            assert!(actions.windows(3).any(|a| a
                == [
                    "PUT /proxies/YG-GUARD",
                    "DELETE /connections",
                    "GET /proxies/YG-GUARD"
                ]));
        }
        rig.clean();
    }
}

#[test]
fn incomplete_proxy_reports_must_not_authorize_a_tun() {
    for malformed in [
        "",
        "incomplete",
        "<dictionary> {\nHTTPEnable : 0",
        "<dictionary> {\nSOCKSEnable : unknown\n}",
        "<dictionary> {\nHTTPEnable 1\n}",
        "<dictionary> {\nProxyAutoConfigEnable = 1\n}",
    ] {
        let rig = Rig::new();
        native::setting("proxy", malformed);
        assert!(
            crate::engine::proxy_in_use().is_err(),
            "unexpectedly trusted {malformed:?}"
        );
        assert!(connect(Mode::Global, true).is_err());
        assert_eq!(rig.counts(), (0, 0));
    }
}

#[test]
fn cancellation_during_readiness_releases_the_lease_without_waiting_for_timeout() {
    let rig = Rig::new();
    native::setting("unready", "yes");
    let seen = rig.seen.clone();
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    let trigger = thread::spawn(move || {
        let start = std::time::Instant::now();
        while seen.lock().unwrap().controls.is_empty() {
            assert!(start.elapsed() < Duration::from_secs(6));
            thread::sleep(Duration::from_millis(1));
        }
        flag.store(true, Ordering::Release);
    });
    let cancelled_session =
        Session::connect(&node(true), &settings(Mode::Global), &cancelled, |_| {});
    trigger.join().unwrap();
    assert_eq!(cancelled_session.err().unwrap().to_string(), "已取消连接");
    assert_eq!(rig.counts(), (1, 1));
    rig.clean();
}

#[test]
fn failed_stop_preserves_identity_until_teardown_is_confirmed() {
    let rig = Rig::new();
    let (mut s, _) = connect(Mode::Global, true).unwrap();
    native::setting("refuse-stop", "yes");
    assert!(s.stop().is_err());
    assert_eq!(rig.counts(), (1, 0));
    fs::remove_file(rig.root.join("refuse-stop")).unwrap();
    s.stop().unwrap();
    drop(s);
    rig.clean();
}

#[test]
fn selector_loss_and_foreign_replacement_are_distinct_from_a_dead_core() {
    let rig = Rig::new();
    let (mut s, _) = connect(Mode::Global, true).unwrap();
    assert!(!s.exited().unwrap());
    native::setting("foreign", "yes");
    assert!(s.exited().is_err());
    assert!(
        s.routes_ok().is_err(),
        "the same route can belong to a different owner"
    );
    assert!(s.verify(None, &AtomicBool::new(false)).is_err());
    assert!(
        !rig.seen.lock().unwrap().rejected,
        "do not touch a replacement"
    );
    s.stop().unwrap();
    assert_eq!(rig.counts(), (1, 0));
    assert!(rig.root.join("started").exists());
    assert!(s.exited().unwrap());
}

#[test]
fn partial_detection_does_not_certify_and_no_detection_blocks() {
    let rig = Rig::new();
    native::setting("tun-first", "fail");
    let (mut s, result) = connect(Mode::Global, true).unwrap();
    let Verification::Online(partial) = result else {
        panic!("one valid report remains usable")
    };
    assert_eq!(partial.sites, [None, Some(partial.ip)]);
    assert!(!partial.consistent(Some(partial.ip), true, Duration::ZERO));
    native::setting("tun-second", "fail");
    assert!(matches!(
        s.verify(None, &AtomicBool::new(false)),
        Ok(Verification::Blocked(_))
    ));
    assert!(s.blocked().unwrap());
    drop(s);
    rig.clean();
}

#[test]
fn successful_old_observations_cannot_revive_a_rejected_or_cancelled_session() {
    let rig = Rig::new();
    let (mut session, _) = connect(Mode::Global, true).unwrap();
    assert!(session.verify(None, &AtomicBool::new(true)).is_err());
    session.block().unwrap();
    rig.seen.lock().unwrap().rejected = false;
    assert!(matches!(
        session.verify(None, &AtomicBool::new(false)),
        Ok(Verification::Blocked(_))
    ));
    assert!(session.blocked().unwrap());
    native::setting("unreadable-selector", "yes");
    assert!(
        session.keep_blocked().is_err(),
        "unreadable selector is not confirmation"
    );
    drop(session);
    rig.clean();
}

#[test]
fn persistent_unreadiness_and_unchanged_or_unowned_devices_are_rejected() {
    for (key, value) in [
        ("unready", "yes"),
        ("claimed", "utun11"),
        ("before", "utun9"),
    ] {
        let rig = Rig::new();
        native::setting(key, value);
        let err = connect(Mode::Global, true).err().unwrap();
        assert_eq!(
            err.downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            (key == "unready").then_some(ErrorKind::TimedOut),
            "{key}"
        );
        assert!(
            err.to_string()
                .contains(if key == "unready" { "超时" } else { "路由" })
        );
        assert_eq!(rig.counts(), (1, 1));
        rig.clean();
    }
}

#[test]
fn bundled_core_and_guard_are_resolved_inside_the_same_test_bundle() {
    let root = native::reset();
    let binary = crate::engine::core_path().unwrap().canonicalize().unwrap();
    let bundled = root.join("yg-mihomo");
    std::os::unix::fs::symlink(&binary, &bundled).unwrap();
    assert_eq!(crate::engine::core_path().unwrap(), bundled);
    fs::write(root.join("yg-guard"), "not executable").unwrap();
    let mut local = settings(Mode::Local);
    local.port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    assert!(Session::local(&binary, &node(false), &local).is_err());
    assert!(std::net::TcpStream::connect(("127.0.0.1", local.port)).is_err());
}

#[test]
fn a_reject_selector_alone_does_not_prove_that_the_rules_are_active() {
    let rig = Rig::new();
    let (mut s, _) = connect(Mode::Global, true).unwrap();
    s.block().unwrap();
    assert!(s.blocked().unwrap());
    native::setting("mode", "direct");
    assert!(
        !s.blocked().unwrap_or(false),
        "the controller is no longer applying the rule set"
    );
    assert!(s.keep_blocked().is_err());
    drop(s);
    rig.clean();
}

#[test]
fn a_stale_success_cannot_certify_a_changed_selector_or_runtime_mode() {
    for selector in [true, false] {
        let rig = Rig::new();
        let (mut s, _) = connect(Mode::Global, true).unwrap();
        if selector {
            rig.seen.lock().unwrap().rejected = true;
        } else {
            native::setting("mode", "direct");
        }
        let verdict = s.verify(None, &AtomicBool::new(false));
        if selector {
            assert!(matches!(verdict, Ok(Verification::Blocked(_))));
        } else {
            assert!(verdict.is_err());
        }
        drop(s);
        rig.clean();
    }
}
