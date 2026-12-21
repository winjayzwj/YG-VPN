use serde_json::json;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    thread,
    time::Duration,
};
use yg_vpn::{
    config::{Mode, Settings, compile},
    engine::{Session, check_routes, system_proxy, validate_core, verify_ip},
    profile::parse,
};

fn core() -> PathBuf {
    let sibling = std::env::current_exe().unwrap().with_file_name("yg-mihomo");
    if sibling.is_file() {
        return sibling;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../Vendor/Mihomo/yg-mihomo")
}

fn local_settings() -> Settings {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    Settings {
        mode: Mode::Local,
        port: listener.local_addr().unwrap().port(),
        ..Default::default()
    }
}

#[test]
fn strict_routing_requires_all_relevant_families_on_the_new_tun() {
    assert!(check_routes("utun8", Some("utun8"), "utun8").is_ok());
    assert!(check_routes("utun8", None, "utun8").is_ok());
    for (v4, v6, own) in [
        ("en0", "utun8", "utun8"),
        ("utun8", "en1", "utun8"),
        ("utun8", "utun8", "utun7"),
        ("", "", ""),
        ("utun", "utun", "utun"),
    ] {
        assert!(check_routes(v4, Some(v6), own).is_err());
    }
    for s in [
        "HTTPEnable : 1",
        "SOCKSEnable : 1",
        "HTTPSEnable : 1",
        "ProxyAutoConfigEnable : 1",
        "ProxyAutoDiscoveryEnable : 1",
    ] {
        assert!(system_proxy(s))
    }
    assert!(!system_proxy(
        "HTTPEnable : 0\nHTTPPort : 7890\nHTTPProxy : 127.0.0.1"
    ));
}
#[test]
fn pin_mismatch_and_malformed_responses_are_never_accepted() {
    let pin = Some("8.8.4.4".parse().unwrap());
    assert!(verify_ip(" 8.8.4.4\n", pin).is_ok());
    for body in ["8.8.8.8", "127.0.0.1", "<html>", "8.8.4.4\n8.8.4.4", ""] {
        assert!(verify_ip(body, pin).is_err())
    }
    assert!(verify_ip("192.168.1.1", None).is_err());
}
#[test]
fn shipped_mihomo_parses_every_mode_without_opening_a_tun() {
    for proxy in [
        "https://example.test:443",
        "http://example.test:3128",
        "socks5://example.test:1080",
    ] {
        let node = parse(proxy, "").unwrap().remove(0);
        for mode in [Mode::Global, Mode::Apps, Mode::Local] {
            let settings = Settings {
                mode,
                apps: vec!["Safari".into(), "Google Chrome".into()],
                ..Settings::default()
            };
            let cfg = compile(&node, &settings).unwrap();
            validate_core(&core(), &cfg)
                .unwrap_or_else(|e| panic!("config {mode:?} {} · {e}", node.kind()))
        }
    }
    assert!(validate_core(&core(), &json!({"rules":["NOT-A-RULE,a,EXIT"]})).is_err());
}

// A loopback SOCKS proxy validates RFC1929, then acts as an HTTP origin.
// No external DNS, test accounts, root access or system routes are needed.
fn serve(listener: TcpListener, accept: bool) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let start = std::time::Instant::now();
        let mut client = loop {
            if let Ok((s, _)) = listener.accept() {
                break s;
            }
            assert!(
                start.elapsed() < Duration::from_secs(6),
                "no connection to local SOCKS"
            );
            thread::sleep(Duration::from_millis(10))
        };
        client.set_nonblocking(false).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        fn read(c: &mut TcpStream, n: usize) -> Vec<u8> {
            let mut v = vec![0; n];
            c.read_exact(&mut v).unwrap();
            v
        }
        let hello = read(&mut client, 2);
        assert_eq!(hello[0], 5);
        assert!(read(&mut client, hello[1] as usize).contains(&2));
        client.write_all(&[5, 2]).unwrap();
        let auth = read(&mut client, 2);
        assert_eq!(auth[0], 1);
        assert_eq!(read(&mut client, auth[1] as usize), b"demo");
        let n = read(&mut client, 1)[0] as usize;
        assert_eq!(read(&mut client, n), b"pass");
        client.write_all(&[1, if accept { 0 } else { 1 }]).unwrap();
        if !accept {
            return;
        }
        let info = read(&mut client, 4);
        assert_eq!(info[1], 1);
        let n = match info[3] {
            1 => 4,
            3 => read(&mut client, 1)[0] as usize,
            4 => 16,
            _ => panic!(),
        };
        read(&mut client, n + 2);
        client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).unwrap();
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            request.push(read(&mut client, 1)[0] as char);
            assert!(request.len() < 4096)
        }
        assert!(request.starts_with("GET /check "));
        client
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nconfirmed",
            )
            .unwrap();
    })
}
#[test]
fn real_socks_forwarding_rejection_counters_and_shutdown() {
    for accept in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = serve(listener, accept);
        let node = parse(&format!("socks5://demo:pass@{addr}"), "test")
            .unwrap()
            .remove(0);
        let ss = local_settings();
        let mut session = Session::local(&core(), &node, &ss).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", ss.port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(b"GET http://127.0.0.1:17001/check HTTP/1.1\r\nHost: 127.0.0.1:17001\r\nConnection: close\r\n\r\n").unwrap();
        let mut s = String::new();
        let _ = client.read_to_string(&mut s);
        server.join().unwrap();
        assert_eq!(s.contains("confirmed"), accept);
        if accept {
            let traffic = session.totals().unwrap();
            assert!(traffic.download >= 9 && traffic.upload > 0)
        }
        assert!(Session::local(&core(), &node, &ss).is_err());
        session.stop().unwrap();
        session.stop().unwrap();
        assert!(TcpStream::connect(("127.0.0.1", ss.port)).is_err());
    }
}

#[test]
fn pinned_sessions_can_block_traffic_without_removing_the_listener() {
    let mut node = parse("127.0.0.1:9001", "exit").unwrap().remove(0);
    node.expected = Some("8.8.8.8".parse().unwrap());
    let settings = local_settings();
    let port = settings.port;
    let mut session = Session::local(&core(), &node, &settings).unwrap();
    assert!(!session.blocked().unwrap());
    session.block().unwrap();
    assert!(session.blocked().unwrap());
    assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
    session.stop().unwrap()
}

#[test]
fn blocked_egress_stops_new_connections_at_the_core() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut node = parse(
        &format!("socks5://{}", upstream.local_addr().unwrap()),
        "exit",
    )
    .unwrap()
    .remove(0);
    node.expected = Some("1.1.1.1".parse().unwrap());
    let settings = local_settings();
    let port = settings.port;
    let mut session = Session::local(&core(), &node, &settings).unwrap();
    session.block().unwrap();
    let direct = TcpListener::bind("127.0.0.1:0").unwrap();
    direct.set_nonblocking(true).unwrap();
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let target = direct.local_addr().unwrap();
    write!(
        client,
        "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut body = Vec::new();
    let _ = client.read_to_end(&mut body);
    assert!(!body.starts_with(b"HTTP/1.1 200"));
    assert!(upstream.accept().is_err(), "blocked traffic reached proxy");
    assert!(
        direct.accept().is_err(),
        "blocked traffic fell back to direct"
    );
    session.stop().unwrap()
}
#[test]
fn wireguard_with_ip_pin_and_single_process_rules_are_accepted_by_the_core() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let source = format!(
        "[Interface]\nAddress=10.5.0.2/32\nPrivateKey={}\n[Peer]\nAllowedIPs=0.0.0.0/0\nPublicKey={}\nEndpoint=192.0.2.90:51820",
        STANDARD.encode([1; 32]),
        STANDARD.encode([2; 32])
    );
    let mut p = parse(&source, "loop").unwrap().remove(0);
    p.expected = Some("8.8.8.8".parse().unwrap());
    for mode in [Mode::Local, Mode::Apps, Mode::Global] {
        let s = Settings {
            mode,
            apps: vec!["Safari".into()],
            ..Default::default()
        };
        validate_core(&core(), &compile(&p, &s).unwrap()).unwrap()
    }
}

#[test]
fn restart_stress_reuses_port_and_recovers_after_core_exit() {
    use std::process::Command;
    let n = parse("socks5://127.0.0.1:1080", "stress")
        .unwrap()
        .remove(0);
    let s = local_settings();
    let port = s.port;
    for i in 0..15 {
        let mut session = Session::local(&core(), &n, &s).unwrap();
        assert!(session.totals().is_ok());
        if i % 5 == 1 {
            // Only signal the listener just created by this test. Check the
            // process executable and its ancestry before simulating a crash.
            let owner = Command::new("/usr/sbin/lsof")
                .args([
                    "-nP",
                    "-a",
                    "-t",
                    &format!("-iTCP@127.0.0.1:{port}"),
                    "-sTCP:LISTEN",
                ])
                .output()
                .unwrap();
            let pid = std::str::from_utf8(&owner.stdout)
                .unwrap()
                .trim()
                .parse::<u32>()
                .unwrap();
            let info = |id: u32, what: &str| {
                let output = Command::new("/bin/ps")
                    .args(["-p", &id.to_string(), "-o", what])
                    .output()
                    .unwrap();
                String::from_utf8(output.stdout).unwrap().trim().to_owned()
            };
            assert!(info(pid, "comm=").ends_with("yg-mihomo"));
            let mut parent = info(pid, "ppid=").parse::<u32>().unwrap();
            if parent != std::process::id() {
                assert!(info(parent, "comm=").ends_with("yg-guard"));
                parent = info(parent, "ppid=").parse().unwrap();
            }
            assert_eq!(parent, std::process::id());
            assert!(
                Command::new("/bin/kill")
                    .args(["-KILL", &pid.to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            for _ in 0..100 {
                if session.totals().is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(10))
            }
            assert!(session.totals().is_err())
        }
        session.stop().unwrap();
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    }
}

#[test]
fn authenticated_http_connect_forwards_over_the_configured_proxy() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    fn read_head(s: &mut TcpStream) -> String {
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut result = Vec::new();
        while !result.ends_with(b"\r\n\r\n") {
            let mut buf = [0; 1];
            s.read_exact(&mut buf).unwrap();
            result.push(buf[0]);
            assert!(result.len() < 8192);
        }
        String::from_utf8(result).unwrap()
    }
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let dest = TcpListener::bind("127.0.0.1:0").unwrap();
    dest.set_nonblocking(true).unwrap();
    let target = dest.local_addr().unwrap();
    let mut n = parse(
        &format!("http://fixture:dummy@{}", upstream.local_addr().unwrap()),
        "http",
    )
    .unwrap()
    .remove(0);
    n.expected = Some("8.8.4.4".parse().unwrap());
    let s = local_settings();
    let port = s.port;
    let mut session = Session::local(&core(), &n, &s).unwrap();
    let server = thread::spawn(move || {
        upstream.set_nonblocking(true).unwrap();
        let start = std::time::Instant::now();
        let mut channel = loop {
            if let Ok((stream, _)) = upstream.accept() {
                break stream;
            }
            assert!(
                start.elapsed() < Duration::from_secs(4),
                "no connection at the HTTP upstream"
            );
            thread::sleep(Duration::from_millis(8));
        };
        channel.set_nonblocking(false).unwrap();
        let headers = read_head(&mut channel);
        assert!(headers.starts_with(&format!("CONNECT {target} ")));
        let encoded = STANDARD.encode("fixture:dummy");
        assert!(
            headers
                .lines()
                .any(|v| v.eq_ignore_ascii_case(&format!("proxy-authorization: Basic {encoded}")))
        );
        channel
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        let mut ping = [0; 4];
        channel.read_exact(&mut ping).unwrap();
        assert_eq!(&ping, b"ping");
        channel.write_all(b"pong").unwrap();
        channel
    });
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        client,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )
    .unwrap();
    assert!(read_head(&mut client).contains("200"));
    client.write_all(b"ping").unwrap();
    let mut pong = [0; 4];
    client.read_exact(&mut pong).unwrap();
    let mut peer = server.join().unwrap();
    assert_eq!(&pong, b"pong");
    assert!(dest.accept().is_err());
    // An upload may already be in flight. Both ends must close, not just
    // reject the next CONNECT. A timeout is not proof of disconnection.
    session.block().unwrap();
    for stream in [&mut peer, &mut client] {
        let read = stream.read(&mut [0]);
        assert!(
            matches!(read, Ok(0))
                || matches!(read, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "existing connection survived the block: {read:?}"
        );
    }
    assert!(session.blocked().unwrap());
    session.stop().unwrap()
}

#[test]
fn stream_samples_match_the_snapshot_and_stop_with_the_core() {
    let node = parse("socks5://127.0.0.1:1080", "loop").unwrap().remove(0);
    let mut session = Session::local(&core(), &node, &local_settings()).unwrap();
    let mut stream = session.traffic().unwrap();
    let start = std::time::Instant::now();
    let frames = loop {
        if let Some(v) = stream.poll().unwrap() {
            break v;
        }
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "no traffic samples"
        );
        thread::sleep(Duration::from_millis(30))
    };
    let snapshot = session.totals().unwrap();
    assert_eq!(
        (frames.upload, frames.download),
        (snapshot.upload, snapshot.download)
    );
    assert!(stream.poll().unwrap().is_none());
    session.stop().unwrap();
    assert!(stream.poll().is_err())
}

#[test]
fn local_proxy_cannot_forward_to_itself_through_a_mapped_ipv4_address() {
    let settings = local_settings();
    for host in [
        "127.0.0.1",
        "localhost",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "[::ffff:7f00:1]",
    ] {
        let node = parse(&format!("{host}:{}", settings.port), "")
            .unwrap()
            .remove(0);
        let started = Session::local(&core(), &node, &settings);
        assert!(
            started.is_err_and(|e| e.to_string().contains("自身")),
            "{host}"
        );
    }
    assert!(
        Session::local(
            &core(),
            &parse("example.test:1080", "").unwrap()[0],
            &Settings::default()
        )
        .is_err()
    );
}
