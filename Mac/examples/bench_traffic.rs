//! Paired local measurement, with the same active connections and no TUN.
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};
use yg_vpn::{
    config::{Mode, Settings},
    engine::Session,
    profile::parse,
};
fn head(s: &mut TcpStream) -> Vec<u8> {
    let mut buf = vec![];
    while !buf.ends_with(b"\r\n\r\n") {
        let mut one = [0; 1];
        s.read_exact(&mut one).unwrap();
        buf.push(one[0]);
        assert!(buf.len() < 4096)
    }
    buf
}
fn main() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let node = parse(&format!("http://{}", upstream.local_addr().unwrap()), "")
        .unwrap()
        .remove(0);
    let alias = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../Vendor/Mihomo/yg-mihomo");
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut session = Session::local(
        &alias,
        &node,
        &Settings {
            mode: Mode::Local,
            port,
            ..Settings::default()
        },
    )
    .unwrap();
    let mut stream = session.traffic().unwrap();
    let mut keep = vec![];
    println!("connections,snapshot_ns,stream_ns");
    for count in [0, 50, 500] {
        while keep.len() < count {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c.write_all(b"CONNECT 127.0.0.1:19080 HTTP/1.1\r\nHost: 127.0.0.1:19080\r\n\r\n")
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut peer = loop {
                if let Ok((s, _)) = upstream.accept() {
                    break s;
                }
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_micros(50))
            };
            peer.set_nonblocking(false).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            assert!(head(&mut peer).starts_with(b"CONNECT "));
            peer.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
            assert!(head(&mut c).starts_with(b"HTTP/1.1 200"));
            c.write_all(b"x").unwrap();
            let mut b = [0];
            peer.read_exact(&mut b).unwrap();
            keep.push((c, peer));
        }
        // Both measurements exclude idle time between UI ticks. Include
        // local I/O and decoding. Do not time an empty poll as a sample.
        for i in 0..10 {
            thread::sleep(Duration::from_millis(1010));
            let now = Instant::now();
            let t = stream.poll().unwrap().unwrap();
            let stream_ns = now.elapsed().as_nanos();
            let now = Instant::now();
            let s = session.totals().unwrap();
            let snap_ns = now.elapsed().as_nanos();
            if i > 0 {
                assert_eq!((t.download, t.upload), (s.download, s.upload));
                assert!(t.upload >= count as u64);
                println!("{count},{snap_ns},{stream_ns}");
            }
        }
    }
    drop(keep);
    session.stop().unwrap()
}
