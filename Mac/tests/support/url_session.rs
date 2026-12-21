//! Run genuine Foundation tasks against a private loopback-only HTTP server.
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
};

fn one_response(response: Vec<u8>, body: Option<&[u8]>) -> (Reply, String, Vec<u8>) {
    exchange(response, |url| {
        send(url, Route::Direct, Some("synthetic"), body, None)
    })
}

fn exchange(response: Vec<u8>, request: impl FnOnce(&str) -> Reply) -> (Reply, String, Vec<u8>) {
    let socket = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://{}/api/v1/auth/login", socket.local_addr().unwrap());
    let server = thread::spawn(move || {
        socket.set_nonblocking(true).unwrap();
        let start = std::time::Instant::now();
        let (mut conn, _) = loop {
            if let Ok(conn) = socket.accept() {
                break conn;
            }
            assert!(
                start.elapsed() < Duration::from_secs(4),
                "no local connection"
            );
            thread::sleep(Duration::from_millis(5))
        };
        conn.set_nonblocking(false).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut read = BufReader::new(&conn);
        let mut headers = String::new();
        let mut size = 0;
        loop {
            let mut line = String::new();
            if read.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
            if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                size = n.trim().parse().unwrap()
            }
            headers.push_str(&line);
        }
        let mut data = vec![0; size];
        read.read_exact(&mut data).unwrap();
        let _ = conn.write_all(&response);
        (headers, data)
    });
    let reply = request(&url);
    let (headers, data) = server.join().unwrap();
    (reply, headers, data)
}
#[test]
fn foundation_sends_real_json_and_authorization_on_loopback() {
    let body = serde_json::to_vec(&serde_json::json!({"text":"本地\"\\\n"})).unwrap();
    for input in [None, Some(body.as_slice())] {
        let (reply, headers, received) = one_response(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
            input,
        );
        assert_eq!(reply.unwrap(), (200, b"{}".to_vec()));
        let headers = headers.to_ascii_lowercase();
        assert!(headers.starts_with(if input.is_some() { "post " } else { "get " }));
        assert!(headers.contains("authorization: bearer synthetic"));
        assert!(headers.contains("accept: application/json"));
        if input.is_some() {
            assert!(headers.contains("content-type: application/json; charset=utf-8"))
        }
        assert_eq!(received, input.unwrap_or_default())
    }
}
#[test]
fn foundation_does_not_follow_redirects_or_repeat_a_lost_login() {
    let payload = Some(b"{}".as_slice());
    let (result,_,_)=one_response(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),payload);
    assert_eq!(result.unwrap().0, 307);
    let (lost, _, data) = one_response(Vec::new(), payload);
    assert_eq!(data, b"{}");
    let failure = lost.unwrap_err();
    assert!(
        failure.uploaded,
        "a submitted POST must not be replayed: {failure:?}"
    );
}

#[test]
fn traffic_post_uses_json_bearer_and_a_shared_deadline_on_loopback() {
    let body = br#"{"nodeId":"jp-1","rxDelta":30,"txDelta":70}"#;
    let (reply, headers, received) = exchange(
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        |url| {
            let endpoint = url.replace("auth/login", "client/traffic");
            let post = |until| {
                send(
                    &endpoint,
                    Route::Direct,
                    Some("synthetic"),
                    Some(body),
                    Some(until),
                )
            };
            let failure = post(Instant::now()).unwrap_err();
            assert!(!failure.uploaded);
            post(Instant::now() + Duration::from_secs(4))
        },
    );
    assert_eq!(reply.unwrap().0, 200);
    let headers = headers.to_ascii_lowercase();
    assert!(headers.starts_with("post /api/v1/client/traffic "));
    assert!(headers.contains("authorization: bearer synthetic"));
    assert!(headers.contains("content-type: application/json"));
    assert_eq!(received, body);
}
#[test]
fn session_configuration_matches_direct_and_system_swift_routes() {
    for (route, request, resource) in [(Route::Direct, 8., 12.), (Route::System, 5., 10.)] {
        let c = session_config(route);
        assert_eq!(c.timeoutIntervalForRequest(), request);
        assert_eq!(c.timeoutIntervalForResource(), resource);
        assert!(
            !c.waitsForConnectivity() && c.URLCache().is_none() && c.HTTPCookieStorage().is_none()
        );
        if route == Route::Direct {
            assert!(c.connectionProxyDictionary().is_some_and(|v| v.is_empty()))
        } else {
            assert!(c.connectionProxyDictionary().is_none())
        }
    }
}
#[test]
fn streamed_response_is_bounded() {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        LIMIT + 1
    )
    .into_bytes();
    response.resize(response.len() + LIMIT + 1, b'x');
    let (result, _, _) = one_response(response, None);
    assert_eq!(result.unwrap_err().code, -1103)
}

// A login has no previous credential. The shared native client must not add
// ambient Authorization/Cookie headers from other requests on the Mac.
#[test]
fn first_login_sends_only_the_supplied_body_without_authorization() {
    let body = br#"{"identifier":"offline","password":"fixture"}"#;
    let (reply, headers, received) = exchange(
        b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        |url| send(url, Route::Direct, None, Some(body), None),
    );
    assert_eq!(reply.unwrap(), (401, b"{}".to_vec()));
    let headers = headers.to_ascii_lowercase();
    assert!(headers.starts_with("post /api/v1/auth/login "));
    assert!(!headers.contains("authorization:") && !headers.contains("cookie:"));
    assert_eq!(received, body);
}

#[test]
fn refused_local_connection_is_retryable_before_post_upload() {
    let reserved = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!(
        "http://{}/api/v1/auth/login",
        reserved.local_addr().unwrap()
    );
    drop(reserved);
    let failure = send(&url, Route::Direct, None, Some(b"{}"), None).unwrap_err();
    assert!(failure.retryable() && !failure.uploaded, "{failure:?}");
}

// Simulate a previous writer unwinding before the serial delegate callbacks.
// Both data and completion must recover without unwinding across Objective-C.
#[test]
fn native_callbacks_recover_a_poisoned_download_buffer() {
    let data = Mutex::new(Some(Vec::new()));
    let failed = std::panic::catch_unwind(|| {
        let _guard = data.lock().unwrap();
        panic!("simulated interrupted writer");
    });
    assert!(failed.is_err() && data.is_poisoned());

    let (reply, _, _) = exchange(
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        |url| {
            let url = NSURL::URLWithString(&NSString::from_str(url)).unwrap();
            let request = NSMutableURLRequest::requestWithURL(&url);
            let (completed, rx) = mpsc::channel();
            let target = YGAccountTransfer::alloc().set_ivars(Download { data, completed });
            // SAFETY: As in send(), initialize the NSObject and let Foundation
            // drive its callbacks on the default serial queue.
            let session = unsafe {
                let delegate: objc2::rc::Retained<YGAccountTransfer> =
                    msg_send![super(target), init];
                NSURLSession::sessionWithConfiguration_delegate_delegateQueue(
                    &session_config(Route::Direct),
                    Some(ProtocolObject::from_ref(&*delegate)),
                    None,
                )
            };
            session.dataTaskWithRequest(&request).resume();
            let reply = rx.recv_timeout(Duration::from_secs(5));
            session.invalidateAndCancel();
            reply.unwrap()
        },
    );
    assert_eq!(reply.unwrap(), (200, b"{}".to_vec()));
}
