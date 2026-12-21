//! Exercise the real worker on loopback sessions with synthetic system responses.
use super::*;
use crate::{
    config::Mode,
    native,
    tun_tests::{Rig, node, settings},
};
use std::{io, thread};

#[test]
fn traffic_snapshot_on_cancel_precedes_core_teardown() {
    let mut rig = None;
    let (tx, rx) = mpsc::channel();
    let (conn, events) = Connection::spawn(false, move |w| {
        let server = rig.insert(Rig::new());
        tx.send(server.seen.clone()).unwrap();
        Session::connect(&node(false), &settings(Mode::Global), &w.cancel, |_| {})
    });
    let seen = rx.recv_timeout(Duration::from_secs(8)).unwrap();
    assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
    // Wait for the test socket to be accepted, not for a periodic sample.
    let deadline = Instant::now() + Duration::from_secs(1);
    while !seen
        .lock()
        .unwrap()
        .controls
        .iter()
        .any(|path| path == "GET /traffic")
    {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    conn.cancel().recv_blocking().unwrap();
    let Ok(Update::Sample(_, t)) = events.recv_blocking() else {
        panic!("a short connection lost its final sample");
    };
    assert_eq!((t.download, t.upload), (96, 42));
    assert!(matches!(events.recv_blocking(), Ok(Update::Stopped(None))));
    assert_eq!(seen.lock().unwrap().stops, 1);
}

#[test]
fn retry_budget_survives_a_transient_reconnect_error() {
    let mut calls = 0;
    let (conn, events) = Connection::spawn(true, move |worker| {
        calls += 1;
        match calls {
            1 => {
                let mut local = super::tests::session();
                local.stop()?;
                Ok((local, super::tests::online()))
            }
            2 => {
                let rig = Rig::new();
                native::setting("local-first", "timeout");
                native::setting("local-second", "timeout");
                let result =
                    Session::connect(&node(true), &settings(Mode::Global), &worker.cancel, |_| {});
                assert_eq!(rig.counts(), (0, 0));
                result
            }
            3 => Ok((super::tests::session(), super::tests::online())),
            _ => panic!("reconnect budget exceeded"),
        }
    });
    assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
    assert!(matches!(events.recv_blocking(), Ok(Update::Stalled)));
    assert!(matches!(events.recv_blocking(), Ok(Update::Recovering)));
    loop {
        match events.recv_blocking().unwrap() {
            Update::Stage(_) => continue,
            Update::Online(..) => break,
            _ => panic!("the first transient error consumed the entire recovery budget"),
        }
    }
    conn.cancel().recv_blocking().unwrap();
    assert!(matches!(events.recv_blocking(), Ok(Update::Stopped(None))));
}

#[test]
fn pinned_route_drift_keeps_the_guard_until_explicit_disconnect() {
    let mut rig = None;
    let (tx, rx) = mpsc::channel();
    let (conn, events) = Connection::spawn(true, move |worker| {
        assert!(rig.is_none(), "a rejected session must not start again");
        let env = rig.insert(Rig::new());
        let pair = Session::connect(&node(true), &settings(Mode::Global), &worker.cancel, |_| {})?;
        native::setting("208.67.222.222", "en0");
        tx.send(env.seen.clone()).unwrap();
        Ok(pair)
    });
    let seen = rx.recv_timeout(Duration::from_secs(8)).unwrap();
    assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
    for _ in 0..10 {
        match events.recv_blocking().unwrap() {
            Update::Sample(..) => continue,
            Update::Blocked(_) => break,
            _ => panic!("failed route check abandoned the pinned tunnel instead of blocking"),
        }
    }
    assert!(seen.lock().unwrap().rejected);
    conn.verify();
    thread::sleep(Duration::from_millis(2500));
    assert_eq!(
        seen.lock().unwrap().stops,
        0,
        "a route change released the reject policy"
    );
    conn.cancel().recv_blocking().unwrap();
    assert_eq!(seen.lock().unwrap().stops, 1);
}

#[test]
fn manual_recheck_handles_both_healthy_and_mismatched_reports() {
    let mut rig = None;
    let (tx, rx) = mpsc::channel();
    let (conn, events) = Connection::spawn(true, move |w| {
        let test = rig.insert(Rig::new());
        let connected = Session::connect(&node(true), &settings(Mode::Global), &w.cancel, |_| {})?;
        tx.send((test.root.clone(), test.seen.clone())).unwrap();
        Ok(connected)
    });
    let (root, seen) = rx.recv_timeout(Duration::from_secs(8)).unwrap();
    assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
    for valid in [true, false] {
        if !valid {
            std::fs::write(root.join("tun-first"), "1.1.1.1").unwrap();
        }
        conn.verify();
        loop {
            match events.recv_blocking().unwrap() {
                Update::Sample(..) => continue,
                Update::Verifying => break,
                _ => panic!("verification did not enter the checking phase"),
            }
        }
        let after = events.recv_blocking().unwrap();
        if valid {
            assert!(matches!(after, Update::Verified(_)))
        } else {
            assert!(matches!(after, Update::Blocked(_)));
        }
    }
    assert!(seen.lock().unwrap().rejected);
    // If the controller refuses to restore the selector, surface an error.
    std::fs::write(root.join("ignore-reject"), "yes").unwrap();
    seen.lock().unwrap().rejected = false;
    assert!(matches!(
        events.recv_blocking(),
        Ok(Update::Stopped(Some(_)))
    ));
    assert_eq!(seen.lock().unwrap().stops, 1)
}

#[test]
fn disconnected_command_queue_and_cancellation_are_terminal() {
    let (trigger, commands) = mpsc::sync_channel(1);
    let (tx, events) = async_channel::unbounded();
    let worker = Worker {
        commands,
        tx,
        cancel: Arc::new(AtomicBool::new(false)),
    };
    drop(trigger);
    assert!(worker.wait(1, true).is_none());
    drop(events);
    assert!(worker.wait(1, false).is_none());
}

#[test]
fn lost_reject_is_reasserted_before_reporting_failure() {
    let mut rig = None;
    let (tx, rx) = mpsc::channel();
    let (conn, events) = Connection::spawn(true, move |w| {
        assert!(rig.is_none());
        let env = rig.insert(Rig::new());
        native::setting("tun-first", "1.1.1.1");
        let result = Session::connect(&node(true), &settings(Mode::Global), &w.cancel, |_| {})?;
        tx.send(env.seen.clone()).unwrap();
        Ok(result)
    });
    let seen = rx.recv_timeout(Duration::from_secs(8)).unwrap();
    assert!(matches!(events.recv_blocking(), Ok(Update::Blocked(_))));
    seen.lock().unwrap().rejected = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        {
            let obs = seen.lock().unwrap();
            assert_eq!(obs.stops, 0, "a changed selector released the tunnel");
            if obs.rejected
                && obs
                    .controls
                    .iter()
                    .filter(|s| s.as_str() == "DELETE /connections")
                    .count()
                    == 2
            {
                break;
            }
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    conn.cancel().recv_blocking().unwrap();
    assert!(matches!(events.recv_blocking(), Ok(Update::Stopped(None))));
}

#[test]
fn repeated_health_checks_and_rechecks_classify_dead_core_separately() {
    use std::fs;
    for (manual, dead) in [(true, true), (true, false), (false, true)] {
        let mut rig = None;
        let (tx, rx) = mpsc::channel();
        let (conn, events) = Connection::spawn(true, move |worker| {
            let test = rig.insert(Rig::new());
            let pair = Session::connect(
                &node(false),
                &settings(Mode::Global),
                &worker.cancel,
                |_| {},
            )?;
            tx.send(test.root.clone()).unwrap();
            Ok(pair)
        });
        let root = rx.recv_timeout(Duration::from_secs(8)).unwrap();
        assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
        if !manual {
            // Keep the controller up for one full health cycle before simulating loss.
            for _ in 0..6 {
                assert!(matches!(events.recv_blocking(), Ok(Update::Sample(..))));
            }
        }
        if dead {
            fs::remove_file(root.join("started")).unwrap();
        } else {
            fs::write(root.join("tun-second"), "1.1.1.1").unwrap();
        }
        if manual {
            conn.verify();
        }
        let deadline = Instant::now() + Duration::from_secs(9);
        loop {
            assert!(Instant::now() < deadline);
            match events.recv_blocking().unwrap() {
                Update::Recovering if dead => break,
                Update::Stopped(Some(_)) if !dead => break,
                Update::Verifying | Update::Sample(..) => (),
                _ => panic!("wrong recovery decision"),
            }
        }
        conn.cancel().recv_blocking().unwrap();
    }
}

#[test]
fn rejected_configuration_and_initial_timeout_are_never_retried() {
    for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::TimedOut] {
        let mut attempts = 0;
        let (_conn, events) = Connection::spawn(true, move |_| {
            attempts += 1;
            assert_eq!(attempts, 1);
            Err(io::Error::from(kind).into())
        });
        assert!(matches!(
            events.recv_blocking(),
            Ok(Update::Stopped(Some(_)))
        ));
        assert!(events.recv_blocking().is_err());
    }
    for kind in [
        io::ErrorKind::InvalidData,
        io::ErrorKind::NotFound,
        io::ErrorKind::PermissionDenied,
    ] {
        assert!(!transient(&io::Error::from(kind).into()));
    }
}

#[test]
fn closing_the_command_channel_releases_an_active_local_core() {
    let (trigger, commands) = mpsc::sync_channel(1);
    let (tx, events) = async_channel::unbounded();
    let worker = Worker {
        commands,
        tx,
        cancel: Arc::new(AtomicBool::new(false)),
    };
    drop(trigger);
    let mut port = 0;
    worker
        .run(false, |_| {
            let session = super::tests::session();
            port = session.port.unwrap();
            Ok((session, super::tests::online()))
        })
        .unwrap();
    assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
}

#[test]
fn a_live_tunnel_is_not_torn_down_for_two_unavailable_meter_samples() {
    let mut rig = None;
    let (tx, rx) = mpsc::channel();
    let (conn, events) = Connection::spawn(true, move |w| {
        assert!(rig.is_none(), "case must not reconnect");
        let env = rig.insert(Rig::new());
        let result = Session::connect(&node(true), &settings(Mode::Global), &w.cancel, |_| {})?;
        native::setting("stats-down", "yes");
        tx.send((env.root.clone(), env.seen.clone())).unwrap();
        Ok(result)
    });
    let (root, seen) = rx.recv_timeout(Duration::from_secs(8)).unwrap();
    assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
    assert!(matches!(events.recv_blocking(), Ok(Update::Stalled)));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let requests = seen
            .lock()
            .unwrap()
            .controls
            .iter()
            .filter(|m| *m == "GET /connections")
            .count();
        if requests >= 2 {
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(15));
    }
    std::fs::remove_file(root.join("stats-down")).unwrap();
    assert!(matches!(events.recv_blocking(), Ok(Update::Sample(..))));
    assert_eq!(seen.lock().unwrap().stops, 0);
    conn.cancel().recv_blocking().unwrap();
    assert_eq!(seen.lock().unwrap().stops, 1);
}

#[test]
fn a_pending_verify_must_not_extend_an_expired_guard_deadline() {
    let (trigger, commands) = mpsc::sync_channel(1);
    let (tx, _events) = async_channel::unbounded();
    let worker = Worker {
        commands,
        tx,
        cancel: Arc::default(),
    };
    trigger.send(()).unwrap();
    assert!(matches!(worker.wait(0, false), Some(Wake::Timer)));
    assert!(
        worker.commands.try_recv().is_ok(),
        "an expired guard check came after a queued click"
    );
}

#[test]
fn local_socket_timeouts_are_retryable_but_policy_errors_are_terminal() {
    use std::{io::Read, os::unix::net::UnixStream};
    let (mut socket, _peer) = UnixStream::pair().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(15)))
        .unwrap();
    let error = socket.read_exact(&mut [0u8]).unwrap_err();
    let kind = error.kind();
    assert!(
        transient(&error.into()),
        "local timeout reported as {kind:?}"
    );
    assert!(!transient(&anyhow::anyhow!("出口不符")));
}

#[test]
fn recovery_delays_are_bounded_and_the_last_error_is_never_swallowed() {
    for denied in [true, false] {
        let mut attempts = 0;
        let mut previous = Instant::now();
        let (conn, events) = Connection::spawn(true, move |_| {
            attempts += 1;
            if attempts == 1 {
                let mut local = super::tests::session();
                local.stop()?;
                previous = Instant::now();
                return Ok((local, super::tests::online()));
            }
            // The initial loss needs two one-second samples plus the 2s delay.
            // A transient first recovery error is followed by a 4s delay.
            assert!(previous.elapsed() >= Duration::from_millis(3950));
            assert!(attempts <= 3 && (!denied || attempts == 2));
            previous = Instant::now();
            let kind = if denied {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::TimedOut
            };
            Err(io::Error::new(kind, "fixture").into())
        });
        assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
        assert!(matches!(events.recv_blocking(), Ok(Update::Stalled)));
        assert!(matches!(events.recv_blocking(), Ok(Update::Recovering)));
        if !denied {
            assert!(matches!(events.recv_blocking(), Ok(Update::Stage(_))));
        }
        assert!(matches!(events.recv_blocking(),Ok(Update::Stopped(Some(ref m))) if m=="fixture"));
        assert!(events.recv_blocking().is_err());
        conn.cancel().recv_blocking().unwrap();
    }
}

#[test]
fn a_cancelled_or_orphaned_worker_never_begins_preflight() {
    for cancel in [false, true] {
        let (_commands, rx) = mpsc::sync_channel(1);
        let (tx, events) = async_channel::unbounded();
        let worker = Worker {
            tx,
            commands: rx,
            cancel: Arc::new(AtomicBool::new(cancel)),
        };
        if !cancel {
            events.close();
        }
        worker
            .run(true, |_| panic!("preflight ran without an owner"))
            .unwrap();
    }
}
