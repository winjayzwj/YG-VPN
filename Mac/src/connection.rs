use crate::{
    config::Settings,
    engine::{Egress, Session, Totals, Verification},
    profile::Proxy,
};
use anyhow::{Result, bail};
use async_channel::{Receiver, Sender};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

pub enum Update {
    Stage(&'static str),
    Online(Egress, String),
    Blocked(String),
    Sample(Duration, Totals),
    Verifying,
    Verified(Egress),
    Recovering,
    Stalled,
    Stopped(Option<String>),
}
pub struct Connection {
    cancel: Arc<AtomicBool>,
    trigger: mpsc::SyncSender<()>,
    done: Receiver<()>,
}
impl Connection {
    pub fn start(node: Proxy, settings: Settings) -> (Self, Receiver<Update>) {
        Self::spawn(settings.reconnect, move |w| {
            Session::connect(&node, &settings, &w.cancel, |m| w.emit(Update::Stage(m)))
        })
    }
    fn spawn(
        reconnect: bool,
        connect: impl FnMut(&Worker) -> Result<(Session, Verification)> + Send + 'static,
    ) -> (Self, Receiver<Update>) {
        let (trigger, commands) = mpsc::sync_channel(1);
        let (tx, events) = async_channel::unbounded();
        let (finished, done) = async_channel::bounded(1);
        let worker = Worker {
            cancel: Arc::default(),
            commands,
            tx,
        };
        let handle = Self {
            cancel: worker.cancel.clone(),
            trigger,
            done,
        };
        std::thread::spawn(move || {
            let error = worker.run(reconnect, connect).err().map(|e| e.to_string());
            worker.emit(Update::Stopped(error));
            let _ = finished.send_blocking(());
        });
        (handle, events)
    }
    pub fn verify(&self) {
        let _ = self.trigger.try_send(());
    }
    pub fn cancel(&self) -> Receiver<()> {
        self.cancel.store(true, Ordering::Release);
        self.verify();
        self.done.clone()
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.cancel();
    }
}
struct Worker {
    cancel: Arc<AtomicBool>,
    commands: mpsc::Receiver<()>,
    tx: Sender<Update>,
}
enum End {
    Cancelled,
    Lost(anyhow::Error),
}
enum Wake {
    Timer,
    Verify,
}

fn transient(error: &anyhow::Error) -> bool {
    use std::io::ErrorKind::*;
    error.downcast_ref::<std::io::Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            TimedOut
                | WouldBlock
                | Interrupted
                | ConnectionRefused
                | ConnectionReset
                | ConnectionAborted
        )
    })
}

impl Worker {
    fn emit(&self, event: Update) {
        let _ = self.tx.send_blocking(event);
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire) || self.tx.is_closed()
    }
    // Only an online session may consume a verify click. A queued click must
    // neither cancel backoff nor release the guard on a blocked session.
    fn wait(&self, secs: u64, online: bool) -> Option<Wake> {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while !self.cancelled() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Some(Wake::Timer);
            }
            let wake = match self.commands.recv_timeout(left) {
                Ok(()) if !online => continue,
                Ok(()) => Wake::Verify,
                Err(mpsc::RecvTimeoutError::Disconnected) => return None,
                Err(mpsc::RecvTimeoutError::Timeout) => Wake::Timer,
            };
            return (!self.cancelled()).then_some(wake);
        }
        None
    }
    fn run(
        &self,
        reconnect: bool,
        mut connect: impl FnMut(&Self) -> Result<(Session, Verification)>,
    ) -> Result<()> {
        let limit = if reconnect { 2 } else { 0 };
        for attempt in 0..=limit {
            if self.cancelled() || attempt > 0 && self.wait(attempt * 2, false).is_none() {
                break;
            }
            let (mut s, first) = match connect(self) {
                Ok(pair) => pair,
                Err(_) if self.cancelled() => break,
                Err(e) if attempt > 0 && attempt < limit && transient(&e) => {
                    self.emit(Update::Stage("等待再次重连"));
                    continue;
                }
                Err(e) => return Err(e),
            };
            let online = matches!(first, Verification::Online(_));
            let result = self.watch(&mut s, first);
            // A short connection can stop before the first stream frame.
            // Read the final counters while this core still owns the socket.
            if online
                && self.cancelled()
                && matches!(s.exited(), Ok(false))
                && let Ok(totals) = s.totals()
                && (totals.download != 0 || totals.upload != 0)
            {
                self.emit(Update::Sample(s.started.elapsed(), totals));
            }
            s.stop()?;
            if self.cancelled() {
                break;
            }
            let End::Lost(e) = result? else { break };
            if attempt == limit {
                bail!("网络核心异常中断，连接已结束 · {e}")
            }
            self.emit(Update::Recovering);
        }
        Ok(())
    }
    fn watch(&self, s: &mut Session, first: Verification) -> Result<End> {
        match first {
            Verification::Online(ip) => self.emit(Update::Online(ip, s.device.clone())),
            Verification::Blocked(reason) => return self.hold(s, reason),
        }
        let mut checked = Instant::now();
        let mut health = checked;
        let mut missed = false;
        let mut stream = s.traffic().ok();
        while let Some(wake) = self.wait(1, true) {
            if s.due(matches!(wake, Wake::Verify), checked.elapsed()) {
                self.emit(Update::Verifying);
                match s.verify(None, &self.cancel) {
                    Ok(Verification::Online(ip)) => self.emit(Update::Verified(ip)),
                    Ok(Verification::Blocked(reason)) => return self.hold(s, reason),
                    Err(e) if s.exited()? => return Ok(End::Lost(e)),
                    Err(e) => return Err(e),
                }
                // verify() already checked the policy and routes around both probes.
                checked = Instant::now();
                health = checked;
            } else if health.elapsed() >= Duration::from_secs(5) {
                if let Err(e) = s.routes_ok() {
                    if s.exited()? {
                        return Ok(End::Lost(e));
                    }
                    let reason = s.reject(e, &self.cancel)?;
                    return self.hold(s, reason);
                }
                health = Instant::now()
            }
            let sample = match stream.as_mut().map(|v| v.poll()) {
                Some(Ok(Some(t))) => Ok(t),
                Some(Ok(None)) => continue,
                _ => {
                    stream = s.traffic().ok();
                    s.totals()
                }
            };
            match sample {
                Ok(t) => {
                    missed = false;
                    self.emit(Update::Sample(s.started.elapsed(), t))
                }
                // Telemetry can fail independently of a healthy, pinned tunnel.
                Err(e) if missed && s.exited()? => return Ok(End::Lost(e)),
                Err(_) if missed => continue,
                Err(_) => {
                    missed = true;
                    self.emit(Update::Stalled)
                }
            }
        }
        Ok(End::Cancelled)
    }
    fn hold(&self, s: &mut Session, reason: String) -> Result<End> {
        self.emit(Update::Blocked(reason));
        while self.wait(2, false).is_some() {
            // Never dismantle a confirmed reject policy just because another
            // route changed. A blocked tunnel can protect only its own traffic.
            s.keep_blocked()?;
        }
        Ok(End::Cancelled)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Mode;
    use crate::profile::parse;
    use std::{
        net::{TcpListener, TcpStream},
        path::Path,
    };
    pub(super) fn session() -> Session {
        let mut p = parse("127.0.0.1:1080", "").unwrap().remove(0);
        p.expected = Some("8.8.4.4".parse().unwrap());
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        Session::local(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("../Vendor/Mihomo/yg-mihomo"),
            &p,
            &Settings {
                mode: Mode::Local,
                port,
                ..Default::default()
            },
        )
        .unwrap()
    }
    pub(super) fn online() -> Verification {
        Verification::Online(Egress::check([Some("8.8.4.4".parse().unwrap()); 2], None).unwrap())
    }
    #[test]
    fn pending_checks_never_release_a_blocked_session() {
        for count in [0, 1, 2, 8] {
            let mut core = session();
            let port = core.port.unwrap();
            core.block().unwrap();
            let mut core = Some(core);
            let (conn, events) = Connection::spawn(true, move |_| {
                Ok((core.take().unwrap(), Verification::Blocked("test".into())))
            });
            assert!(matches!(events.recv_blocking(), Ok(Update::Blocked(_))));
            for _ in 0..count {
                conn.verify()
            }
            std::thread::sleep(Duration::from_millis(50));
            assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
            conn.cancel().recv_blocking().unwrap();
            assert!(matches!(events.recv_blocking(), Ok(Update::Stopped(None))));
            assert!(TcpStream::connect(("127.0.0.1", port)).is_err())
        }
    }
    #[test]
    fn verify_during_recovery_is_not_a_cancellation() {
        let mut attempt = 0;
        let (conn, events) = Connection::spawn(true, move |_| {
            let mut s = session();
            attempt += 1;
            if attempt == 1 {
                s.stop()?
            }
            Ok((s, online()))
        });
        assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
        assert!(matches!(events.recv_blocking(), Ok(Update::Stalled)));
        assert!(matches!(events.recv_blocking(), Ok(Update::Recovering)));
        conn.verify();
        assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
        assert!(matches!(events.recv_blocking(), Ok(Update::Sample(..))));
        conn.cancel().recv_blocking().unwrap();
        assert!(matches!(events.recv_blocking(), Ok(Update::Stopped(None))));
    }
    #[test]
    fn a_lost_core_has_at_most_two_recoveries_and_reports_final_failure() {
        for (auto, limit) in [(false, 0), (true, 2)] {
            let (_conn, events) = Connection::spawn(auto, |_| {
                let mut local = session();
                local.stop()?;
                Ok((local, online()))
            });
            let mut retries = 0;
            loop {
                match events
                    .recv_blocking()
                    .expect("worker exited without a result")
                {
                    Update::Recovering => {
                        retries += 1;
                        assert!(retries <= limit);
                    }
                    Update::Stopped(message) => {
                        assert!(message.is_some());
                        assert_eq!(retries, limit);
                        break;
                    }
                    Update::Online(..) | Update::Stalled => {}
                    _ => panic!("unexpected event after simulated core loss"),
                }
            }
            assert!(events.recv_blocking().is_err());
        }
    }

    #[test]
    fn cancelling_during_backoff_cannot_start_another_core() {
        let (conn, events) = Connection::spawn(true, |_| {
            let mut local = session();
            local.stop()?;
            Ok((local, online()))
        });
        assert!(matches!(events.recv_blocking(), Ok(Update::Online(..))));
        assert!(matches!(events.recv_blocking(), Ok(Update::Stalled)));
        assert!(matches!(events.recv_blocking(), Ok(Update::Recovering)));
        conn.cancel().recv_blocking().unwrap();
        assert!(matches!(events.recv_blocking(), Ok(Update::Stopped(None))));
        assert!(events.recv_blocking().is_err());
    }

    #[test]
    fn invalid_local_ports_never_start_a_core() {
        for port in [0, 1, 80, 7890] {
            let node = parse("example.test:1080", "").unwrap().remove(0);
            let (_conn, events) = Connection::start(
                node,
                Settings {
                    port,
                    mode: Mode::Local,
                    ..Default::default()
                },
            );
            assert!(matches!(
                events.recv_blocking(),
                Ok(Update::Stopped(Some(_)))
            ));
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/recovery.rs"]
mod recovery_tests;
