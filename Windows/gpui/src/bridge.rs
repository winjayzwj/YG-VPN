//! The parent owns all networking. Keep pipe I/O off the render thread.
use async_channel::{Receiver, Sender};
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::mpsc::sync_channel;

#[derive(serde::Serialize)]
pub struct Request {
    pub action: &'static str,
    pub body: Value,
    #[serde(skip)]
    pub elevate: bool,
}
impl Request {
    pub(super) fn empty(action: &'static str) -> Self {
        Self {
            action,
            body: json!({}),
            elevate: false,
        }
    }
}
pub struct Response {
    pub action: &'static str,
    pub result: Result<Value, String>,
    pub state: Option<Value>,
}
fn read_reply(input: &mut impl BufRead) -> io::Result<Result<Value, String>> {
    let mut bytes = Vec::new();
    input.take(16 << 20).read_until(b'\n', &mut bytes)?;
    if bytes.last() != Some(&b'\n') {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    if let Some(e) = value.get("error") {
        return Ok(Err(e
            .as_str()
            .or_else(|| e["message"].as_str())
            .unwrap_or("操作失败")
            .to_owned()));
    }
    Ok(Ok(value))
}
fn worker(
    rx: Receiver<Request>,
    tx: Sender<Response>,
    mut reader: impl BufRead + Send + 'static,
    mut writer: impl Write,
) -> io::Result<()> {
    // The parent replies in order. Only a probe may still be pending when the next action starts.
    let (pending, actions) = sync_channel(2);
    let (answers, replies) = sync_channel(0);
    let requests = rx.downgrade();
    let ui = tx.downgrade();
    std::thread::spawn(move || {
        // Always wait on the pipe, including while the window is inactive.
        while let Ok(result) = read_reply(&mut reader) {
            // The writer queues the tag before writing. An unsolicited frame is terminal.
            let Ok(action) = actions.try_recv() else {
                break;
            };
            if action == "source/probe" {
                let Some(ui) = ui.upgrade() else { break };
                if ui
                    .send_blocking(Response {
                        action,
                        result,
                        state: None,
                    })
                    .is_err()
                {
                    break;
                }
            } else if answers.send(result).is_err() {
                break;
            }
        }
        if let Some(requests) = requests.upgrade() {
            requests.close();
        }
        // A missing reply may mean stdout is blocked. Do not wait for it to release the UI.
        if actions.try_recv().is_ok()
            && let Some(ui) = ui.upgrade()
        {
            ui.close();
        }
    });

    let mut write = |req: &Request| -> io::Result<Result<(), String>> {
        let mut frame = serde_json::to_vec(req)?;
        if frame.len() >= 256 * 1024 {
            return Ok(Err("请求内容过长".into()));
        }
        frame.push(b'\n');
        pending.send(req.action).map_err(io::Error::other)?;
        writer.write_all(&frame)?;
        writer.flush()?;
        Ok(Ok(()))
    };
    let receive = || replies.recv().map_err(io::Error::other);
    while let Ok(req) = rx.recv_blocking() {
        let permission = if req.elevate {
            write(&Request::empty("elevate"))?.map_err(io::Error::other)?;
            receive()?
        } else {
            Ok(Value::Null)
        };
        let sent = match permission {
            Err(e) => Err(e),
            Ok(_) => write(&req)?,
        };
        let result = match sent {
            Err(e) => Err(e),
            Ok(()) if req.action == "source/probe" => continue,
            Ok(()) => receive()?,
        };
        let state = match req.action {
            "state" | "pulse" | "source/probe" | "advanced" | "quit" | "engine/diagnostics" => None,
            _ => {
                write(&Request::empty("state"))?.map_err(io::Error::other)?;
                Some(receive()?.map_err(io::Error::other)?)
            }
        };
        if tx
            .send_blocking(Response {
                action: req.action,
                result,
                state,
            })
            .is_err()
        {
            break;
        }
    }
    Ok(())
}
pub(super) fn request_channel() -> (Sender<Request>, Receiver<Request>) {
    // A probe, its cancellation pulse and the next user action can arrive in one turn.
    async_channel::bounded(3)
}

pub fn start() -> (Sender<Request>, Receiver<Response>) {
    let (submit, rx) = request_channel();
    let (tx, receive) = async_channel::bounded(2);
    std::thread::spawn(move || {
        let _ = worker(rx, tx, BufReader::new(io::stdin()), io::stdout().lock());
    });
    (submit, receive)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    const WAIT: Duration = Duration::from_secs(2);

    struct Pipe {
        submit: Sender<Request>,
        frames: mpsc::Receiver<Value>,
        parent: io::PipeWriter,
        replies: mpsc::Receiver<Response>,
    }
    impl Pipe {
        fn open() -> Self {
            let (input, parent) = io::pipe().unwrap();
            let (output, writer) = io::pipe().unwrap();
            let (submit, rx) = request_channel();
            let (tx, receive) = async_channel::bounded(2);
            let (frames_tx, frames) = mpsc::channel();
            let (replies_tx, replies) = mpsc::channel();
            thread::spawn(move || worker(rx, tx, BufReader::new(input), writer));
            thread::spawn(move || {
                for line in BufReader::new(output).lines() {
                    let frame = serde_json::from_str(&line.unwrap()).unwrap();
                    if frames_tx.send(frame).is_err() {
                        break;
                    }
                }
            });
            thread::spawn(move || {
                while let Ok(response) = receive.recv_blocking() {
                    if replies_tx.send(response).is_err() {
                        break;
                    }
                }
            });
            Self {
                submit,
                frames,
                parent,
                replies,
            }
        }
        fn expect(&self, action: &str) {
            let frame = self.frames.recv_timeout(WAIT).unwrap();
            assert_eq!(frame, json!({"action":action,"body":{}}));
        }
        fn reply(&self) -> Response {
            self.replies.recv_timeout(WAIT).unwrap()
        }
    }

    #[test]
    fn elevation_failure_does_not_modify_settings() {
        let mut pipe = Pipe::open();
        pipe.submit
            .try_send(Request {
                action: "settings",
                body: json!({"tunEnabled":true}),
                elevate: true,
            })
            .unwrap();
        pipe.expect("elevate");
        pipe.parent
            .write_all(b"{\"error\":{\"message\":\"cancelled\"}}\n")
            .unwrap();
        pipe.expect("state");
        pipe.parent.write_all(b"{}\n").unwrap();
        assert_eq!(pipe.reply().result.unwrap_err(), "cancelled");
    }

    #[test]
    fn broken_parent_is_terminal() {
        let mut input = &b"{\"ok\":true}"[..];
        assert!(read_reply(&mut input).is_err());
    }

    #[test]
    fn idle_parent_loss_closes_replies_without_a_tick() {
        for tail in [b"".as_slice(), b"{", b"{}\n"] {
            let mut pipe = Pipe::open();
            pipe.submit.try_send(Request::empty("state")).unwrap();
            pipe.expect("state");
            pipe.parent.write_all(b"{}\n").unwrap();
            assert!(pipe.reply().result.is_ok());
            pipe.parent.write_all(tail).unwrap();
            drop(pipe.parent);
            assert!(matches!(
                pipe.replies.recv_timeout(WAIT),
                Err(mpsc::RecvTimeoutError::Disconnected)
            ));
            assert!(pipe.submit.is_closed());
        }
    }

    #[test]
    fn eof_while_write_is_blocked_still_closes_ui() {
        struct Stalled(mpsc::Sender<()>, mpsc::Receiver<()>);
        impl Write for Stalled {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.0.send(()).unwrap();
                let _ = self.1.recv();
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (input, parent) = io::pipe().unwrap();
        let (submit, rx) = async_channel::bounded(1);
        let (tx, replies) = async_channel::bounded(1);
        let (entered, writing) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        let (done, closed) = mpsc::channel();
        thread::spawn(move || worker(rx, tx, BufReader::new(input), Stalled(entered, wait)));
        thread::spawn(move || {
            let _ = done.send(replies.recv_blocking().is_err());
        });
        submit.send_blocking(Request::empty("state")).unwrap();
        writing.recv_timeout(WAIT).unwrap();
        drop(parent);
        assert!(closed.recv_timeout(WAIT).expect("EOF waited for writer"));
        drop(resume);
    }

    #[test]
    fn write_failure_is_terminal_even_for_invalid_input() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::InvalidInput.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (input, _parent) = io::pipe().unwrap();
        let (submit, rx) = async_channel::bounded(1);
        let (tx, replies) = async_channel::bounded(1);
        submit.send_blocking(Request::empty("pulse")).unwrap();
        drop(submit);
        assert!(worker(rx, tx, BufReader::new(input), Broken).is_err());
        assert!(replies.recv_blocking().is_err());
    }

    #[test]
    fn oversized_input_is_rejected_locally_without_dropping_next_action() {
        let mut pipe = Pipe::open();
        pipe.submit
            .try_send(Request {
                body: json!("x".repeat(256 * 1024)),
                ..Request::empty("source/probe")
            })
            .unwrap();
        pipe.submit.try_send(Request::empty("pulse")).unwrap();
        assert_eq!(pipe.reply().result.unwrap_err(), "请求内容过长");
        pipe.expect("pulse");
        pipe.parent.write_all(b"{}\n").unwrap();
        assert_eq!(pipe.reply().action, "pulse");
    }

    #[test]
    fn disconnect_reaches_pipe_before_slow_probe_reply() {
        let mut pipe = Pipe::open();
        pipe.submit
            .try_send(Request::empty("source/probe"))
            .unwrap();
        pipe.expect("source/probe");
        pipe.submit.try_send(Request::empty("disconnect")).unwrap();
        pipe.expect("disconnect");
        pipe.parent
            .write_all(b"{\"error\":\"slow\"}\n{\"ok\":true}\n")
            .unwrap();
        pipe.expect("state");
        pipe.parent.write_all(b"{\"selected\":\"b\"}\n").unwrap();
        let probe = pipe.reply();
        assert_eq!(probe.action, "source/probe");
        assert_eq!(probe.result.unwrap_err(), "slow");
        let disconnect = pipe.reply();
        assert_eq!(disconnect.action, "disconnect");
        assert_eq!(disconnect.result.unwrap()["ok"], true);
        assert_eq!(disconnect.state.unwrap()["selected"], "b");
    }
}
