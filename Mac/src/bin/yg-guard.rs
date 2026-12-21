//! Unprivileged local-session watchdog. The GUI owns the write end of
//! stdin. EOF also occurs on a crash, SIGKILL or forced logout.
#[path = "../child.rs"]
mod child;
use std::{
    env,
    io::{self, BufRead, Read, Write},
    path::PathBuf,
    sync::mpsc,
    time::Duration,
};
fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [core, dir] = args.as_slice() else {
        return Err(io::Error::other("invalid arguments"));
    };
    if !core.is_absolute() || !dir.is_absolute() {
        return Err(io::Error::other("absolute paths required"));
    }
    let mut line = Vec::new();
    io::stdin()
        .lock()
        .take(2 * 1024 * 1024 + 1)
        .read_until(b'\n', &mut line)?;
    if !line.ends_with(b"\n") {
        return Err(io::Error::other("invalid frame"));
    }
    let mut child = child::core(core, dir)
        .arg("-ext-ctl-unix")
        .arg(dir.join("c"))
        .spawn()?;
    let (tx, rx) = mpsc::channel();
    let mut input = child.stdin.take().expect("piped stdin");
    std::thread::spawn(move || {
        let sent = input.write_all(&line);
        drop(input);
        line.fill(0);
        if sent.is_ok() {
            let _ = io::stdin().read_exact(&mut [0]);
        }
        let _ = tx.send(());
    });
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if !matches!(
            rx.recv_timeout(Duration::from_millis(350)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            let _ = child.kill();
            child.wait()?;
            break;
        }
    }
    Ok(())
}
