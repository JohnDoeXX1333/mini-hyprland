//! `exec` and `launch`: direct argv execution in the workspace.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use std::os::fd::AsFd;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustix::io::ioctl_fionbio;
use rustix::process::Signal;

use crate::children::{Exit, Kind, children, signal_group};
use crate::policy::{Config, build_env, resolve_cwd};
use crate::protocol::{ExecRequest, ExecResult, LaunchRequest, ProtocolError};

/// How long a killed exec leader may take to be reaped.
const KILL_WAIT: Duration = Duration::from_secs(5);
/// How long output readers may take to finish after the group is killed.
/// A process that left the group can keep a pipe open; its output is cut.
const DRAIN_GRACE: Duration = Duration::from_millis(500);

const SIGKILL: i32 = 9;

/// Poll interval of an output reader with nothing to read.
const READ_POLL: Duration = Duration::from_millis(5);

/// Runs `request` to completion. The whole process group is killed when the
/// leader exits (by the reaper) or the timeout passes, so no stray keeps
/// running.
pub fn exec(
    config: &Config,
    session_bus: Option<&str>,
    request: &ExecRequest,
) -> Result<ExecResult, ProtocolError> {
    request
        .validate()
        .map_err(|detail| ProtocolError::InvalidRequest { detail })?;
    let mut command = command(
        config,
        session_bus,
        &request.argv,
        request.cwd.as_deref(),
        &request.env,
    )?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let cap = usize::try_from(request.max_output_bytes).unwrap_or(usize::MAX);
    let start = Instant::now();
    let mut child = children()
        .spawn(&mut command, Kind::Exec)
        .map_err(|err| spawn_error(&request.argv[0], &err))?;
    let pid = child.id();
    let captures = match (child.stdout.take(), child.stderr.take()) {
        (Some(out), Some(err)) => {
            Capture::start(out, cap).and_then(|out| Capture::start(err, cap).map(|err| (out, err)))
        }
        _ => Err(std::io::Error::other("output pipes missing")),
    };
    drop(child);
    let (stdout, stderr) = match captures {
        Ok(captures) => captures,
        Err(err) => {
            abandon(pid);
            return Err(ProtocolError::Internal {
                message: format!("cannot capture output: {err}"),
            });
        }
    };

    let deadline = start + Duration::from_millis(request.timeout_ms);
    let (exit, timed_out) = match children().wait_exit(pid, deadline) {
        Some(exit) => (exit, false),
        None => (abandon(pid), true),
    };
    let duration = start.elapsed();

    let drain = Instant::now() + DRAIN_GRACE;
    let (stdout, stdout_truncated) = stdout.finish(drain);
    let (stderr, stderr_truncated) = stderr.finish(drain);
    Ok(ExecResult {
        exit_code: exit.code,
        signal: exit.signal,
        timed_out,
        duration_ms: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

/// Kills a still-running exec group and waits for the leader.
fn abandon(pid: u32) -> Exit {
    signal_group(pid, Signal::KILL);
    children()
        .wait_exit(pid, Instant::now() + KILL_WAIT)
        .unwrap_or_else(|| {
            children().forget_exec(pid);
            Exit {
                code: None,
                signal: Some(SIGKILL),
            }
        })
}

/// Starts `request` in the background and returns its sandbox PID.
pub fn launch(
    config: &Config,
    session_bus: Option<&str>,
    request: &LaunchRequest,
) -> Result<u32, ProtocolError> {
    request
        .validate()
        .map_err(|detail| ProtocolError::InvalidRequest { detail })?;
    let mut command = command(
        config,
        session_bus,
        &request.argv,
        request.cwd.as_deref(),
        &request.env,
    )?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = children()
        .spawn(&mut command, Kind::Launch)
        .map_err(|err| spawn_error(&request.argv[0], &err))?;
    Ok(child.id())
}

fn command(
    config: &Config,
    session_bus: Option<&str>,
    argv: &[String],
    cwd: Option<&str>,
    env: &BTreeMap<String, String>,
) -> Result<Command, ProtocolError> {
    let cwd = resolve_cwd(&config.workspace, cwd)?;
    let env = build_env(config, env, session_bus)?;
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env);
    Ok(command)
}

fn spawn_error(program: &str, err: &std::io::Error) -> ProtocolError {
    ProtocolError::Internal {
        message: format!("cannot execute {program}: {err}"),
    }
}

/// Keeps the first `cap` bytes of a stream and drains the rest.
///
/// The pipe is non-blocking and the reader stops once cancelled, so a
/// process that left the group cannot pin the thread and the pipe forever.
struct Capture {
    buf: Arc<Mutex<(Vec<u8>, bool)>>,
    done: mpsc::Receiver<()>,
    cancel: Arc<AtomicBool>,
}

impl Capture {
    fn start<S: Read + AsFd + Send + 'static>(mut source: S, cap: usize) -> std::io::Result<Self> {
        ioctl_fionbio(&source, true)?;
        let buf = Arc::new(Mutex::new((Vec::new(), false)));
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, done) = mpsc::channel();
        let (shared, stop) = (Arc::clone(&buf), Arc::clone(&cancel));
        thread::Builder::new()
            .name("capture".into())
            .spawn(move || {
                let mut chunk = [0u8; 16 * 1024];
                loop {
                    match source.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
                            let (data, truncated) = &mut *guard;
                            let room = cap.saturating_sub(data.len());
                            data.extend_from_slice(&chunk[..n.min(room)]);
                            if n > room {
                                *truncated = true;
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            if stop.load(Ordering::SeqCst) {
                                break;
                            }
                            thread::sleep(READ_POLL);
                        }
                        Err(err) if err.kind() == ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                let _ = tx.send(());
            })?;
        Ok(Self { buf, done, cancel })
    }

    /// Output read by `deadline`; the reader is cancelled afterwards.
    fn finish(self, deadline: Instant) -> (String, bool) {
        let _ = self
            .done
            .recv_timeout(deadline.saturating_duration_since(Instant::now()));
        self.cancel.store(true, Ordering::SeqCst);
        let mut guard = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        let (data, truncated) = std::mem::take(&mut *guard);
        (String::from_utf8_lossy(&data).into_owned(), truncated)
    }
}
