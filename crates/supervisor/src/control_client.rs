//! Supervisor side of the realm-init control socket (PROTOCOL section 1).
//!
//! Every request uses a fresh connection. Before the first byte is written
//! the peer is checked: `SO_PEERCRED` must name the realm user and a PID
//! that the [`PeerCheck`] accepts, which in production means a descendant of
//! the scope command inside the realm's own systemd scope. Only `exec`,
//! `launch` and `stop` are ever sent.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};

use crate::framing::{FrameError, read_message, write_message};
use crate::protocol::{
    ExecRequest, ExecResult, LaunchRequest, Outcome, PROTOCOL_VERSION, ProtocolError, RealmId,
    Request, RequestEnvelope, Response, ResponseEnvelope,
};
use crate::scope_process::ScopeProcess;

/// Budget for writing one request.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Budget for a `launch` or `stop` reply.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// Added to an exec's own timeout for realm-init to reap and report.
pub const EXEC_REPLY_SLACK: Duration = Duration::from_secs(30);

/// Decides whether a connected peer PID (as seen from the host) is the
/// realm's realm-init.
pub trait PeerCheck: Send + Sync {
    fn check_peer(&self, pid: u32) -> Result<(), String>;
}

impl PeerCheck for ScopeProcess {
    fn check_peer(&self, pid: u32) -> Result<(), String> {
        self.check_member(pid)
    }
}

pub struct ControlClient<P: PeerCheck + ?Sized> {
    socket: PathBuf,
    realm: RealmId,
    uid: u32,
    peer: Arc<P>,
    next_id: AtomicU64,
    reply_timeout: Duration,
}

fn internal(message: impl Into<String>) -> ProtocolError {
    ProtocolError::Internal {
        message: message.into(),
    }
}

impl<P: PeerCheck + ?Sized> ControlClient<P> {
    pub fn new(socket: PathBuf, realm: RealmId, peer: Arc<P>) -> Self {
        Self::with_uid(socket, realm, peer, rustix::process::getuid().as_raw())
    }

    pub fn with_uid(socket: PathBuf, realm: RealmId, peer: Arc<P>, uid: u32) -> Self {
        Self {
            socket,
            realm,
            uid,
            peer,
            next_id: AtomicU64::new(1),
            reply_timeout: REPLY_TIMEOUT,
        }
    }

    /// Shorter reply budget for `launch` and `stop` (tests).
    pub fn with_reply_timeout(mut self, timeout: Duration) -> Self {
        self.reply_timeout = timeout;
        self
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Connects and checks the peer without sending anything.
    pub fn verify_peer(&self) -> Result<u32, ProtocolError> {
        self.connect().map(|(_, pid)| pid)
    }

    fn connect(&self) -> Result<(UnixStream, u32), ProtocolError> {
        let stream = UnixStream::connect(&self.socket)
            .map_err(|e| internal(format!("cannot reach realm-init: {e}")))?;
        let cred = getsockopt(&stream, PeerCredentials)
            .map_err(|e| internal(format!("cannot read realm-init credentials: {e}")))?;
        if cred.uid() != self.uid {
            return Err(internal(format!(
                "realm-init socket peer has uid {}, expected {}",
                cred.uid(),
                self.uid
            )));
        }
        let pid = u32::try_from(cred.pid())
            .ok()
            .filter(|pid| *pid > 0)
            .ok_or_else(|| internal("realm-init socket peer has no host pid"))?;
        self.peer
            .check_peer(pid)
            .map_err(|e| internal(format!("realm-init socket peer rejected: {e}")))?;
        Ok((stream, pid))
    }

    fn call(&self, request: Request, reply_timeout: Duration) -> Result<Response, ProtocolError> {
        let (stream, _) = self.connect()?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        write_message(&stream, &RequestEnvelope::new(id, request), WRITE_TIMEOUT)
            .map_err(|e| frame_error("send", &e))?;
        let reply: ResponseEnvelope =
            read_message(&stream, reply_timeout).map_err(|e| frame_error("receive", &e))?;
        if reply.version != PROTOCOL_VERSION {
            return Err(internal(format!(
                "realm-init replied with protocol version {}",
                reply.version
            )));
        }
        if reply.id != id {
            return Err(internal(format!(
                "realm-init replied to request {} instead of {id}",
                reply.id
            )));
        }
        match reply.outcome {
            Outcome::Ok(response) => Ok(response),
            Outcome::Error(err) => Err(forwarded(err)),
        }
    }

    pub fn exec(&self, exec: &ExecRequest) -> Result<ExecResult, ProtocolError> {
        let timeout = Duration::from_millis(exec.timeout_ms) + EXEC_REPLY_SLACK;
        let request = Request::Exec {
            realm: self.realm.clone(),
            exec: exec.clone(),
        };
        match self.call(request, timeout)? {
            Response::Exec { result } => Ok(result),
            other => Err(unexpected("exec", &other)),
        }
    }

    pub fn launch(&self, launch: &LaunchRequest) -> Result<u32, ProtocolError> {
        let request = Request::Launch {
            realm: self.realm.clone(),
            launch: launch.clone(),
        };
        match self.call(request, self.reply_timeout)? {
            Response::Launched { pid } if pid > 1 => Ok(pid),
            other => Err(unexpected("launch", &other)),
        }
    }

    pub fn stop(&self) -> Result<(), ProtocolError> {
        let request = Request::Stop {
            realm: self.realm.clone(),
        };
        match self.call(request, self.reply_timeout)? {
            Response::Ack => Ok(()),
            other => Err(unexpected("stop", &other)),
        }
    }
}

fn frame_error(stage: &str, err: &FrameError) -> ProtocolError {
    internal(format!("cannot {stage} realm-init message: {err}"))
}

fn unexpected(op: &str, response: &Response) -> ProtocolError {
    let kind = serde_json::to_value(response)
        .ok()
        .and_then(|v| v.get("kind").and_then(|k| k.as_str()).map(str::to_owned))
        .unwrap_or_default();
    internal(format!("realm-init answered {op} with {kind:?}"))
}

/// Errors realm-init may report to the caller as they are. Anything else
/// (for example a lifecycle error it has no business producing) becomes
/// `internal`.
fn forwarded(err: ProtocolError) -> ProtocolError {
    match err {
        ProtocolError::InvalidRequest { .. }
        | ProtocolError::FeatureUnavailable { .. }
        | ProtocolError::Internal { .. } => err,
        other => internal(format!("realm-init reported: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::{read_frame, write_frame};
    use crate::protocol::ValidationError;
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::thread;
    use std::time::Instant;

    struct Peers {
        accept: bool,
        seen: Mutex<Vec<u32>>,
    }

    impl PeerCheck for Peers {
        fn check_peer(&self, pid: u32) -> Result<(), String> {
            self.seen.lock().unwrap().push(pid);
            if self.accept {
                Ok(())
            } else {
                Err("not in scope".into())
            }
        }
    }

    fn peers(accept: bool) -> Arc<Peers> {
        Arc::new(Peers {
            accept,
            seen: Mutex::new(Vec::new()),
        })
    }

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cc-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        dir
    }

    fn realm() -> RealmId {
        RealmId::new("dev").unwrap()
    }

    type Handler = Box<dyn Fn(RequestEnvelope) -> Option<ResponseEnvelope> + Send>;

    /// Serves `count` connections. Records every request received and the
    /// number of raw bytes on connections that sent no whole frame.
    struct FakeInit {
        socket: PathBuf,
        requests: Arc<Mutex<Vec<RequestEnvelope>>>,
        stray_bytes: Arc<AtomicUsize>,
        thread: thread::JoinHandle<()>,
    }

    fn serve(name: &str, count: usize, handler: Handler) -> FakeInit {
        let socket = dir(name).join("realm-init.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stray_bytes = Arc::new(AtomicUsize::new(0));
        let (req, stray) = (requests.clone(), stray_bytes.clone());
        let thread = thread::spawn(move || {
            for _ in 0..count {
                let (stream, _) = listener.accept().unwrap();
                match read_frame(&stream, Duration::from_secs(5)) {
                    Ok(payload) => {
                        let envelope: RequestEnvelope = serde_json::from_slice(&payload).unwrap();
                        req.lock().unwrap().push(envelope.clone());
                        if let Some(reply) = handler(envelope) {
                            let bytes = serde_json::to_vec(&reply).unwrap();
                            let _ = write_frame(&stream, &bytes, Duration::from_secs(5));
                        } else {
                            thread::sleep(Duration::from_millis(600));
                        }
                    }
                    Err(FrameError::Closed) => {}
                    Err(other) => {
                        stray.fetch_add(1, Ordering::SeqCst);
                        eprintln!("fake init: {other}");
                    }
                }
            }
        });
        FakeInit {
            socket,
            requests,
            stray_bytes,
            thread,
        }
    }

    impl FakeInit {
        fn finish(self) -> Vec<RequestEnvelope> {
            self.thread.join().unwrap();
            assert_eq!(self.stray_bytes.load(Ordering::SeqCst), 0);
            let _ = fs::remove_dir_all(self.socket.parent().unwrap());
            Arc::try_unwrap(self.requests)
                .unwrap()
                .into_inner()
                .unwrap()
        }
    }

    fn exec_result() -> ExecResult {
        ExecResult {
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            duration_ms: 3,
            stdout: "hi\n".into(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn client(init: &FakeInit, peers: &Arc<Peers>) -> ControlClient<Peers> {
        ControlClient::new(init.socket.clone(), realm(), peers.clone())
            .with_reply_timeout(Duration::from_millis(300))
    }

    #[test]
    fn forwards_exec_launch_and_stop_with_fresh_ids() {
        let init = serve(
            "ok",
            3,
            Box::new(|env| {
                let response = match env.request {
                    Request::Exec { .. } => Response::Exec {
                        result: exec_result(),
                    },
                    Request::Launch { .. } => Response::Launched { pid: 7 },
                    Request::Stop { .. } => Response::Ack,
                    _ => unreachable!(),
                };
                Some(ResponseEnvelope::ok(env.id, response))
            }),
        );
        let peers = peers(true);
        let c = client(&init, &peers);
        let exec = ExecRequest::new(vec!["echo".into(), "hi".into()]);
        assert_eq!(c.exec(&exec).unwrap(), exec_result());
        let launch = LaunchRequest {
            argv: vec!["foot".into()],
            cwd: None,
            env: Default::default(),
        };
        assert_eq!(c.launch(&launch).unwrap(), 7);
        c.stop().unwrap();
        let requests = init.finish();
        assert_eq!(
            requests,
            [
                RequestEnvelope::new(
                    1,
                    Request::Exec {
                        realm: realm(),
                        exec
                    }
                ),
                RequestEnvelope::new(
                    2,
                    Request::Launch {
                        realm: realm(),
                        launch
                    }
                ),
                RequestEnvelope::new(3, Request::Stop { realm: realm() }),
            ]
        );
        let me = std::process::id();
        assert_eq!(*peers.seen.lock().unwrap(), [me, me, me]);
    }

    #[test]
    fn rejected_peer_gets_no_bytes() {
        let init = serve("reject", 1, Box::new(|_| unreachable!()));
        let peers = peers(false);
        let err = client(&init, &peers).stop().unwrap_err();
        assert_eq!(
            err,
            internal("realm-init socket peer rejected: not in scope")
        );
        assert!(init.finish().is_empty());
    }

    #[test]
    fn wrong_uid_is_rejected_before_the_peer_check() {
        let init = serve("uid", 1, Box::new(|_| unreachable!()));
        let peers = peers(true);
        let uid = rustix::process::getuid().as_raw();
        let c = ControlClient::with_uid(init.socket.clone(), realm(), peers.clone(), uid + 1);
        let err = c.verify_peer().unwrap_err();
        assert_eq!(
            err,
            internal(format!(
                "realm-init socket peer has uid {uid}, expected {}",
                uid + 1
            ))
        );
        assert!(peers.seen.lock().unwrap().is_empty());
        assert!(init.finish().is_empty());
    }

    #[test]
    fn verify_peer_sends_nothing() {
        let init = serve("verify", 1, Box::new(|_| unreachable!()));
        let peers = peers(true);
        assert_eq!(
            client(&init, &peers).verify_peer().unwrap(),
            std::process::id()
        );
        assert!(init.finish().is_empty());
    }

    #[test]
    fn missing_socket_is_internal() {
        let peers = peers(true);
        let c = ControlClient::new(
            dir("missing").join("realm-init.sock"),
            realm(),
            peers.clone(),
        );
        let err = c.stop().unwrap_err();
        assert!(
            matches!(&err, ProtocolError::Internal { message } if message.starts_with("cannot reach realm-init")),
            "{err:?}"
        );
    }

    #[test]
    fn mismatched_replies_are_internal() {
        let init = serve(
            "mismatch",
            4,
            Box::new(|env| {
                Some(match env.id {
                    1 => ResponseEnvelope::ok(99, Response::Ack),
                    2 => ResponseEnvelope {
                        version: 2,
                        ..ResponseEnvelope::ok(2, Response::Ack)
                    },
                    3 => ResponseEnvelope::ok(3, Response::Launched { pid: 1 }),
                    _ => ResponseEnvelope::ok(env.id, Response::Launched { pid: 9 }),
                })
            }),
        );
        let peers = peers(true);
        let c = client(&init, &peers);
        assert_eq!(
            c.stop().unwrap_err(),
            internal("realm-init replied to request 99 instead of 1")
        );
        assert_eq!(
            c.stop().unwrap_err(),
            internal("realm-init replied with protocol version 2")
        );
        let launch = LaunchRequest {
            argv: vec!["x".into()],
            cwd: None,
            env: Default::default(),
        };
        assert_eq!(
            c.launch(&launch).unwrap_err(),
            internal("realm-init answered launch with \"launched\"")
        );
        assert_eq!(
            c.stop().unwrap_err(),
            internal("realm-init answered stop with \"launched\"")
        );
        init.finish();
    }

    #[test]
    fn only_whitelisted_errors_pass_through() {
        let errors = vec![
            ProtocolError::InvalidRequest {
                detail: ValidationError::EmptyArgv,
            },
            ProtocolError::FeatureUnavailable {
                feature: "capture".into(),
                message: "no".into(),
            },
            internal("boom"),
            ProtocolError::RealmNotFound { realm: realm() },
        ];
        let replies = errors.clone();
        let init = serve(
            "errors",
            4,
            Box::new(move |env| {
                let idx = usize::try_from(env.id).unwrap() - 1;
                Some(ResponseEnvelope::error(env.id, replies[idx].clone()))
            }),
        );
        let peers = peers(true);
        let c = client(&init, &peers);
        for expected in &errors[..3] {
            assert_eq!(&c.stop().unwrap_err(), expected);
        }
        assert_eq!(
            c.stop().unwrap_err(),
            internal("realm-init reported: realm dev not found")
        );
        init.finish();
    }

    #[test]
    fn silent_peer_times_out() {
        let init = serve("silent", 1, Box::new(|_| None));
        let peers = peers(true);
        let started = Instant::now();
        let err = client(&init, &peers).stop().unwrap_err();
        assert_eq!(
            err,
            internal("cannot receive realm-init message: frame i/o timed out")
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        init.finish();
    }

    #[test]
    fn exec_deadline_follows_the_exec_timeout() {
        // A reply after 400 ms fits a 1 ms exec timeout plus the slack, so
        // the exec reply budget is not the short launch/stop budget.
        let init = serve(
            "slow",
            1,
            Box::new(|env| {
                thread::sleep(Duration::from_millis(400));
                Some(ResponseEnvelope::ok(
                    env.id,
                    Response::Exec {
                        result: exec_result(),
                    },
                ))
            }),
        );
        let peers = peers(true);
        let mut exec = ExecRequest::new(vec!["true".into()]);
        exec.timeout_ms = 1;
        assert_eq!(client(&init, &peers).exec(&exec).unwrap(), exec_result());
        init.finish();
    }
}
