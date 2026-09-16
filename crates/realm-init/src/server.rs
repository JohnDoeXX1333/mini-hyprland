//! Framed control server on the private control socket.

use std::io::{self, ErrorKind};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use mini_hypr_supervisor::framing::{FrameError, read_frame, write_message};

use crate::children::children;
use crate::control_socket::ControlSocket;
use crate::peer::{PeerPolicy, peer_cred};
use crate::policy::Config;
use crate::protocol::{
    MAX_FRAME_BYTES, Outcome, ProtocolError, Request, RequestEnvelope, Response, ResponseEnvelope,
    check_version,
};
use crate::workload;

/// Concurrent control connections; more are closed immediately.
pub const MAX_CONNECTIONS: usize = 8;

const FRAME_SLACK: usize = 1024;

const ACCEPT_POLL: Duration = Duration::from_millis(50);

pub struct Server {
    socket: ControlSocket,
    policy: PeerPolicy,
    counters: Counters,
    context: Arc<Context>,
}

/// Live connection accounting, readable while the server runs.
#[derive(Debug, Clone, Default)]
pub struct Counters {
    /// Connections holding one of the [`MAX_CONNECTIONS`] slots.
    pub active: Arc<AtomicUsize>,
    /// Connections closed by the peer policy without reading from them.
    pub rejected_peers: Arc<AtomicUsize>,
}

struct Context {
    config: Config,
    session_bus: Option<String>,
    stop: Arc<AtomicBool>,
}

impl Server {
    /// Creates the control socket in `config.control_dir`, which must be a
    /// private directory, and refuses to reuse an existing name.
    /// Setting `stop` makes [`Server::run`] shut down.
    ///
    /// The `realm-init` binary always passes [`PeerPolicy::host_supervisor`].
    pub fn bind(
        config: Config,
        session_bus: Option<String>,
        stop: Arc<AtomicBool>,
        policy: PeerPolicy,
    ) -> io::Result<Self> {
        let socket = ControlSocket::bind(&config.control_dir)?;
        socket.listener().set_nonblocking(true)?;
        Ok(Self {
            socket,
            policy,
            counters: Counters::default(),
            context: Arc::new(Context {
                config,
                session_bus,
                stop,
            }),
        })
    }

    pub fn counters(&self) -> Counters {
        self.counters.clone()
    }

    /// Serves until a `stop` request or the stop flag, then terminates every
    /// workload and removes the socket if it is still ours. If the socket
    /// path stops naming our socket, the realm shuts down with an error.
    pub fn run(self) -> io::Result<()> {
        let ctx = &self.context;
        let mut result = Ok(());
        while !ctx.stop.load(Ordering::SeqCst) {
            if let Err(err) = self.socket.verify() {
                result = Err(io::Error::new(
                    err.kind(),
                    format!("control socket lost, shutting down: {err}"),
                ));
                break;
            }
            match self.socket.listener().accept() {
                Ok((stream, _)) => self.admit(stream),
                Err(err) if err.kind() == ErrorKind::WouldBlock => thread::sleep(ACCEPT_POLL),
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => eprintln!("realm-init: accept failed: {err}"),
            }
        }
        ctx.stop.store(true, Ordering::SeqCst);
        drop(self.socket);
        children().terminate_all(ctx.config.shutdown_grace);
        result
    }

    /// The peer is checked before it takes a slot and before any byte is
    /// read; a rejected stream is closed at once.
    fn admit(&self, stream: UnixStream) {
        let verdict = peer_cred(&stream)
            .map_err(|err| format!("cannot read peer credentials: {err}"))
            .and_then(|peer| self.policy.check(peer).map_err(|err| err.to_string()));
        if let Err(reason) = verdict {
            drop(stream);
            self.counters.rejected_peers.fetch_add(1, Ordering::SeqCst);
            eprintln!("realm-init: control connection rejected: {reason}");
            return;
        }
        let active = Arc::clone(&self.counters.active);
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let ctx = Arc::clone(&self.context);
        let slot_counter = Arc::clone(&active);
        let spawned = thread::Builder::new()
            .name("control".into())
            .spawn(move || {
                let _slot = Slot(&slot_counter);
                if stream.set_nonblocking(false).is_ok() {
                    serve(&ctx, &stream);
                }
            });
        if let Err(err) = spawned {
            active.fetch_sub(1, Ordering::SeqCst);
            eprintln!("realm-init: cannot start connection thread: {err}");
        }
    }
}

/// Releases a connection slot even if the connection thread panics.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve(ctx: &Context, stream: &UnixStream) {
    loop {
        let payload = match read_frame(stream, ctx.config.request_timeout) {
            Ok(payload) => payload,
            Err(err @ FrameError::TooLarge { .. }) => {
                // The payload was not consumed, so the stream is out of sync.
                let _ = reply(ctx, stream, ResponseEnvelope::error(0, err.to_protocol()));
                return;
            }
            Err(_) => return,
        };
        let (mut response, stop) = handle(ctx, &payload);
        fit_frame(&mut response);
        let sent = reply(ctx, stream, response);
        // Stop only after the ack is out, so the peer sees it.
        if stop {
            ctx.stop.store(true, Ordering::SeqCst);
        }
        if sent.is_err() || stop {
            return;
        }
    }
}

fn reply(ctx: &Context, stream: &UnixStream, response: ResponseEnvelope) -> Result<(), FrameError> {
    write_message(stream, &response, ctx.config.response_timeout)
}

/// Turns one request payload into its response, and whether to shut down.
fn handle(ctx: &Context, payload: &[u8]) -> (ResponseEnvelope, bool) {
    let envelope: RequestEnvelope = match serde_json::from_slice(payload) {
        Ok(envelope) => envelope,
        Err(err) => return (parse_failure(payload, &err), false),
    };
    let id = envelope.id;
    if let Err(err) = envelope.validate() {
        return (ResponseEnvelope::error(id, err), false);
    }
    let config = &ctx.config;
    let bus = ctx.session_bus.as_deref();
    let outcome = match &envelope.request {
        Request::Exec { exec, .. } => {
            workload::exec(config, bus, exec).map(|result| Response::Exec { result })
        }
        Request::Launch { launch, .. } => {
            workload::launch(config, bus, launch).map(|pid| Response::Launched { pid })
        }
        Request::Stop { .. } => return (ResponseEnvelope::ok(id, Response::Ack), true),
        other => Err(ProtocolError::FeatureUnavailable {
            feature: op_name(other),
            message: "realm-init only handles exec, launch and stop".into(),
        }),
    };
    let response = match outcome {
        Ok(response) => ResponseEnvelope::ok(id, response),
        Err(err) => ResponseEnvelope::error(id, err),
    };
    (response, false)
}

/// Output limits are per stream and JSON escaping can grow bytes sixfold,
/// so a valid exec result may not fit one frame. Halve the longer stream
/// until it does and mark it truncated.
fn fit_frame(response: &mut ResponseEnvelope) {
    let Outcome::Ok(Response::Exec { result }) = &mut response.outcome else {
        return;
    };
    loop {
        let size = serde_json::to_vec(&*result).map_or(usize::MAX, |v| v.len());
        // Leave room for the envelope around the result.
        if size <= MAX_FRAME_BYTES - FRAME_SLACK {
            return;
        }
        let (text, truncated) = if result.stdout.len() >= result.stderr.len() {
            (&mut result.stdout, &mut result.stdout_truncated)
        } else {
            (&mut result.stderr, &mut result.stderr_truncated)
        };
        if text.is_empty() {
            return;
        }
        let mut cut = text.len() / 2;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        *truncated = true;
    }
}

/// Reports the version mismatch first when the envelope carries one, and
/// echoes the id when it can be read.
fn parse_failure(payload: &[u8], err: &serde_json::Error) -> ResponseEnvelope {
    let value: Option<serde_json::Value> = serde_json::from_slice(payload).ok();
    let field = |name: &str| value.as_ref().and_then(|v| v.get(name)?.as_u64());
    let id = field("id").unwrap_or(0);
    if let Some(version) = field("version").and_then(|v| u32::try_from(v).ok()) {
        if let Err(mismatch) = check_version(version) {
            return ResponseEnvelope::error(id, mismatch);
        }
    }
    ResponseEnvelope::error(
        id,
        ProtocolError::Malformed {
            message: err.to_string(),
        },
    )
}

fn op_name(request: &Request) -> String {
    serde_json::to_value(request)
        .ok()
        .and_then(|v| v.get("op")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ExecResult, RealmId};

    fn context() -> Context {
        Context {
            config: Config::sandbox("/nonexistent".into()),
            session_bus: None,
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    fn error_of((response, stop): (ResponseEnvelope, bool)) -> (u64, ProtocolError) {
        assert!(!stop);
        match response.outcome {
            Outcome::Error(err) => (response.id, err),
            Outcome::Ok(ok) => panic!("unexpected success {ok:?}"),
        }
    }

    #[test]
    fn non_workload_requests_fail_visibly() {
        let ctx = context();
        let realm = RealmId::new("dev").unwrap();
        for (request, op) in [
            (Request::List, "list"),
            (
                Request::Status {
                    realm: realm.clone(),
                },
                "status",
            ),
            (
                Request::Capture {
                    realm: realm.clone(),
                },
                "capture",
            ),
            (Request::Pause { realm }, "pause"),
        ] {
            let payload = serde_json::to_vec(&RequestEnvelope::new(5, request)).unwrap();
            let (id, err) = error_of(handle(&ctx, &payload));
            assert_eq!(id, 5);
            assert_eq!(
                err,
                ProtocolError::FeatureUnavailable {
                    feature: op.into(),
                    message: "realm-init only handles exec, launch and stop".into(),
                }
            );
        }
    }

    #[test]
    fn version_is_checked_before_parsing_and_validation() {
        let ctx = context();
        let (id, err) = error_of(handle(
            &ctx,
            br#"{"version":2,"id":9,"request":{"op":"stop","realm":"dev"}}"#,
        ));
        assert_eq!(
            (id, err),
            (
                9,
                ProtocolError::UnsupportedVersion {
                    expected: 1,
                    actual: 2
                }
            )
        );
        let (id, err) = error_of(handle(
            &ctx,
            br#"{"version":2,"id":9,"request":{"op":"host_shell"}}"#,
        ));
        assert_eq!(id, 9);
        assert!(matches!(err, ProtocolError::UnsupportedVersion { .. }));
    }

    #[test]
    fn unknown_ops_and_string_argv_are_malformed() {
        let ctx = context();
        for payload in [
            &br#"{"version":1,"id":3,"request":{"op":"host_shell","cmd":"id"}}"#[..],
            br#"{"version":1,"id":3,"request":{"op":"exec","realm":"dev","exec":{"argv":"id"}}}"#,
            br#"{"version":1,"id":3,"request":{"op":"stop","realm":"dev"},"extra":1}"#,
        ] {
            let (id, err) = error_of(handle(&ctx, payload));
            assert_eq!(id, 3);
            assert!(matches!(err, ProtocolError::Malformed { .. }), "{err:?}");
        }
        let (id, err) = error_of(handle(&ctx, b"not json"));
        assert_eq!(id, 0);
        assert!(matches!(err, ProtocolError::Malformed { .. }));
    }

    #[test]
    fn oversized_exec_result_is_trimmed_to_fit_a_frame() {
        // 16 MiB of control bytes per stream escapes to about 96 MiB each.
        let big = "\u{1}".repeat(16 * 1024 * 1024);
        let mut response = ResponseEnvelope::ok(
            4,
            Response::Exec {
                result: ExecResult {
                    exit_code: Some(0),
                    signal: None,
                    timed_out: false,
                    duration_ms: 1,
                    stdout: big.clone(),
                    stderr: big,
                    stdout_truncated: false,
                    stderr_truncated: false,
                },
            },
        );
        fit_frame(&mut response);
        let size = serde_json::to_vec(&response).unwrap().len();
        assert!(size <= MAX_FRAME_BYTES, "{size}");
        let Outcome::Ok(Response::Exec { result }) = response.outcome else {
            panic!("outcome changed");
        };
        assert!(result.stdout_truncated && result.stderr_truncated);
        assert!(result.stdout.len() > 1024 * 1024);
        assert!(result.stdout.bytes().all(|b| b == 1));

        let small = ResponseEnvelope::ok(1, Response::Ack);
        let mut same = small.clone();
        fit_frame(&mut same);
        assert_eq!(same, small);
    }

    #[test]
    fn stop_acks_and_requests_shutdown() {
        let ctx = context();
        let payload = serde_json::to_vec(&RequestEnvelope::new(
            1,
            Request::Stop {
                realm: RealmId::new("dev").unwrap(),
            },
        ))
        .unwrap();
        assert_eq!(
            handle(&ctx, &payload),
            (ResponseEnvelope::ok(1, Response::Ack), true)
        );
    }
}
