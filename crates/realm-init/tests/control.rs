//! End-to-end control socket tests for realm-init, run as an ordinary
//! process (not PID 1, no Bubblewrap). Child tracking is process-wide and a
//! `stop` terminates every tracked group, so the tests run one at a time.

use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mini_hypr_realm_init::bus::start_private_bus;
use mini_hypr_realm_init::peer::PeerPolicy;
use mini_hypr_realm_init::policy::Config;
use mini_hypr_realm_init::protocol::{
    ExecRequest, ExecResult, LaunchRequest, MAX_FRAME_BYTES, Outcome, ProtocolError, RealmId,
    Request, RequestEnvelope, Response, ResponseEnvelope, ValidationError,
};
use mini_hypr_realm_init::server::{Counters, MAX_CONNECTIONS, Server};
use mini_hypr_supervisor::framing::{read_message, write_frame, write_message};
use rustix::io::Errno;
use rustix::process::{Pid, test_kill_process};

const IO: Duration = Duration::from_secs(10);

static SERIAL: Mutex<()> = Mutex::new(());
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Realm {
    _guard: MutexGuard<'static, ()>,
    base: PathBuf,
    config: Config,
    server: Option<JoinHandle<()>>,
    stop_flag: Arc<AtomicBool>,
    counters: Counters,
    /// Whether this process passes the server's peer policy.
    trusted: bool,
    next_id: u64,
}

impl Realm {
    fn start(grace: Duration, dbus: bool) -> Self {
        Self::start_with(grace, dbus, PeerPolicy::same_namespace_for_tests())
    }

    fn start_with(grace: Duration, dbus: bool, policy: PeerPolicy) -> Self {
        let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!(
            "ri-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&base);
        for dir in ["ws", "home", "run", "ctl"] {
            fs::create_dir_all(base.join(dir)).unwrap();
        }
        fs::set_permissions(base.join("ctl"), fs::Permissions::from_mode(0o700)).unwrap();
        let mut config = Config::sandbox(base.join("ctl"));
        config.workspace = base.join("ws");
        config.home = base.join("home");
        config.runtime_dir = base.join("run");
        config.wayland_display = "wayland-test".into();
        config.shutdown_grace = grace;
        config.request_timeout = IO;
        config.dbus_daemon = dbus.then(|| "/usr/bin/dbus-daemon".into());

        let bus = start_private_bus(&config).expect("private bus");
        assert_eq!(bus.is_some(), dbus);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let server = Server::bind(config.clone(), bus, Arc::clone(&stop_flag), policy).unwrap();
        let counters = server.counters();
        let server = thread::spawn(move || server.run().unwrap());
        Self {
            _guard: guard,
            base,
            config,
            server: Some(server),
            stop_flag,
            counters,
            trusted: policy == PeerPolicy::same_namespace_for_tests(),
            next_id: 0,
        }
    }

    fn connect(&self) -> UnixStream {
        UnixStream::connect(self.config.socket_path()).unwrap()
    }

    fn call(&mut self, request: Request) -> Result<Response, ProtocolError> {
        self.next_id += 1;
        let id = self.next_id;
        let stream = self.connect();
        write_message(&stream, &RequestEnvelope::new(id, request), IO).unwrap();
        let response: ResponseEnvelope = read_message(&stream, IO).unwrap();
        assert_eq!((response.version, response.id), (1, id));
        match response.outcome {
            Outcome::Ok(ok) => Ok(ok),
            Outcome::Error(err) => Err(err),
        }
    }

    fn exec(&mut self, request: ExecRequest) -> Result<ExecResult, ProtocolError> {
        match self.call(Request::Exec {
            realm: realm(),
            exec: request,
        })? {
            Response::Exec { result } => Ok(result),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn launch(&mut self, argv: &[&str]) -> u32 {
        let launch = LaunchRequest {
            argv: strings(argv),
            cwd: None,
            env: BTreeMap::new(),
        };
        match self.call(Request::Launch {
            realm: realm(),
            launch,
        }) {
            Ok(Response::Launched { pid }) => pid,
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Sends `stop` and returns how long the server took to finish.
    fn stop(&mut self) -> Duration {
        let start = Instant::now();
        assert_eq!(
            self.call(Request::Stop { realm: realm() }),
            Ok(Response::Ack)
        );
        self.server.take().unwrap().join().unwrap();
        assert!(!self.config.socket_path().exists());
        start.elapsed()
    }

    /// Stops through the flag, as a signal would.
    fn stop_by_flag(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.server.take().unwrap().join().unwrap();
        assert!(!self.config.socket_path().exists());
    }

    fn ws(&self) -> PathBuf {
        fs::canonicalize(self.base.join("ws")).unwrap()
    }
}

impl Drop for Realm {
    fn drop(&mut self) {
        if self.server.is_some() && !thread::panicking() {
            if self.trusted {
                self.stop();
            } else {
                self.stop_by_flag();
            }
        }
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn realm() -> RealmId {
    RealmId::new("dev").unwrap()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn req(argv: &[&str]) -> ExecRequest {
    ExecRequest::new(strings(argv))
}

fn alive(pid: u32) -> bool {
    let pid = Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
    test_kill_process(pid) != Err(Errno::SRCH)
}

fn wait_dead(pid: u32, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if !alive(pid) {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

#[test]
fn exec_reports_exact_output_and_status() {
    let mut r = Realm::start(Duration::from_secs(1), false);
    let result = r.exec(req(&["/usr/bin/printf", "hello"])).unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.signal, None);
    assert!(!result.timed_out);
    assert_eq!(result.stdout, "hello");
    assert_eq!(result.stderr, "");
    assert!(!result.stdout_truncated && !result.stderr_truncated);

    let result = r
        .exec(req(&[
            "/usr/bin/sh",
            "-c",
            "printf out; printf err >&2; exit 3",
        ]))
        .unwrap();
    assert_eq!(
        (
            result.exit_code,
            result.signal,
            result.stdout.as_str(),
            result.stderr.as_str()
        ),
        (Some(3), None, "out", "err")
    );

    // Invalid UTF-8 is replaced, not rejected.
    let result = r.exec(req(&["/usr/bin/printf", "a\\377b"])).unwrap();
    assert_eq!(result.stdout, "a\u{fffd}b");
}

#[test]
fn output_is_capped_exactly_per_stream() {
    let mut r = Realm::start(Duration::from_secs(1), false);
    let mut request = req(&["/usr/bin/sh", "-c", "printf abcdefgh; printf 12345 >&2"]);
    request.max_output_bytes = 5;
    let result = r.exec(request).unwrap();
    assert_eq!(result.stdout, "abcde");
    assert!(result.stdout_truncated);
    assert_eq!(result.stderr, "12345");
    assert!(!result.stderr_truncated);
    assert_eq!(result.exit_code, Some(0));

    // Large output past the cap is drained, so the writer never blocks.
    let mut request = req(&["/usr/bin/head", "-c", "3000000", "/dev/zero"]);
    request.max_output_bytes = 1;
    let result = r.exec(request).unwrap();
    assert_eq!(result.stdout, "\0");
    assert!(result.stdout_truncated);
    assert_eq!(result.exit_code, Some(0));
}

#[test]
fn timeout_kills_the_group_and_signals_are_reported() {
    let mut r = Realm::start(Duration::from_secs(1), false);
    let mut request = req(&["/usr/bin/sleep", "30"]);
    request.timeout_ms = 200;
    let result = r.exec(request).unwrap();
    assert!(result.timed_out);
    assert_eq!((result.exit_code, result.signal), (None, Some(9)));
    assert!(
        (200..3000).contains(&result.duration_ms),
        "{}",
        result.duration_ms
    );

    let result = r
        .exec(req(&["/usr/bin/sh", "-c", "kill -TERM $$"]))
        .unwrap();
    assert!(!result.timed_out);
    assert_eq!((result.exit_code, result.signal), (None, Some(15)));
}

#[test]
fn exec_does_not_leave_background_processes() {
    let mut r = Realm::start(Duration::from_secs(1), false);
    let start = Instant::now();
    let result = r
        .exec(req(&["/usr/bin/sh", "-c", "/usr/bin/sleep 30 & echo $!"]))
        .unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(result.exit_code, Some(0));
    let stray: u32 = result.stdout.trim().parse().unwrap();
    assert!(
        wait_dead(stray, Duration::from_secs(2)),
        "stray {stray} survived"
    );
}

#[test]
fn escaped_pipe_holder_does_not_block_exec() {
    let mut r = Realm::start(Duration::from_secs(1), false);
    if !Path::new("/usr/bin/setsid").is_file() {
        eprintln!("skipped: /usr/bin/setsid is not installed");
        return;
    }
    let start = Instant::now();
    let result = r
        .exec(req(&[
            "/usr/bin/sh",
            "-c",
            "/usr/bin/setsid /usr/bin/sleep 3 & echo started",
        ]))
        .unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout, "started\n");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn cwd_is_anchored_in_the_workspace() {
    let mut r = Realm::start(Duration::from_secs(1), false);
    let ws = r.ws();
    fs::create_dir_all(ws.join("proj/sub")).unwrap();
    symlink(r.base.join("home"), ws.join("escape")).unwrap();

    let result = r.exec(req(&["/usr/bin/pwd", "-P"])).unwrap();
    assert_eq!(result.stdout, format!("{}\n", ws.display()));

    let mut request = req(&["/usr/bin/pwd", "-P"]);
    request.cwd = Some("proj/sub".into());
    let result = r.exec(request).unwrap();
    assert_eq!(
        result.stdout,
        format!("{}\n", ws.join("proj/sub").display())
    );

    for (cwd, detail) in [
        ("../home", ValidationError::CwdParentTraversal),
        ("escape", ValidationError::CwdParentTraversal),
        ("/etc", ValidationError::CwdAbsolute),
    ] {
        let mut request = req(&["/usr/bin/pwd"]);
        request.cwd = Some(cwd.into());
        assert_eq!(
            r.exec(request).unwrap_err(),
            ProtocolError::InvalidRequest { detail },
            "{cwd}"
        );
    }

    let mut request = req(&["/usr/bin/pwd"]);
    request.cwd = Some("missing".into());
    assert!(matches!(
        r.exec(request).unwrap_err(),
        ProtocolError::Internal { .. }
    ));
}

#[test]
fn environment_is_exactly_the_private_set() {
    let mut r = Realm::start(Duration::from_secs(1), false);
    let mut request = req(&["/usr/bin/env"]);
    request.env.insert("FOO".into(), "bar baz".into());
    let result = r.exec(request).unwrap();
    let mut lines: Vec<&str> = result.stdout.lines().collect();
    lines.sort_unstable();
    let home = format!("HOME={}", r.config.home.display());
    let runtime = format!("XDG_RUNTIME_DIR={}", r.config.runtime_dir.display());
    let mut expected = vec![
        "FOO=bar baz",
        home.as_str(),
        "LANG=C.UTF-8",
        "PATH=/usr/bin",
        "WAYLAND_DISPLAY=wayland-test",
        runtime.as_str(),
        "XDG_SESSION_TYPE=wayland",
    ];
    expected.sort_unstable();
    assert_eq!(lines, expected);

    for name in ["SSH_AUTH_SOCK", "LD_PRELOAD", "LD_DEBUG", "HOME"] {
        let mut request = req(&["/usr/bin/env"]);
        request.env.insert(name.into(), "x".into());
        assert_eq!(
            r.exec(request).unwrap_err(),
            ProtocolError::InvalidRequest {
                detail: ValidationError::ReservedEnvName { name: name.into() }
            }
        );
    }
}

#[test]
fn requests_are_validated_again_and_failures_are_visible() {
    let mut r = Realm::start(Duration::from_secs(1), false);
    let mut request = req(&["/usr/bin/true"]);
    request.timeout_ms = 0;
    assert!(matches!(
        r.exec(request).unwrap_err(),
        ProtocolError::InvalidRequest {
            detail: ValidationError::OutOfRange { .. }
        }
    ));
    assert_eq!(
        r.exec(req(&[""])).unwrap_err(),
        ProtocolError::InvalidRequest {
            detail: ValidationError::EmptyProgram
        }
    );
    match r.exec(req(&["/nonexistent/program"])) {
        Err(ProtocolError::Internal { message }) => {
            assert!(message.contains("/nonexistent/program"), "{message}");
        }
        other => panic!("unexpected {other:?}"),
    }
    // A failed spawn leaves the server healthy.
    assert_eq!(r.exec(req(&["/usr/bin/true"])).unwrap().exit_code, Some(0));

    assert!(matches!(
        r.call(Request::List),
        Err(ProtocolError::FeatureUnavailable { feature, .. }) if feature == "list"
    ));
}

#[test]
fn oversized_frame_is_answered_then_closed() {
    let r = Realm::start(Duration::from_secs(1), false);
    let mut stream = r.connect();
    let len = u32::try_from(MAX_FRAME_BYTES + 1).unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    let response: ResponseEnvelope = read_message(&stream, IO).unwrap();
    assert_eq!(
        response,
        ResponseEnvelope::error(
            0,
            ProtocolError::FrameTooLarge {
                max: MAX_FRAME_BYTES,
                actual: MAX_FRAME_BYTES + 1
            }
        )
    );
    assert!(read_message::<ResponseEnvelope>(&stream, IO).is_err());

    // One connection carries several requests.
    let stream = r.connect();
    for id in 1..=3 {
        let request = RequestEnvelope::new(
            id,
            Request::Exec {
                realm: realm(),
                exec: req(&["/usr/bin/true"]),
            },
        );
        write_frame(&stream, &serde_json::to_vec(&request).unwrap(), IO).unwrap();
        let response: ResponseEnvelope = read_message(&stream, IO).unwrap();
        assert_eq!(response.id, id);
    }
}

#[test]
fn launch_is_tracked_and_stop_terminates_it() {
    let mut r = Realm::start(Duration::from_secs(2), false);
    let pid = r.launch(&["/usr/bin/sleep", "30"]);
    thread::sleep(Duration::from_millis(100));
    assert!(alive(pid));
    // An exited launch is reaped, not left as a zombie.
    let quick = r.launch(&["/usr/bin/true"]);
    assert!(wait_dead(quick, Duration::from_secs(2)));
    let elapsed = r.stop();
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    assert!(wait_dead(pid, Duration::from_secs(1)));
}

#[test]
fn stop_kills_workloads_that_ignore_sigterm_after_the_grace() {
    let mut r = Realm::start(Duration::from_millis(300), false);
    let marker = r.ws().join("trapped");
    let pid = r.launch(&[
        "/usr/bin/sh",
        "-c",
        "trap '' TERM; : > trapped; while :; do /usr/bin/sleep 0.05; done",
    ]);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !marker.exists() {
        assert!(Instant::now() < deadline, "launch did not start");
        thread::sleep(Duration::from_millis(10));
    }
    let elapsed = r.stop();
    assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    assert!(wait_dead(pid, Duration::from_secs(1)));
}

#[test]
fn private_session_bus_is_started_and_stopped() {
    if !Path::new("/usr/bin/dbus-daemon").is_file() {
        eprintln!("skipped: /usr/bin/dbus-daemon is not installed");
        return;
    }
    let mut r = Realm::start(Duration::from_secs(2), true);
    let socket = r.config.session_bus_socket();
    assert!(socket.exists());
    let address = format!("unix:path={}", socket.display());

    let result = r
        .exec(req(&["/usr/bin/printenv", "DBUS_SESSION_BUS_ADDRESS"]))
        .unwrap();
    assert_eq!(result.stdout, format!("{address}\n"));

    if Path::new("/usr/bin/dbus-send").is_file() {
        let result = r
            .exec(req(&[
                "/usr/bin/dbus-send",
                "--session",
                "--print-reply",
                "--dest=org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus.GetId",
            ]))
            .unwrap();
        assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
    }

    let elapsed = r.stop();
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    let deadline = Instant::now() + Duration::from_secs(2);
    while UnixStream::connect(&socket).is_ok() {
        assert!(Instant::now() < deadline, "bus still accepts connections");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Reads until EOF or reset and returns what arrived.
fn read_to_close(mut stream: &UnixStream) -> Vec<u8> {
    stream.set_read_timeout(Some(IO)).unwrap();
    let mut got = Vec::new();
    match stream.read_to_end(&mut got) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::ConnectionReset => {}
        Err(err) => panic!("connection was not closed: {err}"),
    }
    got
}

fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + IO;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn stop_frame(id: u64) -> Vec<u8> {
    serde_json::to_vec(&RequestEnvelope::new(id, Request::Stop { realm: realm() })).unwrap()
}

#[test]
fn same_namespace_peer_is_rejected_before_any_read() {
    // This process is visible in the server's PID namespace, like a workload.
    let r = Realm::start_with(Duration::from_secs(1), false, PeerPolicy::host_supervisor());

    // An idle peer is closed at once, long before the 10 s request timeout.
    let start = Instant::now();
    assert_eq!(read_to_close(&r.connect()), b"");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );

    let oversized = u32::try_from(MAX_FRAME_BYTES + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    let mut malformed = 8u32.to_be_bytes().to_vec();
    malformed.extend_from_slice(b"not json");
    let mut stop = u32::try_from(stop_frame(1).len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    stop.extend(stop_frame(1));
    for input in [oversized, malformed, vec![0xff; 64 * 1024], stop] {
        let mut stream = r.connect();
        // The server may already have closed the stream.
        let _ = stream.write_all(&input);
        assert_eq!(
            read_to_close(&stream),
            b"",
            "no reply to {} bytes",
            input.len()
        );
    }

    // 5 checked above plus a burst: none took a slot and the realm still runs.
    let burst: Vec<_> = (0..20).map(|_| r.connect()).collect();
    wait_for("rejections", || {
        r.counters.rejected_peers.load(Ordering::SeqCst) == 25
    });
    drop(burst);
    assert_eq!(r.counters.active.load(Ordering::SeqCst), 0);
    assert!(!r.server.as_ref().unwrap().is_finished());
    assert!(r.config.socket_path().exists());
}

#[test]
fn connection_slots_are_bounded_and_released() {
    let r = Realm::start(Duration::from_secs(1), false);
    let mut idle: Vec<_> = (0..MAX_CONNECTIONS).map(|_| r.connect()).collect();
    wait_for("full slots", || {
        r.counters.active.load(Ordering::SeqCst) == MAX_CONNECTIONS
    });

    // A ninth trusted peer is closed without a reply, even with a valid request.
    let extra = r.connect();
    write_frame(&extra, &stop_frame(7), IO).unwrap();
    assert_eq!(read_to_close(&extra), b"");
    assert_eq!(r.counters.active.load(Ordering::SeqCst), MAX_CONNECTIONS);
    assert_eq!(r.counters.rejected_peers.load(Ordering::SeqCst), 0);

    drop(idle.pop());
    wait_for("a free slot", || {
        r.counters.active.load(Ordering::SeqCst) == MAX_CONNECTIONS - 1
    });
    let stream = r.connect();
    let request = RequestEnvelope::new(
        8,
        Request::Exec {
            realm: realm(),
            exec: req(&["/usr/bin/true"]),
        },
    );
    write_message(&stream, &request, IO).unwrap();
    let response: ResponseEnvelope = read_message(&stream, IO).unwrap();
    assert_eq!(response.id, 8);
    assert!(matches!(
        response.outcome,
        Outcome::Ok(Response::Exec { .. })
    ));
}

#[test]
fn control_socket_must_be_private_and_new() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let base = std::env::temp_dir().join(format!("ri-sock-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let config = Config::sandbox(base.clone());
    let bind = || {
        Server::bind(
            config.clone(),
            None,
            Arc::new(AtomicBool::new(false)),
            PeerPolicy::host_supervisor(),
        )
    };

    fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(bind().err().unwrap().kind(), ErrorKind::PermissionDenied);
    assert!(!config.socket_path().exists());

    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    let decoy = std::os::unix::net::UnixListener::bind(config.socket_path()).unwrap();
    assert_eq!(bind().err().unwrap().kind(), ErrorKind::AddrInUse);
    // The existing socket still answers.
    let _client = UnixStream::connect(config.socket_path()).unwrap();
    assert!(decoy.accept().is_ok());
    drop(decoy);
    fs::remove_file(config.socket_path()).unwrap();

    let first = bind().unwrap();
    assert_eq!(bind().err().unwrap().kind(), ErrorKind::AddrInUse);
    let mode = fs::symlink_metadata(config.socket_path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o600);
    drop(first);
    assert!(!config.socket_path().exists());
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn replaced_socket_shuts_the_realm_down_and_is_not_unlinked() {
    let mut r = Realm::start(Duration::from_secs(1), false);
    let pid = r.launch(&["/usr/bin/sleep", "30"]);
    let path = r.config.socket_path();
    fs::rename(&path, r.base.join("ctl/moved")).unwrap();
    let impostor = std::os::unix::net::UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let server = r.server.take().unwrap();
    wait_for("shutdown", || server.is_finished());
    assert!(server.join().is_err(), "run must report the lost socket");
    assert!(wait_dead(pid, Duration::from_secs(5)));
    assert!(path.exists(), "the impostor must not be removed");
    drop(impostor);
}

/// Runs the real binary as PID 1 of a new user and PID namespace, as bwrap
/// does, so this test process is an outside peer with PID 0.
struct Namespaced {
    child: std::process::Child,
    dir: PathBuf,
}

impl Namespaced {
    fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("ri-ns-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let child = Command::new("unshare")
            .args([
                "--user",
                "--map-current-user",
                "--pid",
                "--fork",
                "--kill-child",
            ])
            .arg(env!("CARGO_BIN_EXE_realm-init"))
            .arg("--control")
            .arg(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("unshare is required for this test");
        let socket = dir.join("realm-init.sock");
        wait_for("namespaced socket", || socket.exists());
        Self { child, dir }
    }

    fn connect(&self) -> UnixStream {
        UnixStream::connect(self.dir.join("realm-init.sock")).unwrap()
    }
}

impl Drop for Namespaced {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn production_binary_accepts_an_outside_peer_and_stops() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut ns = Namespaced::start();

    // The workspace does not exist here, so exec fails, but visibly: the
    // request was read and answered.
    let stream = ns.connect();
    let exec = RequestEnvelope::new(
        1,
        Request::Exec {
            realm: realm(),
            exec: req(&["/usr/bin/true"]),
        },
    );
    write_message(&stream, &exec, IO).unwrap();
    let response: ResponseEnvelope = read_message(&stream, IO).unwrap();
    assert_eq!(response.id, 1);
    assert!(
        matches!(
            response.outcome,
            Outcome::Error(ProtocolError::Internal { .. })
        ),
        "{response:?}"
    );

    write_frame(&stream, &stop_frame(2), IO).unwrap();
    let response: ResponseEnvelope = read_message(&stream, IO).unwrap();
    assert_eq!(response, ResponseEnvelope::ok(2, Response::Ack));
    let deadline = Instant::now() + IO;
    let status = loop {
        if let Some(status) = ns.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "realm-init did not exit");
        thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "{status}");
    assert!(!ns.dir.join("realm-init.sock").exists());
}
