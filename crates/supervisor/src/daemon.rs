//! `mini-hypr daemon`: owns the realms of one user and serves protocol
//! requests on a private Unix socket. It spawns nothing itself; realms are
//! started only through [`RealmManager`] and its reviewed backend.

use std::fs::{self, DirBuilder, File};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::framing::{FrameError, read_frame, write_message};
use crate::hypr_ipc::{NestedCommand, Query};
use crate::nested_compositor::CompositorGpu;
use crate::protocol::{
    ProtocolError, RealmId, RealmSummary, Request, RequestEnvelope, Response, ResponseEnvelope,
    check_version,
};
use crate::realm_manager::RealmManager;
use crate::realm_runtime::{Backend, HostBackend, HostConfig, check_private_dir, internal};

const MAX_CONNECTIONS: usize = 16;
/// An idle client is dropped after this long.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_POLL: Duration = Duration::from_millis(100);
const MAX_PENDING_BYTES: u64 = 4096;

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// A bound daemon socket. Removed on drop only if the path still names the
/// socket this daemon created.
#[derive(Debug)]
pub struct Bound {
    listener: UnixListener,
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Bound {
    pub fn dir(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("/"))
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Creates the private socket directory if needed and binds `socket`.
/// Fails if anything already exists at `socket`; nothing is unlinked.
pub fn bind(socket: &Path) -> Result<Bound, String> {
    crate::check_socket_path(socket)?;
    if !socket.is_absolute() {
        return Err("daemon socket path must be absolute".into());
    }
    let dir = socket
        .parent()
        .ok_or("daemon socket path has no directory")?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("create {}: {e}", dir.display()))?;
    check_private_dir(dir)?;
    let listener = UnixListener::bind(socket).map_err(|e| match e.kind() {
        io::ErrorKind::AddrInUse | io::ErrorKind::AlreadyExists => {
            format!("{} already exists; is a daemon running?", socket.display())
        }
        _ => format!("bind {}: {e}", socket.display()),
    })?;
    let meta = fs::symlink_metadata(socket).map_err(|e| format!("stat socket: {e}"))?;
    let bound = Bound {
        listener,
        path: socket.to_owned(),
        dev: meta.dev(),
        ino: meta.ino(),
    };
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod socket: {e}"))?;
    Ok(bound)
}

/// Reads and removes the workspace the CLI handed over for `realm`.
pub fn take_pending_workspace(dir: &Path, realm: &RealmId) -> Result<PathBuf, ProtocolError> {
    check_private_dir(dir).map_err(|e| internal(format!("socket directory: {e}")))?;
    let path = dir.join(format!("pending-create-{}", realm.as_str()));
    let meta = fs::symlink_metadata(&path)
        .map_err(|_| internal("create: no workspace was handed over by the client"))?;
    let result = read_pending(&path, &meta);
    let _ = fs::remove_file(&path);
    result
}

fn read_pending(path: &Path, meta: &fs::Metadata) -> Result<PathBuf, ProtocolError> {
    let bad = |why: &str| internal(format!("create: rejected workspace hand-over: {why}"));
    if !meta.file_type().is_file()
        || meta.uid() != uid()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > MAX_PENDING_BYTES
    {
        return Err(bad("not a private regular file"));
    }
    let file = File::open(path).map_err(|e| bad(&e.to_string()))?;
    let opened = file.metadata().map_err(|e| bad(&e.to_string()))?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err(bad("file changed while opening"));
    }
    let mut text = String::new();
    file.take(MAX_PENDING_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| bad(&e.to_string()))?;
    let workspace = PathBuf::from(&text);
    if !workspace.is_absolute() {
        return Err(bad("workspace is not an absolute path"));
    }
    match workspace.canonicalize() {
        Ok(canonical) if canonical == workspace => {}
        _ => return Err(bad("workspace is not a canonical path")),
    }
    let ws = fs::metadata(&workspace).map_err(|e| bad(&e.to_string()))?;
    if !ws.is_dir() || ws.uid() != uid() {
        return Err(bad("workspace is not a directory owned by this user"));
    }
    Ok(workspace)
}

/// Executes one validated request.
pub fn dispatch<B: Backend>(
    manager: &RealmManager<B>,
    socket_dir: &Path,
    request: Request,
) -> Result<Response, ProtocolError> {
    let realm = |summary| Response::Realm { realm: summary };
    match request {
        Request::Create { realm: id, options } => {
            let workspace = take_pending_workspace(socket_dir, &id)?;
            manager.create(id, options, &workspace).map(realm)
        }
        Request::List => Ok(Response::Realms {
            realms: manager.list(),
        }),
        Request::Status { realm: id } => manager.status(&id).map(realm),
        Request::Exec { realm: id, exec } => manager
            .exec(&id, &exec)
            .map(|result| Response::Exec { result }),
        Request::Launch { realm: id, launch } => manager
            .launch(&id, &launch)
            .map(|pid| Response::Launched { pid }),
        Request::Pause { realm: id } => manager.pause(&id).map(|_| Response::Ack),
        Request::Resume { realm: id } => manager.resume(&id).map(|_| Response::Ack),
        Request::Takeover { realm: id } => manager.takeover(&id).map(|_| Response::Ack),
        Request::Stop { realm: id } => manager.stop(&id).map(|_| Response::Ack),
        Request::Windows { realm: id } => manager
            .windows(&id)
            .map(|windows| Response::Windows { windows }),
        Request::Capture { realm: id } => manager.capture(&id).map(|cap| Response::Captured {
            width: cap.width,
            height: cap.height,
            png_path: cap.png_path.to_string_lossy().into_owned(),
        }),
        Request::Click {
            realm: id,
            x,
            y,
            button,
        } => manager.click(&id, x, y, button).map(|()| Response::Ack),
        Request::Type { realm: id, text } => manager.type_text(&id, &text).map(|()| Response::Ack),
        Request::Key { realm: id, chord } => manager.press_key(&id, &chord).map(|()| Response::Ack),
    }
}

/// Read-only nested compositor queries exposed through `mini-hypr ctl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CtlQuery {
    Windows,
    Monitors,
    Workspaces,
    ActiveWindow,
}

impl CtlQuery {
    fn to_ipc(self) -> Query {
        match self {
            Self::Windows => Query::Clients,
            Self::Monitors => Query::MonitorsAll,
            Self::Workspaces => Query::Workspaces,
            Self::ActiveWindow => Query::ActiveWindow,
        }
    }
}

/// Supervisor-local control extension served on `<socket>.ext` so the frozen
/// v1 protocol socket remains strictly unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExtRequest {
    CtlQuery {
        realm: RealmId,
        query: CtlQuery,
    },
    CtlCommand {
        realm: RealmId,
        command: NestedCommand,
    },
    Peek {
        realm: RealmId,
        enable: bool,
        resume_on_off: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExtResponse {
    Json { data: Value },
    Reply { reply: String },
    Realm { realm: RealmSummary },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtOutcome {
    Ok(ExtResponse),
    Error(ProtocolError),
}

/// Path of the sibling control extension socket (`<socket>.ext`).
pub fn ext_socket_path(socket: &Path) -> Result<PathBuf, String> {
    let mut os = socket.as_os_str().to_owned();
    os.push(".ext");
    let path = PathBuf::from(os);
    crate::check_socket_path(&path)?;
    Ok(path)
}

pub fn dispatch_ext<B: Backend>(
    manager: &RealmManager<B>,
    request: ExtRequest,
) -> Result<ExtResponse, ProtocolError> {
    match request {
        ExtRequest::CtlQuery { realm, query } => manager
            .ctl_query(&realm, query.to_ipc())
            .map(|data| ExtResponse::Json { data }),
        ExtRequest::CtlCommand { realm, command } => manager
            .ctl_command(&realm, &command)
            .map(|reply| ExtResponse::Reply { reply }),
        ExtRequest::Peek {
            realm,
            enable,
            resume_on_off,
        } => manager
            .peek(&realm, enable, resume_on_off)
            .map(|realm| ExtResponse::Realm { realm }),
    }
}

fn serve_ext_connection<B: Backend>(manager: &RealmManager<B>, stream: UnixStream) {
    match getsockopt(&stream, PeerCredentials) {
        Ok(cred) if cred.uid() == uid() => {}
        _ => return,
    }
    let outcome = match read_frame(&stream, IDLE_TIMEOUT) {
        Ok(frame) => match serde_json::from_slice::<ExtRequest>(&frame) {
            Ok(req) => match dispatch_ext(manager, req) {
                Ok(resp) => ExtOutcome::Ok(resp),
                Err(err) => ExtOutcome::Error(err),
            },
            Err(err) => ExtOutcome::Error(ProtocolError::Malformed {
                message: err.to_string(),
            }),
        },
        Err(FrameError::Closed | FrameError::TimedOut | FrameError::Io(_)) => return,
        Err(err) => ExtOutcome::Error(err.to_protocol()),
    };
    let _ = write_message(&stream, &outcome, WRITE_TIMEOUT);
}

/// Decodes one frame: version first, then shape, then field validation.
fn decode(frame: &[u8]) -> (u64, Result<Request, ProtocolError>) {
    let value: Value = match serde_json::from_slice(frame) {
        Ok(value) => value,
        Err(e) => {
            return (
                0,
                Err(ProtocolError::Malformed {
                    message: e.to_string(),
                }),
            );
        }
    };
    let id = value.get("id").and_then(Value::as_u64).unwrap_or(0);
    if let Some(version) = value.get("version").and_then(Value::as_u64) {
        let version = u32::try_from(version).unwrap_or(u32::MAX);
        if let Err(err) = check_version(version) {
            return (id, Err(err));
        }
    }
    let envelope: RequestEnvelope = match serde_json::from_value(value) {
        Ok(envelope) => envelope,
        Err(e) => {
            return (
                id,
                Err(ProtocolError::Malformed {
                    message: e.to_string(),
                }),
            );
        }
    };
    let result = envelope.validate().map(|()| envelope.request);
    (envelope.id, result)
}

fn serve_connection<B: Backend>(manager: &RealmManager<B>, socket_dir: &Path, stream: UnixStream) {
    match getsockopt(&stream, PeerCredentials) {
        Ok(cred) if cred.uid() == uid() => {}
        _ => return,
    }
    loop {
        let (id, result, fatal) = match read_frame(&stream, IDLE_TIMEOUT) {
            Ok(frame) => {
                let (id, request) = decode(&frame);
                (
                    id,
                    request.and_then(|r| dispatch(manager, socket_dir, r)),
                    false,
                )
            }
            Err(FrameError::Closed | FrameError::TimedOut | FrameError::Io(_)) => return,
            Err(err) => (0, Err(err.to_protocol()), true),
        };
        let reply = match result {
            Ok(response) => ResponseEnvelope::ok(id, response),
            Err(error) => {
                if matches!(error, ProtocolError::Internal { .. }) {
                    eprintln!("mini-hypr daemon: {error}");
                }
                ResponseEnvelope::error(id, error)
            }
        };
        if write_message(&stream, &reply, WRITE_TIMEOUT).is_err() || fatal {
            return;
        }
    }
}

fn serve<B: Backend + Send + Sync + 'static>(
    manager: Arc<RealmManager<B>>,
    bound: &Bound,
    stop: &AtomicBool,
) -> io::Result<()> {
    bound.listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Relaxed) {
        let stream = match bound.listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL);
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS
            || stream.set_nonblocking(false).is_err()
        {
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let (manager, active, dir) = (
            Arc::clone(&manager),
            Arc::clone(&active),
            bound.dir().to_owned(),
        );
        thread::spawn(move || {
            serve_connection(&manager, &dir, stream);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn serve_ext<B: Backend + Send + Sync + 'static>(
    manager: Arc<RealmManager<B>>,
    bound: &Bound,
    stop: &AtomicBool,
) -> io::Result<()> {
    bound.listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Relaxed) {
        let stream = match bound.listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL);
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS
            || stream.set_nonblocking(false).is_err()
        {
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let (manager, active) = (Arc::clone(&manager), Arc::clone(&active));
        thread::spawn(move || {
            serve_ext_connection(&manager, stream);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// Runs the daemon in the foreground until SIGINT, SIGTERM, SIGHUP or
/// SIGQUIT, then stops every realm and removes its socket.
///
/// `compositor_gpu` is software unless the caller passed
/// `--nvidia-render-bundle`. The agent sandbox stays without GPU either way.
pub fn main(socket: &Path, compositor_gpu: CompositorGpu) -> ExitCode {
    let config = match HostConfig::from_env() {
        Ok(config) => config.with_compositor_gpu(compositor_gpu),
        Err(err) => {
            eprintln!("mini-hypr daemon: host configuration: {err}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = config.compositor_gpu().verify() {
        eprintln!("mini-hypr daemon: compositor gpu: {err}");
        return ExitCode::from(1);
    }
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
        signal_hook::consts::SIGQUIT,
    ] {
        if let Err(err) = signal_hook::flag::register(signal, Arc::clone(&stop)) {
            eprintln!("mini-hypr daemon: cannot handle signal {signal}: {err}");
            return ExitCode::from(1);
        }
    }
    let bound = match bind(socket) {
        Ok(bound) => bound,
        Err(err) => {
            eprintln!("mini-hypr daemon: {err}");
            return ExitCode::from(1);
        }
    };
    let ext_bound = match ext_socket_path(socket).and_then(|p| bind(&p)) {
        Ok(ext) => Some(ext),
        Err(err) => {
            eprintln!("mini-hypr daemon: ext socket unavailable ({err}); ctl/peek disabled");
            None
        }
    };
    let manager = Arc::new(RealmManager::new(HostBackend::new(config)));
    let ext_thread = ext_bound.map(|ext| {
        let manager = Arc::clone(&manager);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let _ = serve_ext(manager, &ext, &stop);
            drop(ext);
        })
    });
    let served = serve(Arc::clone(&manager), &bound, &stop);
    stop.store(true, Ordering::SeqCst);
    if let Some(handle) = ext_thread {
        let _ = handle.join();
    }
    let stopped = manager.stop_all();
    drop(bound);
    let mut code = 0;
    if let Err(err) = served {
        eprintln!("mini-hypr daemon: accept failed: {err}");
        code = 1;
    }
    if let Err(err) = stopped {
        eprintln!("mini-hypr daemon: stopping realms: {err}");
        code = 1;
    }
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::PROTOCOL_VERSION;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, symlink};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!("mh-d-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn realm() -> RealmId {
        RealmId::new("dev").unwrap()
    }

    fn write_pending(dir: &Path, text: &str, mode: u32) -> PathBuf {
        let path = dir.join("pending-create-dev");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn bind_creates_private_dir_and_refuses_existing_path() {
        let tmp = TempDir::new("bind");
        let socket = tmp.0.join("run/d.sock");
        let bound = bind(&socket).unwrap();
        let dir_mode = fs::metadata(tmp.0.join("run")).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(fs::metadata(&socket).unwrap().mode() & 0o777, 0o600);
        assert!(bind(&socket).unwrap_err().contains("already exists"));
        drop(bound);
        assert!(!socket.exists());

        let foreign = tmp.0.join("run/foreign.sock");
        fs::write(&foreign, "x").unwrap();
        assert!(bind(&foreign).is_err());
        assert_eq!(fs::read(&foreign).unwrap(), b"x");

        let open = tmp.0.join("open");
        DirBuilder::new().mode(0o755).create(&open).unwrap();
        assert!(bind(&open.join("d.sock")).is_err());
        assert!(!open.join("d.sock").exists());
        assert!(bind(Path::new("rel.sock")).is_err());
    }

    #[test]
    fn replaced_socket_is_not_removed() {
        let tmp = TempDir::new("replace");
        let socket = tmp.0.join("d.sock");
        let bound = bind(&socket).unwrap();
        fs::remove_file(&socket).unwrap();
        fs::write(&socket, "other").unwrap();
        drop(bound);
        assert_eq!(fs::read(&socket).unwrap(), b"other");
    }

    #[test]
    fn pending_workspace_is_read_once() {
        let tmp = TempDir::new("pending");
        let ws = tmp.0.join("ws");
        fs::create_dir(&ws).unwrap();
        let path = write_pending(&tmp.0, ws.to_str().unwrap(), 0o600);
        assert_eq!(take_pending_workspace(&tmp.0, &realm()), Ok(ws.clone()));
        assert!(!path.exists());
        assert!(take_pending_workspace(&tmp.0, &realm()).is_err());
    }

    #[test]
    fn pending_workspace_rejections_unlink_the_file() {
        let tmp = TempDir::new("reject");
        let ws = tmp.0.join("ws");
        fs::create_dir(&ws).unwrap();
        fs::write(tmp.0.join("file"), "").unwrap();
        symlink(&ws, tmp.0.join("link")).unwrap();
        let ws_text = ws.to_str().unwrap().to_string();
        let cases = [
            (format!("{ws_text}/../ws"), 0o600),
            (tmp.0.join("link").to_str().unwrap().into(), 0o600),
            (tmp.0.join("file").to_str().unwrap().into(), 0o600),
            (tmp.0.join("missing").to_str().unwrap().into(), 0o600),
            ("ws".into(), 0o600),
            (format!("{ws_text}\n"), 0o600),
            (ws_text.clone(), 0o644),
            ("/".repeat(5000), 0o600),
        ];
        for (text, mode) in cases {
            let path = write_pending(&tmp.0, &text, mode);
            assert!(
                take_pending_workspace(&tmp.0, &realm()).is_err(),
                "{text:?} {mode:o}"
            );
            assert!(!path.exists());
        }

        let target = write_pending(&tmp.0, &ws_text, 0o600);
        let moved = tmp.0.join("target");
        fs::rename(&target, &moved).unwrap();
        symlink(&moved, &target).unwrap();
        assert!(take_pending_workspace(&tmp.0, &realm()).is_err());
        assert!(fs::symlink_metadata(&target).is_err());
    }

    #[test]
    fn decode_checks_version_then_shape_then_fields() {
        let (id, res) = decode(br#"{"version":2,"id":7,"request":{"op":"nope"}}"#);
        assert_eq!(id, 7);
        assert_eq!(
            res,
            Err(ProtocolError::UnsupportedVersion {
                expected: PROTOCOL_VERSION,
                actual: 2
            })
        );
        let (id, res) = decode(br#"{"version":1,"id":8,"request":{"op":"nope"}}"#);
        assert_eq!(id, 8);
        assert!(matches!(res, Err(ProtocolError::Malformed { .. })));
        assert!(matches!(
            decode(b"[").1,
            Err(ProtocolError::Malformed { .. })
        ));
        let (_, res) =
            decode(br#"{"version":1,"id":9,"request":{"op":"type","realm":"dev","text":""}}"#);
        assert!(matches!(res, Err(ProtocolError::InvalidRequest { .. })));
        let (id, res) = decode(br#"{"version":1,"id":10,"request":{"op":"list"}}"#);
        assert_eq!((id, res), (10, Ok(Request::List)));
    }
}
