//! Client side of the CLI-to-daemon socket. It only connects to an existing
//! daemon socket; it never binds, creates or starts anything.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};

use crate::daemon::{ExtOutcome, ExtRequest, ExtResponse, ext_socket_path};
use crate::framing::{read_message, write_message};
use crate::protocol::{
    PROTOCOL_VERSION, ProtocolError, RealmId, Request, RequestEnvelope, Response, ResponseEnvelope,
};
use crate::realm_runtime::{check_private_dir, internal};

/// Name of the per-socket default below `XDG_RUNTIME_DIR`.
pub const DEFAULT_SOCKET_NAME: &str = "mini-hypr.sock";
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Creating a realm waits for the nested compositor and the sandbox.
const REPLY_TIMEOUT: Duration = Duration::from_secs(600);
const EXEC_REPLY_SLACK: Duration = Duration::from_secs(60);

/// `$XDG_RUNTIME_DIR/mini-hypr.sock`.
pub fn default_socket(runtime_dir: Option<&std::ffi::OsStr>) -> Result<PathBuf, ProtocolError> {
    match runtime_dir {
        Some(dir) if !dir.is_empty() && Path::new(dir).is_absolute() => {
            Ok(Path::new(dir).join(DEFAULT_SOCKET_NAME))
        }
        _ => Err(internal(
            "XDG_RUNTIME_DIR is not set to an absolute path; pass --socket",
        )),
    }
}

/// File through which `create` hands the canonical workspace to the daemon
/// that owns `socket`. It lives next to the socket, in the daemon's private
/// directory, so the protocol `create` request stays unchanged.
pub fn pending_create_path(socket: &Path, realm: &RealmId) -> Result<PathBuf, ProtocolError> {
    let dir = socket
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| internal("daemon socket path has no directory"))?;
    Ok(dir.join(format!("pending-create-{}", realm.as_str())))
}

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn connect(socket: &Path) -> Result<UnixStream, ProtocolError> {
    let stream = UnixStream::connect(socket).map_err(|e| {
        internal(format!(
            "cannot connect to the mini-hypr daemon at {}: {e}",
            socket.display()
        ))
    })?;
    let cred = getsockopt(&stream, PeerCredentials)
        .map_err(|e| internal(format!("cannot read daemon credentials: {e}")))?;
    if cred.uid() != uid() {
        return Err(internal(format!(
            "daemon socket belongs to uid {}, not {}",
            cred.uid(),
            uid()
        )));
    }
    Ok(stream)
}

fn reply_timeout(request: &Request) -> Duration {
    match request {
        Request::Exec { exec, .. } => Duration::from_millis(exec.timeout_ms) + EXEC_REPLY_SLACK,
        _ => REPLY_TIMEOUT,
    }
}

fn exchange(stream: &UnixStream, request: Request) -> Result<Response, ProtocolError> {
    let id = u64::from(std::process::id());
    let timeout = reply_timeout(&request);
    write_message(stream, &RequestEnvelope::new(id, request), WRITE_TIMEOUT)
        .map_err(|e| internal(format!("cannot send request: {e}")))?;
    let reply: ResponseEnvelope = read_message(stream, timeout)
        .map_err(|e| internal(format!("no valid reply from the daemon: {e}")))?;
    if reply.version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion {
            expected: PROTOCOL_VERSION,
            actual: reply.version,
        });
    }
    if reply.id != id {
        return Err(internal(format!(
            "daemon replied to request {} instead of {id}",
            reply.id
        )));
    }
    match reply.outcome {
        crate::protocol::Outcome::Ok(response) => Ok(response),
        crate::protocol::Outcome::Error(err) => Err(err),
    }
}

fn write_pending(path: &Path, workspace: &Path) -> Result<(), ProtocolError> {
    let dir = path.parent().unwrap_or(Path::new("/"));
    check_private_dir(dir).map_err(|e| internal(format!("daemon socket directory: {e}")))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => internal(format!(
                "another create is pending for this realm ({} exists)",
                path.display()
            )),
            _ => internal(format!("cannot hand the workspace to the daemon: {e}")),
        })?;
    let text = workspace
        .to_str()
        .ok_or_else(|| internal("workspace path is not UTF-8"))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(path);
            internal(format!("cannot hand the workspace to the daemon: {e}"))
        })
}

/// Sends one request and returns the daemon's answer. `workspace` is the
/// canonical workspace of a `create` request.
pub fn send(
    socket: &Path,
    request: Request,
    workspace: Option<&Path>,
) -> Result<Response, ProtocolError> {
    let stream = connect(socket)?;
    let pending = match (&request, workspace) {
        (Request::Create { realm, .. }, Some(workspace)) => {
            let path = pending_create_path(socket, realm)?;
            write_pending(&path, workspace)?;
            Some(path)
        }
        (Request::Create { .. }, None) => return Err(internal("create needs a workspace")),
        _ => None,
    };
    let result = exchange(&stream, request);
    if let Some(path) = pending {
        // The daemon removes it once read; this covers early rejections.
        let _ = fs::remove_file(path);
    }
    result
}

/// Sends a supervisor control extension request (`ctl` / `peek`) to `<socket>.ext`.
pub fn send_ext(socket: &Path, request: ExtRequest) -> Result<ExtResponse, ProtocolError> {
    let ext_path = ext_socket_path(socket).map_err(internal)?;
    let stream = connect(&ext_path)?;
    write_message(&stream, &request, WRITE_TIMEOUT)
        .map_err(|e| internal(format!("cannot send ext request: {e}")))?;
    let outcome: ExtOutcome = read_message(&stream, REPLY_TIMEOUT)
        .map_err(|e| internal(format!("no valid ext reply from daemon: {e}")))?;
    match outcome {
        ExtOutcome::Ok(resp) => Ok(resp),
        ExtOutcome::Error(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_socket_needs_absolute_runtime_dir() {
        assert_eq!(
            default_socket(Some("/run/user/1000".as_ref())),
            Ok(PathBuf::from("/run/user/1000/mini-hypr.sock"))
        );
        for bad in [None, Some(""), Some("run/user")] {
            assert!(default_socket(bad.map(std::ffi::OsStr::new)).is_err());
        }
    }

    #[test]
    fn pending_path_sits_next_to_the_socket() {
        let realm = RealmId::new("dev").unwrap();
        assert_eq!(
            pending_create_path(Path::new("/x/run/d.sock"), &realm),
            Ok(PathBuf::from("/x/run/pending-create-dev"))
        );
        assert!(pending_create_path(Path::new("d.sock"), &realm).is_err());
    }

    #[test]
    fn missing_daemon_is_an_internal_error_and_creates_nothing() {
        let dir = std::env::temp_dir().join(format!("mh-client-{}", std::process::id()));
        let socket = dir.join("run/mini-hypr.sock");
        let realm = RealmId::new("dev").unwrap();
        let err = send(
            &socket,
            Request::Create {
                realm,
                options: Default::default(),
            },
            Some(Path::new("/tmp")),
        )
        .unwrap_err();
        assert!(
            matches!(&err, ProtocolError::Internal { message } if message.starts_with("cannot connect")),
            "{err:?}"
        );
        assert!(!dir.exists());
    }
}
