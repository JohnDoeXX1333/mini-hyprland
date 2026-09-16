//! The control socket file and the checks that keep it ours.
//!
//! The directory must already be private (owned by us, no group or other
//! bits). The socket is bound with create-new semantics, its inode, owner and
//! mode are recorded, the server re-checks them while it runs, and only that
//! inode is ever unlinked.
//!
//! realm-init binds before any workload exists. A same-UID workload can still
//! rename or unlink the path later, because the directory is writable in the
//! sandbox; the server notices on its next check and shuts the realm down.

use std::fs::{self, Metadata};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use crate::policy::CONTROL_SOCKET;

const SOCKET_MODE: u32 = 0o600;

#[derive(Debug)]
pub struct ControlSocket {
    listener: UnixListener,
    path: PathBuf,
    dev: u64,
    ino: u64,
    uid: u32,
}

impl ControlSocket {
    pub fn bind(dir: &Path) -> io::Result<Self> {
        let uid = rustix::process::getuid().as_raw();
        check_private_dir(dir, uid)?;
        let path = dir.join(CONTROL_SOCKET);
        // `bind` fails with EADDRINUSE if anything already has this name;
        // nothing is removed first.
        let listener = UnixListener::bind(&path)?;
        let created = fs::symlink_metadata(&path)
            .and_then(|meta| {
                if meta.file_type().is_socket() && meta.uid() == uid {
                    fs::set_permissions(&path, fs::Permissions::from_mode(SOCKET_MODE))?;
                    fs::symlink_metadata(&path)
                } else {
                    Err(invalid(format!("{} is not our socket", path.display())))
                }
            })
            .and_then(|meta| {
                let socket = Self {
                    listener,
                    path: path.clone(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    uid,
                };
                socket.check(&meta)?;
                Ok(socket)
            });
        created.map_err(|err| {
            // The name may belong to someone else now; leave it alone.
            io::Error::new(err.kind(), format!("control socket rejected: {err}"))
        })
    }

    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Fails unless the path still names the socket this process created,
    /// with its owner and mode.
    pub fn verify(&self) -> io::Result<()> {
        self.check(&fs::symlink_metadata(&self.path)?)
    }

    fn check(&self, meta: &Metadata) -> io::Result<()> {
        if (meta.dev(), meta.ino()) != (self.dev, self.ino) {
            return Err(invalid(format!("{} was replaced", self.path.display())));
        }
        if !meta.file_type().is_socket() {
            return Err(invalid(format!("{} is not a socket", self.path.display())));
        }
        if meta.uid() != self.uid {
            return Err(invalid(format!(
                "{} is owned by uid {}",
                self.path.display(),
                meta.uid()
            )));
        }
        let mode = meta.mode() & 0o7777;
        if mode != SOCKET_MODE {
            return Err(invalid(format!(
                "{} has mode {mode:o}",
                self.path.display()
            )));
        }
        Ok(())
    }
}

impl Drop for ControlSocket {
    /// Unlinks the path only while it still names our inode.
    fn drop(&mut self) {
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == (self.dev, self.ino));
        if ours {
            if let Err(err) = fs::remove_file(&self.path) {
                eprintln!("realm-init: cannot remove control socket: {err}");
            }
        }
    }
}

fn check_private_dir(dir: &Path, uid: u32) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() {
        return Err(invalid(format!(
            "control directory {} is not a directory",
            dir.display()
        )));
    }
    if meta.uid() != uid {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "control directory {} is owned by uid {}",
                dir.display(),
                meta.uid()
            ),
        ));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "control directory {} has mode {mode:o}, expected 0700",
                dir.display()
            ),
        ));
    }
    Ok(())
}

fn invalid(message: String) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn private_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ri-sock-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn socket_is_created_private_and_removed_on_drop() {
        let dir = private_dir("ok");
        let socket = ControlSocket::bind(&dir).unwrap();
        let meta = fs::symlink_metadata(socket.path()).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.mode() & 0o7777, 0o600);
        socket.verify().unwrap();
        let path = socket.path().to_owned();
        drop(socket);
        assert!(!path.exists());
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn directory_must_be_private_and_real() {
        let dir = private_dir("mode");
        for mode in [0o755, 0o710, 0o701, 0o770] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            let err = ControlSocket::bind(&dir).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{mode:o}");
            assert!(!dir.join(CONTROL_SOCKET).exists());
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.with_extension("link");
        let _ = fs::remove_file(&link);
        symlink(&dir, &link).unwrap();
        assert_eq!(
            ControlSocket::bind(&link).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        fs::remove_file(&link).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn existing_name_is_never_replaced() {
        let dir = private_dir("exists");
        let path = dir.join(CONTROL_SOCKET);
        fs::write(&path, b"keep").unwrap();
        assert_eq!(
            ControlSocket::bind(&dir).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
        assert_eq!(fs::read(&path).unwrap(), b"keep");

        fs::remove_file(&path).unwrap();
        let stale = UnixListener::bind(&path).unwrap();
        drop(stale);
        assert_eq!(
            ControlSocket::bind(&dir).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
        assert!(path.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn replacement_is_detected_and_the_impostor_is_not_unlinked() {
        let dir = private_dir("replace");
        let socket = ControlSocket::bind(&dir).unwrap();
        let path = socket.path().to_owned();
        fs::rename(&path, dir.join("moved")).unwrap();
        let impostor = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(socket.verify().unwrap_err().kind(), ErrorKind::InvalidData);
        drop(socket);
        assert!(path.exists(), "impostor must not be unlinked by us");
        drop(impostor);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mode_change_and_removal_are_detected() {
        let dir = private_dir("chmod");
        let socket = ControlSocket::bind(&dir).unwrap();
        fs::set_permissions(socket.path(), fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(socket.verify().unwrap_err().kind(), ErrorKind::InvalidData);
        fs::remove_file(socket.path()).unwrap();
        assert_eq!(socket.verify().unwrap_err().kind(), ErrorKind::NotFound);
        drop(socket);
        fs::remove_dir(&dir).unwrap();
    }
}
