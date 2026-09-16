//! Where workloads run and which environment they see.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use mini_hypr_supervisor::agent_sandbox::{
    SANDBOX_HOME, SANDBOX_LANG, SANDBOX_PATH, SANDBOX_RUNTIME, SANDBOX_WAYLAND_SOCKET,
    SANDBOX_WORKSPACE,
};

use crate::protocol::{ProtocolError, ValidationError};

/// Socket file name inside the control directory.
pub const CONTROL_SOCKET: &str = "realm-init.sock";

/// Only candidate for the private session bus; the sandbox mounts host `/usr`.
pub const DBUS_DAEMON: &str = "/usr/bin/dbus-daemon";

/// Variables every workload gets and a request may not override.
const FIXED_ENV: &[&str] = &["HOME", "XDG_SESSION_TYPE"];

#[derive(Debug, Clone)]
pub struct Config {
    pub control_dir: PathBuf,
    /// Root every workload cwd is anchored under.
    pub workspace: PathBuf,
    pub home: PathBuf,
    pub runtime_dir: PathBuf,
    pub wayland_display: String,
    /// `dbus-daemon` to start for the private session bus, if present.
    pub dbus_daemon: Option<PathBuf>,
    /// Time between SIGTERM and SIGKILL on shutdown.
    pub shutdown_grace: Duration,
    /// Budget for reading one request frame, including the wait for it.
    pub request_timeout: Duration,
    /// Budget for writing one response frame.
    pub response_timeout: Duration,
}

impl Config {
    /// The fixed layout that `AgentSandboxPlan` mounts.
    pub fn sandbox(control_dir: PathBuf) -> Self {
        Self {
            control_dir,
            workspace: SANDBOX_WORKSPACE.into(),
            home: SANDBOX_HOME.into(),
            runtime_dir: SANDBOX_RUNTIME.into(),
            wayland_display: SANDBOX_WAYLAND_SOCKET.into(),
            dbus_daemon: Some(DBUS_DAEMON.into()),
            shutdown_grace: Duration::from_secs(5),
            request_timeout: Duration::from_secs(300),
            response_timeout: Duration::from_secs(10),
        }
    }

    pub fn socket_path(&self) -> PathBuf {
        self.control_dir.join(CONTROL_SOCKET)
    }

    pub fn session_bus_socket(&self) -> PathBuf {
        self.runtime_dir.join("bus")
    }
}

/// Resolves a validated request cwd to a real directory inside the workspace.
/// Symlinks are followed and the result must stay under the workspace.
pub fn resolve_cwd(workspace: &Path, cwd: Option<&str>) -> Result<PathBuf, ProtocolError> {
    let root = fs::canonicalize(workspace).map_err(|err| internal("workspace", err))?;
    let Some(cwd) = cwd else {
        return Ok(root);
    };
    let real = fs::canonicalize(root.join(cwd)).map_err(|err| internal("cwd", err))?;
    if !real.starts_with(&root) {
        return Err(ProtocolError::InvalidRequest {
            detail: ValidationError::CwdParentTraversal,
        });
    }
    if !real.is_dir() {
        return Err(ProtocolError::Internal {
            message: format!("cwd {cwd} is not a directory"),
        });
    }
    Ok(real)
}

/// Workload environment: defaults, then the request, then the fixed private
/// display, runtime, home and session bus. Nothing is inherited.
///
/// The request was validated against the protocol reserved names already.
/// On top of that, any `LD_*` loader variable and the fixed names are
/// refused rather than silently dropped.
pub fn build_env(
    config: &Config,
    request: &BTreeMap<String, String>,
    session_bus: Option<&str>,
) -> Result<BTreeMap<String, String>, ProtocolError> {
    for name in request.keys() {
        if name.starts_with("LD_") || FIXED_ENV.contains(&name.as_str()) {
            return Err(ProtocolError::InvalidRequest {
                detail: ValidationError::ReservedEnvName { name: name.clone() },
            });
        }
    }
    let mut env = BTreeMap::from([
        ("LANG".to_owned(), SANDBOX_LANG.to_owned()),
        ("PATH".to_owned(), SANDBOX_PATH.to_owned()),
    ]);
    env.extend(request.iter().map(|(k, v)| (k.clone(), v.clone())));
    let fixed = [
        ("HOME", path_string(&config.home)),
        ("XDG_RUNTIME_DIR", path_string(&config.runtime_dir)),
        ("WAYLAND_DISPLAY", config.wayland_display.clone()),
        ("XDG_SESSION_TYPE", "wayland".to_owned()),
    ];
    env.extend(fixed.map(|(k, v)| (k.to_owned(), v)));
    if let Some(address) = session_bus {
        env.insert("DBUS_SESSION_BUS_ADDRESS".into(), address.to_owned());
    }
    Ok(env)
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn internal(what: &str, err: std::io::Error) -> ProtocolError {
    ProtocolError::Internal {
        message: format!("{what} is not accessible: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("realm-init-policy-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cwd_defaults_to_workspace_and_stays_inside() {
        let base = scratch("cwd");
        let ws = base.join("ws");
        fs::create_dir_all(ws.join("proj/sub")).unwrap();
        fs::create_dir_all(base.join("outside")).unwrap();
        fs::write(ws.join("file"), b"").unwrap();
        symlink(base.join("outside"), ws.join("escape")).unwrap();
        symlink("proj/sub", ws.join("inner")).unwrap();
        let root = fs::canonicalize(&ws).unwrap();

        assert_eq!(resolve_cwd(&ws, None).unwrap(), root);
        assert_eq!(resolve_cwd(&ws, Some("proj")).unwrap(), root.join("proj"));
        assert_eq!(
            resolve_cwd(&ws, Some("./proj/")).unwrap(),
            root.join("proj")
        );
        assert_eq!(
            resolve_cwd(&ws, Some("inner")).unwrap(),
            root.join("proj/sub")
        );
        assert_eq!(
            resolve_cwd(&ws, Some("escape")).unwrap_err(),
            ProtocolError::InvalidRequest {
                detail: ValidationError::CwdParentTraversal
            }
        );
        assert!(matches!(
            resolve_cwd(&ws, Some("missing")),
            Err(ProtocolError::Internal { .. })
        ));
        assert!(matches!(
            resolve_cwd(&ws, Some("file")),
            Err(ProtocolError::Internal { .. })
        ));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn env_is_built_from_scratch_with_fixed_private_values() {
        let config = Config::sandbox("/run/mini-hypr/control".into());
        let request = BTreeMap::from([
            ("LANG".to_owned(), "de_DE.UTF-8".to_owned()),
            ("FOO".to_owned(), "bar".to_owned()),
        ]);
        let env = build_env(&config, &request, Some("unix:path=/run/user/realm/bus")).unwrap();
        let expected: BTreeMap<String, String> = [
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/realm/bus"),
            ("FOO", "bar"),
            ("HOME", "/home/realm"),
            ("LANG", "de_DE.UTF-8"),
            ("PATH", "/usr/bin"),
            ("WAYLAND_DISPLAY", "/run/mini-hypr/wayland-0"),
            ("XDG_RUNTIME_DIR", "/run/user/realm"),
            ("XDG_SESSION_TYPE", "wayland"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        assert_eq!(env, expected);

        let no_bus = build_env(&config, &BTreeMap::new(), None).unwrap();
        assert!(!no_bus.contains_key("DBUS_SESSION_BUS_ADDRESS"));
    }

    #[test]
    fn loader_and_fixed_names_are_refused() {
        let config = Config::sandbox("/c".into());
        for name in ["LD_BIND_NOW", "HOME", "XDG_SESSION_TYPE"] {
            let request = BTreeMap::from([(name.to_owned(), "x".to_owned())]);
            assert_eq!(
                build_env(&config, &request, None).unwrap_err(),
                ProtocolError::InvalidRequest {
                    detail: ValidationError::ReservedEnvName {
                        name: name.to_owned()
                    }
                }
            );
        }
    }
}
