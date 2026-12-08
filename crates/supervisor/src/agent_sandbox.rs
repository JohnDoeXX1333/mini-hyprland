//! Pure plan for the agent sandbox: Pasta outside, Bubblewrap inside, with
//! `realm-init` as PID 1.
//!
//! The plan only checks paths lexically and renders argv. It never touches
//! the filesystem and never spawns anything. The caller owns the directories
//! it names and must create them with mode 0700 before running the argv.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::protocol::{DisplayMode, RealmId, RealmOptions};

/// Mount points inside the sandbox.
pub const SANDBOX_HOME: &str = "/home/realm";
pub const SANDBOX_RUNTIME: &str = "/run/user/realm";
pub const SANDBOX_CONTROL: &str = "/run/mini-hypr/control";
pub const SANDBOX_REALM_INIT: &str = "/run/mini-hypr/realm-init";
pub const SANDBOX_WAYLAND_SOCKET: &str = "/run/mini-hypr/wayland-0";
pub const SANDBOX_WORKSPACE: &str = "/workspace";
pub const SANDBOX_PATH: &str = "/usr/bin";
pub const SANDBOX_LANG: &str = "C.UTF-8";

/// Host files needed for a working userland. Missing ones are skipped.
const ETC_REQUIRED: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
];
const ETC_OPTIONAL: &[&str] = &[
    "/etc/localtime",
    "/etc/fonts",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/ssl",
    "/etc/ca-certificates",
];

/// Host paths the plan binds or executes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSandboxPaths {
    pub host_home: PathBuf,
    pub host_runtime_dir: PathBuf,
    pub bwrap: PathBuf,
    pub pasta: PathBuf,
    /// The only project directory the agent may write.
    pub workspace: PathBuf,
    pub realm_init: PathBuf,
    /// Supervisor-owned private directories.
    pub home: PathBuf,
    pub runtime: PathBuf,
    pub control: PathBuf,
    /// The `wp_security_context_v1` filtered socket of the nested compositor.
    pub wayland_socket: PathBuf,
}

/// Field of [`AgentSandboxPaths`], in validation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathField {
    HostHome,
    HostRuntimeDir,
    Bwrap,
    Pasta,
    Workspace,
    RealmInit,
    Home,
    Runtime,
    Control,
    WaylandSocket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathRejection {
    ContainsNul,
    NotAbsolute,
    NotNormalized,
    OutsideUsr,
    InsideWorkspace,
    CoversHostHome,
    CoversHostRuntime,
    HostRuntimeSocket,
    HyprlandIpc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentSandboxError {
    InvalidPath {
        field: PathField,
        reason: PathRejection,
    },
    FeatureUnavailable {
        feature: &'static str,
    },
}

impl std::fmt::Display for AgentSandboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath { field, reason } => {
                write!(f, "invalid sandbox path {field:?}: {reason:?}")
            }
            Self::FeatureUnavailable { feature } => {
                write!(f, "{feature} is not available in the agent sandbox")
            }
        }
    }
}

impl std::error::Error for AgentSandboxError {}

/// Validated sandbox launch plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSandboxPlan {
    realm: RealmId,
    paths: AgentSandboxPaths,
}

impl AgentSandboxPlan {
    pub fn new(
        realm: &RealmId,
        paths: AgentSandboxPaths,
        options: &RealmOptions,
    ) -> Result<Self, AgentSandboxError> {
        validate_paths(&paths)?;
        if options.gpu {
            return Err(AgentSandboxError::FeatureUnavailable { feature: "gpu" });
        }
        if options.display == DisplayMode::XwaylandExperimental {
            return Err(AgentSandboxError::FeatureUnavailable {
                feature: "xwayland_experimental",
            });
        }
        Ok(Self {
            realm: realm.clone(),
            paths,
        })
    }

    /// Pasta in the foreground with a private NAT and no host loopback or
    /// port forwarding. Ends with `--`; the bwrap argv follows.
    pub fn pasta_argv(&self) -> Vec<OsString> {
        let mut argv = vec![self.paths.pasta.clone().into_os_string()];
        push(
            &mut argv,
            &[
                "--config-net",
                "--quiet",
                "--foreground",
                "--map-host-loopback",
                "none",
                "--tcp-ports",
                "none",
                "--udp-ports",
                "none",
                "--tcp-ns",
                "none",
                "--udp-ns",
                "none",
                "--",
            ],
        );
        argv
    }

    pub fn bwrap_argv(&self) -> Vec<OsString> {
        let p = &self.paths;
        let mut argv = vec![p.bwrap.clone().into_os_string()];
        push(
            &mut argv,
            &[
                "--die-with-parent",
                "--new-session",
                "--clearenv",
                "--unshare-user",
                "--disable-userns",
                "--assert-userns-disabled",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--unshare-cgroup",
                "--as-pid-1",
                "--cap-drop",
                "ALL",
                "--hostname",
                self.realm.as_str(),
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/bin",
                "/sbin",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib",
                "/lib64",
            ],
        );
        for path in ETC_REQUIRED {
            push(&mut argv, &["--ro-bind", path, path]);
        }
        for path in ETC_OPTIONAL {
            push(&mut argv, &["--ro-bind-try", path, path]);
        }
        push(
            &mut argv,
            &["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"],
        );
        bind(&mut argv, "--bind", &p.home, SANDBOX_HOME);
        bind(&mut argv, "--bind", &p.runtime, SANDBOX_RUNTIME);
        bind(&mut argv, "--bind", &p.control, SANDBOX_CONTROL);
        bind(&mut argv, "--ro-bind", &p.realm_init, SANDBOX_REALM_INIT);
        bind(
            &mut argv,
            "--ro-bind",
            &p.wayland_socket,
            SANDBOX_WAYLAND_SOCKET,
        );
        bind(&mut argv, "--bind", &p.workspace, SANDBOX_WORKSPACE);
        push(&mut argv, &["--chdir", SANDBOX_WORKSPACE]);
        for (name, value) in [
            ("HOME", SANDBOX_HOME),
            ("LANG", SANDBOX_LANG),
            ("PATH", SANDBOX_PATH),
            ("WAYLAND_DISPLAY", SANDBOX_WAYLAND_SOCKET),
            ("XDG_RUNTIME_DIR", SANDBOX_RUNTIME),
            ("XDG_SESSION_TYPE", "wayland"),
        ] {
            push(&mut argv, &["--setenv", name, value]);
        }
        push(
            &mut argv,
            &["--", SANDBOX_REALM_INIT, "--control", SANDBOX_CONTROL],
        );
        argv
    }

    /// `pasta_argv` followed by `bwrap_argv`: the command the supervisor runs.
    pub fn argv(&self) -> Vec<OsString> {
        let mut argv = self.pasta_argv();
        argv.extend(self.bwrap_argv());
        argv
    }

    /// Like [`Self::argv`], but adds `--dns-forward <dns_ip>` to `pasta` and
    /// mounts a private `resolv_conf` at `/etc/resolv.conf` inside `bwrap` so
    /// hosts using systemd-resolved's `127.0.0.53` stub still resolve DNS
    /// inside the isolated network namespace while keeping host loopback
    /// blocked.
    pub fn argv_with_dns(&self, dns_ip: &str, resolv_conf: &Path) -> Vec<OsString> {
        let mut pasta = self.pasta_argv();
        if let Some(sep) = pasta.iter().rposition(|a| a == "--") {
            pasta.splice(
                sep..sep,
                [OsString::from("--dns-forward"), OsString::from(dns_ip)],
            );
        }
        let mut bwrap = self.bwrap_argv();
        if let Some(chdir) = bwrap.iter().position(|a| a == "--chdir") {
            bwrap.splice(
                chdir..chdir,
                [
                    OsString::from("--ro-bind"),
                    resolv_conf.as_os_str().to_owned(),
                    OsString::from("/etc/resolv.conf"),
                ],
            );
        }
        pasta.extend(bwrap);
        pasta
    }
}

fn push(argv: &mut Vec<OsString>, items: &[&str]) {
    argv.extend(items.iter().map(OsString::from));
}

fn bind(argv: &mut Vec<OsString>, op: &str, src: &Path, dst: &str) {
    argv.push(op.into());
    argv.push(src.as_os_str().to_owned());
    argv.push(dst.into());
}

fn validate_paths(p: &AgentSandboxPaths) -> Result<(), AgentSandboxError> {
    use PathField as F;
    use PathRejection as R;

    let fields = [
        (F::HostHome, &p.host_home),
        (F::HostRuntimeDir, &p.host_runtime_dir),
        (F::Bwrap, &p.bwrap),
        (F::Pasta, &p.pasta),
        (F::Workspace, &p.workspace),
        (F::RealmInit, &p.realm_init),
        (F::Home, &p.home),
        (F::Runtime, &p.runtime),
        (F::Control, &p.control),
        (F::WaylandSocket, &p.wayland_socket),
    ];
    for (field, path) in fields {
        let fail = |reason| AgentSandboxError::InvalidPath { field, reason };
        check_lexical(path).map_err(fail)?;

        let covers = |path: &Path| {
            if p.host_home.starts_with(path) {
                Err(R::CoversHostHome)
            } else if p.host_runtime_dir.starts_with(path) {
                Err(R::CoversHostRuntime)
            } else {
                Ok(())
            }
        };
        let outside_workspace = |path: &Path| {
            if path.starts_with(&p.workspace) {
                Err(R::InsideWorkspace)
            } else {
                Ok(())
            }
        };

        let role = match field {
            F::HostHome | F::HostRuntimeDir => Ok(()),
            F::Bwrap | F::Pasta => {
                if path.starts_with("/usr") && path.as_path() != Path::new("/usr") {
                    Ok(())
                } else {
                    Err(R::OutsideUsr)
                }
            }
            F::Workspace => covers(path),
            // A read-only bind that covered host home or runtime would leak
            // them, so these also get the cover check after the spec rules.
            F::RealmInit => outside_workspace(path).and_then(|()| covers(path)),
            F::Home | F::Runtime | F::Control => {
                covers(path).and_then(|()| outside_workspace(path))
            }
            F::WaylandSocket => check_socket(path, &p.host_runtime_dir)
                .and_then(|()| outside_workspace(path))
                .and_then(|()| covers(path)),
        };
        role.map_err(fail)?;
    }
    Ok(())
}

fn check_lexical(path: &Path) -> Result<(), PathRejection> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.contains(&0) {
        return Err(PathRejection::ContainsNul);
    }
    let Some(rest) = bytes.strip_prefix(b"/") else {
        return Err(PathRejection::NotAbsolute);
    };
    if rest.is_empty() {
        return Ok(());
    }
    let normalized = rest
        .split(|&b| b == b'/')
        .all(|part| !matches!(part, b"" | b"." | b".."));
    if normalized {
        Ok(())
    } else {
        Err(PathRejection::NotNormalized)
    }
}

fn check_socket(path: &Path, host_runtime: &Path) -> Result<(), PathRejection> {
    if path.parent() == Some(host_runtime) {
        return Err(PathRejection::HostRuntimeSocket);
    }
    let hypr_component = path.components().any(|c| c.as_os_str() == "hypr");
    let ipc_name = matches!(
        path.file_name().map(OsStr::as_bytes),
        Some(b".socket.sock" | b".socket2.sock")
    );
    if hypr_component || ipc_name {
        return Err(PathRejection::HyprlandIpc);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths() -> AgentSandboxPaths {
        AgentSandboxPaths {
            host_home: "/home/u".into(),
            host_runtime_dir: "/run/user/1000".into(),
            bwrap: "/usr/bin/bwrap".into(),
            pasta: "/usr/bin/pasta".into(),
            workspace: "/srv/ws".into(),
            realm_init: "/usr/lib/mini-hypr/realm-init".into(),
            home: "/run/user/1000/mh/home".into(),
            runtime: "/run/user/1000/mh/r".into(),
            control: "/run/user/1000/mh/ctl".into(),
            wayland_socket: "/run/user/1000/mh/wl/wayland-0".into(),
        }
    }

    fn check(edit: impl FnOnce(&mut AgentSandboxPaths)) -> Result<(), AgentSandboxError> {
        let mut p = paths();
        edit(&mut p);
        let id = RealmId::new("dev").unwrap();
        AgentSandboxPlan::new(&id, p, &RealmOptions::default()).map(drop)
    }

    #[test]
    fn root_is_normalized_but_covers_host_home() {
        assert_eq!(check_lexical(Path::new("/")), Ok(()));
        assert_eq!(
            check(|p| p.workspace = "/".into()),
            Err(AgentSandboxError::InvalidPath {
                field: PathField::Workspace,
                reason: PathRejection::CoversHostHome,
            })
        );
    }

    #[test]
    fn read_only_binds_must_not_cover_host_secrets() {
        assert_eq!(
            check(|p| p.realm_init = "/home".into()),
            Err(AgentSandboxError::InvalidPath {
                field: PathField::RealmInit,
                reason: PathRejection::CoversHostHome,
            })
        );
        assert_eq!(
            check(|p| p.wayland_socket = "/run/user".into()),
            Err(AgentSandboxError::InvalidPath {
                field: PathField::WaylandSocket,
                reason: PathRejection::CoversHostRuntime,
            })
        );
    }

    #[test]
    fn path_validation_runs_before_feature_checks() {
        let mut p = paths();
        p.bwrap = "bwrap".into();
        let options = RealmOptions {
            gpu: true,
            ..RealmOptions::default()
        };
        let id = RealmId::new("dev").unwrap();
        assert_eq!(
            AgentSandboxPlan::new(&id, p, &options),
            Err(AgentSandboxError::InvalidPath {
                field: PathField::Bwrap,
                reason: PathRejection::NotAbsolute,
            })
        );
    }
}
