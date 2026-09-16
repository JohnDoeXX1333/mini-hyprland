//! Blind contract for `mini_hypr_supervisor::agent_sandbox`.
//!
//! Written from docs/SPEC.md (D3, D4, D5, D6, D9), docs/THREAT_MODEL.md and
//! tests/core/README.md before the module existed. The plan is pure: it only
//! checks paths lexically and never touches the filesystem.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use mini_hypr_supervisor::agent_sandbox::{
    AgentSandboxError, AgentSandboxPaths, AgentSandboxPlan, PathField, PathRejection,
};
use mini_hypr_supervisor::protocol::{DisplayMode, RealmId, RealmOptions};

const HOST_HOME: &str = "/home/tester";
const HOST_RUNTIME: &str = "/run/user/1000";
const OWNED: &str = "/run/user/1000/mhAbc123";
const WORKSPACE: &str = "/srv/agents/demo";

fn paths() -> AgentSandboxPaths {
    AgentSandboxPaths {
        host_home: PathBuf::from(HOST_HOME),
        host_runtime_dir: PathBuf::from(HOST_RUNTIME),
        bwrap: PathBuf::from("/usr/bin/bwrap"),
        pasta: PathBuf::from("/usr/bin/pasta"),
        workspace: PathBuf::from(WORKSPACE),
        realm_init: PathBuf::from("/usr/lib/mini-hypr/realm-init"),
        home: PathBuf::from(format!("{OWNED}/home")),
        runtime: PathBuf::from(format!("{OWNED}/r")),
        control: PathBuf::from(format!("{OWNED}/ctl")),
        wayland_socket: PathBuf::from(format!("{OWNED}/wl/wayland-0")),
    }
}

fn realm() -> RealmId {
    RealmId::new("dev").unwrap()
}

fn plan() -> AgentSandboxPlan {
    AgentSandboxPlan::new(&realm(), paths(), &RealmOptions::default()).expect("valid plan")
}

fn os(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn expected_pasta() -> Vec<OsString> {
    os(&[
        "/usr/bin/pasta",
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
    ])
}

fn expected_bwrap(realm: &str, workspace: &str) -> Vec<OsString> {
    let home = format!("{OWNED}/home");
    let runtime = format!("{OWNED}/r");
    let control = format!("{OWNED}/ctl");
    let socket = format!("{OWNED}/wl/wayland-0");
    os(&[
        "/usr/bin/bwrap",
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
        realm,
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
        "--ro-bind",
        "/etc/ld.so.cache",
        "/etc/ld.so.cache",
        "--ro-bind",
        "/etc/passwd",
        "/etc/passwd",
        "--ro-bind",
        "/etc/group",
        "/etc/group",
        "--ro-bind",
        "/etc/nsswitch.conf",
        "/etc/nsswitch.conf",
        "--ro-bind-try",
        "/etc/localtime",
        "/etc/localtime",
        "--ro-bind-try",
        "/etc/fonts",
        "/etc/fonts",
        "--ro-bind-try",
        "/etc/resolv.conf",
        "/etc/resolv.conf",
        "--ro-bind-try",
        "/etc/hosts",
        "/etc/hosts",
        "--ro-bind-try",
        "/etc/ssl",
        "/etc/ssl",
        "--ro-bind-try",
        "/etc/ca-certificates",
        "/etc/ca-certificates",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--bind",
        &home,
        "/home/realm",
        "--bind",
        &runtime,
        "/run/user/realm",
        "--bind",
        &control,
        "/run/mini-hypr/control",
        "--ro-bind",
        "/usr/lib/mini-hypr/realm-init",
        "/run/mini-hypr/realm-init",
        "--ro-bind",
        &socket,
        "/run/mini-hypr/wayland-0",
        "--bind",
        workspace,
        "/workspace",
        "--chdir",
        "/workspace",
        "--setenv",
        "HOME",
        "/home/realm",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "PATH",
        "/usr/bin",
        "--setenv",
        "WAYLAND_DISPLAY",
        "/run/mini-hypr/wayland-0",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/run/user/realm",
        "--setenv",
        "XDG_SESSION_TYPE",
        "wayland",
        "--",
        "/run/mini-hypr/realm-init",
        "--control",
        "/run/mini-hypr/control",
    ])
}

/// Every (option, source, dest) triple for options that take two paths.
fn binds(argv: &[OsString]) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].to_str().unwrap();
        if a == "--" {
            break;
        }
        match a {
            "--bind" | "--ro-bind" | "--ro-bind-try" | "--bind-try" | "--dev-bind"
            | "--dev-bind-try" | "--symlink" => {
                out.push((
                    a.to_owned(),
                    argv[i + 1].to_str().unwrap().to_owned(),
                    argv[i + 2].to_str().unwrap().to_owned(),
                ));
                i += 3;
            }
            _ => i += 1,
        }
    }
    out
}

fn rejected(mut edit: impl FnMut(&mut AgentSandboxPaths)) -> AgentSandboxError {
    let mut p = paths();
    edit(&mut p);
    AgentSandboxPlan::new(&realm(), p, &RealmOptions::default()).expect_err("plan must be rejected")
}

fn invalid(field: PathField, reason: PathRejection) -> AgentSandboxError {
    AgentSandboxError::InvalidPath { field, reason }
}

#[test]
fn pasta_argv_is_exact_private_nat_without_host_loopback() {
    assert_eq!(plan().pasta_argv(), expected_pasta());
}

#[test]
fn bwrap_argv_is_exact() {
    assert_eq!(plan().bwrap_argv(), expected_bwrap("dev", WORKSPACE));
}

#[test]
fn full_argv_is_pasta_then_bwrap() {
    let mut expected = expected_pasta();
    expected.extend(expected_bwrap("dev", WORKSPACE));
    assert_eq!(plan().argv(), expected);
}

#[test]
fn hostname_follows_realm_id() {
    let id = RealmId::new("agent-7").unwrap();
    let plan = AgentSandboxPlan::new(&id, paths(), &RealmOptions::default()).unwrap();
    assert_eq!(plan.bwrap_argv(), expected_bwrap("agent-7", WORKSPACE));
}

#[test]
fn workspace_under_host_home_binds_only_that_directory() {
    let ws = "/home/tester/projects/demo";
    let mut p = paths();
    p.workspace = PathBuf::from(ws);
    let plan = AgentSandboxPlan::new(&realm(), p, &RealmOptions::default()).unwrap();
    assert_eq!(plan.bwrap_argv(), expected_bwrap("dev", ws));
    let argv = plan.argv();
    let home_mentions: Vec<_> = argv
        .iter()
        .filter(|a| a.as_bytes().starts_with(HOST_HOME.as_bytes()))
        .collect();
    assert_eq!(home_mentions, vec![&OsString::from(ws)]);
}

#[test]
fn only_owned_dirs_and_workspace_are_writable() {
    let writable: Vec<_> = binds(&plan().bwrap_argv())
        .into_iter()
        .filter(|(op, _, _)| op == "--bind" || op == "--bind-try")
        .map(|(_, src, dst)| (src, dst))
        .collect();
    assert_eq!(
        writable,
        vec![
            (format!("{OWNED}/home"), "/home/realm".to_owned()),
            (format!("{OWNED}/r"), "/run/user/realm".to_owned()),
            (format!("{OWNED}/ctl"), "/run/mini-hypr/control".to_owned()),
            (WORKSPACE.to_owned(), "/workspace".to_owned()),
        ]
    );
}

#[test]
fn no_host_secret_device_or_ipc_path_is_mounted() {
    let argv = plan().argv();
    for (op, src, _) in binds(&argv) {
        assert!(!op.starts_with("--dev-bind"), "device bind {src}");
        if op == "--symlink" {
            continue;
        }
        let allowed_prefix = src == "/usr"
            || src.starts_with("/etc/")
            || src.starts_with(&format!("{OWNED}/"))
            || src == WORKSPACE
            || src == "/usr/lib/mini-hypr/realm-init";
        assert!(allowed_prefix, "unexpected bind source {src}");
        for bad in [
            "/sys",
            "/dev/",
            "/tmp/.X11-unix",
            "/run/dbus",
            "/run/systemd",
            "/run/udev",
            "/run/seatd.sock",
            "/var/run",
            "/proc",
            "/home/tester",
        ] {
            assert!(!src.starts_with(bad), "forbidden source {src}");
        }
        assert_ne!(src, HOST_RUNTIME);
        assert_ne!(src, "/");
        assert_ne!(src, "/etc");
        assert_ne!(src, "/run");
        assert_ne!(src, "/home");
    }
    for arg in &argv {
        let s = arg.to_str().unwrap();
        for bad in [
            "/run/user/1000/wayland",
            "/run/user/1000/hypr",
            "/run/user/1000/bus",
            "/run/user/1000/ssh",
            "/run/user/1000/gnupg",
            "/run/user/1000/keyring",
            "/run/user/1000/pulse",
            "/run/user/1000/pipewire",
            ".socket.sock",
            ".socket2.sock",
            "/dev/dri",
            "/dev/nvidia",
            "/dev/input",
            "/.ssh",
            "X11",
        ] {
            assert!(!s.contains(bad), "argv leaks {bad}: {s}");
        }
        assert!(!s.starts_with("/sys"), "sysfs in argv: {s}");
    }
}

#[test]
fn no_shell_no_extra_namespaces_or_sharing_flags() {
    let argv = plan().argv();
    for arg in &argv {
        let s = arg.to_str().unwrap();
        let base = s.rsplit('/').next().unwrap();
        for shell in ["sh", "bash", "zsh", "dash", "fish", "env"] {
            assert_ne!(base, shell, "shell in argv");
        }
        for bad in [
            "-c",
            "--share-net",
            "--unshare-net",
            "--unshare-all",
            "--unshare-user-try",
            "--unshare-cgroup-try",
            "--userns",
            "--userns2",
            "--pidns",
            "--bind-fd",
            "--ro-bind-fd",
            "--file",
            "--bind-data",
            "--ro-bind-data",
            "--unsetenv",
            "--exec-label",
            "--seccomp",
            "--add-seccomp-fd",
            "--cap-add",
            "--uid",
            "--gid",
            "--netns",
            "--userns-path",
            "--map-guest-addr",
            "--host-lo-to-ns-lo",
            "--splice-only",
        ] {
            assert_ne!(s, bad, "forbidden flag {bad}");
        }
    }
    let seps = argv
        .iter()
        .filter(|a| a.as_os_str() == OsStr::new("--"))
        .count();
    assert_eq!(seps, 2, "one separator for pasta and one for bwrap");
}

#[test]
fn environment_is_exactly_the_sandbox_set() {
    let argv = plan().bwrap_argv();
    let mut env = Vec::new();
    let mut i = 0;
    while i < argv.len() && argv[i] != "--" {
        if argv[i] == "--setenv" {
            env.push((
                argv[i + 1].to_str().unwrap().to_owned(),
                argv[i + 2].to_str().unwrap().to_owned(),
            ));
            i += 3;
        } else {
            i += 1;
        }
    }
    let names: Vec<_> = env.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "HOME",
            "LANG",
            "PATH",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "XDG_SESSION_TYPE"
        ]
    );
    for (name, value) in &env {
        assert!(!value.starts_with(HOST_HOME), "{name} points at host home");
        assert!(
            !value.starts_with(HOST_RUNTIME),
            "{name} points at host runtime"
        );
    }
    assert!(argv.contains(&OsString::from("--clearenv")));
}

#[test]
fn realm_init_is_pid_one_command() {
    let argv = plan().bwrap_argv();
    let sep = argv.iter().position(|a| a == "--").unwrap();
    assert_eq!(
        &argv[sep + 1..],
        &os(&[
            "/run/mini-hypr/realm-init",
            "--control",
            "/run/mini-hypr/control"
        ])[..]
    );
    assert!(argv[..sep].contains(&OsString::from("--as-pid-1")));
    assert!(argv[..sep].contains(&OsString::from("--unshare-pid")));
}

#[test]
fn gpu_is_unavailable_in_agent_sandbox() {
    let options = RealmOptions {
        gpu: true,
        ..RealmOptions::default()
    };
    assert_eq!(
        AgentSandboxPlan::new(&realm(), paths(), &options).unwrap_err(),
        AgentSandboxError::FeatureUnavailable { feature: "gpu" }
    );
}

#[test]
fn xwayland_is_unavailable_without_silent_fallback() {
    let options = RealmOptions {
        display: DisplayMode::XwaylandExperimental,
        ..RealmOptions::default()
    };
    assert_eq!(
        AgentSandboxPlan::new(&realm(), paths(), &options).unwrap_err(),
        AgentSandboxError::FeatureUnavailable {
            feature: "xwayland_experimental"
        }
    );
}

#[test]
fn generic_path_rules_apply_to_every_field() {
    type Setter = fn(&mut AgentSandboxPaths, PathBuf);
    let fields: [(PathField, Setter); 10] = [
        (PathField::HostHome, |p, v| p.host_home = v),
        (PathField::HostRuntimeDir, |p, v| p.host_runtime_dir = v),
        (PathField::Bwrap, |p, v| p.bwrap = v),
        (PathField::Pasta, |p, v| p.pasta = v),
        (PathField::Workspace, |p, v| p.workspace = v),
        (PathField::RealmInit, |p, v| p.realm_init = v),
        (PathField::Home, |p, v| p.home = v),
        (PathField::Runtime, |p, v| p.runtime = v),
        (PathField::Control, |p, v| p.control = v),
        (PathField::WaylandSocket, |p, v| p.wayland_socket = v),
    ];
    for (field, set) in fields {
        let cases: [(OsString, PathRejection); 7] = [
            (
                OsString::from(std::ffi::OsStr::from_bytes(b"/usr/bin/x\0y")),
                PathRejection::ContainsNul,
            ),
            ("usr/bin/x".into(), PathRejection::NotAbsolute),
            ("".into(), PathRejection::NotAbsolute),
            ("/usr/bin/../bin/x".into(), PathRejection::NotNormalized),
            ("/usr/bin/./x".into(), PathRejection::NotNormalized),
            ("/usr//bin/x".into(), PathRejection::NotNormalized),
            ("/usr/bin/x/".into(), PathRejection::NotNormalized),
        ];
        for (value, reason) in cases {
            let err = rejected(|p| set(p, PathBuf::from(value.clone())));
            assert_eq!(err, invalid(field, reason), "{field:?} {value:?}");
        }
    }
}

#[test]
fn helper_binaries_must_live_under_usr() {
    for bad in [
        "/opt/bwrap",
        "/home/tester/bin/bwrap",
        "/usrx/bin/bwrap",
        "/usr",
    ] {
        assert_eq!(
            rejected(|p| p.bwrap = PathBuf::from(bad)),
            invalid(PathField::Bwrap, PathRejection::OutsideUsr),
            "{bad}"
        );
        assert_eq!(
            rejected(|p| p.pasta = PathBuf::from(bad)),
            invalid(PathField::Pasta, PathRejection::OutsideUsr),
            "{bad}"
        );
    }
}

#[test]
fn writable_dirs_must_not_cover_host_home_or_runtime() {
    type Setter = fn(&mut AgentSandboxPaths, PathBuf);
    let fields: [(PathField, Setter); 4] = [
        (PathField::Workspace, |p, v| p.workspace = v),
        (PathField::Home, |p, v| p.home = v),
        (PathField::Runtime, |p, v| p.runtime = v),
        (PathField::Control, |p, v| p.control = v),
    ];
    for (field, set) in fields {
        for (value, reason) in [
            ("/", PathRejection::CoversHostHome),
            ("/home", PathRejection::CoversHostHome),
            (HOST_HOME, PathRejection::CoversHostHome),
            ("/run", PathRejection::CoversHostRuntime),
            ("/run/user", PathRejection::CoversHostRuntime),
            (HOST_RUNTIME, PathRejection::CoversHostRuntime),
        ] {
            assert_eq!(
                rejected(|p| set(p, PathBuf::from(value))),
                invalid(field, reason),
                "{field:?} {value}"
            );
        }
    }
    // A look-alike sibling is not an ancestor.
    let mut p = paths();
    p.workspace = PathBuf::from("/home/tester2");
    assert!(AgentSandboxPlan::new(&realm(), p, &RealmOptions::default()).is_ok());
}

#[test]
fn trusted_and_private_paths_must_not_sit_inside_workspace() {
    type Setter = fn(&mut AgentSandboxPaths, PathBuf);
    let fields: [(PathField, Setter); 5] = [
        (PathField::RealmInit, |p, v| p.realm_init = v),
        (PathField::Home, |p, v| p.home = v),
        (PathField::Runtime, |p, v| p.runtime = v),
        (PathField::Control, |p, v| p.control = v),
        (PathField::WaylandSocket, |p, v| p.wayland_socket = v),
    ];
    for (field, set) in fields {
        for value in [WORKSPACE, "/srv/agents/demo/sub/item"] {
            assert_eq!(
                rejected(|p| set(p, PathBuf::from(value))),
                invalid(field, PathRejection::InsideWorkspace),
                "{field:?} {value}"
            );
        }
    }
    let mut p = paths();
    p.realm_init = PathBuf::from("/srv/agents/demo-tools/realm-init");
    assert!(AgentSandboxPlan::new(&realm(), p, &RealmOptions::default()).is_ok());
}

#[test]
fn wayland_socket_must_be_the_filtered_owned_socket() {
    for (value, reason) in [
        ("/run/user/1000/wayland-1", PathRejection::HostRuntimeSocket),
        ("/run/user/1000/wayland-0", PathRejection::HostRuntimeSocket),
        ("/run/user/1000/bus", PathRejection::HostRuntimeSocket),
        (
            "/run/user/1000/hypr/sig/.socket.sock",
            PathRejection::HyprlandIpc,
        ),
        (
            "/run/user/1000/mhAbc123/r/hypr/sig/wayland-1",
            PathRejection::HyprlandIpc,
        ),
        (
            "/run/user/1000/mhAbc123/wl/.socket2.sock",
            PathRejection::HyprlandIpc,
        ),
        (
            "/run/user/1000/mhAbc123/wl/.socket.sock",
            PathRejection::HyprlandIpc,
        ),
    ] {
        assert_eq!(
            rejected(|p| p.wayland_socket = PathBuf::from(value)),
            invalid(PathField::WaylandSocket, reason),
            "{value}"
        );
    }
}

#[test]
fn rejection_reports_first_bad_field_in_declaration_order() {
    let err = rejected(|p| {
        p.wayland_socket = PathBuf::from("relative");
        p.bwrap = PathBuf::from("relative");
    });
    assert_eq!(err, invalid(PathField::Bwrap, PathRejection::NotAbsolute));
}

#[test]
fn plan_is_deterministic() {
    assert_eq!(plan().argv(), plan().argv());
    assert_eq!(plan(), plan());
}
