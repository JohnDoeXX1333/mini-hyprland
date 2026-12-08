//! Trusted supervisor for Mini Hyprland Agent Realms.
//!
//! The boundary probe pieces (the Bubblewrap wrapper that is the only way to
//! start nested Hyprland, strict read-only Hyprland IPC, the
//! `wp_security_context_v1` broker and the private runtime path budget), the
//! pure core runtime (agent sandbox plan, resource scope plan, realm registry
//! and control-socket framing) and their composition: the per-realm systemd
//! scope, the nested compositor lifecycle, the realm-init control client, one
//! realm's runtime and the manager that drives every realm.

pub use mini_hypr_protocol as protocol;

pub mod agent_sandbox;
pub mod capture;
pub mod cli;
pub mod client;
pub mod compositor_sandbox;
pub mod control_client;
pub mod daemon;
pub mod framing;
pub mod hypr_ipc;
pub mod input;
pub mod nested_compositor;
pub mod parent_sink;
pub mod peek_viewer;
pub mod realm_manager;
pub mod realm_registry;
pub mod realm_runtime;
pub mod resource_scope;
pub mod scope_process;
pub mod security_context;

use std::path::Path;

/// Largest path a Unix socket address can hold, excluding the trailing NUL
/// (`sizeof(sockaddr_un.sun_path) - 1` on Linux).
pub const MAX_SOCKET_PATH_BYTES: usize = 107;

/// Longest instance signature Hyprland 0.55.2 generates:
/// `{40-char commit}_{unix time, 10 digits}_{0..=INT32_MAX}`.
pub const MAX_INSTANCE_SIGNATURE_BYTES: usize = 40 + 1 + 10 + 1 + 10;

/// Longest socket name Hyprland creates below `$XDG_RUNTIME_DIR/hypr/{sig}/`.
const LONGEST_INSTANCE_SOCKET: &str = ".socket2.sock";

/// Longest socket path a compositor using `runtime_dir` as `XDG_RUNTIME_DIR`
/// will create: `{runtime}/hypr/{sig}/.socket2.sock`.
pub fn max_compositor_socket_len(runtime_dir: &Path) -> usize {
    runtime_dir.as_os_str().len()
        + "/hypr/".len()
        + MAX_INSTANCE_SIGNATURE_BYTES
        + 1
        + LONGEST_INSTANCE_SOCKET.len()
}

/// Whether every socket a nested compositor creates under `runtime_dir` fits
/// into `sun_path`.
pub fn runtime_dir_fits(runtime_dir: &Path) -> bool {
    max_compositor_socket_len(runtime_dir) <= MAX_SOCKET_PATH_BYTES
}

/// Fails when `path` cannot be used as a Unix socket address.
pub fn check_socket_path(path: &Path) -> Result<(), String> {
    let len = path.as_os_str().len();
    if len == 0 {
        return Err("socket path is empty".into());
    }
    if len > MAX_SOCKET_PATH_BYTES {
        return Err(format!(
            "socket path is {len} bytes, limit is {MAX_SOCKET_PATH_BYTES}"
        ));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err("socket path contains NUL".into());
    }
    Ok(())
}

/// Reduces a path to its final component for reports.
pub fn redact_path(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn signature_budget_matches_hyprland_format() {
        let sig = format!("{}_{}_{}", "a".repeat(40), 9_999_999_999u64, i32::MAX);
        assert_eq!(sig.len(), MAX_INSTANCE_SIGNATURE_BYTES);
        assert_eq!(MAX_INSTANCE_SIGNATURE_BYTES, 62);
    }

    #[test]
    fn short_runtime_dir_fits() {
        let dir = Path::new("/run/user/1000/mhabcdef");
        assert_eq!(max_compositor_socket_len(dir), 23 + 6 + 62 + 1 + 13);
        assert_eq!(max_compositor_socket_len(dir), 105);
        assert!(runtime_dir_fits(dir));
    }

    #[test]
    fn runtime_dir_limit_is_exact() {
        let fits = PathBuf::from(format!("/{}", "r".repeat(24)));
        assert_eq!(max_compositor_socket_len(&fits), 107);
        assert!(runtime_dir_fits(&fits));
        let too_long = PathBuf::from(format!("/{}", "r".repeat(25)));
        assert_eq!(max_compositor_socket_len(&too_long), 108);
        assert!(!runtime_dir_fits(&too_long));
    }

    #[test]
    fn socket_path_checks() {
        assert!(check_socket_path(Path::new("")).is_err());
        let max = PathBuf::from(format!("/{}", "s".repeat(106)));
        assert_eq!(check_socket_path(&max), Ok(()));
        let over = PathBuf::from(format!("/{}", "s".repeat(107)));
        assert_eq!(
            check_socket_path(&over),
            Err("socket path is 108 bytes, limit is 107".to_string())
        );
    }

    /// Every process this crate starts is listed here. Hyprland may only be
    /// started through `compositor_sandbox`, whose program is `bwrap`.
    #[test]
    fn only_reviewed_commands_are_spawned() {
        let sources = [
            ("lib.rs", include_str!("lib.rs")),
            ("capture.rs", include_str!("capture.rs")),
            ("input.rs", include_str!("input.rs")),
            ("parent_sink.rs", include_str!("parent_sink.rs")),
            ("peek_viewer.rs", include_str!("peek_viewer.rs")),
            ("hypr_ipc.rs", include_str!("hypr_ipc.rs")),
            ("security_context.rs", include_str!("security_context.rs")),
            (
                "compositor_sandbox.rs",
                include_str!("compositor_sandbox.rs"),
            ),
            (
                "bin/boundary_probe.rs",
                include_str!("bin/boundary_probe.rs"),
            ),
            ("bin/core_probe.rs", include_str!("bin/core_probe.rs")),
            ("control_client.rs", include_str!("control_client.rs")),
            ("nested_compositor.rs", include_str!("nested_compositor.rs")),
            ("realm_manager.rs", include_str!("realm_manager.rs")),
            ("realm_runtime.rs", include_str!("realm_runtime.rs")),
            ("scope_process.rs", include_str!("scope_process.rs")),
            ("cli.rs", include_str!("cli.rs")),
            ("client.rs", include_str!("client.rs")),
            ("daemon.rs", include_str!("daemon.rs")),
            ("bin/mini-hypr.rs", include_str!("bin/mini-hypr.rs")),
        ];
        let spawn = concat!("Command", "::new(");
        let allowed = [
            ("hypr_ipc.rs", concat!("Command", "::new(\"systemctl\")")),
            (
                "compositor_sandbox.rs",
                concat!("Command", "::new(&self.bwrap)"),
            ),
            ("scope_process.rs", concat!("Command", "::new(SYSTEMD_RUN)")),
            ("scope_process.rs", concat!("Command", "::new(SYSTEMCTL)")),
            // Test-only fake for systemd-run; spawns fixed /usr/bin fixtures.
            (
                "scope_process.rs",
                concat!("Command", "::new(self.fixture[0])"),
            ),
        ];
        let forbidden = [
            concat!("pk", "ill"),
            concat!("kill", "all"),
            concat!("hypr", "ctl "),
            concat!("hypr", "ctl\""),
            concat!("dispatch ", "exec"),
            concat!("kill_", "process("),
            concat!("libc", "::kill"),
            concat!(".ki", "ll()"),
        ];
        for (name, text) in sources {
            for (offset, _) in text.match_indices(spawn) {
                let rest = &text[offset..];
                assert!(
                    allowed
                        .iter()
                        .any(|(file, call)| *file == name && rest.starts_with(call)),
                    "unreviewed process spawn in {name}: {}",
                    &rest[..rest.len().min(60)]
                );
            }
            for token in forbidden {
                assert!(!text.contains(token), "{name} contains {token}");
            }
        }
    }

    #[test]
    fn redaction_keeps_only_basename() {
        assert_eq!(
            redact_path(Path::new("/run/user/1000/wayland-1")),
            "wayland-1"
        );
        assert_eq!(redact_path(Path::new("/")), "");
    }
}
