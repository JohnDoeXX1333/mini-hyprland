//! `wp_security_context_v1` broker and registry inspection.
//!
//! The broker is a trusted client on the raw nested socket. It binds a fresh
//! listening socket and hands it to the compositor through
//! `wp_security_context_manager_v1.create_listener`. Clients that connect to
//! that socket are marked sandboxed, and Hyprland 0.55.2 then hides every
//! global that is not on its static whitelist
//! (`CProtocolManager::isGlobalPrivileged`). The compositor stops accepting
//! on the listener once the write end of the close pipe is dropped.

use std::fmt;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use serde::Serialize;
use wayland_client::globals::{BindError, GlobalError, GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::{
    ConnectError, Connection, Dispatch, DispatchError, EventQueue, delegate_noop,
};
use wayland_protocols::wp::security_context::v1::client::wp_security_context_manager_v1::WpSecurityContextManagerV1;
use wayland_protocols::wp::security_context::v1::client::wp_security_context_v1::WpSecurityContextV1;

use crate::check_socket_path;

/// Globals Hyprland 0.57.2 exposes to sandboxed clients (its
/// `ALLOWED_WHITELIST` plus the per-monitor `wl_output` globals). Everything
/// else is privileged.
pub const SANDBOX_ALLOWED_GLOBALS: &[&str] = &[
    "wl_output",
    "wl_seat",
    "wl_data_device_manager",
    "wl_compositor",
    "wl_subcompositor",
    "wl_shm",
    "wp_viewporter",
    "wp_tearing_control_manager_v1",
    "wp_fractional_scale_manager_v1",
    "wp_cursor_shape_manager_v1",
    "zwp_idle_inhibit_manager_v1",
    "zwp_relative_pointer_manager_v1",
    "zxdg_decoration_manager_v1",
    "wp_alpha_modifier_v1",
    "zwp_pointer_gestures_v1",
    "zwp_keyboard_shortcuts_inhibit_manager_v1",
    "zwp_text_input_manager_v1",
    "zwp_text_input_manager_v3",
    "zwp_pointer_constraints_v1",
    "xdg_activation_v1",
    "ext_idle_notifier_v1",
    "ext_background_effect_manager_v1",
    "org_kde_kwin_server_decoration_manager",
    "zwp_tablet_manager_v2",
    "wp_presentation",
    "xdg_wm_base",
    "xdg_wm_dialog_v1",
    "wp_single_pixel_buffer_manager_v1",
    "zwp_primary_selection_device_manager_v1",
    "hyprland_surface_manager_v1",
    "xdg_toplevel_tag_manager_v1",
    "xdg_system_bell_v1",
    "wp_fifo_manager_v1",
    "wp_commit_timing_manager_v1",
    "zxdg_exporter_v2",
    "zxdg_importer_v2",
    "wp_linux_drm_syncobj_manager_v1",
    "wl_drm",
    "zwp_linux_dmabuf_v1",
    "wp_color_manager_v1",
];

/// Control globals the trusted raw client needs and sandboxed clients must
/// never see: capture, synthetic input, layer shell and context creation.
pub const REQUIRED_CONTROL_GLOBALS: &[&str] = &[
    "zwlr_screencopy_manager_v1",
    "ext_image_copy_capture_manager_v1",
    "zwlr_virtual_pointer_manager_v1",
    "zwp_virtual_keyboard_manager_v1",
    "zwlr_layer_shell_v1",
    "wp_security_context_manager_v1",
];

/// Globals a filtered client needs to show a window.
pub const REQUIRED_APP_GLOBALS: &[&str] = &["wl_compositor", "wl_shm", "wl_seat", "xdg_wm_base"];

pub const SANDBOX_ENGINE: &str = "dev.mini-hypr.realm";

pub fn is_privileged(interface: &str) -> bool {
    !SANDBOX_ALLOWED_GLOBALS.contains(&interface)
}

#[derive(Debug)]
pub enum BrokerError {
    Io(io::Error),
    SocketPath(String),
    Connect(ConnectError),
    Globals(GlobalError),
    Bind(BindError),
    Dispatch(DispatchError),
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::SocketPath(why) => write!(f, "invalid listener path: {why}"),
            Self::Connect(err) => write!(f, "wayland connect failed: {err}"),
            Self::Globals(err) => write!(f, "registry failed: {err}"),
            Self::Bind(err) => write!(f, "bind failed: {err}"),
            Self::Dispatch(err) => write!(f, "wayland dispatch failed: {err}"),
        }
    }
}

impl std::error::Error for BrokerError {}

impl From<io::Error> for BrokerError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
impl From<ConnectError> for BrokerError {
    fn from(err: ConnectError) -> Self {
        Self::Connect(err)
    }
}
impl From<GlobalError> for BrokerError {
    fn from(err: GlobalError) -> Self {
        Self::Globals(err)
    }
}
impl From<BindError> for BrokerError {
    fn from(err: BindError) -> Self {
        Self::Bind(err)
    }
}
impl From<DispatchError> for BrokerError {
    fn from(err: DispatchError) -> Self {
        Self::Dispatch(err)
    }
}

struct State;

impl Dispatch<WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: <WlRegistry as wayland_client::Proxy>::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &wayland_client::QueueHandle<Self>,
    ) {
    }
}

delegate_noop!(State: WpSecurityContextManagerV1);
delegate_noop!(State: WpSecurityContextV1);

/// Connects over `stream` and returns the sorted, deduplicated interface
/// names the compositor advertises to this client.
pub fn list_globals(stream: UnixStream) -> Result<Vec<String>, BrokerError> {
    let conn = Connection::from_socket(stream)?;
    let (globals, mut queue) = registry_queue_init::<State>(&conn)?;
    queue.roundtrip(&mut State)?;
    let mut names: Vec<String> = globals
        .contents()
        .clone_list()
        .into_iter()
        .map(|g| g.interface)
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

/// A committed security context. Dropping it revokes the listener.
pub struct FilteredListener {
    queue: EventQueue<State>,
    manager: WpSecurityContextManagerV1,
    context: WpSecurityContextV1,
    close_write: Option<OwnedFd>,
    _conn: Connection,
}

impl FilteredListener {
    /// Creates a listening socket at `path` and registers it with the
    /// compositor reachable over the raw `stream`.
    pub fn create(
        stream: UnixStream,
        path: &Path,
        app_id: &str,
        instance_id: &str,
    ) -> Result<Self, BrokerError> {
        check_socket_path(path).map_err(BrokerError::SocketPath)?;
        let conn = Connection::from_socket(stream)?;
        let (globals, mut queue) = registry_queue_init::<State>(&conn)?;
        let qh = queue.handle();
        let manager: WpSecurityContextManagerV1 = globals.bind(&qh, 1..=1, ())?;
        let listener = UnixListener::bind(path)?;
        let (close_read, close_write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).map_err(io::Error::from)?;
        let context = manager.create_listener(listener.as_fd(), close_read.as_fd(), &qh, ());
        context.set_sandbox_engine(SANDBOX_ENGINE.into());
        context.set_app_id(app_id.into());
        context.set_instance_id(instance_id.into());
        context.commit();
        // A protocol error from the compositor surfaces here.
        queue.roundtrip(&mut State)?;
        // The compositor now holds its own duplicates of both descriptors.
        drop(listener);
        drop(close_read);
        Ok(Self {
            queue,
            manager,
            context,
            close_write: Some(close_write),
            _conn: conn,
        })
    }

    /// Destroys the protocol objects, then closes the pipe so the compositor
    /// stops listening. Hyprland keeps a destroyed context alive until the
    /// hangup and frees its resource on hangup, so closing first would make a
    /// later `destroy` a protocol error.
    pub fn revoke(mut self) -> Result<(), BrokerError> {
        self.context.destroy();
        self.manager.destroy();
        self.queue.roundtrip(&mut State)?;
        drop(self.close_write.take());
        Ok(())
    }
}

/// Outcome of comparing raw and filtered registries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RegistryVerdict {
    pub raw_missing_control: Vec<String>,
    pub filtered_privileged: Vec<String>,
    pub filtered_missing_app: Vec<String>,
}

impl RegistryVerdict {
    pub fn raw_ok(&self) -> bool {
        self.raw_missing_control.is_empty()
    }

    pub fn filtered_ok(&self) -> bool {
        self.filtered_privileged.is_empty() && self.filtered_missing_app.is_empty()
    }
}

pub fn evaluate(raw: &[String], filtered: &[String]) -> RegistryVerdict {
    let missing = |have: &[String], want: &[&str]| -> Vec<String> {
        want.iter()
            .filter(|w| !have.iter().any(|h| h == *w))
            .map(|w| (*w).to_owned())
            .collect()
    };
    RegistryVerdict {
        raw_missing_control: missing(raw, REQUIRED_CONTROL_GLOBALS),
        filtered_privileged: filtered
            .iter()
            .filter(|g| is_privileged(g))
            .cloned()
            .collect(),
        filtered_missing_app: missing(filtered, REQUIRED_APP_GLOBALS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn control_globals_are_privileged() {
        for global in REQUIRED_CONTROL_GLOBALS {
            assert!(is_privileged(global), "{global}");
        }
        for global in [
            "zwlr_data_control_manager_v1",
            "ext_data_control_manager_v1",
            "hyprland_toplevel_export_manager_v1",
            "hyprland_ctm_control_manager_v1",
            "hyprland_global_shortcuts_manager_v1",
            "zwlr_gamma_control_manager_v1",
            "zwlr_foreign_toplevel_manager_v1",
            "ext_foreign_toplevel_list_v1",
            "zwp_input_method_manager_v2",
            "zwlr_output_manager_v1",
            "zwlr_output_power_manager_v1",
            "ext_session_lock_manager_v1",
            "xwayland_shell_v1",
            "zxdg_output_manager_v1",
            "wp_pointer_warp_v1",
            "an_unknown_future_global",
        ] {
            assert!(is_privileged(global), "{global}");
        }
    }

    #[test]
    fn app_globals_are_not_privileged() {
        for global in REQUIRED_APP_GLOBALS {
            assert!(!is_privileged(global), "{global}");
        }
        assert!(!is_privileged("wl_output"));
        assert!(!is_privileged("zwp_linux_dmabuf_v1"));
        assert!(!is_privileged("xdg_activation_v1"));
    }

    #[test]
    fn allowlist_has_no_duplicates() {
        let mut sorted = SANDBOX_ALLOWED_GLOBALS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), SANDBOX_ALLOWED_GLOBALS.len());
        assert_eq!(SANDBOX_ALLOWED_GLOBALS.len(), 40);
    }

    #[test]
    fn evaluate_passes_expected_split() {
        let raw = names(&[
            "wl_compositor",
            "wl_shm",
            "wl_seat",
            "xdg_wm_base",
            "zwlr_screencopy_manager_v1",
            "ext_image_copy_capture_manager_v1",
            "zwlr_virtual_pointer_manager_v1",
            "zwp_virtual_keyboard_manager_v1",
            "zwlr_layer_shell_v1",
            "wp_security_context_manager_v1",
        ]);
        let filtered = names(&[
            "wl_compositor",
            "wl_shm",
            "wl_seat",
            "xdg_wm_base",
            "wl_output",
        ]);
        let verdict = evaluate(&raw, &filtered);
        assert!(verdict.raw_ok() && verdict.filtered_ok(), "{verdict:?}");
    }

    #[test]
    fn evaluate_reports_each_failure() {
        let raw = names(&["wl_compositor", "zwlr_layer_shell_v1"]);
        let filtered = names(&[
            "wl_compositor",
            "zwlr_virtual_pointer_manager_v1",
            "wl_seat",
        ]);
        let verdict = evaluate(&raw, &filtered);
        assert_eq!(
            verdict,
            RegistryVerdict {
                raw_missing_control: names(&[
                    "zwlr_screencopy_manager_v1",
                    "ext_image_copy_capture_manager_v1",
                    "zwlr_virtual_pointer_manager_v1",
                    "zwp_virtual_keyboard_manager_v1",
                    "wp_security_context_manager_v1",
                ]),
                filtered_privileged: names(&["zwlr_virtual_pointer_manager_v1"]),
                filtered_missing_app: names(&["wl_shm", "xdg_wm_base"]),
            }
        );
        assert!(!verdict.raw_ok());
        assert!(!verdict.filtered_ok());
    }

    #[test]
    fn empty_filtered_registry_fails() {
        let verdict = evaluate(&[], &[]);
        assert!(!verdict.filtered_ok());
        assert_eq!(
            verdict.filtered_missing_app.len(),
            REQUIRED_APP_GLOBALS.len()
        );
    }
}
