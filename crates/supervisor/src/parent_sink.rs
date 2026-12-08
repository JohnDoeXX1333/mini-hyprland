//! In-process headless parent Wayland sink for nested Hyprland compositors.
//!
//! Hyprland 0.57.2 / Aquamarine 0.16.0 requires a backend whose `drmFD() >= 0`
//! to build its GBM allocator, and obtains that render node from its parent
//! Wayland compositor via `zwp_linux_dmabuf_v1` feedback. Binding the user's
//! real host Wayland socket causes Aquamarine to map a black
//! `aquamarine - WAYLAND-1` window on the user's personal desktop.
//!
//! `ParentSink` eliminates that host window completely: it runs a minimal
//! pure-Rust `wayland_backend::server` on a private socket inside the realm's
//! owned root. It advertises the five globals Aquamarine requires, returns
//! `zwp_linux_dmabuf_feedback_v1` pointing at the verified render node with
//! a real format table, sends `wl_seat.capabilities(0)` (zero host input
//! bleed), accepts surface/toplevel creation, and never sends
//! `xdg_surface.configure` so `WAYLAND-1` is never announced. The nested
//! compositor never receives the user's personal host Wayland socket at all.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use rustix::fs::{MemfdFlags, memfd_create};
use wayland_backend::protocol::{Argument, Message};
use wayland_backend::server::{
    Backend, ClientId, GlobalHandler, GlobalId, Handle, ObjectData, ObjectId,
};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::__interfaces::{
    WL_COMPOSITOR_INTERFACE, WL_SEAT_INTERFACE, WL_SHM_INTERFACE,
};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::{Connection, Dispatch, QueueHandle, delegate_noop};
use wayland_protocols::wp::linux_dmabuf::zv1::client::__interfaces::ZWP_LINUX_DMABUF_V1_INTERFACE;
use wayland_protocols::wp::linux_dmabuf::zv1::client::zwp_linux_dmabuf_feedback_v1::{
    self, ZwpLinuxDmabufFeedbackV1,
};
use wayland_protocols::wp::linux_dmabuf::zv1::client::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1;
use wayland_protocols::xdg::shell::client::__interfaces::XDG_WM_BASE_INTERFACE;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const POLL_SLEEP: Duration = Duration::from_millis(5);
const MAX_FORMAT_TABLE_BYTES: usize = 256 * 1024;

/// DRM fourcc `XRGB8888` (`'X','R','2','4'`) and `ARGB8888` (`'A','R','2','4'`).
const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258;
const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241;
const DRM_FORMAT_MOD_LINEAR: u64 = 0;
const DRM_FORMAT_MOD_INVALID: u64 = 0x00ff_ffff_ffff_ffff;

/// Device ID and format-modifier table advertised by `zwp_linux_dmabuf_feedback_v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmabufInfo {
    /// Native-endian 8-byte `dev_t` of the DRM render node.
    pub main_device: [u8; 8],
    /// Packed 16-byte `{u32 format, u32 pad, u64 modifier}` entries.
    pub format_table: Vec<u8>,
}

impl DmabufInfo {
    /// Fallback table containing linear and implicit-modifier `XRGB8888`/`ARGB8888`.
    pub fn fallback_for_rdev(rdev: u64) -> Self {
        let mut table = Vec::with_capacity(4 * 16);
        for (fmt, modifier) in [
            (DRM_FORMAT_XRGB8888, DRM_FORMAT_MOD_LINEAR),
            (DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR),
            (DRM_FORMAT_XRGB8888, DRM_FORMAT_MOD_INVALID),
            (DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_INVALID),
        ] {
            table.extend_from_slice(&fmt.to_ne_bytes());
            table.extend_from_slice(&0u32.to_ne_bytes());
            table.extend_from_slice(&modifier.to_ne_bytes());
        }
        Self {
            main_device: rdev.to_ne_bytes(),
            format_table: table,
        }
    }

    /// Reads the host compositor's dmabuf feedback via a single windowless,
    /// read-only Wayland connection (creates zero surfaces and zero windows).
    /// Falls back to [`Self::fallback_for_rdev`] if probing fails.
    pub fn probe_or_fallback(host_wayland: &Path, render_node: Option<&Path>) -> Self {
        if let Ok(mut probed) = probe_host_dmabuf(host_wayland) {
            if let Some(node) = render_node
                && let Ok(meta) = fs::symlink_metadata(node)
            {
                probed.main_device = meta.rdev().to_ne_bytes();
            }
            return probed;
        }
        let rdev = render_node
            .and_then(|p| fs::symlink_metadata(p).ok())
            .map(|m| m.rdev())
            .unwrap_or(0);
        Self::fallback_for_rdev(rdev)
    }

    fn tranche_indices(&self) -> Vec<u8> {
        let count = (self.format_table.len() / 16).min(u16::MAX as usize);
        let mut indices = Vec::with_capacity(count * 2);
        for i in 0..count {
            indices.extend_from_slice(&(i as u16).to_ne_bytes());
        }
        indices
    }
}

// ---------------------------------------------------------------------------
// One-shot windowless host dmabuf feedback probe

struct ProbeState {
    main_device: Option<[u8; 8]>,
    format_table: Option<Vec<u8>>,
    done: bool,
}

impl Dispatch<WlRegistry, GlobalListContents> for ProbeState {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: <WlRegistry as wayland_client::Proxy>::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<ZwpLinuxDmabufFeedbackV1, ()> for ProbeState {
    fn event(
        state: &mut Self,
        _: &ZwpLinuxDmabufFeedbackV1,
        event: zwp_linux_dmabuf_feedback_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwp_linux_dmabuf_feedback_v1::Event::MainDevice { device } => {
                if let Ok(arr) = <[u8; 8]>::try_from(device.as_slice()) {
                    state.main_device = Some(arr);
                }
            }
            zwp_linux_dmabuf_feedback_v1::Event::FormatTable { fd, size } => {
                let len = size as usize;
                if len > 0 && len <= MAX_FORMAT_TABLE_BYTES && len % 16 == 0 {
                    let file = File::from(fd);
                    let mut buf = vec![0u8; len];
                    if file.read_exact_at(&mut buf, 0).is_ok() {
                        state.format_table = Some(buf);
                    }
                }
            }
            zwp_linux_dmabuf_feedback_v1::Event::Done => {
                state.done = true;
            }
            _ => {}
        }
    }
}

delegate_noop!(ProbeState: ignore ZwpLinuxDmabufV1);

fn probe_host_dmabuf(host_wayland: &Path) -> Result<DmabufInfo, String> {
    let stream =
        UnixStream::connect(host_wayland).map_err(|e| format!("connect host wayland: {e}"))?;
    let _ = stream.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROBE_TIMEOUT));
    let conn =
        Connection::from_socket(stream).map_err(|e| format!("host wayland connection: {e}"))?;
    let (globals, mut queue) =
        registry_queue_init::<ProbeState>(&conn).map_err(|e| format!("host registry: {e}"))?;
    let qh = queue.handle();
    let dmabuf: ZwpLinuxDmabufV1 = globals
        .bind(&qh, 4..=5, ())
        .map_err(|e| format!("bind zwp_linux_dmabuf_v1: {e}"))?;
    let feedback = dmabuf.get_default_feedback(&qh, ());
    let mut state = ProbeState {
        main_device: None,
        format_table: None,
        done: false,
    };
    queue
        .roundtrip(&mut state)
        .map_err(|e| format!("dmabuf feedback roundtrip: {e}"))?;
    feedback.destroy();
    dmabuf.destroy();
    let _ = queue.roundtrip(&mut state);
    match (state.main_device, state.format_table) {
        (Some(main_device), Some(format_table)) if !format_table.is_empty() => Ok(DmabufInfo {
            main_device,
            format_table,
        }),
        _ => Err("host dmabuf feedback incomplete".into()),
    }
}

// ---------------------------------------------------------------------------
// In-process pure-Rust Wayland null sink server

struct SinkState {
    dmabuf: DmabufInfo,
}

struct NoopObj;

impl ObjectData<SinkState> for NoopObj {
    fn request(
        self: Arc<Self>,
        _handle: &Handle,
        _data: &mut SinkState,
        _client_id: ClientId,
        msg: Message<ObjectId, OwnedFd>,
    ) -> Option<Arc<dyn ObjectData<SinkState>>> {
        // wayland-backend requires `Some(...)` ONLY for constructor requests
        // (those carrying a `NewId` argument) and `None` for all others
        // (`set_title`, `commit`, `destroy`, ...). Never sending
        // `xdg_surface.configure` keeps Aquamarine from announcing WAYLAND-1.
        if msg.args.iter().any(|a| matches!(a, Argument::NewId(_))) {
            Some(Arc::new(NoopObj))
        } else {
            None
        }
    }

    fn destroyed(
        self: Arc<Self>,
        _handle: &Handle,
        _data: &mut SinkState,
        _client_id: ClientId,
        _object_id: ObjectId,
    ) {
    }
}

struct NoopGlobal;

impl GlobalHandler<SinkState> for NoopGlobal {
    fn bind(
        self: Arc<Self>,
        _handle: &Handle,
        _data: &mut SinkState,
        _client_id: ClientId,
        _global_id: GlobalId,
        _object_id: ObjectId,
    ) -> Arc<dyn ObjectData<SinkState>> {
        Arc::new(NoopObj)
    }
}

struct SeatGlobal;

impl GlobalHandler<SinkState> for SeatGlobal {
    fn bind(
        self: Arc<Self>,
        handle: &Handle,
        _data: &mut SinkState,
        _client_id: ClientId,
        _global_id: GlobalId,
        object_id: ObjectId,
    ) -> Arc<dyn ObjectData<SinkState>> {
        // Advertise zero capabilities so the nested compositor gets no host
        // keyboard or pointer, only the virtual input devices from `input.rs`.
        let _ = handle.send_event(Message {
            sender_id: object_id,
            opcode: 0, // wl_seat.capabilities
            args: [Argument::Uint(0)].into_iter().collect(),
        });
        Arc::new(NoopObj)
    }
}

struct DmabufGlobal;

impl GlobalHandler<SinkState> for DmabufGlobal {
    fn bind(
        self: Arc<Self>,
        _handle: &Handle,
        _data: &mut SinkState,
        _client_id: ClientId,
        _global_id: GlobalId,
        _object_id: ObjectId,
    ) -> Arc<dyn ObjectData<SinkState>> {
        Arc::new(DmabufObj)
    }
}

struct DmabufObj;

impl ObjectData<SinkState> for DmabufObj {
    fn request(
        self: Arc<Self>,
        handle: &Handle,
        data: &mut SinkState,
        _client_id: ClientId,
        msg: Message<ObjectId, OwnedFd>,
    ) -> Option<Arc<dyn ObjectData<SinkState>>> {
        // opcodes: 0=destroy, 1=create_params, 2=get_default_feedback, 3=get_surface_feedback
        if matches!(msg.opcode, 2 | 3)
            && let Some(Argument::NewId(feedback_id)) = msg.args.first()
        {
            send_dmabuf_feedback(handle, feedback_id.clone(), &data.dmabuf);
        }
        if msg.args.iter().any(|a| matches!(a, Argument::NewId(_))) {
            Some(Arc::new(NoopObj))
        } else {
            None
        }
    }

    fn destroyed(
        self: Arc<Self>,
        _handle: &Handle,
        _data: &mut SinkState,
        _client_id: ClientId,
        _object_id: ObjectId,
    ) {
    }
}

fn send_dmabuf_feedback(handle: &Handle, feedback_id: ObjectId, info: &DmabufInfo) {
    if let Ok(fd) = memfd_create(c"mini-hypr-dmabuf-fmt", MemfdFlags::CLOEXEC) {
        let mut file = File::from(fd);
        if file.write_all(&info.format_table).is_ok()
            && let Ok(size) = u32::try_from(info.format_table.len())
        {
            // opcode 1: format_table(fd, size)
            let _ = handle.send_event(Message {
                sender_id: feedback_id.clone(),
                opcode: 1,
                args: [Argument::Fd(file.as_raw_fd()), Argument::Uint(size)]
                    .into_iter()
                    .collect(),
            });
        }
    }
    // opcode 2: main_device(array)
    let _ = handle.send_event(Message {
        sender_id: feedback_id.clone(),
        opcode: 2,
        args: [Argument::Array(Box::new(info.main_device.to_vec()))]
            .into_iter()
            .collect(),
    });
    // opcode 4: tranche_target_device(array)
    let _ = handle.send_event(Message {
        sender_id: feedback_id.clone(),
        opcode: 4,
        args: [Argument::Array(Box::new(info.main_device.to_vec()))]
            .into_iter()
            .collect(),
    });
    // opcode 6: tranche_flags(uint)
    let _ = handle.send_event(Message {
        sender_id: feedback_id.clone(),
        opcode: 6,
        args: [Argument::Uint(0)].into_iter().collect(),
    });
    // opcode 5: tranche_formats(array of u16 indices)
    let _ = handle.send_event(Message {
        sender_id: feedback_id.clone(),
        opcode: 5,
        args: [Argument::Array(Box::new(info.tranche_indices()))]
            .into_iter()
            .collect(),
    });
    // opcode 3: tranche_done()
    let _ = handle.send_event(Message {
        sender_id: feedback_id.clone(),
        opcode: 3,
        args: Default::default(),
    });
    // opcode 0: done()
    let _ = handle.send_event(Message {
        sender_id: feedback_id,
        opcode: 0,
        args: Default::default(),
    });
}

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Running null Wayland server bound at `path`. Dropping it stops the worker
/// thread and removes the socket.
pub struct ParentSink {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for ParentSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParentSink")
            .field("path", &crate::redact_path(&self.path))
            .finish()
    }
}

impl ParentSink {
    pub fn start(path: PathBuf, dmabuf: DmabufInfo) -> Result<Self, String> {
        crate::check_socket_path(&path)?;
        let listener = UnixListener::bind(&path)
            .map_err(|e| format!("bind parent wayland sink {}: {e}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod parent wayland sink: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking parent sink: {e}"))?;

        let mut backend =
            Backend::<SinkState>::new().map_err(|e| format!("init wayland sink backend: {e}"))?;
        let handle = backend.handle();
        // Exact versions required by Aquamarine 0.16.0 CWaylandBackend.
        handle.create_global::<SinkState>(&WL_SEAT_INTERFACE, 9, Arc::new(SeatGlobal));
        handle.create_global::<SinkState>(&XDG_WM_BASE_INTERFACE, 6, Arc::new(NoopGlobal));
        handle.create_global::<SinkState>(&WL_COMPOSITOR_INTERFACE, 6, Arc::new(NoopGlobal));
        handle.create_global::<SinkState>(&WL_SHM_INTERFACE, 1, Arc::new(NoopGlobal));
        handle.create_global::<SinkState>(
            &ZWP_LINUX_DMABUF_V1_INTERFACE,
            4,
            Arc::new(DmabufGlobal),
        );

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("mini-hypr-parent-sink".into())
            .spawn(move || {
                let mut state = SinkState { dmabuf };
                let mut handle = backend.handle();
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let peer_ok = getsockopt(&stream, PeerCredentials)
                                .is_ok_and(|c| c.uid() == uid());
                            if peer_ok {
                                let _ = stream.set_nonblocking(true);
                                let _ = handle.insert_client(stream, Arc::new(()));
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => break,
                    }
                    let _ = backend.dispatch_all_clients(&mut state);
                    let _ = backend.flush(None);
                    thread::sleep(POLL_SLEEP);
                }
            })
            .map_err(|e| format!("spawn parent sink thread: {e}"))?;

        Ok(Self {
            path,
            stop,
            worker: Some(worker),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ParentSink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayland_client::protocol::wl_seat::{self, WlSeat};

    struct TestClient {
        seat_caps: Option<u32>,
        main_device: Option<[u8; 8]>,
        table_len: Option<usize>,
        done: bool,
    }

    impl Dispatch<WlRegistry, GlobalListContents> for TestClient {
        fn event(
            _: &mut Self,
            _: &WlRegistry,
            _: <WlRegistry as wayland_client::Proxy>::Event,
            _: &GlobalListContents,
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {
        }
    }

    impl Dispatch<WlSeat, ()> for TestClient {
        fn event(
            state: &mut Self,
            _: &WlSeat,
            event: wl_seat::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {
            if let wl_seat::Event::Capabilities { capabilities } = event {
                state.seat_caps = Some(capabilities.into());
            }
        }
    }

    impl Dispatch<ZwpLinuxDmabufFeedbackV1, ()> for TestClient {
        fn event(
            state: &mut Self,
            _: &ZwpLinuxDmabufFeedbackV1,
            event: zwp_linux_dmabuf_feedback_v1::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {
            match event {
                zwp_linux_dmabuf_feedback_v1::Event::MainDevice { device } => {
                    if let Ok(arr) = <[u8; 8]>::try_from(device.as_slice()) {
                        state.main_device = Some(arr);
                    }
                }
                zwp_linux_dmabuf_feedback_v1::Event::FormatTable { fd, size } => {
                    let file = File::from(fd);
                    let mut buf = vec![0u8; size as usize];
                    file.read_exact_at(&mut buf, 0).unwrap();
                    state.table_len = Some(buf.len());
                }
                zwp_linux_dmabuf_feedback_v1::Event::Done => state.done = true,
                _ => {}
            }
        }
    }

    delegate_noop!(TestClient: ignore ZwpLinuxDmabufV1);

    #[test]
    fn parent_sink_serves_aquamarine_globals_and_dmabuf_feedback() {
        let dir = std::env::temp_dir().join(format!("mh-sink-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("wayland-0");

        let info = DmabufInfo::fallback_for_rdev(0xe280);
        let expected_len = info.format_table.len();
        let sink = ParentSink::start(sock.clone(), info).unwrap();

        let stream = UnixStream::connect(&sock).unwrap();
        let conn = Connection::from_socket(stream).unwrap();
        let (globals, mut queue) = registry_queue_init::<TestClient>(&conn).unwrap();
        let qh = queue.handle();

        let list = globals.contents().clone_list();
        for (iface, min_ver) in [
            ("wl_seat", 9),
            ("xdg_wm_base", 6),
            ("wl_compositor", 6),
            ("wl_shm", 1),
            ("zwp_linux_dmabuf_v1", 4),
        ] {
            let found = list
                .iter()
                .find(|g| g.interface == iface)
                .unwrap_or_else(|| panic!("missing global {iface}"));
            assert!(found.version >= min_ver, "{iface} v{}", found.version);
        }

        let _seat: WlSeat = globals.bind(&qh, 9..=9, ()).unwrap();
        let dmabuf: ZwpLinuxDmabufV1 = globals.bind(&qh, 4..=4, ()).unwrap();
        let fb = dmabuf.get_default_feedback(&qh, ());
        let mut state = TestClient {
            seat_caps: None,
            main_device: None,
            table_len: None,
            done: false,
        };
        queue.roundtrip(&mut state).unwrap();
        assert_eq!(state.seat_caps, Some(0));
        assert_eq!(state.main_device, Some(0xe280u64.to_ne_bytes()));
        assert_eq!(state.table_len, Some(expected_len));
        assert!(state.done);

        // Non-constructor requests (`destroy`) must not panic the sink thread.
        fb.destroy();
        dmabuf.destroy();
        queue.roundtrip(&mut state).unwrap();

        // Confirm the sink thread is still alive and accepting connections.
        assert!(UnixStream::connect(&sock).is_ok());

        drop(sink);
        assert!(!sock.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
