//! On-demand host Wayland viewer for `mini-hypr peek`.
//!
//! While a realm runs in the background, zero windows exist on the user's host
//! Hyprland desktop. Calling `mini-hypr peek` opens one lightweight host
//! `xdg_toplevel` window (`mini-hypr peek: <realm>`) and streams live frames
//! from the nested compositor's `MINI-1` output via `zwlr_screencopy_manager_v1`.
//! Calling `peek --off` or closing the window destroys the surface immediately.
//! Zero `unsafe` code.

use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::fs::{MemfdFlags, memfd_create};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_buffer::WlBuffer;
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_shm::{Format, WlShm};
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, QueueHandle, delegate_noop};
use wayland_protocols::xdg::shell::client::xdg_surface::{self, XdgSurface};
use wayland_protocols::xdg::shell::client::xdg_toplevel::{self, XdgToplevel};
use wayland_protocols::xdg::shell::client::xdg_wm_base::{self, XdgWmBase};

use crate::capture;
use crate::protocol::RealmId;

const FRAME_INTERVAL: Duration = Duration::from_millis(66); // ~15 fps
const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_VIEW_W: u32 = 1280;
const DEFAULT_VIEW_H: u32 = 720;

struct ViewerState {
    configured: bool,
    closed: bool,
    width: u32,
    height: u32,
}

impl Dispatch<WlRegistry, GlobalListContents> for ViewerState {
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

impl Dispatch<XdgWmBase, ()> for ViewerState {
    fn event(
        _: &mut Self,
        wm: &XdgWmBase,
        event: xdg_wm_base::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_wm_base::Event::Ping { serial } = event {
            wm.pong(serial);
        }
    }
}

impl Dispatch<XdgSurface, ()> for ViewerState {
    fn event(
        state: &mut Self,
        surface: &XdgSurface,
        event: xdg_surface::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_surface::Event::Configure { serial } = event {
            surface.ack_configure(serial);
            state.configured = true;
        }
    }
}

impl Dispatch<XdgToplevel, ()> for ViewerState {
    fn event(
        state: &mut Self,
        _: &XdgToplevel,
        event: xdg_toplevel::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            xdg_toplevel::Event::Configure { width, height, .. } => {
                if width > 0 && height > 0 {
                    state.width = width as u32;
                    state.height = height as u32;
                }
            }
            xdg_toplevel::Event::Close => {
                state.closed = true;
            }
            _ => {}
        }
    }
}

delegate_noop!(ViewerState: WlCompositor);
delegate_noop!(ViewerState: ignore WlSurface);
delegate_noop!(ViewerState: ignore WlShm);
delegate_noop!(ViewerState: WlShmPool);
delegate_noop!(ViewerState: ignore WlBuffer);

/// Handle to a running host-side peek viewer window. Dropping it closes the
/// window and joins the thread.
pub struct PeekViewer {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for PeekViewer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeekViewer").finish_non_exhaustive()
    }
}

impl PeekViewer {
    pub fn start(
        host_wayland: &Path,
        nested_wayland: &Path,
        realm: &RealmId,
    ) -> Result<Self, String> {
        let host = host_wayland.to_owned();
        let nested = nested_wayland.to_owned();
        let title = format!("mini-hypr peek: {}", realm.as_str());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        // Verify host socket is reachable before returning Ok to the caller.
        let stream = UnixStream::connect(&host)
            .map_err(|e| format!("connect host wayland for peek: {e}"))?;
        let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
        let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));

        let worker = thread::Builder::new()
            .name(format!("peek-{}", realm.as_str()))
            .spawn(move || {
                if let Err(err) = run_viewer(stream, &nested, &title, &stop_flag) {
                    eprintln!("mini-hypr peek viewer: {err}");
                }
            })
            .map_err(|e| format!("spawn peek viewer: {e}"))?;

        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }

    pub fn is_running(&self) -> bool {
        self.worker.as_ref().is_some_and(|h| !h.is_finished())
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PeekViewer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn run_viewer(
    host_stream: UnixStream,
    nested_wayland: &Path,
    title: &str,
    stop: &AtomicBool,
) -> Result<(), String> {
    let conn = Connection::from_socket(host_stream)
        .map_err(|e| format!("host wayland connection: {e}"))?;
    let (globals, mut queue) =
        registry_queue_init::<ViewerState>(&conn).map_err(|e| format!("host registry: {e}"))?;
    let qh = queue.handle();

    let compositor: WlCompositor = globals
        .bind(&qh, 4..=6, ())
        .map_err(|e| format!("bind host wl_compositor: {e}"))?;
    let shm: WlShm = globals
        .bind(&qh, 1..=1, ())
        .map_err(|e| format!("bind host wl_shm: {e}"))?;
    let wm_base: XdgWmBase = globals
        .bind(&qh, 1..=6, ())
        .map_err(|e| format!("bind host xdg_wm_base: {e}"))?;

    let surface = compositor.create_surface(&qh, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &qh, ());
    let toplevel = xdg_surface.get_toplevel(&qh, ());
    toplevel.set_title(title.to_owned());
    toplevel.set_app_id("mini-hypr-peek".to_owned());
    surface.commit();

    let mut state = ViewerState {
        configured: false,
        closed: false,
        width: DEFAULT_VIEW_W,
        height: DEFAULT_VIEW_H,
    };

    let config_deadline = Instant::now() + Duration::from_secs(3);
    while !state.configured && !state.closed && !stop.load(Ordering::Relaxed) {
        queue
            .roundtrip(&mut state)
            .map_err(|e| format!("peek configure roundtrip: {e}"))?;
        if Instant::now() >= config_deadline {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    while !state.closed && !stop.load(Ordering::Relaxed) {
        let tick = Instant::now();
        if let Ok((src_w, src_h, pixels)) = capture::capture_raw_xrgb8888(nested_wayland) {
            let dst_w = state.width.max(1);
            let dst_h = state.height.max(1);
            let scaled = scale_nearest_xrgb(&pixels, src_w, src_h, dst_w, dst_h);
            if let Ok(fd) = memfd_create(c"mini-hypr-peek-frame", MemfdFlags::CLOEXEC) {
                let file = File::from(fd);
                let byte_len = scaled.len();
                if file.set_len(byte_len as u64).is_ok()
                    && file.write_all_at(&scaled, 0).is_ok()
                    && let (Ok(size_i32), Ok(w_i32), Ok(h_i32), Ok(stride_i32)) = (
                        i32::try_from(byte_len),
                        i32::try_from(dst_w),
                        i32::try_from(dst_h),
                        i32::try_from(dst_w * 4),
                    )
                {
                    let pool = shm.create_pool(file.as_fd(), size_i32, &qh, ());
                    let buffer =
                        pool.create_buffer(0, w_i32, h_i32, stride_i32, Format::Xrgb8888, &qh, ());
                    surface.attach(Some(&buffer), 0, 0);
                    surface.damage_buffer(0, 0, w_i32, h_i32);
                    surface.commit();
                    if queue.roundtrip(&mut state).is_err() {
                        buffer.destroy();
                        pool.destroy();
                        break;
                    }
                    buffer.destroy();
                    pool.destroy();
                }
            }
        } else if queue.roundtrip(&mut state).is_err() {
            break;
        }

        let elapsed = tick.elapsed();
        if elapsed < FRAME_INTERVAL {
            let mut rem = FRAME_INTERVAL - elapsed;
            while !rem.is_zero() && !stop.load(Ordering::Relaxed) && !state.closed {
                let step = rem.min(Duration::from_millis(15));
                thread::sleep(step);
                rem = rem.saturating_sub(step);
            }
        }
    }

    toplevel.destroy();
    xdg_surface.destroy();
    surface.destroy();
    wm_base.destroy();
    let _ = queue.roundtrip(&mut state);
    Ok(())
}

/// Fast nearest-neighbor scaler for 4-byte XRGB8888 pixel buffers.
pub fn scale_nearest_xrgb(src: &[u8], src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> Vec<u8> {
    if src_w == dst_w && src_h == dst_h && src.len() == (src_w as usize * src_h as usize * 4) {
        return src.to_vec();
    }
    let sw = src_w.max(1) as usize;
    let sh = src_h.max(1) as usize;
    let dw = dst_w.max(1) as usize;
    let dh = dst_h.max(1) as usize;
    let mut dst = vec![0u8; dw * dh * 4];
    for dy in 0..dh {
        let sy = (dy * sh) / dh;
        for dx in 0..dw {
            let sx = (dx * sw) / dw;
            let si = (sy * sw + sx) * 4;
            let di = (dy * dw + dx) * 4;
            if si + 4 <= src.len() {
                dst[di..di + 4].copy_from_slice(&src[si..si + 4]);
            }
        }
    }
    dst
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_nearest_handles_identity_and_downscale() {
        let src = vec![
            1, 2, 3, 255, 4, 5, 6, 255, // row 0
            7, 8, 9, 255, 10, 11, 12, 255, // row 1
        ];
        assert_eq!(scale_nearest_xrgb(&src, 2, 2, 2, 2), src);
        let one = scale_nearest_xrgb(&src, 2, 2, 1, 1);
        assert_eq!(one, vec![1, 2, 3, 255]);
    }
}
