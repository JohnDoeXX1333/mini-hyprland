//! Native `zwlr_screencopy_manager_v1` capture client on the raw nested
//! Wayland socket.
//!
//! Zero `unsafe` code: pixel buffers are backed by an anonymous `memfd` and
//! read back with `pread` (`FileExt::read_at`), then PNG-encoded and saved
//! under `$XDG_STATE_HOME/mini-hypr/captures/`.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::BufWriter;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::fs::{MemfdFlags, memfd_create};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_buffer::WlBuffer;
use wayland_client::protocol::wl_output::{self, WlOutput};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_shm::{Format, WlShm};
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::{Connection, Dispatch, QueueHandle, WEnum, delegate_noop};
use wayland_protocols_wlr::screencopy::v1::client::zwlr_screencopy_frame_v1::{
    self, Flags, ZwlrScreencopyFrameV1,
};
use wayland_protocols_wlr::screencopy::v1::client::zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1;

use crate::nested_compositor::HEADLESS_OUTPUT;
use crate::protocol::RealmId;

const MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ATTEMPTS: usize = 2;

static CAPTURE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureResult {
    pub width: u32,
    pub height: u32,
    pub png_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BufferSpec {
    format: Format,
    width: u32,
    height: u32,
    stride: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramePhase {
    WaitingBuffer,
    Copied,
    Ready,
    Failed,
}

struct OutputEntry {
    proxy: WlOutput,
    name: Option<String>,
}

struct CaptureState {
    outputs: Vec<OutputEntry>,
    spec: Option<BufferSpec>,
    y_invert: bool,
    phase: FramePhase,
    buffer_done: bool,
    need_buffer_done: bool,
}

impl CaptureState {
    fn new(need_buffer_done: bool) -> Self {
        Self {
            outputs: Vec::new(),
            spec: None,
            y_invert: false,
            phase: FramePhase::WaitingBuffer,
            buffer_done: false,
            need_buffer_done,
        }
    }
}

impl Dispatch<WlRegistry, GlobalListContents> for CaptureState {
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

impl Dispatch<WlOutput, usize> for CaptureState {
    fn event(
        state: &mut Self,
        _: &WlOutput,
        event: wl_output::Event,
        index: &usize,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_output::Event::Name { name } = event
            && let Some(entry) = state.outputs.get_mut(*index)
        {
            entry.name = Some(name);
        }
    }
}

impl Dispatch<ZwlrScreencopyFrameV1, ()> for CaptureState {
    fn event(
        state: &mut Self,
        _: &ZwlrScreencopyFrameV1,
        event: zwlr_screencopy_frame_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_screencopy_frame_v1::Event::Buffer {
                format,
                width,
                height,
                stride,
            } => {
                if let WEnum::Value(fmt) = format
                    && is_supported_format(fmt)
                    && state.spec.is_none()
                {
                    state.spec = Some(BufferSpec {
                        format: fmt,
                        width,
                        height,
                        stride,
                    });
                }
            }
            zwlr_screencopy_frame_v1::Event::BufferDone => {
                state.buffer_done = true;
            }
            zwlr_screencopy_frame_v1::Event::Flags {
                flags: WEnum::Value(bits),
            } => {
                state.y_invert = bits.contains(Flags::YInvert);
            }
            zwlr_screencopy_frame_v1::Event::Ready { .. } => {
                state.phase = FramePhase::Ready;
            }
            zwlr_screencopy_frame_v1::Event::Failed => {
                state.phase = FramePhase::Failed;
            }
            _ => {}
        }
    }
}

delegate_noop!(CaptureState: ignore WlShm);
delegate_noop!(CaptureState: WlShmPool);
delegate_noop!(CaptureState: ignore WlBuffer);
delegate_noop!(CaptureState: ZwlrScreencopyManagerV1);

fn is_supported_format(format: Format) -> bool {
    matches!(
        format,
        Format::Argb8888 | Format::Xrgb8888 | Format::Abgr8888 | Format::Xbgr8888
    )
}

/// Captures the preferred output (`MINI-1` if present, otherwise the first
/// output) from the raw nested Wayland socket and writes a PNG under
/// `state_home/mini-hypr/captures/`.
pub fn capture_output_png(
    raw_socket: &Path,
    state_home: &Path,
    realm: &RealmId,
) -> Result<CaptureResult, String> {
    let mut last_err = String::new();
    for attempt in 1..=MAX_ATTEMPTS {
        match capture_once(raw_socket, state_home, realm) {
            Ok(result) => return Ok(result),
            Err(err) => {
                last_err = err;
                if attempt < MAX_ATTEMPTS {
                    std::thread::sleep(Duration::from_millis(120));
                }
            }
        }
    }
    Err(last_err)
}

/// Captures the preferred output (`MINI-1` if present, otherwise the first
/// output) into host-native `Xrgb8888` (little-endian BGRX) pixels for the
/// on-demand peek viewer without PNG encoding overhead.
pub fn capture_raw_xrgb8888(raw_socket: &Path) -> Result<(u32, u32, Vec<u8>), String> {
    let (spec, y_invert, raw) = capture_raw_once(raw_socket)?;
    let bgrx = decode_to_xrgb8888(&raw, spec, y_invert)?;
    Ok((spec.width, spec.height, bgrx))
}

fn capture_once(
    raw_socket: &Path,
    state_home: &Path,
    realm: &RealmId,
) -> Result<CaptureResult, String> {
    let (spec, y_invert, raw) = capture_raw_once(raw_socket)?;
    let rgba = decode_to_rgba(&raw, spec, y_invert)?;
    let png_path = write_png(state_home, realm, spec.width, spec.height, &rgba)?;
    Ok(CaptureResult {
        width: spec.width,
        height: spec.height,
        png_path,
    })
}

fn capture_raw_once(raw_socket: &Path) -> Result<(BufferSpec, bool, Vec<u8>), String> {
    let stream =
        UnixStream::connect(raw_socket).map_err(|e| format!("connect nested wayland: {e}"))?;
    let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
    let conn = Connection::from_socket(stream).map_err(|e| format!("wayland connection: {e}"))?;
    let (globals, mut queue) =
        registry_queue_init::<CaptureState>(&conn).map_err(|e| format!("wayland registry: {e}"))?;
    let qh = queue.handle();

    let shm: WlShm = globals
        .bind(&qh, 1..=1, ())
        .map_err(|e| format!("bind wl_shm: {e}"))?;
    let manager: ZwlrScreencopyManagerV1 = globals
        .bind(&qh, 1..=3, ())
        .map_err(|e| format!("bind zwlr_screencopy_manager_v1: {e}"))?;
    let need_buffer_done = wayland_client::Proxy::version(&manager) >= 3;
    let mut state = CaptureState::new(need_buffer_done);

    let output_globals: Vec<(u32, u32)> = globals
        .contents()
        .clone_list()
        .into_iter()
        .filter(|g| g.interface == "wl_output")
        .map(|g| (g.name, g.version.min(4)))
        .collect();
    if output_globals.is_empty() {
        return Err("nested compositor advertised no wl_output".into());
    }
    for (idx, (name, version)) in output_globals.into_iter().enumerate() {
        let proxy: WlOutput = globals.registry().bind(name, version, &qh, idx);
        state.outputs.push(OutputEntry { proxy, name: None });
    }
    queue
        .roundtrip(&mut state)
        .map_err(|e| format!("output discovery roundtrip: {e}"))?;

    let target = state
        .outputs
        .iter()
        .find(|o| o.name.as_deref() == Some(HEADLESS_OUTPUT))
        .or_else(|| state.outputs.first())
        .ok_or_else(|| "no target output found".to_owned())?
        .proxy
        .clone();

    let frame = manager.capture_output(0, &target, &qh, ());
    let deadline = Instant::now() + CAPTURE_TIMEOUT;
    while state.phase == FramePhase::WaitingBuffer {
        queue
            .roundtrip(&mut state)
            .map_err(|e| format!("screencopy buffer roundtrip: {e}"))?;
        if state.phase == FramePhase::Failed {
            frame.destroy();
            manager.destroy();
            return Err("compositor reported screencopy failure before buffer".into());
        }
        let ready_to_copy = state.spec.is_some() && (!state.need_buffer_done || state.buffer_done);
        if ready_to_copy {
            break;
        }
        if Instant::now() >= deadline {
            frame.destroy();
            manager.destroy();
            return Err("timed out waiting for screencopy buffer parameters".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let spec = state
        .spec
        .ok_or_else(|| "compositor advertised no supported wl_shm pixel format".to_owned())?;
    if spec.width == 0 || spec.height == 0 {
        frame.destroy();
        manager.destroy();
        return Err("screencopy buffer has zero dimensions".into());
    }
    let min_stride = spec
        .width
        .checked_mul(4)
        .ok_or_else(|| "screencopy width overflow".to_owned())?;
    if spec.stride < min_stride {
        frame.destroy();
        manager.destroy();
        return Err(format!(
            "screencopy stride {} is smaller than width*4 ({min_stride})",
            spec.stride
        ));
    }
    let byte_len = usize::try_from(spec.stride)
        .ok()
        .and_then(|s| s.checked_mul(usize::try_from(spec.height).ok()?))
        .ok_or_else(|| "screencopy buffer size overflow".to_owned())?;
    if byte_len == 0 || byte_len > MAX_CAPTURE_BYTES {
        frame.destroy();
        manager.destroy();
        return Err(format!("screencopy buffer size {byte_len} out of bounds"));
    }
    let size_i32 = i32::try_from(byte_len).map_err(|_| "buffer exceeds wl_shm i32 limit")?;
    let width_i32 = i32::try_from(spec.width).map_err(|_| "width exceeds wl_shm i32 limit")?;
    let height_i32 = i32::try_from(spec.height).map_err(|_| "height exceeds wl_shm i32 limit")?;
    let stride_i32 = i32::try_from(spec.stride).map_err(|_| "stride exceeds wl_shm i32 limit")?;

    let fd = memfd_create(c"mini-hypr-capture", MemfdFlags::CLOEXEC)
        .map_err(|e| format!("memfd_create: {e}"))?;
    let memfile = File::from(fd);
    memfile
        .set_len(byte_len as u64)
        .map_err(|e| format!("size capture memfd: {e}"))?;

    let pool = shm.create_pool(memfile.as_fd(), size_i32, &qh, ());
    let buffer = pool.create_buffer(0, width_i32, height_i32, stride_i32, spec.format, &qh, ());
    state.phase = FramePhase::Copied;
    frame.copy(&buffer);

    while state.phase == FramePhase::Copied {
        queue
            .roundtrip(&mut state)
            .map_err(|e| format!("screencopy copy roundtrip: {e}"))?;
        if state.phase != FramePhase::Copied {
            break;
        }
        if Instant::now() >= deadline {
            buffer.destroy();
            pool.destroy();
            frame.destroy();
            manager.destroy();
            return Err("timed out waiting for screencopy ready event".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    buffer.destroy();
    pool.destroy();
    frame.destroy();
    manager.destroy();
    let _ = queue.roundtrip(&mut state);

    if state.phase != FramePhase::Ready {
        return Err("compositor failed screencopy frame".into());
    }

    let mut raw = vec![0u8; byte_len];
    memfile
        .read_exact_at(&mut raw, 0)
        .map_err(|e| format!("read screencopy buffer: {e}"))?;
    Ok((spec, state.y_invert, raw))
}

fn decode_to_xrgb8888(raw: &[u8], spec: BufferSpec, y_invert: bool) -> Result<Vec<u8>, String> {
    let w = spec.width as usize;
    let h = spec.height as usize;
    let stride = spec.stride as usize;
    let needed = stride
        .checked_mul(h)
        .ok_or_else(|| "decode stride overflow".to_owned())?;
    if raw.len() < needed {
        return Err("raw buffer shorter than stride * height".into());
    }
    let mut out = vec![0u8; w * h * 4];
    for y in 0..h {
        let src_y = if y_invert { h - 1 - y } else { y };
        let src_row = &raw[src_y * stride..src_y * stride + w * 4];
        let dst_row = &mut out[y * w * 4..(y + 1) * w * 4];
        match spec.format {
            Format::Argb8888 | Format::Xrgb8888 => {
                dst_row.copy_from_slice(src_row);
                for px in dst_row.chunks_exact_mut(4) {
                    px[3] = 255;
                }
            }
            Format::Abgr8888 | Format::Xbgr8888 => {
                for (src, dst) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    dst[0] = src[2];
                    dst[1] = src[1];
                    dst[2] = src[0];
                    dst[3] = 255;
                }
            }
            other => return Err(format!("unsupported pixel format {other:?}")),
        }
    }
    Ok(out)
}

fn decode_to_rgba(raw: &[u8], spec: BufferSpec, y_invert: bool) -> Result<Vec<u8>, String> {
    let w = spec.width as usize;
    let h = spec.height as usize;
    let stride = spec.stride as usize;
    let needed = stride
        .checked_mul(h)
        .ok_or_else(|| "decode stride overflow".to_owned())?;
    if raw.len() < needed {
        return Err("raw buffer shorter than stride * height".into());
    }
    let mut out = vec![0u8; w * h * 4];
    for y in 0..h {
        let src_y = if y_invert { h - 1 - y } else { y };
        let src_row = &raw[src_y * stride..src_y * stride + w * 4];
        let dst_row = &mut out[y * w * 4..(y + 1) * w * 4];
        match spec.format {
            Format::Argb8888 => {
                for (src, dst) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    dst[0] = src[2];
                    dst[1] = src[1];
                    dst[2] = src[0];
                    dst[3] = src[3];
                }
            }
            Format::Xrgb8888 => {
                for (src, dst) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    dst[0] = src[2];
                    dst[1] = src[1];
                    dst[2] = src[0];
                    dst[3] = 255;
                }
            }
            Format::Abgr8888 => {
                dst_row.copy_from_slice(src_row);
            }
            Format::Xbgr8888 => {
                for (src, dst) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    dst[0] = src[0];
                    dst[1] = src[1];
                    dst[2] = src[2];
                    dst[3] = 255;
                }
            }
            other => return Err(format!("unsupported pixel format {other:?}")),
        }
    }
    Ok(out)
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("create {}: {e}", path.display()))
}

fn write_png(
    state_home: &Path,
    realm: &RealmId,
    width: u32,
    height: u32,
    rgba: &[u8],
) -> Result<PathBuf, String> {
    let dir = state_home.join("mini-hypr").join("captures");
    ensure_private_dir(&dir)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = CAPTURE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let final_path = dir.join(format!("{}-{now_ms}-{pid}-{seq}.png", realm.as_str()));
    let tmp_path = dir.join(format!(".{}-{now_ms}-{pid}-{seq}.png.tmp", realm.as_str()));

    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("create capture file: {e}"))?;
    let write_res = (|| -> Result<(), String> {
        let mut encoder = png::Encoder::new(BufWriter::new(file), width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("png header: {e}"))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| format!("png data: {e}"))?;
        writer.finish().map_err(|e| format!("png finish: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("commit capture file: {e}")
    })?;
    Ok(final_path)
}

/// Resolves the state directory (`$XDG_STATE_HOME`, or `$HOME/.local/state`).
pub fn resolve_state_home(home: &Path) -> PathBuf {
    match std::env::var_os("XDG_STATE_HOME") {
        Some(dir) if !dir.is_empty() && Path::new(&dir).is_absolute() => PathBuf::from(dir),
        _ => home.join(".local").join("state"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_xrgb8888_and_y_invert() {
        // 2x2 image, stride 12 (4 bytes padding per row)
        // Row 0: pixel(0,0) = BGRX(10,20,30,0), pixel(1,0) = BGRX(40,50,60,0)
        // Row 1: pixel(0,1) = BGRX(70,80,90,0), pixel(1,1) = BGRX(100,110,120,0)
        let raw = vec![
            10, 20, 30, 0, 40, 50, 60, 0, 0, 0, 0, 0, // row 0 + pad
            70, 80, 90, 0, 100, 110, 120, 0, 0, 0, 0, 0, // row 1 + pad
        ];
        let spec = BufferSpec {
            format: Format::Xrgb8888,
            width: 2,
            height: 2,
            stride: 12,
        };
        let normal = decode_to_rgba(&raw, spec, false).unwrap();
        assert_eq!(
            normal,
            vec![
                30, 20, 10, 255, 60, 50, 40, 255, // row 0
                90, 80, 70, 255, 120, 110, 100, 255, // row 1
            ]
        );
        let flipped = decode_to_rgba(&raw, spec, true).unwrap();
        assert_eq!(
            flipped,
            vec![
                90, 80, 70, 255, 120, 110, 100, 255, // former row 1
                30, 20, 10, 255, 60, 50, 40, 255, // former row 0
            ]
        );
    }

    #[test]
    fn write_png_produces_valid_ihdr_under_state_home() {
        let dir = std::env::temp_dir().join(format!("mh-cap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let realm = RealmId::new("dev").unwrap();
        let rgba = vec![0xffu8; 4 * 3 * 4];
        let path = write_png(&dir, &realm, 4, 3, &rgba).unwrap();
        assert!(path.starts_with(&dir));
        let bytes = fs::read(&path).unwrap();
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&bytes[12..16], b"IHDR");
        let w = u32::from_be_bytes(bytes[16..20].try_into().unwrap());
        let h = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
        assert_eq!((w, h), (4, 3));
        let _ = fs::remove_dir_all(&dir);
    }
}
