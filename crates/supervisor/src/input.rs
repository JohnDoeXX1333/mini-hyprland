//! Native Wayland virtual input on the raw nested compositor socket.
//!
//! Uses `zwlr_virtual_pointer_manager_v1` for pointer clicks and
//! `zwp_virtual_keyboard_manager_v1` for typing and key chords. Never opens
//! `/dev/uinput` or invokes `ydotool`, so synthetic input cannot bleed into
//! the host desktop session. Zero `unsafe` code.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{MemfdFlags, memfd_create};
use wayland_backend::client::{Backend, ObjectData, ObjectId};
use wayland_backend::protocol::{
    AllowNull, Argument, ArgumentType, Interface, Message, MessageDesc,
};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_output::{self, WlOutput};
use wayland_client::protocol::wl_pointer::ButtonState;
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle, delegate_noop};
use wayland_protocols_wlr::virtual_pointer::v1::client::zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1;
use wayland_protocols_wlr::virtual_pointer::v1::client::zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1;

use crate::nested_compositor::HEADLESS_OUTPUT;
use crate::protocol::{KeyChord, Modifier, MouseButton};

const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const STEP_DELAY: Duration = Duration::from_millis(12);
const KEYMAP_SETTLE_DELAY: Duration = Duration::from_millis(20);
const POST_INPUT_DELAY: Duration = Duration::from_millis(20);

/// Linux `input-event-codes.h` mouse button codes.
const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;
const BTN_MIDDLE: u32 = 0x112;

/// Wayland `wl_keyboard::keymap_format::xkb_v1`.
const WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1: u32 = 1;
/// Wayland `wl_keyboard::key_state::{released, pressed}`.
const WL_KEYBOARD_KEY_STATE_RELEASED: u32 = 0;
const WL_KEYBOARD_KEY_STATE_PRESSED: u32 = 1;

/// Linux `input-event-codes.h` modifier keycodes (evdev, before +8 XKB offset).
const EVDEV_LEFTCTRL: u32 = 29;
const EVDEV_LEFTSHIFT: u32 = 42;
const EVDEV_LEFTALT: u32 = 56;
const EVDEV_LEFTMETA: u32 = 125;
const XKB_EVDEV_OFFSET: u32 = 8;

/// XKB Shift real modifier bit.
const SHIFT_MOD_BIT: u32 = 1 << 0;

/// Authentic Linux evdev US-QWERTY two-level printable keys:
/// `(evdev_keycode, unshifted_keysym, shifted_keysym)`.
const US_TWO_LEVEL_KEYS: &[(u32, &str, &str)] = &[
    (41, "grave", "asciitilde"),
    (2, "1", "exclam"),
    (3, "2", "at"),
    (4, "3", "numbersign"),
    (5, "4", "dollar"),
    (6, "5", "percent"),
    (7, "6", "asciicircum"),
    (8, "7", "ampersand"),
    (9, "8", "asterisk"),
    (10, "9", "parenleft"),
    (11, "0", "parenright"),
    (12, "minus", "underscore"),
    (13, "equal", "plus"),
    (16, "q", "Q"),
    (17, "w", "W"),
    (18, "e", "E"),
    (19, "r", "R"),
    (20, "t", "T"),
    (21, "y", "Y"),
    (22, "u", "U"),
    (23, "i", "I"),
    (24, "o", "O"),
    (25, "p", "P"),
    (26, "bracketleft", "braceleft"),
    (27, "bracketright", "braceright"),
    (30, "a", "A"),
    (31, "s", "S"),
    (32, "d", "D"),
    (33, "f", "F"),
    (34, "g", "G"),
    (35, "h", "H"),
    (36, "j", "J"),
    (37, "k", "K"),
    (38, "l", "L"),
    (39, "semicolon", "colon"),
    (40, "apostrophe", "quotedbl"),
    (43, "backslash", "bar"),
    (44, "z", "Z"),
    (45, "x", "X"),
    (46, "c", "C"),
    (47, "v", "V"),
    (48, "b", "B"),
    (49, "n", "N"),
    (50, "m", "M"),
    (51, "comma", "less"),
    (52, "period", "greater"),
    (53, "slash", "question"),
];

/// Authentic Linux evdev single-level control, navigation, and function keys:
/// `(evdev_keycode, keysym)`.
const US_ONE_LEVEL_KEYS: &[(u32, &str)] = &[
    (1, "Escape"),
    (14, "BackSpace"),
    (15, "Tab"),
    (28, "Return"),
    (57, "space"),
    (59, "F1"),
    (60, "F2"),
    (61, "F3"),
    (62, "F4"),
    (63, "F5"),
    (64, "F6"),
    (65, "F7"),
    (66, "F8"),
    (67, "F9"),
    (68, "F10"),
    (87, "F11"),
    (88, "F12"),
    (102, "Home"),
    (103, "Up"),
    (104, "Page_Up"),
    (105, "Left"),
    (106, "Right"),
    (107, "End"),
    (108, "Down"),
    (109, "Page_Down"),
    (110, "Insert"),
    (111, "Delete"),
];

/// Safe printable-letter evdev keycodes (US-QWERTY `Q..P`, `A..L`, `Z..M`)
/// used exclusively for temporary dynamic batches of non-ASCII Unicode or
/// exotic keysyms. None of these codes is ever treated as BackSpace, an F-key,
/// an IME key, or a modifier by Chromium/Firefox Ozone.
const SAFE_DYNAMIC_EVDEV: &[u32] = &[
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 30, 31, 32, 33, 34, 35, 36, 37, 38, 44, 45, 46, 47, 48,
    49, 50,
];
const MAX_BATCH_KEYS: usize = SAFE_DYNAMIC_EVDEV.len();

/// XKB real modifier bitmask values (`Shift`, `Control`, `Mod1`, `Mod4`).
pub fn modifier_mask(modifiers: &[Modifier]) -> u32 {
    let mut mask = 0u32;
    for m in modifiers {
        mask |= match m {
            Modifier::Shift => 1 << 0,
            Modifier::Ctrl => 1 << 2,
            Modifier::Alt => 1 << 3,
            Modifier::Super => 1 << 6,
        };
    }
    mask
}

pub fn mouse_button_code(button: MouseButton) -> u32 {
    match button {
        MouseButton::Left => BTN_LEFT,
        MouseButton::Right => BTN_RIGHT,
        MouseButton::Middle => BTN_MIDDLE,
    }
}

// ---------------------------------------------------------------------------
// Unified persistent virtual pointer + virtual keyboard session

struct OutputEntry {
    proxy: WlOutput,
    name: Option<String>,
}

struct InputState {
    outputs: Vec<OutputEntry>,
}

impl Dispatch<WlRegistry, GlobalListContents> for InputState {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: <WlRegistry as Proxy>::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<WlOutput, usize> for InputState {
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

delegate_noop!(InputState: ignore WlSeat);
delegate_noop!(InputState: ZwlrVirtualPointerManagerV1);
delegate_noop!(InputState: ZwlrVirtualPointerV1);

// ---------------------------------------------------------------------------
// Virtual keyboard protocol descriptors (`zwp_virtual_keyboard_manager_v1`)

static ZWP_VIRTUAL_KEYBOARD_V1_REQUESTS: [MessageDesc; 4] = [
    // opcode 0: keymap(format: uint, fd: fd, size: uint)
    MessageDesc {
        name: "keymap",
        signature: &[ArgumentType::Uint, ArgumentType::Fd, ArgumentType::Uint],
        since: 1,
        is_destructor: false,
        child_interface: None,
        arg_interfaces: &[],
    },
    // opcode 1: key(time: uint, key: uint, state: uint)
    MessageDesc {
        name: "key",
        signature: &[ArgumentType::Uint, ArgumentType::Uint, ArgumentType::Uint],
        since: 1,
        is_destructor: false,
        child_interface: None,
        arg_interfaces: &[],
    },
    // opcode 2: modifiers(mods_depressed, mods_latched, mods_locked, group)
    MessageDesc {
        name: "modifiers",
        signature: &[
            ArgumentType::Uint,
            ArgumentType::Uint,
            ArgumentType::Uint,
            ArgumentType::Uint,
        ],
        since: 1,
        is_destructor: false,
        child_interface: None,
        arg_interfaces: &[],
    },
    // opcode 3: destroy()
    MessageDesc {
        name: "destroy",
        signature: &[],
        since: 1,
        is_destructor: true,
        child_interface: None,
        arg_interfaces: &[],
    },
];

static ZWP_VIRTUAL_KEYBOARD_V1_INTERFACE: Interface = Interface {
    name: "zwp_virtual_keyboard_v1",
    version: 1,
    requests: &ZWP_VIRTUAL_KEYBOARD_V1_REQUESTS,
    events: &[],
    c_ptr: None,
};

static WL_SEAT_ARG_INTERFACES: [&Interface; 1] =
    [&wayland_client::protocol::__interfaces::WL_SEAT_INTERFACE];

static ZWP_VIRTUAL_KEYBOARD_MANAGER_V1_REQUESTS: [MessageDesc; 1] = [
    // opcode 0: create_virtual_keyboard(seat: object<wl_seat>, id: new_id<zwp_virtual_keyboard_v1>)
    MessageDesc {
        name: "create_virtual_keyboard",
        signature: &[ArgumentType::Object(AllowNull::No), ArgumentType::NewId],
        since: 1,
        is_destructor: false,
        child_interface: Some(&ZWP_VIRTUAL_KEYBOARD_V1_INTERFACE),
        arg_interfaces: &WL_SEAT_ARG_INTERFACES,
    },
];

static ZWP_VIRTUAL_KEYBOARD_MANAGER_V1_INTERFACE: Interface = Interface {
    name: "zwp_virtual_keyboard_manager_v1",
    version: 1,
    requests: &ZWP_VIRTUAL_KEYBOARD_MANAGER_V1_REQUESTS,
    events: &[],
    c_ptr: None,
};

struct NoopObjectData;

impl ObjectData for NoopObjectData {
    fn event(
        self: Arc<Self>,
        _backend: &Backend,
        _msg: Message<ObjectId, OwnedFd>,
    ) -> Option<Arc<dyn ObjectData>> {
        None
    }

    fn destroyed(&self, _object_id: ObjectId) {}
}

/// Builds the lookup table `keysym -> (evdev_keycode, needs_shift)` for the
/// authentic Linux evdev US-QWERTY baseline keymap.
pub fn us_qwerty_lookup() -> BTreeMap<String, (u32, bool)> {
    let mut map = BTreeMap::new();
    for &(evdev, unshifted, shifted) in US_TWO_LEVEL_KEYS {
        map.insert(unshifted.to_owned(), (evdev, false));
        map.insert(shifted.to_owned(), (evdev, true));
    }
    for &(evdev, sym) in US_ONE_LEVEL_KEYS {
        map.insert(sym.to_owned(), (evdev, false));
    }
    map
}

/// Builds a self-contained XKB keymap using authentic Linux evdev US-QWERTY
/// keycodes so physical DOM `KeyboardEvent.code` and XKB keysyms agree across
/// all Wayland clients (including Chromium/Electron Ozone).
pub fn build_us_qwerty_keymap() -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("xkb_keymap {\n");
    out.push_str("xkb_keycodes \"(unnamed)\" {\n");
    out.push_str("    minimum = 8;\n");
    out.push_str("    maximum = 255;\n");
    out.push_str(&format!(
        "    <LFSH> = {};\n",
        EVDEV_LEFTSHIFT + XKB_EVDEV_OFFSET
    ));
    out.push_str(&format!(
        "    <LCTL> = {};\n",
        EVDEV_LEFTCTRL + XKB_EVDEV_OFFSET
    ));
    out.push_str(&format!(
        "    <LALT> = {};\n",
        EVDEV_LEFTALT + XKB_EVDEV_OFFSET
    ));
    out.push_str(&format!(
        "    <LWIN> = {};\n",
        EVDEV_LEFTMETA + XKB_EVDEV_OFFSET
    ));
    for &(evdev, _, _) in US_TWO_LEVEL_KEYS {
        out.push_str(&format!(
            "    <E{evdev:03}> = {};\n",
            evdev + XKB_EVDEV_OFFSET
        ));
    }
    for &(evdev, _) in US_ONE_LEVEL_KEYS {
        out.push_str(&format!(
            "    <E{evdev:03}> = {};\n",
            evdev + XKB_EVDEV_OFFSET
        ));
    }
    out.push_str("};\n");
    out.push_str("xkb_types \"(unnamed)\" {\n");
    out.push_str("    type \"ONE_LEVEL\" {\n");
    out.push_str("        modifiers = none;\n");
    out.push_str("        map[None] = Level1;\n");
    out.push_str("        level_name[Level1] = \"Any\";\n");
    out.push_str("    };\n");
    out.push_str("    type \"TWO_LEVEL\" {\n");
    out.push_str("        modifiers = Shift;\n");
    out.push_str("        map[None] = Level1;\n");
    out.push_str("        map[Shift] = Level2;\n");
    out.push_str("        level_name[Level1] = \"Base\";\n");
    out.push_str("        level_name[Level2] = \"Shift\";\n");
    out.push_str("    };\n");
    out.push_str("};\n");
    out.push_str("xkb_compatibility \"(unnamed)\" {\n");
    out.push_str("    interpret Any+AnyOf(all) {\n");
    out.push_str("        action = SetMods(modifiers=modMapMods,clearLocks);\n");
    out.push_str("    };\n");
    out.push_str("};\n");
    out.push_str("xkb_symbols \"(unnamed)\" {\n");
    out.push_str("    key <LFSH> { [ Shift_L ] };\n");
    out.push_str("    key <LCTL> { [ Control_L ] };\n");
    out.push_str("    key <LALT> { [ Alt_L ] };\n");
    out.push_str("    key <LWIN> { [ Super_L ] };\n");
    out.push_str("    modifier_map Shift { <LFSH> };\n");
    out.push_str("    modifier_map Control { <LCTL> };\n");
    out.push_str("    modifier_map Mod1 { <LALT> };\n");
    out.push_str("    modifier_map Mod4 { <LWIN> };\n");
    for &(evdev, unshifted, shifted) in US_TWO_LEVEL_KEYS {
        out.push_str(&format!(
            "    key <E{evdev:03}> {{ type=\"TWO_LEVEL\", [ {unshifted}, {shifted} ] }};\n"
        ));
    }
    for &(evdev, sym) in US_ONE_LEVEL_KEYS {
        out.push_str(&format!(
            "    key <E{evdev:03}> {{ type=\"ONE_LEVEL\", [ {sym} ] }};\n"
        ));
    }
    out.push_str("};\n");
    out.push_str("};\n");
    out
}

/// Persistent virtual pointer + keyboard bound to a realm's raw nested Wayland
/// socket. Keeping these devices alive for the realm's entire lifetime ensures
/// nested Hyprland stably advertises `wl_seat` `POINTER | KEYBOARD` capabilities
/// to Wayland clients (such as Chromium) instead of flapping seat capabilities
/// on every click or keystroke.
pub struct VirtualInputSession {
    conn: Connection,
    queue: EventQueue<InputState>,
    state: InputState,
    _seat: WlSeat,
    pointer_manager: ZwlrVirtualPointerManagerV1,
    pointer: ZwlrVirtualPointerV1,
    vk_id: ObjectId,
    us_keymap: BTreeMap<String, (u32, bool)>,
    using_us_keymap: bool,
    epoch: Instant,
}

impl std::fmt::Debug for VirtualInputSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualInputSession")
            .field("us_keymap_symbols", &self.us_keymap.len())
            .field("using_us_keymap", &self.using_us_keymap)
            .finish_non_exhaustive()
    }
}

impl VirtualInputSession {
    pub fn connect(raw_socket: &Path) -> Result<Self, String> {
        let stream =
            UnixStream::connect(raw_socket).map_err(|e| format!("connect nested wayland: {e}"))?;
        let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
        let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
        let conn =
            Connection::from_socket(stream).map_err(|e| format!("wayland connection: {e}"))?;
        let (globals, mut queue) = registry_queue_init::<InputState>(&conn)
            .map_err(|e| format!("wayland registry: {e}"))?;
        let qh = queue.handle();

        let seat: WlSeat = globals
            .bind(&qh, 1..=9, ())
            .map_err(|e| format!("bind wl_seat: {e}"))?;
        let pointer_manager: ZwlrVirtualPointerManagerV1 = globals
            .bind(&qh, 1..=2, ())
            .map_err(|e| format!("bind zwlr_virtual_pointer_manager_v1: {e}"))?;

        let mut state = InputState {
            outputs: Vec::new(),
        };
        let output_globals: Vec<(u32, u32)> = globals
            .contents()
            .clone_list()
            .into_iter()
            .filter(|g| g.interface == "wl_output")
            .map(|g| (g.name, g.version.min(4)))
            .collect();
        for (idx, (name, version)) in output_globals.into_iter().enumerate() {
            let proxy: WlOutput = globals.registry().bind(name, version, &qh, idx);
            state.outputs.push(OutputEntry { proxy, name: None });
        }
        queue
            .roundtrip(&mut state)
            .map_err(|e| format!("input init roundtrip: {e}"))?;

        let target_output = state
            .outputs
            .iter()
            .find(|o| o.name.as_deref() == Some(HEADLESS_OUTPUT))
            .or_else(|| state.outputs.first())
            .map(|o| &o.proxy);

        let pointer = if pointer_manager.version() >= 2 {
            pointer_manager.create_virtual_pointer_with_output(Some(&seat), target_output, &qh, ())
        } else {
            pointer_manager.create_virtual_pointer(Some(&seat), &qh, ())
        };

        let mgr_global = globals
            .contents()
            .clone_list()
            .into_iter()
            .find(|g| g.interface == "zwp_virtual_keyboard_manager_v1")
            .ok_or_else(|| {
                "nested compositor did not advertise zwp_virtual_keyboard_manager_v1".to_owned()
            })?;

        let iface_name =
            CString::new("zwp_virtual_keyboard_manager_v1").map_err(|e| format!("cstring: {e}"))?;
        let mgr_id = conn
            .backend()
            .send_request(
                Message {
                    sender_id: globals.registry().id(),
                    opcode: 0, // wl_registry.bind
                    args: [
                        Argument::Uint(mgr_global.name),
                        Argument::Str(Some(Box::new(iface_name))),
                        Argument::Uint(1),
                        Argument::NewId(ObjectId::null()),
                    ]
                    .into_iter()
                    .collect(),
                },
                Some(Arc::new(NoopObjectData)),
                Some((&ZWP_VIRTUAL_KEYBOARD_MANAGER_V1_INTERFACE, 1)),
            )
            .map_err(|e| format!("bind zwp_virtual_keyboard_manager_v1: {e}"))?;

        let vk_id = conn
            .backend()
            .send_request(
                Message {
                    sender_id: mgr_id,
                    opcode: 0, // create_virtual_keyboard
                    args: [
                        Argument::Object(seat.id()),
                        Argument::NewId(ObjectId::null()),
                    ]
                    .into_iter()
                    .collect(),
                },
                Some(Arc::new(NoopObjectData)),
                Some((&ZWP_VIRTUAL_KEYBOARD_V1_INTERFACE, 1)),
            )
            .map_err(|e| format!("create_virtual_keyboard: {e}"))?;

        queue
            .roundtrip(&mut state)
            .map_err(|e| format!("virtual input init roundtrip: {e}"))?;

        let mut session = Self {
            conn,
            queue,
            state,
            _seat: seat,
            pointer_manager,
            pointer,
            vk_id,
            us_keymap: us_qwerty_lookup(),
            using_us_keymap: false,
            epoch: Instant::now(),
        };
        session.ensure_us_keymap()?;
        Ok(session)
    }

    fn timestamp_ms(&self) -> u32 {
        (self.epoch.elapsed().as_millis() as u32).max(1)
    }

    fn upload_raw_keymap(&mut self, keymap_text: &str) -> Result<(), String> {
        let mut bytes = keymap_text.as_bytes().to_vec();
        bytes.push(0);
        let size = u32::try_from(bytes.len()).map_err(|_| "keymap exceeds u32 size")?;
        let fd = memfd_create(c"mini-hypr-keymap", MemfdFlags::CLOEXEC)
            .map_err(|e| format!("memfd_create keymap: {e}"))?;
        let mut file = File::from(fd);
        file.write_all(&bytes)
            .map_err(|e| format!("write keymap memfd: {e}"))?;

        self.conn
            .backend()
            .send_request(
                Message {
                    sender_id: self.vk_id.clone(),
                    opcode: 0, // keymap
                    args: [
                        Argument::Uint(WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1),
                        Argument::Fd(file.as_raw_fd()),
                        Argument::Uint(size),
                    ]
                    .into_iter()
                    .collect(),
                },
                None,
                None,
            )
            .map_err(|e| format!("send keymap: {e}"))?;
        self.queue
            .roundtrip(&mut self.state)
            .map_err(|e| format!("keymap roundtrip: {e}"))?;
        Ok(())
    }

    fn ensure_us_keymap(&mut self) -> Result<(), String> {
        if self.using_us_keymap {
            return Ok(());
        }
        let keymap = build_us_qwerty_keymap();
        self.upload_raw_keymap(&keymap)?;
        self.set_modifiers(0)?;
        self.queue
            .roundtrip(&mut self.state)
            .map_err(|e| format!("us keymap roundtrip: {e}"))?;
        self.using_us_keymap = true;
        Ok(())
    }

    fn set_modifiers(&mut self, depressed: u32) -> Result<(), String> {
        self.conn
            .backend()
            .send_request(
                Message {
                    sender_id: self.vk_id.clone(),
                    opcode: 2, // modifiers
                    args: [
                        Argument::Uint(depressed),
                        Argument::Uint(0),
                        Argument::Uint(0),
                        Argument::Uint(0),
                    ]
                    .into_iter()
                    .collect(),
                },
                None,
                None,
            )
            .map_err(|e| format!("send modifiers: {e}"))?;
        Ok(())
    }

    fn send_key(&mut self, evdev_keycode: u32, pressed: bool) -> Result<(), String> {
        let state = if pressed {
            WL_KEYBOARD_KEY_STATE_PRESSED
        } else {
            WL_KEYBOARD_KEY_STATE_RELEASED
        };
        let t = self.timestamp_ms();
        self.conn
            .backend()
            .send_request(
                Message {
                    sender_id: self.vk_id.clone(),
                    opcode: 1, // key
                    args: [
                        Argument::Uint(t),
                        Argument::Uint(evdev_keycode),
                        Argument::Uint(state),
                    ]
                    .into_iter()
                    .collect(),
                },
                None,
                None,
            )
            .map_err(|e| format!("send key: {e}"))?;
        Ok(())
    }

    fn tap_key(&mut self, evdev_keycode: u32) -> Result<(), String> {
        self.send_key(evdev_keycode, true)?;
        self.queue
            .roundtrip(&mut self.state)
            .map_err(|e| format!("key press roundtrip: {e}"))?;
        thread::sleep(STEP_DELAY);
        self.send_key(evdev_keycode, false)?;
        self.queue
            .roundtrip(&mut self.state)
            .map_err(|e| format!("key release roundtrip: {e}"))?;
        thread::sleep(STEP_DELAY);
        Ok(())
    }

    /// Moves the persistent virtual pointer to `(x, y)` within `(extent_w, extent_h)`
    /// and clicks `button`.
    pub fn click(
        &mut self,
        x: u32,
        y: u32,
        extent_w: u32,
        extent_h: u32,
        button: MouseButton,
    ) -> Result<(), String> {
        let w = extent_w.max(1);
        let h = extent_h.max(1);
        let cx = x.min(w.saturating_sub(1));
        let cy = y.min(h.saturating_sub(1));
        let code = mouse_button_code(button);

        self.pointer
            .motion_absolute(self.timestamp_ms(), cx, cy, w, h);
        self.pointer.frame();
        self.queue
            .roundtrip(&mut self.state)
            .map_err(|e| format!("pointer move roundtrip: {e}"))?;
        thread::sleep(STEP_DELAY);

        self.pointer
            .button(self.timestamp_ms(), code, ButtonState::Pressed);
        self.pointer.frame();
        self.queue
            .roundtrip(&mut self.state)
            .map_err(|e| format!("pointer press roundtrip: {e}"))?;
        thread::sleep(STEP_DELAY);

        self.pointer
            .button(self.timestamp_ms(), code, ButtonState::Released);
        self.pointer.frame();
        self.queue
            .roundtrip(&mut self.state)
            .map_err(|e| format!("pointer release roundtrip: {e}"))?;
        thread::sleep(POST_INPUT_DELAY);
        Ok(())
    }

    /// Types UTF-8 `text` via the persistent virtual keyboard. Standard ASCII
    /// and navigation keys use authentic US-QWERTY Linux evdev keycodes with
    /// zero keymap swaps; non-ASCII Unicode characters fall back to temporary
    /// batches mapped onto safe printable-letter evdev keycodes.
    pub fn type_text(&mut self, text: &str) -> Result<(), String> {
        let symbols: Vec<String> = text
            .chars()
            .map(char_to_xkb_symbol)
            .collect::<Result<_, _>>()?;
        if symbols.is_empty() {
            return Ok(());
        }

        if let Some(steps) = symbols
            .iter()
            .map(|sym| self.us_keymap.get(sym).copied())
            .collect::<Option<Vec<(u32, bool)>>>()
        {
            if !self.using_us_keymap {
                self.ensure_us_keymap()?;
                thread::sleep(KEYMAP_SETTLE_DELAY);
            }
            let mut cur_mods = 0u32;
            self.set_modifiers(0)?;
            self.queue
                .roundtrip(&mut self.state)
                .map_err(|e| format!("modifier clear roundtrip: {e}"))?;
            for (evdev, needs_shift) in steps {
                let want_mods = if needs_shift { SHIFT_MOD_BIT } else { 0 };
                if want_mods != cur_mods {
                    self.set_modifiers(want_mods)?;
                    self.queue
                        .roundtrip(&mut self.state)
                        .map_err(|e| format!("shift modifier roundtrip: {e}"))?;
                    cur_mods = want_mods;
                }
                self.tap_key(evdev)?;
            }
            if cur_mods != 0 {
                self.set_modifiers(0)?;
                self.queue
                    .roundtrip(&mut self.state)
                    .map_err(|e| format!("modifier reset roundtrip: {e}"))?;
            }
            thread::sleep(POST_INPUT_DELAY);
            return Ok(());
        }

        let batches = plan_symbol_batches(&symbols);
        for (table, seq) in batches {
            let keymap = build_xkb_keymap(&table);
            self.upload_raw_keymap(&keymap)?;
            self.using_us_keymap = false;
            self.set_modifiers(0)?;
            self.queue
                .roundtrip(&mut self.state)
                .map_err(|e| format!("modifier clear roundtrip: {e}"))?;
            thread::sleep(KEYMAP_SETTLE_DELAY);
            for evdev in seq {
                self.tap_key(evdev)?;
            }
        }
        let _ = self.ensure_us_keymap();
        thread::sleep(POST_INPUT_DELAY);
        Ok(())
    }

    /// Presses a single validated key chord via the persistent virtual keyboard.
    pub fn press_key(&mut self, chord: &KeyChord) -> Result<(), String> {
        chord.validate().map_err(|e| e.to_string())?;
        let (evdev, implicit_shift, restored_custom) =
            if let Some(&(code, needs_shift)) = self.us_keymap.get(&chord.key) {
                if !self.using_us_keymap {
                    self.ensure_us_keymap()?;
                    thread::sleep(KEYMAP_SETTLE_DELAY);
                }
                (code, needs_shift, false)
            } else {
                let symbols = vec![chord.key.clone()];
                let keymap = build_xkb_keymap(&symbols);
                self.upload_raw_keymap(&keymap)?;
                self.using_us_keymap = false;
                self.set_modifiers(0)?;
                self.queue
                    .roundtrip(&mut self.state)
                    .map_err(|e| format!("keymap settle roundtrip: {e}"))?;
                thread::sleep(KEYMAP_SETTLE_DELAY);
                (SAFE_DYNAMIC_EVDEV[0], false, true)
            };
        let mut mask = modifier_mask(&chord.modifiers);
        if implicit_shift {
            mask |= SHIFT_MOD_BIT;
        }
        if mask != 0 {
            self.set_modifiers(mask)?;
            self.queue
                .roundtrip(&mut self.state)
                .map_err(|e| format!("modifier set roundtrip: {e}"))?;
        }
        self.tap_key(evdev)?;
        if mask != 0 {
            self.set_modifiers(0)?;
            self.queue
                .roundtrip(&mut self.state)
                .map_err(|e| format!("modifier clear roundtrip: {e}"))?;
        }
        if restored_custom {
            let _ = self.ensure_us_keymap();
        }
        thread::sleep(POST_INPUT_DELAY);
        Ok(())
    }
}

impl Drop for VirtualInputSession {
    fn drop(&mut self) {
        let _ = self.conn.backend().send_request(
            Message {
                sender_id: self.vk_id.clone(),
                opcode: 3, // destroy
                args: Default::default(),
            },
            None,
            None,
        );
        self.pointer.destroy();
        self.pointer_manager.destroy();
        let _ = self.queue.roundtrip(&mut self.state);
    }
}

/// One-shot click helper (prefer [`VirtualInputSession`] for persistent seat
/// capabilities).
pub fn click(
    raw_socket: &Path,
    x: u32,
    y: u32,
    extent_w: u32,
    extent_h: u32,
    button: MouseButton,
) -> Result<(), String> {
    let mut session = VirtualInputSession::connect(raw_socket)?;
    session.click(x, y, extent_w, extent_h, button)
}

/// Converts a single Unicode character to an XKB keysym literal suitable for
/// `xkb_symbols`.
pub fn char_to_xkb_symbol(ch: char) -> Result<String, String> {
    match ch {
        '\n' | '\r' => return Ok("Return".to_owned()),
        '\t' => return Ok("Tab".to_owned()),
        '\x08' => return Ok("BackSpace".to_owned()),
        '\x1b' => return Ok("Escape".to_owned()),
        _ => {}
    }
    let sym = xkeysym::Keysym::from_char(ch);
    if sym.raw() == 0 {
        return Err(format!("character U+{:04X} has no XKB keysym", ch as u32));
    }
    if let Some(name) = sym.name() {
        let stripped = name
            .strip_prefix("XK_")
            .or_else(|| name.strip_prefix("XF86_").map(|_| name))
            .unwrap_or(name);
        if !stripped.is_empty()
            && stripped
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !stripped.starts_with("XF86_")
        {
            return Ok(stripped.to_owned());
        }
    }
    Ok(format!("U{:04X}", ch as u32))
}

/// Generates a self-contained dynamic XKB keymap assigning each symbol in
/// `symbols` (at most `SAFE_DYNAMIC_EVDEV.len()`) to a safe printable-letter
/// evdev keycode, plus authentic Linux evdev Shift/Control/Mod1/Mod4 modifiers.
pub fn build_xkb_keymap(symbols: &[String]) -> String {
    let mut out = String::with_capacity(512 + symbols.len() * 48);
    out.push_str("xkb_keymap {\n");
    out.push_str("xkb_keycodes \"(unnamed)\" {\n");
    out.push_str("    minimum = 8;\n");
    out.push_str("    maximum = 255;\n");
    out.push_str(&format!(
        "    <LFSH> = {};\n",
        EVDEV_LEFTSHIFT + XKB_EVDEV_OFFSET
    ));
    out.push_str(&format!(
        "    <LCTL> = {};\n",
        EVDEV_LEFTCTRL + XKB_EVDEV_OFFSET
    ));
    out.push_str(&format!(
        "    <LALT> = {};\n",
        EVDEV_LEFTALT + XKB_EVDEV_OFFSET
    ));
    out.push_str(&format!(
        "    <LWIN> = {};\n",
        EVDEV_LEFTMETA + XKB_EVDEV_OFFSET
    ));
    for (idx, &evdev) in SAFE_DYNAMIC_EVDEV.iter().take(symbols.len()).enumerate() {
        let code = evdev + XKB_EVDEV_OFFSET;
        out.push_str(&format!("    <K{idx:03}> = {code};\n"));
    }
    out.push_str("};\n");
    out.push_str("xkb_types \"(unnamed)\" {\n");
    out.push_str("    type \"ONE_LEVEL\" {\n");
    out.push_str("        modifiers = none;\n");
    out.push_str("        map[None] = Level1;\n");
    out.push_str("        level_name[Level1] = \"Any\";\n");
    out.push_str("    };\n");
    out.push_str("};\n");
    out.push_str("xkb_compatibility \"(unnamed)\" {\n");
    out.push_str("    interpret Any+AnyOf(all) {\n");
    out.push_str("        action = SetMods(modifiers=modMapMods,clearLocks);\n");
    out.push_str("    };\n");
    out.push_str("};\n");
    out.push_str("xkb_symbols \"(unnamed)\" {\n");
    out.push_str("    key <LFSH> { [ Shift_L ] };\n");
    out.push_str("    key <LCTL> { [ Control_L ] };\n");
    out.push_str("    key <LALT> { [ Alt_L ] };\n");
    out.push_str("    key <LWIN> { [ Super_L ] };\n");
    out.push_str("    modifier_map Shift { <LFSH> };\n");
    out.push_str("    modifier_map Control { <LCTL> };\n");
    out.push_str("    modifier_map Mod1 { <LALT> };\n");
    out.push_str("    modifier_map Mod4 { <LWIN> };\n");
    for (idx, sym) in symbols.iter().take(SAFE_DYNAMIC_EVDEV.len()).enumerate() {
        out.push_str(&format!(
            "    key <K{idx:03}> {{ type=\"ONE_LEVEL\", [ {sym} ] }};\n"
        ));
    }
    out.push_str("};\n");
    out.push_str("};\n");
    out
}

/// Splits a sequence of symbol names into keymap batches of at most
/// `MAX_BATCH_KEYS` unique symbols per batch, assigning each unique symbol
/// a safe printable-letter evdev keycode from `SAFE_DYNAMIC_EVDEV`.
pub fn plan_symbol_batches(symbols: &[String]) -> Vec<(Vec<String>, Vec<u32>)> {
    let mut batches = Vec::new();
    let mut table: Vec<String> = Vec::new();
    let mut index: BTreeMap<String, u32> = BTreeMap::new();
    let mut seq: Vec<u32> = Vec::new();

    for sym in symbols {
        if let Some(&evdev) = index.get(sym) {
            seq.push(evdev);
            continue;
        }
        if table.len() >= MAX_BATCH_KEYS {
            batches.push((std::mem::take(&mut table), std::mem::take(&mut seq)));
            index.clear();
        }
        let evdev = SAFE_DYNAMIC_EVDEV[table.len()];
        table.push(sym.clone());
        index.insert(sym.clone(), evdev);
        seq.push(evdev);
    }
    if !seq.is_empty() {
        batches.push((table, seq));
    }
    batches
}

/// One-shot UTF-8 typing helper (prefer [`VirtualInputSession`] for persistent
/// seat capabilities).
pub fn type_text(raw_socket: &Path, text: &str) -> Result<(), String> {
    let mut session = VirtualInputSession::connect(raw_socket)?;
    session.type_text(text)
}

/// One-shot key chord helper (prefer [`VirtualInputSession`] for persistent
/// seat capabilities).
pub fn press_key(raw_socket: &Path, chord: &KeyChord) -> Result<(), String> {
    let mut session = VirtualInputSession::connect(raw_socket)?;
    session.press_key(chord)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send<T: Send>() {}

    #[test]
    fn virtual_input_session_is_send() {
        assert_send::<VirtualInputSession>();
    }

    #[test]
    fn us_qwerty_covers_all_printable_ascii_with_authentic_evdev_codes() {
        let lookup = us_qwerty_lookup();
        for code in 0x20u8..=0x7eu8 {
            let ch = code as char;
            let sym = char_to_xkb_symbol(ch).unwrap();
            assert!(
                lookup.contains_key(&sym),
                "missing printable ASCII {ch:?} ({sym})"
            );
        }
        // Verify exact authentic Linux evdev keycodes for the characters that
        // previously collided with BackSpace/F-keys/IME when numbered linearly.
        assert_eq!(lookup.get("o"), Some(&(24, false)));
        assert_eq!(lookup.get("z"), Some(&(44, false)));
        assert_eq!(lookup.get("parenleft"), Some(&(10, true)));
        assert_eq!(lookup.get("parenright"), Some(&(11, true)));
        assert_eq!(lookup.get("underscore"), Some(&(12, true)));
        assert_eq!(lookup.get("bracketleft"), Some(&(26, false)));
        assert_eq!(lookup.get("BackSpace"), Some(&(14, false)));
        assert_eq!(lookup.get("Return"), Some(&(28, false)));

        let keymap = build_us_qwerty_keymap();
        assert!(keymap.contains("type \"TWO_LEVEL\""));
        assert!(keymap.contains("key <E024> { type=\"TWO_LEVEL\", [ o, O ] };"));
        assert!(keymap.contains("key <E044> { type=\"TWO_LEVEL\", [ z, Z ] };"));
        assert!(keymap.contains("modifier_map Control { <LCTL> };"));
    }

    #[test]
    fn char_mapping_produces_valid_xkb_symbols() {
        assert_eq!(char_to_xkb_symbol('a').unwrap(), "a");
        assert_eq!(char_to_xkb_symbol('A').unwrap(), "A");
        assert_eq!(char_to_xkb_symbol('0').unwrap(), "0");
        assert_eq!(char_to_xkb_symbol(' ').unwrap(), "space");
        assert_eq!(char_to_xkb_symbol('>').unwrap(), "greater");
        assert_eq!(char_to_xkb_symbol('.').unwrap(), "period");
        assert_eq!(char_to_xkb_symbol('/').unwrap(), "slash");
        assert_eq!(char_to_xkb_symbol('-').unwrap(), "minus");
        assert_eq!(char_to_xkb_symbol('_').unwrap(), "underscore");
        assert_eq!(char_to_xkb_symbol('"').unwrap(), "quotedbl");
        assert_eq!(char_to_xkb_symbol('\n').unwrap(), "Return");
        assert_eq!(char_to_xkb_symbol('\t').unwrap(), "Tab");
        assert!(char_to_xkb_symbol('🚀').unwrap().starts_with('U'));
    }

    #[test]
    fn modifier_bitmask_matches_xkb_real_modifiers() {
        assert_eq!(modifier_mask(&[]), 0);
        assert_eq!(modifier_mask(&[Modifier::Shift]), 1);
        assert_eq!(modifier_mask(&[Modifier::Ctrl]), 4);
        assert_eq!(modifier_mask(&[Modifier::Alt]), 8);
        assert_eq!(modifier_mask(&[Modifier::Super]), 64);
        assert_eq!(modifier_mask(&[Modifier::Ctrl, Modifier::Shift]), 1 | 4);
    }

    #[test]
    fn keymap_and_batching_respect_xkb_keycode_limits() {
        let syms: Vec<String> = (0..60).map(|i| format!("U{:04X}", 0x0100 + i)).collect();
        let batches = plan_symbol_batches(&syms);
        assert_eq!(batches.len(), 3);
        assert_eq!(batches[0].0.len(), MAX_BATCH_KEYS);
        assert_eq!(batches[1].0.len(), MAX_BATCH_KEYS);
        assert_eq!(batches[2].0.len(), 8);
        for (_, seq) in &batches {
            for &evdev in seq {
                assert!(
                    SAFE_DYNAMIC_EVDEV.contains(&evdev),
                    "evdev {evdev} not in safe printable letter set"
                );
            }
        }
        let keymap = build_xkb_keymap(&["Return".into(), "a".into()]);
        assert!(keymap.contains("key <K000> { type=\"ONE_LEVEL\", [ Return ] };"));
        assert!(keymap.contains("key <K001> { type=\"ONE_LEVEL\", [ a ] };"));
        assert!(keymap.contains("modifier_map Control { <LCTL> };"));
    }

    #[test]
    fn button_codes_match_linux_input() {
        assert_eq!(mouse_button_code(MouseButton::Left), 0x110);
        assert_eq!(mouse_button_code(MouseButton::Right), 0x111);
        assert_eq!(mouse_button_code(MouseButton::Middle), 0x112);
    }
}
