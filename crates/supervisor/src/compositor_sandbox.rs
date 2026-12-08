//! Bubblewrap wrapper for the nested Hyprland compositor.
//!
//! This is the only module allowed to start Hyprland. The program it runs is
//! always `bwrap`, never Hyprland itself. Hyprland 0.55.2 always creates a
//! headless backend, adds DRM when it can open a card node and falls back to
//! Wayland. A nested compositor that can see `/dev/dri/card*`, `/dev/input`,
//! seatd or logind can therefore compete with the host compositor for
//! devices. The wrapper hides all of that. The compositor sandbox is separate
//! from the later agent sandbox. The read-only `/sys` that GPU modes add is
//! for this trusted compositor wrapper only; the agent application sandbox
//! must not inherit it.
//!
//! Layout inside the wrapper:
//!
//! | Sandbox path | Source |
//! |---|---|
//! | `/usr` (ro) plus `/bin`, `/sbin`, `/lib`, `/lib64` symlinks | host `/usr` |
//! | a few `/etc` files (ro, optional) | host |
//! | `/run/user/realm` (rw) | owned private runtime |
//! | `/home/realm` (rw) | owned private home |
//! | `/etc/mini-hypr/realm.lua` (ro) | owned config file |
//! | `/run/host-wayland/wayland-0` (ro) | the exact host Wayland socket |
//! | selected `/dev/dri/renderD*` (explicit opt-in) | verified host render node |
//! | `/sys` (ro, only with a verified render node) | host sysfs, metadata only |
//! | `/dev/nvidiactl`, `/dev/nvidia0`, `/dev/nvidia-modeset` (second explicit opt-in, with the node) | verified host NVIDIA nodes |
//!
//! `/proc`, `/dev`, `/tmp`, `/run` and `/home` are private. The PID, IPC, UTS,
//! cgroup, network and user namespaces are new.
//!
//! Every wrapper run, short or long, is a [`SandboxedCompositor`] child with
//! file-backed output. Callers poll it against a deadline and stop it only
//! through the identity-gated [`SandboxedCompositor::terminate`].

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process_group};
use serde_json::{Value, json};

/// `XDG_RUNTIME_DIR` inside the wrapper.
pub const SANDBOX_RUNTIME: &str = "/run/user/realm";
/// `HOME` inside the wrapper.
pub const SANDBOX_HOME: &str = "/home/realm";
/// Config path inside the wrapper.
pub const SANDBOX_CONFIG: &str = "/etc/mini-hypr/realm.lua";
/// Where the exact host Wayland socket is bound. `WAYLAND_DISPLAY` points
/// here as an absolute path.
pub const SANDBOX_HOST_WAYLAND: &str = "/run/host-wayland/wayland-0";
/// Empty directory used as `PATH`, so Hyprland finds no helper programs.
pub const SANDBOX_EMPTY_PATH: &str = "/run/no-bin";

/// Optional read-only files from host `/etc` that shared libraries read.
const ETC_FILES: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/fonts",
    "/etc/localtime",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
];

/// The complete environment of the compositor. Nothing else is inherited.
pub fn sandbox_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("XDG_RUNTIME_DIR", SANDBOX_RUNTIME),
        ("HOME", SANDBOX_HOME),
        ("XDG_CONFIG_HOME", "/home/realm/.config"),
        ("XDG_DATA_HOME", "/home/realm/.local/share"),
        ("XDG_STATE_HOME", "/home/realm/.local/state"),
        ("XDG_CACHE_HOME", "/home/realm/.cache"),
        ("PATH", SANDBOX_EMPTY_PATH),
        ("WAYLAND_DISPLAY", SANDBOX_HOST_WAYLAND),
        // Checked in Hyprland 0.55.2 `Compositor.cpp`; defense in depth next
        // to the session-less check and the missing systemd/D-Bus sockets.
        ("HYPRLAND_NO_SD_VARS", "1"),
        ("HYPRLAND_NO_SD_NOTIFY", "1"),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    NotAbsolute(&'static str),
    NotNormal(&'static str),
    OutsideUsr(&'static str),
    BadRenderNode(String),
    BadWaylandSocket,
    Overlap(&'static str),
    BadNvidiaNode(String),
    NvidiaWithoutRenderNode,
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute(what) => write!(f, "{what} must be an absolute path"),
            Self::NotNormal(what) => write!(f, "{what} must not contain '.', '..' or empty parts"),
            Self::OutsideUsr(what) => write!(f, "{what} binary must live under /usr"),
            Self::BadRenderNode(why) => write!(f, "render node rejected: {why}"),
            Self::BadNvidiaNode(why) => write!(f, "NVIDIA bundle rejected: {why}"),
            Self::NvidiaWithoutRenderNode => {
                write!(
                    f,
                    "NVIDIA bundle requires the render node it was verified with"
                )
            }
            Self::BadWaylandSocket => write!(f, "host Wayland socket path has no file name"),
            Self::Overlap(what) => write!(f, "{what} overlaps another bind"),
        }
    }
}

impl std::error::Error for SandboxError {}

fn check_path(path: &Path, what: &'static str) -> Result<(), SandboxError> {
    if !path.is_absolute() {
        return Err(SandboxError::NotAbsolute(what));
    }
    let normal = path
        .components()
        .skip(1)
        .all(|c| matches!(c, Component::Normal(_)));
    let raw = path.as_os_str().as_encoded_bytes();
    if !normal || raw.ends_with(b"/") || raw.windows(2).any(|w| w == b"//") {
        return Err(SandboxError::NotNormal(what));
    }
    Ok(())
}

/// A render node the caller selected explicitly. Only
/// `/dev/dri/renderD<digits>` is accepted; card and input nodes never are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderNode(PathBuf);

/// Linux DRM character device major number.
pub const DRM_MAJOR: u32 = 226;
/// Minor numbers of DRM render nodes (`renderD128` to `renderD191`).
pub const DRM_RENDER_MINORS: std::ops::RangeInclusive<u32> = 128..=191;
/// Bus types whose device directory layout is accepted.
const RENDER_SUBSYSTEMS: &[&str] = &["pci", "platform"];

/// Splits a Linux `dev_t` the way glibc's `major()` and `minor()` do.
pub fn dev_major_minor(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major as u32, minor as u32)
}

/// Facts read from the host about a render node, before validation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DeviceFacts {
    /// `canonicalize(node)`, which must be the node path itself.
    canonical_node: PathBuf,
    is_symlink: bool,
    is_char_device: bool,
    rdev: u64,
    /// `canonicalize(/sys/dev/char/MAJOR:MINOR)`.
    sysfs_dir: PathBuf,
    /// Contents of `<sysfs_dir>/uevent`.
    uevent: String,
    /// `canonicalize(<sysfs_dir>/device)`.
    device_link: PathBuf,
    /// `canonicalize(<device dir>/subsystem)`.
    subsystem: PathBuf,
}

/// A render node whose device and sysfs identity were checked. Only this
/// type can be handed to the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRenderNode {
    node: RenderNode,
    major: u32,
    minor: u32,
    sysfs_dir: PathBuf,
    device_dir: PathBuf,
    subsystem: String,
}

fn reject(why: &str) -> SandboxError {
    SandboxError::BadRenderNode(why.into())
}

impl RenderNode {
    /// Checks the name only. `verify_device` checks the live node.
    pub fn parse(path: &Path) -> Result<Self, SandboxError> {
        let raw = path.to_str().ok_or_else(|| reject("not UTF-8"))?;
        let digits = raw
            .strip_prefix("/dev/dri/renderD")
            .ok_or_else(|| reject("not /dev/dri/renderD*"))?;
        if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(reject("suffix is not a number"));
        }
        Ok(Self(path.to_owned()))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    fn name(&self) -> &str {
        self.0
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
    }

    /// Reads the live node and its sysfs entry (read-only) and validates
    /// them: a non-symlink character device with the DRM major and a render
    /// minor matching its name, whose canonical sysfs directory is
    /// `/sys/devices/.../drm/renderD<minor>` with a matching `uevent`.
    pub fn verify_device(&self) -> Result<VerifiedRenderNode, SandboxError> {
        let io = |what: &str, err: io::Error| reject(&format!("{what}: {err}"));
        let meta = fs::symlink_metadata(&self.0).map_err(|e| io("stat node", e))?;
        let canonical_node = fs::canonicalize(&self.0).map_err(|e| io("resolve node", e))?;
        let (major, minor) = dev_major_minor(meta.rdev());
        let sysfs_dir = fs::canonicalize(format!("/sys/dev/char/{major}:{minor}"))
            .map_err(|e| io("resolve sysfs", e))?;
        let uevent =
            fs::read_to_string(sysfs_dir.join("uevent")).map_err(|e| io("read uevent", e))?;
        let device_link = fs::canonicalize(sysfs_dir.join("device"))
            .map_err(|e| io("resolve sysfs device", e))?;
        let subsystem = fs::canonicalize(device_link.join("subsystem"))
            .map_err(|e| io("resolve subsystem", e))?;
        self.validate(DeviceFacts {
            canonical_node,
            is_symlink: meta.file_type().is_symlink(),
            is_char_device: meta.file_type().is_char_device(),
            rdev: meta.rdev(),
            sysfs_dir,
            uevent,
            device_link,
            subsystem,
        })
    }

    fn validate(&self, facts: DeviceFacts) -> Result<VerifiedRenderNode, SandboxError> {
        if facts.is_symlink || facts.canonical_node != self.0 {
            return Err(reject("node path is or passes through a symlink"));
        }
        if !facts.is_char_device {
            return Err(reject("not a character device"));
        }
        let (major, minor) = dev_major_minor(facts.rdev);
        if major != DRM_MAJOR {
            return Err(reject("not a DRM device"));
        }
        if !DRM_RENDER_MINORS.contains(&minor) {
            return Err(reject("minor is not in the render node range"));
        }
        if self.name() != format!("renderD{minor}") {
            return Err(reject("name does not match the device minor"));
        }

        let sysfs = &facts.sysfs_dir;
        check_path(sysfs, "render node sysfs").map_err(|_| reject("sysfs path is not normal"))?;
        let drm_dir = sysfs
            .parent()
            .ok_or_else(|| reject("sysfs path too short"))?;
        let device_dir = drm_dir
            .parent()
            .ok_or_else(|| reject("sysfs path too short"))?;
        if !device_dir.starts_with("/sys/devices")
            || device_dir.components().count() < 4
            || sysfs.file_name() != Some(OsStr::new(self.name()))
            || drm_dir.file_name() != Some(OsStr::new("drm"))
        {
            return Err(reject("sysfs identity is not /sys/devices/.../drm/<node>"));
        }
        if facts.device_link != device_dir {
            return Err(reject(
                "sysfs device link does not point at the parent device",
            ));
        }
        let lines: BTreeSet<&str> = facts.uevent.lines().map(str::trim).collect();
        let expected = [
            format!("MAJOR={DRM_MAJOR}"),
            format!("MINOR={minor}"),
            format!("DEVNAME=dri/{}", self.name()),
            "DEVTYPE=drm_minor".to_string(),
        ];
        let devnames = lines.iter().filter(|l| l.starts_with("DEVNAME=")).count();
        if devnames != 1 || !expected.iter().all(|l| lines.contains(l.as_str())) {
            return Err(reject("sysfs uevent does not describe this render node"));
        }
        let subsystem = facts
            .subsystem
            .strip_prefix("/sys/bus")
            .ok()
            .and_then(|rest| rest.to_str())
            .filter(|name| RENDER_SUBSYSTEMS.contains(name))
            .ok_or_else(|| reject("device is not on an accepted bus"))?;
        Ok(VerifiedRenderNode {
            node: self.clone(),
            major,
            minor,
            sysfs_dir: sysfs.clone(),
            device_dir: device_dir.to_owned(),
            subsystem: subsystem.to_owned(),
        })
    }
}

impl VerifiedRenderNode {
    pub fn path(&self) -> &Path {
        self.node.path()
    }

    /// `MAJOR:MINOR`, the entry name under `/sys/dev/char`.
    pub fn char_id(&self) -> String {
        format!("{}:{}", self.major, self.minor)
    }

    /// Canonical host sysfs directory of the node,
    /// `/sys/devices/.../drm/renderD<minor>`.
    pub fn sysfs_dir(&self) -> &Path {
        &self.sysfs_dir
    }

    /// Mounts for this node: the device inode itself, and the whole host
    /// sysfs read-only. Mesa's EGL/GBM device discovery needs more of sysfs
    /// than a handcrafted subset, and sysfs holds metadata and attribute
    /// files, never device inodes, so this adds no device access. Trusted
    /// compositor wrapper only.
    fn mount_args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = Vec::new();
        let node = self.path();
        push(&mut args, &[&"--dev-bind", &node, &node]);
        push(&mut args, &[&"--ro-bind", &"/sys", &"/sys"]);
        args
    }
}

/// NVIDIA character device major number.
pub const NVIDIA_MAJOR: u32 = 195;
/// The NVIDIA control node and its minor.
pub const NVIDIA_CTL: (&str, u32) = ("/dev/nvidiactl", 255);
/// The first NVIDIA GPU node and its minor.
pub const NVIDIA_GPU0: (&str, u32) = ("/dev/nvidia0", 0);
/// The NVIDIA modeset node and its minor.
pub const NVIDIA_MODESET: (&str, u32) = ("/dev/nvidia-modeset", 254);
/// Every node in the bundle, in bind order. Nothing else NVIDIA is allowed.
pub const NVIDIA_NODES: [(&str, u32); 3] = [NVIDIA_CTL, NVIDIA_GPU0, NVIDIA_MODESET];
const NVIDIA_PROC_GPUS: &str = "/proc/driver/nvidia/gpus";

/// Facts about one character device node, before validation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CharFacts {
    canonical: PathBuf,
    is_symlink: bool,
    is_char_device: bool,
    rdev: u64,
}

fn read_char_facts(path: &str) -> Result<CharFacts, SandboxError> {
    let io = |what: &str, err: io::Error| nvidia_reject(&format!("{path}: {what}: {err}"));
    let meta = fs::symlink_metadata(path).map_err(|e| io("stat", e))?;
    Ok(CharFacts {
        canonical: fs::canonicalize(path).map_err(|e| io("resolve", e))?,
        is_symlink: meta.file_type().is_symlink(),
        is_char_device: meta.file_type().is_char_device(),
        rdev: meta.rdev(),
    })
}

fn nvidia_reject(why: &str) -> SandboxError {
    SandboxError::BadNvidiaNode(why.into())
}

fn check_nvidia_node((path, minor): (&str, u32), facts: &CharFacts) -> Result<(), SandboxError> {
    if facts.is_symlink || facts.canonical != Path::new(path) {
        return Err(nvidia_reject(&format!(
            "{path} is or passes through a symlink"
        )));
    }
    if !facts.is_char_device {
        return Err(nvidia_reject(&format!("{path} is not a character device")));
    }
    if dev_major_minor(facts.rdev) != (NVIDIA_MAJOR, minor) {
        return Err(nvidia_reject(&format!(
            "{path} is not NVIDIA device {NVIDIA_MAJOR}:{minor}"
        )));
    }
    Ok(())
}

/// Where the physical identity of `/dev/nvidia0` came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvidiaIdentitySource {
    /// `/sys/dev/char/195:0/device`, when the driver publishes it.
    Sysfs,
    /// `/proc/driver/nvidia/gpus/<bus>/information` (`Device Minor: 0`).
    DriverProcfs,
}

/// Identity facts for `/dev/nvidia0`, before validation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NvidiaIdentityFacts {
    /// `canonicalize(/sys/dev/char/195:0/device)`: `None` when the sysfs
    /// entry does not exist, `Some(Err)` when it exists but does not resolve.
    sysfs_device: Option<Result<PathBuf, String>>,
    /// `(directory name, information file)` for each driver procfs GPU.
    proc_gpus: Vec<(String, String)>,
}

fn proc_field<'a>(info: &'a str, key: &str) -> Option<&'a str> {
    info.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .map(str::trim)
}

/// `/dev/nvidiactl`, `/dev/nvidia0` and `/dev/nvidia-modeset`, checked
/// against a verified render
/// node on the same physical GPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvidiaBundle {
    render: VerifiedRenderNode,
    source: NvidiaIdentitySource,
    bus_location: String,
}

impl NvidiaBundle {
    pub fn source(&self) -> NvidiaIdentitySource {
        self.source
    }

    /// PCI slot name shared by the render node and `/dev/nvidia0`.
    pub fn bus_location(&self) -> &str {
        &self.bus_location
    }

    pub fn node_paths() -> [&'static str; 3] {
        NVIDIA_NODES.map(|(path, _)| path)
    }

    fn mount_args(&self) -> Vec<OsString> {
        let mut args = Vec::new();
        for path in Self::node_paths() {
            push(&mut args, &[&"--dev-bind", &path, &path]);
        }
        args
    }
}

impl VerifiedRenderNode {
    /// Reads the three bundle nodes and the GPU identity
    /// (read-only) and checks them against this render node.
    pub fn verify_nvidia_bundle(&self) -> Result<NvidiaBundle, SandboxError> {
        let nodes = [
            read_char_facts(NVIDIA_CTL.0)?,
            read_char_facts(NVIDIA_GPU0.0)?,
            read_char_facts(NVIDIA_MODESET.0)?,
        ];
        let sysfs_link =
            Path::new("/sys/dev/char").join(format!("{NVIDIA_MAJOR}:{}", NVIDIA_GPU0.1));
        let sysfs_device = fs::symlink_metadata(&sysfs_link)
            .ok()
            .map(|_| fs::canonicalize(sysfs_link.join("device")).map_err(|e| e.to_string()));
        let mut proc_gpus = Vec::new();
        if let Ok(entries) = fs::read_dir(NVIDIA_PROC_GPUS) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let info = fs::read_to_string(entry.path().join("information"))
                    .map_err(|e| nvidia_reject(&format!("read GPU information: {e}")))?;
                proc_gpus.push((name, info));
            }
        }
        self.validate_nvidia(
            &nodes,
            NvidiaIdentityFacts {
                sysfs_device,
                proc_gpus,
            },
        )
    }

    fn validate_nvidia(
        &self,
        nodes: &[CharFacts; 3],
        identity: NvidiaIdentityFacts,
    ) -> Result<NvidiaBundle, SandboxError> {
        for (node, facts) in NVIDIA_NODES.iter().zip(nodes) {
            check_nvidia_node(*node, facts)?;
        }
        if self.subsystem != "pci" {
            return Err(nvidia_reject("render node is not a PCI device"));
        }
        let slot = self
            .device_dir
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| nvidia_reject("render node has no PCI slot"))?
            .to_owned();
        let source = match identity.sysfs_device {
            Some(Ok(device)) if device == self.device_dir => NvidiaIdentitySource::Sysfs,
            Some(Ok(_)) => {
                return Err(nvidia_reject("nvidia0 sysfs device is another PCI device"));
            }
            Some(Err(err)) => {
                return Err(nvidia_reject(&format!(
                    "nvidia0 sysfs device unresolvable: {err}"
                )));
            }
            None => {
                let minor = NVIDIA_GPU0.1.to_string();
                let matches: Vec<&(String, String)> = identity
                    .proc_gpus
                    .iter()
                    .filter(|(_, info)| proc_field(info, "Device Minor") == Some(minor.as_str()))
                    .collect();
                let [(dir, info)] = matches.as_slice() else {
                    return Err(nvidia_reject(
                        "no unique driver GPU entry for nvidia0, identity unavailable",
                    ));
                };
                if dir != &slot || proc_field(info, "Bus Location") != Some(slot.as_str()) {
                    return Err(nvidia_reject("nvidia0 is on another PCI device"));
                }
                NvidiaIdentitySource::DriverProcfs
            }
        };
        Ok(NvidiaBundle {
            render: self.clone(),
            source,
            bus_location: slot,
        })
    }
}

/// What Hyprland is asked to do inside the wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invocation {
    VersionJson,
    VerifyConfig,
    Run,
}

impl Invocation {
    fn args(self) -> &'static [&'static str] {
        match self {
            Self::VersionJson => &["--version-json"],
            Self::VerifyConfig => &["--verify-config", "--config", SANDBOX_CONFIG],
            Self::Run => &["--config", SANDBOX_CONFIG],
        }
    }
}

/// Host paths the wrapper exposes. The runtime, home and config belong to
/// the caller and were created for this run.
#[derive(Debug, Clone)]
pub struct SandboxInputs {
    pub bwrap: PathBuf,
    pub hyprland: PathBuf,
    pub runtime: PathBuf,
    pub home: PathBuf,
    pub config: PathBuf,
    pub host_wayland: PathBuf,
    pub render_node: Option<VerifiedRenderNode>,
    /// Only valid together with the render node it was verified against.
    pub nvidia_bundle: Option<NvidiaBundle>,
}

/// A validated wrapper command line.
#[derive(Debug, Clone)]
pub struct SandboxPlan {
    bwrap: PathBuf,
    args: Vec<OsString>,
}

fn push(args: &mut Vec<OsString>, items: &[&dyn AsRef<OsStr>]) {
    args.extend(items.iter().map(|i| i.as_ref().to_owned()));
}

impl SandboxPlan {
    pub fn new(inputs: &SandboxInputs, invocation: Invocation) -> Result<Self, SandboxError> {
        check_path(&inputs.bwrap, "bwrap")?;
        check_path(&inputs.hyprland, "Hyprland")?;
        check_path(&inputs.runtime, "runtime")?;
        check_path(&inputs.home, "home")?;
        check_path(&inputs.config, "config")?;
        check_path(&inputs.host_wayland, "host Wayland socket")?;
        // Both binaries come from the system package tree, never from a
        // user-writable PATH entry.
        if !inputs.bwrap.starts_with("/usr") {
            return Err(SandboxError::OutsideUsr("bwrap"));
        }
        if !inputs.hyprland.starts_with("/usr") {
            return Err(SandboxError::OutsideUsr("Hyprland"));
        }
        if inputs.host_wayland.file_name().is_none() {
            return Err(SandboxError::BadWaylandSocket);
        }
        let owned = [
            ("runtime", &inputs.runtime),
            ("home", &inputs.home),
            ("config", &inputs.config),
            ("host Wayland socket", &inputs.host_wayland),
        ];
        for (i, (name, a)) in owned.iter().enumerate() {
            for (_, b) in &owned[i + 1..] {
                if a.starts_with(b) || b.starts_with(a) {
                    return Err(SandboxError::Overlap(name));
                }
            }
        }
        if let Some(node) = &inputs.render_node {
            RenderNode::parse(node.path())?;
        }
        if let Some(bundle) = &inputs.nvidia_bundle {
            if inputs.render_node.as_ref() != Some(&bundle.render) {
                return Err(SandboxError::NvidiaWithoutRenderNode);
            }
        }

        let mut args: Vec<OsString> = Vec::new();
        push(
            &mut args,
            &[
                &"--clearenv",
                &"--unshare-user",
                &"--unshare-pid",
                &"--unshare-ipc",
                &"--unshare-uts",
                &"--unshare-cgroup",
                &"--unshare-net",
                &"--disable-userns",
                &"--assert-userns-disabled",
                &"--die-with-parent",
                &"--new-session",
                &"--cap-drop",
                &"ALL",
                &"--hostname",
                &"realm",
            ],
        );
        push(
            &mut args,
            &[
                &"--ro-bind",
                &"/usr",
                &"/usr",
                &"--symlink",
                &"usr/bin",
                &"/bin",
                &"--symlink",
                &"usr/bin",
                &"/sbin",
                &"--symlink",
                &"usr/lib",
                &"/lib",
                &"--symlink",
                &"usr/lib",
                &"/lib64",
                &"--proc",
                &"/proc",
                &"--dev",
                &"/dev",
                &"--tmpfs",
                &"/tmp",
                &"--tmpfs",
                &"/run",
                &"--tmpfs",
                &"/home",
                &"--dir",
                &"/etc",
            ],
        );
        for file in ETC_FILES {
            push(&mut args, &[&"--ro-bind-try", file, file]);
        }
        push(
            &mut args,
            &[
                &"--dir",
                &SANDBOX_EMPTY_PATH,
                &"--bind",
                &inputs.runtime,
                &SANDBOX_RUNTIME,
                &"--bind",
                &inputs.home,
                &SANDBOX_HOME,
                &"--ro-bind",
                &inputs.config,
                &SANDBOX_CONFIG,
                // connect(2) needs write permission on the socket inode, but
                // a read-only mount only blocks writes to regular files,
                // directories and symlinks, so a read-only bind still
                // connects (Flatpak binds the Wayland socket the same way).
                // The bind covers this one inode, never its parent directory.
                &"--ro-bind",
                &inputs.host_wayland,
                &SANDBOX_HOST_WAYLAND,
            ],
        );
        if let Some(node) = &inputs.render_node {
            args.extend(node.mount_args());
        }
        if let Some(bundle) = &inputs.nvidia_bundle {
            args.extend(bundle.mount_args());
        }
        for (name, value) in sandbox_env() {
            push(&mut args, &[&"--setenv", &name, &value]);
        }
        push(
            &mut args,
            &[&"--chdir", &SANDBOX_HOME, &"--", &inputs.hyprland],
        );
        args.extend(invocation.args().iter().map(OsString::from));
        Ok(Self {
            bwrap: inputs.bwrap.clone(),
            args,
        })
    }

    pub fn program(&self) -> &Path {
        &self.bwrap
    }

    pub fn args(&self) -> &[OsString] {
        &self.args
    }

    /// The wrapper process: empty environment and no stdin. `process_group(0)`
    /// makes bwrap lead a new group, so the caller's terminal signals do not
    /// reach it and a group signal from the caller reaches only bwrap. The
    /// sandboxed program runs in its own session (`--new-session`) and is
    /// not in that group; it is taken down by `--die-with-parent` when bwrap
    /// exits.
    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.bwrap);
        cmd.args(&self.args)
            .env_clear()
            .stdin(Stdio::null())
            .current_dir("/")
            .process_group(0);
        cmd
    }

    /// Starts the wrapper with output going to the given files. This is the
    /// only way to run a plan, for short validation runs and for the
    /// long-running compositor alike.
    ///
    /// Spawning runs on a persistent process-lifetime thread so that
    /// `bwrap --die-with-parent` (`PR_SET_PDEATHSIG`, which Linux binds to the
    /// spawning thread, not the process) does not SIGKILL the compositor when
    /// a short-lived client-connection thread exits.
    pub fn spawn(&self, stdout: File, stderr: File) -> io::Result<SandboxedCompositor> {
        let mut cmd = self.command();
        cmd.stdout(stdout).stderr(stderr);
        let child = spawn_on_persistent_thread(cmd)?;
        Ok(SandboxedCompositor {
            child,
            bwrap: self.bwrap.clone(),
        })
    }
}

type SpawnJob = (Command, mpsc::Sender<io::Result<Child>>);

fn spawn_on_persistent_thread(cmd: Command) -> io::Result<Child> {
    static SPAWNER: OnceLock<mpsc::Sender<SpawnJob>> = OnceLock::new();
    let tx = SPAWNER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<SpawnJob>();
        let _ = thread::Builder::new()
            .name("bwrap-spawner".into())
            .spawn(move || {
                while let Ok((mut cmd, reply)) = rx.recv() {
                    let _ = reply.send(cmd.spawn());
                }
            });
        tx
    });
    let (reply_tx, reply_rx) = mpsc::channel();
    tx.send((cmd, reply_tx))
        .map_err(|_| io::Error::other("bwrap spawner thread stopped"))?;
    reply_rx
        .recv()
        .map_err(|_| io::Error::other("bwrap spawner dropped reply"))?
}

/// `/proc/<pid>/stat` fields after the command name: state, ppid, pgrp.
pub fn parse_stat(stat: &str) -> Option<(u32, u32)> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace().skip(1);
    let ppid = fields.next()?.parse().ok()?;
    let pgrp = fields.next()?.parse().ok()?;
    Some((ppid, pgrp))
}

fn read_stat(pid: u32) -> Option<(u32, u32)> {
    parse_stat(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// Why a signal was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    AlreadyExited,
    InBaseline,
    NotGroupLeader,
    WrongExecutable,
    ForeignGroupMember(u32),
    Unreadable(&'static str),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExited => write!(f, "wrapper already exited"),
            Self::InBaseline => write!(f, "wrapper PID is in the host baseline"),
            Self::NotGroupLeader => write!(f, "wrapper does not lead its process group"),
            Self::WrongExecutable => write!(f, "wrapper PID does not run the bwrap binary"),
            Self::ForeignGroupMember(pid) => {
                write!(f, "process group contains baseline PID {pid}")
            }
            Self::Unreadable(what) => write!(f, "cannot read {what}"),
        }
    }
}

/// Facts about a PID, gathered from `/proc`, that decide whether it may be
/// signalled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub pid: u32,
    pub pgrp: Option<u32>,
    pub exe: Option<PathBuf>,
    pub group_members: BTreeSet<u32>,
}

/// Pure decision: only a live, unreaped wrapper that leads its own group,
/// runs the expected bwrap binary and shares its group with no baseline
/// process may be signalled.
pub fn may_signal(
    identity: &Identity,
    reaped: bool,
    bwrap: &Path,
    baseline: &BTreeSet<u32>,
) -> Result<(), IdentityError> {
    if reaped {
        return Err(IdentityError::AlreadyExited);
    }
    if baseline.contains(&identity.pid) {
        return Err(IdentityError::InBaseline);
    }
    match identity.pgrp {
        None => return Err(IdentityError::Unreadable("process group")),
        Some(pgrp) if pgrp != identity.pid => return Err(IdentityError::NotGroupLeader),
        Some(_) => {}
    }
    match &identity.exe {
        None => return Err(IdentityError::Unreadable("executable")),
        Some(exe) if exe != bwrap => return Err(IdentityError::WrongExecutable),
        Some(_) => {}
    }
    if let Some(pid) = identity.group_members.iter().find(|p| baseline.contains(p)) {
        return Err(IdentityError::ForeignGroupMember(*pid));
    }
    Ok(())
}

fn process_ids() -> Vec<u32> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect()
}

fn identity_of(pid: u32) -> Identity {
    let group_members = process_ids()
        .into_iter()
        .filter(|p| read_stat(*p).is_some_and(|(_, pgrp)| pgrp == pid))
        .collect();
    Identity {
        pid,
        pgrp: read_stat(pid).map(|(_, pgrp)| pgrp),
        exe: fs::read_link(format!("/proc/{pid}/exe")).ok(),
        group_members,
    }
}

/// Every process below `root`, by walking parent links in `/proc`.
pub fn descendants(root: u32) -> Vec<u32> {
    let parents: Vec<(u32, u32)> = process_ids()
        .into_iter()
        .filter_map(|p| read_stat(p).map(|(ppid, _)| (p, ppid)))
        .collect();
    let mut found = Vec::new();
    let mut frontier = vec![root];
    while let Some(parent) = frontier.pop() {
        for (pid, _) in parents.iter().filter(|(_, ppid)| *ppid == parent) {
            if !found.contains(pid) {
                found.push(*pid);
                frontier.push(*pid);
            }
        }
    }
    found.sort_unstable();
    found
}

/// How a bounded wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Exited(ExitStatus),
    TimedOut,
    Stopped,
}

const POLL: Duration = Duration::from_millis(20);

/// Signals the process group led by `child`, a child this process spawned
/// with `process_group(0)` and has not reaped. The identity gate runs twice:
/// once, then again right before `kill(2)`, so a group member or exit that
/// appeared in between is still caught.
///
/// Remaining window, which cannot be closed without `unsafe` (Linux has no
/// pidfd-based process-group signal): between the final `/proc` scan and
/// `kill(2)`, a process could still join the group or the leader could exec
/// another binary. Only processes in the probe's own session can join the
/// group (`setpgid` requires the same session), so the host compositor,
/// which runs in its own session, cannot. The leader PID itself cannot be
/// reused while the child is unreaped.
fn signal_owned_group(
    child: &mut Child,
    exe: &Path,
    baseline: &BTreeSet<u32>,
    signal: Signal,
) -> Result<(), String> {
    for _ in 0..2 {
        let reaped = child.try_wait().map_err(|e| e.to_string())?.is_some();
        may_signal(&identity_of(child.id()), reaped, exe, baseline).map_err(|e| e.to_string())?;
    }
    kill_process_group(Pid::from_child(child), signal).map_err(|e| e.to_string())
}

/// Why [`collect_bounded`] gave up.
#[derive(Debug)]
pub enum BoundedError {
    Io(io::Error),
    NoStdout,
    TimedOut,
    TooLarge,
    OutputStillOpen,
    Unreaped,
}

impl BoundedError {
    pub fn describe(&self) -> &'static str {
        match self {
            Self::Io(_) => "child I/O failed",
            Self::NoStdout => "child stdout is not piped",
            Self::TimedOut => "child timed out and was killed",
            Self::TooLarge => "child output exceeded the cap",
            Self::OutputStillOpen => "child output pipe stayed open after exit",
            Self::Unreaped => "child could not be stopped and reaped",
        }
    }
}

impl fmt::Display for BoundedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{}: {err}", self.describe()),
            other => f.write_str(other.describe()),
        }
    }
}

impl std::error::Error for BoundedError {}

/// Kills and reaps a child that leads its own group, through the identity
/// gate. A child that already exited only needs the reap.
fn stop_child(child: &mut Child, exe: Option<&Path>) -> Result<(), BoundedError> {
    let signalled = match exe {
        Some(exe) => signal_owned_group(child, exe, &BTreeSet::new(), Signal::KILL),
        None => Err("executable unknown".into()),
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            return Ok(());
        }
        if signalled.is_err() || Instant::now() >= deadline {
            return Err(BoundedError::Unreaped);
        }
        thread::sleep(POLL);
    }
}

/// Collects the piped stdout of `child` with a deadline and a size cap, and
/// always reaps the child. The child must have been spawned by the caller
/// with `process_group(0)` and a piped stdout. On timeout only that child's
/// group is killed, after the identity gate. No shell or `timeout` wrapper
/// is involved.
pub fn collect_bounded(
    mut child: Child,
    timeout: Duration,
    cap: u64,
) -> Result<(ExitStatus, Vec<u8>), BoundedError> {
    // `spawn` returns only after exec, so this is the child's own binary.
    let exe = fs::read_link(format!("/proc/{}/exe", child.id())).ok();
    let Some(stdout) = child.stdout.take() else {
        stop_child(&mut child, exe.as_deref())?;
        return Err(BoundedError::NoStdout);
    };
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        // Reading stops one byte past the cap; dropping the pipe then makes
        // further writes fail instead of blocking the child.
        let mut buf = Vec::new();
        let result = stdout.take(cap + 1).read_to_end(&mut buf).map(|_| buf);
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                stop_child(&mut child, exe.as_deref())?;
                return Err(BoundedError::TimedOut);
            }
            Ok(None) => thread::sleep(POLL),
            Err(err) => {
                stop_child(&mut child, exe.as_deref())?;
                return Err(BoundedError::Io(err));
            }
        }
    };
    let output = rx
        .recv_timeout(Duration::from_secs(1))
        .map_err(|_| BoundedError::OutputStillOpen)?
        .map_err(BoundedError::Io)?;
    if output.len() as u64 > cap {
        return Err(BoundedError::TooLarge);
    }
    Ok((status, output))
}

/// A running wrapper owned by this process.
pub struct SandboxedCompositor {
    child: Child,
    bwrap: PathBuf,
}

impl SandboxedCompositor {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// Polls until the wrapper exits, `deadline` passes or `stop` is set.
    /// Never signals; the caller decides what to do with a live wrapper.
    pub fn wait_until(&mut self, deadline: Instant, stop: &AtomicBool) -> io::Result<WaitOutcome> {
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(WaitOutcome::Exited(status));
            }
            if stop.load(Ordering::SeqCst) {
                return Ok(WaitOutcome::Stopped);
            }
            if Instant::now() >= deadline {
                return Ok(WaitOutcome::TimedOut);
            }
            thread::sleep(POLL);
        }
    }

    fn reap_within(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let never = AtomicBool::new(false);
        match self.wait_until(Instant::now() + timeout, &never) {
            Ok(WaitOutcome::Exited(status)) => Some(status),
            _ => None,
        }
    }

    fn signal_group(&mut self, signal: Signal, baseline: &BTreeSet<u32>) -> Result<(), String> {
        signal_owned_group(&mut self.child, &self.bwrap, baseline, signal)
    }

    /// Stops the wrapper's process group: SIGTERM, then SIGKILL after
    /// `timeout`, then waits up to `timeout` again for the reap. Every
    /// signal is preceded by the identity check; a failed check sends
    /// nothing and is reported as a hard failure.
    ///
    /// The signal reaches bwrap only. The sandboxed program sits in its own
    /// session, and it goes away because `--die-with-parent` kills it when
    /// bwrap exits. A reaped wrapper is therefore not proof of teardown; the
    /// caller must also check that every recorded sandbox PID is gone.
    pub fn terminate(&mut self, baseline: &BTreeSet<u32>, timeout: Duration) -> Value {
        let pid = self.child.id();
        if let Ok(Some(status)) = self.child.try_wait() {
            return json!({"pid": pid, "exited_early": true, "status": status.to_string(), "reaped": true, "signal": null});
        }
        if let Err(err) = self.signal_group(Signal::TERM, baseline) {
            return json!({"pid": pid, "signal": null, "identity_error": err, "reaped": false});
        }
        if let Some(status) = self.reap_within(timeout) {
            return json!({"pid": pid, "signal": "SIGTERM", "status": status.to_string(), "reaped": true});
        }
        if let Err(err) = self.signal_group(Signal::KILL, baseline) {
            return json!({"pid": pid, "signal": "SIGTERM", "identity_error": err, "reaped": false});
        }
        let status = self.reap_within(timeout).map(|s| s.to_string());
        json!({"pid": pid, "signal": "SIGKILL", "status": status, "reaped": status.is_some()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST_RUNTIME: &str = "/run/user/1000";

    fn inputs(render: Option<&str>) -> SandboxInputs {
        SandboxInputs {
            bwrap: "/usr/bin/bwrap".into(),
            hyprland: "/usr/bin/Hyprland".into(),
            runtime: "/run/user/1000/mhabcdef/r".into(),
            home: "/run/user/1000/mhabcdef/home".into(),
            config: "/run/user/1000/mhabcdef/cfg/realm.lua".into(),
            host_wayland: "/run/user/1000/wayland-1".into(),
            render_node: render.map(|r| verified(r).unwrap()),
            nvidia_bundle: None,
        }
    }

    fn char_facts(path: &str, major: u64, minor: u64) -> CharFacts {
        CharFacts {
            canonical: path.into(),
            is_symlink: false,
            is_char_device: true,
            rdev: (major << 8) | minor,
        }
    }

    const PROC_INFO: &str = "Model: \t\t NVIDIA GeForce RTX 4070 Laptop GPU\nBus Location: \t 0000:01:00.0\nDevice Minor: \t 0\nGPU Excluded:\t No\n";

    fn proc_identity() -> NvidiaIdentityFacts {
        NvidiaIdentityFacts {
            sysfs_device: None,
            proc_gpus: vec![("0000:01:00.0".into(), PROC_INFO.into())],
        }
    }

    fn bundle_for(render: &VerifiedRenderNode) -> NvidiaBundle {
        render
            .validate_nvidia(&ok_nodes(), proc_identity())
            .unwrap()
    }

    fn ok_nodes() -> [CharFacts; 3] {
        [
            char_facts("/dev/nvidiactl", 195, 255),
            char_facts("/dev/nvidia0", 195, 0),
            char_facts("/dev/nvidia-modeset", 195, 254),
        ]
    }

    const BUNDLE_DEVS: [&str; 3] = ["/dev/nvidiactl", "/dev/nvidia0", "/dev/nvidia-modeset"];

    fn inputs_bundle() -> SandboxInputs {
        let mut i = inputs(Some("/dev/dri/renderD128"));
        i.nvidia_bundle = Some(bundle_for(i.render_node.as_ref().unwrap()));
        i
    }

    const PCI_DIR: &str = "/sys/devices/pci0000:00/0000:00:01.1/0000:01:00.0";

    fn good_facts(node: &str, minor: u32) -> DeviceFacts {
        let name = Path::new(node).file_name().unwrap().to_str().unwrap();
        DeviceFacts {
            canonical_node: node.into(),
            is_symlink: false,
            is_char_device: true,
            rdev: u64::from(DRM_MAJOR) << 8 | u64::from(minor),
            sysfs_dir: format!("{PCI_DIR}/drm/{name}").into(),
            uevent: format!("MAJOR=226\nMINOR={minor}\nDEVNAME=dri/{name}\nDEVTYPE=drm_minor\n"),
            device_link: PCI_DIR.into(),
            subsystem: "/sys/bus/pci".into(),
        }
    }

    fn verified(node: &str) -> Result<VerifiedRenderNode, SandboxError> {
        let minor = node.trim_start_matches("/dev/dri/renderD").parse().unwrap();
        RenderNode::parse(Path::new(node))?.validate(good_facts(node, minor))
    }

    fn strings(plan: &SandboxPlan) -> Vec<String> {
        plan.args()
            .iter()
            .map(|a| a.to_str().unwrap().to_owned())
            .collect()
    }

    /// Mounts and settings parsed from a bwrap argv. Unknown options fail
    /// so any new flag needs a test update and a review.
    #[derive(Default, Debug)]
    struct Parsed {
        flags: Vec<String>,
        binds: Vec<(String, String, String)>,
        fs_ops: Vec<(String, String)>,
        symlinks: Vec<(String, String)>,
        env: Vec<(String, String)>,
        clearenv_before_env: bool,
        cap_drop: Vec<String>,
        chdir: Option<String>,
        hostname: Option<String>,
        command: Vec<String>,
    }

    fn parse(args: &[String]) -> Parsed {
        let mut p = Parsed::default();
        let mut i = 0;
        let mut seen_clearenv = false;
        while i < args.len() {
            let a = args[i].as_str();
            match a {
                "--" => {
                    p.command = args[i + 1..].to_vec();
                    break;
                }
                "--clearenv" => {
                    seen_clearenv = true;
                    p.flags.push(a.into());
                    i += 1;
                }
                "--unshare-user"
                | "--unshare-pid"
                | "--unshare-ipc"
                | "--unshare-uts"
                | "--unshare-cgroup"
                | "--unshare-net"
                | "--disable-userns"
                | "--assert-userns-disabled"
                | "--die-with-parent"
                | "--new-session" => {
                    p.flags.push(a.into());
                    i += 1;
                }
                "--bind" | "--ro-bind" | "--dev-bind" | "--ro-bind-try" => {
                    p.binds
                        .push((a.into(), args[i + 1].clone(), args[i + 2].clone()));
                    i += 3;
                }
                "--symlink" => {
                    p.symlinks.push((args[i + 1].clone(), args[i + 2].clone()));
                    i += 3;
                }
                "--setenv" => {
                    if p.env.is_empty() {
                        p.clearenv_before_env = seen_clearenv;
                    }
                    p.env.push((args[i + 1].clone(), args[i + 2].clone()));
                    i += 3;
                }
                "--proc" | "--dev" | "--tmpfs" | "--dir" => {
                    p.fs_ops.push((a.into(), args[i + 1].clone()));
                    i += 2;
                }
                "--cap-drop" => {
                    p.cap_drop.push(args[i + 1].clone());
                    i += 2;
                }
                "--chdir" => {
                    p.chdir = Some(args[i + 1].clone());
                    i += 2;
                }
                "--hostname" => {
                    p.hostname = Some(args[i + 1].clone());
                    i += 2;
                }
                other => panic!("unreviewed bwrap option {other}"),
            }
        }
        p
    }

    const FORBIDDEN_PREFIXES: &[&str] = &[
        "/dev/dri/card",
        "/dev/input",
        "/dev/uinput",
        "/dev/tty",
        "/dev/snd",
        "/dev/shm",
        "/run/seatd.sock",
        "/run/dbus",
        "/run/systemd",
        "/run/udev",
        "/var/run",
        "/tmp/.X11-unix",
        "/var/lib",
    ];

    const FORBIDDEN_ENV: &[&str] = &[
        "DISPLAY",
        "DBUS_SESSION_BUS_ADDRESS",
        "DBUS_SYSTEM_BUS_ADDRESS",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "HYPRLAND_INSTANCE_SIGNATURE",
        "NOTIFY_SOCKET",
        "XAUTHORITY",
        "WAYLAND_SOCKET",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "XDG_SESSION_ID",
        "XDG_SEAT",
        "LIBSEAT_BACKEND",
        "SEATD_SOCK",
        "AQ_DRM_DEVICES",
    ];

    fn assert_safe(plan: &SandboxPlan, render: Option<&str>, bundle: bool, invocation: Invocation) {
        assert!(!bundle || render.is_some());
        let inputs = inputs(render);
        let args = strings(plan);
        let p = parse(&args);

        assert_eq!(plan.program(), Path::new("/usr/bin/bwrap"));
        assert_eq!(args[0], "--clearenv");
        assert!(p.clearenv_before_env);
        for flag in [
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup",
            "--unshare-net",
            "--disable-userns",
            "--assert-userns-disabled",
            "--die-with-parent",
            "--new-session",
        ] {
            assert!(p.flags.iter().any(|f| f == flag), "missing {flag}");
        }
        assert_eq!(p.cap_drop, vec!["ALL"]);
        assert_eq!(p.hostname.as_deref(), Some("realm"));
        assert_eq!(p.chdir.as_deref(), Some(SANDBOX_HOME));

        for (op, dest) in [
            ("--proc", "/proc"),
            ("--dev", "/dev"),
            ("--tmpfs", "/tmp"),
            ("--tmpfs", "/run"),
            ("--tmpfs", "/home"),
        ] {
            assert!(
                p.fs_ops.iter().any(|(o, d)| o == op && d == dest),
                "missing {op} {dest}"
            );
        }
        let symlinks: Vec<(String, String)> = vec![
            ("usr/bin".to_string(), "/bin".to_string()),
            ("usr/bin".into(), "/sbin".into()),
            ("usr/lib".into(), "/lib".into()),
            ("usr/lib".into(), "/lib64".into()),
        ];
        assert_eq!(p.symlinks, symlinks, "no synthetic sysfs links");
        // Read-only metadata: with a node, sysfs appears exactly once, as a
        // read-only bind of the whole host `/sys` at `/sys`. Nothing is
        // created, linked or bound under it. Without a node, no sysfs at all.
        let sys_args: Vec<(usize, &String)> = args
            .iter()
            .enumerate()
            .filter(|(_, a)| a.starts_with("/sys"))
            .collect();
        if render.is_some() {
            assert_eq!(sys_args.len(), 2, "{sys_args:?}");
            let at = sys_args[0].0;
            assert_eq!(args[at - 1], "--ro-bind");
            assert_eq!((&args[at], &args[at + 1]), (&"/sys".into(), &"/sys".into()));
            assert_eq!(sys_args[1].0, at + 1);
        } else {
            assert!(sys_args.is_empty(), "sysfs without a node: {sys_args:?}");
        }
        assert!(
            !p.fs_ops.iter().any(|(_, dest)| dest.starts_with("/sys")),
            "sysfs dir or tmpfs"
        );
        // Device access: exactly the approved inodes, each bound to itself.
        let dev_binds: Vec<&str> = args
            .windows(3)
            .filter(|w| w[0] == "--dev-bind")
            .inspect(|w| assert_eq!(w[1], w[2], "device bound to another path"))
            .map(|w| w[1].as_str())
            .collect();
        let mut expected_devs: Vec<&str> = render.into_iter().collect();
        if bundle {
            expected_devs.extend(BUNDLE_DEVS);
        }
        assert_eq!(dev_binds, expected_devs);
        assert_eq!(
            args.iter().filter(|a| *a == "--dev-bind").count(),
            expected_devs.len()
        );
        for a in &args {
            if a.contains("nvidia") {
                assert!(bundle, "NVIDIA device in argv: {a}");
                assert!(BUNDLE_DEVS.contains(&a.as_str()), "NVIDIA path {a}");
            }
            for bad in ["nvidia-uvm", "nvidia-caps", "/proc/driver"] {
                assert!(!a.contains(bad), "{bad} in argv: {a}");
            }
            assert!(!a.contains("card"), "card in argv: {a}");
            assert!(!a.contains("controlD"), "control node in argv: {a}");
        }

        // Every bind, exactly.
        let mut expected: Vec<(String, String, String)> =
            vec![("--ro-bind".into(), "/usr".into(), "/usr".into())];
        for f in ETC_FILES {
            expected.push(("--ro-bind-try".into(), (*f).into(), (*f).into()));
        }
        expected.extend([
            (
                "--bind".into(),
                inputs.runtime.to_str().unwrap().into(),
                SANDBOX_RUNTIME.into(),
            ),
            (
                "--bind".into(),
                inputs.home.to_str().unwrap().into(),
                SANDBOX_HOME.into(),
            ),
            (
                "--ro-bind".into(),
                inputs.config.to_str().unwrap().into(),
                SANDBOX_CONFIG.into(),
            ),
            (
                "--ro-bind".into(),
                "/run/user/1000/wayland-1".into(),
                SANDBOX_HOST_WAYLAND.into(),
            ),
        ]);
        if let Some(node) = render {
            expected.push(("--dev-bind".into(), node.into(), node.into()));
            expected.push(("--ro-bind".into(), "/sys".into(), "/sys".into()));
        }
        if bundle {
            for node in BUNDLE_DEVS {
                expected.push(("--dev-bind".into(), node.into(), node.into()));
            }
        }
        assert_eq!(p.binds, expected);
        // Only the owned runtime and home are writable.
        let writable: Vec<&str> = p
            .binds
            .iter()
            .filter(|(op, _, _)| op == "--bind")
            .map(|(_, _, dest)| dest.as_str())
            .collect();
        assert_eq!(writable, [SANDBOX_RUNTIME, SANDBOX_HOME]);

        // Nothing forbidden is mounted, and the only device bind is the
        // selected render node.
        for (op, src, dest) in &p.binds {
            for path in [src, dest] {
                for bad in FORBIDDEN_PREFIXES {
                    assert!(!path.starts_with(bad), "{op} exposes {path}");
                }
                assert_ne!(path, "/", "{op} binds the root");
                assert_ne!(path, "/dev", "{op} binds host /dev");
                assert_ne!(path, "/run", "{op} binds host /run");
                assert_ne!(path, "/home", "{op} binds host /home");
                assert_ne!(path, "/proc", "{op} binds host /proc");
            }
            assert!(!src.starts_with("/home/"), "{op} exposes a host home");
            if dest.starts_with("/home/") {
                assert_eq!(dest, SANDBOX_HOME, "{op} mounts over an unexpected home");
            }
            if op == "--dev-bind" {
                assert!(
                    expected_devs.contains(&src.as_str()),
                    "unexpected device bind {src}"
                );
                assert!(!src.starts_with("/sys"), "sysfs as a device bind");
            } else {
                assert!(!src.starts_with("/dev/"), "{op} of device path {src}");
            }
            // Sysfs is only ever the read-only metadata bind.
            if src.starts_with("/sys") || dest.starts_with("/sys") {
                assert!(render.is_some(), "sysfs without a render node");
                assert_eq!(
                    (op.as_str(), src.as_str(), dest.as_str()),
                    ("--ro-bind", "/sys", "/sys")
                );
            }
            // The host runtime dir is never mounted; only the owned runtime
            // subtree and the exact Wayland socket come from it.
            if src.starts_with(HOST_RUNTIME) {
                let allowed = [
                    inputs.runtime.to_str().unwrap(),
                    inputs.home.to_str().unwrap(),
                    inputs.config.to_str().unwrap(),
                    "/run/user/1000/wayland-1",
                ];
                assert!(allowed.contains(&src.as_str()), "host runtime path {src}");
            }
            assert_ne!(src, HOST_RUNTIME);
            assert_ne!(src, "/run/user");
            if dest.starts_with("/run/user") {
                assert_eq!(dest, SANDBOX_RUNTIME);
            }
        }
        for arg in &args {
            assert!(
                !arg.contains("/hypr/") && !arg.ends_with("/hypr"),
                "host Hyprland IPC path in argv: {arg}"
            );
            assert!(
                !arg.contains(".socket"),
                "Hyprland IPC socket in argv: {arg}"
            );
            assert!(!arg.contains("seatd"), "seatd in argv: {arg}");
            assert!(
                !arg.contains("dbus") && !arg.ends_with("/bus") && !arg.contains("/bus/"),
                "D-Bus path in argv: {arg}"
            );
            assert!(!arg.contains("ssh"), "ssh path in argv: {arg}");
        }

        // Exact environment.
        let env_names: Vec<&str> = p.env.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            p.env,
            sandbox_env()
                .into_iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        );
        for bad in FORBIDDEN_ENV {
            assert!(!env_names.contains(bad), "{bad} must not be set");
        }
        let unique: BTreeSet<&str> = env_names.iter().copied().collect();
        assert_eq!(unique.len(), env_names.len());
        let get = |n: &str| p.env.iter().find(|(k, _)| k == n).unwrap().1.clone();
        assert_eq!(get("HYPRLAND_NO_SD_VARS"), "1");
        assert_eq!(get("HYPRLAND_NO_SD_NOTIFY"), "1");
        assert_eq!(get("WAYLAND_DISPLAY"), SANDBOX_HOST_WAYLAND);
        assert!(get("WAYLAND_DISPLAY").starts_with('/'));
        assert_eq!(get("XDG_RUNTIME_DIR"), SANDBOX_RUNTIME);
        assert_eq!(get("PATH"), SANDBOX_EMPTY_PATH);
        assert!(
            p.fs_ops
                .contains(&("--dir".into(), SANDBOX_EMPTY_PATH.into()))
        );

        // The command after `--` is Hyprland with fixed arguments only.
        let mut command = vec!["/usr/bin/Hyprland".to_string()];
        command.extend(invocation.args().iter().map(|a| (*a).to_string()));
        assert_eq!(p.command, command);
    }

    #[test]
    fn run_plan_without_render_node_is_safe() {
        let plan = SandboxPlan::new(&inputs(None), Invocation::Run).unwrap();
        assert_safe(&plan, None, false, Invocation::Run);
    }

    #[test]
    fn run_plan_with_render_node_is_safe() {
        let node = "/dev/dri/renderD128";
        let plan = SandboxPlan::new(&inputs(Some(node)), Invocation::Run).unwrap();
        assert_safe(&plan, Some(node), false, Invocation::Run);
    }

    #[test]
    fn run_plan_with_nvidia_bundle_is_safe() {
        for invocation in [
            Invocation::VersionJson,
            Invocation::VerifyConfig,
            Invocation::Run,
        ] {
            let plan = SandboxPlan::new(&inputs_bundle(), invocation).unwrap();
            assert_safe(&plan, Some("/dev/dri/renderD128"), true, invocation);
            // The complete device list, in order, is exactly the four nodes.
            let args = strings(&plan);
            let devs: Vec<&String> = args
                .iter()
                .enumerate()
                .filter(|(i, _)| *i > 0 && args[i - 1] == "--dev-bind")
                .map(|(_, a)| a)
                .collect();
            assert_eq!(
                devs,
                [
                    "/dev/dri/renderD128",
                    "/dev/nvidiactl",
                    "/dev/nvidia0",
                    "/dev/nvidia-modeset"
                ]
            );
            // No KMS card, and the render node's sysfs never names one.
            assert!(!args.iter().any(|a| a.contains("card")), "{args:?}");
            assert!(
                !args.iter().any(|a| a.starts_with("/dev/")
                    && ![
                        "/dev/dri/renderD128",
                        "/dev/nvidiactl",
                        "/dev/nvidia0",
                        "/dev/nvidia-modeset",
                        "/dev",
                    ]
                    .contains(&a.as_str())),
                "{args:?}"
            );
        }
    }

    #[test]
    fn nvidia_bundle_needs_its_render_node() {
        let mut no_node = inputs_bundle();
        no_node.render_node = None;
        assert_eq!(
            SandboxPlan::new(&no_node, Invocation::Run).unwrap_err(),
            SandboxError::NvidiaWithoutRenderNode
        );
        // A bundle verified against another render node is refused too.
        let mut other = inputs_bundle();
        let render129 = verified("/dev/dri/renderD129").unwrap();
        other.nvidia_bundle = Some(bundle_for(&render129));
        assert_eq!(
            SandboxPlan::new(&other, Invocation::Run).unwrap_err(),
            SandboxError::NvidiaWithoutRenderNode
        );
    }

    #[test]
    fn nvidia_nodes_are_validated() {
        let render = verified("/dev/dri/renderD128").unwrap();
        let ok = ok_nodes();
        let bundle = render.validate_nvidia(&ok, proc_identity()).unwrap();
        assert_eq!(bundle.source(), NvidiaIdentitySource::DriverProcfs);
        assert_eq!(bundle.bus_location(), "0000:01:00.0");
        assert_eq!(
            NvidiaBundle::node_paths(),
            ["/dev/nvidiactl", "/dev/nvidia0", "/dev/nvidia-modeset"]
        );

        type Mutation = Box<dyn Fn(&mut CharFacts)>;
        let node_cases: Vec<(&str, Mutation)> = vec![
            ("symlink", Box::new(|f| f.is_symlink = true)),
            (
                "resolves to uvm",
                Box::new(|f| f.canonical = "/dev/nvidia-uvm".into()),
            ),
            (
                "resolves to a caps node",
                Box::new(|f| f.canonical = "/dev/nvidia-caps/nvidia-cap1".into()),
            ),
            (
                "resolves to a card",
                Box::new(|f| f.canonical = "/dev/dri/card1".into()),
            ),
            ("not a char device", Box::new(|f| f.is_char_device = false)),
            ("second GPU minor", Box::new(|f| f.rdev = (195 << 8) | 1)),
            ("minor 253", Box::new(|f| f.rdev = (195 << 8) | 253)),
            ("uvm", Box::new(|f| f.rdev = 235 << 8)),
            ("uvm-tools", Box::new(|f| f.rdev = (235 << 8) | 1)),
            ("caps major", Box::new(|f| f.rdev = (240 << 8) | 1)),
            ("drm card", Box::new(|f| f.rdev = (226 << 8) | 1)),
            ("drm render", Box::new(|f| f.rdev = (226 << 8) | 128)),
            ("null device", Box::new(|f| f.rdev = (1 << 8) | 3)),
            ("input device", Box::new(|f| f.rdev = (13 << 8) | 64)),
        ];
        let names = ["nvidiactl", "nvidia0", "nvidia-modeset"];
        for (name, mutate) in &node_cases {
            for (i, node) in names.iter().enumerate() {
                let mut nodes = ok.clone();
                mutate(&mut nodes[i]);
                assert!(
                    matches!(
                        render.validate_nvidia(&nodes, proc_identity()),
                        Err(SandboxError::BadNvidiaNode(_))
                    ),
                    "{node} {name} was accepted"
                );
            }
        }
        // Each node carrying another bundle node's number is rejected, so
        // swapped or duplicated nodes fail.
        for i in 0..3 {
            for j in (0..3).filter(|j| *j != i) {
                let mut nodes = ok.clone();
                nodes[i].rdev = ok[j].rdev;
                assert!(
                    render.validate_nvidia(&nodes, proc_identity()).is_err(),
                    "{} with {}'s number was accepted",
                    names[i],
                    names[j]
                );
                let mut swapped = ok.clone();
                swapped.swap(i, j);
                assert!(render.validate_nvidia(&swapped, proc_identity()).is_err());
            }
        }

        let with = |f: &dyn Fn(&mut NvidiaIdentityFacts)| {
            let mut id = proc_identity();
            f(&mut id);
            render.validate_nvidia(&ok, id)
        };
        // Sysfs identity, when present, wins and must match.
        let sysfs_ok = with(&|id| id.sysfs_device = Some(Ok(PCI_DIR.into()))).unwrap();
        assert_eq!(sysfs_ok.source(), NvidiaIdentitySource::Sysfs);
        type IdentityEdit<'a> = &'a dyn Fn(&mut NvidiaIdentityFacts);
        let identity_cases: Vec<(&str, IdentityEdit)> = vec![
            ("sysfs other device", &|id| {
                id.sysfs_device = Some(Ok("/sys/devices/pci0000:00/0000:00:02.0".into()));
            }),
            ("sysfs unresolvable", &|id| {
                id.sysfs_device = Some(Err("gone".into()))
            }),
            ("no identity at all", &|id| id.proc_gpus.clear()),
            ("other bus location", &|id| {
                id.proc_gpus = vec![(
                    "0000:02:00.0".into(),
                    PROC_INFO.replace("0000:01:00.0", "0000:02:00.0"),
                )];
            }),
            ("dir and field disagree", &|id| {
                id.proc_gpus[0].0 = "0000:02:00.0".into()
            }),
            ("minor not listed", &|id| {
                id.proc_gpus[0].1 = PROC_INFO.replace("Device Minor: \t 0", "Device Minor: \t 1");
            }),
            ("two GPUs claim minor 0", &|id| {
                id.proc_gpus.push(("0000:01:00.0".into(), PROC_INFO.into()));
            }),
            ("minor field prefix only", &|id| {
                id.proc_gpus[0].1 = PROC_INFO.replace("Device Minor: \t 0", "Device Minor: \t 00");
            }),
        ];
        for (name, f) in identity_cases {
            assert!(
                matches!(with(f), Err(SandboxError::BadNvidiaNode(_))),
                "{name} was accepted"
            );
        }
        // A second GPU with another minor does not disturb the match.
        let two = with(&|id| {
            id.proc_gpus.push((
                "0000:02:00.0".into(),
                PROC_INFO
                    .replace("0000:01:00.0", "0000:02:00.0")
                    .replace("Device Minor: \t 0", "Device Minor: \t 1"),
            ));
        });
        assert!(two.is_ok());

        // A platform render node cannot anchor the bundle.
        let mut platform = render.clone();
        platform.subsystem = "platform".into();
        assert!(platform.validate_nvidia(&ok, proc_identity()).is_err());
    }

    #[test]
    fn validation_plans_are_wrapped_too() {
        for invocation in [Invocation::VersionJson, Invocation::VerifyConfig] {
            let plan = SandboxPlan::new(&inputs(None), invocation).unwrap();
            assert_safe(&plan, None, false, invocation);
        }
        assert_eq!(Invocation::VersionJson.args(), ["--version-json"]);
        assert_eq!(
            Invocation::VerifyConfig.args(),
            ["--verify-config", "--config", SANDBOX_CONFIG]
        );
        assert_eq!(Invocation::Run.args(), ["--config", SANDBOX_CONFIG]);
    }

    #[test]
    fn command_is_bwrap_with_cleared_env_and_own_group() {
        let plan = SandboxPlan::new(&inputs(None), Invocation::Run).unwrap();
        let cmd = plan.command();
        assert_eq!(cmd.get_program(), OsStr::new("/usr/bin/bwrap"));
        assert_ne!(cmd.get_program(), OsStr::new("/usr/bin/Hyprland"));
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            plan.args().iter().collect::<Vec<_>>()
        );
        assert_eq!(cmd.get_envs().count(), 0);
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/")));
    }

    #[test]
    fn render_node_names() {
        assert!(RenderNode::parse(Path::new("/dev/dri/renderD128")).is_ok());
        assert!(RenderNode::parse(Path::new("/dev/dri/renderD1")).is_ok());
        for bad in [
            "/dev/dri/card0",
            "/dev/dri/card1",
            "/dev/dri/renderD",
            "/dev/dri/renderD12a",
            "/dev/dri/renderD128/../card1",
            "/dev/dri/renderD128/",
            "/dev/dri/renderD12345",
            "/dev/input/event0",
            "dev/dri/renderD128",
            "/dev/dri/by-path/pci-0000:03:00.0-render",
        ] {
            assert!(RenderNode::parse(Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn inputs_are_validated() {
        let mut bad = inputs(None);
        bad.hyprland = "/home/u/Hyprland".into();
        assert_eq!(
            SandboxPlan::new(&bad, Invocation::Run).unwrap_err(),
            SandboxError::OutsideUsr("Hyprland")
        );

        for path in [
            "/home/u/bin/bwrap",
            "/tmp/bwrap",
            "/usrx/bin/bwrap",
            "/opt/bwrap",
        ] {
            let mut bad = inputs(None);
            bad.bwrap = path.into();
            assert_eq!(
                SandboxPlan::new(&bad, Invocation::Run).unwrap_err(),
                SandboxError::OutsideUsr("bwrap"),
                "{path}"
            );
        }

        let mut bad = inputs(None);
        bad.runtime = "relative/r".into();
        assert_eq!(
            SandboxPlan::new(&bad, Invocation::Run).unwrap_err(),
            SandboxError::NotAbsolute("runtime")
        );

        let mut bad = inputs(None);
        bad.host_wayland = "/run/user/1000/../1001/wayland-1".into();
        assert_eq!(
            SandboxPlan::new(&bad, Invocation::Run).unwrap_err(),
            SandboxError::NotNormal("host Wayland socket")
        );

        let mut bad = inputs(None);
        bad.runtime = "/run/user/1000/mhabcdef/r/".into();
        assert_eq!(
            SandboxPlan::new(&bad, Invocation::Run).unwrap_err(),
            SandboxError::NotNormal("runtime")
        );

        // Binding a directory that contains the host socket would expose
        // its siblings, so overlapping inputs are refused.
        let mut bad = inputs(None);
        bad.runtime = "/run/user/1000".into();
        assert_eq!(
            SandboxPlan::new(&bad, Invocation::Run).unwrap_err(),
            SandboxError::Overlap("runtime")
        );

        let mut bad = inputs(None);
        bad.config = "/run/user/1000/mhabcdef/r/realm.lua".into();
        assert_eq!(
            SandboxPlan::new(&bad, Invocation::Run).unwrap_err(),
            SandboxError::Overlap("runtime")
        );
    }

    fn identity(pid: u32, pgrp: u32, exe: &str, members: &[u32]) -> Identity {
        Identity {
            pid,
            pgrp: Some(pgrp),
            exe: Some(exe.into()),
            group_members: members.iter().copied().collect(),
        }
    }

    #[test]
    fn signal_gate() {
        let bwrap = Path::new("/usr/bin/bwrap");
        let baseline: BTreeSet<u32> = [5081, 1].into();
        let ok = identity(4000, 4000, "/usr/bin/bwrap", &[4000, 4001]);
        assert_eq!(may_signal(&ok, false, bwrap, &baseline), Ok(()));

        assert_eq!(
            may_signal(&ok, true, bwrap, &baseline),
            Err(IdentityError::AlreadyExited)
        );
        let host = identity(5081, 5081, "/usr/bin/bwrap", &[5081]);
        assert_eq!(
            may_signal(&host, false, bwrap, &baseline),
            Err(IdentityError::InBaseline)
        );
        let joined = identity(4000, 3999, "/usr/bin/bwrap", &[]);
        assert_eq!(
            may_signal(&joined, false, bwrap, &baseline),
            Err(IdentityError::NotGroupLeader)
        );
        let hypr = identity(4000, 4000, "/usr/bin/Hyprland", &[4000]);
        assert_eq!(
            may_signal(&hypr, false, bwrap, &baseline),
            Err(IdentityError::WrongExecutable)
        );
        let mixed = identity(4000, 4000, "/usr/bin/bwrap", &[4000, 5081]);
        assert_eq!(
            may_signal(&mixed, false, bwrap, &baseline),
            Err(IdentityError::ForeignGroupMember(5081))
        );
        let unreadable = Identity {
            pid: 4000,
            pgrp: Some(4000),
            exe: None,
            group_members: BTreeSet::new(),
        };
        assert_eq!(
            may_signal(&unreadable, false, bwrap, &baseline),
            Err(IdentityError::Unreadable("executable"))
        );
        let no_group = Identity {
            pgrp: None,
            ..ok.clone()
        };
        assert_eq!(
            may_signal(&no_group, false, bwrap, &baseline),
            Err(IdentityError::Unreadable("process group"))
        );
    }

    #[test]
    fn stat_parsing() {
        assert_eq!(parse_stat("42 (bwrap) S 7 42 42 0"), Some((7, 42)));
        assert_eq!(parse_stat("42 (a) b) S 7 9 9"), Some((7, 9)));
        assert_eq!(parse_stat("nonsense"), None);
    }

    #[test]
    fn identity_of_self_reads_proc() {
        let me = std::process::id();
        let id = identity_of(me);
        assert_eq!(id.pid, me);
        assert!(id.pgrp.is_some());
        assert!(id.exe.is_some());
        // The test process is not bwrap, so the gate refuses it.
        assert_eq!(
            may_signal(&id, false, Path::new("/usr/bin/bwrap"), &BTreeSet::new()),
            if id.pgrp == Some(me) {
                Err(IdentityError::WrongExecutable)
            } else {
                Err(IdentityError::NotGroupLeader)
            }
        );
    }

    // Harmless child fixtures. They go through the same reviewed
    // `SandboxPlan::command` spawn path as bwrap, with a system binary in
    // its place, so the source spawn allowlist stays unchanged.
    fn fixture_plan(program: &str, args: &[&str]) -> SandboxPlan {
        let program = fs::canonicalize(program).unwrap();
        assert!(program.starts_with("/usr"));
        SandboxPlan {
            bwrap: program,
            args: args.iter().map(OsString::from).collect(),
        }
    }

    /// Owns a fixture child. On drop, including during a panic, it stops
    /// the child through the normal gated path with the real executable, so
    /// a failing test leaves no process behind. Fixture sleeps are also
    /// short (5 s) as a second bound.
    struct Fixture {
        child: Option<SandboxedCompositor>,
        exe: PathBuf,
    }

    impl Fixture {
        fn spawn(plan: &SandboxPlan, stdout: File, stderr: File) -> Self {
            Self {
                child: Some(plan.spawn(stdout, stderr).unwrap()),
                exe: plan.bwrap.clone(),
            }
        }
    }

    impl std::ops::Deref for Fixture {
        type Target = SandboxedCompositor;
        fn deref(&self) -> &SandboxedCompositor {
            self.child.as_ref().unwrap()
        }
    }

    impl std::ops::DerefMut for Fixture {
        fn deref_mut(&mut self) -> &mut SandboxedCompositor {
            self.child.as_mut().unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                child.bwrap = self.exe.clone();
                child.terminate(&BTreeSet::new(), Duration::from_secs(1));
            }
        }
    }

    fn null() -> File {
        File::create("/dev/null").unwrap()
    }

    fn fixture(program: &str, args: &[&str]) -> Fixture {
        Fixture::spawn(&fixture_plan(program, args), null(), null())
    }

    /// A piped child through the reviewed spawn path, for `collect_bounded`.
    fn piped(program: &str, args: &[&str]) -> Child {
        fixture_plan(program, args)
            .command()
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn alive(pid: u32) -> bool {
        read_stat(pid).is_some()
            && !fs::read_to_string(format!("/proc/{pid}/stat"))
                .unwrap()
                .contains(") Z ")
    }

    static NO_STOP: AtomicBool = AtomicBool::new(false);

    #[test]
    fn fixture_exit_is_reported() {
        let mut child = fixture("/usr/bin/true", &[]);
        let outcome = child
            .wait_until(Instant::now() + Duration::from_secs(5), &NO_STOP)
            .unwrap();
        match outcome {
            WaitOutcome::Exited(status) => assert!(status.success()),
            other => panic!("unexpected {other:?}"),
        }
        let report = child.terminate(&BTreeSet::new(), Duration::from_secs(1));
        assert_eq!(report["exited_early"], true);
        assert_eq!(report["reaped"], true);
        assert_eq!(report["signal"], Value::Null);
    }

    #[test]
    fn fixture_output_goes_to_files() {
        let dir = std::env::temp_dir().join(format!("mh-fixture-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out");
        let plan = fixture_plan(
            "/usr/bin/bash",
            &["-c", "echo to-stdout; echo to-stderr >&2"],
        );
        let mut child = Fixture::spawn(
            &plan,
            File::create(&out).unwrap(),
            File::create(dir.join("err")).unwrap(),
        );
        let outcome = child
            .wait_until(Instant::now() + Duration::from_secs(5), &NO_STOP)
            .unwrap();
        assert!(matches!(outcome, WaitOutcome::Exited(s) if s.success()));
        assert_eq!(fs::read_to_string(&out).unwrap(), "to-stdout\n");
        assert_eq!(fs::read_to_string(dir.join("err")).unwrap(), "to-stderr\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fixture_timeout_then_sigterm() {
        let mut child = fixture("/usr/bin/sleep", &["5"]);
        let pid = child.pid();
        let started = Instant::now();
        let outcome = child
            .wait_until(started + Duration::from_millis(200), &NO_STOP)
            .unwrap();
        assert_eq!(outcome, WaitOutcome::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(alive(pid));

        let report = child.terminate(&BTreeSet::new(), Duration::from_secs(5));
        assert_eq!(report["signal"], "SIGTERM");
        assert_eq!(report["reaped"], true);
        assert_eq!(report["status"], "signal: 15 (SIGTERM)");
        assert!(report.get("identity_error").is_none());
        assert!(!alive(pid));
    }

    #[test]
    fn fixture_stop_flag_ends_wait_without_signal() {
        let mut child = fixture("/usr/bin/sleep", &["5"]);
        let stop = AtomicBool::new(true);
        let outcome = child
            .wait_until(Instant::now() + Duration::from_secs(30), &stop)
            .unwrap();
        assert_eq!(outcome, WaitOutcome::Stopped);
        assert!(alive(child.pid()));
        let report = child.terminate(&BTreeSet::new(), Duration::from_secs(5));
        assert_eq!(report["reaped"], true);
    }

    #[test]
    fn fixture_ignoring_sigterm_gets_sigkill() {
        // The shell and its sleep both inherit the ignored SIGTERM. The
        // trailing command keeps bash from exec-ing sleep.
        let mut child = fixture("/usr/bin/bash", &["-c", "trap '' TERM; sleep 5; :"]);
        let pid = child.pid();
        thread::sleep(Duration::from_millis(200));
        let members = identity_of(pid).group_members;
        assert!(members.len() >= 2, "{members:?}");

        let started = Instant::now();
        let report = child.terminate(&BTreeSet::new(), Duration::from_millis(300));
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert_eq!(report["signal"], "SIGKILL");
        assert_eq!(report["reaped"], true);
        assert_eq!(report["status"], "signal: 9 (SIGKILL)");
        // The group signal also reached the grandchild.
        let deadline = Instant::now() + Duration::from_secs(5);
        while members.iter().any(|p| alive(*p)) && Instant::now() < deadline {
            thread::sleep(POLL);
        }
        assert!(!members.iter().any(|p| alive(*p)), "{members:?}");
    }

    #[test]
    fn fixture_in_baseline_is_never_signalled() {
        let mut child = fixture("/usr/bin/sleep", &["5"]);
        let pid = child.pid();
        let baseline: BTreeSet<u32> = [pid].into();
        let report = child.terminate(&baseline, Duration::from_millis(100));
        assert_eq!(report["signal"], Value::Null);
        assert_eq!(report["reaped"], false);
        assert_eq!(
            report["identity_error"],
            "wrapper PID is in the host baseline"
        );
        thread::sleep(Duration::from_millis(100));
        assert!(alive(pid));
        assert_eq!(
            child.terminate(&BTreeSet::new(), Duration::from_secs(5))["reaped"],
            true
        );
    }

    #[test]
    fn fixture_with_baseline_group_member_is_never_signalled() {
        let mut child = fixture("/usr/bin/bash", &["-c", "sleep 5; :"]);
        let pid = child.pid();
        thread::sleep(Duration::from_millis(200));
        let member = *identity_of(pid)
            .group_members
            .iter()
            .find(|p| **p != pid)
            .expect("sleep joins the group");
        let report = child.terminate(&[member].into(), Duration::from_millis(100));
        assert_eq!(report["signal"], Value::Null);
        assert_eq!(report["reaped"], false);
        assert_eq!(
            report["identity_error"],
            format!("process group contains baseline PID {member}")
        );
        assert!(alive(pid) && alive(member));
        assert_eq!(
            child.terminate(&BTreeSet::new(), Duration::from_secs(5))["reaped"],
            true
        );
    }

    #[test]
    fn fixture_with_wrong_executable_is_never_signalled() {
        let mut child = fixture("/usr/bin/sleep", &["5"]);
        let pid = child.pid();
        let real = std::mem::replace(&mut child.bwrap, "/usr/bin/bwrap".into());
        let report = child.terminate(&BTreeSet::new(), Duration::from_millis(100));
        assert_eq!(report["signal"], Value::Null);
        assert_eq!(report["reaped"], false);
        assert_eq!(
            report["identity_error"],
            "wrapper PID does not run the bwrap binary"
        );
        assert!(alive(pid));
        child.bwrap = real;
        assert_eq!(
            child.terminate(&BTreeSet::new(), Duration::from_secs(5))["reaped"],
            true
        );
    }

    #[test]
    fn bounded_collects_output_and_status() {
        let (status, out) = collect_bounded(
            piped("/usr/bin/bash", &["-c", "printf 'A=1\\nB=2\\n'"]),
            Duration::from_secs(5),
            1024,
        )
        .unwrap();
        assert!(status.success());
        assert_eq!(out, b"A=1\nB=2\n");
    }

    #[test]
    fn bounded_kills_and_reaps_on_timeout() {
        let child = piped("/usr/bin/sleep", &["5"]);
        let pid = child.id();
        let started = Instant::now();
        let err = collect_bounded(child, Duration::from_millis(200), 1024).unwrap_err();
        assert!(matches!(err, BoundedError::TimedOut), "{err}");
        assert!(started.elapsed() < Duration::from_secs(3));
        // Reaped, so the PID no longer exists at all (not even a zombie).
        assert!(read_stat(pid).is_none());
    }

    #[test]
    fn bounded_rejects_oversized_output_without_hanging() {
        let started = Instant::now();
        let err = collect_bounded(
            piped("/usr/bin/bash", &["-c", "head -c 100000 /dev/zero; :"]),
            Duration::from_secs(5),
            1000,
        )
        .unwrap_err();
        assert!(matches!(err, BoundedError::TooLarge), "{err}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn bounded_output_at_cap_is_accepted() {
        let (_, out) = collect_bounded(
            piped("/usr/bin/bash", &["-c", "head -c 1000 /dev/zero"]),
            Duration::from_secs(5),
            1000,
        )
        .unwrap();
        assert_eq!(out.len(), 1000);
    }

    #[test]
    fn dev_t_split_matches_glibc() {
        assert_eq!(dev_major_minor(0xe280), (226, 128));
        assert_eq!(dev_major_minor(0xe201), (226, 1));
        // Round trip through glibc's `makedev` encoding, including numbers
        // that need the high bits.
        let makedev = |major: u64, minor: u64| {
            ((major & 0xfff) << 8)
                | ((major & !0xfff) << 32)
                | (minor & 0xff)
                | ((minor & !0xff) << 12)
        };
        for (major, minor) in [
            (226, 128),
            (0, 0),
            (0x1234abc, 0xde),
            (4095, 0xfffff),
            (4096, 256),
        ] {
            assert_eq!(
                dev_major_minor(makedev(major, minor)),
                (major as u32, minor as u32)
            );
        }
    }

    #[test]
    fn verified_render_node_accepts_real_layout() {
        let v = verified("/dev/dri/renderD128").unwrap();
        assert_eq!(v.path(), Path::new("/dev/dri/renderD128"));
        assert_eq!(v.char_id(), "226:128");
        assert_eq!(v.subsystem, "pci");
        assert_eq!(v.device_dir, Path::new(PCI_DIR));
    }

    #[test]
    fn fake_render_nodes_are_rejected() {
        let node = RenderNode::parse(Path::new("/dev/dri/renderD128")).unwrap();
        let base = good_facts("/dev/dri/renderD128", 128);
        type Mutation = Box<dyn Fn(&mut DeviceFacts)>;
        let cases: Vec<(&str, Mutation)> = vec![
            ("symlink", Box::new(|f| f.is_symlink = true)),
            (
                "symlinked parent",
                Box::new(|f| f.canonical_node = "/dev/dri/card1".into()),
            ),
            ("block device", Box::new(|f| f.is_char_device = false)),
            // A char device with another major, e.g. /dev/input/event0 or
            // /dev/nvidia0 renamed into place.
            ("input major", Box::new(|f| f.rdev = (13 << 8) | 64)),
            ("nvidia major", Box::new(|f| f.rdev = (195 << 8) | 128)),
            ("card minor", Box::new(|f| f.rdev = (226 << 8) | 1)),
            ("control minor", Box::new(|f| f.rdev = (226 << 8) | 65)),
            (
                "other render minor",
                Box::new(|f| f.rdev = (226 << 8) | 129),
            ),
            ("minor past range", Box::new(|f| f.rdev = (226 << 8) | 192)),
            (
                "sysfs names a card",
                Box::new(|f| f.sysfs_dir = format!("{PCI_DIR}/drm/card1").into()),
            ),
            (
                "sysfs outside devices",
                Box::new(|f| f.sysfs_dir = "/tmp/fake/drm/renderD128".into()),
            ),
            (
                "sysfs not under drm",
                Box::new(|f| f.sysfs_dir = format!("{PCI_DIR}/misc/renderD128").into()),
            ),
            (
                "sysfs with dot-dot",
                Box::new(|f| f.sysfs_dir = format!("{PCI_DIR}/drm/../drm/renderD128").into()),
            ),
            (
                "device link elsewhere",
                Box::new(|f| f.device_link = "/sys/devices/pci0000:00/0000:00:02.0".into()),
            ),
            (
                "uevent for a card",
                Box::new(|f| {
                    f.uevent = "MAJOR=226\nMINOR=1\nDEVNAME=dri/card1\nDEVTYPE=drm_minor\n".into()
                }),
            ),
            (
                "uevent with two names",
                Box::new(|f| f.uevent.push_str("DEVNAME=input/event0\n")),
            ),
            ("uevent empty", Box::new(|f| f.uevent.clear())),
            ("usb bus", Box::new(|f| f.subsystem = "/sys/bus/usb".into())),
            (
                "class not bus",
                Box::new(|f| f.subsystem = "/sys/class/drm".into()),
            ),
            (
                "nested bus",
                Box::new(|f| f.subsystem = "/sys/bus/pci/drivers".into()),
            ),
        ];
        for (name, mutate) in cases {
            let mut facts = base.clone();
            mutate(&mut facts);
            assert!(
                matches!(node.validate(facts), Err(SandboxError::BadRenderNode(_))),
                "{name} was accepted"
            );
        }
        assert!(node.validate(base).is_ok());
    }

    #[test]
    fn verify_device_rejects_non_drm_char_devices() {
        // Real, harmless character devices that are not render nodes. The
        // name check passes by construction, the device check must not.
        for path in ["/dev/null", "/dev/zero"] {
            let fake = RenderNode(PathBuf::from(path));
            assert!(
                matches!(fake.verify_device(), Err(SandboxError::BadRenderNode(_))),
                "{path}"
            );
        }
        let missing = RenderNode::parse(Path::new("/dev/dri/renderD9999")).unwrap();
        assert!(missing.verify_device().is_err());
    }
}
