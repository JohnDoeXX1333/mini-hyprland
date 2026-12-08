//! One realm's live components and their ordered start and teardown.
//!
//! Start order: owned root, nested compositor, filtered display listener,
//! agent sandbox in its systemd scope, realm-init connection. Teardown runs
//! in reverse: realm-init `stop`, scope termination, listener revocation,
//! compositor termination, and only when every process is proven gone, the
//! owned root. The steps are a [`Backend`] so the order and the failure
//! handling are tested without starting anything; [`HostBackend`] is the
//! production implementation.

use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::agent_sandbox::{AgentSandboxError, AgentSandboxPaths, AgentSandboxPlan};
use crate::capture::{self, CaptureResult};
use crate::compositor_sandbox::{
    self, Invocation, NvidiaBundle, SandboxInputs, SandboxPlan, VerifiedRenderNode,
};
use crate::control_client::{ControlClient, PeerCheck};
use crate::hypr_ipc::{self, NestedCommand, Query};
use crate::nested_compositor::{
    self, CompositorFiles, CompositorGpu, DisplayFilter, HEADLESS_HEIGHT, HEADLESS_OUTPUT,
    HEADLESS_WIDTH, NestedCompositor, REALM_CONFIG,
};
use crate::parent_sink::{DmabufInfo, ParentSink};
use crate::protocol::{
    DisplayMode, ExecRequest, ExecResult, KeyChord, LaunchRequest, MouseButton, ProtocolError,
    RealmId, RealmOptions, WindowInfo,
};
use crate::resource_scope::ScopePlan;
use crate::scope_process::{
    HostCgroups, HostSystemd, KillSignal, ScopeProcess, ScopeUnit, SystemctlOp, run_argv,
    systemctl_argv,
};
use crate::{check_socket_path, runtime_dir_fits};

pub const BWRAP: &str = "/usr/bin/bwrap";
pub const HYPRLAND: &str = "/usr/bin/Hyprland";
/// Passed literally: `pasta` is a link to `passt`, which picks its mode from
/// `argv[0]`.
pub const PASTA: &str = "/usr/bin/pasta";
/// Pasta's tap device. Misc character 10:200; not present when `CONFIG_TUN`
/// is unset (for example `linux-cachyos-ht`).
pub const TUN_PATH: &str = "/dev/net/tun";
const MISC_MAJOR: u32 = 10;
const TUN_MINOR: u32 = 200;
/// Application id the nested compositor sees for sandboxed clients.
pub const SANDBOX_APP_ID: &str = "mini-hypr-agent";
/// Link-local DNS forwarder address configured via `pasta --dns-forward` so
/// systemd-resolved hosts (`127.0.0.53`) resolve DNS cleanly inside the
/// private network namespace without exposing host loopback.
pub const SANDBOX_DNS_IP: &str = "169.254.1.1";

const SCOPE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(10);
const INIT_SOCKET_TIMEOUT: Duration = Duration::from_secs(20);
const POST_STOP_WAIT: Duration = Duration::from_secs(15);
const KILL_GRACE: Duration = Duration::from_secs(5);
const MAX_REALM_INIT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ROOT_ENTRIES: usize = 100_000;
const POLL: Duration = Duration::from_millis(50);

pub fn internal(message: impl Into<String>) -> ProtocolError {
    ProtocolError::Internal {
        message: message.into(),
    }
}

/// The wire error for an option the agent sandbox does not offer.
pub fn feature_unavailable(feature: &str) -> ProtocolError {
    ProtocolError::FeatureUnavailable {
        feature: feature.to_owned(),
        message: format!("{feature} is not available in the agent sandbox"),
    }
}

/// Options the sandbox plan would refuse, checked before anything exists.
pub fn check_features(options: &RealmOptions) -> Result<(), ProtocolError> {
    if options.gpu {
        return Err(feature_unavailable("gpu"));
    }
    if options.display == DisplayMode::XwaylandExperimental {
        return Err(feature_unavailable("xwayland_experimental"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmSpec {
    pub realm: RealmId,
    pub options: RealmOptions,
    /// Canonical host workspace directory.
    pub workspace: PathBuf,
}

/// A failed start step. `contained` is false when a process the step
/// started may still run; the owned root is then kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepError {
    pub error: ProtocolError,
    pub contained: bool,
}

impl StepError {
    pub fn contained(message: impl Into<String>) -> Self {
        Self {
            error: internal(message),
            contained: true,
        }
    }

    pub fn uncontained(message: impl Into<String>) -> Self {
        Self {
            error: internal(message),
            contained: false,
        }
    }
}

impl From<ProtocolError> for StepError {
    fn from(error: ProtocolError) -> Self {
        Self {
            error,
            contained: true,
        }
    }
}

/// The three operations the supervisor forwards to realm-init.
pub trait InitClient: Send + Sync {
    fn exec(&self, exec: &ExecRequest) -> Result<ExecResult, ProtocolError>;
    fn launch(&self, launch: &LaunchRequest) -> Result<u32, ProtocolError>;
    fn stop(&self) -> Result<(), ProtocolError>;
}

impl<P: PeerCheck + ?Sized> InitClient for ControlClient<P> {
    fn exec(&self, exec: &ExecRequest) -> Result<ExecResult, ProtocolError> {
        ControlClient::exec(self, exec)
    }

    fn launch(&self, launch: &LaunchRequest) -> Result<u32, ProtocolError> {
        ControlClient::launch(self, launch)
    }

    fn stop(&self) -> Result<(), ProtocolError> {
        ControlClient::stop(self)
    }
}

/// The start and stop steps of one realm. Every start step either returns
/// a handle the runtime later passes to the matching stop step, or cleans
/// up what it started itself. Stop steps return `Err` when they cannot
/// prove their processes are gone.
pub trait Backend: Send + Sync + 'static {
    type Root: Send + 'static;
    type Compositor: Send + 'static;
    type Display: Send + 'static;
    type Sandbox: Send + 'static;
    type Client: InitClient + 'static;

    /// Canonical workspace, before any realm state exists.
    fn resolve_workspace(&self, workspace: &Path) -> Result<PathBuf, ProtocolError>;
    fn prepare(&self, spec: &RealmSpec) -> Result<Self::Root, StepError>;
    fn start_compositor(
        &self,
        spec: &RealmSpec,
        root: &Self::Root,
        cancel: &AtomicBool,
    ) -> Result<Self::Compositor, StepError>;
    fn filter_display(
        &self,
        spec: &RealmSpec,
        root: &Self::Root,
        compositor: &Self::Compositor,
        cancel: &AtomicBool,
    ) -> Result<Self::Display, StepError>;
    fn start_sandbox(
        &self,
        spec: &RealmSpec,
        root: &Self::Root,
        display: &Self::Display,
    ) -> Result<Self::Sandbox, StepError>;
    fn connect_init(
        &self,
        spec: &RealmSpec,
        root: &Self::Root,
        sandbox: &Self::Sandbox,
        cancel: &AtomicBool,
    ) -> Result<Self::Client, StepError>;
    /// `init_stopped` is true when realm-init acknowledged `stop`.
    fn stop_sandbox(&self, sandbox: Self::Sandbox, init_stopped: bool) -> Result<(), String>;
    fn revoke_display(&self, display: Self::Display) -> Result<(), String>;
    fn stop_compositor(&self, compositor: Self::Compositor) -> Result<(), String>;
    fn remove_root(&self, root: Self::Root) -> Result<(), String>;

    fn windows(&self, _compositor: &Self::Compositor) -> Result<Vec<WindowInfo>, ProtocolError> {
        Err(internal("windows not supported by this backend"))
    }
    fn capture(
        &self,
        _spec: &RealmSpec,
        _compositor: &Self::Compositor,
    ) -> Result<CaptureResult, ProtocolError> {
        Err(internal("capture not supported by this backend"))
    }
    fn click(
        &self,
        _compositor: &Self::Compositor,
        _x: u32,
        _y: u32,
        _button: MouseButton,
    ) -> Result<(), ProtocolError> {
        Err(internal("click not supported by this backend"))
    }
    fn type_text(&self, _compositor: &Self::Compositor, _text: &str) -> Result<(), ProtocolError> {
        Err(internal("type not supported by this backend"))
    }
    fn press_key(
        &self,
        _compositor: &Self::Compositor,
        _chord: &KeyChord,
    ) -> Result<(), ProtocolError> {
        Err(internal("key not supported by this backend"))
    }
    fn ctl_query(
        &self,
        _compositor: &Self::Compositor,
        _query: Query,
    ) -> Result<serde_json::Value, ProtocolError> {
        Err(internal("ctl query not supported by this backend"))
    }
    fn ctl_command(
        &self,
        _compositor: &Self::Compositor,
        _command: &NestedCommand,
    ) -> Result<String, ProtocolError> {
        Err(internal("ctl command not supported by this backend"))
    }
    fn set_peek(
        &self,
        _spec: &RealmSpec,
        _compositor: &Self::Compositor,
        _visible: bool,
    ) -> Result<(), ProtocolError> {
        Err(internal("peek not supported by this backend"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The owned root exists; processes are about to start.
    Starting,
    /// A step failed; teardown is about to run.
    CleaningUp,
}

/// A failed start after its teardown ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartFailure {
    pub error: ProtocolError,
    pub teardown: Result<(), String>,
}

struct Parts<B: Backend> {
    root: Option<B::Root>,
    compositor: Option<B::Compositor>,
    display: Option<B::Display>,
    sandbox: Option<B::Sandbox>,
    /// False once a process may have escaped; the root is then kept.
    contained: bool,
}

pub struct RealmRuntime<B: Backend> {
    backend: Arc<B>,
    spec: RealmSpec,
    cancel: AtomicBool,
    client: Mutex<Option<Arc<B::Client>>>,
    parts: Mutex<Parts<B>>,
    finished: Mutex<bool>,
    finished_cv: Condvar,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl<B: Backend> RealmRuntime<B> {
    pub fn new(backend: Arc<B>, spec: RealmSpec) -> Self {
        Self {
            backend,
            spec,
            cancel: AtomicBool::new(false),
            client: Mutex::new(None),
            parts: Mutex::new(Parts {
                root: None,
                compositor: None,
                display: None,
                sandbox: None,
                contained: true,
            }),
            finished: Mutex::new(false),
            finished_cv: Condvar::new(),
        }
    }

    pub fn spec(&self) -> &RealmSpec {
        &self.spec
    }

    /// Asks a running start to give up at its next check.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// Marks the create call that owns this runtime as done.
    pub fn mark_finished(&self) {
        *lock(&self.finished) = true;
        self.finished_cv.notify_all();
    }

    pub fn wait_finished(&self) {
        let mut done = lock(&self.finished);
        while !*done {
            done = self
                .finished_cv
                .wait(done)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Starts every component in order. `on_phase(Starting)` may refuse, in
    /// which case startup stops. On any failure `on_phase(CleaningUp)` runs
    /// before the reverse teardown.
    pub fn start(
        &self,
        on_phase: &dyn Fn(Phase) -> Result<(), ProtocolError>,
    ) -> Result<(), StartFailure> {
        let result = self.start_steps(on_phase);
        result.map_err(|step| {
            let _ = on_phase(Phase::CleaningUp);
            if !step.contained {
                lock(&self.parts).contained = false;
            }
            StartFailure {
                error: step.error,
                teardown: self.teardown(false),
            }
        })
    }

    fn check_cancel(&self) -> Result<(), StepError> {
        if self.is_cancelled() {
            Err(StepError::contained("startup cancelled by stop"))
        } else {
            Ok(())
        }
    }

    fn start_steps(
        &self,
        on_phase: &dyn Fn(Phase) -> Result<(), ProtocolError>,
    ) -> Result<(), StepError> {
        let b = &*self.backend;
        let spec = &self.spec;
        let cancel = &self.cancel;
        self.check_cancel()?;
        let root = b.prepare(spec)?;
        let mut parts = lock(&self.parts);
        let Parts {
            root: root_slot,
            compositor: compositor_slot,
            display: display_slot,
            sandbox: sandbox_slot,
            ..
        } = &mut *parts;
        let root = &*root_slot.insert(root);
        self.check_cancel()?;
        on_phase(Phase::Starting)?;
        let compositor = b.start_compositor(spec, root, cancel)?;
        let compositor = &*compositor_slot.insert(compositor);
        self.check_cancel()?;
        let display = b.filter_display(spec, root, compositor, cancel)?;
        let display = &*display_slot.insert(display);
        self.check_cancel()?;
        let sandbox = b.start_sandbox(spec, root, display)?;
        let sandbox = &*sandbox_slot.insert(sandbox);
        self.check_cancel()?;
        let client = b.connect_init(spec, root, sandbox, cancel)?;
        *lock(&self.client) = Some(Arc::new(client));
        drop(parts);
        self.check_cancel()
    }

    /// Stops everything that exists, in reverse order. `graceful` first
    /// asks realm-init to stop. The root is removed only when every stop
    /// step proved its processes gone. Safe to call more than once.
    pub fn teardown(&self, graceful: bool) -> Result<(), String> {
        let b = &*self.backend;
        let client = lock(&self.client).take();
        let init_stopped = graceful && client.as_ref().is_some_and(|c| c.stop().is_ok());
        let mut parts = lock(&self.parts);
        let mut errors = Vec::new();
        if let Some(sandbox) = parts.sandbox.take() {
            if let Err(err) = b.stop_sandbox(sandbox, init_stopped) {
                errors.push(format!("sandbox: {err}"));
                parts.contained = false;
            }
        }
        drop(client);
        if let Some(display) = parts.display.take() {
            if let Err(err) = b.revoke_display(display) {
                errors.push(format!("display: {err}"));
            }
        }
        if let Some(compositor) = parts.compositor.take() {
            if let Err(err) = b.stop_compositor(compositor) {
                errors.push(format!("compositor: {err}"));
                parts.contained = false;
            }
        }
        if let Some(root) = parts.root.take() {
            if parts.contained {
                if let Err(err) = b.remove_root(root) {
                    errors.push(format!("root: {err}"));
                }
            } else {
                // Its processes may still use it; it stays for a human.
                errors.push("owned root kept because teardown was not proven".into());
            }
        } else if !parts.contained {
            errors.push("a started process was not proven gone".into());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn client(&self) -> Result<Arc<B::Client>, ProtocolError> {
        lock(&self.client)
            .clone()
            .ok_or_else(|| internal("realm-init is not connected"))
    }

    pub fn exec(&self, exec: &ExecRequest) -> Result<ExecResult, ProtocolError> {
        self.client()?.exec(exec)
    }

    pub fn launch(&self, launch: &LaunchRequest) -> Result<u32, ProtocolError> {
        self.client()?.launch(launch)
    }

    pub fn windows(&self) -> Result<Vec<WindowInfo>, ProtocolError> {
        let parts = lock(&self.parts);
        let compositor = parts
            .compositor
            .as_ref()
            .ok_or_else(|| internal("nested compositor is not running"))?;
        self.backend.windows(compositor)
    }

    pub fn capture(&self) -> Result<CaptureResult, ProtocolError> {
        let parts = lock(&self.parts);
        let compositor = parts
            .compositor
            .as_ref()
            .ok_or_else(|| internal("nested compositor is not running"))?;
        self.backend.capture(&self.spec, compositor)
    }

    pub fn click(&self, x: u32, y: u32, button: MouseButton) -> Result<(), ProtocolError> {
        let parts = lock(&self.parts);
        let compositor = parts
            .compositor
            .as_ref()
            .ok_or_else(|| internal("nested compositor is not running"))?;
        self.backend.click(compositor, x, y, button)
    }

    pub fn type_text(&self, text: &str) -> Result<(), ProtocolError> {
        let parts = lock(&self.parts);
        let compositor = parts
            .compositor
            .as_ref()
            .ok_or_else(|| internal("nested compositor is not running"))?;
        self.backend.type_text(compositor, text)
    }

    pub fn press_key(&self, chord: &KeyChord) -> Result<(), ProtocolError> {
        let parts = lock(&self.parts);
        let compositor = parts
            .compositor
            .as_ref()
            .ok_or_else(|| internal("nested compositor is not running"))?;
        self.backend.press_key(compositor, chord)
    }

    pub fn ctl_query(&self, query: Query) -> Result<serde_json::Value, ProtocolError> {
        let parts = lock(&self.parts);
        let compositor = parts
            .compositor
            .as_ref()
            .ok_or_else(|| internal("nested compositor is not running"))?;
        self.backend.ctl_query(compositor, query)
    }

    pub fn ctl_command(&self, command: &NestedCommand) -> Result<String, ProtocolError> {
        let parts = lock(&self.parts);
        let compositor = parts
            .compositor
            .as_ref()
            .ok_or_else(|| internal("nested compositor is not running"))?;
        self.backend.ctl_command(compositor, command)
    }

    pub fn set_peek(&self, visible: bool) -> Result<(), ProtocolError> {
        let parts = lock(&self.parts);
        let compositor = parts
            .compositor
            .as_ref()
            .ok_or_else(|| internal("nested compositor is not running"))?;
        self.backend.set_peek(&self.spec, compositor, visible)
    }
}

impl<B: Backend> Drop for RealmRuntime<B> {
    fn drop(&mut self) {
        let parts = lock(&self.parts);
        let idle = parts.root.is_none()
            && parts.compositor.is_none()
            && parts.display.is_none()
            && parts.sandbox.is_none();
        drop(parts);
        if !idle {
            if let Err(err) = self.teardown(false) {
                eprintln!("mini-hypr: realm {} cleanup: {err}", self.spec.realm);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Host backend

/// Host facts the production backend needs. Every path is canonical and
/// checked; the nested compositor renders in software unless a caller
/// selects the approved NVIDIA bundle with [`HostConfig::with_compositor_gpu`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostConfig {
    runtime_dir: PathBuf,
    home: PathBuf,
    host_wayland: PathBuf,
    realm_init: PathBuf,
    compositor_gpu: CompositorGpu,
}

fn is_socket(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// A directory owned by this user with no group or other access.
pub fn check_private_dir(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
        return Err(format!("{} is not a private directory", path.display()));
    }
    Ok(())
}

/// `path` itself, required to be absolute and already canonical, so no
/// symlink or `..` can make it alias another directory.
fn canonical_dir(name: &str, path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("{name} must be absolute"));
    }
    let canonical = fs::canonicalize(path).map_err(|e| format!("{name}: {e}"))?;
    if canonical.as_os_str() != path.as_os_str() {
        return Err(format!("{name} must be a canonical path without symlinks"));
    }
    if !fs::symlink_metadata(&canonical).is_ok_and(|m| m.is_dir()) {
        return Err(format!("{name} is not a directory"));
    }
    Ok(canonical)
}

impl HostConfig {
    /// Reads `XDG_RUNTIME_DIR`, `HOME` and `WAYLAND_DISPLAY`; realm-init is
    /// expected next to the running executable. Software compositor.
    pub fn from_env() -> Result<Self, String> {
        let runtime_dir =
            PathBuf::from(env::var_os("XDG_RUNTIME_DIR").ok_or("XDG_RUNTIME_DIR is not set")?);
        let home = PathBuf::from(env::var_os("HOME").ok_or("HOME is not set")?);
        let display = env::var("WAYLAND_DISPLAY").map_err(|_| "WAYLAND_DISPLAY is not set")?;
        let exe = env::current_exe().map_err(|e| format!("current executable: {e}"))?;
        let realm_init = exe
            .parent()
            .ok_or("current executable has no directory")?
            .join("realm-init");
        Self::new(runtime_dir, home, &display, realm_init)
    }

    /// Validates the host paths. `runtime_dir` must be a canonical private
    /// directory of this user and `home` a canonical directory of this user
    /// that others cannot write; neither may contain the other. Software
    /// compositor.
    pub fn new(
        runtime_dir: PathBuf,
        home: PathBuf,
        wayland_display: &str,
        realm_init: PathBuf,
    ) -> Result<Self, String> {
        let runtime_dir = canonical_dir("XDG_RUNTIME_DIR", &runtime_dir)?;
        check_private_dir(&runtime_dir)?;
        let home = canonical_dir("HOME", &home)?;
        let meta = fs::symlink_metadata(&home).map_err(|e| format!("HOME: {e}"))?;
        if meta.uid() != uid() || meta.mode() & 0o022 != 0 {
            return Err("HOME is not owned by this user or is writable by others".into());
        }
        if runtime_dir.starts_with(&home) || home.starts_with(&runtime_dir) {
            return Err("HOME and XDG_RUNTIME_DIR overlap".into());
        }
        if !realm_init.is_absolute() {
            return Err("realm-init path must be absolute".into());
        }
        if wayland_display.is_empty()
            || wayland_display.contains('/')
            || wayland_display.starts_with('.')
        {
            return Err("WAYLAND_DISPLAY must be a socket name in XDG_RUNTIME_DIR".into());
        }
        let host_wayland = runtime_dir.join(wayland_display);
        check_socket_path(&host_wayland)?;
        if !is_socket(&host_wayland) {
            return Err("WAYLAND_DISPLAY is not a socket".into());
        }
        Ok(Self {
            runtime_dir,
            home,
            host_wayland,
            realm_init,
            compositor_gpu: CompositorGpu::Software,
        })
    }

    /// The explicit opt-in for compositor GPU access, such as the
    /// user-approved NVIDIA render bundle.
    pub fn with_compositor_gpu(mut self, gpu: CompositorGpu) -> Self {
        self.compositor_gpu = gpu;
        self
    }

    /// Canonical host `XDG_RUNTIME_DIR`.
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    /// Canonical host home.
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// Host Wayland socket the nested compositor shows its window on.
    pub fn host_wayland(&self) -> &Path {
        &self.host_wayland
    }

    /// Built realm-init binary that is copied into each realm.
    pub fn realm_init(&self) -> &Path {
        &self.realm_init
    }

    pub fn compositor_gpu(&self) -> CompositorGpu {
        self.compositor_gpu
    }
}

fn random_suffix() -> io::Result<String> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 6];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes
        .iter()
        .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
        .collect())
}

/// A mode-0700 directory `mhXXXXXX` created by this process. It is removed
/// only while the path still names the directory created, identified by
/// device and inode. It is never removed on drop.
#[derive(Debug)]
pub struct OwnedRoot {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl OwnedRoot {
    pub fn create(parent: &Path) -> Result<Self, String> {
        for _ in 0..8 {
            let name = random_suffix().map_err(|e| format!("read /dev/urandom: {e}"))?;
            let path = parent.join(format!("mh{name}"));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let meta =
                        fs::symlink_metadata(&path).map_err(|e| format!("stat owned root: {e}"))?;
                    let root = Self {
                        path,
                        dev: meta.dev(),
                        ino: meta.ino(),
                    };
                    if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o7777 != 0o700 {
                        return Err(format!(
                            "owned root has mode {:o}, expected 700",
                            meta.mode() & 0o7777
                        ));
                    }
                    return Ok(root);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(format!("create owned root: {err}")),
            }
        }
        Err("could not pick an unused owned root name".into())
    }

    /// The layout a root at `path` would have, without creating anything.
    /// Its `remove` refuses any existing directory.
    pub fn preview(path: PathBuf) -> Self {
        Self {
            path,
            dev: u64::MAX,
            ino: u64::MAX,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Nested compositor `XDG_RUNTIME_DIR`.
    pub fn compositor_runtime(&self) -> PathBuf {
        self.path.join("r")
    }
    pub fn compositor_home(&self) -> PathBuf {
        self.path.join("home")
    }
    pub fn config(&self) -> PathBuf {
        self.path.join("cfg/realm.lua")
    }
    pub fn resolv_conf(&self) -> PathBuf {
        self.path.join("cfg/resolv.conf")
    }
    pub fn parent_sink_socket(&self) -> PathBuf {
        self.path.join("ps/wayland-0")
    }
    pub fn compositor_files(&self) -> CompositorFiles {
        CompositorFiles {
            log: self.path.join("compositor.log"),
            verify_out: self.path.join("verify.out"),
            verify_err: self.path.join("verify.err"),
        }
    }
    pub fn filtered_socket(&self) -> PathBuf {
        self.path.join("wl/wayland-0")
    }
    pub fn agent_home(&self) -> PathBuf {
        self.path.join("ah")
    }
    pub fn agent_runtime(&self) -> PathBuf {
        self.path.join("ar")
    }
    pub fn control(&self) -> PathBuf {
        self.path.join("ctl")
    }
    pub fn control_socket(&self) -> PathBuf {
        self.control().join("realm-init.sock")
    }
    pub fn realm_init(&self) -> PathBuf {
        self.path.join("bin/realm-init")
    }
    pub fn sandbox_log(&self) -> PathBuf {
        self.path.join("sandbox.log")
    }

    /// Creates the private layout, the config copy and the realm-init copy.
    pub fn populate(&self, realm_init: &Path, workspace: &Path) -> Result<(), String> {
        for dir in ["r", "home", "cfg", "ps", "wl", "ah", "ar", "ctl", "bin"] {
            DirBuilder::new()
                .mode(0o700)
                .create(self.path.join(dir))
                .map_err(|e| format!("create {dir}: {e}"))?;
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.config())
            .and_then(|mut f| f.write_all(REALM_CONFIG.as_bytes()))
            .map_err(|e| format!("write realm config: {e}"))?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.resolv_conf())
            .and_then(|mut f| f.write_all(format!("nameserver {SANDBOX_DNS_IP}\n").as_bytes()))
            .map_err(|e| format!("write realm resolv.conf: {e}"))?;
        install_realm_init(realm_init, &self.realm_init(), workspace)?;
        fs::set_permissions(self.path.join("bin"), fs::Permissions::from_mode(0o500))
            .map_err(|e| format!("seal bin: {e}"))
    }

    fn still_ours(&self) -> Result<bool, String> {
        match fs::symlink_metadata(&self.path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(format!("stat owned root: {err}")),
            Ok(meta) if meta.is_dir() && (meta.dev(), meta.ino()) == (self.dev, self.ino) => {
                Ok(true)
            }
            Ok(_) => Err("owned root path no longer names the created directory".into()),
        }
    }

    /// Removes the tree after re-checking its identity. Directories the
    /// sandbox made read-only are made writable first; symlinks are never
    /// followed.
    pub fn remove(self) -> Result<(), String> {
        if !self.still_ours()? {
            return Ok(());
        }
        let mut pending = vec![self.path.clone()];
        let mut seen = 0usize;
        while let Some(dir) = pending.pop() {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("unlock {}: {e}", crate::redact_path(&dir)))?;
            for entry in fs::read_dir(&dir).map_err(|e| format!("list owned root: {e}"))? {
                seen += 1;
                if seen > MAX_ROOT_ENTRIES {
                    return Err("owned root has too many entries".into());
                }
                let entry = entry.map_err(|e| format!("list owned root: {e}"))?;
                let meta = fs::symlink_metadata(entry.path())
                    .map_err(|e| format!("stat owned entry: {e}"))?;
                if meta.is_dir() && meta.uid() == uid() {
                    pending.push(entry.path());
                }
            }
        }
        if !self.still_ours()? {
            return Err("owned root changed during removal".into());
        }
        fs::remove_dir_all(&self.path).map_err(|e| format!("remove owned root: {e}"))
    }
}

/// Copies the realm-init binary as a new mode-0500 file. The source must
/// be a regular file owned by root or this user, not writable by others and
/// not inside the workspace. Nothing from the workspace is ever executed.
pub fn install_realm_init(source: &Path, dest: &Path, workspace: &Path) -> Result<(), String> {
    let canonical =
        fs::canonicalize(source).map_err(|e| format!("resolve realm-init binary: {e}"))?;
    if canonical.starts_with(workspace) {
        return Err("realm-init binary is inside the workspace".into());
    }
    let linked = fs::symlink_metadata(&canonical).map_err(|e| format!("stat realm-init: {e}"))?;
    let mut file = File::open(&canonical).map_err(|e| format!("open realm-init: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat realm-init: {e}"))?;
    if (meta.dev(), meta.ino()) != (linked.dev(), linked.ino())
        || !meta.is_file()
        || (meta.uid() != 0 && meta.uid() != uid())
        || meta.mode() & 0o022 != 0
        || meta.mode() & 0o100 == 0
        || meta.len() > MAX_REALM_INIT_BYTES
    {
        return Err("realm-init binary is not a trusted executable file".into());
    }
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(dest)
        .map_err(|e| format!("create realm-init copy: {e}"))?;
    let copied = io::copy(&mut (&mut file).take(meta.len() + 1), &mut out)
        .map_err(|e| format!("copy realm-init: {e}"))?;
    out.sync_all()
        .map_err(|e| format!("sync realm-init copy: {e}"))?;
    let written = out
        .metadata()
        .map_err(|e| format!("stat realm-init copy: {e}"))?;
    if copied != meta.len() || written.len() != meta.len() || written.mode() & 0o7777 != 0o500 {
        return Err("realm-init copy does not match its source".into());
    }
    Ok(())
}

/// Canonical workspace: an existing directory that neither covers nor sits
/// inside the host runtime dir, does not cover the host home, and is not the
/// host Hyprland config tree (which the compositor reloads and can exec).
pub fn resolve_workspace(
    workspace: &Path,
    host_home: &Path,
    host_runtime: &Path,
) -> Result<PathBuf, String> {
    let canonical = fs::canonicalize(workspace).map_err(|e| format!("workspace: {e}"))?;
    if !fs::metadata(&canonical).is_ok_and(|m| m.is_dir()) {
        return Err("workspace is not a directory".into());
    }
    if canonical.starts_with(host_runtime) || host_runtime.starts_with(&canonical) {
        return Err("workspace overlaps the host runtime directory".into());
    }
    if host_home.starts_with(&canonical) {
        return Err("workspace covers the host home directory".into());
    }
    for name in [".config/hypr", ".config/hyprland"] {
        let forbidden = host_home.join(name);
        if canonical == forbidden
            || canonical.starts_with(&forbidden)
            || forbidden.starts_with(&canonical)
        {
            return Err("workspace overlaps the host Hyprland config directory".into());
        }
    }
    Ok(canonical)
}

#[derive(Debug, Clone)]
struct Binaries {
    bwrap: PathBuf,
    hyprland: PathBuf,
}

fn binaries() -> Result<Binaries, String> {
    // Resolution check only; the literal path stays in the argv.
    nested_compositor::system_binary(PASTA)?;
    Ok(Binaries {
        bwrap: nested_compositor::system_binary(BWRAP)?,
        hyprland: nested_compositor::system_binary(HYPRLAND)?,
    })
}

/// Pasta cannot create a private NAT namespace without this node. Checked
/// before any compositor, scope or owned root is created.
pub fn require_tun() -> Result<(), String> {
    verify_tun_path(Path::new(TUN_PATH))
}

fn verify_tun_path(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|_| {
        format!(
            "{} is missing; Pasta NAT needs a kernel with CONFIG_TUN",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!("{} must not be a symlink", path.display()));
    }
    if !meta.file_type().is_char_device() {
        return Err(format!("{} is not a character device", path.display()));
    }
    let (major, minor) = compositor_sandbox::dev_major_minor(meta.rdev());
    if (major, minor) != (MISC_MAJOR, TUN_MINOR) {
        return Err(format!(
            "{} has unexpected device numbers {major}:{minor}, expected {MISC_MAJOR}:{TUN_MINOR}",
            path.display()
        ));
    }
    Ok(())
}

fn pasta_nat_unavailable(message: String) -> StepError {
    StepError {
        error: ProtocolError::FeatureUnavailable {
            feature: "pasta_nat".into(),
            message,
        },
        contained: true,
    }
}

/// Everything `prepare` produced.
pub struct HostRoot {
    dir: OwnedRoot,
    bins: Binaries,
    render_node: Option<VerifiedRenderNode>,
    nvidia_bundle: Option<NvidiaBundle>,
    baseline: BTreeSet<u32>,
}

impl HostRoot {
    pub fn dir(&self) -> &OwnedRoot {
        &self.dir
    }

    /// Hyprland PIDs that existed before this realm.
    pub fn baseline(&self) -> &BTreeSet<u32> {
        &self.baseline
    }
}

pub type HostClient = ControlClient<ScopeProcess>;

pub struct HostBackend {
    config: HostConfig,
    systemd: Arc<HostSystemd>,
    cgroups: Arc<HostCgroups>,
}

impl HostBackend {
    pub fn new(config: HostConfig) -> Self {
        let systemd = Arc::new(HostSystemd::new(config.runtime_dir().to_owned()));
        Self {
            config,
            systemd,
            cgroups: Arc::new(HostCgroups),
        }
    }

    pub fn config(&self) -> &HostConfig {
        &self.config
    }

    /// The agent sandbox plan for `spec` inside `root` with the filtered
    /// socket at `wayland_socket`.
    pub fn sandbox_plan(
        &self,
        spec: &RealmSpec,
        root: &OwnedRoot,
        bwrap: &Path,
        wayland_socket: &Path,
    ) -> Result<AgentSandboxPlan, ProtocolError> {
        let paths = AgentSandboxPaths {
            host_home: self.config.home().to_owned(),
            host_runtime_dir: self.config.runtime_dir().to_owned(),
            bwrap: bwrap.to_owned(),
            pasta: PathBuf::from(PASTA),
            workspace: spec.workspace.clone(),
            realm_init: root.realm_init(),
            home: root.agent_home(),
            runtime: root.agent_runtime(),
            control: root.control(),
            wayland_socket: wayland_socket.to_owned(),
        };
        AgentSandboxPlan::new(&spec.realm, paths, &spec.options).map_err(|err| match err {
            AgentSandboxError::FeatureUnavailable { feature } => feature_unavailable(feature),
            other => internal(other.to_string()),
        })
    }

    /// The compositor wrapper inputs for `root`. Uses the realm's private
    /// in-process null Wayland sink (`ps/wayland-0`) so the nested compositor
    /// never connects to or creates windows on the user's host Hyprland.
    fn sandbox_inputs(&self, root: &HostRoot) -> SandboxInputs {
        SandboxInputs {
            bwrap: root.bins.bwrap.clone(),
            hyprland: root.bins.hyprland.clone(),
            runtime: root.dir.compositor_runtime(),
            home: root.dir.compositor_home(),
            config: root.dir.config(),
            host_wayland: root.dir.parent_sink_socket(),
            render_node: root.render_node.clone(),
            nvidia_bundle: root.nvidia_bundle.clone(),
        }
    }

    /// Every argv a realm start would run, built from a placeholder root.
    /// Reads host facts only; creates and runs nothing.
    pub fn preview(&self, spec: &RealmSpec) -> Result<Vec<(&'static str, Vec<OsString>)>, String> {
        check_features(&spec.options).map_err(|e| e.to_string())?;
        let bins = binaries()?;
        let (render_node, nvidia_bundle) = self.config.compositor_gpu().verify()?;
        let root = HostRoot {
            dir: OwnedRoot::preview(self.config.runtime_dir().join("mhXXXXXX")),
            bins,
            render_node,
            nvidia_bundle,
            baseline: BTreeSet::new(),
        };
        let mut plans = Vec::new();
        for (name, invocation) in [
            ("compositor_verify_config", Invocation::VerifyConfig),
            ("compositor_run", Invocation::Run),
        ] {
            let plan = SandboxPlan::new(&self.sandbox_inputs(&root), invocation)
                .map_err(|e| e.to_string())?;
            let mut argv = vec![plan.program().as_os_str().to_owned()];
            argv.extend(plan.args().iter().cloned());
            plans.push((name, argv));
        }
        let sandbox = self
            .sandbox_plan(
                spec,
                &root.dir,
                &root.bins.bwrap,
                &root.dir.filtered_socket(),
            )
            .map_err(|e| e.to_string())?;
        let scope = ScopePlan::new(&spec.realm, &spec.options.limits).map_err(|e| e.to_string())?;
        plans.push(("agent_scope", run_argv(&scope, &sandbox.argv())?));
        let unit = ScopeUnit::of(&scope).map_err(|e| e.to_string())?;
        for (name, op) in [
            ("scope_show", SystemctlOp::Show),
            ("scope_term", SystemctlOp::Kill(KillSignal::Term)),
            ("scope_kill", SystemctlOp::Kill(KillSignal::Kill)),
            ("scope_stop", SystemctlOp::Stop),
        ] {
            plans.push((name, systemctl_argv(op, &unit)));
        }
        Ok(plans)
    }

    fn populate(&self, spec: &RealmSpec, dir: &OwnedRoot) -> Result<(), String> {
        if !runtime_dir_fits(&dir.compositor_runtime()) {
            return Err("owned runtime path is too long for Hyprland sockets".into());
        }
        check_socket_path(&dir.filtered_socket())?;
        check_socket_path(&dir.control_socket())?;
        dir.populate(self.config.realm_init(), &spec.workspace)
    }
}

impl Backend for HostBackend {
    type Root = HostRoot;
    type Compositor = NestedCompositor;
    type Display = DisplayFilter;
    type Sandbox = Arc<ScopeProcess>;
    type Client = HostClient;

    fn resolve_workspace(&self, workspace: &Path) -> Result<PathBuf, ProtocolError> {
        resolve_workspace(workspace, self.config.home(), self.config.runtime_dir())
            .map_err(internal)
    }

    fn prepare(&self, spec: &RealmSpec) -> Result<HostRoot, StepError> {
        check_features(&spec.options)?;
        require_tun().map_err(pasta_nat_unavailable)?;
        let bins = binaries().map_err(StepError::contained)?;
        let (render_node, nvidia_bundle) = self
            .config
            .compositor_gpu
            .verify()
            .map_err(|e| StepError::contained(format!("compositor GPU: {e}")))?;
        nested_compositor::validate_config(REALM_CONFIG)
            .map_err(|found| StepError::contained(format!("realm config: {found:?}")))?;
        check_private_dir(self.config.runtime_dir()).map_err(StepError::contained)?;
        let baseline = nested_compositor::hyprland_pids();
        let dir = OwnedRoot::create(self.config.runtime_dir()).map_err(StepError::contained)?;
        if let Err(err) = self.populate(spec, &dir) {
            let removed = dir.remove().err().map(|e| format!("; {e}"));
            return Err(StepError::contained(format!(
                "prepare owned root: {err}{}",
                removed.unwrap_or_default()
            )));
        }
        Ok(HostRoot {
            dir,
            bins,
            render_node,
            nvidia_bundle,
            baseline,
        })
    }

    fn start_compositor(
        &self,
        _spec: &RealmSpec,
        root: &HostRoot,
        cancel: &AtomicBool,
    ) -> Result<NestedCompositor, StepError> {
        let dmabuf = DmabufInfo::probe_or_fallback(
            self.config.host_wayland(),
            root.render_node.as_ref().map(|n| n.path()),
        );
        let parent_sink = ParentSink::start(root.dir.parent_sink_socket(), dmabuf)
            .map_err(|e| StepError::contained(format!("parent wayland sink: {e}")))?;
        NestedCompositor::start_with_sink(
            &self.sandbox_inputs(root),
            &root.dir.compositor_files(),
            root.baseline.clone(),
            cancel,
            Some(parent_sink),
        )
        .map_err(|f| StepError {
            error: internal(format!("nested compositor: {}", f.message)),
            contained: f.contained,
        })
    }

    fn filter_display(
        &self,
        spec: &RealmSpec,
        root: &HostRoot,
        compositor: &NestedCompositor,
        cancel: &AtomicBool,
    ) -> Result<DisplayFilter, StepError> {
        DisplayFilter::create(
            &compositor.wayland_socket(),
            &root.dir.filtered_socket(),
            SANDBOX_APP_ID,
            spec.realm.as_str(),
            cancel,
        )
        .map_err(|e| StepError::contained(format!("display filter: {e}")))
    }

    fn start_sandbox(
        &self,
        spec: &RealmSpec,
        root: &HostRoot,
        display: &DisplayFilter,
    ) -> Result<Arc<ScopeProcess>, StepError> {
        let plan = self.sandbox_plan(spec, &root.dir, &root.bins.bwrap, display.path())?;
        let scope = ScopePlan::new(&spec.realm, &spec.options.limits)
            .map_err(|e| StepError::contained(e.to_string()))?;
        let log = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.dir.sandbox_log())
            .map_err(|e| StepError::contained(format!("open sandbox log: {e}")))?;
        let argv = plan.argv_with_dns(SANDBOX_DNS_IP, &root.dir.resolv_conf());
        ScopeProcess::start(
            &scope,
            &argv,
            self.systemd.as_ref(),
            self.systemd.clone(),
            self.cgroups.clone(),
            log,
            SCOPE_CONFIRM_TIMEOUT,
        )
        .map(Arc::new)
        .map_err(|e| StepError {
            error: internal(format!("agent scope: {}", e.message)),
            contained: e.contained,
        })
    }

    fn connect_init(
        &self,
        spec: &RealmSpec,
        root: &HostRoot,
        sandbox: &Arc<ScopeProcess>,
        cancel: &AtomicBool,
    ) -> Result<HostClient, StepError> {
        let socket = root.dir.control_socket();
        let client = ControlClient::new(socket.clone(), spec.realm.clone(), sandbox.clone());
        let deadline = Instant::now() + INIT_SOCKET_TIMEOUT;
        let mut last = "control socket did not appear".to_owned();
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(StepError::contained("startup cancelled by stop"));
            }
            if sandbox.wait_exit(Duration::ZERO).is_some() {
                return Err(StepError::contained("agent sandbox exited during startup"));
            }
            if is_socket(&socket) {
                match client.verify_peer() {
                    Ok(_) => return Ok(client),
                    Err(err) => last = err.to_string(),
                }
            }
            if Instant::now() >= deadline {
                return Err(StepError::contained(format!("realm-init: {last}")));
            }
            thread::sleep(POLL);
        }
    }

    fn stop_sandbox(&self, sandbox: Arc<ScopeProcess>, init_stopped: bool) -> Result<(), String> {
        if init_stopped {
            sandbox.wait_exit(POST_STOP_WAIT);
        }
        sandbox.terminate(KILL_GRACE)
    }

    fn revoke_display(&self, display: DisplayFilter) -> Result<(), String> {
        display.revoke()
    }

    fn stop_compositor(&self, compositor: NestedCompositor) -> Result<(), String> {
        compositor.terminate()
    }

    fn remove_root(&self, root: HostRoot) -> Result<(), String> {
        root.dir.remove()
    }

    fn windows(&self, compositor: &NestedCompositor) -> Result<Vec<WindowInfo>, ProtocolError> {
        let raw = compositor
            .query(Query::Clients)
            .map_err(|e| internal(format!("query nested windows: {e}")))?;
        hypr_ipc::parse_window_infos(&raw)
            .map_err(|e| internal(format!("parse nested windows: {e}")))
    }

    fn capture(
        &self,
        spec: &RealmSpec,
        compositor: &NestedCompositor,
    ) -> Result<CaptureResult, ProtocolError> {
        let state_home = capture::resolve_state_home(self.config.home());
        capture::capture_output_png(&compositor.wayland_socket(), &state_home, &spec.realm)
            .map_err(|e| internal(format!("capture realm: {e}")))
    }

    fn click(
        &self,
        compositor: &NestedCompositor,
        x: u32,
        y: u32,
        button: MouseButton,
    ) -> Result<(), ProtocolError> {
        let (extent_w, extent_h) = compositor
            .query(Query::Monitors)
            .ok()
            .and_then(|v| hypr_ipc::parse_monitors(&v).ok())
            .and_then(|monitors| {
                monitors
                    .iter()
                    .find(|m| m.name == HEADLESS_OUTPUT && !m.disabled)
                    .or_else(|| monitors.iter().find(|m| !m.disabled))
                    .map(|m| (m.width, m.height))
            })
            .unwrap_or((HEADLESS_WIDTH, HEADLESS_HEIGHT));
        compositor
            .click(x, y, extent_w, extent_h, button)
            .map_err(|e| internal(format!("virtual click: {e}")))
    }

    fn type_text(&self, compositor: &NestedCompositor, text: &str) -> Result<(), ProtocolError> {
        compositor
            .type_text(text)
            .map_err(|e| internal(format!("virtual type: {e}")))
    }

    fn press_key(
        &self,
        compositor: &NestedCompositor,
        chord: &KeyChord,
    ) -> Result<(), ProtocolError> {
        compositor
            .press_key(chord)
            .map_err(|e| internal(format!("virtual key: {e}")))
    }

    fn ctl_query(
        &self,
        compositor: &NestedCompositor,
        query: Query,
    ) -> Result<serde_json::Value, ProtocolError> {
        compositor
            .query(query)
            .map_err(|e| internal(format!("nested query: {e}")))
    }

    fn ctl_command(
        &self,
        compositor: &NestedCompositor,
        command: &NestedCommand,
    ) -> Result<String, ProtocolError> {
        compositor
            .send_command(command)
            .map_err(|e| internal(format!("nested command: {e}")))
    }

    fn set_peek(
        &self,
        spec: &RealmSpec,
        compositor: &NestedCompositor,
        visible: bool,
    ) -> Result<(), ProtocolError> {
        compositor
            .set_peek(self.config.host_wayland(), &spec.realm, visible)
            .map_err(|e| internal(format!("peek toggle: {e}")))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::protocol::ValidationError;
    use std::collections::BTreeMap;
    use std::sync::mpsc;

    /// Records every backend step; fails or blocks where told to.
    #[derive(Default)]
    pub(crate) struct FakeBackend {
        pub log: Mutex<Vec<String>>,
        pub fail_at: Mutex<BTreeMap<&'static str, StepError>>,
        pub stop_fail: Mutex<BTreeMap<&'static str, String>>,
        /// A step that reports it started and then waits for cancel.
        pub block_at: Mutex<Option<(&'static str, mpsc::Sender<()>)>>,
        pub init_stop: Mutex<Option<ProtocolError>>,
        pub exec_reply: Mutex<Option<Result<ExecResult, ProtocolError>>>,
    }

    impl FakeBackend {
        pub fn log(&self) -> Vec<String> {
            lock(&self.log).clone()
        }

        fn step(&self, name: &'static str, cancel: Option<&AtomicBool>) -> Result<(), StepError> {
            lock(&self.log).push(name.to_owned());
            let blocked = lock(&self.block_at)
                .as_ref()
                .filter(|(at, _)| *at == name)
                .map(|(_, tx)| tx.clone());
            if let (Some(tx), Some(cancel)) = (blocked, cancel) {
                let _ = tx.send(());
                while !cancel.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(5));
                }
                return Err(StepError::contained("startup cancelled by stop"));
            }
            match lock(&self.fail_at).get(name) {
                Some(err) => Err(err.clone()),
                None => Ok(()),
            }
        }

        fn stop(&self, name: &'static str) -> Result<(), String> {
            lock(&self.log).push(name.to_owned());
            lock(&self.stop_fail)
                .get(name)
                .map_or(Ok(()), |e| Err(e.clone()))
        }
    }

    pub(crate) struct FakeClient(pub Arc<FakeBackend>);

    impl InitClient for FakeClient {
        fn exec(&self, exec: &ExecRequest) -> Result<ExecResult, ProtocolError> {
            lock(&self.0.log).push(format!("exec {}", exec.argv.join(" ")));
            lock(&self.0.exec_reply)
                .clone()
                .unwrap_or_else(|| Err(internal("no reply")))
        }

        fn launch(&self, launch: &LaunchRequest) -> Result<u32, ProtocolError> {
            lock(&self.0.log).push(format!("launch {}", launch.argv.join(" ")));
            Ok(42)
        }

        fn stop(&self) -> Result<(), ProtocolError> {
            lock(&self.0.log).push("init_stop".into());
            lock(&self.0.init_stop).clone().map_or(Ok(()), Err)
        }
    }

    /// The fake's handles; `Arc<FakeBackend>` is the backend itself.
    pub(crate) struct Shared(pub Arc<FakeBackend>);

    impl Backend for Shared {
        type Root = &'static str;
        type Compositor = &'static str;
        type Display = &'static str;
        type Sandbox = &'static str;
        type Client = FakeClient;

        fn resolve_workspace(&self, workspace: &Path) -> Result<PathBuf, ProtocolError> {
            if workspace == Path::new("/missing") {
                Err(internal(
                    "workspace: No such file or directory (os error 2)",
                ))
            } else {
                Ok(workspace.join("canonical"))
            }
        }

        fn prepare(&self, _: &RealmSpec) -> Result<&'static str, StepError> {
            self.0.step("prepare", None).map(|()| "root")
        }

        fn start_compositor(
            &self,
            _: &RealmSpec,
            root: &&'static str,
            cancel: &AtomicBool,
        ) -> Result<&'static str, StepError> {
            assert_eq!(*root, "root");
            self.0
                .step("start_compositor", Some(cancel))
                .map(|()| "compositor")
        }

        fn filter_display(
            &self,
            _: &RealmSpec,
            _: &&'static str,
            compositor: &&'static str,
            cancel: &AtomicBool,
        ) -> Result<&'static str, StepError> {
            assert_eq!(*compositor, "compositor");
            self.0
                .step("filter_display", Some(cancel))
                .map(|()| "display")
        }

        fn start_sandbox(
            &self,
            _: &RealmSpec,
            _: &&'static str,
            display: &&'static str,
        ) -> Result<&'static str, StepError> {
            assert_eq!(*display, "display");
            self.0.step("start_sandbox", None).map(|()| "sandbox")
        }

        fn connect_init(
            &self,
            _: &RealmSpec,
            _: &&'static str,
            sandbox: &&'static str,
            cancel: &AtomicBool,
        ) -> Result<FakeClient, StepError> {
            assert_eq!(*sandbox, "sandbox");
            self.0
                .step("connect_init", Some(cancel))
                .map(|()| FakeClient(self.0.clone()))
        }

        fn stop_sandbox(&self, sandbox: &'static str, init_stopped: bool) -> Result<(), String> {
            assert_eq!(sandbox, "sandbox");
            self.0.stop(if init_stopped {
                "stop_sandbox after init"
            } else {
                "stop_sandbox"
            })
        }

        fn revoke_display(&self, display: &'static str) -> Result<(), String> {
            assert_eq!(display, "display");
            self.0.stop("revoke_display")
        }

        fn stop_compositor(&self, compositor: &'static str) -> Result<(), String> {
            assert_eq!(compositor, "compositor");
            self.0.stop("stop_compositor")
        }

        fn remove_root(&self, root: &'static str) -> Result<(), String> {
            assert_eq!(root, "root");
            self.0.stop("remove_root")
        }
    }

    pub(crate) fn spec() -> RealmSpec {
        RealmSpec {
            realm: RealmId::new("dev").unwrap(),
            options: RealmOptions::default(),
            workspace: "/ws".into(),
        }
    }

    fn runtime() -> (Arc<FakeBackend>, RealmRuntime<Shared>) {
        let fake = Arc::new(FakeBackend::default());
        let rt = RealmRuntime::new(Arc::new(Shared(fake.clone())), spec());
        (fake, rt)
    }

    const START: [&str; 5] = [
        "prepare",
        "start_compositor",
        "filter_display",
        "start_sandbox",
        "connect_init",
    ];

    type Seen = Arc<Mutex<Vec<Phase>>>;

    fn phases() -> (Seen, impl Fn(Phase) -> Result<(), ProtocolError>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        (seen, move |p| {
            lock(&record).push(p);
            Ok(())
        })
    }

    #[test]
    fn start_then_graceful_teardown_runs_in_reverse() {
        let (fake, rt) = runtime();
        let (seen, on_phase) = phases();
        rt.start(&on_phase).unwrap();
        assert_eq!(*lock(&seen), [Phase::Starting]);
        assert_eq!(fake.log(), START);
        lock(&fake.log).clear();
        rt.teardown(true).unwrap();
        assert_eq!(
            fake.log(),
            [
                "init_stop",
                "stop_sandbox after init",
                "revoke_display",
                "stop_compositor",
                "remove_root"
            ]
        );
        lock(&fake.log).clear();
        rt.teardown(true).unwrap();
        assert!(fake.log().is_empty(), "teardown is idempotent");
        assert_eq!(
            rt.exec(&ExecRequest::new(vec!["true".into()])),
            Err(internal("realm-init is not connected"))
        );
    }

    #[test]
    fn unacknowledged_init_stop_still_terminates_the_scope() {
        let (fake, rt) = runtime();
        rt.start(&|_| Ok(())).unwrap();
        *lock(&fake.init_stop) = Some(internal("gone"));
        rt.teardown(true).unwrap();
        assert!(fake.log().contains(&"stop_sandbox".to_owned()));
    }

    #[test]
    fn each_failed_step_cleans_up_what_started_in_reverse() {
        let started = [
            vec![],
            vec!["remove_root"],
            vec!["stop_compositor", "remove_root"],
            vec!["revoke_display", "stop_compositor", "remove_root"],
            vec![
                "stop_sandbox",
                "revoke_display",
                "stop_compositor",
                "remove_root",
            ],
        ];
        for (i, step) in START.iter().enumerate() {
            let (fake, rt) = runtime();
            lock(&fake.fail_at).insert(step, StepError::contained(format!("{step} broke")));
            let (seen, on_phase) = phases();
            let failure = rt.start(&on_phase).unwrap_err();
            assert_eq!(failure.error, internal(format!("{step} broke")));
            assert_eq!(failure.teardown, Ok(()));
            let expected_phases = if i == 0 {
                vec![Phase::CleaningUp]
            } else {
                vec![Phase::Starting, Phase::CleaningUp]
            };
            assert_eq!(*lock(&seen), expected_phases, "{step}");
            let mut expected: Vec<&str> = START[..=i].to_vec();
            expected.extend(&started[i]);
            assert_eq!(fake.log(), expected, "{step}");
        }
    }

    #[test]
    fn uncontained_failure_keeps_the_root() {
        let (fake, rt) = runtime();
        lock(&fake.fail_at).insert(
            "start_sandbox",
            StepError::uncontained("scope child not reaped"),
        );
        let failure = rt.start(&|_| Ok(())).unwrap_err();
        assert_eq!(
            failure.teardown,
            Err("owned root kept because teardown was not proven".into())
        );
        assert_eq!(&fake.log()[4..], ["revoke_display", "stop_compositor"]);
    }

    #[test]
    fn unproven_stops_keep_the_root_but_finish_the_rest() {
        let (fake, rt) = runtime();
        rt.start(&|_| Ok(())).unwrap();
        lock(&fake.stop_fail).insert("stop_sandbox after init", "pids left".into());
        lock(&fake.log).clear();
        let err = rt.teardown(true).unwrap_err();
        assert_eq!(
            err,
            "sandbox: pids left; owned root kept because teardown was not proven"
        );
        assert_eq!(
            fake.log(),
            [
                "init_stop",
                "stop_sandbox after init",
                "revoke_display",
                "stop_compositor"
            ]
        );

        let (fake, rt) = runtime();
        rt.start(&|_| Ok(())).unwrap();
        lock(&fake.stop_fail).insert("revoke_display", "still accepts".into());
        let err = rt.teardown(true).unwrap_err();
        assert_eq!(err, "display: still accepts");
        assert_eq!(fake.log().last().unwrap(), "remove_root");
    }

    #[test]
    fn refused_starting_phase_aborts_before_processes() {
        let (fake, rt) = runtime();
        let invalid = ProtocolError::InvalidTransition {
            from: crate::protocol::RealmState::Stopping,
            to: crate::protocol::RealmState::Starting,
        };
        let refusal = invalid.clone();
        let failure = rt
            .start(&move |p| match p {
                Phase::Starting => Err(refusal.clone()),
                Phase::CleaningUp => Ok(()),
            })
            .unwrap_err();
        assert_eq!(failure.error, invalid);
        assert_eq!(fake.log(), ["prepare", "remove_root"]);
    }

    #[test]
    fn cancel_interrupts_a_blocked_step() {
        let (fake, rt) = runtime();
        let rt = Arc::new(rt);
        let (tx, rx) = mpsc::channel();
        *lock(&fake.block_at) = Some(("filter_display", tx));
        let worker = {
            let rt = rt.clone();
            thread::spawn(move || rt.start(&|_| Ok(())))
        };
        rx.recv().unwrap();
        rt.cancel();
        let failure = worker.join().unwrap().unwrap_err();
        assert_eq!(failure.error, internal("startup cancelled by stop"));
        assert_eq!(
            &fake.log()[3..],
            ["stop_compositor", "remove_root"],
            "{:?}",
            fake.log()
        );
    }

    #[test]
    fn forwarded_requests_use_the_client() {
        let (fake, rt) = runtime();
        rt.start(&|_| Ok(())).unwrap();
        let reply = Err(ProtocolError::InvalidRequest {
            detail: ValidationError::EmptyProgram,
        });
        *lock(&fake.exec_reply) = Some(reply.clone());
        assert_eq!(
            rt.exec(&ExecRequest::new(vec!["ls".into(), "-l".into()])),
            reply
        );
        let launch = LaunchRequest {
            argv: vec!["foot".into()],
            cwd: None,
            env: Default::default(),
        };
        assert_eq!(rt.launch(&launch), Ok(42));
        assert_eq!(&fake.log()[5..], ["exec ls -l", "launch foot"]);
    }

    #[test]
    fn drop_tears_down_without_init_stop() {
        let (fake, rt) = runtime();
        rt.start(&|_| Ok(())).unwrap();
        drop(rt);
        assert_eq!(
            &fake.log()[5..],
            [
                "stop_sandbox",
                "revoke_display",
                "stop_compositor",
                "remove_root"
            ]
        );
    }

    #[test]
    fn features_are_refused_with_exact_errors() {
        assert_eq!(check_features(&RealmOptions::default()), Ok(()));
        let gpu = RealmOptions {
            gpu: true,
            ..RealmOptions::default()
        };
        assert_eq!(
            check_features(&gpu),
            Err(ProtocolError::FeatureUnavailable {
                feature: "gpu".into(),
                message: "gpu is not available in the agent sandbox".into(),
            })
        );
        let x11 = RealmOptions {
            display: DisplayMode::XwaylandExperimental,
            ..RealmOptions::default()
        };
        assert!(matches!(
            check_features(&x11),
            Err(ProtocolError::FeatureUnavailable { feature, .. }) if feature == "xwayland_experimental"
        ));
    }

    #[test]
    fn tun_must_be_misc_char_10_200() {
        assert!(
            verify_tun_path(Path::new("/dev/null"))
                .unwrap_err()
                .contains("unexpected device numbers")
        );
        assert!(
            verify_tun_path(Path::new("/dev"))
                .unwrap_err()
                .contains("not a character device")
        );
        assert!(
            verify_tun_path(Path::new("/no/such/mini-hypr-tun"))
                .unwrap_err()
                .contains("is missing")
        );
        match require_tun() {
            Ok(()) => assert!(Path::new(TUN_PATH).exists()),
            Err(err) => {
                assert!(!Path::new(TUN_PATH).exists(), "{err}");
                assert!(err.contains("CONFIG_TUN"), "{err}");
            }
        }
    }

    // Host pieces that touch only temporary files --------------------------

    fn temp_dir(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("rr-{name}-{}", std::process::id()));
        if dir.exists() {
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&dir);
        }
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::canonicalize(dir).unwrap()
    }

    /// `base/rt` (private, with a `wayland-9` socket) and `base/home`.
    struct FakeHost {
        base: PathBuf,
        rt: PathBuf,
        home: PathBuf,
        _listener: std::os::unix::net::UnixListener,
    }

    impl FakeHost {
        fn new(name: &str) -> Self {
            let base = temp_dir(name);
            let (rt, home) = (base.join("rt"), base.join("home"));
            for dir in [&rt, &home] {
                DirBuilder::new().mode(0o700).create(dir).unwrap();
            }
            let listener = std::os::unix::net::UnixListener::bind(rt.join("wayland-9")).unwrap();
            Self {
                base,
                rt,
                home,
                _listener: listener,
            }
        }

        fn config(&self, rt: &Path, home: &Path) -> Result<HostConfig, String> {
            HostConfig::new(
                rt.to_owned(),
                home.to_owned(),
                "wayland-9",
                "/usr/lib/mini-hypr/realm-init".into(),
            )
        }
    }

    impl Drop for FakeHost {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.rt, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&self.home, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn fake_realm_init(dir: &Path) -> PathBuf {
        let path = dir.join("realm-init-src");
        fs::write(&path, b"\x7fELF fake").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn owned_root_layout_is_private_and_sealed() {
        let parent = temp_dir("layout");
        let source = fake_realm_init(&parent);
        let ws = temp_dir("layout-ws");
        let root = OwnedRoot::create(&parent).unwrap();
        let name = root
            .path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(name.len(), 8);
        assert!(name.starts_with("mh"));
        root.populate(&source, &ws).unwrap();
        let mode = |p: &Path| fs::symlink_metadata(p).unwrap().mode() & 0o7777;
        assert_eq!(mode(root.path()), 0o700);
        for dir in ["r", "home", "cfg", "wl", "ah", "ar", "ctl"] {
            assert_eq!(mode(&root.path().join(dir)), 0o700, "{dir}");
        }
        assert_eq!(mode(&root.path().join("bin")), 0o500);
        assert_eq!(mode(&root.realm_init()), 0o500);
        assert_eq!(fs::read(root.realm_init()).unwrap(), b"\x7fELF fake");
        assert_eq!(mode(&root.config()), 0o600);
        assert_eq!(fs::read_to_string(root.config()).unwrap(), REALM_CONFIG);
        assert!(root.control_socket().ends_with("ctl/realm-init.sock"));
        assert!(root.filtered_socket().ends_with("wl/wayland-0"));
        // A second install never replaces the copy.
        fs::set_permissions(root.path().join("bin"), fs::Permissions::from_mode(0o700)).unwrap();
        let err = install_realm_init(&source, &root.realm_init(), &ws).unwrap_err();
        assert!(err.starts_with("create realm-init copy"), "{err}");

        // Read-only dirs made by the sandbox do not block removal.
        let deep = root.agent_home().join("a/b");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("f"), b"x").unwrap();
        fs::set_permissions(&deep, fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(
            root.agent_home().join("a"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let path = root.path().to_owned();
        root.remove().unwrap();
        assert!(!path.exists());
        fs::remove_dir_all(&parent).unwrap();
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn swapped_root_is_not_removed() {
        let parent = temp_dir("swap");
        let root = OwnedRoot::create(&parent).unwrap();
        let path = root.path().to_owned();
        fs::rename(&path, parent.join("moved")).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("keep"), b"x").unwrap();
        let err = root.remove().unwrap_err();
        assert_eq!(err, "owned root path no longer names the created directory");
        assert!(path.join("keep").exists());
        fs::remove_dir_all(&parent).unwrap();

        let parent = temp_dir("gone");
        let root = OwnedRoot::create(&parent).unwrap();
        fs::remove_dir(root.path()).unwrap();
        assert_eq!(root.remove(), Ok(()));
        fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn untrusted_realm_init_sources_are_refused() {
        let dir = temp_dir("untrusted");
        let ws = temp_dir("untrusted-ws");
        let refuse = |source: &Path, workspace: &Path| {
            let dest = dir.join("copy");
            let err = install_realm_init(source, &dest, workspace).unwrap_err();
            assert!(!dest.exists());
            err
        };
        let source = fake_realm_init(&dir);
        fs::set_permissions(&source, fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(
            refuse(&source, &ws),
            "realm-init binary is not a trusted executable file"
        );
        fs::set_permissions(&source, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            refuse(&source, &ws),
            "realm-init binary is not a trusted executable file"
        );
        let inside = fake_realm_init(&ws);
        assert_eq!(
            refuse(&inside, &ws),
            "realm-init binary is inside the workspace"
        );
        // A link from outside into the workspace resolves inside it.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&inside, &link).unwrap();
        assert_eq!(
            refuse(&link, &ws),
            "realm-init binary is inside the workspace"
        );
        let sub = dir.join("sub");
        fs::create_dir(&sub).unwrap();
        assert_eq!(
            refuse(&sub, &ws),
            "realm-init binary is not a trusted executable file"
        );
        assert!(refuse(&dir.join("missing"), &ws).starts_with("resolve realm-init binary"));
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn workspace_resolution() {
        let base = temp_dir("wsres");
        let ws = base.join("ws");
        fs::create_dir(&ws).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&ws, &link).unwrap();
        let home = PathBuf::from("/home/nobody-here");
        let runtime = base.join("rt");
        fs::create_dir(&runtime).unwrap();
        let canonical = fs::canonicalize(&ws).unwrap();
        assert_eq!(resolve_workspace(&link, &home, &runtime), Ok(canonical));
        assert!(
            resolve_workspace(&base.join("missing"), &home, &runtime)
                .unwrap_err()
                .starts_with("workspace: ")
        );
        fs::write(base.join("file"), b"").unwrap();
        assert_eq!(
            resolve_workspace(&base.join("file"), &home, &runtime),
            Err("workspace is not a directory".into())
        );
        let canon_rt = fs::canonicalize(&runtime).unwrap();
        fs::create_dir(runtime.join("inner")).unwrap();
        assert_eq!(
            resolve_workspace(&runtime.join("inner"), &home, &canon_rt),
            Err("workspace overlaps the host runtime directory".into())
        );
        assert_eq!(
            resolve_workspace(&base, &home, &canon_rt),
            Err("workspace overlaps the host runtime directory".into())
        );
        assert_eq!(
            resolve_workspace(Path::new("/"), &home, Path::new("/run/user/0/x")),
            Err("workspace overlaps the host runtime directory".into())
        );
        assert_eq!(
            resolve_workspace(Path::new("/home"), &home, &canon_rt),
            Err("workspace covers the host home directory".into())
        );
        let fake_home = base.join("home");
        let hypr = fake_home.join(".config/hypr");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&hypr)
            .unwrap();
        let other = fake_home.join("proj");
        fs::create_dir(&other).unwrap();
        assert_eq!(
            resolve_workspace(&hypr, &fake_home, &canon_rt),
            Err("workspace overlaps the host Hyprland config directory".into())
        );
        assert_eq!(
            resolve_workspace(&fake_home.join(".config"), &fake_home, &canon_rt),
            Err("workspace overlaps the host Hyprland config directory".into())
        );
        assert_eq!(
            resolve_workspace(&other, &fake_home, &canon_rt),
            Ok(fs::canonicalize(&other).unwrap())
        );
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn host_config_defaults_to_software_and_opts_in_explicitly() {
        let host = FakeHost::new("hostgpu");
        let config = host.config(&host.rt, &host.home).unwrap();
        assert_eq!(config.compositor_gpu(), CompositorGpu::Software);
        assert_eq!(CompositorGpu::default(), CompositorGpu::Software);
        assert_eq!(config.runtime_dir(), host.rt);
        assert_eq!(config.home(), host.home);
        assert_eq!(config.host_wayland(), host.rt.join("wayland-9"));
        let nvidia = config
            .clone()
            .with_compositor_gpu(CompositorGpu::ApprovedNvidiaBundle);
        assert_eq!(nvidia.compositor_gpu(), CompositorGpu::ApprovedNvidiaBundle);
        assert_eq!(nvidia.with_compositor_gpu(CompositorGpu::Software), config);
        // Software exposes no device at all.
        assert_eq!(CompositorGpu::Software.verify(), Ok((None, None)));
    }

    #[test]
    fn host_config_validation() {
        let host = FakeHost::new("hostcfg");
        let init = PathBuf::from("/usr/lib/mini-hypr/realm-init");
        for bad in ["", "../wayland-9", "/abs/wayland-9", ".hidden", "a/b"] {
            assert!(
                HostConfig::new(host.rt.clone(), host.home.clone(), bad, init.clone()).is_err(),
                "{bad}"
            );
        }
        assert_eq!(
            HostConfig::new(
                host.rt.clone(),
                host.home.clone(),
                "wayland-9",
                "rel".into()
            ),
            Err("realm-init path must be absolute".into())
        );
        fs::write(host.rt.join("wayland-file"), b"").unwrap();
        assert_eq!(
            HostConfig::new(
                host.rt.clone(),
                host.home.clone(),
                "wayland-file",
                init.clone()
            ),
            Err("WAYLAND_DISPLAY is not a socket".into())
        );
        assert_eq!(
            host.config(Path::new("rt"), &host.home),
            Err("XDG_RUNTIME_DIR must be absolute".into())
        );
        assert!(
            host.config(&host.base.join("missing"), &host.home)
                .unwrap_err()
                .starts_with("XDG_RUNTIME_DIR: ")
        );
        fs::set_permissions(&host.rt, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(
            host.config(&host.rt, &host.home)
                .unwrap_err()
                .ends_with("is not a private directory")
        );
        fs::set_permissions(&host.rt, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&host.home, fs::Permissions::from_mode(0o757)).unwrap();
        assert_eq!(
            host.config(&host.rt, &host.home),
            Err("HOME is not owned by this user or is writable by others".into())
        );
        fs::set_permissions(&host.home, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(host.config(&host.rt, &host.home).is_ok());
        // A home that is not owned by this user.
        assert_eq!(
            host.config(&host.rt, Path::new("/")),
            Err("HOME is not owned by this user or is writable by others".into())
        );
        fs::write(host.base.join("file"), b"").unwrap();
        assert_eq!(
            host.config(&host.rt, &host.base.join("file")),
            Err("HOME is not a directory".into())
        );
    }

    #[test]
    fn host_config_rejects_aliases_and_overlaps() {
        let host = FakeHost::new("hostalias");
        let symlink = std::os::unix::fs::symlink;
        symlink(&host.rt, host.base.join("rt-link")).unwrap();
        symlink(&host.home, host.base.join("home-link")).unwrap();
        symlink(&host.base, host.base.join("base-link")).unwrap();
        let canonical = "must be a canonical path without symlinks";
        for (rt, home, which) in [
            (
                host.base.join("rt-link"),
                host.home.clone(),
                "XDG_RUNTIME_DIR",
            ),
            (host.rt.clone(), host.base.join("home-link"), "HOME"),
            (
                host.base.join("base-link/rt"),
                host.home.clone(),
                "XDG_RUNTIME_DIR",
            ),
            (
                host.base.join("home/../rt"),
                host.home.clone(),
                "XDG_RUNTIME_DIR",
            ),
            (host.rt.join("."), host.home.clone(), "XDG_RUNTIME_DIR"),
            (host.rt.clone(), host.base.join("base-link/home"), "HOME"),
        ] {
            assert_eq!(
                host.config(&rt, &home),
                Err(format!("{which} {canonical}")),
                "{rt:?} {home:?}"
            );
        }

        // Home containing the runtime dir, and the reverse.
        let inner = host.home.join("rt");
        DirBuilder::new().mode(0o700).create(&inner).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(inner.join("wayland-9")).unwrap();
        assert_eq!(
            host.config(&inner, &host.home),
            Err("HOME and XDG_RUNTIME_DIR overlap".into())
        );
        let nested_home = host.rt.join("home");
        DirBuilder::new().mode(0o700).create(&nested_home).unwrap();
        assert_eq!(
            host.config(&host.rt, &nested_home),
            Err("HOME and XDG_RUNTIME_DIR overlap".into())
        );

        // With canonical host paths, workspace aliases resolve onto them.
        let config = host.config(&host.rt, &host.home).unwrap();
        let backend = HostBackend::new(config);
        let resolve = |p: &Path| backend.resolve_workspace(p);
        assert_eq!(
            resolve(&host.base.join("base-link")),
            Err(internal("workspace overlaps the host runtime directory"))
        );
        assert_eq!(
            resolve(&host.base.join("home-link")),
            Err(internal("workspace covers the host home directory"))
        );
        assert_eq!(
            resolve(&host.base.join("rt-link")),
            Err(internal("workspace overlaps the host runtime directory"))
        );
        let project = host.home.join("project");
        fs::create_dir(&project).unwrap();
        symlink(&project, host.base.join("project-link")).unwrap();
        assert_eq!(resolve(&host.base.join("project-link")), Ok(project));
    }

    #[test]
    fn sandbox_plan_uses_owned_paths() {
        let host = FakeHost::new("plan");
        let socket = host.rt.join("wayland-9");
        let backend = HostBackend::new(host.config(&host.rt, &host.home).unwrap());
        let root = OwnedRoot::create(&host.rt).unwrap();
        let plan = backend
            .sandbox_plan(
                &spec(),
                &root,
                Path::new("/usr/bin/bwrap"),
                &root.filtered_socket(),
            )
            .unwrap();
        let argv: Vec<String> = plan
            .argv()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(argv[0], PASTA);
        let pair = |src: &Path, dst: &str| {
            argv.windows(2)
                .any(|w| w[0] == src.to_string_lossy() && w[1] == dst)
        };
        assert!(pair(&root.realm_init(), "/run/mini-hypr/realm-init"));
        assert!(pair(&root.control(), "/run/mini-hypr/control"));
        assert!(pair(&root.filtered_socket(), "/run/mini-hypr/wayland-0"));
        assert!(pair(&root.agent_home(), "/home/realm"));
        assert!(pair(&root.agent_runtime(), "/run/user/realm"));
        assert!(pair(Path::new("/ws"), "/workspace"));
        assert!(!argv.iter().any(|a| a.contains("/cfg") || a.ends_with("/r")));

        let gpu = RealmSpec {
            options: RealmOptions {
                gpu: true,
                ..RealmOptions::default()
            },
            ..spec()
        };
        assert_eq!(
            backend.sandbox_plan(
                &gpu,
                &root,
                Path::new("/usr/bin/bwrap"),
                &root.filtered_socket()
            ),
            Err(feature_unavailable("gpu"))
        );
        // The host Wayland socket is never accepted as the sandbox display.
        assert!(matches!(
            backend.sandbox_plan(&spec(), &root, Path::new("/usr/bin/bwrap"), &socket),
            Err(ProtocolError::Internal { .. })
        ));
        root.remove().unwrap();
    }
}
