//! One realm's nested Hyprland and its filtered display socket.
//!
//! Hyprland is only ever started through [`crate::compositor_sandbox`]. The
//! config is verified in a short wrapper run first, then the compositor
//! starts with a private runtime directory and must prove its identity:
//! exactly one lock file, answering sockets, exactly one new Hyprland under
//! the wrapper whose namespace PID matches the lock, the expected version
//! and the expected options. The `wp_security_context_v1` listener lives on
//! its own thread for its whole life; dropping or revoking the handle
//! revokes it.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::compositor_sandbox::{
    self, Invocation, NvidiaBundle, RenderNode, SANDBOX_RUNTIME, SandboxInputs, SandboxPlan,
    SandboxedCompositor, VerifiedRenderNode,
};
use crate::hypr_ipc::{self, Instance, NestedCommand, OptionName, Query};
use crate::input::VirtualInputSession;
use crate::parent_sink::ParentSink;
use crate::peek_viewer::PeekViewer;
use crate::protocol::{KeyChord, MouseButton, RealmId};
use crate::security_context::{self, FilteredListener};

/// The only render node approved for nested compositors on this host.
pub const APPROVED_RENDER_NODE: &str = "/dev/dri/renderD128";
pub const EXPECTED_VERSION: &str = "0.57.2";
pub const HEADLESS_OUTPUT: &str = "MINI-1";
pub const HOST_WAYLAND_OUTPUT: &str = "WAYLAND-1";
pub const HEADLESS_WIDTH: u32 = 1920;
pub const HEADLESS_HEIGHT: u32 = 1080;
pub const HEADLESS_REFRESH: u32 = 60;
pub const REALM_CONFIG: &str = include_str!("../../../configs/realm.lua");

const READY_TIMEOUT: Duration = Duration::from_secs(30);
const TERM_TIMEOUT: Duration = Duration::from_secs(10);
const GONE_TIMEOUT: Duration = Duration::from_secs(5);
const FILTER_TIMEOUT: Duration = Duration::from_secs(20);
const REVOKE_TIMEOUT: Duration = Duration::from_secs(5);
const REFUSED_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_OUTPUT: u64 = 64 * 1024;
const POLL: Duration = Duration::from_millis(50);

/// Tokens that must not appear outside comments in the nested config. They
/// cover every Lua and Hyprland route to running programs, hooks, plugins or
/// environment changes. Same list as the boundary probe.
pub const FORBIDDEN_CONFIG_TOKENS: &[&str] = &[
    "exec",
    "spawn",
    "os.",
    "io.",
    "require",
    "dofile",
    "loadfile",
    "loadstring",
    "load(",
    "package",
    "debug",
    "coroutine",
    "_G",
    "_ENV",
    "rawset",
    "setmetatable",
    "getmetatable",
    "hl.on",
    "hl.bind",
    "hl.dsp",
    "hl.dispatch",
    "hl.plugin",
    "hl.env",
    "hl.timer",
    "hl.source",
];

/// Strips comments and rejects any forbidden token.
pub fn validate_config(text: &str) -> Result<(), Vec<String>> {
    let code: String = text
        .lines()
        .map(|line| line.split_once("--").map_or(line, |(code, _)| code))
        .collect::<Vec<_>>()
        .join("\n");
    let mut found: Vec<String> = FORBIDDEN_CONFIG_TOKENS
        .iter()
        .filter(|token| code.contains(*token))
        .map(|token| (*token).to_owned())
        .collect();
    if code.contains("[[") || code.contains("[=") {
        found.push("long bracket".into());
    }
    if found.is_empty() { Ok(()) } else { Err(found) }
}

/// Resolves a binary from the system package tree only. `PATH` is ignored,
/// and a path that resolves outside `/usr` is refused.
pub fn system_binary(path: &str) -> Result<PathBuf, String> {
    let resolved = fs::canonicalize(path).map_err(|e| format!("resolve {path}: {e}"))?;
    if !resolved.starts_with("/usr/") {
        return Err(format!("{path} resolves outside /usr"));
    }
    let meta = fs::metadata(&resolved).map_err(|e| format!("stat {path}: {e}"))?;
    if !meta.is_file()
        || meta.permissions().mode() & 0o111 == 0
        || meta.permissions().mode() & 0o022 != 0
        || meta.uid() != 0
    {
        return Err(format!("{path} is not a root-owned executable file"));
    }
    Ok(resolved)
}

/// GPU exposure of the nested compositor (not of the agent sandbox).
/// Software is the default; the NVIDIA bundle is only ever chosen by an
/// explicit caller selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CompositorGpu {
    #[default]
    Software,
    /// [`APPROVED_RENDER_NODE`] plus the NVIDIA control, GPU and modeset
    /// nodes of the same GPU. Never card nodes, UVM or caps.
    ApprovedNvidiaBundle,
}

impl CompositorGpu {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::ApprovedNvidiaBundle => "approved_nvidia_bundle",
        }
    }

    /// Verifies the devices read-only. Any failure is an error; there is no
    /// software fallback.
    pub fn verify(self) -> Result<(Option<VerifiedRenderNode>, Option<NvidiaBundle>), String> {
        match self {
            Self::Software => Ok((None, None)),
            Self::ApprovedNvidiaBundle => {
                let node = RenderNode::parse(Path::new(APPROVED_RENDER_NODE))
                    .and_then(|n| n.verify_device())
                    .map_err(|e| e.to_string())?;
                let bundle = node.verify_nvidia_bundle().map_err(|e| e.to_string())?;
                Ok((Some(node), Some(bundle)))
            }
        }
    }
}

pub fn comm(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| c.trim_end().to_owned())
        .unwrap_or_default()
}

/// Every process whose command name is `Hyprland`.
pub fn hyprland_pids() -> BTreeSet<u32> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| comm(*pid) == "Hyprland")
        .collect()
}

/// Waits for the PIDs to disappear; returns those still present. A reused
/// PID counts as present, which errs on the side of keeping files.
pub fn wait_gone(pids: &BTreeSet<u32>, timeout: Duration) -> Vec<u32> {
    let deadline = Instant::now() + timeout;
    loop {
        let left: Vec<u32> = pids
            .iter()
            .copied()
            .filter(|p| Path::new(&format!("/proc/{p}")).exists())
            .collect();
        if left.is_empty() || Instant::now() >= deadline {
            return left;
        }
        thread::sleep(POLL);
    }
}

fn is_socket(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

/// Reads a `getoption` JSON reply as a boolean that was set by the config.
pub fn option_value(reply: &Value) -> Option<(bool, bool)> {
    let value = reply
        .get("bool")
        .or_else(|| reply.get("int"))
        .and_then(|v| v.as_bool().or_else(|| v.as_i64().map(|i| i != 0)))?;
    let set = reply.get("set")?.as_bool()?;
    Some((value, set))
}

/// Value of `name` in a NUL-separated `/proc/<pid>/environ` blob.
pub fn environ_value(environ: &[u8], name: &str) -> Option<String> {
    environ
        .split(|b| *b == 0)
        .filter_map(|entry| std::str::from_utf8(entry).ok())
        .find_map(|entry| entry.strip_prefix(name)?.strip_prefix('='))
        .map(str::to_owned)
}

/// Last PID on the `NSpid:` line of `/proc/<pid>/status`.
pub fn innermost_pid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))?
        .split_whitespace()
        .last()?
        .parse()
        .ok()
}

/// What the host sees of the nested Hyprland process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityFacts {
    pub pid: u32,
    pub exe_name: Option<String>,
    pub xdg_runtime_dir: Option<String>,
    pub namespace_pid: Option<u32>,
}

impl IdentityFacts {
    pub fn read(pid: u32) -> Self {
        Self {
            pid,
            exe_name: fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .and_then(|e| e.file_name().map(|n| n.to_string_lossy().into_owned())),
            xdg_runtime_dir: fs::read(format!("/proc/{pid}/environ"))
                .ok()
                .and_then(|env| environ_value(&env, "XDG_RUNTIME_DIR")),
            namespace_pid: fs::read_to_string(format!("/proc/{pid}/status"))
                .ok()
                .and_then(|s| innermost_pid(&s)),
        }
    }

    /// The process is a new Hyprland using the sandbox runtime and is the
    /// one that wrote the lock file.
    pub fn check(&self, baseline: &BTreeSet<u32>, lock_pid: u32) -> Result<(), String> {
        if baseline.contains(&self.pid) {
            return Err(format!("pid {} was running before the realm", self.pid));
        }
        if self.exe_name.as_deref() != Some("Hyprland") {
            return Err(format!("pid {} does not run Hyprland", self.pid));
        }
        if self.xdg_runtime_dir.as_deref() != Some(SANDBOX_RUNTIME) {
            return Err(format!("pid {} has an unexpected runtime dir", self.pid));
        }
        if self.namespace_pid != Some(lock_pid) {
            return Err(format!(
                "pid {} is {:?} in its namespace, lock names {lock_pid}",
                self.pid, self.namespace_pid
            ));
        }
        Ok(())
    }
}

/// Files the compositor side uses inside the owned root.
#[derive(Debug, Clone)]
pub struct CompositorFiles {
    pub log: PathBuf,
    pub verify_out: PathBuf,
    pub verify_err: PathBuf,
}

/// A startup failure. `contained` is false when a process may still run,
/// in which case the caller must keep the owned files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartFailure {
    pub message: String,
    pub contained: bool,
}

fn private_file(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("create {}: {e}", crate::redact_path(path)))
}

fn read_bounded(path: &Path) -> String {
    let mut text = String::new();
    let _ = File::open(path).and_then(|f| f.take(MAX_OUTPUT).read_to_string(&mut text));
    text
}

fn log_tail(path: &Path, lines: usize) -> String {
    let text = read_bounded(path);
    let mut tail: Vec<&str> = text.lines().rev().take(lines).collect();
    tail.reverse();
    tail.join("\n")
}

/// A wrapper this process started, with every PID seen below it.
struct Wrapper {
    wrapper: SandboxedCompositor,
    recorded: BTreeSet<u32>,
}

impl Wrapper {
    fn record(&mut self) {
        self.recorded
            .extend(compositor_sandbox::descendants(self.wrapper.pid()));
    }

    /// Stops the wrapper through the identity gate and waits for every
    /// recorded PID. Ok only when both are proven.
    fn shutdown(mut self, baseline: &BTreeSet<u32>) -> Result<(), String> {
        self.record();
        let term = self.wrapper.terminate(baseline, TERM_TIMEOUT);
        if term["reaped"] != true || term.get("identity_error").is_some() {
            return Err(format!("compositor wrapper was not stopped: {term}"));
        }
        let left = wait_gone(&self.recorded, GONE_TIMEOUT);
        if left.is_empty() {
            Ok(())
        } else {
            Err(format!("compositor processes still running: {left:?}"))
        }
    }

    fn fail(self, baseline: &BTreeSet<u32>, message: String) -> StartFailure {
        match self.shutdown(baseline) {
            Ok(()) => StartFailure {
                message,
                contained: true,
            },
            Err(err) => StartFailure {
                message: format!("{message}; {err}"),
                contained: false,
            },
        }
    }
}

pub struct NestedCompositor {
    wrapper: Option<Wrapper>,
    parent_sink: Option<ParentSink>,
    peek_viewer: Mutex<Option<PeekViewer>>,
    virtual_input: Mutex<Option<VirtualInputSession>>,
    baseline: BTreeSet<u32>,
    runtime: PathBuf,
    instance: Instance,
    hyprland_pid: u32,
}

impl std::fmt::Debug for NestedCompositor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NestedCompositor")
            .field("hyprland_pid", &self.hyprland_pid)
            .finish_non_exhaustive()
    }
}

impl NestedCompositor {
    /// Verifies the config, starts the compositor and checks it. `baseline`
    /// holds the Hyprland PIDs that existed before the realm; none of them
    /// is ever signalled. When `parent_sink` is `Some`, it stays alive for the
    /// compositor's entire lifetime and is stopped only after `bwrap` exits.
    pub fn start(
        inputs: &SandboxInputs,
        files: &CompositorFiles,
        baseline: BTreeSet<u32>,
        cancel: &AtomicBool,
    ) -> Result<Self, StartFailure> {
        Self::start_with_sink(inputs, files, baseline, cancel, None)
    }

    pub fn start_with_sink(
        inputs: &SandboxInputs,
        files: &CompositorFiles,
        baseline: BTreeSet<u32>,
        cancel: &AtomicBool,
        parent_sink: Option<ParentSink>,
    ) -> Result<Self, StartFailure> {
        let fail = |message: String| StartFailure {
            message,
            contained: true,
        };
        validate_config(REALM_CONFIG)
            .map_err(|found| fail(format!("realm config has forbidden tokens: {found:?}")))?;
        if fs::read(&inputs.config).ok().as_deref() != Some(REALM_CONFIG.as_bytes()) {
            return Err(fail("owned realm config does not match".into()));
        }
        let plan = |invocation| SandboxPlan::new(inputs, invocation).map_err(|e| e.to_string());
        // Note: Hyprland 0.57.2's `--verify-config` CLI has an upstream
        // SIGSEGV (`wl_event_loop_add_fd(NULL)` in `postConfigReload`). We
        // validate the config statically above and then verify zero config
        // errors (`j/configerrors`) and exact option values via nested IPC
        // right after startup in `Self::check`.
        let run = plan(Invocation::Run).map_err(fail)?;

        let log = private_file(&files.log).map_err(fail)?;
        let log_err = log
            .try_clone()
            .map_err(|e| fail(format!("clone compositor log: {e}")))?;
        let wrapper = run
            .spawn(log, log_err)
            .map_err(|e| fail(format!("spawn compositor wrapper: {e}")))?;
        let mut wrapper = Wrapper {
            wrapper,
            recorded: BTreeSet::new(),
        };
        let checked = Self::wait_ready(&mut wrapper, &inputs.runtime, cancel)
            .and_then(|instance| Self::check(&mut wrapper, &inputs.runtime, &baseline, instance))
            .and_then(|(instance, hyprland_pid)| {
                Self::setup_headless_output(&inputs.runtime, &instance)?;
                let raw_socket = inputs.runtime.join(&instance.wayland_socket);
                let virtual_input = VirtualInputSession::connect(&raw_socket)
                    .map_err(|e| format!("init persistent virtual input: {e}"))?;
                Ok((instance, hyprland_pid, virtual_input))
            });
        match checked {
            Ok((instance, hyprland_pid, virtual_input)) => Ok(Self {
                wrapper: Some(wrapper),
                parent_sink,
                peek_viewer: Mutex::new(None),
                virtual_input: Mutex::new(Some(virtual_input)),
                baseline,
                runtime: inputs.runtime.clone(),
                instance,
                hyprland_pid,
            }),
            Err(message) => {
                let tail = log_tail(&files.log, 12);
                if !tail.is_empty() {
                    eprintln!("mini-hypr: nested compositor failed ({message}):\n{tail}");
                }
                let res = wrapper.fail(&baseline, message);
                drop(parent_sink);
                Err(res)
            }
        }
    }

    /// Exactly one lock file in the owned runtime whose sockets answer.
    fn wait_ready(
        wrapper: &mut Wrapper,
        runtime: &Path,
        cancel: &AtomicBool,
    ) -> Result<Instance, String> {
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            wrapper.record();
            if cancel.load(Ordering::SeqCst) {
                return Err("startup cancelled".into());
            }
            match wrapper.wrapper.try_wait() {
                Ok(Some(status)) => return Err(format!("compositor exited early: {status}")),
                Ok(None) => {}
                Err(e) => return Err(format!("wait compositor: {e}")),
            }
            let instances =
                hypr_ipc::read_lock_files(runtime).map_err(|e| format!("read lock files: {e}"))?;
            if instances.len() > 1 {
                return Err("more than one lock file in the owned runtime".into());
            }
            if let Some(instance) = instances.into_iter().next() {
                let socket = runtime.join(&instance.wayland_socket);
                let ipc = hypr_ipc::command_socket(runtime, &instance.signature)
                    .map_err(|e| e.to_string())?;
                if is_socket(&socket)
                    && is_socket(&ipc)
                    && hypr_ipc::query(&ipc, Query::Version).is_ok()
                {
                    return Ok(instance);
                }
            }
            if Instant::now() >= deadline {
                return Err("nested Hyprland did not become ready in time".into());
            }
            thread::sleep(POLL);
        }
    }

    fn check(
        wrapper: &mut Wrapper,
        runtime: &Path,
        baseline: &BTreeSet<u32>,
        instance: Instance,
    ) -> Result<(Instance, u32), String> {
        wrapper.record();
        let below = compositor_sandbox::descendants(wrapper.wrapper.pid());
        let hyprs: Vec<u32> = below
            .iter()
            .copied()
            .filter(|p| comm(*p) == "Hyprland")
            .collect();
        let [pid] = hyprs.as_slice() else {
            return Err(format!(
                "expected one Hyprland under the wrapper, found {}",
                hyprs.len()
            ));
        };
        IdentityFacts::read(*pid).check(baseline, instance.pid)?;
        let ipc =
            hypr_ipc::command_socket(runtime, &instance.signature).map_err(|e| e.to_string())?;
        let version = hypr_ipc::query(&ipc, Query::Version).map_err(|e| e.to_string())?;
        if version["version"] != EXPECTED_VERSION {
            return Err(format!("nested Hyprland is {}", version["version"]));
        }
        let cfg_errs = hypr_ipc::query(&ipc, Query::ConfigErrors)
            .and_then(|v| hypr_ipc::parse_config_errors(&v))
            .map_err(|e| format!("nested configerrors: {e}"))?;
        if !cfg_errs.is_empty() {
            return Err(format!("nested Hyprland config errors: {cfg_errs:?}"));
        }
        let option = |name| {
            hypr_ipc::query(&ipc, Query::GetOption(name))
                .map_err(|e| e.to_string())
                .map(|reply| option_value(&reply))
        };
        if option(OptionName::XwaylandEnabled)? != Some((false, true))
            || option(OptionName::EnforcePermissions)? != Some((false, true))
            || option(OptionName::AnimationsEnabled)? != Some((false, true))
        {
            return Err("nested Hyprland options do not match the realm config".into());
        }
        Ok((instance, *pid))
    }

    /// Creates the timer-driven headless output `MINI-1` and mirrors
    /// `WAYLAND-1` onto it so headless rendering and capture never stall on
    /// host frame callbacks while `peek` can toggle `WAYLAND-1` cleanly.
    fn setup_headless_output(runtime: &Path, instance: &Instance) -> Result<(), String> {
        let ipc =
            hypr_ipc::command_socket(runtime, &instance.signature).map_err(|e| e.to_string())?;
        let monitors_val = hypr_ipc::query(&ipc, Query::Monitors).map_err(|e| e.to_string())?;
        let mut monitors = hypr_ipc::parse_monitors(&monitors_val).map_err(|e| e.to_string())?;
        if !monitors.iter().any(|m| m.name == HEADLESS_OUTPUT) {
            let reply = hypr_ipc::send_nested_command(
                &ipc,
                &NestedCommand::OutputCreateHeadless {
                    name: HEADLESS_OUTPUT.to_owned(),
                },
            )
            .map_err(|e| format!("create headless output {HEADLESS_OUTPUT}: {e}"))?;
            if !reply.is_empty() && reply != "ok" {
                return Err(format!(
                    "create headless output {HEADLESS_OUTPUT} returned {reply:?}"
                ));
            }
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Ok(val) = hypr_ipc::query(&ipc, Query::Monitors)
                    && let Ok(list) = hypr_ipc::parse_monitors(&val)
                {
                    monitors = list;
                    if monitors.iter().any(|m| m.name == HEADLESS_OUTPUT) {
                        break;
                    }
                }
                thread::sleep(POLL);
            }
        }
        let _ = hypr_ipc::send_nested_command(
            &ipc,
            &NestedCommand::MonitorEnable {
                output: HEADLESS_OUTPUT.to_owned(),
                width: HEADLESS_WIDTH,
                height: HEADLESS_HEIGHT,
                refresh: HEADLESS_REFRESH,
            },
        );
        // Move focus onto the timer-driven headless output so newly launched
        // agent windows land on MINI-1 by default; WAYLAND-1 only mirrors
        // MINI-1 on demand when `peek` is enabled.
        let _ = hypr_ipc::send_nested_command(&ipc, &NestedCommand::Workspace { workspace: 1 });
        Ok(())
    }

    /// The raw (trusted) nested Wayland socket. Only the supervisor uses it.
    pub fn wayland_socket(&self) -> PathBuf {
        self.runtime.join(&self.instance.wayland_socket)
    }

    /// The nested Hyprland IPC command socket. Only the supervisor uses it.
    pub fn ipc_socket(&self) -> Result<PathBuf, String> {
        hypr_ipc::command_socket(&self.runtime, &self.instance.signature).map_err(|e| e.to_string())
    }

    /// Runs a read-only JSON query against the nested compositor.
    pub fn query(&self, query: Query) -> Result<Value, String> {
        let ipc = self.ipc_socket()?;
        hypr_ipc::query(&ipc, query).map_err(|e| e.to_string())
    }

    /// Runs a validated allowlisted command against the nested compositor.
    pub fn send_command(&self, command: &NestedCommand) -> Result<String, String> {
        let ipc = self.ipc_socket()?;
        hypr_ipc::send_nested_command(&ipc, command).map_err(|e| e.to_string())
    }

    fn with_virtual_input<T>(
        &self,
        f: impl FnOnce(&mut VirtualInputSession) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut slot = self.virtual_input.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(VirtualInputSession::connect(&self.wayland_socket())?);
        }
        let result = f(slot.as_mut().expect("virtual input session populated"));
        if result.is_err() {
            slot.take();
        }
        result
    }

    /// Clicks `(x, y)` on `MINI-1` through the realm's persistent virtual pointer.
    pub fn click(
        &self,
        x: u32,
        y: u32,
        extent_w: u32,
        extent_h: u32,
        button: MouseButton,
    ) -> Result<(), String> {
        self.with_virtual_input(|session| session.click(x, y, extent_w, extent_h, button))
    }

    /// Types UTF-8 text through the realm's persistent virtual keyboard.
    pub fn type_text(&self, text: &str) -> Result<(), String> {
        self.with_virtual_input(|session| session.type_text(text))
    }

    /// Presses a key chord through the realm's persistent virtual keyboard.
    pub fn press_key(&self, chord: &KeyChord) -> Result<(), String> {
        self.with_virtual_input(|session| session.press_key(chord))
    }

    /// Opens or closes the on-demand host-side peek viewer window streaming
    /// live frames from `MINI-1`. Zero host windows exist when peek is off.
    pub fn set_peek(
        &self,
        host_wayland: &Path,
        realm: &RealmId,
        visible: bool,
    ) -> Result<(), String> {
        let mut slot = self.peek_viewer.lock().unwrap_or_else(|e| e.into_inner());
        if visible {
            if slot.as_ref().is_some_and(PeekViewer::is_running) {
                return Ok(());
            }
            if let Some(old) = slot.take() {
                old.stop();
            }
            let viewer = PeekViewer::start(host_wayland, &self.wayland_socket(), realm)?;
            *slot = Some(viewer);
            Ok(())
        } else {
            if let Some(viewer) = slot.take() {
                viewer.stop();
            }
            Ok(())
        }
    }

    pub fn hyprland_pid(&self) -> u32 {
        self.hyprland_pid
    }

    pub fn wrapper_pid(&self) -> Option<u32> {
        self.wrapper.as_ref().map(|w| w.wrapper.pid())
    }

    /// Stops any active peek viewer and virtual input session, terminates the
    /// owned wrapper, proves every recorded PID is gone, and only then tears
    /// down the parent sink.
    pub fn terminate(mut self) -> Result<(), String> {
        if let Some(viewer) = self
            .peek_viewer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            viewer.stop();
        }
        drop(
            self.virtual_input
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take(),
        );
        let res = match self.wrapper.take() {
            Some(wrapper) => wrapper.shutdown(&self.baseline),
            None => Ok(()),
        };
        drop(self.parent_sink.take());
        res
    }
}

impl Drop for NestedCompositor {
    fn drop(&mut self) {
        if let Some(viewer) = self
            .peek_viewer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            viewer.stop();
        }
        drop(
            self.virtual_input
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take(),
        );
        if let Some(wrapper) = self.wrapper.take() {
            if let Err(err) = wrapper.shutdown(&self.baseline) {
                eprintln!("mini-hypr: nested compositor cleanup: {err}");
            }
        }
        drop(self.parent_sink.take());
    }
}

/// A committed `wp_security_context_v1` listener, owned by a worker thread.
pub struct DisplayFilter {
    path: PathBuf,
    revoke: Option<mpsc::Sender<()>>,
    done: mpsc::Receiver<Result<(), String>>,
}

impl std::fmt::Debug for DisplayFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisplayFilter").finish_non_exhaustive()
    }
}

fn connect(path: &Path, what: &str) -> Result<UnixStream, String> {
    UnixStream::connect(path).map_err(|e| format!("{what} connect: {e}"))
}

fn wait_refused(path: &Path) -> Result<(), String> {
    let deadline = Instant::now() + REFUSED_TIMEOUT;
    loop {
        match UnixStream::connect(path) {
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) =>
            {
                return Ok(());
            }
            Err(err) => return Err(format!("unexpected connect error: {err}")),
            Ok(_) if Instant::now() < deadline => thread::sleep(POLL),
            Ok(_) => return Err("filtered listener still accepts connections".into()),
        }
    }
}

fn revoke_listener(listener: FilteredListener, path: &Path) -> Result<(), String> {
    match listener.revoke() {
        Ok(()) => wait_refused(path),
        Err(err) => {
            // If the nested compositor already exited (e.g. Broken pipe),
            // confirm the listener no longer accepts connections rather than
            // leaving teardown in `failed`.
            if wait_refused(path).is_ok() {
                Ok(())
            } else {
                Err(format!("revoke: {err}"))
            }
        }
    }
}

/// Creates the listener, makes the socket owner-only and checks that a
/// filtered client sees no privileged global.
fn build_listener(
    raw_socket: &Path,
    path: &Path,
    app_id: &str,
    instance_id: &str,
) -> Result<FilteredListener, String> {
    let raw = security_context::list_globals(connect(raw_socket, "raw")?)
        .map_err(|e| format!("raw registry: {e}"))?;
    let listener =
        FilteredListener::create(connect(raw_socket, "broker")?, path, app_id, instance_id)
            .map_err(|e| format!("security context: {e}"))?;
    let checked = fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod filtered socket: {e}"))
        .and_then(|()| {
            security_context::list_globals(connect(path, "filtered")?)
                .map_err(|e| format!("filtered registry: {e}"))
        })
        .and_then(|filtered| {
            let verdict = security_context::evaluate(&raw, &filtered);
            if verdict.raw_ok() && verdict.filtered_ok() {
                Ok(())
            } else {
                Err(format!("registry check failed: {verdict:?}"))
            }
        });
    match checked {
        Ok(()) => Ok(listener),
        Err(err) => Err(match revoke_listener(listener, path) {
            Ok(()) => err,
            Err(revoke) => format!("{err}; {revoke}"),
        }),
    }
}

impl DisplayFilter {
    /// `raw_socket` is the compositor's own Wayland socket; `path` must not
    /// exist yet and sit in a private directory.
    pub fn create(
        raw_socket: &Path,
        path: &Path,
        app_id: &str,
        instance_id: &str,
        cancel: &AtomicBool,
    ) -> Result<Self, String> {
        let (ready_tx, ready_rx) = mpsc::channel();
        let (revoke_tx, revoke_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel();
        let (raw, owned, app, instance) = (
            raw_socket.to_owned(),
            path.to_owned(),
            app_id.to_owned(),
            instance_id.to_owned(),
        );
        thread::spawn(move || {
            let listener = match build_listener(&raw, &owned, &app, &instance) {
                Ok(listener) => listener,
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };
            // A caller that gave up has dropped both channels; either way
            // the listener is revoked.
            if ready_tx.send(Ok(())).is_ok() {
                let _ = revoke_rx.recv();
            }
            let _ = done_tx.send(revoke_listener(listener, &owned));
        });
        let deadline = Instant::now() + FILTER_TIMEOUT;
        loop {
            match ready_rx.recv_timeout(POLL) {
                Ok(Ok(())) => {
                    return Ok(Self {
                        path: path.to_owned(),
                        revoke: Some(revoke_tx),
                        done: done_rx,
                    });
                }
                Ok(Err(err)) => return Err(err),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("display filter worker ended".into());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if cancel.load(Ordering::SeqCst) {
                return Err("startup cancelled".into());
            }
            if Instant::now() >= deadline {
                return Err("display filter was not ready in time".into());
            }
        }
    }

    /// Host path of the filtered socket.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Revokes the listener and waits until new connections are refused.
    pub fn revoke(mut self) -> Result<(), String> {
        drop(self.revoke.take());
        self.done
            .recv_timeout(REVOKE_TIMEOUT)
            .map_err(|_| "filtered listener revoke did not finish".to_owned())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_config_is_clean() {
        assert_eq!(validate_config(REALM_CONFIG), Ok(()));
    }

    #[test]
    fn forbidden_tokens_are_found_outside_comments_only() {
        assert_eq!(
            validate_config("-- exec os.execute\nhl.config({})\n"),
            Ok(())
        );
        assert_eq!(
            validate_config("hl.config({}) hl.exec_cmd('x')"),
            Err(vec!["exec".to_owned()])
        );
        assert_eq!(
            validate_config("local s = [[\n-- hidden\n]]"),
            Err(vec!["long bracket".to_owned()])
        );
        let found = validate_config("require('os'); hl.on('x'); _G.x = 1").unwrap_err();
        assert_eq!(found, ["require", "_G", "hl.on"]);
    }

    #[test]
    fn system_binaries_must_be_root_owned_under_usr() {
        let bwrap = system_binary("/usr/bin/sh");
        assert!(bwrap.is_ok_and(|p| p.starts_with("/usr/")));
        assert!(system_binary("/nonexistent/bin").is_err());
        let exe = std::env::current_exe().unwrap();
        let err = system_binary(exe.to_str().unwrap()).unwrap_err();
        assert!(err.contains("outside /usr"), "{err}");
    }

    #[test]
    fn software_gpu_needs_no_devices() {
        assert_eq!(CompositorGpu::Software.verify(), Ok((None, None)));
    }

    #[test]
    fn option_replies_are_read_as_set_booleans() {
        let reply = serde_json::json!({"option": "xwayland:enabled", "int": 0, "set": true});
        assert_eq!(option_value(&reply), Some((false, true)));
        let reply = serde_json::json!({"bool": true, "set": false});
        assert_eq!(option_value(&reply), Some((true, false)));
        assert_eq!(option_value(&serde_json::json!({"int": 1})), None);
        assert_eq!(
            option_value(&serde_json::json!({"str": "x", "set": true})),
            None
        );
    }

    #[test]
    fn proc_parsers() {
        let env = b"A=1\0XDG_RUNTIME_DIR=/run/user/realm\0XDG_RUNTIME_DIR_X=2\0";
        assert_eq!(
            environ_value(env, "XDG_RUNTIME_DIR").as_deref(),
            Some("/run/user/realm")
        );
        assert_eq!(environ_value(env, "B"), None);
        assert_eq!(innermost_pid("Name:\tx\nNSpid:\t4242\t7\t2\n"), Some(2));
        assert_eq!(innermost_pid("NSpid:\t4242\n"), Some(4242));
        assert_eq!(innermost_pid("Name:\tx\n"), None);
    }

    fn facts() -> IdentityFacts {
        IdentityFacts {
            pid: 500,
            exe_name: Some("Hyprland".into()),
            xdg_runtime_dir: Some(SANDBOX_RUNTIME.into()),
            namespace_pid: Some(2),
        }
    }

    #[test]
    fn identity_requires_every_fact() {
        let none = BTreeSet::new();
        assert_eq!(facts().check(&none, 2), Ok(()));
        assert_eq!(
            facts().check(&BTreeSet::from([500]), 2),
            Err("pid 500 was running before the realm".into())
        );
        assert_eq!(
            facts().check(&none, 3),
            Err("pid 500 is Some(2) in its namespace, lock names 3".into())
        );
        let mut f = facts();
        f.exe_name = Some("Hyprland-host".into());
        assert!(f.check(&none, 2).is_err());
        let mut f = facts();
        f.xdg_runtime_dir = Some("/run/user/1000".into());
        assert!(f.check(&none, 2).is_err());
        let mut f = facts();
        f.namespace_pid = None;
        assert!(f.check(&none, 2).is_err());
    }

    #[test]
    fn this_process_is_not_hyprland() {
        let me = std::process::id();
        assert!(!hyprland_pids().contains(&me));
        let f = IdentityFacts::read(me);
        assert_eq!(f.pid, me);
        assert!(f.check(&BTreeSet::new(), me).is_err());
    }

    #[test]
    fn wait_gone_reports_live_pids_only() {
        let me = std::process::id();
        let dead = u32::MAX - 1;
        let started = Instant::now();
        assert_eq!(
            wait_gone(&BTreeSet::from([me, dead]), Duration::from_millis(100)),
            [me]
        );
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(wait_gone(&BTreeSet::from([dead]), Duration::from_secs(5)).is_empty());
    }

    #[test]
    fn filter_creation_fails_cleanly_without_a_compositor() {
        let dir = std::env::temp_dir().join(format!("nc-filter-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let err = DisplayFilter::create(
            &dir.join("wayland-1"),
            &dir.join("wayland-0"),
            "app",
            "dev",
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(err.starts_with("raw connect:"), "{err}");
        assert!(!dir.join("wayland-0").exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
