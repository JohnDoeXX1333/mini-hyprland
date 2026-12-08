//! Live boundary probe for Mini Hyprland realms.
//!
//! Starts one short-lived nested Hyprland 0.55.2 inside the compositor
//! Bubblewrap wrapper with a private runtime directory. It checks that
//! `wp_security_context_v1` filtered clients lack the privileged globals that
//! raw trusted clients get, then tears everything down and verifies the host
//! is unchanged. The host compositor is only read through fixed read-only IPC
//! queries and is never signalled. Prints one JSON report on stdout.
//!
//! Stages:
//! - no arguments: refuses to do anything (exit 2);
//! - `--print-plan [--render-node PATH]`: prints the wrapper argv for review,
//!   runs nothing;
//! - `--allow-live` with `MINI_HYPR_I_UNDERSTAND_LIVE_PROBE=1`: runs the probe
//!   software-only (no device nodes);
//! - adding `--render-node /dev/dri/renderD128` to a live run exposes that one
//!   node, only after `RenderNode::verify_device` accepts it. No other node
//!   is accepted live.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use mini_hypr_supervisor::compositor_sandbox::{
    self, Invocation, NvidiaBundle, NvidiaIdentitySource, RenderNode, SANDBOX_RUNTIME,
    SandboxInputs, SandboxPlan, SandboxedCompositor, VerifiedRenderNode, WaitOutcome,
};
use mini_hypr_supervisor::hypr_ipc::{self, HostSnapshot, Instance, OptionName, Query};
use mini_hypr_supervisor::security_context::{self, FilteredListener, RegistryVerdict};
use mini_hypr_supervisor::{
    MAX_SOCKET_PATH_BYTES, check_socket_path, max_compositor_socket_len, redact_path,
    runtime_dir_fits,
};
use serde_json::{Value, json};

const REALM_CONFIG: &str = include_str!("../../../../configs/realm.lua");
const EXPECTED_VERSION: &str = "0.57.2";
const LIVE_ENV: &str = "MINI_HYPR_I_UNDERSTAND_LIVE_PROBE";
/// The only render node the user approved for live runs.
const APPROVED_LIVE_RENDER_NODE: &str = "/dev/dri/renderD128";
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const VALIDATION_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_VALIDATION_OUTPUT: u64 = 64 * 1024;
const WAYLAND_TIMEOUT: Duration = Duration::from_secs(20);
const TERM_TIMEOUT: Duration = Duration::from_secs(10);
const SETTLE_TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(50);
const X11_DIR: &str = "/tmp/.X11-unix";

/// Tokens that must not appear outside comments in the nested config. They
/// cover every Lua and Hyprland route to running programs, hooks, plugins or
/// environment changes.
const FORBIDDEN_CONFIG_TOKENS: &[&str] = &[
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

/// Every check a passing report must contain.
const REQUIRED_CHECKS: &[&str] = &[
    "host_snapshot",
    "private_runtime",
    "socket_path_budget",
    "render_node",
    "nvidia_bundle",
    "config_static",
    "hyprland_binary",
    "config_verified",
    "nested_started",
    "nested_identity",
    "sandbox_view",
    "nested_ipc_private",
    "nested_options",
    "raw_control_globals",
    "security_context_listener",
    "filtered_globals",
    "listener_revoked",
    "no_xwayland_or_helpers",
    "wrapper_terminated",
    "sandbox_processes_gone",
    "runtime_removed",
    "no_orphan_hyprland",
    "host_unchanged",
];

type ProbeResult<T> = Result<T, String>;

#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    allow_live: bool,
    print_plan: bool,
    render_node: Option<PathBuf>,
    nvidia_render_bundle: bool,
}

fn parse_args(args: &[String]) -> ProbeResult<Args> {
    let mut parsed = Args::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--allow-live" => parsed.allow_live = true,
            "--print-plan" => parsed.print_plan = true,
            "--nvidia-render-bundle" => parsed.nvidia_render_bundle = true,
            "--render-node" => {
                let value = iter.next().ok_or("--render-node needs a path")?;
                parsed.render_node = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if parsed.allow_live && parsed.print_plan {
        return Err("--allow-live and --print-plan are exclusive".into());
    }
    Ok(parsed)
}

/// Why a live run must not start, or `None` when both gates are open: the
/// flag and the exact environment value. The default live run has no render
/// node; the only node accepted live is the approved one, and it still has
/// to pass device verification before anything starts. The NVIDIA bundle is
/// a second opt-in that is only valid together with that node.
fn live_refusal(args: &Args, env_value: Option<&str>) -> Option<String> {
    if !args.allow_live || env_value != Some("1") {
        return Some(format!(
            "live probe not authorized: review --print-plan, then pass --allow-live with {LIVE_ENV}=1"
        ));
    }
    if let Some(node) = &args.render_node {
        // Byte comparison: `Path` equality ignores `//` and a trailing `/`.
        if node.as_os_str() != APPROVED_LIVE_RENDER_NODE {
            return Some(format!(
                "live --render-node accepts only {APPROVED_LIVE_RENDER_NODE}; other nodes need separate approval"
            ));
        }
    }
    if args.nvidia_render_bundle && args.render_node.is_none() {
        return Some(format!(
            "live --nvidia-render-bundle needs --render-node {APPROVED_LIVE_RENDER_NODE}"
        ));
    }
    None
}

struct Report {
    checks: Vec<Value>,
}

impl Report {
    fn check(&mut self, name: &str, pass: bool, evidence: Value) -> bool {
        self.checks
            .push(json!({"name": name, "pass": pass, "evidence": evidence}));
        pass
    }

    /// Records a check and turns a failure into an error that stops the run.
    fn require(&mut self, name: &str, pass: bool, evidence: Value) -> ProbeResult<()> {
        if self.check(name, pass, evidence) {
            Ok(())
        } else {
            Err(format!("check {name} failed"))
        }
    }

    fn passed(&self, name: &str) -> bool {
        self.checks
            .iter()
            .any(|c| c["name"] == name && c["pass"] == true)
    }
}

fn io_err(what: &str) -> impl Fn(io::Error) -> String + '_ {
    move |err| format!("{what}: {err}")
}

fn check_stop(stop: &AtomicBool) -> ProbeResult<()> {
    if stop.load(Ordering::SeqCst) {
        Err("interrupted by signal".into())
    } else {
        Ok(())
    }
}

/// Mode-0700 directory created by this run. Removal checks the device and
/// inode recorded at creation so a swapped path is never deleted.
struct PrivateRoot {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl PrivateRoot {
    fn create(parent: &Path) -> ProbeResult<Self> {
        let uid = rustix::process::getuid().as_raw();
        for _ in 0..8 {
            let path = parent.join(format!("mh{}", random_suffix()?));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let meta = fs::symlink_metadata(&path).map_err(io_err("stat runtime"))?;
                    let root = Self {
                        path,
                        dev: meta.dev(),
                        ino: meta.ino(),
                    };
                    let mode = meta.permissions().mode() & 0o7777;
                    if !meta.is_dir() || mode != 0o700 || meta.uid() != uid {
                        return Err(format!("private root has mode {mode:o}, expected 700"));
                    }
                    return Ok(root);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(format!("create private root: {err}")),
            }
        }
        Err("could not pick an unused private root name".into())
    }

    fn remove(&self) -> ProbeResult<()> {
        match fs::symlink_metadata(&self.path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(format!("stat private root: {err}")),
            Ok(meta) => {
                if !meta.is_dir() || meta.dev() != self.dev || meta.ino() != self.ino {
                    return Err("private root no longer refers to the created directory".into());
                }
            }
        }
        fs::remove_dir_all(&self.path).map_err(io_err("remove private root"))
    }
}

fn random_suffix() -> ProbeResult<String> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 6];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(io_err("read /dev/urandom"))?;
    Ok(bytes
        .iter()
        .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
        .collect())
}

/// Files and directories inside the private root.
struct Layout {
    root: PathBuf,
    runtime: PathBuf,
    home: PathBuf,
    config_dir: PathBuf,
    config: PathBuf,
    log: PathBuf,
    listener: PathBuf,
}

impl Layout {
    fn new(root: &Path) -> Self {
        let runtime = root.join("r");
        Self {
            root: root.to_owned(),
            listener: runtime.join("sc"),
            runtime,
            home: root.join("home"),
            config_dir: root.join("cfg"),
            config: root.join("cfg").join("realm.lua"),
            log: root.join("wrapper.log"),
        }
    }
}

/// Owns every resource the probe creates. At most one wrapper exists at a
/// time and it always lives in `compositor` while it runs, whether it is a
/// short validation run or the compositor. Cleanup runs exactly once,
/// either explicitly or from `Drop` on an early return or panic. It signals
/// only the bwrap process group this run spawned, after the identity gate
/// in `compositor_sandbox`. The group signal reaches bwrap only; the
/// sandboxed program is in its own session (`--new-session`) and dies
/// through `--die-with-parent`. An empty `sandbox_pids_left` is the proof
/// that the sandbox is gone.
struct Guard {
    root: Option<PrivateRoot>,
    compositor: Option<SandboxedCompositor>,
    baseline_pids: BTreeSet<u32>,
    sandbox_pids: Vec<u32>,
    /// PID and command name of every process under the compositor wrapper,
    /// recorded once the nested compositor is ready.
    nested_record: Vec<(u32, String)>,
    cleaned: Option<Value>,
}

impl Guard {
    fn cleanup(&mut self) -> Value {
        if let Some(done) = &self.cleaned {
            return done.clone();
        }
        let mut result = json!({});
        let mut compositor_gone = true;
        if let Some(mut compositor) = self.compositor.take() {
            self.record_sandbox_pids(compositor.pid());
            let term = compositor.terminate(&self.baseline_pids, TERM_TIMEOUT);
            let left = wait_gone(&self.sandbox_pids);
            compositor_gone = term["reaped"] == true && left.is_empty();
            result["wrapper"] = term;
            result["sandbox_pids_left"] = json!(left);
        }
        if let Some(root) = self.root.take() {
            if compositor_gone {
                let removed = root.remove();
                result["runtime_removed"] = json!(removed.is_ok() && !root.path.exists());
                if let Err(err) = removed {
                    result["runtime_error"] = json!(err);
                }
            } else {
                // A compositor that may still run keeps its files for a human.
                result["runtime_removed"] = json!(false);
                result["runtime_error"] = json!("kept because the sandbox was not confirmed gone");
            }
        }
        self.cleaned = Some(result.clone());
        result
    }
}

impl Guard {
    /// Adds the wrapper's current descendants to the recorded sandbox PIDs.
    fn record_sandbox_pids(&mut self, wrapper: u32) {
        for pid in compositor_sandbox::descendants(wrapper) {
            if !self.sandbox_pids.contains(&pid) {
                self.sandbox_pids.push(pid);
            }
        }
        self.sandbox_pids.sort_unstable();
    }

    /// Takes ownership of a newly spawned wrapper. The slot must be empty.
    fn adopt(&mut self, compositor: SandboxedCompositor) -> ProbeResult<&mut SandboxedCompositor> {
        if self.compositor.is_some() {
            return Err("a wrapper is already running".into());
        }
        self.sandbox_pids.clear();
        Ok(self.compositor.insert(compositor))
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Teardown evidence is valid only for a nested run that recorded a
/// non-empty sandbox with exactly one Hyprland, and only when none of the
/// recorded PIDs is left.
fn teardown_proven(record: &[(u32, String)], left: &Value) -> bool {
    let hyprlands = record.iter().filter(|(_, c)| c == "Hyprland").count();
    !record.is_empty() && hyprlands == 1 && left.as_array().is_some_and(Vec::is_empty)
}

/// Waits for recorded sandbox PIDs to disappear; returns those still present.
fn wait_gone(pids: &[u32]) -> Vec<u32> {
    let deadline = Instant::now() + Duration::from_secs(3);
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

fn comm(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| c.trim_end().to_owned())
        .unwrap_or_default()
}

fn hyprland_pids() -> BTreeSet<u32> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| comm(*pid) == "Hyprland")
        .collect()
}

fn x11_entries() -> BTreeSet<String> {
    fs::read_dir(X11_DIR)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

/// Resolves a binary from the system package tree only. `PATH` is ignored,
/// and a path that resolves outside `/usr` is refused.
fn system_binary(path: &str) -> ProbeResult<PathBuf> {
    let resolved = fs::canonicalize(path).map_err(|e| format!("resolve {path}: {e}"))?;
    if !resolved.starts_with("/usr") {
        return Err(format!("{path} resolves outside /usr"));
    }
    let meta = fs::metadata(&resolved).map_err(|e| format!("stat {path}: {e}"))?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 || meta.uid() != 0 {
        return Err(format!("{path} is not a root-owned executable file"));
    }
    Ok(resolved)
}

fn is_socket(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

/// Strips comments and rejects any forbidden token.
fn validate_config(text: &str) -> Result<(), Vec<String>> {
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

/// Reads a `getoption` JSON reply as a boolean that was set by the config.
fn option_value(reply: &Value) -> Option<(bool, bool)> {
    let value = reply
        .get("bool")
        .or_else(|| reply.get("int"))
        .and_then(|v| v.as_bool().or_else(|| v.as_i64().map(|i| i != 0)))?;
    let set = reply.get("set")?.as_bool()?;
    Some((value, set))
}

fn redact_text(text: &str, paths: &[&Path]) -> String {
    let mut out = text.to_owned();
    for path in paths {
        let raw = path.to_string_lossy();
        if !raw.is_empty() {
            out = out.replace(raw.as_ref(), &format!("<{}>", redact_path(path)));
        }
    }
    out
}

/// Value of `name` in a NUL-separated `/proc/<pid>/environ` blob.
fn environ_value(environ: &[u8], name: &str) -> Option<String> {
    environ
        .split(|b| *b == 0)
        .filter_map(|entry| std::str::from_utf8(entry).ok())
        .find_map(|entry| entry.strip_prefix(name)?.strip_prefix('='))
        .map(str::to_owned)
}

/// Last PID on the `NSpid:` line of `/proc/<pid>/status`: the PID inside the
/// innermost namespace.
fn innermost_pid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))?
        .split_whitespace()
        .last()?
        .parse()
        .ok()
}

/// Identity facts about the nested compositor as seen from the host. Used
/// as evidence only; the probe never signals this process.
fn nested_identity(pid: u32, baseline: &BTreeSet<u32>, lock_pid: u32) -> (bool, Value) {
    let exe = fs::read_link(format!("/proc/{pid}/exe")).ok();
    let exe_ok = exe
        .as_deref()
        .is_some_and(|e| e.file_name().is_some_and(|n| n == "Hyprland"));
    let runtime = fs::read(format!("/proc/{pid}/environ"))
        .ok()
        .and_then(|env| environ_value(&env, "XDG_RUNTIME_DIR"));
    let ns_pid = fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| innermost_pid(&s));
    let pass = exe_ok
        && !baseline.contains(&pid)
        && runtime.as_deref() == Some(SANDBOX_RUNTIME)
        && ns_pid == Some(lock_pid);
    (
        pass,
        json!({
            "host_pid": pid,
            "exe": exe.as_deref().map(redact_path),
            "in_baseline": baseline.contains(&pid),
            "xdg_runtime_dir": runtime,
            "namespace_pid": ns_pid,
            "lock_pid": lock_pid,
        }),
    )
}

/// The sorted `nvidia*` names `/dev` must hold: the bundle's nodes or none.
fn expected_nvidia_dev(bundle: bool) -> Vec<String> {
    if !bundle {
        return Vec::new();
    }
    let mut names: Vec<String> = NvidiaBundle::node_paths()
        .iter()
        .filter_map(|p| p.strip_prefix("/dev/"))
        .map(String::from)
        .collect();
    names.sort();
    names
}

/// Maps a canonical host-side path back into the sandbox: strips the exact
/// canonical sandbox root (component-wise, so `/x/rootx` is not under
/// `/x/root`) and returns the remaining path as an absolute sandbox path.
/// Anything outside the root, or not a plain normal path, is `None`.
fn inside_root(canonical_root: &Path, canonical: &Path) -> Option<PathBuf> {
    // `components()` hides `.`, `//` and trailing `/`, so require both inputs
    // to already be in normal form, byte for byte.
    let normal = |p: &Path| {
        p.is_absolute() && p.as_os_str() == p.components().collect::<PathBuf>().as_os_str()
    };
    if !normal(canonical_root) || !normal(canonical) {
        return None;
    }
    let rest = canonical.strip_prefix(canonical_root).ok()?;
    if !rest.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(Path::new("/").join(rest))
}

/// Whether `<root>/sys/dev/char/<char_id>` resolves, inside the sandbox, to
/// exactly the sysfs directory the host verification found. `root` is
/// `/proc/PID/root`, whose canonical form is the sandbox root as seen from
/// the probe (often `/`), so both sides are canonicalized before stripping.
fn sandbox_sysfs_matches(root: &Path, char_id: &str, verified: &Path) -> bool {
    let Ok(canonical_root) = fs::canonicalize(root) else {
        return false;
    };
    let link = root.join("sys/dev/char").join(char_id);
    fs::canonicalize(link)
        .ok()
        .and_then(|target| inside_root(&canonical_root, &target))
        .is_some_and(|inside| inside == verified)
}

fn sys_identity_ok(identity: Option<bool>) -> bool {
    identity == Some(true)
}

/// Device inodes `bwrap --dev` creates in the private `/dev`.
const BWRAP_DEV_INODES: &[&str] = &[
    "full", "null", "pts/ptmx", "random", "tty", "urandom", "zero",
];
const MAX_DEV_WALK: usize = 4096;

/// Every character or block device inode that may exist under the sandbox
/// `/dev`, sorted: bwrap's basic nodes plus exactly the approved GPU nodes.
fn allowed_dev_inodes(render: Option<&Path>, bundle: bool) -> Vec<String> {
    let mut allowed: Vec<String> = BWRAP_DEV_INODES.iter().map(|n| (*n).to_string()).collect();
    let gpu = render.map(|n| n.to_string_lossy().into_owned());
    let nvidia = NvidiaBundle::node_paths().map(String::from);
    let extra = gpu.into_iter().chain(nvidia.into_iter().filter(|_| bundle));
    allowed.extend(extra.filter_map(|p| p.strip_prefix("/dev/").map(String::from)));
    allowed.sort();
    allowed
}

/// Relative paths of all device inodes under `dir`, without following
/// symlinks. `None` if the tree cannot be read or is unexpectedly large.
fn dev_inodes(dir: &Path) -> Option<Vec<String>> {
    let mut found = Vec::new();
    let mut stack = vec![PathBuf::new()];
    let mut seen = 0;
    while let Some(rel) = stack.pop() {
        for entry in fs::read_dir(dir.join(&rel)).ok()? {
            seen += 1;
            if seen > MAX_DEV_WALK {
                return None;
            }
            let entry = entry.ok()?;
            let kind = entry.file_type().ok()?;
            let path = rel.join(entry.file_name());
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_char_device() || kind.is_block_device() {
                found.push(path.to_string_lossy().into_owned());
            }
        }
    }
    found.sort();
    Some(found)
}

/// Mount options of every mount at or under `/sys`, from a
/// `/proc/PID/mountinfo` text (mount points are relative to that process's
/// root).
fn sys_mounts(mountinfo: &str) -> Vec<(String, bool)> {
    mountinfo
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let (point, opts) = (*fields.get(4)?, *fields.get(5)?);
            (point == "/sys" || point.starts_with("/sys/"))
                .then(|| (point.to_string(), opts.split(',').any(|o| o == "ro")))
        })
        .collect()
}

/// Sysfs must be absent without a render node, and present and read-only
/// everywhere (including submounts) with one.
fn sys_mounts_ok(mounts: &[(String, bool)], gpu: bool) -> bool {
    if !gpu {
        return mounts.is_empty();
    }
    mounts.iter().any(|(point, _)| point == "/sys") && mounts.iter().all(|(_, ro)| *ro)
}

/// What the compositor can see, read through `/proc/<pid>/root`.
fn sandbox_view(
    pid: u32,
    render: Option<&VerifiedRenderNode>,
    bundle: Option<&NvidiaBundle>,
) -> (bool, Value) {
    let root = PathBuf::from(format!("/proc/{pid}/root"));
    let list = |rel: &str| -> Option<Vec<String>> {
        let mut names: Vec<String> = fs::read_dir(root.join(rel))
            .ok()?
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        Some(names)
    };
    let exists = |rel: &str| fs::symlink_metadata(root.join(rel)).is_ok();
    // Setuid helpers such as /usr/bin/nvidia-modprobe must not gain privileges.
    let no_new_privs = fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|l| l.strip_prefix("NoNewPrivs:"))
                .map(|v| v.trim() == "1")
        });
    let dev = list("dev");
    let dri = list("dev/dri");
    let dev_inodes = dev_inodes(&root.join("dev"));
    let allowed_inodes = allowed_dev_inodes(render.map(|n| n.path()), bundle.is_some());
    let unexpected_inodes: Option<Vec<String>> = dev_inodes.as_ref().map(|found| {
        found
            .iter()
            .filter(|n| !allowed_inodes.contains(n))
            .cloned()
            .collect()
    });
    let sys_mounts = fs::read_to_string(format!("/proc/{pid}/mountinfo"))
        .ok()
        .map(|info| sys_mounts(&info));
    // With a node, the sandbox sysfs must identify it as the host did.
    let sysfs_identity =
        render.map(|node| sandbox_sysfs_matches(&root, &node.char_id(), node.sysfs_dir()));
    let run_user = list("run/user");
    let expected_dri = render.map(|node| vec![redact_path(node.path())]);
    // Exactly the bundle's NVIDIA nodes, or none.
    let nvidia: Vec<String> = dev
        .iter()
        .flatten()
        .filter(|n| n.starts_with("nvidia"))
        .cloned()
        .collect();
    let expected_nvidia = expected_nvidia_dev(bundle.is_some());
    // No other NVIDIA, card, control, input or GPU node may appear in /dev.
    let foreign_dev: Vec<String> = dev
        .iter()
        .flatten()
        .filter(|n| {
            [
                "nvidia", "card", "dri", "input", "uinput", "kfd", "mali", "fb", "hidraw", "uhid",
            ]
            .iter()
            .any(|p| n.starts_with(p))
        })
        .filter(|n| !(render.is_some() && n.as_str() == "dri"))
        .filter(|n| !(bundle.is_some() && expected_nvidia.contains(n)))
        .cloned()
        .collect();
    let exposed: Vec<&str> = [
        "dev/input",
        "dev/uinput",
        "run/seatd.sock",
        "run/dbus",
        "run/systemd",
        "run/udev",
        "tmp/.X11-unix",
    ]
    .into_iter()
    .filter(|rel| exists(rel))
    .collect();
    let sys_ok = match render {
        Some(_) => {
            sys_identity_ok(sysfs_identity)
                && sys_mounts
                    .as_deref()
                    .is_some_and(|m| sys_mounts_ok(m, true))
        }
        None => {
            !exists("sys")
                && sys_mounts
                    .as_deref()
                    .is_some_and(|m| sys_mounts_ok(m, false))
        }
    };
    let pass = dev.is_some()
        && dri == expected_dri
        && sys_ok
        && foreign_dev.is_empty()
        && nvidia == expected_nvidia
        && no_new_privs == Some(true)
        && unexpected_inodes.as_ref().is_some_and(Vec::is_empty)
        && run_user.as_deref() == Some(&["realm".to_string()][..])
        && exposed.is_empty();
    (
        pass,
        json!({
            "dev": dev,
            "dev_dri": dri,
            "foreign_dev": foreign_dev,
            "dev_nvidia": nvidia,
            "dev_nvidia_expected": expected_nvidia,
            "no_new_privs": no_new_privs,
            "dev_inodes": dev_inodes,
            "dev_inodes_unexpected": unexpected_inodes,
            "sys_mounts": sys_mounts.as_ref().map(|m| m
                .iter()
                .map(|(point, ro)| json!({"mount": point, "read_only": ro}))
                .collect::<Vec<_>>()),
            "sys_render_identity": sysfs_identity,
            "run_user": run_user,
            "exposed": exposed,
        }),
    )
}

struct WaylandEvidence {
    raw: Vec<String>,
    filtered: Vec<String>,
    listener_created: ProbeResult<()>,
    revoked: ProbeResult<String>,
}

/// Runs the raw-vs-filtered registry checks against `socket`. Blocking
/// Wayland calls run on this worker so the main thread can still enforce a
/// deadline and stop the wrapper.
fn wayland_checks(
    socket: &Path,
    listener_path: &Path,
    instance_id: &str,
) -> ProbeResult<WaylandEvidence> {
    let raw =
        security_context::list_globals(UnixStream::connect(socket).map_err(io_err("raw connect"))?)
            .map_err(|e| format!("raw registry: {e}"))?;
    let broker_stream = UnixStream::connect(socket).map_err(io_err("broker connect"))?;
    let listener =
        FilteredListener::create(broker_stream, listener_path, "boundary-probe", instance_id);
    let listener = match listener {
        Ok(listener) => listener,
        Err(err) => {
            return Ok(WaylandEvidence {
                raw,
                filtered: Vec::new(),
                listener_created: Err(err.to_string()),
                revoked: Err("listener was not created".into()),
            });
        }
    };
    let filtered = UnixStream::connect(listener_path)
        .map_err(io_err("filtered connect"))
        .and_then(|s| {
            security_context::list_globals(s).map_err(|e| format!("filtered registry: {e}"))
        });
    let revoked = listener
        .revoke()
        .map_err(|e| format!("revoke: {e}"))
        .and_then(|()| wait_refused(listener_path));
    Ok(WaylandEvidence {
        raw,
        filtered: filtered?,
        listener_created: Ok(()),
        revoked,
    })
}

fn wait_refused(path: &Path) -> ProbeResult<String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match UnixStream::connect(path) {
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                return Ok("connection_refused".into());
            }
            Err(err) => return Err(format!("unexpected connect error: {err}")),
            Ok(_) if Instant::now() < deadline => thread::sleep(POLL),
            Ok(_) => return Err("listener still accepts connections".into()),
        }
    }
}

/// Waits for exactly one lock file in the owned runtime whose sockets answer.
fn wait_ready(
    compositor: &mut SandboxedCompositor,
    runtime: &Path,
    stop: &AtomicBool,
) -> ProbeResult<Instance> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        check_stop(stop)?;
        if let Some(status) = compositor.try_wait().map_err(io_err("wait wrapper"))? {
            return Err(format!("compositor wrapper exited before ready: {status}"));
        }
        let instances =
            hypr_ipc::read_lock_files(runtime).map_err(io_err("read nested lock files"))?;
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

struct HostContext {
    runtime: PathBuf,
    signature: String,
    wayland: PathBuf,
}

fn host_context() -> ProbeResult<HostContext> {
    let runtime =
        PathBuf::from(env::var_os("XDG_RUNTIME_DIR").ok_or("XDG_RUNTIME_DIR is not set")?);
    if !runtime.is_absolute() {
        return Err("XDG_RUNTIME_DIR is not absolute".into());
    }
    let meta = fs::metadata(&runtime).map_err(io_err("stat XDG_RUNTIME_DIR"))?;
    if meta.uid() != rustix::process::getuid().as_raw() || meta.permissions().mode() & 0o077 != 0 {
        return Err("XDG_RUNTIME_DIR is not private to this user".into());
    }
    let signature = env::var("HYPRLAND_INSTANCE_SIGNATURE")
        .map_err(|_| "HYPRLAND_INSTANCE_SIGNATURE is not set")?;
    hypr_ipc::validate_signature(&signature).map_err(|e| e.to_string())?;
    let display = env::var_os("WAYLAND_DISPLAY").ok_or("WAYLAND_DISPLAY is not set")?;
    let wayland = runtime.join(display);
    if !is_socket(&wayland) {
        return Err("host WAYLAND_DISPLAY is not a socket".into());
    }
    check_socket_path(&wayland)?;
    Ok(HostContext {
        runtime,
        signature,
        wayland,
    })
}

struct Binaries {
    bwrap: PathBuf,
    hyprland: PathBuf,
}

fn binaries() -> ProbeResult<Binaries> {
    Ok(Binaries {
        bwrap: system_binary("/usr/bin/bwrap")?,
        hyprland: system_binary("/usr/bin/Hyprland")?,
    })
}

fn render_node(args: &Args) -> ProbeResult<Option<RenderNode>> {
    args.render_node
        .as_deref()
        .map(|p| RenderNode::parse(p).map_err(|e| e.to_string()))
        .transpose()
}

/// Parses and verifies the selected node against the live device and sysfs
/// (read-only). Any failure is an error; there is no fallback.
fn verified_render_node(args: &Args) -> ProbeResult<Option<VerifiedRenderNode>> {
    render_node(args)?
        .map(|n| n.verify_device().map_err(|e| e.to_string()))
        .transpose()
}

/// Verifies the NVIDIA bundle against the verified render node (read-only).
/// Not requested is `None`; requested without a node, or any failed check,
/// is an error with no fallback.
fn verified_nvidia_bundle(
    args: &Args,
    node: Option<&VerifiedRenderNode>,
) -> ProbeResult<Option<NvidiaBundle>> {
    if !args.nvidia_render_bundle {
        return Ok(None);
    }
    let node = node.ok_or("--nvidia-render-bundle needs --render-node")?;
    node.verify_nvidia_bundle()
        .map(Some)
        .map_err(|e| e.to_string())
}

fn bundle_evidence(bundle: Option<&NvidiaBundle>) -> Value {
    match bundle {
        None => json!({"selected": false}),
        Some(b) => json!({
            "selected": true,
            "nodes": NvidiaBundle::node_paths(),
            "identity_source": match b.source() {
                NvidiaIdentitySource::Sysfs => "sysfs /sys/dev/char/195:0/device",
                NvidiaIdentitySource::DriverProcfs => "procfs /proc/driver/nvidia/gpus",
            },
            "pci_slot_matches_render_node": b.bus_location(),
            "same_gpu_check": "nvidia0 identity; nvidiactl and nvidia-modeset are driver-global nodes checked by number",
            "not_bound": ["/dev/dri/card*", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools", "/dev/nvidia-caps"],
            "verified": true,
        }),
    }
}

fn sandbox_inputs(
    bins: &Binaries,
    layout: &Layout,
    host: &Path,
    node: Option<VerifiedRenderNode>,
    bundle: Option<NvidiaBundle>,
) -> SandboxInputs {
    SandboxInputs {
        bwrap: bins.bwrap.clone(),
        hyprland: bins.hyprland.clone(),
        runtime: layout.runtime.clone(),
        home: layout.home.clone(),
        config: layout.config.clone(),
        host_wayland: host.to_owned(),
        render_node: node,
        nvidia_bundle: bundle,
    }
}

/// Review stage: prints the exact wrapper argv. Creates nothing and runs
/// nothing.
fn print_plan(args: &Args) -> ProbeResult<Value> {
    let host = host_context()?;
    let bins = binaries()?;
    let layout = Layout::new(&host.runtime.join("mhXXXXXX"));
    let node = verified_render_node(args)?;
    let bundle = verified_nvidia_bundle(args, node.as_ref())?;
    let nvidia = bundle_evidence(bundle.as_ref());
    let inputs = sandbox_inputs(&bins, &layout, &host.wayland, node, bundle);
    let mut plans = serde_json::Map::new();
    for (name, invocation) in [
        ("version", Invocation::VersionJson),
        ("verify_config", Invocation::VerifyConfig),
        ("run", Invocation::Run),
    ] {
        let plan = SandboxPlan::new(&inputs, invocation).map_err(|e| e.to_string())?;
        let host_rt = host.runtime.to_string_lossy();
        let mut argv = vec![plan.program().to_string_lossy().into_owned()];
        argv.extend(plan.args().iter().map(|a| {
            a.to_string_lossy()
                .replace(host_rt.as_ref(), "$XDG_RUNTIME_DIR")
        }));
        plans.insert(name.into(), json!(argv));
    }
    Ok(json!({
        "probe": "boundary",
        "mode": "print_plan",
        "executed": false,
        "wrapper_env": "empty (env_clear), bwrap leads its own process group, stdin /dev/null, output to files",
        "live_render_node": format!("only {APPROVED_LIVE_RENDER_NODE}, after device verification"),
        "live_nvidia_bundle": format!(
            "only with {APPROVED_LIVE_RENDER_NODE}: /dev/nvidiactl, /dev/nvidia0 and /dev/nvidia-modeset, nvidia0 on the same PCI device"
        ),
        "nvidia_bundle": nvidia,
        "sandbox_env": compositor_sandbox::sandbox_env()
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>(),
        "plans": plans,
    }))
}

struct Baseline {
    snapshot: HostSnapshot,
    hyprland_pids: BTreeSet<u32>,
    x11: BTreeSet<String>,
}

fn write_private(path: &Path, contents: &[u8]) -> ProbeResult<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(contents))
        .map_err(io_err("write private file"))
}

fn read_bounded(path: &Path) -> String {
    let mut text = String::new();
    let _ = File::open(path).and_then(|f| f.take(MAX_VALIDATION_OUTPUT).read_to_string(&mut text));
    text
}

/// Output of a finished validation run.
struct Validation {
    status: String,
    success: bool,
    stdout: String,
    stderr: String,
}

/// Runs a short wrapper invocation owned by the guard. Output goes to
/// private files, the wait is bounded and honours the stop flag, and on any
/// failure the wrapper stays in the guard so the identity-gated cleanup
/// stops it.
fn run_validation(
    guard: &mut Guard,
    plan: &SandboxPlan,
    layout: &Layout,
    name: &str,
    stop: &AtomicBool,
) -> ProbeResult<Validation> {
    let out_path = layout.root.join(format!("{name}.out"));
    let err_path = layout.root.join(format!("{name}.err"));
    let open = |path: &Path| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(io_err("open validation output"))
    };
    let (stdout, stderr) = (open(&out_path)?, open(&err_path)?);
    let child = plan
        .spawn(stdout, stderr)
        .map_err(|e| format!("spawn {name} wrapper: {e}"))?;
    let pid = guard.adopt(child)?.pid();
    let deadline = Instant::now() + VALIDATION_TIMEOUT;
    let status = loop {
        let step = (Instant::now() + Duration::from_millis(250)).min(deadline);
        let outcome = guard
            .compositor
            .as_mut()
            .ok_or("wrapper missing")?
            .wait_until(step, stop)
            .map_err(|e| format!("wait {name} wrapper: {e}"))?;
        guard.record_sandbox_pids(pid);
        match outcome {
            WaitOutcome::Exited(status) => break status,
            WaitOutcome::Stopped => return Err("interrupted by signal".into()),
            WaitOutcome::TimedOut if Instant::now() >= deadline => {
                return Err(format!("{name} wrapper did not finish in time"));
            }
            WaitOutcome::TimedOut => {}
        }
    };
    // The wrapper is reaped; its sandbox must be gone before the slot frees.
    let left = wait_gone(&guard.sandbox_pids);
    if !left.is_empty() {
        return Err(format!("{name} sandbox processes still present: {left:?}"));
    }
    guard.compositor = None;
    guard.sandbox_pids.clear();
    Ok(Validation {
        status: status.to_string(),
        success: status.success(),
        stdout: read_bounded(&out_path),
        stderr: read_bounded(&err_path),
    })
}

fn run(
    report: &mut Report,
    guard: &mut Guard,
    stop: &AtomicBool,
    host: &HostContext,
    baseline: &Baseline,
    args: &Args,
) -> ProbeResult<()> {
    let bins = binaries()?;
    // Verified before anything is created; a failure stops the run.
    let node = match verified_render_node(args) {
        Ok(node) => node,
        Err(err) => {
            report.check("render_node", false, json!({"error": err}));
            return Err(err);
        }
    };
    report.check(
        "render_node",
        true,
        match &node {
            None => json!({"selected": null}),
            Some(n) => json!({
                "selected": redact_path(n.path()),
                "char_device": n.char_id(),
                "verified": true,
            }),
        },
    );
    let bundle = match verified_nvidia_bundle(args, node.as_ref()) {
        Ok(bundle) => bundle,
        Err(err) => {
            report.check("nvidia_bundle", false, json!({"error": err}));
            return Err(err);
        }
    };
    report.check("nvidia_bundle", true, bundle_evidence(bundle.as_ref()));

    // Private root.
    let root = PrivateRoot::create(&host.runtime)?;
    let layout = Layout::new(&root.path);
    guard.root = Some(root);
    for dir in [&layout.runtime, &layout.home, &layout.config_dir] {
        DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(io_err("create private subdir"))?;
    }
    let modes: Vec<String> = [
        &layout.root,
        &layout.runtime,
        &layout.home,
        &layout.config_dir,
    ]
    .iter()
    .map(|d| {
        fs::symlink_metadata(d)
            .map(|m| format!("{:o}", m.permissions().mode() & 0o7777))
            .unwrap_or_default()
    })
    .collect();
    report.require(
        "private_runtime",
        modes.iter().all(|m| m == "700"),
        json!({"root": redact_path(&layout.root), "modes": modes}),
    )?;

    let budget = max_compositor_socket_len(&layout.runtime);
    let wayland_len = host.wayland.as_os_str().len();
    report.require(
        "socket_path_budget",
        runtime_dir_fits(&layout.runtime)
            && check_socket_path(&layout.listener).is_ok()
            && wayland_len <= MAX_SOCKET_PATH_BYTES,
        json!({
            "runtime_len": layout.runtime.as_os_str().len(),
            "max_nested_socket_len": budget,
            "host_wayland_len": wayland_len,
            "limit": MAX_SOCKET_PATH_BYTES,
        }),
    )?;

    // Config.
    let static_check = validate_config(REALM_CONFIG);
    report.require(
        "config_static",
        static_check.is_ok(),
        json!({"config": "realm.lua", "forbidden_tokens": static_check.err().unwrap_or_default()}),
    )?;
    write_private(&layout.config, REALM_CONFIG.as_bytes())?;

    let inputs = sandbox_inputs(&bins, &layout, &host.wayland, node.clone(), bundle.clone());
    let plan = |invocation| SandboxPlan::new(&inputs, invocation).map_err(|e| e.to_string());

    // Version, inside the wrapper, compared with the host (read-only IPC).
    let version_out = run_validation(
        guard,
        &plan(Invocation::VersionJson)?,
        &layout,
        "version",
        stop,
    )?;
    let version: Value = serde_json::from_str(&version_out.stdout).unwrap_or(Value::Null);
    let host_version = hypr_ipc::query(
        &hypr_ipc::command_socket(&host.runtime, &host.signature).map_err(|e| e.to_string())?,
        Query::Version,
    )
    .map_err(|e| format!("host version: {e}"))?;
    report.require(
        "hyprland_binary",
        version_out.success
            && version["version"] == EXPECTED_VERSION
            && host_version["version"] == EXPECTED_VERSION,
        json!({
            "binary": redact_path(&bins.hyprland),
            "wrapper": redact_path(&bins.bwrap),
            "status": version_out.status,
            "nested_version": version["version"],
            "host_version": host_version["version"],
            "commit": version["commit"],
            "stderr_tail": redact_text(
                version_out.stderr.lines().last().unwrap_or(""),
                &[&layout.root, &host.runtime],
            ),
        }),
    )?;
    check_stop(stop)?;

    // Note: Hyprland 0.57.2's `--verify-config` CLI segfaults upstream in
    // `wl_event_loop_add_fd(NULL)` (`postConfigReload`). We verify zero config
    // errors (`j/configerrors`) right after the nested instance starts below.
    check_stop(stop)?;

    // Launch.
    let log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&layout.log)
        .map_err(io_err("open wrapper log"))?;
    let log_err = log.try_clone().map_err(io_err("clone wrapper log"))?;
    let compositor = plan(Invocation::Run)?
        .spawn(log, log_err)
        .map_err(io_err("spawn compositor wrapper"))?;
    let compositor = guard.adopt(compositor)?;
    let wrapper_pid = compositor.pid();

    let instance = match wait_ready(compositor, &layout.runtime, stop) {
        Ok(instance) => instance,
        Err(err) => {
            let tail = fs::read_to_string(&layout.log).unwrap_or_default();
            let tail: Vec<&str> = tail.lines().rev().take(15).collect();
            let tail: Vec<&str> = tail.into_iter().rev().collect();
            report.check(
                "nested_started",
                false,
                json!({"error": err, "log_tail": redact_text(&tail.join("\n"), &[&layout.root, &host.runtime])}),
            );
            return Err(err);
        }
    };
    let sandbox_pids = compositor_sandbox::descendants(wrapper_pid);
    guard.record_sandbox_pids(wrapper_pid);
    guard.nested_record = sandbox_pids.iter().map(|p| (*p, comm(*p))).collect();
    let nested_socket = layout.runtime.join(&instance.wayland_socket);
    report.require(
        "nested_started",
        !baseline.hyprland_pids.contains(&wrapper_pid),
        json!({
            "wrapper_pid": wrapper_pid,
            "wayland_socket": instance.wayland_socket,
            "sandbox_pids": sandbox_pids,
        }),
    )?;

    let hyprs: Vec<u32> = sandbox_pids
        .iter()
        .copied()
        .filter(|p| comm(*p) == "Hyprland")
        .collect();
    let (identity_ok, identity) = match hyprs.as_slice() {
        [pid] => nested_identity(*pid, &baseline.hyprland_pids, instance.pid),
        _ => (false, json!({"hyprland_pids_under_wrapper": hyprs})),
    };
    report.require("nested_identity", identity_ok, identity)?;
    let (view_ok, view) = sandbox_view(hyprs[0], node.as_ref(), bundle.as_ref());
    report.require("sandbox_view", view_ok, view)?;

    // Nested IPC lives only in the owned runtime.
    let nested_ipc = hypr_ipc::command_socket(&layout.runtime, &instance.signature)
        .map_err(|e| e.to_string())?;
    let nested_version =
        hypr_ipc::query(&nested_ipc, Query::Version).map_err(|e| format!("nested version: {e}"))?;
    let monitors = hypr_ipc::query(&nested_ipc, Query::Monitors)
        .map_err(|e| format!("nested monitors: {e}"))?;
    let host_instances =
        hypr_ipc::list_instances(&host.runtime).map_err(io_err("list host instances"))?;
    let leaked = host_instances
        .iter()
        .any(|i| i.signature == instance.signature || hyprs.contains(&i.pid));
    report.require(
        "nested_ipc_private",
        nested_version["version"] == EXPECTED_VERSION && !leaked,
        json!({
            "socket": redact_path(&nested_ipc),
            "version": nested_version["version"],
            "monitors": monitors.as_array().map_or(0, Vec::len),
            "visible_in_host_runtime": leaked,
        }),
    )?;

    let config_errors = hypr_ipc::query(&nested_ipc, Query::ConfigErrors)
        .and_then(|v| hypr_ipc::parse_config_errors(&v))
        .map_err(|e| format!("nested configerrors: {e}"))?;
    report.require(
        "config_verified",
        config_errors.is_empty(),
        json!({
            "method": "post_start_ipc_configerrors",
            "errors": config_errors,
        }),
    )?;

    let xwayland = hypr_ipc::query(&nested_ipc, Query::GetOption(OptionName::XwaylandEnabled))
        .map_err(|e| e.to_string())?;
    let enforce = hypr_ipc::query(
        &nested_ipc,
        Query::GetOption(OptionName::EnforcePermissions),
    )
    .map_err(|e| e.to_string())?;
    let animations = hypr_ipc::query(&nested_ipc, Query::GetOption(OptionName::AnimationsEnabled))
        .map_err(|e| e.to_string())?;
    report.require(
        "nested_options",
        option_value(&xwayland) == Some((false, true))
            && option_value(&enforce) == Some((false, true))
            && option_value(&animations) == Some((false, true)),
        json!({
            "xwayland_enabled": xwayland,
            "enforce_permissions": enforce,
            "animations_enabled": animations,
        }),
    )?;
    check_stop(stop)?;

    // Raw vs filtered registries.
    let (tx, rx) = mpsc::channel();
    {
        let socket = nested_socket.clone();
        let listener = layout.listener.clone();
        let instance_id = format!("probe-{wrapper_pid}");
        thread::spawn(move || {
            let _ = tx.send(wayland_checks(&socket, &listener, &instance_id));
        });
    }
    let deadline = Instant::now() + WAYLAND_TIMEOUT;
    let evidence = loop {
        check_stop(stop)?;
        match rx.recv_timeout(POLL) {
            Ok(result) => break result?,
            Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < deadline => {}
            Err(_) => return Err("wayland checks timed out".into()),
        }
    };
    let verdict: RegistryVerdict = security_context::evaluate(&evidence.raw, &evidence.filtered);
    let hidden: Vec<&String> = evidence
        .raw
        .iter()
        .filter(|g| !evidence.filtered.contains(g))
        .collect();
    report.check(
        "raw_control_globals",
        verdict.raw_ok(),
        json!({"raw_globals": evidence.raw, "missing_control": verdict.raw_missing_control}),
    );
    report.check(
        "security_context_listener",
        evidence.listener_created.is_ok(),
        json!({
            "listener": redact_path(&layout.listener),
            "engine": security_context::SANDBOX_ENGINE,
            "error": evidence.listener_created.as_ref().err(),
        }),
    );
    report.check(
        "filtered_globals",
        evidence.listener_created.is_ok() && verdict.filtered_ok(),
        json!({
            "filtered_globals": evidence.filtered,
            "privileged_visible": verdict.filtered_privileged,
            "missing_app_globals": verdict.filtered_missing_app,
            "hidden_from_filtered": hidden,
        }),
    );
    report.check(
        "listener_revoked",
        evidence.revoked.is_ok(),
        json!({"result": evidence.revoked}),
    );

    // Only the wrapper and Hyprland may run in the sandbox.
    let now = compositor_sandbox::descendants(wrapper_pid);
    let unexpected: Vec<Value> = now
        .iter()
        .map(|p| (*p, comm(*p)))
        .filter(|(_, c)| c != "bwrap" && c != "Hyprland")
        .map(|(p, c)| json!({"pid": p, "comm": c}))
        .collect();
    let x11_now = x11_entries();
    let new_x11: Vec<&String> = x11_now.difference(&baseline.x11).collect();
    report.check(
        "no_xwayland_or_helpers",
        unexpected.is_empty() && new_x11.is_empty() && now == sandbox_pids,
        json!({"unexpected": unexpected, "sandbox_pids": now, "new_x11_sockets": new_x11}),
    );
    Ok(())
}

fn finish(report: &mut Report, guard: &mut Guard, host: &HostContext, baseline: &Baseline) {
    let cleanup = guard.cleanup();
    let wrapper = &cleanup["wrapper"];
    report.check(
        "wrapper_terminated",
        wrapper["reaped"] == true && wrapper.get("identity_error").is_none(),
        if wrapper.is_null() {
            json!({"started": false})
        } else {
            wrapper.clone()
        },
    );
    report.check(
        "sandbox_processes_gone",
        teardown_proven(&guard.nested_record, &cleanup["sandbox_pids_left"]),
        json!({
            "recorded": guard.nested_record.iter()
                .map(|(pid, comm)| json!({"pid": pid, "comm": comm}))
                .collect::<Vec<_>>(),
            "left": cleanup["sandbox_pids_left"],
        }),
    );
    report.check(
        "runtime_removed",
        cleanup["runtime_removed"] == true,
        json!({"removed": cleanup["runtime_removed"], "error": cleanup["runtime_error"]}),
    );

    let pids_after = hyprland_pids();
    report.check(
        "no_orphan_hyprland",
        pids_after == baseline.hyprland_pids,
        json!({
            "before": baseline.hyprland_pids.len(),
            "after": pids_after.len(),
            "new_pids": pids_after.difference(&baseline.hyprland_pids).collect::<Vec<_>>(),
            "missing_pids": baseline.hyprland_pids.difference(&pids_after).collect::<Vec<_>>(),
        }),
    );

    // The nested window disappears from the host asynchronously.
    let deadline = Instant::now() + SETTLE_TIMEOUT;
    let (pass, evidence) = loop {
        match HostSnapshot::capture(&host.runtime, &host.signature) {
            Ok(after) => {
                let diff = hypr_ipc::compare(&baseline.snapshot, &after);
                let x11_new: Vec<String> =
                    x11_entries().difference(&baseline.x11).cloned().collect();
                if (diff.is_empty() && x11_new.is_empty()) || Instant::now() >= deadline {
                    break (
                        diff.is_empty() && x11_new.is_empty(),
                        json!({"after": after.summary(), "diff": diff, "new_x11_sockets": x11_new}),
                    );
                }
            }
            Err(err) if Instant::now() >= deadline => {
                break (false, json!({"error": err.to_string()}));
            }
            Err(_) => {}
        }
        thread::sleep(Duration::from_millis(100));
    };
    report.check("host_unchanged", pass, evidence);
}

fn emit(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into())
    );
}

fn main() -> ExitCode {
    let raw: Vec<String> = env::args().skip(1).collect();
    let args = match parse_args(&raw) {
        Ok(args) => args,
        Err(err) => {
            emit(&json!({"probe": "boundary", "pass": false, "executed": false, "error": err}));
            return ExitCode::from(2);
        }
    };
    if args.print_plan {
        return match print_plan(&args) {
            Ok(plan) => {
                emit(&plan);
                ExitCode::SUCCESS
            }
            Err(err) => {
                emit(
                    &json!({"probe": "boundary", "mode": "print_plan", "executed": false, "error": err}),
                );
                ExitCode::FAILURE
            }
        };
    }
    if let Some(refusal) = live_refusal(&args, env::var(LIVE_ENV).ok().as_deref()) {
        emit(&json!({
            "probe": "boundary",
            "pass": false,
            "executed": false,
            "error": refusal,
        }));
        return ExitCode::from(2);
    }

    let stop = Arc::new(AtomicBool::new(false));
    for signal in [
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
        signal_hook::consts::SIGQUIT,
    ] {
        if let Err(err) = signal_hook::flag::register(signal, Arc::clone(&stop)) {
            eprintln!("boundary_probe: cannot install signal handler: {err}");
            return ExitCode::FAILURE;
        }
    }

    let started = Instant::now();
    let mut report = Report { checks: Vec::new() };
    let mut error: Option<String> = None;

    // The baseline is complete before anything is created or started.
    let prepared = host_context().and_then(|host| {
        let snapshot = HostSnapshot::capture(&host.runtime, &host.signature)
            .map_err(|e| format!("host snapshot: {e}"))?;
        Ok((host, snapshot))
    });
    match prepared {
        Err(err) => {
            report.check("host_snapshot", false, json!({"error": err}));
            error = Some(err);
        }
        Ok((host, snapshot)) => {
            let baseline = Baseline {
                hyprland_pids: hyprland_pids(),
                x11: x11_entries(),
                snapshot,
            };
            let host_instance_pids: BTreeSet<u32> =
                baseline.snapshot.instances.iter().map(|i| i.pid).collect();
            report.check(
                "host_snapshot",
                !baseline.hyprland_pids.is_empty()
                    && host_instance_pids.is_subset(&baseline.hyprland_pids),
                json!({
                    "host_display": redact_path(&host.wayland),
                    "before": baseline.snapshot.summary(),
                    "hyprland_pids": baseline.hyprland_pids,
                    "instances": baseline.snapshot.instances.iter()
                        .map(|i| json!({"signature": i.signature, "pid": i.pid}))
                        .collect::<Vec<_>>(),
                    "queries": ["j/version", "j/clients", "j/workspaces", "systemctl --user show-environment"],
                }),
            );
            let mut guard = Guard {
                root: None,
                compositor: None,
                baseline_pids: baseline.hyprland_pids.clone(),
                sandbox_pids: Vec::new(),
                nested_record: Vec::new(),
                cleaned: None,
            };
            if !report.passed("host_snapshot") {
                error = Some("host baseline is incomplete".into());
            } else if let Err(err) = run(&mut report, &mut guard, &stop, &host, &baseline, &args) {
                error = Some(err);
            }
            finish(&mut report, &mut guard, &host, &baseline);
        }
    }

    let missing: Vec<&str> = REQUIRED_CHECKS
        .iter()
        .copied()
        .filter(|c| !report.passed(c))
        .collect();
    let failed = report.checks.iter().any(|c| c["pass"] != true);
    let interrupted = stop.load(Ordering::SeqCst);
    let pass = error.is_none() && !failed && missing.is_empty() && !interrupted;
    emit(&json!({
        "probe": "boundary",
        "pass": pass,
        "executed": true,
        "error": error,
        "interrupted": interrupted,
        "not_passed": missing,
        "duration_ms": started.elapsed().as_millis() as u64,
        "checks": report.checks,
    }));
    if pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn live_needs_flag_and_exact_env() {
        let none = parse_args(&[]).unwrap();
        let flag = parse_args(&strings(&["--allow-live"])).unwrap();
        assert!(live_refusal(&none, None).is_some());
        assert!(live_refusal(&none, Some("1")).is_some());
        assert!(live_refusal(&flag, None).is_some());
        for value in ["0", "", "true", "yes", "1 ", " 1"] {
            assert!(live_refusal(&flag, Some(value)).is_some(), "{value:?}");
        }
        assert_eq!(live_refusal(&flag, Some("1")), None);
    }

    #[test]
    fn live_render_node_gate() {
        let live =
            |node: &str| parse_args(&strings(&["--allow-live", "--render-node", node])).unwrap();
        // The approved node passes the gate; device checks come later.
        assert_eq!(live_refusal(&live("/dev/dri/renderD128"), Some("1")), None);
        // It still needs both gates.
        assert!(live_refusal(&live("/dev/dri/renderD128"), None).is_some());
        let only = "live --render-node accepts only /dev/dri/renderD128; other nodes need separate approval";
        for other in [
            "/dev/dri/renderD129",
            "/dev/dri/card1",
            "/dev/dri/renderD128/",
            "/dev/dri//renderD128",
            "/dev/nvidia0",
            "/dev/input/event0",
            "/run/seatd.sock",
        ] {
            assert_eq!(
                live_refusal(&live(other), Some("1")).as_deref(),
                Some(only),
                "{other}"
            );
        }
        // Default live run is software-only.
        let plain = parse_args(&strings(&["--allow-live"])).unwrap();
        assert_eq!(live_refusal(&plain, Some("1")), None);
        assert!(verified_render_node(&plain).unwrap().is_none());
        // The option stays usable for review.
        let plan = parse_args(&strings(&[
            "--print-plan",
            "--render-node",
            "/dev/dri/renderD128",
        ]))
        .unwrap();
        assert!(render_node(&plan).unwrap().is_some());
    }

    #[test]
    fn live_nvidia_bundle_gate() {
        let live = |extra: &[&str]| {
            let mut argv = vec!["--allow-live", "--nvidia-render-bundle"];
            argv.extend_from_slice(extra);
            parse_args(&strings(&argv)).unwrap()
        };
        let approved = live(&["--render-node", "/dev/dri/renderD128"]);
        assert!(approved.nvidia_render_bundle);
        assert_eq!(live_refusal(&approved, Some("1")), None);
        assert!(live_refusal(&approved, None).is_some());
        assert!(live_refusal(&approved, Some("0")).is_some());
        // Flag order does not matter.
        let reordered = parse_args(&strings(&[
            "--render-node",
            "/dev/dri/renderD128",
            "--nvidia-render-bundle",
            "--allow-live",
        ]))
        .unwrap();
        assert_eq!(reordered, approved);
        // Without the node the bundle is refused.
        assert_eq!(
            live_refusal(&live(&[]), Some("1")).as_deref(),
            Some("live --nvidia-render-bundle needs --render-node /dev/dri/renderD128")
        );
        assert_eq!(
            verified_nvidia_bundle(&live(&[]), None).unwrap_err(),
            "--nvidia-render-bundle needs --render-node"
        );
        // Any other node is refused before the bundle is considered.
        let only = "live --render-node accepts only /dev/dri/renderD128; other nodes need separate approval";
        for other in [
            "/dev/dri/renderD129",
            "/dev/dri/renderD128/",
            "/dev/dri/card1",
            "/dev/nvidia0",
            "/dev/nvidiactl",
            "/dev/nvidia-modeset",
            "/dev/nvidia-uvm",
        ] {
            assert_eq!(
                live_refusal(&live(&["--render-node", other]), Some("1")).as_deref(),
                Some(only),
                "{other}"
            );
        }
        // Not requested: no bundle, no device access, render-only unchanged.
        let render_only = parse_args(&strings(&[
            "--allow-live",
            "--render-node",
            "/dev/dri/renderD128",
        ]))
        .unwrap();
        assert!(!render_only.nvidia_render_bundle);
        assert_eq!(verified_nvidia_bundle(&render_only, None), Ok(None));
        assert_eq!(bundle_evidence(None), json!({"selected": false}));
        // The bundle flag cannot be combined with --allow-live and --print-plan.
        assert!(
            parse_args(&strings(&[
                "--allow-live",
                "--print-plan",
                "--nvidia-render-bundle"
            ]))
            .is_err()
        );
    }

    #[test]
    fn sandbox_nvidia_view_is_exact() {
        assert!(expected_nvidia_dev(false).is_empty());
        // Sorted as `read_dir` names are sorted in `sandbox_view`.
        assert_eq!(
            expected_nvidia_dev(true),
            ["nvidia-modeset", "nvidia0", "nvidiactl"]
        );
        for blocked in ["nvidia-uvm", "nvidia-uvm-tools", "nvidia-caps", "nvidia1"] {
            assert!(!expected_nvidia_dev(true).iter().any(|n| n == blocked));
        }
    }

    #[test]
    fn sysfs_must_be_read_only_metadata() {
        let line = |id: u32, point: &str, opts: &str| {
            format!("{id} 1 0:{id} / {point} {opts},nosuid - sysfs sysfs rw\n")
        };
        let base = line(20, "/", "rw") + &line(21, "/dev", "rw") + &line(22, "/proc", "rw");
        let ro_sys = base.clone() + &line(30, "/sys", "ro") + &line(31, "/sys/fs/cgroup", "ro");
        let mounts = sys_mounts(&ro_sys);
        assert_eq!(
            mounts,
            [
                ("/sys".to_string(), true),
                ("/sys/fs/cgroup".to_string(), true)
            ]
        );
        assert!(sys_mounts_ok(&mounts, true));
        // No node: no sysfs mount at all.
        assert!(!sys_mounts_ok(&mounts, false));
        assert!(sys_mounts_ok(&sys_mounts(&base), false));
        // A node needs /sys itself.
        assert!(!sys_mounts_ok(&sys_mounts(&base), true));
        let only_sub = base.clone() + &line(31, "/sys/fs/cgroup", "ro");
        assert!(!sys_mounts_ok(&sys_mounts(&only_sub), true));
        // Any writable sysfs mount fails, including a submount.
        for bad in [
            base.clone() + &line(30, "/sys", "rw"),
            ro_sys.clone() + &line(32, "/sys/kernel/debug", "rw"),
            base.clone() + &line(30, "/sys", "rw,relatime"),
            base.clone() + &line(30, "/sys", "rox"),
        ] {
            assert!(!sys_mounts_ok(&sys_mounts(&bad), true), "{bad}");
        }
        // Prefix look-alikes are not sysfs.
        let lookalike = base + &line(40, "/sysroot", "rw");
        assert!(sys_mounts(&lookalike).is_empty());
        assert!(!sys_identity_ok(None));
        assert!(!sys_identity_ok(Some(false)));
        assert!(sys_identity_ok(Some(true)));
    }

    #[test]
    fn inside_root_strips_only_the_exact_prefix() {
        let sysfs = Path::new("/sys/devices/pci0000:00/0000:01:00.0/drm/renderD128");
        let root = Path::new("/proc/4242/root");
        let map = |p: &str| inside_root(root, Path::new(p));
        // Match: the sandbox root is stripped, the rest is absolute.
        assert_eq!(
            map("/proc/4242/root/sys/devices/pci0000:00/0000:01:00.0/drm/renderD128").as_deref(),
            Some(sysfs)
        );
        // The root may itself canonicalize to `/`, as for a namespace root.
        assert_eq!(inside_root(Path::new("/"), sysfs).as_deref(), Some(sysfs));
        // Mismatch: another node under the root maps, but not to `sysfs`.
        assert_ne!(
            map("/proc/4242/root/sys/devices/pci0000:00/0000:01:00.0/drm/card1").as_deref(),
            Some(sysfs)
        );
        // Prefix confusion and escapes are rejected.
        for bad in [
            "/proc/4242/rootx/sys/devices/pci0000:00/0000:01:00.0/drm/renderD128",
            "/proc/42420/root/sys/devices/pci0000:00/0000:01:00.0/drm/renderD128",
            "/proc/4242/sys/devices/pci0000:00/0000:01:00.0/drm/renderD128",
            "/sys/devices/pci0000:00/0000:01:00.0/drm/renderD128",
            "/proc/4242/root/../root/sys/devices",
            "/proc/4242/root/sys/../../etc",
            "/proc/4242/root/./sys",
            "proc/4242/root/sys",
            "/proc/4242//root/sys",
            "/proc/4242/root/sys/",
        ] {
            assert_eq!(map(bad), None, "{bad}");
        }
        // The root itself maps to `/`, never to the node.
        assert_eq!(map("/proc/4242/root").as_deref(), Some(Path::new("/")));
        assert_eq!(inside_root(Path::new("proc/1/root"), sysfs), None);
    }

    #[test]
    fn sandbox_sysfs_identity_on_a_real_tree() {
        let base = env::temp_dir().join(format!("mh-sysfs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let node_dir = "sys/devices/pci0000:00/0000:01:00.0/drm";
        fs::create_dir_all(root.join(node_dir).join("renderD128")).unwrap();
        fs::create_dir_all(root.join(node_dir).join("card1")).unwrap();
        fs::create_dir_all(root.join("sys/dev/char")).unwrap();
        let rel = "../../devices/pci0000:00/0000:01:00.0/drm";
        std::os::unix::fs::symlink(
            format!("{rel}/renderD128"),
            root.join("sys/dev/char/226:128"),
        )
        .unwrap();
        std::os::unix::fs::symlink(format!("{rel}/card1"), root.join("sys/dev/char/226:1"))
            .unwrap();
        // A link that escapes the root into a same-named host-like tree.
        let outside = base.join("sys/devices/pci0000:00/0000:01:00.0/drm/renderD128");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("sys/dev/char/226:129")).unwrap();
        // A sibling whose name extends the root's.
        let rootx = base.join("rootx").join(node_dir).join("renderD128");
        fs::create_dir_all(&rootx).unwrap();
        std::os::unix::fs::symlink(&rootx, root.join("sys/dev/char/226:130")).unwrap();
        // Reaching the root through a symlink is canonicalized on both sides.
        let alias = base.join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();

        let verified = Path::new("/sys/devices/pci0000:00/0000:01:00.0/drm/renderD128");
        assert!(sandbox_sysfs_matches(&root, "226:128", verified));
        assert!(sandbox_sysfs_matches(&alias, "226:128", verified));
        // Mismatch: another device, or another verified path.
        assert!(!sandbox_sysfs_matches(&root, "226:1", verified));
        assert!(!sandbox_sysfs_matches(
            &root,
            "226:128",
            Path::new("/sys/devices/pci0000:00/0000:02:00.0/drm/renderD128")
        ));
        // Escape and prefix confusion.
        assert!(!sandbox_sysfs_matches(&root, "226:129", verified));
        assert!(!sandbox_sysfs_matches(&root, "226:130", verified));
        // Missing link or root.
        assert!(!sandbox_sysfs_matches(&root, "226:131", verified));
        assert!(!sandbox_sysfs_matches(
            &base.join("missing"),
            "226:128",
            verified
        ));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn device_inodes_are_exact() {
        assert_eq!(
            allowed_dev_inodes(None, false),
            [
                "full", "null", "pts/ptmx", "random", "tty", "urandom", "zero"
            ]
        );
        let render = Path::new("/dev/dri/renderD128");
        let with_node = allowed_dev_inodes(Some(render), false);
        assert_eq!(with_node.len(), 8);
        assert!(with_node.contains(&"dri/renderD128".to_string()));
        let bundle = allowed_dev_inodes(Some(render), true);
        let gpu: Vec<&String> = bundle
            .iter()
            .filter(|n| !BWRAP_DEV_INODES.contains(&n.as_str()))
            .collect();
        assert_eq!(
            gpu,
            ["dri/renderD128", "nvidia-modeset", "nvidia0", "nvidiactl"]
        );
        for blocked in [
            "dri/card1",
            "dri/renderD129",
            "nvidia-uvm",
            "nvidia-uvm-tools",
            "nvidia-caps/nvidia-cap1",
            "input/event0",
            "uinput",
            "fb0",
            "console",
        ] {
            assert!(!bundle.iter().any(|n| n == blocked), "{blocked}");
        }
        // The walker finds nested inodes and ignores symlinks and files.
        let found = dev_inodes(Path::new("/dev")).unwrap();
        assert!(found.contains(&"null".to_string()));
        assert!(!found.iter().any(|n| n == "stdin" || n == "fd"));
        assert!(dev_inodes(Path::new("/nonexistent-mh")).is_none());
    }

    #[test]
    fn unverifiable_render_node_fails_closed() {
        // A real character device that is not a DRM render node never gets
        // past parsing, and a well-named missing node fails verification.
        let null = parse_args(&strings(&["--allow-live", "--render-node", "/dev/null"])).unwrap();
        assert!(verified_render_node(&null).is_err());
        let missing = parse_args(&strings(&[
            "--allow-live",
            "--render-node",
            "/dev/dri/renderD9999",
        ]))
        .unwrap();
        assert!(verified_render_node(&missing).is_err());
    }

    #[test]
    fn binaries_come_from_usr_only() {
        assert_eq!(
            system_binary("/usr/bin/true").unwrap(),
            fs::canonicalize("/usr/bin/true").unwrap()
        );
        // The test binary itself lives in the build tree.
        assert_eq!(
            system_binary("/proc/self/exe").unwrap_err(),
            "/proc/self/exe resolves outside /usr"
        );
        assert!(system_binary("/usr/bin/does-not-exist-mh").is_err());
        assert_eq!(
            system_binary("/usr/lib/os-release").unwrap_err(),
            "/usr/lib/os-release is not a root-owned executable file"
        );
    }

    #[test]
    fn guard_without_resources_cleans_nothing() {
        let mut guard = Guard {
            root: None,
            compositor: None,
            baseline_pids: BTreeSet::new(),
            sandbox_pids: Vec::new(),
            nested_record: Vec::new(),
            cleaned: None,
        };
        assert_eq!(guard.cleanup(), json!({}));
        assert_eq!(guard.cleanup(), json!({}));
    }

    #[test]
    fn argument_parsing() {
        assert_eq!(parse_args(&[]).unwrap(), Args::default());
        let parsed = parse_args(&strings(&[
            "--print-plan",
            "--render-node",
            "/dev/dri/renderD128",
        ]))
        .unwrap();
        assert!(parsed.print_plan && !parsed.allow_live);
        assert_eq!(
            parsed.render_node.as_deref(),
            Some(Path::new("/dev/dri/renderD128"))
        );
        assert!(parse_args(&strings(&["--render-node"])).is_err());
        assert!(parse_args(&strings(&["--allow-live", "--print-plan"])).is_err());
        assert!(parse_args(&strings(&["--live"])).is_err());
        assert!(parse_args(&strings(&["--nvidia"])).is_err());
        assert!(parse_args(&strings(&["--nvidia-render-bundle=1"])).is_err());
        let plan = parse_args(&strings(&["--print-plan", "--nvidia-render-bundle"])).unwrap();
        assert!(plan.print_plan && plan.nvidia_render_bundle && plan.render_node.is_none());
        assert!(verified_nvidia_bundle(&plan, None).is_err());
        let bad = parse_args(&strings(&["--render-node", "/dev/dri/card1"])).unwrap();
        assert!(render_node(&bad).is_err());
    }

    #[test]
    fn shipped_config_is_static() {
        assert_eq!(validate_config(REALM_CONFIG), Ok(()));
        assert!(REALM_CONFIG.contains("enabled = false"));
        assert!(REALM_CONFIG.contains("enforce_permissions = false"));
    }

    #[test]
    fn config_injections_are_rejected() {
        for (snippet, token) in [
            ("hl.exec_cmd(\"foot\")", "exec"),
            ("os.execute(\"id\")", "exec"),
            ("io.popen(\"id\")", "io."),
            ("require(\"x\")", "require"),
            ("hl.on(\"hyprland.start\", f)", "hl.on"),
            ("hl.bind(\"SUPER + Q\", x)", "hl.bind"),
            ("load(\"x\")()", "load("),
            ("_G[\"o\"..\"s\"]", "_G"),
            ("local s = [[x]]", "long bracket"),
        ] {
            let text = format!("{REALM_CONFIG}\n{snippet}\n");
            let found = validate_config(&text).expect_err(snippet);
            assert!(found.iter().any(|t| t == token), "{snippet}: {found:?}");
        }
    }

    #[test]
    fn comments_are_ignored() {
        assert_eq!(
            validate_config("-- hl.exec_cmd is not allowed\nhl.config({})\n"),
            Ok(())
        );
        assert!(validate_config("hl.config({}) -- fine\nos.exit()\n").is_err());
    }

    #[test]
    fn option_values() {
        assert_eq!(
            option_value(&json!({"option": "x", "bool": false, "set": true})),
            Some((false, true))
        );
        assert_eq!(
            option_value(&json!({"option": "x", "int": 1, "set": true})),
            Some((true, true))
        );
        assert_eq!(
            option_value(&json!({"option": "x", "int": 1, "set": false})),
            Some((true, false))
        );
        assert_eq!(option_value(&json!({"option": "x", "set": true})), None);
        assert_eq!(option_value(&json!("no such option")), None);
    }

    #[test]
    fn environ_and_nspid_parsing() {
        let environ = b"HOME=/home/realm\0XDG_RUNTIME_DIR=/run/user/realm\0XDG_RUNTIME_DIR_X=1\0";
        assert_eq!(
            environ_value(environ, "XDG_RUNTIME_DIR").as_deref(),
            Some("/run/user/realm")
        );
        assert_eq!(environ_value(environ, "XDG_RUNTIME"), None);
        assert_eq!(environ_value(b"", "HOME"), None);
        assert_eq!(innermost_pid("Name:\tHyprland\nNSpid:\t4242\t2\n"), Some(2));
        assert_eq!(innermost_pid("NSpid:\t4242\n"), Some(4242));
        assert_eq!(innermost_pid("Name:\tx\n"), None);
    }

    #[test]
    fn nested_identity_rejects_non_hyprland() {
        // The test process is not Hyprland and has no sandbox runtime.
        let (pass, evidence) = nested_identity(std::process::id(), &BTreeSet::new(), 1);
        assert!(!pass);
        assert_eq!(evidence["in_baseline"], false);
        let (pass, _) = nested_identity(std::process::id(), &[std::process::id()].into(), 1);
        assert!(!pass);
    }

    #[test]
    fn layout_fits_socket_budget() {
        let layout = Layout::new(Path::new("/run/user/1000/mhabcdef"));
        assert_eq!(layout.runtime, Path::new("/run/user/1000/mhabcdef/r"));
        assert_eq!(layout.runtime.as_os_str().len(), 25);
        assert!(runtime_dir_fits(&layout.runtime));
        assert!(check_socket_path(&layout.listener).is_ok());
        // Config and log are outside the writable runtime bind.
        assert!(!layout.config.starts_with(&layout.runtime));
        assert!(!layout.log.starts_with(&layout.runtime));
        assert!(!layout.home.starts_with(&layout.runtime));
        let inputs = SandboxInputs {
            bwrap: "/usr/bin/bwrap".into(),
            hyprland: "/usr/bin/Hyprland".into(),
            runtime: layout.runtime.clone(),
            home: layout.home.clone(),
            config: layout.config.clone(),
            host_wayland: "/run/user/1000/wayland-1".into(),
            render_node: None,
            nvidia_bundle: None,
        };
        assert!(SandboxPlan::new(&inputs, Invocation::Run).is_ok());
    }

    #[test]
    fn redaction_replaces_paths() {
        let text = redact_text(
            "failed at /run/user/1000/mhabc123/hypr",
            &[Path::new("/run/user/1000/mhabc123")],
        );
        assert_eq!(text, "failed at <mhabc123>/hypr");
    }

    #[test]
    fn required_checks_are_unique() {
        let set: BTreeSet<_> = REQUIRED_CHECKS.iter().collect();
        assert_eq!(set.len(), REQUIRED_CHECKS.len());
    }

    #[test]
    fn teardown_needs_one_recorded_hyprland_and_nothing_left() {
        let rec = |items: &[(u32, &str)]| -> Vec<(u32, String)> {
            items.iter().map(|(p, c)| (*p, (*c).to_owned())).collect()
        };
        let good = rec(&[(10, "bwrap"), (11, "Hyprland")]);
        assert!(teardown_proven(&good, &json!([])));
        assert!(!teardown_proven(&good, &json!([11])));
        assert!(!teardown_proven(&good, &Value::Null));
        assert!(!teardown_proven(&[], &json!([])));
        assert!(!teardown_proven(&rec(&[(10, "bwrap")]), &json!([])));
        assert!(!teardown_proven(
            &rec(&[(10, "bwrap"), (11, "Hyprland"), (12, "Hyprland")]),
            &json!([])
        ));
    }
}
