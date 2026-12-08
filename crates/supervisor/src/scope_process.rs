//! The per-realm transient systemd user scope (SPEC D10) around Pasta and
//! the agent Bubblewrap.
//!
//! Only two programs are ever run here, both with fixed absolute paths and
//! never through a shell: [`SYSTEMD_RUN`] to start the scope and
//! [`SYSTEMCTL`] to inspect, signal and stop it. Every `systemctl` call names
//! a [`ScopeUnit`], which only exists for names `parse_unit_name` accepts.
//!
//! A scope is only ours once the spawned `systemd-run` child (which execs
//! the command inside the scope) is seen in the unit's control group. The
//! unit's control group and invocation id are recorded then, and every later
//! signal first checks that the unit still has both.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process_group};

use crate::compositor_sandbox::{collect_bounded, parse_stat};
use crate::protocol::RealmId;
use crate::resource_scope::{ScopeError, ScopePlan, parse_unit_name};

pub const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SYSTEMCTL_OUTPUT: u64 = 64 * 1024;
const POLL: Duration = Duration::from_millis(50);
/// Longest parent chain followed when checking ancestry.
const MAX_ANCESTRY: usize = 128;

/// A unit name that `parse_unit_name` accepted. It is the only thing a
/// `systemctl` call may target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeUnit {
    name: String,
    realm: RealmId,
}

impl ScopeUnit {
    pub fn parse(name: &str) -> Result<Self, ScopeError> {
        let realm = parse_unit_name(name)?;
        Ok(Self {
            name: name.to_owned(),
            realm,
        })
    }

    pub fn of(plan: &ScopePlan) -> Result<Self, ScopeError> {
        Self::parse(plan.unit_name())
    }

    pub fn as_str(&self) -> &str {
        &self.name
    }

    pub fn realm(&self) -> &RealmId {
        &self.realm
    }
}

/// `systemd-run` argv that runs `command` in the plan's scope with exactly
/// the plan's properties. Variable expansion is off, so a `$` in any path
/// stays literal.
pub fn run_argv(plan: &ScopePlan, command: &[OsString]) -> Result<Vec<OsString>, String> {
    let unit = ScopeUnit::of(plan).map_err(|e| e.to_string())?;
    let Some(program) = command.first() else {
        return Err("scope command is empty".into());
    };
    if !Path::new(program).is_absolute() {
        return Err("scope command must be an absolute path".into());
    }
    let mut argv: Vec<OsString> = [
        SYSTEMD_RUN,
        "--user",
        "--scope",
        "--collect",
        "--quiet",
        "--expand-environment=no",
        "--unit",
        unit.as_str(),
    ]
    .iter()
    .map(OsString::from)
    .collect();
    for property in plan.properties() {
        argv.push("--property".into());
        argv.push(property.into());
    }
    argv.push("--".into());
    argv.extend(command.iter().cloned());
    Ok(argv)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillSignal {
    Term,
    Kill,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemctlOp {
    Show,
    Kill(KillSignal),
    Stop,
}

/// Fixed `systemctl --user` argv for one operation on one owned unit.
pub fn systemctl_argv(op: SystemctlOp, unit: &ScopeUnit) -> Vec<OsString> {
    let args: &[&str] = match op {
        SystemctlOp::Show => &[
            "show",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=ControlGroup",
            "--property=InvocationID",
        ],
        SystemctlOp::Kill(KillSignal::Term) => &["kill", "--kill-whom=cgroup", "--signal=SIGTERM"],
        SystemctlOp::Kill(KillSignal::Kill) => &["kill", "--kill-whom=cgroup", "--signal=SIGKILL"],
        SystemctlOp::Stop => &["stop", "--no-block"],
    };
    let mut argv = vec![OsString::from(SYSTEMCTL), "--user".into()];
    argv.extend(args.iter().map(OsString::from));
    argv.push("--".into());
    argv.push(unit.as_str().into());
    argv
}

/// What `systemctl show` reported for a unit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitState {
    pub load_state: String,
    pub active_state: String,
    pub control_group: String,
    pub invocation_id: String,
}

impl UnitState {
    /// No unit of that name is loaded any more, or it is loaded but has
    /// finished and holds no control group.
    pub fn is_gone(&self) -> bool {
        self.load_state == "not-found"
            || (matches!(self.active_state.as_str(), "inactive" | "failed")
                && self.control_group.is_empty())
    }
}

/// Parses the output of [`SystemctlOp::Show`]: each of the four properties
/// exactly once and nothing else.
pub fn parse_show(text: &str) -> Result<UnitState, String> {
    let mut seen = BTreeMap::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("unexpected systemctl line {line:?}"))?;
        if !matches!(
            key,
            "LoadState" | "ActiveState" | "ControlGroup" | "InvocationID"
        ) {
            return Err(format!("unexpected systemctl property {key}"));
        }
        if seen.insert(key, value).is_some() {
            return Err(format!("systemctl property {key} repeated"));
        }
    }
    let mut take = |key: &str| {
        seen.remove(key)
            .map(str::to_owned)
            .ok_or_else(|| format!("systemctl property {key} missing"))
    };
    Ok(UnitState {
        load_state: take("LoadState")?,
        active_state: take("ActiveState")?,
        control_group: take("ControlGroup")?,
        invocation_id: take("InvocationID")?,
    })
}

/// The unified (v2) cgroup path in a `/proc/PID/cgroup` file.
///
/// Hosts running hybrid cgroups also expose v1 hierarchy lines such as
/// `1:net_cls:/`; those are permitted alongside a single `0::/...` unified
/// v2 entry. Missing or duplicate `0::` lines are rejected.
pub fn parse_cgroup_v2(text: &str) -> Option<String> {
    let mut v2_path: Option<&str> = None;
    for line in text.lines().filter(|l| !l.is_empty()) {
        if let Some(path) = line.strip_prefix("0::") {
            if v2_path.is_some() || !path.starts_with('/') {
                return None;
            }
            v2_path = Some(path);
        } else {
            // Legacy v1 hierarchy entry: `<id>:<controllers>:<path>` with id > 0.
            let mut parts = line.splitn(3, ':');
            let id = parts.next()?.parse::<u32>().ok()?;
            let _controllers = parts.next()?;
            let path = parts.next()?;
            if id == 0 || !path.starts_with('/') {
                return None;
            }
        }
    }
    v2_path.map(str::to_owned)
}

/// A control group path that names exactly `unit` as its last component and
/// has no `.`, `..` or empty parts.
pub fn check_control_group(path: &str, unit: &ScopeUnit) -> Result<(), String> {
    let p = Path::new(path);
    let normal = p.is_absolute()
        && !path.contains("//")
        && !path.ends_with('/')
        && p.components()
            .skip(1)
            .all(|c| matches!(c, Component::Normal(_)));
    if !normal || p.file_name().and_then(|n| n.to_str()) != Some(unit.as_str()) {
        return Err(format!(
            "control group {path:?} does not belong to {}",
            unit.as_str()
        ));
    }
    Ok(())
}

/// Whether `pid` sits strictly below `root` in the parent chain.
pub fn is_descendant(pid: u32, root: u32, parent_of: impl Fn(u32) -> Option<u32>) -> bool {
    let mut current = pid;
    for _ in 0..MAX_ANCESTRY {
        match parent_of(current) {
            Some(parent) if parent == root => return pid != root,
            Some(parent) if parent > 1 && parent != current => current = parent,
            _ => return false,
        }
    }
    false
}

fn host_parent(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_stat(&stat).map(|(ppid, _)| ppid)
}

/// Runs `systemctl` argv built by [`systemctl_argv`].
pub trait Systemctl: Send + Sync {
    /// Exit code (None when killed by a signal) and stdout.
    fn run(&self, argv: &[OsString]) -> Result<(Option<i32>, String), String>;
}

/// Starts the `systemd-run` argv built by [`run_argv`].
pub trait ScopeSpawner: Send + Sync {
    fn spawn(&self, argv: &[OsString], log: File) -> io::Result<Child>;
}

/// Where processes and their control groups are read from.
pub trait CgroupView: Send + Sync {
    fn cgroup_of(&self, pid: u32) -> Option<String>;
    /// PIDs in the group; an absent group is empty.
    fn procs(&self, control_group: &str) -> BTreeSet<u32>;
}

/// The real user manager, reached with only `XDG_RUNTIME_DIR` set.
#[derive(Debug, Clone)]
pub struct HostSystemd {
    runtime_dir: PathBuf,
}

impl HostSystemd {
    pub fn new(runtime_dir: PathBuf) -> Self {
        Self { runtime_dir }
    }
}

fn fixed_program<'a>(argv: &'a [OsString], program: &str) -> io::Result<&'a [OsString]> {
    match argv.split_first() {
        Some((first, rest)) if first == program => Ok(rest),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("only {program} may be run here"),
        )),
    }
}

impl Systemctl for HostSystemd {
    fn run(&self, argv: &[OsString]) -> Result<(Option<i32>, String), String> {
        let args = fixed_program(argv, SYSTEMCTL).map_err(|e| e.to_string())?;
        let child = Command::new(SYSTEMCTL)
            .args(args)
            .env_clear()
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| format!("cannot run systemctl: {e}"))?;
        let (status, out) = collect_bounded(child, SYSTEMCTL_TIMEOUT, MAX_SYSTEMCTL_OUTPUT)
            .map_err(|e| format!("systemctl: {e}"))?;
        let out = String::from_utf8(out).map_err(|_| "systemctl output is not UTF-8")?;
        Ok((status.code(), out))
    }
}

impl ScopeSpawner for HostSystemd {
    /// The command inherits only `XDG_RUNTIME_DIR` (needed to reach the user
    /// manager); Bubblewrap clears it again for the sandbox.
    fn spawn(&self, argv: &[OsString], log: File) -> io::Result<Child> {
        let args = fixed_program(argv, SYSTEMD_RUN)?;
        let err = log.try_clone()?;
        Command::new(SYSTEMD_RUN)
            .args(args)
            .env_clear()
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(err)
            .process_group(0)
            .spawn()
    }
}

/// cgroup v2 as mounted on the host.
#[derive(Debug, Clone, Default)]
pub struct HostCgroups;

impl CgroupView for HostCgroups {
    fn cgroup_of(&self, pid: u32) -> Option<String> {
        parse_cgroup_v2(&fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?)
    }

    fn procs(&self, control_group: &str) -> BTreeSet<u32> {
        let path = Path::new("/sys/fs/cgroup")
            .join(control_group.trim_start_matches('/'))
            .join("cgroup.procs");
        fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }
}

struct ScopeChild {
    child: Child,
    exited: Option<ExitStatus>,
}

impl ScopeChild {
    fn poll(&mut self) -> Option<ExitStatus> {
        if self.exited.is_none() {
            // An error here means the child is gone as far as we can tell.
            self.exited = match self.child.try_wait() {
                Ok(status) => status,
                Err(_) => Some(ExitStatus::default()),
            };
        }
        self.exited
    }
}

pub struct ScopeProcess {
    unit: ScopeUnit,
    recorded: UnitState,
    root_pid: u32,
    child: Mutex<ScopeChild>,
    systemctl: Arc<dyn Systemctl>,
    cgroups: Arc<dyn CgroupView>,
    seen: Mutex<BTreeSet<u32>>,
}

impl std::fmt::Debug for ScopeProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeProcess")
            .field("unit", &self.unit.as_str())
            .field("root_pid", &self.root_pid)
            .finish_non_exhaustive()
    }
}

/// Why a scope could not be started. `contained` is true once the spawned
/// child is known to be reaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartError {
    pub message: String,
    pub contained: bool,
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn show(systemctl: &dyn Systemctl, unit: &ScopeUnit) -> Result<UnitState, String> {
    match systemctl.run(&systemctl_argv(SystemctlOp::Show, unit))? {
        (Some(0), out) => parse_show(&out),
        (code, _) => Err(format!("systemctl show exited with {code:?}")),
    }
}

impl ScopeProcess {
    /// Starts `command` in the plan's scope and waits until the spawned
    /// child is a member of that unit's control group. If that cannot be
    /// confirmed, nothing is sent to the unit (it may not be ours); a child
    /// still running is killed through its own process group and reaped.
    pub fn start(
        plan: &ScopePlan,
        command: &[OsString],
        spawner: &dyn ScopeSpawner,
        systemctl: Arc<dyn Systemctl>,
        cgroups: Arc<dyn CgroupView>,
        log: File,
        timeout: Duration,
    ) -> Result<Self, StartError> {
        let early = |message: String| StartError {
            message,
            contained: true,
        };
        let unit = ScopeUnit::of(plan).map_err(|e| early(e.to_string()))?;
        let argv = run_argv(plan, command).map_err(early)?;
        let child = spawner
            .spawn(&argv, log)
            .map_err(|e| early(format!("cannot start scope: {e}")))?;
        let root_pid = child.id();
        let mut scope_child = ScopeChild {
            child,
            exited: None,
        };
        let deadline = Instant::now() + timeout;
        let mut last = String::from("scope was not confirmed");
        loop {
            if let Some(status) = scope_child.poll() {
                return Err(early(format!(
                    "scope command exited before the scope was confirmed ({status}); {last}"
                )));
            }
            match show(systemctl.as_ref(), &unit) {
                Ok(state) if state.load_state == "loaded" && !state.invocation_id.is_empty() => {
                    match check_control_group(&state.control_group, &unit) {
                        Ok(())
                            if cgroups.cgroup_of(root_pid).as_deref()
                                == Some(state.control_group.as_str()) =>
                        {
                            return Ok(Self {
                                unit,
                                recorded: state,
                                root_pid,
                                child: Mutex::new(scope_child),
                                systemctl,
                                cgroups,
                                seen: Mutex::new(BTreeSet::new()),
                            });
                        }
                        Ok(()) => last = "scope child is not in the unit yet".into(),
                        Err(err) => last = err,
                    }
                }
                Ok(state) => last = format!("unit is {}", state.load_state),
                Err(err) => last = err,
            }
            if Instant::now() >= deadline {
                let (stopped, child_gone) = kill_unconfirmed(&mut scope_child);
                // The sandbox runs in its own session (`bwrap --new-session`),
                // so reaping systemd-run is not proof the unit is empty.
                let unit_gone = show(systemctl.as_ref(), &unit)
                    .map(|state| state.is_gone())
                    .unwrap_or(false);
                return Err(StartError {
                    message: format!("scope was not confirmed in time: {last}; child {stopped}"),
                    contained: child_gone && unit_gone,
                });
            }
            thread::sleep(POLL);
        }
    }

    pub fn unit(&self) -> &ScopeUnit {
        &self.unit
    }

    pub fn control_group(&self) -> &str {
        &self.recorded.control_group
    }

    /// PID of the `systemd-run` child, which became the scope command.
    pub fn root_pid(&self) -> u32 {
        self.root_pid
    }

    fn lock_child(&self) -> MutexGuard<'_, ScopeChild> {
        self.child.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Accepts `pid` only while the scope command is unreaped (so its PID
    /// cannot be reused), when `pid` is strictly below it and in the
    /// recorded control group. The ancestry is checked on both sides of the
    /// cgroup read.
    pub fn check_member(&self, pid: u32) -> Result<(), String> {
        let mut child = self.lock_child();
        if child.poll().is_some() {
            return Err("scope command has exited".into());
        }
        let below = || is_descendant(pid, self.root_pid, host_parent);
        if !below() {
            return Err(format!("pid {pid} is not below the scope command"));
        }
        if self.cgroups.cgroup_of(pid).as_deref() != Some(self.control_group()) {
            return Err(format!("pid {pid} is not in {}", self.unit.as_str()));
        }
        if !below() {
            return Err(format!("pid {pid} left the scope command's tree"));
        }
        Ok(())
    }

    /// Polls until the scope command exits; never signals.
    pub fn wait_exit(&self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            self.remember_procs();
            if let Some(status) = self.lock_child().poll() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(POLL);
        }
    }

    fn remember_procs(&self) {
        let procs = self.cgroups.procs(self.control_group());
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(procs);
    }

    fn settled(&self) -> bool {
        self.remember_procs();
        self.cgroups.procs(self.control_group()).is_empty() && self.lock_child().poll().is_some()
    }

    /// The unit, if it still exists, must be the one recorded at start.
    fn current_state(&self) -> Result<UnitState, String> {
        let state = show(self.systemctl.as_ref(), &self.unit)?;
        if state.is_gone() {
            return Ok(state);
        }
        if state.invocation_id != self.recorded.invocation_id
            || state.control_group != self.recorded.control_group
        {
            return Err(format!(
                "{} is no longer the recorded scope; not signalling it",
                self.unit.as_str()
            ));
        }
        Ok(state)
    }

    fn systemctl_op(&self, op: SystemctlOp) -> Result<(), String> {
        let (code, _) = self.systemctl.run(&systemctl_argv(op, &self.unit))?;
        if code == Some(0) || self.current_state()?.is_gone() {
            Ok(())
        } else {
            Err(format!("systemctl {op:?} exited with {code:?}"))
        }
    }

    /// Waits until the recorded unit is gone, its control group is empty
    /// and the scope command is reaped. Fails at once if the unit name now
    /// belongs to another invocation or control group.
    fn wait_stopped(&self, timeout: Duration) -> Result<bool, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.current_state()?.is_gone() && self.settled() {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            thread::sleep(POLL);
        }
    }

    /// Ends the scope: a non-blocking `systemctl stop`, then SIGTERM and
    /// SIGKILL to its control group, each after `grace` without the scope
    /// going away. Every operation runs only while the unit is still the
    /// recorded one. A failed or slow step moves on to the next one.
    /// Succeeds once the scope command is reaped, the control group is
    /// empty, the unit is gone and every PID seen in the group has exited.
    pub fn terminate(&self, grace: Duration) -> Result<(), String> {
        let mut problems = Vec::new();
        let steps = [
            SystemctlOp::Stop,
            SystemctlOp::Kill(KillSignal::Term),
            SystemctlOp::Kill(KillSignal::Kill),
        ];
        let mut done = false;
        for op in steps {
            if !self.current_state()?.is_gone() {
                if let Err(err) = self.systemctl_op(op) {
                    problems.push(err);
                }
            }
            if self.wait_stopped(grace)? {
                done = true;
                break;
            }
        }
        if !done {
            problems.push(format!(
                "{} still exists, has processes or its command is unreaped",
                self.unit.as_str()
            ));
            return Err(problems.join("; "));
        }
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let left = wait_gone(&seen, self.control_group(), self.cgroups.as_ref(), grace);
        if !left.is_empty() {
            return Err(format!("scope processes still running: {left:?}"));
        }
        Ok(())
    }
}

/// PIDs from `pids` that still exist inside `control_group`. A reused PID
/// in another group does not count.
fn wait_gone(
    pids: &BTreeSet<u32>,
    control_group: &str,
    cgroups: &dyn CgroupView,
    timeout: Duration,
) -> Vec<u32> {
    let deadline = Instant::now() + timeout;
    loop {
        let left: Vec<u32> = pids
            .iter()
            .copied()
            .filter(|p| cgroups.cgroup_of(*p).as_deref() == Some(control_group))
            .collect();
        if left.is_empty() || Instant::now() >= deadline {
            return left;
        }
        thread::sleep(POLL);
    }
}

/// Kills a scope child whose unit was never confirmed, through its own
/// process group: only while it is unreaped and still leads that group.
/// Returns what happened and whether the child is reaped.
fn kill_unconfirmed(child: &mut ScopeChild) -> (&'static str, bool) {
    if child.poll().is_some() {
        return ("had exited", true);
    }
    let pid = child.child.id();
    let leads = fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| parse_stat(&s))
        .is_some_and(|(_, pgrp)| pgrp == pid);
    if !leads || kill_process_group(Pid::from_child(&child.child), Signal::KILL).is_err() {
        return ("could not be signalled", false);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if child.poll().is_some() {
            return ("was killed and reaped", true);
        }
        thread::sleep(POLL);
    }
    ("was signalled but not reaped", false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ResourceLimits;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn plan() -> ScopePlan {
        ScopePlan::new(&RealmId::new("dev").unwrap(), &ResourceLimits::default()).unwrap()
    }

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    fn unit() -> ScopeUnit {
        ScopeUnit::parse("mini-hypr-dev.scope").unwrap()
    }

    #[test]
    fn run_argv_is_exact() {
        let argv = run_argv(&plan(), &os(&["/usr/bin/pasta", "--", "/usr/bin/bwrap"])).unwrap();
        assert_eq!(
            argv,
            os(&[
                "/usr/bin/systemd-run",
                "--user",
                "--scope",
                "--collect",
                "--quiet",
                "--expand-environment=no",
                "--unit",
                "mini-hypr-dev.scope",
                "--property",
                "CPUQuota=200%",
                "--property",
                "MemoryMax=2147483648",
                "--property",
                "TasksMax=512",
                "--",
                "/usr/bin/pasta",
                "--",
                "/usr/bin/bwrap",
            ])
        );
        assert!(run_argv(&plan(), &[]).is_err());
        assert!(run_argv(&plan(), &os(&["pasta"])).is_err());
    }

    #[test]
    fn systemctl_argv_is_fixed_per_operation() {
        let u = unit();
        assert_eq!(
            systemctl_argv(SystemctlOp::Show, &u),
            os(&[
                "/usr/bin/systemctl",
                "--user",
                "show",
                "--property=LoadState",
                "--property=ActiveState",
                "--property=ControlGroup",
                "--property=InvocationID",
                "--",
                "mini-hypr-dev.scope",
            ])
        );
        assert_eq!(
            systemctl_argv(SystemctlOp::Kill(KillSignal::Term), &u),
            os(&[
                "/usr/bin/systemctl",
                "--user",
                "kill",
                "--kill-whom=cgroup",
                "--signal=SIGTERM",
                "--",
                "mini-hypr-dev.scope",
            ])
        );
        assert_eq!(
            systemctl_argv(SystemctlOp::Kill(KillSignal::Kill), &u)[4],
            "--signal=SIGKILL"
        );
        assert_eq!(
            systemctl_argv(SystemctlOp::Stop, &u),
            os(&[
                "/usr/bin/systemctl",
                "--user",
                "stop",
                "--no-block",
                "--",
                "mini-hypr-dev.scope"
            ])
        );
    }

    #[test]
    fn only_realm_scope_names_become_units() {
        for bad in [
            "",
            "mini-hypr-dev.service",
            "mini-hypr-.scope",
            "mini-hypr-Dev.scope",
            "mini-hypr-dev*.scope",
            "mini-hypr-dev.scope;x",
            "user@1000.service",
            "mini-hypr-a--b.scope",
            "init.scope",
        ] {
            assert!(ScopeUnit::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(unit().realm().as_str(), "dev");
    }

    #[test]
    fn host_runners_refuse_other_programs() {
        let host = HostSystemd::new("/nonexistent".into());
        let err = Systemctl::run(&host, &os(&["/usr/bin/true"])).unwrap_err();
        assert!(err.contains("only /usr/bin/systemctl"), "{err}");
        let err = Systemctl::run(&host, &os(&["systemctl", "--user"])).unwrap_err();
        assert!(err.contains("only"), "{err}");
        let log = tempfile("refuse");
        let err = host.spawn(&os(&["/usr/bin/sleep", "1"]), log).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn show_output_is_parsed_strictly() {
        let good = "LoadState=loaded\nActiveState=active\nControlGroup=/a/mini-hypr-dev.scope\nInvocationID=0123\n";
        assert_eq!(
            parse_show(good).unwrap(),
            UnitState {
                load_state: "loaded".into(),
                active_state: "active".into(),
                control_group: "/a/mini-hypr-dev.scope".into(),
                invocation_id: "0123".into(),
            }
        );
        assert!(parse_show("LoadState=loaded\nActiveState=active\nControlGroup=\n").is_err());
        assert!(parse_show(&format!("{good}LoadState=loaded\n")).is_err());
        assert!(parse_show(&format!("{good}MainPID=1\n")).is_err());
        assert!(parse_show(&format!("{good}garbage\n")).is_err());
        let gone =
            parse_show("LoadState=not-found\nActiveState=inactive\nControlGroup=\nInvocationID=\n")
                .unwrap();
        assert!(gone.is_gone());
        let inactive = UnitState {
            load_state: "loaded".into(),
            active_state: "inactive".into(),
            ..UnitState::default()
        };
        assert!(inactive.is_gone());
        assert!(!parse_show(good).unwrap().is_gone());
    }

    #[test]
    fn cgroup_paths_are_checked() {
        assert_eq!(
            parse_cgroup_v2("0::/user.slice/x.scope\n").as_deref(),
            Some("/user.slice/x.scope")
        );
        assert_eq!(
            parse_cgroup_v2("1:net_cls:/\n0::/user.slice/x.scope\n").as_deref(),
            Some("/user.slice/x.scope")
        );
        assert_eq!(parse_cgroup_v2("1:name=systemd:/x\n"), None);
        assert_eq!(parse_cgroup_v2("0::/x\n0::/y\n"), None);
        assert_eq!(parse_cgroup_v2("0::relative\n"), None);
        assert_eq!(parse_cgroup_v2(""), None);

        let u = unit();
        assert!(check_control_group("/user.slice/app.slice/mini-hypr-dev.scope", &u).is_ok());
        for bad in [
            "",
            "mini-hypr-dev.scope",
            "/app.slice/mini-hypr-other.scope",
            "/app.slice/mini-hypr-dev.scope/",
            "/app.slice//mini-hypr-dev.scope",
            "/app.slice/../mini-hypr-dev.scope",
            "/app.slice/mini-hypr-dev.scope/child",
        ] {
            assert!(check_control_group(bad, &u).is_err(), "{bad}");
        }
    }

    #[test]
    fn ancestry_follows_parents_only() {
        let parents = BTreeMap::from([(50, 40), (40, 30), (30, 1), (60, 60), (70, 0)]);
        let parent_of = |p: u32| parents.get(&p).copied();
        assert!(is_descendant(50, 30, parent_of));
        assert!(is_descendant(40, 30, parent_of));
        assert!(!is_descendant(30, 30, parent_of));
        assert!(!is_descendant(50, 20, parent_of));
        assert!(!is_descendant(60, 30, parent_of));
        assert!(!is_descendant(70, 30, parent_of));
        assert!(!is_descendant(99, 30, parent_of));
    }

    // Fakes -------------------------------------------------------------

    const CG: &str = "/test.slice/mini-hypr-dev.scope";

    fn tempfile(name: &str) -> File {
        let path = std::env::temp_dir().join(format!("scope-{name}-{}", std::process::id()));
        let file = File::create(&path).unwrap();
        let _ = fs::remove_file(&path);
        file
    }

    fn alive(pid: u32) -> bool {
        fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| s.rfind(')').map(|i| s[i + 1..].trim_start().to_owned()))
            .is_some_and(|rest| !rest.starts_with('Z') && !rest.starts_with('X'))
    }

    /// A user manager whose scope holds exactly the process trees the fake
    /// spawner started (minus `excluded`), like systemd moving systemd-run.
    #[derive(Default)]
    struct FakeWorld {
        roots: Mutex<BTreeSet<u32>>,
        excluded: Mutex<BTreeSet<u32>>,
        loaded: AtomicBool,
        invocation: Mutex<String>,
        ignore_term: bool,
        refuse_kill: bool,
        /// `stop` is accepted but does nothing, like a hung stop job.
        ignore_stop: bool,
        refuse_stop: bool,
        stopping: AtomicBool,
        ops: Mutex<Vec<String>>,
    }

    impl FakeWorld {
        fn loaded() -> Self {
            let world = Self::default();
            world.loaded.store(true, Ordering::SeqCst);
            *world.invocation.lock().unwrap() = "inv-1".into();
            world
        }

        fn log(&self) -> Vec<String> {
            self.ops.lock().unwrap().clone()
        }

        /// Like a real scope, the unit goes away once its processes are.
        fn unit_loaded(&self) -> bool {
            self.loaded.load(Ordering::SeqCst)
                && (self.roots.lock().unwrap().is_empty() || !self.members().is_empty())
        }

        fn signal_members(&self, signal: Signal) {
            for pid in self.members() {
                let pid = Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
                // Non-leaders fail with ESRCH; their leader is hit.
                let _ = kill_process_group(pid, signal);
            }
        }

        fn members(&self) -> BTreeSet<u32> {
            let excluded = self.excluded.lock().unwrap().clone();
            let mut members = BTreeSet::new();
            for root in self.roots.lock().unwrap().iter() {
                members.insert(*root);
                members.extend(crate::compositor_sandbox::descendants(*root));
            }
            members
                .into_iter()
                .filter(|p| alive(*p) && !excluded.contains(p))
                .collect()
        }
    }

    impl Systemctl for FakeWorld {
        fn run(&self, argv: &[OsString]) -> Result<(Option<i32>, String), String> {
            let argv: Vec<String> = argv.iter().map(|a| a.to_str().unwrap().into()).collect();
            assert_eq!(&argv[..2], ["/usr/bin/systemctl", "--user"]);
            assert_eq!(&argv[argv.len() - 2..], ["--", "mini-hypr-dev.scope"]);
            let op = argv[2..argv.len() - 2].join(" ");
            self.ops.lock().unwrap().push(op.clone());
            match argv[2].as_str() {
                "show" if self.unit_loaded() => Ok((
                    Some(0),
                    format!(
                        "LoadState=loaded\nActiveState={}\nControlGroup={CG}\nInvocationID={}\n",
                        if self.stopping.load(Ordering::SeqCst) {
                            "deactivating"
                        } else {
                            "active"
                        },
                        self.invocation.lock().unwrap()
                    ),
                )),
                "show" => Ok((
                    Some(0),
                    "LoadState=not-found\nActiveState=inactive\nControlGroup=\nInvocationID=\n"
                        .into(),
                )),
                "kill" if self.refuse_kill => Ok((Some(1), String::new())),
                "kill" => {
                    let term = op.ends_with("SIGTERM");
                    if !(term && self.ignore_term) {
                        self.signal_members(if term { Signal::TERM } else { Signal::KILL });
                    }
                    Ok((Some(0), String::new()))
                }
                "stop" => {
                    assert_eq!(op, "stop --no-block");
                    if self.refuse_stop {
                        return Ok((Some(1), String::new()));
                    }
                    if !self.ignore_stop {
                        self.stopping.store(true, Ordering::SeqCst);
                        if !self.ignore_term {
                            self.signal_members(Signal::TERM);
                        }
                    }
                    Ok((Some(0), String::new()))
                }
                other => panic!("unexpected systemctl {other}"),
            }
        }
    }

    impl CgroupView for FakeWorld {
        fn cgroup_of(&self, pid: u32) -> Option<String> {
            self.members().contains(&pid).then(|| CG.to_owned())
        }

        fn procs(&self, control_group: &str) -> BTreeSet<u32> {
            if control_group == CG {
                self.members()
            } else {
                BTreeSet::new()
            }
        }
    }

    /// Spawns a harmless fixture instead of `systemd-run`, records the argv
    /// and, when `world` is set, puts the fixture into the fake scope.
    struct FakeSpawner {
        fixture: Vec<&'static str>,
        world: Option<Arc<FakeWorld>>,
        argv: Mutex<Vec<Vec<OsString>>>,
    }

    impl FakeSpawner {
        fn new(fixture: &[&'static str], world: Option<&Arc<FakeWorld>>) -> Self {
            Self {
                fixture: fixture.to_vec(),
                world: world.cloned(),
                argv: Mutex::new(Vec::new()),
            }
        }
    }

    impl ScopeSpawner for FakeSpawner {
        fn spawn(&self, argv: &[OsString], _log: File) -> io::Result<Child> {
            self.argv.lock().unwrap().push(argv.to_vec());
            let child = Command::new(self.fixture[0])
                .args(&self.fixture[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()?;
            if let Some(world) = &self.world {
                world.roots.lock().unwrap().insert(child.id());
            }
            Ok(child)
        }
    }

    fn start(
        world: &Arc<FakeWorld>,
        spawner: &FakeSpawner,
        timeout: Duration,
    ) -> Result<ScopeProcess, String> {
        start_err(world, spawner, timeout).map_err(|e| {
            assert!(e.contained, "{e}");
            e.message
        })
    }

    fn start_err(
        world: &Arc<FakeWorld>,
        spawner: &FakeSpawner,
        timeout: Duration,
    ) -> Result<ScopeProcess, StartError> {
        ScopeProcess::start(
            &plan(),
            &os(&["/usr/bin/pasta", "--", "/usr/bin/bwrap"]),
            spawner,
            world.clone(),
            world.clone(),
            tempfile("log"),
            timeout,
        )
    }

    fn only_shows(world: &FakeWorld) -> bool {
        world.log().iter().all(|op| op.starts_with("show "))
    }

    #[test]
    fn confirmed_scope_checks_members_and_terminates_in_order() {
        let world = Arc::new(FakeWorld::loaded());
        // `timeout` keeps `sleep` as its child: root plus one descendant.
        let spawner = FakeSpawner::new(
            &["/usr/bin/timeout", "30", "/usr/bin/sleep", "30"],
            Some(&world),
        );
        let scope = start(&world, &spawner, Duration::from_secs(5)).unwrap();
        assert_eq!(
            spawner.argv.lock().unwrap().as_slice(),
            [run_argv(&plan(), &os(&["/usr/bin/pasta", "--", "/usr/bin/bwrap"])).unwrap()]
        );
        assert_eq!(scope.control_group(), CG);
        assert_eq!(scope.unit().as_str(), "mini-hypr-dev.scope");

        let root = scope.root_pid();
        let deadline = Instant::now() + Duration::from_secs(5);
        let sleeper = loop {
            if let [pid] = crate::compositor_sandbox::descendants(root).as_slice() {
                if fs::read_to_string(format!("/proc/{pid}/comm"))
                    .is_ok_and(|c| c.trim() == "sleep")
                {
                    break *pid;
                }
            }
            assert!(Instant::now() < deadline, "fixture child did not appear");
            thread::sleep(Duration::from_millis(10));
        };
        scope.check_member(sleeper).unwrap();
        let err = scope.check_member(root).unwrap_err();
        assert!(err.contains("not below"), "{err}");
        let err = scope.check_member(std::process::id()).unwrap_err();
        assert!(err.contains("not below"), "{err}");
        // Below the scope command but outside the unit's group.
        world.excluded.lock().unwrap().insert(sleeper);
        let err = scope.check_member(sleeper).unwrap_err();
        assert!(err.contains("not in mini-hypr-dev.scope"), "{err}");
        world.excluded.lock().unwrap().clear();

        world.ops.lock().unwrap().clear();
        scope.terminate(Duration::from_secs(3)).unwrap();
        let show = "show --property=LoadState --property=ActiveState --property=ControlGroup --property=InvocationID";
        let log = world.log();
        assert_eq!(log[..2], [show, "stop --no-block"]);
        // Only polling follows a stop that worked.
        assert!(log[2..].iter().all(|op| op == show), "{log:?}");
        assert_eq!(log.last().map(String::as_str), Some(show));
        assert!(!alive(root) && !alive(sleeper));
        let err = scope.check_member(sleeper).unwrap_err();
        assert_eq!(err, "scope command has exited");
    }

    fn not_shows(world: &FakeWorld) -> Vec<String> {
        world
            .log()
            .into_iter()
            .filter(|op| !op.starts_with("show "))
            .collect()
    }

    const STOP: &str = "stop --no-block";
    const TERM: &str = "kill --kill-whom=cgroup --signal=SIGTERM";
    const KILL: &str = "kill --kill-whom=cgroup --signal=SIGKILL";

    #[test]
    fn sigterm_and_sigkill_follow_a_stop_that_does_not_finish() {
        let world = Arc::new(FakeWorld {
            ignore_term: true,
            ..FakeWorld::loaded()
        });
        let spawner = FakeSpawner::new(&["/usr/bin/sleep", "30"], Some(&world));
        let scope = start(&world, &spawner, Duration::from_secs(5)).unwrap();
        world.ops.lock().unwrap().clear();
        let started = Instant::now();
        scope.terminate(Duration::from_millis(400)).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(800));
        assert_eq!(not_shows(&world), [STOP, TERM, KILL]);
        assert!(!alive(scope.root_pid()));
    }

    #[test]
    fn a_hung_stop_times_out_into_sigterm() {
        let world = Arc::new(FakeWorld {
            ignore_stop: true,
            ..FakeWorld::loaded()
        });
        let spawner = FakeSpawner::new(&["/usr/bin/sleep", "30"], Some(&world));
        let scope = start(&world, &spawner, Duration::from_secs(5)).unwrap();
        world.ops.lock().unwrap().clear();
        let started = Instant::now();
        scope.terminate(Duration::from_millis(400)).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert_eq!(not_shows(&world), [STOP, TERM]);
        assert!(!alive(scope.root_pid()));
    }

    #[test]
    fn a_refused_stop_continues_to_sigterm() {
        let world = Arc::new(FakeWorld {
            refuse_stop: true,
            ..FakeWorld::loaded()
        });
        let spawner = FakeSpawner::new(&["/usr/bin/sleep", "30"], Some(&world));
        let scope = start(&world, &spawner, Duration::from_secs(5)).unwrap();
        world.ops.lock().unwrap().clear();
        scope.terminate(Duration::from_millis(300)).unwrap();
        assert_eq!(not_shows(&world), [STOP, TERM]);
        assert!(!alive(scope.root_pid()));
    }

    #[test]
    fn a_unit_replaced_while_stopping_is_not_signalled() {
        let world = Arc::new(FakeWorld {
            ignore_stop: true,
            ignore_term: true,
            ..FakeWorld::loaded()
        });
        let spawner = FakeSpawner::new(&["/usr/bin/sleep", "30"], Some(&world));
        let scope = start(&world, &spawner, Duration::from_secs(5)).unwrap();
        world.ops.lock().unwrap().clear();
        let swapper = {
            let world = world.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(150));
                *world.invocation.lock().unwrap() = "inv-2".into();
            })
        };
        let err = scope.terminate(Duration::from_secs(2)).unwrap_err();
        swapper.join().unwrap();
        assert_eq!(
            err,
            "mini-hypr-dev.scope is no longer the recorded scope; not signalling it"
        );
        assert_eq!(not_shows(&world), [STOP]);
        assert!(alive(scope.root_pid()));
        *world.invocation.lock().unwrap() = "inv-1".into();
        scope.terminate(Duration::from_millis(300)).unwrap();
        assert!(!alive(scope.root_pid()));
    }

    #[test]
    fn a_replaced_unit_is_never_signalled() {
        let world = Arc::new(FakeWorld::loaded());
        let spawner = FakeSpawner::new(&["/usr/bin/sleep", "30"], Some(&world));
        let scope = start(&world, &spawner, Duration::from_secs(5)).unwrap();
        *world.invocation.lock().unwrap() = "inv-2".into();
        world.ops.lock().unwrap().clear();
        let err = scope.terminate(Duration::from_millis(200)).unwrap_err();
        assert!(err.contains("no longer the recorded scope"), "{err}");
        assert!(only_shows(&world), "{:?}", world.log());
        assert!(alive(scope.root_pid()));
        // The original unit is back: cleanup proceeds.
        *world.invocation.lock().unwrap() = "inv-1".into();
        scope.terminate(Duration::from_secs(2)).unwrap();
        assert!(!alive(scope.root_pid()));
    }

    #[test]
    fn every_refused_step_is_reported_after_all_were_tried() {
        let world = Arc::new(FakeWorld {
            refuse_stop: true,
            refuse_kill: true,
            ..FakeWorld::loaded()
        });
        let spawner = FakeSpawner::new(&["/usr/bin/sleep", "30"], Some(&world));
        let scope = start(&world, &spawner, Duration::from_secs(5)).unwrap();
        world.ops.lock().unwrap().clear();
        let started = Instant::now();
        let err = scope.terminate(Duration::from_millis(200)).unwrap_err();
        assert!(started.elapsed() >= Duration::from_millis(600));
        assert_eq!(
            err,
            "systemctl Stop exited with Some(1); \
             systemctl Kill(Term) exited with Some(1); \
             systemctl Kill(Kill) exited with Some(1); \
             mini-hypr-dev.scope still exists, has processes or its command is unreaped"
        );
        assert_eq!(not_shows(&world), [STOP, TERM, KILL]);
        let mut child = scope.lock_child();
        assert_eq!(
            kill_unconfirmed(&mut child),
            ("was killed and reaped", true)
        );
    }

    #[test]
    fn unconfirmed_scope_is_not_touched_and_the_child_is_reaped() {
        // The unit is loaded but the child never joins it: it may belong to
        // someone else. Reaping systemd-run is not proof the unit is empty.
        let world = Arc::new(FakeWorld::loaded());
        let spawner = FakeSpawner::new(&["/usr/bin/sleep", "30"], None);
        let err = start_err(&world, &spawner, Duration::from_millis(300)).unwrap_err();
        assert!(err.message.contains("not confirmed in time"), "{err}");
        assert!(
            err.message.contains("scope child is not in the unit yet"),
            "{err}"
        );
        assert!(
            err.message.ends_with("child was killed and reaped"),
            "{err}"
        );
        assert!(!err.contained, "{err}");
        assert!(only_shows(&world), "{:?}", world.log());

        let world = Arc::new(FakeWorld::default());
        let err = start(&world, &spawner, Duration::from_millis(200)).unwrap_err();
        assert!(err.contains("unit is not-found"), "{err}");
        assert!(only_shows(&world));
    }

    #[test]
    fn early_exit_is_reported_without_touching_the_unit() {
        let world = Arc::new(FakeWorld::loaded());
        let spawner = FakeSpawner::new(&["/usr/bin/false"], None);
        let err = start(&world, &spawner, Duration::from_secs(5)).unwrap_err();
        assert!(
            err.contains("exited before the scope was confirmed"),
            "{err}"
        );
        assert!(only_shows(&world));
    }

    #[test]
    fn foreign_control_groups_are_refused_at_start() {
        struct Foreign(FakeWorld);
        impl Systemctl for Foreign {
            fn run(&self, argv: &[OsString]) -> Result<(Option<i32>, String), String> {
                self.0.ops.lock().unwrap().push("show".into());
                assert_eq!(argv[2], "show");
                Ok((Some(0), "LoadState=loaded\nActiveState=active\nControlGroup=/x/other.scope\nInvocationID=1\n".into()))
            }
        }
        let world = Arc::new(FakeWorld::loaded());
        let foreign = Arc::new(Foreign(FakeWorld::default()));
        let spawner = FakeSpawner::new(&["/usr/bin/sleep", "30"], Some(&world));
        let err = ScopeProcess::start(
            &plan(),
            &os(&["/usr/bin/pasta"]),
            &spawner,
            foreign.clone(),
            world.clone(),
            tempfile("foreign"),
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(!err.contained, "{err}");
        let err = err.message;
        assert!(
            err.contains("does not belong to mini-hypr-dev.scope"),
            "{err}"
        );
        assert!(err.ends_with("child was killed and reaped"), "{err}");
    }
}
