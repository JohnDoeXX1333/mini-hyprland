//! Process-wide child tracking and reaping.
//!
//! As PID 1, realm-init inherits every orphan in the sandbox and must reap
//! them. A plain `waitpid(-1)` loop would race `std::process::Command`, which
//! waits on its own child when `exec` fails and panics if that child is gone.
//! The reaper therefore only blocks with `WNOWAIT` and reaps while holding the
//! same lock that every spawn holds.
//!
//! Every workload runs as the leader of its own process group, so signals go
//! to the whole group.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::process::{Child, Command};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, WaitOptions, kill_process_group, test_kill_process_group,
    wait, waitid,
};

/// How a reaped process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Waited for by the caller with [`Children::wait_exit`].
    Exec,
    /// Runs in the background until it exits or shutdown.
    Launch,
}

#[derive(Default)]
struct State {
    /// Exec leaders not yet collected, with their exit once reaped.
    execs: BTreeMap<u32, Option<Exit>>,
    /// Launched leaders, with their exit once reaped.
    launches: BTreeMap<u32, Option<Exit>>,
    /// Process groups to signal on shutdown.
    groups: BTreeSet<u32>,
}

pub struct Children {
    state: Mutex<State>,
    changed: Condvar,
}

/// The process-wide tracker. The reaper thread starts on first use.
pub fn children() -> &'static Children {
    static CHILDREN: OnceLock<Children> = OnceLock::new();
    static REAPER: OnceLock<()> = OnceLock::new();
    let children = CHILDREN.get_or_init(|| Children {
        state: Mutex::new(State::default()),
        changed: Condvar::new(),
    });
    REAPER.get_or_init(|| {
        thread::Builder::new()
            .name("reaper".into())
            .spawn(move || children.reap_forever())
            .expect("spawn reaper thread");
    });
    children
}

impl Children {
    /// Spawns `command` as the leader of a new process group and tracks it.
    pub fn spawn(&self, command: &mut Command, kind: Kind) -> io::Result<Child> {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
        let mut state = self.lock();
        let child = command.spawn()?;
        let pid = child.id();
        state.groups.insert(pid);
        match kind {
            Kind::Exec => state.execs.insert(pid, None),
            Kind::Launch => {
                prune_launches(&mut state);
                state.launches.insert(pid, None)
            }
        };
        drop(state);
        self.changed.notify_all();
        Ok(child)
    }

    /// Waits until the exec leader `pid` is reaped or `deadline` passes.
    /// A reaped exec is no longer tracked. Its group was already sent
    /// SIGKILL while the zombie still held the pid.
    pub fn wait_exit(&self, pid: u32, deadline: Instant) -> Option<Exit> {
        let mut state = self.lock();
        loop {
            if let Some(Some(exit)) = state.execs.get(&pid).copied() {
                // Forget the pid in the same critical section that sees it
                // reaped, so a later process reusing it is never confused
                // with this exec.
                state.execs.remove(&pid);
                state.groups.remove(&pid);
                return Some(exit);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Stops tracking an exec whose leader was never reaped. The zombie or
    /// live leader still holds the pid, so it cannot have been reused.
    pub fn forget_exec(&self, pid: u32) {
        let mut state = self.lock();
        state.execs.remove(&pid);
        state.groups.remove(&pid);
    }

    /// Exit of a launched process, `None` while it runs or if unknown.
    pub fn launch_exit(&self, pid: u32) -> Option<Exit> {
        self.lock().launches.get(&pid).copied().flatten()
    }

    /// SIGTERM to every tracked group, SIGKILL to the survivors after
    /// `grace`, then a short wait for the reaper.
    pub fn terminate_all(&self, grace: Duration) {
        let groups: Vec<u32> = self.lock().groups.iter().copied().collect();
        for &group in &groups {
            signal_group(group, Signal::TERM);
        }
        let deadline = Instant::now() + grace;
        while groups.iter().any(|&g| group_alive(g)) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        for &group in &groups {
            signal_group(group, Signal::KILL);
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        while groups.iter().any(|&g| group_alive(g)) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn reap_forever(&self) -> ! {
        loop {
            match waitid(WaitId::All, WaitIdOptions::EXITED | WaitIdOptions::NOWAIT) {
                Ok(_) => {
                    let mut state = self.lock();
                    kill_finished_exec_groups(&state);
                    while let Ok(Some((pid, status))) = wait(WaitOptions::NOHANG) {
                        let exit = Exit {
                            code: status.exit_status(),
                            signal: status.terminating_signal(),
                        };
                        record(&mut state, pid.as_raw_nonzero().get().unsigned_abs(), exit);
                    }
                    drop(state);
                    self.changed.notify_all();
                }
                Err(Errno::INTR) => {}
                Err(Errno::CHILD) => {
                    // No children yet: sleep until a spawn wakes us.
                    let state = self.lock();
                    drop(
                        self.changed
                            .wait_timeout(state, Duration::from_secs(1))
                            .unwrap_or_else(|e| e.into_inner()),
                    );
                }
                Err(err) => {
                    eprintln!("realm-init: waitid failed: {err}");
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
}

/// Kills the rest of every exec group whose leader exited, before the
/// leader is reaped and its pid (the group id) can be reused.
fn kill_finished_exec_groups(state: &State) {
    let exited = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    for (&leader, exit) in &state.execs {
        let Some(id) = pid(leader) else { continue };
        if exit.is_none() && matches!(waitid(WaitId::Pid(id), exited), Ok(Some(_))) {
            signal_group(leader, Signal::KILL);
        }
    }
}

fn record(state: &mut State, pid: u32, exit: Exit) {
    if let Some(slot) = state.execs.get_mut(&pid) {
        *slot = Some(exit);
    } else if let Some(slot) = state.launches.get_mut(&pid) {
        *slot = Some(exit);
    }
    // Anything else is an orphan that was reparented to us.
}

/// Drops launches whose leader was reaped and whose group is empty, so the
/// tables stay bounded over a long session.
fn prune_launches(state: &mut State) {
    let gone: Vec<u32> = state
        .launches
        .iter()
        .filter(|(pid, exit)| exit.is_some() && !group_alive(**pid))
        .map(|(pid, _)| *pid)
        .collect();
    for pid in gone {
        state.launches.remove(&pid);
        state.groups.remove(&pid);
    }
}

fn pid(raw: u32) -> Option<Pid> {
    i32::try_from(raw).ok().and_then(Pid::from_raw)
}

/// Sends `signal` to the process group led by `group`. A group that no
/// longer exists is not an error.
pub fn signal_group(group: u32, signal: Signal) {
    let Some(group) = pid(group) else { return };
    match kill_process_group(group, signal) {
        Ok(()) | Err(Errno::SRCH) => {}
        Err(err) => eprintln!("realm-init: cannot signal group {group:?}: {err}"),
    }
}

fn group_alive(group: u32) -> bool {
    pid(group).is_some_and(|g| test_kill_process_group(g) != Err(Errno::SRCH))
}
