//! Private D-Bus session bus inside the sandbox.
//!
//! The host bus is never mounted and its address is never inherited. When
//! `dbus-daemon` is not installed the realm simply has no session bus, and
//! workloads get no `DBUS_SESSION_BUS_ADDRESS`.

use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::children::{Kind, children};
use crate::policy::Config;

const READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Starts a private `dbus-daemon` listening in the realm runtime directory
/// and returns its address once the socket exists.
pub fn start_private_bus(config: &Config) -> Result<Option<String>, String> {
    let Some(program) = config.dbus_daemon.as_deref().filter(|p| p.is_file()) else {
        return Ok(None);
    };
    let socket = config.session_bus_socket();
    if socket.exists() {
        return Err(format!("{} already exists", socket.display()));
    }
    let address = format!("unix:path={}", socket.display());
    let mut command = Command::new(program);
    command
        .args(["--session", "--nofork", "--nopidfile", "--nosyslog"])
        .arg(format!("--address={address}"))
        .current_dir(&config.home)
        .env_clear()
        .env("HOME", &config.home)
        .env("XDG_RUNTIME_DIR", &config.runtime_dir)
        .env("PATH", "/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let child = children()
        .spawn(&mut command, Kind::Launch)
        .map_err(|err| format!("cannot start {}: {err}", program.display()))?;
    let pid = child.id();
    wait_for_socket(&socket, pid)?;
    Ok(Some(address))
}

fn wait_for_socket(socket: &Path, pid: u32) -> Result<(), String> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if socket.exists() {
            return Ok(());
        }
        if let Some(exit) = children().launch_exit(pid) {
            return Err(format!("dbus-daemon exited early: {exit:?}"));
        }
        if Instant::now() >= deadline {
            return Err("dbus-daemon did not create its socket in time".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
}
