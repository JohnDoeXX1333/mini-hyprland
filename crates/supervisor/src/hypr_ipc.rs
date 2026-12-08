//! Strict client for the Hyprland 0.57.2 command socket.
//!
//! Framing (from Hyprland 0.57.2 `src/ipc/s1/Unix.cpp`): the client writes one
//! request string and shuts down its write half; the server reads in 4096-byte
//! chunks up to 1 MiB (dropping idle peers after 5 s), writes the reply, and
//! closes the connection.
//!
//! Host queries only ever use the read-only [`Query`] enum. Mutating
//! [`NestedCommand`]s are a closed, validated allowlist used strictly against a
//! realm's nested compositor socket (never the host).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::compositor_sandbox::collect_bounded;
use crate::{MAX_INSTANCE_SIGNATURE_BYTES, check_socket_path};

/// Hyprland reads requests in chunks of this size.
pub const SERVER_READ_CHUNK: usize = 1023;
/// Replies larger than this are rejected.
pub const MAX_REPLY_BYTES: usize = 16 * 1024 * 1024;
/// Hyprland's own client uses the same receive timeout.
pub const IPC_TIMEOUT: Duration = Duration::from_secs(5);
/// Deadline and output cap for `systemctl --user show-environment`.
pub const ENV_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_ENV_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub enum IpcError {
    InvalidRequest(&'static str),
    InvalidSignature,
    SocketPath(String),
    Io(io::Error),
    ReplyTooLarge,
    EmptyReply,
    NotJson(String),
    Shape(&'static str),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(why) => write!(f, "invalid IPC request: {why}"),
            Self::InvalidSignature => write!(f, "invalid instance signature"),
            Self::SocketPath(why) => write!(f, "invalid IPC socket path: {why}"),
            Self::Io(err) => write!(f, "IPC I/O error: {err}"),
            Self::ReplyTooLarge => write!(f, "IPC reply exceeds {MAX_REPLY_BYTES} bytes"),
            Self::EmptyReply => write!(f, "IPC reply is empty"),
            Self::NotJson(head) => write!(f, "IPC reply is not JSON: {head:?}"),
            Self::Shape(what) => write!(f, "unexpected IPC reply shape: {what}"),
        }
    }
}

impl std::error::Error for IpcError {}

impl From<io::Error> for IpcError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Config options the probe may read back from a nested compositor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionName {
    XwaylandEnabled,
    EnforcePermissions,
    AnimationsEnabled,
}

impl OptionName {
    fn as_str(self) -> &'static str {
        match self {
            Self::XwaylandEnabled => "xwayland:enabled",
            Self::EnforcePermissions => "ecosystem:enforce_permissions",
            Self::AnimationsEnabled => "animations:enabled",
        }
    }
}

/// The complete set of read-only requests this client can send (safe on host or nested).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    Version,
    Clients,
    Workspaces,
    Monitors,
    MonitorsAll,
    ActiveWindow,
    ConfigErrors,
    GetOption(OptionName),
}

impl Query {
    fn command(self) -> String {
        match self {
            Self::Version => "j/version".into(),
            Self::Clients => "j/clients".into(),
            Self::Workspaces => "j/workspaces".into(),
            Self::Monitors => "j/monitors".into(),
            Self::MonitorsAll => "j/monitors all".into(),
            Self::ActiveWindow => "j/activewindow".into(),
            Self::ConfigErrors => "j/configerrors".into(),
            Self::GetOption(name) => format!("j/getoption {}", name.as_str()),
        }
    }
}

/// Extracts any non-empty config error lines from a `j/configerrors` reply.
/// Hyprland 0.57.2 returns `[""]` when the Lua config loaded cleanly.
pub fn parse_config_errors(reply: &Value) -> Result<Vec<String>, IpcError> {
    let items = reply
        .as_array()
        .ok_or(IpcError::Shape("configerrors is not an array"))?;
    let mut errors = Vec::new();
    for item in items {
        let line = item
            .as_str()
            .ok_or(IpcError::Shape("configerrors entry is not a string"))?
            .trim();
        if !line.is_empty() {
            errors.push(line.to_owned());
        }
    }
    Ok(errors)
}

/// Fullscreen action for [`NestedCommand::Fullscreen`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FullscreenAction {
    Toggle,
    Set,
    Unset,
}

impl FullscreenAction {
    fn as_lua(self) -> &'static str {
        match self {
            Self::Toggle => "toggle",
            Self::Set => "set",
            Self::Unset => "unset",
        }
    }
}

/// Closed, validated allowlist of mutating commands allowed ONLY on a realm's
/// nested Hyprland socket. Raw `eval` / `exec_cmd` passthrough is never exposed.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum NestedCommand {
    OutputCreateHeadless {
        name: String,
    },
    MonitorDisable {
        output: String,
    },
    MonitorEnable {
        output: String,
        width: u32,
        height: u32,
        refresh: u32,
    },
    MonitorMirror {
        output: String,
        source: String,
        width: u32,
        height: u32,
        refresh: u32,
    },
    FocusWindow {
        address: String,
    },
    CloseWindow {
        address: String,
    },
    MoveWindowToWorkspace {
        address: String,
        workspace: u32,
    },
    Workspace {
        workspace: u32,
    },
    Fullscreen {
        action: FullscreenAction,
    },
}

pub fn validate_output_name(name: &str) -> Result<(), IpcError> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(IpcError::InvalidRequest("invalid output name"))
    }
}

pub fn validate_window_address(address: &str) -> Result<(), IpcError> {
    let hex = address.strip_prefix("0x").ok_or(IpcError::InvalidRequest(
        "window address must start with 0x",
    ))?;
    if !hex.is_empty() && hex.len() <= 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(IpcError::InvalidRequest("invalid window address"))
    }
}

fn validate_mode(width: u32, height: u32, refresh: u32) -> Result<(), IpcError> {
    if (320..=7680).contains(&width)
        && (240..=4320).contains(&height)
        && (15..=240).contains(&refresh)
    {
        Ok(())
    } else {
        Err(IpcError::InvalidRequest("monitor mode out of range"))
    }
}

fn validate_workspace(ws: u32) -> Result<(), IpcError> {
    if (1..=100).contains(&ws) {
        Ok(())
    } else {
        Err(IpcError::InvalidRequest("workspace must be in 1..=100"))
    }
}

impl NestedCommand {
    pub fn render(&self) -> Result<String, IpcError> {
        let cmd = match self {
            Self::OutputCreateHeadless { name } => {
                validate_output_name(name)?;
                format!("output create headless {name}")
            }
            Self::MonitorDisable { output } => {
                validate_output_name(output)?;
                format!("eval hl.monitor({{output=\"{output}\", disabled=true}})")
            }
            Self::MonitorEnable {
                output,
                width,
                height,
                refresh,
            } => {
                validate_output_name(output)?;
                validate_mode(*width, *height, *refresh)?;
                format!(
                    "eval hl.monitor({{output=\"{output}\", mode=\"{width}x{height}@{refresh}\", position=\"0x0\", scale=\"1\"}})"
                )
            }
            Self::MonitorMirror {
                output,
                source,
                width,
                height,
                refresh,
            } => {
                validate_output_name(output)?;
                validate_output_name(source)?;
                validate_mode(*width, *height, *refresh)?;
                format!(
                    "eval hl.monitor({{output=\"{output}\", disabled=false, mode=\"{width}x{height}@{refresh}\", position=\"auto\", scale=\"1\", mirror=\"{source}\"}})"
                )
            }
            Self::FocusWindow { address } => {
                validate_window_address(address)?;
                format!("dispatch hl.dsp.focus({{ window = \"address:{address}\" }})")
            }
            Self::CloseWindow { address } => {
                validate_window_address(address)?;
                format!("dispatch hl.dsp.window.close({{ window = \"address:{address}\" }})")
            }
            Self::MoveWindowToWorkspace { address, workspace } => {
                validate_window_address(address)?;
                validate_workspace(*workspace)?;
                format!(
                    "dispatch hl.dsp.window.move({{ workspace = {workspace}, window = \"address:{address}\", follow = false }})"
                )
            }
            Self::Workspace { workspace } => {
                validate_workspace(*workspace)?;
                format!("dispatch hl.dsp.focus({{ workspace = {workspace} }})")
            }
            Self::Fullscreen { action } => {
                format!(
                    "dispatch hl.dsp.window.fullscreen({{ mode = \"fullscreen\", action = \"{}\" }})",
                    action.as_lua()
                )
            }
        };
        let _ = frame_request(&cmd)?;
        Ok(cmd)
    }
}

/// Sends one validated mutating command to a nested compositor socket and
/// returns its trimmed plain-text reply.
pub fn send_nested_command(socket: &Path, command: &NestedCommand) -> Result<String, IpcError> {
    let rendered = command.render()?;
    let frame = frame_request(&rendered)?;
    check_socket_path(socket).map_err(IpcError::SocketPath)?;
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(IPC_TIMEOUT))?;
    stream.set_write_timeout(Some(IPC_TIMEOUT))?;
    stream.write_all(&frame)?;
    stream.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    stream
        .take(MAX_REPLY_BYTES as u64 + 1)
        .read_to_end(&mut reply)?;
    if reply.len() > MAX_REPLY_BYTES {
        return Err(IpcError::ReplyTooLarge);
    }
    Ok(String::from_utf8_lossy(&reply).trim().to_owned())
}

/// Validates and frames one request. Rejects anything that is not a single
/// printable-ASCII command fitting in one server read.
pub fn frame_request(command: &str) -> Result<Vec<u8>, IpcError> {
    if command.is_empty() {
        return Err(IpcError::InvalidRequest("empty"));
    }
    if command.len() >= SERVER_READ_CHUNK {
        return Err(IpcError::InvalidRequest("longer than one server read"));
    }
    if !command.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(IpcError::InvalidRequest("non-printable or non-ASCII byte"));
    }
    if command.contains(';') {
        return Err(IpcError::InvalidRequest("batch separator"));
    }
    Ok(command.as_bytes().to_vec())
}

/// Parses a reply as JSON. Hyprland answers errors in plain text, so any
/// non-JSON reply is an error.
pub fn decode_reply(bytes: &[u8]) -> Result<Value, IpcError> {
    if bytes.len() > MAX_REPLY_BYTES {
        return Err(IpcError::ReplyTooLarge);
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(IpcError::EmptyReply);
    }
    serde_json::from_slice(bytes).map_err(|_| {
        let head = String::from_utf8_lossy(&bytes[..bytes.len().min(80)]).into_owned();
        IpcError::NotJson(head)
    })
}

/// Hyprland signatures are `{hex}_{digits}_{digits}`; anything else could
/// escape the runtime directory when joined into a path.
pub fn validate_signature(signature: &str) -> Result<(), IpcError> {
    let ok = !signature.is_empty()
        && signature.len() <= MAX_INSTANCE_SIGNATURE_BYTES
        && signature
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(IpcError::InvalidSignature)
    }
}

pub fn instance_dir(runtime_dir: &Path, signature: &str) -> Result<PathBuf, IpcError> {
    validate_signature(signature)?;
    Ok(runtime_dir.join("hypr").join(signature))
}

pub fn command_socket(runtime_dir: &Path, signature: &str) -> Result<PathBuf, IpcError> {
    let path = instance_dir(runtime_dir, signature)?.join(".socket.sock");
    check_socket_path(&path).map_err(IpcError::SocketPath)?;
    Ok(path)
}

/// Sends one read-only query to the command socket at `socket`.
pub fn query(socket: &Path, query: Query) -> Result<Value, IpcError> {
    let frame = frame_request(&query.command())?;
    check_socket_path(socket).map_err(IpcError::SocketPath)?;
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(IPC_TIMEOUT))?;
    stream.set_write_timeout(Some(IPC_TIMEOUT))?;
    stream.write_all(&frame)?;
    stream.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    stream
        .take(MAX_REPLY_BYTES as u64 + 1)
        .read_to_end(&mut reply)?;
    decode_reply(&reply)
}

/// A live Hyprland instance as described by its `hyprland.lock`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Instance {
    pub signature: String,
    pub pid: u32,
    pub wayland_socket: String,
}

/// Parses `hyprland.lock`: exactly `{pid}\n{wayland socket name}\n`.
pub fn parse_lock(signature: &str, contents: &str) -> Option<Instance> {
    let mut lines = contents.split('\n');
    let pid = lines.next()?.parse::<u32>().ok()?;
    let socket = lines.next()?;
    let rest: Vec<&str> = lines.collect();
    if rest != [""] || socket.is_empty() || socket.contains('/') || pid == 0 {
        return None;
    }
    Some(Instance {
        signature: signature.to_owned(),
        pid,
        wayland_socket: socket.to_owned(),
    })
}

/// Reads every well-formed `hyprland.lock` under `{runtime_dir}/hypr`.
/// PIDs are as the compositor saw them, which for a compositor in a PID
/// namespace is not a host PID.
pub fn read_lock_files(runtime_dir: &Path) -> io::Result<Vec<Instance>> {
    let root = runtime_dir.join("hypr");
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Some(signature) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if validate_signature(&signature).is_err() {
            continue;
        }
        let Ok(contents) = fs::read_to_string(entry.path().join("hyprland.lock")) else {
            continue;
        };
        if let Some(instance) = parse_lock(&signature, &contents) {
            found.push(instance);
        }
    }
    found.sort();
    Ok(found)
}

/// Lists host instances under `{runtime_dir}/hypr` whose PID is still alive.
pub fn list_instances(runtime_dir: &Path) -> io::Result<Vec<Instance>> {
    let mut found = read_lock_files(runtime_dir)?;
    found.retain(|i| Path::new(&format!("/proc/{}", i.pid)).exists());
    Ok(found)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ClientKey {
    pub address: String,
    pub pid: i64,
    pub class: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct WorkspaceKey {
    pub id: i64,
    pub name: String,
    pub monitor: String,
}

fn field_str<'a>(obj: &'a Value, key: &str, what: &'static str) -> Result<&'a str, IpcError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or(IpcError::Shape(what))
}

fn field_i64(obj: &Value, key: &str, what: &'static str) -> Result<i64, IpcError> {
    obj.get(key)
        .and_then(Value::as_i64)
        .ok_or(IpcError::Shape(what))
}

pub fn parse_clients(reply: &Value) -> Result<BTreeSet<ClientKey>, IpcError> {
    let items = reply
        .as_array()
        .ok_or(IpcError::Shape("clients is not an array"))?;
    items
        .iter()
        .map(|c| {
            Ok(ClientKey {
                address: field_str(c, "address", "client.address")?.to_owned(),
                pid: field_i64(c, "pid", "client.pid")?,
                class: field_str(c, "class", "client.class")?.to_owned(),
            })
        })
        .collect()
}

/// Parses `j/clients` into protocol [`crate::protocol::WindowInfo`] entries.
pub fn parse_window_infos(reply: &Value) -> Result<Vec<crate::protocol::WindowInfo>, IpcError> {
    let items = reply
        .as_array()
        .ok_or(IpcError::Shape("clients is not an array"))?;
    items
        .iter()
        .map(|c| {
            let at = c
                .get("at")
                .and_then(Value::as_array)
                .filter(|a| a.len() >= 2)
                .ok_or(IpcError::Shape("client.at"))?;
            let size = c
                .get("size")
                .and_then(Value::as_array)
                .filter(|a| a.len() >= 2)
                .ok_or(IpcError::Shape("client.size"))?;
            let x = at[0]
                .as_i64()
                .and_then(|v| i32::try_from(v).ok())
                .ok_or(IpcError::Shape("client.at[0]"))?;
            let y = at[1]
                .as_i64()
                .and_then(|v| i32::try_from(v).ok())
                .ok_or(IpcError::Shape("client.at[1]"))?;
            let width = size[0]
                .as_i64()
                .and_then(|v| u32::try_from(v.max(0)).ok())
                .ok_or(IpcError::Shape("client.size[0]"))?;
            let height = size[1]
                .as_i64()
                .and_then(|v| u32::try_from(v.max(0)).ok())
                .ok_or(IpcError::Shape("client.size[1]"))?;
            Ok(crate::protocol::WindowInfo {
                address: field_str(c, "address", "client.address")?.to_owned(),
                class: field_str(c, "class", "client.class")?.to_owned(),
                title: field_str(c, "title", "client.title")?.to_owned(),
                x,
                y,
                width,
                height,
            })
        })
        .collect()
}

/// One monitor from `j/monitors`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MonitorInfo {
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub scale: f64,
    pub disabled: bool,
    pub focused: bool,
}

pub fn parse_monitors(reply: &Value) -> Result<Vec<MonitorInfo>, IpcError> {
    let items = reply
        .as_array()
        .ok_or(IpcError::Shape("monitors is not an array"))?;
    items
        .iter()
        .map(|m| {
            let x = field_i64(m, "x", "monitor.x")
                .and_then(|v| i32::try_from(v).map_err(|_| IpcError::Shape("monitor.x")))?;
            let y = field_i64(m, "y", "monitor.y")
                .and_then(|v| i32::try_from(v).map_err(|_| IpcError::Shape("monitor.y")))?;
            let width = field_i64(m, "width", "monitor.width").and_then(|v| {
                u32::try_from(v.max(0)).map_err(|_| IpcError::Shape("monitor.width"))
            })?;
            let height = field_i64(m, "height", "monitor.height").and_then(|v| {
                u32::try_from(v.max(0)).map_err(|_| IpcError::Shape("monitor.height"))
            })?;
            let scale = m.get("scale").and_then(Value::as_f64).unwrap_or(1.0);
            let disabled = m.get("disabled").and_then(Value::as_bool).unwrap_or(false);
            let focused = m.get("focused").and_then(Value::as_bool).unwrap_or(false);
            Ok(MonitorInfo {
                name: field_str(m, "name", "monitor.name")?.to_owned(),
                x,
                y,
                width,
                height,
                scale,
                disabled,
                focused,
            })
        })
        .collect()
}

pub fn parse_workspaces(reply: &Value) -> Result<BTreeSet<WorkspaceKey>, IpcError> {
    let items = reply
        .as_array()
        .ok_or(IpcError::Shape("workspaces is not an array"))?;
    items
        .iter()
        .map(|w| {
            Ok(WorkspaceKey {
                id: field_i64(w, "id", "workspace.id")?,
                name: field_str(w, "name", "workspace.name")?.to_owned(),
                monitor: field_str(w, "monitor", "workspace.monitor")?.to_owned(),
            })
        })
        .collect()
}

/// Parses `systemctl --user show-environment` output into name/value pairs.
pub fn parse_environment(output: &str) -> Result<BTreeMap<String, String>, IpcError> {
    let mut env = BTreeMap::new();
    for line in output.lines().filter(|l| !l.is_empty()) {
        let (name, value) = line
            .split_once('=')
            .ok_or(IpcError::Shape("environment line without '='"))?;
        if name.is_empty() {
            return Err(IpcError::Shape("environment line without name"));
        }
        env.insert(name.to_owned(), value.to_owned());
    }
    Ok(env)
}

/// Host state that nested compositors must not change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSnapshot {
    pub instances: Vec<Instance>,
    pub clients: BTreeSet<ClientKey>,
    pub workspaces: BTreeSet<WorkspaceKey>,
    pub environment: BTreeMap<String, String>,
}

impl HostSnapshot {
    /// Reads the host through the command socket (read-only queries) and
    /// `systemctl --user show-environment`.
    pub fn capture(runtime_dir: &Path, signature: &str) -> Result<Self, IpcError> {
        let socket = command_socket(runtime_dir, signature)?;
        let clients = parse_clients(&query(&socket, Query::Clients)?)?;
        let workspaces = parse_workspaces(&query(&socket, Query::Workspaces)?)?;
        // Own group so a timeout kill reaches only this child.
        let child = Command::new("systemctl")
            .args(["--user", "show-environment"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let (status, stdout) = collect_bounded(child, ENV_TIMEOUT, MAX_ENV_BYTES)
            .map_err(|e| IpcError::Shape(e.describe()))?;
        if !status.success() {
            return Err(IpcError::Shape("systemctl --user show-environment failed"));
        }
        let text =
            String::from_utf8(stdout).map_err(|_| IpcError::Shape("environment is not UTF-8"))?;
        Ok(Self {
            instances: list_instances(runtime_dir)?,
            clients,
            workspaces,
            environment: parse_environment(&text)?,
        })
    }

    pub fn summary(&self) -> Value {
        serde_json::json!({
            "instances": self.instances.len(),
            "clients": self.clients.len(),
            "workspaces": self.workspaces.len(),
            "environment_vars": self.environment.len(),
        })
    }
}

/// Differences between two snapshots. Environment values are never included.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SnapshotDiff {
    pub instances_added: Vec<String>,
    pub instances_removed: Vec<String>,
    pub clients_added: Vec<ClientKey>,
    pub clients_removed: Vec<ClientKey>,
    pub workspaces_added: Vec<WorkspaceKey>,
    pub workspaces_removed: Vec<WorkspaceKey>,
    pub environment_changed: Vec<String>,
}

impl SnapshotDiff {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

fn set_diff<T: Ord + Clone>(a: &BTreeSet<T>, b: &BTreeSet<T>) -> Vec<T> {
    a.difference(b).cloned().collect()
}

pub fn compare(before: &HostSnapshot, after: &HostSnapshot) -> SnapshotDiff {
    let names = |s: &HostSnapshot| -> BTreeSet<String> {
        s.instances
            .iter()
            .map(|i| format!("{}:{}", i.signature, i.pid))
            .collect()
    };
    let (ib, ia) = (names(before), names(after));
    let environment_changed = before
        .environment
        .keys()
        .chain(after.environment.keys())
        .filter(|k| before.environment.get(*k) != after.environment.get(*k))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    SnapshotDiff {
        instances_added: set_diff(&ia, &ib),
        instances_removed: set_diff(&ib, &ia),
        clients_added: set_diff(&after.clients, &before.clients),
        clients_removed: set_diff(&before.clients, &after.clients),
        workspaces_added: set_diff(&after.workspaces, &before.workspaces),
        workspaces_removed: set_diff(&before.workspaces, &after.workspaces),
        environment_changed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn queries_are_fixed_read_only_commands() {
        assert_eq!(Query::Version.command(), "j/version");
        assert_eq!(Query::Clients.command(), "j/clients");
        assert_eq!(Query::Workspaces.command(), "j/workspaces");
        assert_eq!(Query::Monitors.command(), "j/monitors");
        assert_eq!(
            Query::GetOption(OptionName::XwaylandEnabled).command(),
            "j/getoption xwayland:enabled"
        );
        assert_eq!(
            Query::GetOption(OptionName::EnforcePermissions).command(),
            "j/getoption ecosystem:enforce_permissions"
        );
    }

    #[test]
    fn frame_request_rules() {
        assert_eq!(frame_request("j/clients").unwrap(), b"j/clients");
        assert!(matches!(
            frame_request(""),
            Err(IpcError::InvalidRequest("empty"))
        ));
        assert!(frame_request(&"a".repeat(1022)).is_ok());
        assert!(matches!(
            frame_request(&"a".repeat(1023)),
            Err(IpcError::InvalidRequest("longer than one server read"))
        ));
        for bad in ["j/clients\0", "j/clients\n", "j/clïents", "a\tb"] {
            assert!(
                matches!(
                    frame_request(bad),
                    Err(IpcError::InvalidRequest("non-printable or non-ASCII byte"))
                ),
                "{bad:?}"
            );
        }
        assert!(matches!(
            frame_request(concat!("[[BATCH]]j/clients;dispatch ", "exec x")),
            Err(IpcError::InvalidRequest("batch separator"))
        ));
    }

    #[test]
    fn decode_reply_rules() {
        assert_eq!(decode_reply(b"[1, 2]").unwrap(), json!([1, 2]));
        assert!(matches!(decode_reply(b" \n"), Err(IpcError::EmptyReply)));
        match decode_reply(b"unknown request") {
            Err(IpcError::NotJson(head)) => assert_eq!(head, "unknown request"),
            other => panic!("{other:?}"),
        }
        let big = vec![b' '; MAX_REPLY_BYTES + 1];
        assert!(matches!(decode_reply(&big), Err(IpcError::ReplyTooLarge)));
    }

    #[test]
    fn signature_rules() {
        let real = "39d7e209c79d451efab1b21151d5938289da838d_1789567617_780393536";
        assert!(validate_signature(real).is_ok());
        for bad in ["", "../x", "a/b", "a.b", &"a".repeat(63)] {
            assert!(validate_signature(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            command_socket(Path::new("/run/user/1000"), real).unwrap(),
            PathBuf::from(format!("/run/user/1000/hypr/{real}/.socket.sock"))
        );
        let long_root = PathBuf::from(format!("/{}", "r".repeat(40)));
        assert!(matches!(
            command_socket(&long_root, real),
            Err(IpcError::SocketPath(_))
        ));
    }

    #[test]
    fn lock_file_rules() {
        assert_eq!(
            parse_lock("s", "123\nwayland-1\n"),
            Some(Instance {
                signature: "s".into(),
                pid: 123,
                wayland_socket: "wayland-1".into()
            })
        );
        for bad in [
            "",
            "123\n",
            "123\nwayland-1",
            "123\nwayland-1\nextra\n",
            "x\nwayland-1\n",
            "0\nwayland-1\n",
            "123\n\n",
            "123\n/abs/wayland-1\n",
        ] {
            assert_eq!(parse_lock("s", bad), None, "{bad:?}");
        }
    }

    /// Plays Hyprland's side of the framing: read one short request, check
    /// the write half was shut down, reply and close.
    #[test]
    fn query_round_trip_over_socket() {
        let dir = std::env::temp_dir().join(format!("mh-ipc-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            conn.read_to_end(&mut request).unwrap();
            conn.write_all(br#"[{"address":"0x1","pid":7,"class":"foot","title":"t"}]"#)
                .unwrap();
            request
        });
        let reply = query(&path, Query::Clients).unwrap();
        assert_eq!(server.join().unwrap(), b"j/clients");
        let clients = parse_clients(&reply).unwrap();
        assert_eq!(
            clients.into_iter().collect::<Vec<_>>(),
            vec![ClientKey {
                address: "0x1".into(),
                pid: 7,
                class: "foot".into()
            }]
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reply_shape_is_strict() {
        assert!(parse_clients(&json!({})).is_err());
        assert!(parse_clients(&json!([{"address": "0x1", "pid": 1}])).is_err());
        let ws = parse_workspaces(&json!([{"id": 1, "name": "1", "monitor": "DP-1"}])).unwrap();
        assert_eq!(ws.len(), 1);
        assert!(parse_workspaces(&json!([{"id": "1", "name": "1", "monitor": "DP-1"}])).is_err());
    }

    #[test]
    fn environment_parsing() {
        let env = parse_environment("HOME=/home/u\nPATH=/bin:/usr/bin\nEMPTY=\n").unwrap();
        assert_eq!(env.len(), 3);
        assert_eq!(env["PATH"], "/bin:/usr/bin");
        assert_eq!(env["EMPTY"], "");
        assert!(parse_environment("NOEQUALS\n").is_err());
        assert!(parse_environment("=value\n").is_err());
    }

    fn snapshot() -> HostSnapshot {
        HostSnapshot {
            instances: vec![Instance {
                signature: "host".into(),
                pid: 10,
                wayland_socket: "wayland-1".into(),
            }],
            clients: [ClientKey {
                address: "0xa".into(),
                pid: 20,
                class: "foot".into(),
            }]
            .into(),
            workspaces: [WorkspaceKey {
                id: 1,
                name: "1".into(),
                monitor: "DP-1".into(),
            }]
            .into(),
            environment: [
                ("PATH".to_string(), "/bin".to_string()),
                ("SECRET".to_string(), "hunter2".to_string()),
            ]
            .into(),
        }
    }

    #[test]
    fn identical_snapshots_have_empty_diff() {
        let diff = compare(&snapshot(), &snapshot());
        assert!(diff.is_empty());
    }

    #[test]
    fn snapshot_diff_reports_every_change_without_env_values() {
        let before = snapshot();
        let mut after = snapshot();
        after.instances.push(Instance {
            signature: "nested".into(),
            pid: 30,
            wayland_socket: "wayland-2".into(),
        });
        after.clients.clear();
        after.workspaces.insert(WorkspaceKey {
            id: 2,
            name: "2".into(),
            monitor: "DP-1".into(),
        });
        after
            .environment
            .insert("SECRET".into(), "s3cr3t-new".into());
        after
            .environment
            .insert("WAYLAND_DISPLAY".into(), "wayland-2".into());
        after.environment.remove("PATH");

        let diff = compare(&before, &after);
        assert!(!diff.is_empty());
        assert_eq!(diff.instances_added, vec!["nested:30".to_string()]);
        assert!(diff.instances_removed.is_empty());
        assert!(diff.clients_added.is_empty());
        assert_eq!(diff.clients_removed.len(), 1);
        assert_eq!(diff.workspaces_added.len(), 1);
        assert!(diff.workspaces_removed.is_empty());
        assert_eq!(
            diff.environment_changed,
            vec!["PATH", "SECRET", "WAYLAND_DISPLAY"]
        );
        let rendered = serde_json::to_string(&diff).unwrap();
        assert!(!rendered.contains("hunter2") && !rendered.contains("s3cr3t-new"));
    }

    #[test]
    fn same_pid_new_signature_is_a_change() {
        let before = snapshot();
        let mut after = snapshot();
        after.instances[0].signature = "other".into();
        let diff = compare(&before, &after);
        assert_eq!(diff.instances_added, vec!["other:10".to_string()]);
        assert_eq!(diff.instances_removed, vec!["host:10".to_string()]);
    }

    #[test]
    fn nested_commands_render_valid_057_syntax_and_reject_injection() {
        assert_eq!(Query::ActiveWindow.command(), "j/activewindow");
        assert_eq!(Query::ConfigErrors.command(), "j/configerrors");
        assert_eq!(
            Query::GetOption(OptionName::AnimationsEnabled).command(),
            "j/getoption animations:enabled"
        );
        assert_eq!(
            parse_config_errors(&json!([""])).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_config_errors(&json!(["bad key foo"])).unwrap(),
            vec!["bad key foo".to_owned()]
        );
        assert_eq!(
            NestedCommand::OutputCreateHeadless {
                name: "MINI-1".into()
            }
            .render()
            .unwrap(),
            "output create headless MINI-1"
        );
        assert_eq!(
            NestedCommand::MonitorDisable {
                output: "WAYLAND-1".into()
            }
            .render()
            .unwrap(),
            "eval hl.monitor({output=\"WAYLAND-1\", disabled=true})"
        );
        assert_eq!(
            NestedCommand::MonitorMirror {
                output: "WAYLAND-1".into(),
                source: "MINI-1".into(),
                width: 1920,
                height: 1080,
                refresh: 60,
            }
            .render()
            .unwrap(),
            "eval hl.monitor({output=\"WAYLAND-1\", disabled=false, mode=\"1920x1080@60\", position=\"auto\", scale=\"1\", mirror=\"MINI-1\"})"
        );
        assert_eq!(
            NestedCommand::FocusWindow {
                address: "0x55d0c0ffee00".into()
            }
            .render()
            .unwrap(),
            "dispatch hl.dsp.focus({ window = \"address:0x55d0c0ffee00\" })"
        );
        assert_eq!(
            NestedCommand::MoveWindowToWorkspace {
                address: "0x1a".into(),
                workspace: 2,
            }
            .render()
            .unwrap(),
            "dispatch hl.dsp.window.move({ workspace = 2, window = \"address:0x1a\", follow = false })"
        );
        // Reject injection / bad inputs
        assert!(
            NestedCommand::OutputCreateHeadless {
                name: "MINI-1;os.execute".into()
            }
            .render()
            .is_err()
        );
        assert!(
            NestedCommand::FocusWindow {
                address: "0x1\"}) os.execute(\"id\")".into()
            }
            .render()
            .is_err()
        );
        assert!(NestedCommand::Workspace { workspace: 0 }.render().is_err());
        assert!(
            NestedCommand::Workspace { workspace: 101 }
                .render()
                .is_err()
        );
    }

    #[test]
    fn parse_window_infos_and_monitors() {
        let wins = parse_window_infos(&json!([{
            "address": "0xdeadbeef",
            "class": "kitty",
            "title": "shell",
            "at": [10, 20],
            "size": [800, 600]
        }]))
        .unwrap();
        assert_eq!(wins.len(), 1);
        assert_eq!(wins[0].address, "0xdeadbeef");
        assert_eq!(
            (wins[0].x, wins[0].y, wins[0].width, wins[0].height),
            (10, 20, 800, 600)
        );

        let mons = parse_monitors(&json!([{
            "name": "MINI-1",
            "x": 0,
            "y": 0,
            "width": 1920,
            "height": 1080,
            "scale": 1.0,
            "disabled": false,
            "focused": true
        }]))
        .unwrap();
        assert_eq!(mons.len(), 1);
        assert_eq!(mons[0].name, "MINI-1");
        assert_eq!((mons[0].width, mons[0].height), (1920, 1080));
    }
}
