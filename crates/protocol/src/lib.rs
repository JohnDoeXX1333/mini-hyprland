//! Frozen v1 wire protocol for Mini Hyprland Agent Realms.
//!
//! Pure data types and validation shared by the supervisor daemon, the CLI,
//! the MCP adapter and `realm-init`. No I/O, no async runtime, no OS calls.
//! See `docs/PROTOCOL.md` for the normative description.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Wire protocol version. Every envelope must carry exactly this value.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum number of concurrently existing (non-terminal) realms.
pub const MAX_REALMS: usize = 4;

/// Maximum realm id length in bytes.
pub const REALM_ID_MAX_LEN: usize = 32;

pub const EXEC_MAX_ARGS: usize = 256;
pub const EXEC_MAX_ARG_BYTES: usize = 4096;
pub const EXEC_MAX_CWD_BYTES: usize = 1024;
pub const EXEC_MAX_ENV: usize = 64;
pub const EXEC_MAX_ENV_NAME_BYTES: usize = 128;
pub const EXEC_MAX_ENV_VALUE_BYTES: usize = 4096;

pub const EXEC_MIN_TIMEOUT_MS: u64 = 1;
pub const EXEC_MAX_TIMEOUT_MS: u64 = 600_000;
pub const EXEC_DEFAULT_TIMEOUT_MS: u64 = 30_000;

pub const EXEC_MIN_OUTPUT_BYTES: u64 = 1;
pub const EXEC_MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
pub const EXEC_DEFAULT_OUTPUT_BYTES: u64 = 1024 * 1024;

pub const TYPE_MAX_TEXT_BYTES: usize = 4096;
pub const KEY_MAX_NAME_BYTES: usize = 32;
pub const COORD_MAX: u64 = 16_383;

pub const CPU_PERCENT_MIN: u64 = 10;
pub const CPU_PERCENT_MAX: u64 = 400;
pub const CPU_PERCENT_DEFAULT: u32 = 200;
pub const MEMORY_MIB_MIN: u64 = 256;
pub const MEMORY_MIB_MAX: u64 = 16_384;
pub const MEMORY_MIB_DEFAULT: u32 = 2048;
pub const PIDS_MIN: u64 = 32;
pub const PIDS_MAX: u64 = 4096;
pub const PIDS_DEFAULT: u32 = 512;

/// Frame header size: a big-endian `u32` payload length.
pub const FRAME_HEADER_BYTES: usize = 4;
/// Largest accepted frame payload.
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Environment names the supervisor owns; callers may never set them.
/// Sorted for binary search.
pub const RESERVED_ENV_NAMES: &[&str] = &[
    "DBUS_SESSION_BUS_ADDRESS",
    "DBUS_SYSTEM_BUS_ADDRESS",
    "DISPLAY",
    "HYPRLAND_INSTANCE_SIGNATURE",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "SSH_AGENT_PID",
    "SSH_AUTH_SOCK",
    "WAYLAND_DISPLAY",
    "WAYLAND_SOCKET",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
];

// ---------------------------------------------------------------------------
// Realm id

/// Why a realm id was rejected. Checks run in declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmIdError {
    Empty,
    TooLong,
    InvalidStart,
    InvalidChar,
    TrailingHyphen,
    ConsecutiveHyphens,
}

impl fmt::Display for RealmIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Empty => "realm id is empty",
            Self::TooLong => "realm id is longer than 32 bytes",
            Self::InvalidStart => "realm id must start with a lowercase ASCII letter",
            Self::InvalidChar => "realm id may contain only a-z, 0-9 and '-'",
            Self::TrailingHyphen => "realm id must not end with '-'",
            Self::ConsecutiveHyphens => "realm id must not contain \"--\"",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for RealmIdError {}

/// Validated realm identifier: `^[a-z]([a-z0-9]|-(?!-))*$`, 1..=32 bytes,
/// not ending in `-`. Safe to embed in socket paths and systemd unit names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RealmId(String);

impl RealmId {
    pub fn new(value: impl Into<String>) -> Result<Self, RealmIdError> {
        let value = value.into();
        validate_realm_id(&value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_realm_id(value: &str) -> Result<(), RealmIdError> {
    let bytes = value.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(RealmIdError::Empty);
    };
    if bytes.len() > REALM_ID_MAX_LEN {
        return Err(RealmIdError::TooLong);
    }
    if !first.is_ascii_lowercase() {
        return Err(RealmIdError::InvalidStart);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(RealmIdError::InvalidChar);
    }
    if value.ends_with('-') {
        return Err(RealmIdError::TrailingHyphen);
    }
    if value.contains("--") {
        return Err(RealmIdError::ConsecutiveHyphens);
    }
    Ok(())
}

impl TryFrom<String> for RealmId {
    type Error = RealmIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl std::str::FromStr for RealmId {
    type Err = RealmIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl From<RealmId> for String {
    fn from(id: RealmId) -> Self {
        id.0
    }
}

impl fmt::Display for RealmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

// ---------------------------------------------------------------------------
// Lifecycle

/// Realm lifecycle state.
///
/// Normal path: `Preparing -> Starting -> Ready <-> Paused -> Stopping -> Stopped`.
/// Any failure in a non-terminal state enters `CleaningUp`, which ends in `Failed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmState {
    Preparing,
    Starting,
    Ready,
    Paused,
    Stopping,
    Stopped,
    CleaningUp,
    Failed,
}

impl RealmState {
    pub const ALL: [RealmState; 8] = [
        Self::Preparing,
        Self::Starting,
        Self::Ready,
        Self::Paused,
        Self::Stopping,
        Self::Stopped,
        Self::CleaningUp,
        Self::Failed,
    ];

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }

    /// Whether synthetic input and `exec`/`launch` are accepted.
    pub fn accepts_work(self) -> bool {
        self == Self::Ready
    }

    pub fn can_transition_to(self, to: RealmState) -> bool {
        use RealmState::*;
        matches!(
            (self, to),
            (Preparing, Starting)
                | (Starting, Ready)
                | (Ready, Paused)
                | (Paused, Ready)
                | (Preparing | Starting | Ready | Paused, Stopping)
                | (Stopping, Stopped)
                | (Preparing | Starting | Ready | Paused | Stopping, CleaningUp)
                | (CleaningUp, Failed)
        )
    }

    pub fn transition_to(self, to: RealmState) -> Result<RealmState, ProtocolError> {
        if self.can_transition_to(to) {
            Ok(to)
        } else {
            Err(ProtocolError::InvalidTransition { from: self, to })
        }
    }
}

impl fmt::Display for RealmState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Preparing => "preparing",
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Paused => "paused",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::CleaningUp => "cleaning_up",
            Self::Failed => "failed",
        };
        f.write_str(s)
    }
}

// ---------------------------------------------------------------------------
// Realm options

/// Display stack inside the sandbox. Host-side Hyprland XWayland stays disabled
/// in every mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisplayMode {
    /// Wayland-native clients through the filtered security-context socket.
    #[default]
    #[serde(rename = "wayland")]
    Wayland,
    /// Opt-in, experimental sandbox-local rootful XWayland capsule.
    #[serde(rename = "xwayland_experimental")]
    XwaylandExperimental,
}

/// Network mode. v1 supports only a private Pasta NAT namespace.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    #[default]
    PastaNat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResourceLimits {
    /// CPU quota as percent of one core.
    pub cpu_percent: u32,
    pub memory_mib: u32,
    pub pids_max: u32,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            cpu_percent: CPU_PERCENT_DEFAULT,
            memory_mib: MEMORY_MIB_DEFAULT,
            pids_max: PIDS_DEFAULT,
        }
    }
}

impl ResourceLimits {
    pub fn validate(&self) -> Result<(), ValidationError> {
        check_range(
            RangeField::CpuPercent,
            self.cpu_percent.into(),
            CPU_PERCENT_MIN,
            CPU_PERCENT_MAX,
        )?;
        check_range(
            RangeField::MemoryMib,
            self.memory_mib.into(),
            MEMORY_MIB_MIN,
            MEMORY_MIB_MAX,
        )?;
        check_range(
            RangeField::PidsMax,
            self.pids_max.into(),
            PIDS_MIN,
            PIDS_MAX,
        )
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RealmOptions {
    pub display: DisplayMode,
    pub network: NetworkMode,
    /// Opt-in GPU render node access (shared-host risk). Default: software rendering.
    pub gpu: bool,
    pub limits: ResourceLimits,
}

impl RealmOptions {
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.limits.validate()
    }
}

// ---------------------------------------------------------------------------
// Commands

fn default_timeout_ms() -> u64 {
    EXEC_DEFAULT_TIMEOUT_MS
}

fn default_max_output_bytes() -> u64 {
    EXEC_DEFAULT_OUTPUT_BYTES
}

/// Run a program inside the sandbox via `realm-init` and wait for it.
/// `argv[0]` is resolved inside the sandbox; no shell is ever involved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    pub argv: Vec<String>,
    /// Relative to the sandbox workspace root. `None` means the root itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Cap applied separately to stdout and stderr.
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
}

impl ExecRequest {
    pub fn new(argv: Vec<String>) -> Self {
        Self {
            argv,
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: EXEC_DEFAULT_TIMEOUT_MS,
            max_output_bytes: EXEC_DEFAULT_OUTPUT_BYTES,
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_command(&self.argv, self.cwd.as_deref(), &self.env)?;
        check_range(
            RangeField::TimeoutMs,
            self.timeout_ms,
            EXEC_MIN_TIMEOUT_MS,
            EXEC_MAX_TIMEOUT_MS,
        )?;
        check_range(
            RangeField::MaxOutputBytes,
            self.max_output_bytes,
            EXEC_MIN_OUTPUT_BYTES,
            EXEC_MAX_OUTPUT_BYTES,
        )
    }
}

/// Start a long-running program inside the sandbox without waiting for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchRequest {
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl LaunchRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_command(&self.argv, self.cwd.as_deref(), &self.env)
    }
}

fn validate_command(
    argv: &[String],
    cwd: Option<&str>,
    env: &BTreeMap<String, String>,
) -> Result<(), ValidationError> {
    if argv.is_empty() {
        return Err(ValidationError::EmptyArgv);
    }
    if argv.len() > EXEC_MAX_ARGS {
        return Err(ValidationError::TooManyArgs { max: EXEC_MAX_ARGS });
    }
    if argv[0].is_empty() {
        return Err(ValidationError::EmptyProgram);
    }
    for (index, arg) in argv.iter().enumerate() {
        if arg.len() > EXEC_MAX_ARG_BYTES {
            return Err(ValidationError::ArgTooLong {
                index,
                max: EXEC_MAX_ARG_BYTES,
            });
        }
        if arg.contains('\0') {
            return Err(ValidationError::ArgContainsNul { index });
        }
    }
    if let Some(cwd) = cwd {
        validate_cwd(cwd)?;
    }
    if env.len() > EXEC_MAX_ENV {
        return Err(ValidationError::TooManyEnv { max: EXEC_MAX_ENV });
    }
    for (name, value) in env {
        if !is_valid_env_name(name) {
            return Err(ValidationError::InvalidEnvName { name: name.clone() });
        }
        if RESERVED_ENV_NAMES.binary_search(&name.as_str()).is_ok() {
            return Err(ValidationError::ReservedEnvName { name: name.clone() });
        }
        if value.len() > EXEC_MAX_ENV_VALUE_BYTES {
            return Err(ValidationError::EnvValueTooLong {
                name: name.clone(),
                max: EXEC_MAX_ENV_VALUE_BYTES,
            });
        }
        if value.contains('\0') {
            return Err(ValidationError::EnvValueContainsNul { name: name.clone() });
        }
    }
    Ok(())
}

fn validate_cwd(cwd: &str) -> Result<(), ValidationError> {
    if cwd.is_empty() {
        return Err(ValidationError::CwdEmpty);
    }
    if cwd.len() > EXEC_MAX_CWD_BYTES {
        return Err(ValidationError::CwdTooLong {
            max: EXEC_MAX_CWD_BYTES,
        });
    }
    if cwd.contains('\0') {
        return Err(ValidationError::CwdContainsNul);
    }
    if cwd.starts_with('/') {
        return Err(ValidationError::CwdAbsolute);
    }
    if cwd.split('/').any(|part| part == "..") {
        return Err(ValidationError::CwdParentTraversal);
    }
    Ok(())
}

fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    match bytes.first() {
        Some(b) if b.is_ascii_alphabetic() || *b == b'_' => {}
        _ => return false,
    }
    bytes.len() <= EXEC_MAX_ENV_NAME_BYTES
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn check_range(field: RangeField, actual: u64, min: u64, max: u64) -> Result<(), ValidationError> {
    if (min..=max).contains(&actual) {
        Ok(())
    } else {
        Err(ValidationError::OutOfRange {
            field,
            min,
            max,
            actual,
        })
    }
}

// ---------------------------------------------------------------------------
// Input

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Modifier {
    Shift,
    Ctrl,
    Alt,
    Super,
}

/// A single key press with held modifiers. `key` is an XKB keysym name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyChord {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modifiers: Vec<Modifier>,
    pub key: String,
}

impl KeyChord {
    pub fn validate(&self) -> Result<(), ValidationError> {
        let key_ok = !self.key.is_empty()
            && self.key.len() <= KEY_MAX_NAME_BYTES
            && self
                .key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !key_ok {
            return Err(ValidationError::InvalidKey {
                key: self.key.clone(),
            });
        }
        for (i, m) in self.modifiers.iter().enumerate() {
            if self.modifiers[..i].contains(m) {
                return Err(ValidationError::DuplicateModifier { modifier: *m });
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Requests

/// Client request. The CLI `daemon` subcommand starts the server and has no
/// request form. MCP tools map 1:1 onto these operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Create {
        realm: RealmId,
        #[serde(default)]
        options: RealmOptions,
    },
    List,
    Status {
        realm: RealmId,
    },
    Exec {
        realm: RealmId,
        exec: ExecRequest,
    },
    Launch {
        realm: RealmId,
        launch: LaunchRequest,
    },
    Windows {
        realm: RealmId,
    },
    Capture {
        realm: RealmId,
    },
    Click {
        realm: RealmId,
        x: u32,
        y: u32,
        button: MouseButton,
    },
    Type {
        realm: RealmId,
        text: String,
    },
    Key {
        realm: RealmId,
        chord: KeyChord,
    },
    Pause {
        realm: RealmId,
    },
    Resume {
        realm: RealmId,
    },
    Takeover {
        realm: RealmId,
    },
    Stop {
        realm: RealmId,
    },
}

impl Request {
    pub fn realm(&self) -> Option<&RealmId> {
        match self {
            Self::List => None,
            Self::Create { realm, .. }
            | Self::Status { realm }
            | Self::Exec { realm, .. }
            | Self::Launch { realm, .. }
            | Self::Windows { realm }
            | Self::Capture { realm }
            | Self::Click { realm, .. }
            | Self::Type { realm, .. }
            | Self::Key { realm, .. }
            | Self::Pause { realm }
            | Self::Resume { realm }
            | Self::Takeover { realm }
            | Self::Stop { realm } => Some(realm),
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        let result = match self {
            Self::Create { options, .. } => options.validate(),
            Self::Exec { exec, .. } => exec.validate(),
            Self::Launch { launch, .. } => launch.validate(),
            Self::Click { x, y, .. } => check_range(RangeField::X, (*x).into(), 0, COORD_MAX)
                .and_then(|()| check_range(RangeField::Y, (*y).into(), 0, COORD_MAX)),
            Self::Type { text, .. } => validate_text(text),
            Self::Key { chord, .. } => chord.validate(),
            _ => Ok(()),
        };
        result.map_err(|detail| ProtocolError::InvalidRequest { detail })
    }
}

fn validate_text(text: &str) -> Result<(), ValidationError> {
    if text.is_empty() {
        return Err(ValidationError::TextEmpty);
    }
    if text.len() > TYPE_MAX_TEXT_BYTES {
        return Err(ValidationError::TextTooLong {
            max: TYPE_MAX_TEXT_BYTES,
        });
    }
    if text.contains('\0') {
        return Err(ValidationError::TextContainsNul);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestEnvelope {
    pub version: u32,
    /// Caller-chosen correlation id, echoed in the response.
    pub id: u64,
    pub request: Request,
}

impl RequestEnvelope {
    pub fn new(id: u64, request: Request) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            request,
        }
    }

    /// Version check first, then request validation.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        check_version(self.version)?;
        self.request.validate()
    }
}

pub fn check_version(actual: u32) -> Result<(), ProtocolError> {
    if actual == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(ProtocolError::UnsupportedVersion {
            expected: PROTOCOL_VERSION,
            actual,
        })
    }
}

// ---------------------------------------------------------------------------
// Responses

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSummary {
    pub id: RealmId,
    pub state: RealmState,
    pub options: RealmOptions,
    /// True while paused or under host takeover.
    pub input_blocked: bool,
}

/// Outcome of a completed `exec`. Output is UTF-8 decoded lossily.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecResult {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowInfo {
    /// Nested Hyprland window address, e.g. `0x55d0c0ffee00`.
    pub address: String,
    pub class: String,
    pub title: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Realm {
        realm: RealmSummary,
    },
    Realms {
        realms: Vec<RealmSummary>,
    },
    Exec {
        result: ExecResult,
    },
    Launched {
        pid: u32,
    },
    Windows {
        windows: Vec<WindowInfo>,
    },
    /// PNG written by the trusted supervisor under the user state directory.
    Captured {
        width: u32,
        height: u32,
        png_path: String,
    },
    Ack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok(Response),
    Error(ProtocolError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseEnvelope {
    pub version: u32,
    pub id: u64,
    pub outcome: Outcome,
}

impl ResponseEnvelope {
    pub fn ok(id: u64, response: Response) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            outcome: Outcome::Ok(response),
        }
    }

    pub fn error(id: u64, error: ProtocolError) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            outcome: Outcome::Error(error),
        }
    }
}

// ---------------------------------------------------------------------------
// Errors

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RangeField {
    TimeoutMs,
    MaxOutputBytes,
    CpuPercent,
    MemoryMib,
    PidsMax,
    X,
    Y,
}

impl fmt::Display for RangeField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::TimeoutMs => "timeout_ms",
            Self::MaxOutputBytes => "max_output_bytes",
            Self::CpuPercent => "cpu_percent",
            Self::MemoryMib => "memory_mib",
            Self::PidsMax => "pids_max",
            Self::X => "x",
            Self::Y => "y",
        };
        f.write_str(s)
    }
}

/// Field-level request validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum ValidationError {
    EmptyArgv,
    TooManyArgs {
        max: usize,
    },
    EmptyProgram,
    ArgTooLong {
        index: usize,
        max: usize,
    },
    ArgContainsNul {
        index: usize,
    },
    CwdEmpty,
    CwdTooLong {
        max: usize,
    },
    CwdContainsNul,
    CwdAbsolute,
    CwdParentTraversal,
    TooManyEnv {
        max: usize,
    },
    InvalidEnvName {
        name: String,
    },
    ReservedEnvName {
        name: String,
    },
    EnvValueTooLong {
        name: String,
        max: usize,
    },
    EnvValueContainsNul {
        name: String,
    },
    OutOfRange {
        field: RangeField,
        min: u64,
        max: u64,
        actual: u64,
    },
    TextEmpty,
    TextTooLong {
        max: usize,
    },
    TextContainsNul,
    InvalidKey {
        key: String,
    },
    DuplicateModifier {
        modifier: Modifier,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyArgv => write!(f, "argv must not be empty"),
            Self::TooManyArgs { max } => write!(f, "argv has more than {max} entries"),
            Self::EmptyProgram => write!(f, "argv[0] must not be empty"),
            Self::ArgTooLong { index, max } => {
                write!(f, "argv[{index}] is longer than {max} bytes")
            }
            Self::ArgContainsNul { index } => write!(f, "argv[{index}] contains NUL"),
            Self::CwdEmpty => write!(f, "cwd must not be empty"),
            Self::CwdTooLong { max } => write!(f, "cwd is longer than {max} bytes"),
            Self::CwdContainsNul => write!(f, "cwd contains NUL"),
            Self::CwdAbsolute => write!(f, "cwd must be relative to the sandbox root"),
            Self::CwdParentTraversal => write!(f, "cwd must not contain '..'"),
            Self::TooManyEnv { max } => write!(f, "env has more than {max} entries"),
            Self::InvalidEnvName { name } => write!(f, "invalid env name {name:?}"),
            Self::ReservedEnvName { name } => write!(f, "env name {name} is reserved"),
            Self::EnvValueTooLong { name, max } => {
                write!(f, "env value for {name} is longer than {max} bytes")
            }
            Self::EnvValueContainsNul { name } => write!(f, "env value for {name} contains NUL"),
            Self::OutOfRange {
                field,
                min,
                max,
                actual,
            } => write!(f, "{field} is {actual}, allowed {min}..={max}"),
            Self::TextEmpty => write!(f, "text must not be empty"),
            Self::TextTooLong { max } => write!(f, "text is longer than {max} bytes"),
            Self::TextContainsNul => write!(f, "text contains NUL"),
            Self::InvalidKey { key } => write!(f, "invalid key name {key:?}"),
            Self::DuplicateModifier { modifier } => {
                write!(f, "modifier {modifier:?} listed twice")
            }
        }
    }
}

impl std::error::Error for ValidationError {}

/// Typed error carried in `Outcome::Error`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ProtocolError {
    UnsupportedVersion { expected: u32, actual: u32 },
    Malformed { message: String },
    FrameTooLarge { max: usize, actual: usize },
    InvalidRealmId { reason: RealmIdError },
    InvalidRequest { detail: ValidationError },
    RealmNotFound { realm: RealmId },
    RealmAlreadyExists { realm: RealmId },
    RealmLimitReached { max: usize },
    InvalidTransition { from: RealmState, to: RealmState },
    RealmNotReady { realm: RealmId, state: RealmState },
    InputBlocked { realm: RealmId },
    FeatureUnavailable { feature: String, message: String },
    Internal { message: String },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion { expected, actual } => {
                write!(
                    f,
                    "unsupported protocol version {actual}, expected {expected}"
                )
            }
            Self::Malformed { message } => write!(f, "malformed message: {message}"),
            Self::FrameTooLarge { max, actual } => {
                write!(f, "frame of {actual} bytes exceeds {max}")
            }
            Self::InvalidRealmId { reason } => write!(f, "{reason}"),
            Self::InvalidRequest { detail } => write!(f, "invalid request: {detail}"),
            Self::RealmNotFound { realm } => write!(f, "realm {realm} not found"),
            Self::RealmAlreadyExists { realm } => write!(f, "realm {realm} already exists"),
            Self::RealmLimitReached { max } => write!(f, "at most {max} realms may exist"),
            Self::InvalidTransition { from, to } => {
                write!(f, "invalid transition {from} -> {to}")
            }
            Self::RealmNotReady { realm, state } => {
                write!(f, "realm {realm} is {state}, not ready")
            }
            Self::InputBlocked { realm } => write!(f, "input to realm {realm} is blocked"),
            Self::FeatureUnavailable { feature, message } => {
                write!(f, "{feature} unavailable: {message}")
            }
            Self::Internal { message } => write!(f, "internal error: {message}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<RealmIdError> for ProtocolError {
    fn from(reason: RealmIdError) -> Self {
        Self::InvalidRealmId { reason }
    }
}

// ---------------------------------------------------------------------------
// Framing (supervisor <-> realm-init): u32 big-endian length, then JSON payload.

pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            max: MAX_FRAME_BYTES,
            actual: payload.len(),
        });
    }
    let len = u32::try_from(payload.len()).expect("MAX_FRAME_BYTES fits in u32");
    let mut out = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode a header and return the payload length the reader must consume next.
pub fn decode_frame_len(header: [u8; FRAME_HEADER_BYTES]) -> Result<usize, ProtocolError> {
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            max: MAX_FRAME_BYTES,
            actual: len,
        });
    }
    Ok(len)
}
