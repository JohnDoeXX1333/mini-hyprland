# Core runtime contract tests

Blind Rust integration tests for the pure core of the supervisor. They were
written from `docs/SPEC.md`, `docs/THREAT_MODEL.md`, `docs/PROTOCOL.md`,
`tests/acceptance/README.md`, `tests/probes/README.md` and the public docs of
`mini-hypr-protocol`, before any of these modules existed. Implementations must
not edit them.

| File | Module |
|------|--------|
| `crates/supervisor/tests/agent_sandbox_contract.rs` | `mini_hypr_supervisor::agent_sandbox` |
| `crates/supervisor/tests/resource_scope_contract.rs` | `mini_hypr_supervisor::resource_scope` |
| `crates/supervisor/tests/realm_registry_contract.rs` | `mini_hypr_supervisor::realm_registry` |

```sh
cargo test -p mini-hypr-supervisor --test agent_sandbox_contract \
  --test resource_scope_contract --test realm_registry_contract
```

All three modules are pure: no filesystem access, no process spawn, no
systemd or D-Bus call.

## Shared requirement: protocol re-export

The supervisor crate must expose the protocol crate as
`pub use mini_hypr_protocol as protocol;`. The tests import every wire type
through `mini_hypr_supervisor::protocol`, so the supervisor manifest needs a
`mini-hypr-protocol` path dependency. Returned types are the protocol types
themselves, not copies.

## `agent_sandbox`

```rust
pub struct AgentSandboxPaths {           // all host paths, plain pub fields
    pub host_home, pub host_runtime_dir,
    pub bwrap, pub pasta, pub workspace, pub realm_init,
    pub home, pub runtime, pub control, pub wayland_socket: PathBuf,
}
pub enum PathField { HostHome, HostRuntimeDir, Bwrap, Pasta, Workspace,
                     RealmInit, Home, Runtime, Control, WaylandSocket }   // Copy, Debug, Eq
pub enum PathRejection { ContainsNul, NotAbsolute, NotNormalized, OutsideUsr,
                         InsideWorkspace, CoversHostHome, CoversHostRuntime,
                         HostRuntimeSocket, HyprlandIpc }                 // Copy, Debug, Eq
pub enum AgentSandboxError {                                              // Debug, Eq
    InvalidPath { field: PathField, reason: PathRejection },
    FeatureUnavailable { feature: &'static str },
}
impl AgentSandboxPlan {                                                   // Debug, Eq
    pub fn new(realm: &RealmId, paths: AgentSandboxPaths, options: &RealmOptions)
        -> Result<Self, AgentSandboxError>;
    pub fn pasta_argv(&self) -> Vec<OsString>;  // pasta ... "--"
    pub fn bwrap_argv(&self) -> Vec<OsString>;  // bwrap ... "--" realm-init ...
    pub fn argv(&self) -> Vec<OsString>;        // pasta_argv ++ bwrap_argv
}
```

Validation is lexical. Fields are checked in `PathField` order and the first
failure is returned. Every field is checked for, in order: NUL byte, not
absolute (empty counts), not normalized (`.` or `..` component, `//`, trailing
`/`). Then the role rules, in the order listed:

| Field | Role rules |
|-------|------------|
| `bwrap`, `pasta` | `OutsideUsr` unless strictly under `/usr/` |
| `workspace` | `CoversHostHome`, `CoversHostRuntime` (path equals or is a component-wise ancestor) |
| `realm_init` | `InsideWorkspace` (equals or is under the workspace) |
| `home`, `runtime`, `control` | `CoversHostHome`, `CoversHostRuntime`, `InsideWorkspace` |
| `wayland_socket` | `HostRuntimeSocket` (parent is the host runtime dir), `HyprlandIpc` (a `hypr` component or a `.socket.sock` / `.socket2.sock` name), `InsideWorkspace` |

After the paths: `gpu: true` gives `FeatureUnavailable { feature: "gpu" }` and
`display: xwayland_experimental` gives
`FeatureUnavailable { feature: "xwayland_experimental" }`. There is no silent
fallback.

The exact argv is frozen in the test file. In short: pasta runs in the
foreground with `--config-net`, no host loopback mapping and no port
forwarding in either direction. bwrap clears the environment, creates new
user (then disabled), PID, IPC, UTS and cgroup namespaces, keeps the pasta
network namespace, drops all capabilities, runs `realm-init` as PID 1, mounts
`/usr` and a curated `/etc` read-only, private `/proc`, `/dev`, `/tmp`, binds
only the owned home, runtime and control dirs and the workspace read-write,
the realm-init binary and the single filtered Wayland socket read-only, and
sets exactly `HOME`, `LANG`, `PATH`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR` and
`XDG_SESSION_TYPE`. No shell, no device bind, no `/sys`.

## `resource_scope`

```rust
pub enum ScopeError {                       // Debug, Eq
    InvalidRealmId(RealmIdError),
    InvalidLimits(ValidationError),
    NotRealmUnit,
}
pub fn unit_name(realm: &str) -> Result<String, ScopeError>;       // "mini-hypr-<realm>.scope"
pub fn parse_unit_name(unit: &str) -> Result<RealmId, ScopeError>;
impl ScopePlan {                            // Debug, Eq
    pub fn new(realm: &RealmId, limits: &ResourceLimits) -> Result<Self, ScopeError>;
    pub fn realm(&self) -> &RealmId;
    pub fn unit_name(&self) -> &str;
    pub fn properties(&self) -> Vec<String>;
}
```

`properties()` is exactly `CPUQuota=<cpu_percent>%`, `MemoryMax=<memory_mib *
1048576>`, `TasksMax=<pids_max>`, in that order. Limits are checked with
`ResourceLimits::validate`. `parse_unit_name` returns `NotRealmUnit` unless the
name starts with `mini-hypr-` and ends with `.scope`, then validates the middle
as a realm id.

## `realm_registry`

```rust
impl RealmRegistry {                        // also Default
    pub fn new() -> Self;
    pub fn create(&mut self, id: RealmId, options: RealmOptions) -> Result<RealmSummary, ProtocolError>;
    pub fn status(&self, id: &RealmId) -> Result<RealmSummary, ProtocolError>;
    pub fn list(&self) -> Vec<RealmSummary>;                    // sorted by id
    pub fn transition(&mut self, id: &RealmId, to: RealmState) -> Result<RealmSummary, ProtocolError>;
    pub fn pause(&mut self, id: &RealmId) -> Result<RealmSummary, ProtocolError>;
    pub fn takeover(&mut self, id: &RealmId) -> Result<RealmSummary, ProtocolError>;
    pub fn resume(&mut self, id: &RealmId) -> Result<RealmSummary, ProtocolError>;
    pub fn ensure_ready(&self, id: &RealmId) -> Result<(), ProtocolError>;
}
```

- `create`: options are validated first (`invalid_request`), then a
  non-terminal realm with the same id gives `realm_already_exists`, then four
  non-terminal realms give `realm_limit_reached {max: 4}`. A terminal realm
  with the same id is replaced. New realms start in `preparing`.
- `transition` follows the SPEC section 4 table exactly and leaves the state
  unchanged on `invalid_transition`. `pause` and `takeover` move to `paused`,
  `resume` moves to `ready`. `resume` is valid only from `paused`: from
  `starting` it is `invalid_transition starting -> ready`, even though the
  supervisor's own `transition` allows that pair.
- `input_blocked` is true exactly in `paused`.
- `ensure_ready` (gate for `exec`, `launch` and synthetic input): `ready`
  passes, `paused` gives `input_blocked`, every other state gives
  `realm_not_ready {realm, state}`.
- Unknown ids give `realm_not_found`. Terminal realms stay in `status` and
  `list` and do not count toward the limit.

## Decisions taken where the docs were silent

- Exec and launch in `paused` return `input_blocked` (SPEC section 4 names it
  for host takeover; the acceptance tests accept either code).
- Re-creating a stopped or failed realm replaces it.
- GPU access is not offered to the agent sandbox in this milestone.
- `MemoryMax` is rendered in bytes.
