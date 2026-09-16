# Mini Hyprland Agent Realms: v1 Specification (frozen)

Status: frozen for v1. Changes need an explicit spec revision, not an implementation decision.
Source: approved plan `Mini Hyprland Realms-e7486ae1`.

## 1. Purpose

A realm is a nested Hyprland session plus a sandbox in which an AI agent can run
graphical applications. It is shown as one window on the user's host Hyprland
desktop. Realms protect the host against accidental or destructive agent
behaviour. They are not a boundary against hostile tenants (see `THREAT_MODEL.md`).

## 2. Frozen decisions

| # | Decision |
|---|----------|
| D1 | Stock Hyprland **0.55.2**, for both host and nested. The compositor is not forked or patched. |
| D2 | Each nested compositor is a **trusted host process that runs outside Bubblewrap**. It gets a short private runtime directory (mode 0700) and a Lua config that cannot run programs. |
| D3 | Sandboxed apps get **only a `wp_security_context_v1` filtered socket** for the nested display. Nothing else is mounted into the sandbox: no host or nested Hyprland IPC sockets, no host Wayland socket, no host D-Bus, no SSH agent, no host home. |
| D4 | Networking is a **private Pasta NAT** namespace per realm. No other network mode exists in v1. |
| D5 | **Wayland-native is the default.** Rendering is software by default. GPU render-node access is opt-in (`gpu: true`) and documented as a shared-host risk. |
| D6 | X11 is **opt-in and experimental**: a rootful XWayland that runs inside the sandbox (`display: xwayland_experimental`). The nested Hyprland's built-in XWayland stays disabled. If the compatibility probe fails, the request fails with `feature_unavailable`. It never falls back silently. |
| D7 | At most **4** realms may exist at the same time (`MAX_REALMS`). |
| D8 | Control surfaces are a **CLI with a daemon** and an **MCP stdio adapter** (official `rmcp`). Both use the same protocol and the same supervisor. |
| D9 | **Host shell execution is not allowed.** `exec` and `launch` take an argv array and run inside the sandbox through `realm-init`. The protocol has no host-command operation. |
| D10 | CPU, RAM and PID limits are explicit and enforced by a per-realm systemd scope. |
| D11 | A QEMU backend is a future milestone and is not part of v1. |

## 3. Components

- `crates/protocol`: wire types and validation. Pure Rust: no Tokio, no OS-specific code, no unsafe code.
- `crates/supervisor`: the trusted daemon and the CLI. It holds the lifecycle, Hyprland IPC, sandbox policy, capture and input as modules. (Not in this milestone.)
- `crates/realm-init`: PID 1 inside the sandbox. It is the only process that may start sandbox workloads. (Not in this milestone.)
- `crates/mcp`: the MCP stdio adapter. (Not in this milestone.)

Stdout of the MCP adapter carries MCP messages only. Diagnostics go to stderr or log files.

## 4. Lifecycle

States: `preparing`, `starting`, `ready`, `paused`, `stopping`, `stopped`,
`cleaning_up`, `failed`. `stopped` and `failed` are terminal.

Permitted transitions (every other pair is rejected with `invalid_transition`):

| From | To |
|------|----|
| preparing | starting, stopping, cleaning_up |
| starting | ready, stopping, cleaning_up |
| ready | paused, stopping, cleaning_up |
| paused | ready, stopping, cleaning_up |
| stopping | stopped, cleaning_up |
| cleaning_up | failed |

- Any failure in a non-terminal state enters `cleaning_up` first and only then `failed`.
- Only `ready` accepts `exec`, `launch` and synthetic input. In any other state these return `realm_not_ready`. While the host has taken over, they return `input_blocked`.
- `pause` and `takeover` are owned by the host. Both move the realm to `paused` and block new synthetic input immediately. `resume` returns it to `ready`.
- `stop` terminates the sandbox, Pasta, the nested compositor and the whole per-realm scope.
- A realm in a terminal state does not count toward `MAX_REALMS`.

## 5. Operations

CLI subcommands: `daemon`, `create`, `list`, `status`, `exec`, `launch`,
`windows`, `capture`, `click`, `type`, `key`, `pause`, `resume`, `takeover`,
`stop`. Every subcommand except `daemon` maps to one protocol request, and every
subcommand can print stable JSON output. MCP tools map to the same requests one to one.

## 6. Limits and defaults

| Item | Rule |
|------|------|
| Realm id | 1..=32 bytes, `[a-z][a-z0-9-]*`, no trailing `-`, no `--` |
| exec argv | 1..=256 entries; each entry at most 4096 bytes and free of NUL; `argv[0]` not empty |
| exec cwd | optional; relative to the sandbox workspace root; not empty; at most 1024 bytes; no leading `/`; no `..` component; no NUL |
| exec env | at most 64 entries; name `[A-Za-z_][A-Za-z0-9_]*` of at most 128 bytes; value at most 4096 bytes and free of NUL; reserved names are rejected |
| exec timeout_ms | 1..=600000, default 30000 |
| exec max_output_bytes | 1..=16777216 per stream, default 1048576; extra output is dropped and marked truncated |
| type text | 1..=4096 bytes, no NUL |
| key | XKB keysym name, 1..=32 bytes of `[A-Za-z0-9_]`; no duplicate modifiers |
| click x, y | 0..=16383 |
| cpu_percent | 10..=400, default 200 |
| memory_mib | 256..=16384, default 2048 |
| pids_max | 32..=4096, default 512 |
| frame payload | at most 33554432 bytes |

Reserved env names: `DBUS_SESSION_BUS_ADDRESS`, `DBUS_SYSTEM_BUS_ADDRESS`,
`DISPLAY`, `HYPRLAND_INSTANCE_SIGNATURE`, `LD_AUDIT`, `LD_LIBRARY_PATH`,
`LD_PRELOAD`, `SSH_AGENT_PID`, `SSH_AUTH_SOCK`, `WAYLAND_DISPLAY`,
`WAYLAND_SOCKET`, `XAUTHORITY`, `XDG_RUNTIME_DIR`.

## 7. State and storage

- Only non-secret realm metadata and logs are persisted, under the user state directory.
- Runtime sockets and credentials live in temporary directories with mode 0700 and are removed on stop.

## 8. Non-goals (v1)

Installing packages on the host; passing through the host clipboard, audio or
portals; access to host secrets; automation through the accessibility tree; VM
security guarantees; a custom graphical manager.

## 9. Acceptance gates

- Static: `cargo fmt --check`, workspace build, Clippy with warnings denied, unit tests, protocol schema tests.
- Functional, isolation, network and resource, safety, MCP, compatibility and reliability gates as listed in the approved plan. Later milestones implement them.
