# Mini Hyprland Agent Realms: Threat Model (v1, frozen)

## 1. Security goal

Keep **accidental or destructive** agent behaviour away from the host user
session: files, processes, the display, input, credentials and network services.
v1 is **not** a boundary against a determined hostile tenant. The sandbox shares
the host kernel, and optional GPU access shares the host driver. A QEMU backend
is the future answer for hostile workloads.

## 2. Trust levels

| Component | Trust | Runs where |
|-----------|-------|------------|
| Host Hyprland 0.55.2 | trusted, unmodified | host |
| Supervisor daemon, CLI | trusted | host, as the user |
| Nested Hyprland 0.55.2 | trusted | host, **outside** Bubblewrap, private runtime dir |
| Security-context broker | trusted | host |
| Trusted capture and input clients | trusted | host, on the **raw** nested socket |
| MCP adapter | trusted code, **untrusted input** | host, stdio |
| `realm-init` | semi-trusted (it is inside the sandbox) | Bubblewrap sandbox |
| Agent applications | **untrusted** | Bubblewrap sandbox, Pasta netns, systemd scope |
| AI agent (MCP client) | **untrusted requests** | anywhere |

## 3. Assets

Host home and dotfiles; SSH agent and keyrings; host D-Bus session; host
Wayland and Hyprland IPC sockets (they allow input injection, screencopy and
config changes); host X sockets; host processes; host systemd activation
environment; host loopback services; host CPU, RAM and PID budget.

## 4. Boundaries and controls

| Threat | Control |
|--------|---------|
| Sandbox app reads host files or secrets | Bubblewrap with a curated filesystem; host home is not mounted; the persisted state dir holds no secrets |
| Sandbox app injects input into or captures the host or the nested session | Only a `wp_security_context_v1` filtered socket is exposed. Filtered clients do not get screencopy, virtual pointer or keyboard, or layer-shell. The raw nested socket stays with trusted host clients. |
| Sandbox app controls a compositor through IPC | Host and nested Hyprland IPC sockets are never mounted. `HYPRLAND_INSTANCE_SIGNATURE` is a reserved env name. |
| Nested compositor config runs programs | The nested compositor gets a Lua config that cannot run programs. The compositor itself runs outside the sandbox and is trusted. |
| Agent runs host commands | The protocol has no host-shell operation. `exec` and `launch` take argv only (never a string), and `realm-init` runs them inside the sandbox. Unknown ops and unknown fields are rejected when parsing. |
| Agent escapes the sandbox root through cwd | cwd must be relative, must not contain `..` or NUL, and is resolved by `realm-init` inside the sandbox |
| Agent redirects sandbox plumbing through env | Reserved env names (display, D-Bus, SSH agent, runtime dir, Hyprland signature, `LD_*` loader vars) are rejected |
| Sandbox app reaches host D-Bus or SSH agent | Not mounted. The sandbox gets a private D-Bus instance. |
| Sandbox app reaches host loopback services | Private Pasta NAT namespace. Host loopback is not reachable unless explicitly allowed. |
| Resource exhaustion | Per-realm systemd scope with CPU, memory and PID limits; at most 4 realms; bounded exec timeout, output size, frame size and request fields |
| X11 snooping of the host | Host-side XWayland stays disabled. The opt-in XWayland is rootful and local to the sandbox, with private X sockets. Host X sockets are never mounted. |
| Agent keeps acting while the user takes over | `pause` and `takeover` block new synthetic input immediately, and input requests return `input_blocked` |
| Orphaned processes, sockets or namespaces | `stop` and failure cleanup remove the whole scope. The `cleaning_up` state must finish before a realm reaches `failed`. |
| Host session pollution | The supervisor does not change the host systemd activation environment. Integration runs compare host clients, workspaces and environment before and after. |
| MCP stdout corruption or injection | MCP stdout carries protocol messages only. Diagnostics go to stderr or files. |
| Tool output or window titles used as instructions | Treated as data. The supervisor never interprets them. |

## 5. Accepted residual risks

- Kernel, Bubblewrap, Pasta or Wayland protocol bugs can break isolation.
- Opt-in GPU render-node access exposes the host GPU driver and allows side channels.
- The experimental XWayland capsule adds X server attack surface inside the sandbox.
- The nested compositor parses client protocol from untrusted apps while running outside the sandbox. A compositor bug is a host-user compromise. This is accepted because D2 is a frozen decision.
- Outbound network access through Pasta is allowed by default.

## 6. Out of scope

Hostile multi-tenant isolation, VM guarantees, protection from a compromised
host user account, and supply-chain integrity of Hyprland or system packages.
