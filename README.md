# mini-hyprland (`mini-hypr`)

Bubblewrap-isolated nested Hyprland 0.57.2 realms for running GUI apps, headed browsers, terminals, screenshots, and window automation completely off-screen without disturbing your host desktop.

Each realm runs its own nested Hyprland compositor (`MINI-1`, `1920x1080@60`) backed by an in-process null Wayland server (`ParentSink`), so **zero windows are created on your host Hyprland desktop** until you explicitly open an on-demand viewer with `mini-hypr peek`.

## Features

- **Zero host windows by default:** Nested Hyprland connects to a private in-process `ParentSink` (never your host Wayland socket). Call `mini-hypr peek` to stream live frames in an on-demand host viewer (`mini-hypr peek: <realm>`), and `mini-hypr peek --off` to close it.
- **Layered isolation:**
  - Nested Hyprland runs in its own Bubblewrap user/PID/IPC/UTS/cgroup/net sandbox with a statically validated Lua config (`configs/realm.lua`) and read-only `/usr`.
  - Sandboxed workloads receive only a `wp_security_context_v1` filtered Wayland socket (hiding screencopy, virtual input, layer-shell, and security-context globals), a private session D-Bus, and a dedicated workspace bind mount.
  - Networking uses a private `pasta` NAT namespace per realm with `--dns-forward 169.254.1.1` so outbound DNS and HTTPS work while host `127.0.0.1` loopback stays unreachable.
  - CPU, RAM, and PID limits are enforced by a per-realm `systemd --user` scope (`mini-hypr-<realm>.scope`).
- **Scoped Wayland capture and input:**
  - `shot` / `capture` grabs `MINI-1` directly via `zwlr_screencopy_manager_v1` and writes lossless PNGs.
  - `click`, `type`, and `key` use persistent per-realm `zwlr_virtual_pointer_v1` and `zwp_virtual_keyboard_v1` devices with authentic Linux evdev US-QWERTY keycodes (plus a safe printable-letter fallback for non-ASCII Unicode). Never touches `/dev/uinput` or `ydotool`.
- **No host shell execution:** `exec` and `launch` accept structured argv arrays only and execute inside the realm through `realm-init` (PID 1).
- **Safe Rust throughout:** Every workspace crate enforces `unsafe_code = "forbid"`.

## Requirements

- Linux with Hyprland `0.57.2` (Aquamarine `0.16.0`) at `/usr/bin/Hyprland`
- Bubblewrap (`/usr/bin/bwrap`) with unprivileged user namespaces enabled
- `pasta` (`/usr/bin/pasta`) and `/dev/net/tun`
- `systemd --user` (cgroup v2, or hybrid cgroup v1+v2 with a single v2 hierarchy)
- Rust `1.85+` (Edition 2024)
- On NVIDIA hosts (for example RTX 4070), start the daemon with `--nvidia-render-bundle` so Aquamarine can initialize its buffer allocator using `/dev/dri/renderD128` and the verified NVIDIA device nodes (never `/dev/dri/card*`).

## Build & Install

```bash
cargo build --bins
ln -sf "$(pwd)/target/debug/mini-hypr" ~/.local/bin/mini-hypr
mini-hypr --help
```

`mini-hypr` expects `realm-init` in the same directory as the `mini-hypr` executable (`target/debug/realm-init` or `target/release/realm-init`).

## Quick Start

1. **Check host readiness** (read-only, starts nothing):
   ```bash
   mini-hypr --json probe
   ```

2. **Start the daemon** (background):
   ```bash
   mini-hypr daemon --nvidia-render-bundle >/tmp/mini-hypr-daemon.log 2>&1 &
   mini-hypr --json list
   ```

3. **Bring up a realm** around a dedicated workspace directory:
   ```bash
   mkdir -p /tmp/my-realm-ws
   mini-hypr --json up demo --workspace /tmp/my-realm-ws
   ```

4. **Launch apps, inspect windows, drive input, and take screenshots**:
   ```bash
   mini-hypr --json run demo -- /usr/bin/kitty --class agent-term /usr/bin/sh
   mini-hypr --json ctl demo windows
   mini-hypr --json ctl demo monitors
   mini-hypr --json click demo 960 540 left
   mini-hypr --json type demo "echo hello > /workspace/out.txt"
   mini-hypr --json key demo Return
   mini-hypr --json shot demo --out /tmp/demo.png
   ```

5. **Optionally peek at the realm on your host desktop**:
   ```bash
   mini-hypr --json peek demo        # opens host viewer window and pauses agent input
   mini-hypr --json peek demo --off  # closes host viewer window and resumes agent input
   ```

6. **Tear down the realm**:
   ```bash
   mini-hypr --json down demo
   ```

## Headed Chromium & Playwright Inside a Realm

Only `/usr/*` binaries are mounted inside the agent sandbox (user wrappers under `~/.local/bin` are not mounted). `mini-hypr run` injects Mesa software EGL/GL variables automatically.

### Headed Chromium

```bash
mini-hypr --json run demo -- \
  /usr/lib/chromium/chromium \
  --ozone-platform=wayland \
  --no-sandbox \
  --disable-gpu \
  --enable-unsafe-swiftshader \
  --password-store=basic \
  --no-first-run \
  --disable-session-crashed-bubble \
  --user-data-dir=/home/realm/chromium \
  https://example.com
```

### Headed Playwright (`headless: false`)

Launch Playwright against `/usr/lib/chromium/chromium` with `headless: false`, `chromiumSandbox: false`, and Wayland flags, passing Mesa software GL environment variables through `exec`:

```bash
mini-hypr --json exec demo \
  --env __EGL_VENDOR_LIBRARY_FILENAMES=/usr/share/glvnd/egl_vendor.d/50_mesa.json \
  --env LIBGL_ALWAYS_SOFTWARE=1 \
  --argv-json '["/usr/bin/node","/workspace/pw.mjs"]'
```

## CLI Summary

Global flags must appear before the subcommand:

```text
mini-hypr [--json] [--socket PATH] <subcommand> [args]
```

### Ergonomic Workflow Commands

| Command | Purpose |
|---|---|
| `up [REALM] [--workspace PATH] [--visible]` | Create a realm (default `default`, workspace `$PWD`) with `MINI-1` (`1920x1080@60`) and zero host windows unless `--visible` is passed |
| `run [REALM] [--no-software-gl] (-- CMD... \| --argv-json JSON)` | Launch a background GUI app in the realm with Mesa software GL defaults |
| `ctl [REALM] <op> [args...]` | Allowlisted nested Hyprland IPC (`windows`, `monitors`, `workspaces`, `activewindow`, `focus`, `close`, `move`, `workspace`, `fullscreen`) |
| `shot [REALM] [--out PATH]` | Capture `MINI-1` as PNG and optionally copy to `--out` |
| `peek [REALM] [--off] [--no-resume]` | Open or close the on-demand host viewer window and toggle takeover |
| `down [REALM]` | Stop the realm and tear down sandbox, scope, `pasta`, nested compositor, and `ParentSink` |

### Protocol v1 Commands

All frozen v1 commands are also available directly with strict `--json` output (see [docs/PROTOCOL.md](docs/PROTOCOL.md)):

`daemon`, `probe`, `list`, `status`, `create`, `exec`, `launch`, `windows`, `capture`, `click`, `type`, `key`, `pause`, `takeover`, `resume`, `stop`.

## Repository Layout

```text
.
├── configs/
│   └── realm.lua              # Minimal nested Hyprland config (no exec/hooks/animations/XWayland)
├── crates/
│   ├── protocol/              # Pure-Rust wire types, limits, and state machine
│   ├── realm-init/            # PID 1 workload runner and private D-Bus launcher inside the sandbox
│   └── supervisor/            # Daemon, CLI, ParentSink, PeekViewer, capture, input, sandboxes, probes
├── docs/
│   ├── SPEC.md                # v1 specification and limits
│   ├── PROTOCOL.md            # Wire schema and error codes
│   └── THREAT_MODEL.md        # Trust boundaries and non-goals
└── tests/
    ├── acceptance/            # CLI contract and opt-in live realm acceptance suite
    └── core/                  # Core probe documentation
```

## Testing & Verification

```bash
# Formatting, clippy, and unit/contract tests (offline-safe)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# CLI acceptance contract suite
python3 tests/acceptance/run.py

# Live host integration probe (requires real Linux host with Hyprland, bwrap, pasta, systemd --user)
MINI_HYPR_I_UNDERSTAND_CORE_PROBE=1 cargo run --bin core_probe -- --allow-live --nvidia-render-bundle
```

## Security & Scope

`mini-hyprland` isolates AI agent GUI sessions from accidental host desktop interference, host file leakage, host loopback access, and synthetic input bleed. It is not a multi-tenant kernel boundary against hostile local root exploits. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for full trust boundaries and explicit non-goals.

## License

Dual-licensed under `MIT OR Apache-2.0`.
