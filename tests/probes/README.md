# Boundary probe

`boundary_probe` (crate `mini-hypr-supervisor`) checks, on a live host, the
boundary that SPEC D2/D3 and the threat model rely on. It must pass before any
daemon or core work builds on that boundary.

## Incident (2026-09-16)

An earlier version of this probe ran `Hyprland` directly on the host, with a
cleared environment but no sandbox. Three probe-created processes aborted:
`--verify-config` (PID 3670871), `--version-json` (PID 3930236) and the nested
launch with `--config` in a private runtime (PID 3973552). The user's host
Hyprland became unstable at the same time.

Cause: Hyprland 0.55.2 (`Compositor.cpp`) always creates a headless backend,
then a DRM backend when it can, and falls back to the Wayland backend. Of the
three processes, only the real `--config` run entered that backend setup, and
it ran with access to `/dev/dri/card*`, `/run/seatd.sock` and `/dev/input`, so
it could take part in DRM master and seat handling next to the host
compositor. A cleared environment does not prevent that. Only filesystem
isolation does. The `--version-json` and `--verify-config` processes also
aborted, for separate startup-path reasons (they abort, for example, when
`XDG_RUNTIME_DIR` is missing), not through backend setup. They are wrapped
anyway so that no Hyprland process ever starts with host device access.

Fix: no code path runs `Hyprland` directly any more. Every run, including the
version and config checks, goes through the compositor wrapper in
`crates/supervisor/src/compositor_sandbox.rs`. A unit test scans the crate
sources and fails if any process spawn other than the reviewed `bwrap` and
`systemctl --user show-environment` calls appears, or if any kill-by-name,
`hyprctl` or dispatch token appears.

## Compositor wrapper

The nested compositor runs under a dedicated `bwrap`, separate from the later
agent sandbox. `SandboxPlan` builds the full argv from validated absolute
paths. `bwrap` and `Hyprland` are resolved from `/usr/bin` only (never from
`PATH`), must canonicalize to root-owned executables under `/usr`, and
`SandboxPlan` rejects either binary outside `/usr`.

- `--clearenv`, new user, PID, IPC, UTS, cgroup and network namespaces,
  `--disable-userns`, `--assert-userns-disabled`, `--die-with-parent`,
  `--new-session`, `--cap-drop ALL`;
- read-only `/usr` with the `/bin`, `/sbin`, `/lib`, `/lib64` symlinks, and
  read-only `ld.so.cache`, fonts, `localtime`, `passwd`, `group`,
  `nsswitch.conf`;
- private `/proc`, `/dev` (bwrap's minimal set), `/tmp`, `/run` and `/home`;
- exact binds only: the owned runtime at `/run/user/realm`, the owned home at
  `/home/realm`, the config read-only at `/etc/mini-hypr/realm.lua`, and the
  single host Wayland socket file read-only at `/run/host-wayland/wayland-0`.
  Its parent directory is never mounted. `connect(2)` needs write permission
  on the socket inode, and a read-only mount only blocks writes to regular
  files, directories and symlinks, so the read-only bind still connects.
  Flatpak binds the Wayland socket the same way. This has not been observed
  on this host yet; a failure shows up as `nested_started` failing;
- no `/dev/dri/card*`, `/dev/dri/controlD*`, `/dev/input`, `/dev/uinput`,
  `/run/seatd.sock`, D-Bus, systemd, udev, SSH agent, X11 socket or host
  Hyprland IPC in any mode, and no `/dev/nvidia*` except `/dev/nvidiactl`,
  `/dev/nvidia0` and `/dev/nvidia-modeset` under the separate "NVIDIA render
  bundle" opt-in below (`/dev/nvidia-uvm*` and `/dev/nvidia-caps` never);
- by default no render node and no `/sys` at all. A render node, together
  with a read-only bind of the whole `/sys` for metadata, is added only
  through the explicit opt-in described in "Render node opt-in" below;
- environment set inside the sandbox: `XDG_RUNTIME_DIR`, `HOME`, the XDG base
  dirs under the private home, `PATH=/run/no-bin` (an empty directory, so no
  helper such as `hyprland-dialog` or `xdg-open` can start),
  `WAYLAND_DISPLAY=/run/host-wayland/wayland-0`, `HYPRLAND_NO_SD_VARS=1` and
  `HYPRLAND_NO_SD_NOTIFY=1`.

Every wrapper run, including the short `--version-json` and
`--verify-config` runs, is a `SandboxedCompositor` owned by the probe's drop
guard. It starts with an empty environment, stdin from `/dev/null`, stdout
and stderr in mode-0600 files in the private root, and bwrap leading a new
process group. Waits poll against a deadline (20 s for validation, 30 s for
readiness) and stop early when a signal arrives. Only one wrapper exists at
a time, and a failed or timed-out run stays in the guard for cleanup.

Cleanup may signal only the bwrap process group, and only when all of these
hold: the child has not been reaped, its PID is not in the baseline, it leads
its own group, `/proc/PID/exe` is the resolved `bwrap`, and no group member is
a baseline PID. If any check fails, nothing is signalled and the report shows
a hard failure. The check runs twice for every signal, the second time right
before `kill(2)`. The probe never signals a Hyprland PID, signature, instance
index or process name.

One window remains and cannot be closed without `unsafe` code, because Linux
has no pidfd-based process-group signal: between the last `/proc` scan and
`kill(2)`, a process could still join the group or the leader could exec
another binary. `setpgid` only works within one session, so only processes in
the probe's own session could join. The host compositor runs in its own
session and cannot. The leader PID cannot be reused while the child is
unreaped.

The group signal reaches bwrap only. `--new-session` puts the sandboxed
program in its own session and process group, and `--die-with-parent` makes
the kernel kill it when bwrap exits, including when the probe itself is
killed with SIGKILL. A reaped bwrap is therefore not proof of teardown. The
proof is `sandbox_processes_gone`: the nested run must have recorded a
non-empty set of processes under the wrapper containing exactly one
`Hyprland`, and `sandbox_pids_left` must be empty. The private root is only
removed after every recorded process is gone.

Unit tests parse the complete argv, fail on any unknown bwrap option, and
check the exact bind list (only the owned runtime and home are writable),
forbidden device, path and socket prefixes, the exact sandbox environment
against a list of forbidden host variables, and the command after `--`.
Harmless fixtures (`true`, `sleep 5`, `bash`) run through the same spawn
path, owned by a drop guard that stops them even if a test panics, to test exit reporting, file-backed output, deadline timeout then SIGTERM,
the stop flag, SIGKILL escalation for a group that ignores SIGTERM, and
refusal to signal when the PID or a group member is in the baseline or the
executable does not match. The same fixtures check the bounded collector used
for `systemctl`: output and status, kill and reap on timeout, and oversized
output rejected without hanging.

## Render node opt-in

The software-only live run (no device nodes) is the default and stays the
first thing to run. After it failed closed, the user approved live access to
exactly one device, `/dev/dri/renderD128`, and nothing else. On this host
that node belongs to the NVIDIA GPU (`DRIVER=nvidia`). The proprietary
driver's userspace normally also opens `/dev/nvidiactl`, `/dev/nvidia0` and
`/dev/nvidia-modeset`,
which stay blocked in this mode, so GPU rendering may still fail inside the
sandbox. That failure is fail-closed (`nested_started` or `sandbox_view`
fails). Those nodes are only added by the separately approved
"NVIDIA render bundle" below.

The gate for a live render node:

- `--allow-live`, `MINI_HYPR_I_UNDERSTAND_LIVE_PROBE=1`, and
  `--render-node /dev/dri/renderD128` byte for byte. Any other path, including
  `/dev/dri//renderD128` or a trailing slash, is refused before anything runs.
  `--print-plan` still accepts any well-formed `renderD*` name for review.
- `RenderNode::verify_device` then reads the device and sysfs (read-only)
  and requires all of:
  - the path is not a symlink and canonicalizes to itself;
  - a character device with DRM major 226 and a render minor (128 to 191)
    whose number matches the name;
  - `/sys/dev/char/226:MINOR` canonicalizes to
    `/sys/devices/.../drm/renderDMINOR`, and its `device` link points to the
    parent device directory;
  - its `uevent` has `MAJOR=226`, the matching `MINOR`, exactly one
    `DEVNAME=dri/renderDMINOR` and `DEVTYPE=drm_minor`;
  - the parent device's `subsystem` is `/sys/bus/pci` or
    `/sys/bus/platform`.

  A failure is recorded in the `render_node` check and stops the run before
  the private directory is created.

With a verified node, the plan adds exactly one `--dev-bind` (the node) and
one `--ro-bind /sys /sys`. Nothing else under `/sys` is created, linked or
bound. Without a node there is still no `/sys` at all.

Why whole sysfs: an earlier revision rebuilt only the sysfs entries libdrm
reads (the node directory, a few PCI attribute files, a fake bus directory
and a `/sys/dev/char` link). A later safe diagnostic outside Hyprland,
`eglinfo -p gbm`, succeeded with the four approved NVIDIA bundle device
nodes and a read-only `/sys`, and asked for no other device node. The
handcrafted subset was therefore the likely cause of the EGL failure, and it
was replaced by the read-only bind. The diagnostic was reported by the user;
this probe did not run it.

Read-only metadata versus device access:

- sysfs contains attribute files, directories and symlinks, never device
  inodes. Opening a GPU, card, input or seat device still needs an inode in
  `/dev`, and the sandbox `/dev` is private: only bwrap's basic nodes
  (`null`, `zero`, `full`, `random`, `urandom`, `tty`, `pts/ptmx`) plus the
  approved GPU nodes exist there;
- the bind is read-only, and bwrap applies read-only to every submount
  (`/sys/fs/cgroup`, `/sys/kernel/debug`, `/sys/kernel/tracing`,
  `/sys/fs/bpf`, `/sys/firmware/efi/efivars` and others on this host).
  Because bwrap may skip a submount it cannot remount, `sandbox_view` does
  not trust this and checks `/proc/PID/mountinfo` itself: `/sys` must be a
  mount point, and every mount at or under `/sys` must carry `ro`;
- root-only attributes (PCI `resource*`, full `config`, most of debugfs and
  securityfs) stay root-only. The user namespace maps no host root;
- sysfs leaks hardware metadata: every PCI, USB and input device with its
  IDs, the DRM card and connector entries (names, EDID, status), block
  devices, the network interfaces, loaded modules and parameters, cgroup
  layout, firmware and DMI strings readable by the user, and similar. This is
  information disclosure only; it grants no device inode and no write. The
  agent application sandbox will be built separately and must not inherit
  this bind.

The device node is bound by path after verification. Replacing it in between
needs root. With a node, `sandbox_view` also checks that
`/sys/dev/char/226:MINOR` inside the sandbox resolves to the same sysfs
directory the host verification found.

Tests reject fake devices: symlinks, block devices, input and NVIDIA majors,
card, control and other render minors, sysfs paths outside `/sys/devices` or
not under `drm`, a wrong `device` link, mismatched or ambiguous `uevent` and
other buses. They also reject `/dev/null` and `/dev/zero` in
`verify_device`. The argv tests separate the two kinds of access:

- metadata: with a node, `/sys` appears exactly once, as
  `--ro-bind /sys /sys`; never as `--bind`, `--dev-bind`, `--dir`, a symlink
  or a sub-path; without a node no argv entry starts with `/sys`;
- devices: the `--dev-bind` list is exactly the render node (plus the bundle
  nodes when selected), each bound to itself, no other bind has a `/dev/`
  source, and no argv entry names a card, a control node, `nvidia-uvm`,
  `nvidia-caps` or (without the bundle) any NVIDIA device.

Pure tests cover the mountinfo parser (read-only `/sys` and submounts pass;
a missing `/sys`, a writable `/sys` or submount, `rox`, and `/sysroot`
look-alikes do not; any sysfs mount without a node fails) and the exact
allowed device-inode list in every mode.

## NVIDIA render bundle

Approval record:

1. The user separately approved a third gated probe that adds only
   `/dev/nvidiactl` and `/dev/nvidia0` beside the verified
   `/dev/dri/renderD128`.
2. That ctl and GPU bundle failed closed. The user then explicitly chose to
   continue on the NVIDIA modeset path and extended the same bundle with
   exactly `/dev/nvidia-modeset`. Nothing else was approved: no KMS DRM card,
   no `nvidia-uvm*`, no `nvidia-caps`.

The bundle is its own flag, `--nvidia-render-bundle`, and it is off unless
given. The software-only run and the render-only run stay available and
unchanged.

The gate:

- a live run accepts the flag only together with `--allow-live`,
  `MINI_HYPR_I_UNDERSTAND_LIVE_PROBE=1` and
  `--render-node /dev/dri/renderD128` (byte for byte). The flag without the
  node, or with any other node, is refused before anything runs;
- the render node passes `verify_device` first (see above);
- `VerifiedRenderNode::verify_nvidia_bundle` then reads, read-only:
  - `/dev/nvidiactl`: not a symlink, canonicalizes to itself, character
    device `195:255`;
  - `/dev/nvidia0`: not a symlink, canonicalizes to itself, character device
    `195:0`;
  - `/dev/nvidia-modeset`: not a symlink, canonicalizes to itself, character
    device `195:254` (checked read-only on 2026-09-16: `c 195:254`, mode
    0666, `nvidia_modeset` module loaded);
  - the physical identity of `nvidia0`. The render node's parent must be a
    PCI device. If `/sys/dev/char/195:0` exists, its `device` link must
    canonicalize to the render node's PCI device directory. The NVIDIA driver
    on this host does not create that entry (checked read-only on
    2026-09-16, driver 610.57.04), so the fallback is the driver's own
    `/proc/driver/nvidia/gpus/<slot>/information`: exactly one GPU entry may
    report `Device Minor: 0`, and both its directory name and its
    `Bus Location` must equal the render node's PCI slot (`0000:01:00.0`
    here). If neither source exists, or either disagrees, the bundle is
    rejected;
  - `nvidiactl` and `nvidia-modeset` are driver-global control nodes with no
    per-GPU sysfs or procfs entry, so their same-GPU evidence is the fixed
    number check plus the `nvidia0` identity above. The report's
    `nvidia_bundle` evidence lists the nodes, the identity source, the shared
    PCI slot and the paths that stay unbound;
- a failure is recorded in the `nvidia_bundle` check and stops the run
  before the private directory is created. Without the flag that check
  passes with `{"selected": false}` and nothing NVIDIA is read.

`SandboxPlan` refuses a bundle unless the plan carries the same verified
render node it was checked against. With the bundle, the argv has exactly
four `--dev-bind` entries, in this order: `/dev/dri/renderD128`,
`/dev/nvidiactl`, `/dev/nvidia0`, `/dev/nvidia-modeset`. No other device, no
extra `/proc` bind is added; sysfs is the same read-only `/sys` as in
render-only mode. There is no KMS DRM card: no `/dev/dri/card*` inode
exists, only its sysfs metadata is visible read-only. `/dev/nvidia-uvm`,
`/dev/nvidia-uvm-tools`, `/dev/nvidia-caps/*`, input, seatd and the host
runtime stay absent too.

Risks and limits, accepted with the approval:

- `nvidiactl`, `nvidia0` and `nvidia-modeset` expose the proprietary kernel
  driver's ioctl interfaces to the nested compositor. That is a much larger
  kernel attack surface than a DRM render node. All three are mode 0666 on
  the host, so this grants nothing an unsandboxed user process lacks, but it
  is the widest device access the probe allows;
- `nvidia-modeset` is the NVKMS interface. It is shared with the host
  display stack (`nvidia_drm` depends on `nvidia_modeset`). Without a DRM
  card the nested compositor has no KMS master path, and NVKMS permission
  checks are the driver's, not the probe's. A driver bug reachable through
  it could affect the host display, which is the main new risk this step
  accepts;
- the sandbox mounts a fresh `/proc`, which already shows
  `/proc/driver/nvidia` (driver version, GPU model, bus location, params)
  read-only. This is global procfs, not a bind the probe adds;
- `/usr/bin/nvidia-modprobe` is setuid root and visible through the
  read-only `/usr`. `PATH` is empty, and bwrap runs the sandbox with
  `no_new_privs`, so setuid has no effect. `sandbox_view` now requires
  `NoNewPrivs: 1` in the compositor's `/proc/PID/status` in every mode;
- `nvidia-uvm`, `nvidia-caps` and the DRM card stay blocked. If the driver
  needs them for rendering or buffer sharing, the run fails closed (`nested_started` or
  a later check). That is not a reason to widen access without another
  approval;
- identity is checked once, then the nodes are bound by path. Replacing them
  in between needs root.

Tests cover the gate (flag without node, with other nodes including NVIDIA
paths, needs both live gates, order independence, print-plan use), fake nodes
for each of the three paths (symlink, canonical path resolving to uvm, a
caps node or a card, block device, minors 1 and 253, uvm, uvm-tools, caps,
DRM card, DRM render, null and input numbers, every node carrying another
bundle node's number, every swapped pair), identity
(sysfs match and mismatch, unresolvable sysfs, no source, other bus
location, directory and field disagreeing, minor missing or `00`, two GPUs
claiming minor 0, an unrelated second GPU, a platform render node), a plan
bundle without or with a different render node, and the full argv in all
three invocations: exactly the four device binds in order, no other `/dev/`
path, no `card` anywhere, and no `nvidia-uvm`, `nvidia-caps` or
`/proc/driver` entry. The expected sandbox `/dev` NVIDIA list is tested to be
exactly `nvidia-modeset`, `nvidia0`, `nvidiactl`.

## Two-stage review gate

Running the binary with no arguments does nothing and exits 2. A live run
needs both a flag and an environment variable, so an accidental invocation
cannot start a compositor.

1. Stage 1, review (starts no process):

   ```sh
   cargo test -p mini-hypr-supervisor
   cargo build -p mini-hypr-supervisor --bin boundary_probe
   ./target/debug/boundary_probe --print-plan \
     [--render-node /dev/dri/renderD128 [--nvidia-render-bundle]]
   ```

   `--print-plan` resolves `bwrap` and `Hyprland` and prints the three
   wrapper argvs (version, config check, run) with the host runtime shown as
   `$XDG_RUNTIME_DIR`. A reviewer checks this output and the tests against
   the list above.

2. Stage 2, live run, only by the user or with the user's explicit approval
   for that run:

   ```sh
   MINI_HYPR_I_UNDERSTAND_LIVE_PROBE=1 ./target/debug/boundary_probe --allow-live
   ```

   The variable must be exactly `1`. Only after that run, and only with the
   approved node:

   ```sh
   MINI_HYPR_I_UNDERSTAND_LIVE_PROBE=1 ./target/debug/boundary_probe --allow-live \
     --render-node /dev/dri/renderD128
   ```

   Only after the render-only run, as the third gated probe:

   ```sh
   MINI_HYPR_I_UNDERSTAND_LIVE_PROBE=1 ./target/debug/boundary_probe --allow-live \
     --render-node /dev/dri/renderD128 --nvidia-render-bundle
   ```

Run it from inside a Hyprland 0.55.2 session. It needs `XDG_RUNTIME_DIR`,
`WAYLAND_DISPLAY`, `HYPRLAND_INSTANCE_SIGNATURE`, `/usr/bin/bwrap`,
`/usr/bin/Hyprland` and `systemctl --user`. It installs nothing.

## What a live run does

1. Takes a read-only host baseline before anything is created: the instances
   in `$XDG_RUNTIME_DIR/hypr` with their PIDs, `j/clients` and `j/workspaces`
   over the host command socket, `systemctl --user show-environment` (a
   directly spawned child in its own process group, 5 s deadline, 1 MiB
   output cap, killed through the same identity gate and always reaped), all
   `Hyprland` PIDs and `/tmp/.X11-unix`.
2. Verifies the render node and then the NVIDIA bundle when selected (see
   above), then creates
   a mode-0700 root `$XDG_RUNTIME_DIR/mhXXXXXX` with `r` (runtime,
   25 bytes for UID 1000, which keeps
   `{runtime}/hypr/{62-byte signature}/.socket2.sock` within the 107-byte
   `sun_path` limit), `home`, `cfg/realm.lua`, the validation output files
   and the wrapper log.
3. Rejects `configs/realm.lua` if code outside comments contains exec, hook,
   bind, plugin, env or Lua stdlib tokens. The config turns off XWayland, sets
   `ecosystem.enforce_permissions`, turns off update, donation and ANR popups,
   and denies plugin, screencopy and cursorpos permissions for every binary.
4. Runs `--version-json` and `--verify-config` inside the wrapper as tracked,
   deadline-bounded children, checks their sandbox processes are gone, and reads
   the host version with `j/version`. Both must be 0.55.2 and the config must
   print `config ok`.
5. Starts the wrapper and waits for exactly one `hyprland.lock` in the owned
   runtime whose sockets answer.
6. Records identity evidence for the single Hyprland under the wrapper: not in
   the baseline, executable named `Hyprland`, `XDG_RUNTIME_DIR` equal to
   `/run/user/realm`, and namespace PID equal to the lock file PID. This is
   evidence only. That process is never signalled.
7. Reads the sandbox view through `/proc/PID/root`: `NoNewPrivs: 1`; no
   `card*`, input, framebuffer or hidraw entry in `dev`; `nvidia*` entries
   exactly `nvidia-modeset`, `nvidia0` and `nvidiactl` with the bundle (so a
   `nvidia-uvm*` or `nvidia-caps` entry fails) and none without it; the
   complete set of device inodes under `dev` is exactly bwrap's basic nodes
   plus the approved GPU nodes for the mode; without a node no `dev/dri`,
   no `sys` and no sysfs mount; with the node `dev/dri` holds only that
   node, `/sys` and every mount under it are read-only in
   `/proc/PID/mountinfo`, and `sys/dev/char/MAJOR:MINOR` resolves to the
   verified sysfs directory. Also no `dev/input`, `run/seatd.sock`, D-Bus, systemd, udev
   or X11 directory, and only `realm` under `run/user`.
8. Queries the nested command socket (`j/version`, `j/monitors`, `getoption`
   for `xwayland:enabled` and `ecosystem:enforce_permissions`) and checks the
   nested instance is not visible in the host runtime.
9. Checks the registries on a worker thread with a deadline:
   - a raw client must see the control globals (`zwlr_screencopy_manager_v1`,
     `ext_image_copy_capture_manager_v1`, `zwlr_virtual_pointer_manager_v1`,
     `zwp_virtual_keyboard_manager_v1`, `zwlr_layer_shell_v1`,
     `wp_security_context_manager_v1`);
   - a broker creates a `wp_security_context_v1` listener (engine
     `dev.mini-hypr.realm`);
   - a client on that listener must see only globals from Hyprland's sandbox
     whitelist, including `wl_compositor`, `wl_shm`, `wl_seat` and
     `xdg_wm_base`;
   - the broker destroys the context, then closes the close-fd, and new
     connections must be refused.
10. Checks that only `bwrap` and `Hyprland` run in the sandbox and that no new
    X11 socket exists.
11. Stops the wrapper group (SIGTERM, SIGKILL after 10 s, each behind the
    identity gate), checks that every recorded sandbox PID is gone, and
    removes the root only if the wrapper was reaped, no sandbox PID is left
    and the path still has the recorded device and inode. Then it checks that the `Hyprland` PID set and the host
    snapshot match the baseline, allowing 5 s for the nested window to go.

The report has one entry per check with `pass` and `evidence`. Paths are
reduced to basenames and environment values are never printed. `pass` is true
only when all 23 required checks pass, no step returned an error and no signal
arrived.

## Cleanup guarantees

A drop guard owns the current wrapper child and the private root. Cleanup
runs on success, on any error (including a validation timeout), on panic and
after SIGINT, SIGTERM, SIGHUP or SIGQUIT. Signals set a flag that every wait
loop checks, and then the normal cleanup runs. If the probe is killed with
SIGKILL, `--die-with-parent` ends the sandbox, and the `mh*` directory stays
behind for manual removal. If the sandbox cannot be confirmed gone, the
directory is also kept and the report fails.

## Hyprland 0.55.2 notes

- `wp_security_context_v1`: after `destroy`, Hyprland keeps the listener until
  the close-fd hangs up, and on hangup it frees the resource on the server
  side. A client must destroy the context before closing the pipe. Otherwise
  the later `destroy` is a protocol error (`invalid object`).
- Sandboxed clients get only a fixed whitelist
  (`CProtocolManager::isGlobalPrivileged`). `zxdg_output_manager_v1` is not on
  it, so filtered clients cannot use xdg-output.
- `--verify-config` and `--version-json` abort unless `XDG_RUNTIME_DIR` is set,
  and they aborted when run unsandboxed during the incident, so they run in the
  wrapper too.
  Unknown Lua config keys fail verification.
- The command socket reads requests in 1023-byte chunks and stops at a short
  read. The client sends fixed requests shorter than one chunk and shuts down
  its write half.
