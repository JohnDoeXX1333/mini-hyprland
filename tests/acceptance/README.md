# mini-hypr acceptance tests

Black-box tests written from `docs/SPEC.md`, `docs/THREAT_MODEL.md`,
`docs/PROTOCOL.md` and the approved plan, before any supervisor code existed.
They use only the Python standard library. Implementations must not edit them.

## Running

```sh
python3 tests/acceptance/run.py                    # contract tests; live tests skip
MINI_HYPR_LIVE=1 python3 tests/acceptance/run.py   # also runs the live realm test
```

| Verdict | Exit | Meaning |
|---------|------|---------|
| `PASS` | 0 | Everything that ran passed. Skipped tests are listed. |
| `EXPECTED-RED` | 3 | The binary is missing and every failure is the missing-binary failure. The output contains `MINI_HYPR_ACCEPTANCE_RED`. |
| `FAIL` | 1 | Anything else. Full tracebacks are printed. |

Environment:

- `MINI_HYPR_BIN`: binary path. Default `target/debug/mini-hypr` under the repo root.
- `MINI_HYPR_LIVE=1`: opt into `test_live_realm.py`. Missing host prerequisites then fail instead of skipping.
- `MINI_HYPR_TERMINAL_FIXTURE_ARGV_JSON`, `MINI_HYPR_TERMINAL_FIXTURE_CLASS`: the Wayland terminal fixture. Default `["foot","--app-id","mini-hypr-acceptance","--","sh"]` with class `mini-hypr-acceptance`. The fixture must run `sh` in its launch cwd.

## Frozen CLI shape

```
mini-hypr [--json] [--socket PATH] <subcommand> ...

daemon
probe
list
status   REALM
create   REALM --workspace PATH
exec     REALM --argv-json JSON
launch   REALM --argv-json JSON
windows  REALM
capture  REALM
click    REALM X Y BUTTON              # BUTTON: left | right | middle
type     REALM TEXT
key      REALM KEY [--modifier M]...   # M: shift | ctrl | alt | super
pause | resume | takeover | stop  REALM
```

Global flags come before the subcommand. There is no shell-string option and no
positional command: `exec`/`launch` take argv only through `--argv-json`.

Output and exit codes with `--json`:

- stdout is exactly one JSON object, the protocol `outcome`: `{"ok": {"kind": ...}}` or `{"error": {"code": ...}}`, with the field names from `docs/PROTOCOL.md`.
- Exit 0 for `ok`, 1 for an `error` outcome, 2 for a command-line usage error (unknown flag, missing argument, unknown enum value, extra positional).
- Invalid realm ids and invalid request fields are rejected in the client before it connects. The socket path is never created by such a call.
- `--argv-json` that is not a JSON array of strings gives `{"error": {"code": "malformed", "message": "..."}}`.
- With no daemon listening, a valid request gives an `error` outcome with a protocol error code and exit 1. The client does not start a daemon.

## Live scenario (`test_live_realm.py`)

The daemon runs as `mini-hypr --socket PATH daemon` with a private `XDG_STATE_HOME`.
One test walks this sequence and fails on the first broken step:

1. `probe` exits 0 with a JSON object. `list` is empty.
2. `create` blocks until the realm is `ready` and returns `{id, state: "ready", options: <defaults>, input_blocked: false}`. A second `create` gives `realm_already_exists`. `status` and `list` return the same summary.
3. The host gains exactly one Hyprland client, one nested `Hyprland` process, one `pasta` process and at least one `bwrap` process. The systemd activation environment does not change.
4. `exec` returns the exact `ExecResult` (exit code, signal, stdout, stderr, truncation flags). The default cwd is the workspace root, which is the host `--workspace` directory. A self-killed shell reports `exit_code: null, signal: 15`.
5. Isolation, checked from inside the sandbox:
   - a sentinel file in the host `$HOME` is unreadable;
   - host Hyprland IPC sockets, the host Wayland socket, host D-Bus, the host SSH agent socket and `/tmp/.X11-unix` are either absent or a different file (device and inode differ);
   - no `.socket.sock` or `.socket2.sock` exists anywhere in the sandbox, so neither host nor nested Hyprland IPC is reachable;
   - the environment has no `HYPRLAND_INSTANCE_SIGNATURE`, `SSH_AUTH_SOCK`, `SSH_AGENT_PID`, `DISPLAY`, `XAUTHORITY`, `LD_PRELOAD` or host-only secret variable, has `WAYLAND_DISPLAY`, and `HOME` is not the host home;
   - a host sentinel process and the daemon are not visible in `/proc`; `/proc/1/comm` is `realm-init`;
   - the network namespace differs from the host one, has a default route, and a host listener on `127.0.0.1` receives no connection.
6. `launch` of the terminal fixture returns `{kind: "launched", pid}` with `pid > 1`. `windows` shows it with the exact field set and it never appears among host clients.
7. `capture` returns `{kind, width, height, png_path}`; the PNG lives under the state directory (not the workspace) and its IHDR size matches.
8. `click` on the window centre, `type "printf typed > typed.txt"` and `key Return` each ack, and `typed.txt` appears with content `typed`. `key l --modifier ctrl` acks.
9. For both `pause` and `takeover`: ack, then `status` is `paused` with `input_blocked: true`; `click`, `type` and `key` give `input_blocked`; `exec` and `launch` are refused (`input_blocked` or `realm_not_ready` with state `paused`, see spec gap below) and have no effect; repeating the op gives `invalid_transition paused -> paused`. `resume` acks, returns to `ready` with `input_blocked: false`, a second `resume` gives `invalid_transition ready -> ready`, and `exec` works again.
10. A long-running sandbox process is visible in host `/proc`. `stop` acks only after teardown. Afterwards `status` is `stopped`, `exec` and `type` give `realm_not_ready` with state `stopped`, `resume` gives `invalid_transition stopped -> ready`, the sandbox process is gone, and host clients, workspaces, activation environment, user scopes and the counts of `Hyprland`, `pasta` and `bwrap` processes equal the snapshot taken before `create`. The workspace holds exactly `out.txt` and `typed.txt`.

`tearDown` always stops the realm, terminates the daemon, kills the sentinel
process, closes the listener, removes the sentinel file and the temp directory,
and fails the test if any process carrying the run token survives.

## Spec gaps noted while writing these tests

- SPEC section 4 says non-`ready` states return `realm_not_ready` for `exec` and `launch`, but also that a host takeover returns `input_blocked`. For a paused realm the tests accept either code for `exec` and `launch`, and require exactly `input_blocked` for `click`, `type` and `key`.
- `probe` is not in SPEC section 5. The tests only require it to exist, appear in `--help`, exit 0 on a working host and print a JSON object.
- The tests freeze that a stopped realm stays visible to `status` with state `stopped`.
