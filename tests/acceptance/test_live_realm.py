"""Live realm acceptance tests. Opt-in: MINI_HYPR_LIVE=1.

These run a real daemon against the host Hyprland session and exercise one
realm end to end: create, exec, launch, windows, capture, input, pause and
takeover blocking, resume, isolation checks and stop with full cleanup.

Host prerequisites when opted in (missing ones fail, they are not skipped):
Hyprland 0.55.2 host session (HYPRLAND_INSTANCE_SIGNATURE, hyprctl),
systemd --user, bwrap, pasta, and the terminal fixture (default: foot).

Side effects on the host, all removed in `finally`: a temporary directory
under /tmp, one sentinel dotfile in $HOME, one sentinel host process, one
loopback TCP listener, the daemon process and its socket.
"""

import json
import os
import secrets
import shutil
import signal
import socket as socketlib
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_cli_contract import (  # noqa: E402
    assert_error,
    assert_ok,
    parse_json_stdout,
    require_binary,
    run_cli,
)

LIVE = os.environ.get("MINI_HYPR_LIVE") == "1"
SKIP_REASON = "live realm tests are opt-in: set MINI_HYPR_LIVE=1"

FIXTURE_CLASS = os.environ.get("MINI_HYPR_TERMINAL_FIXTURE_CLASS", "mini-hypr-acceptance")
FIXTURE_ARGV = json.loads(
    os.environ.get(
        "MINI_HYPR_TERMINAL_FIXTURE_ARGV_JSON",
        json.dumps(["foot", "--app-id", FIXTURE_CLASS, "--", "sh"]),
    )
)

DAEMON_START_TIMEOUT_S = 15
CREATE_TIMEOUT_S = 90
STOP_TIMEOUT_S = 60
EXEC_TIMEOUT_S = 45
DEFAULT_TIMEOUT_S = 15
WINDOW_TIMEOUT_S = 30
OBSERVE_TIMEOUT_S = 15

DEFAULT_OPTIONS = {
    "display": "wayland",
    "network": "pasta_nat",
    "gpu": False,
    "limits": {"cpu_percent": 200, "memory_mib": 2048, "pids_max": 512},
}

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def wait_until(predicate, timeout, interval=0.25):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= deadline:
            return value
        time.sleep(interval)


def host_json(argv):
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=DEFAULT_TIMEOUT_S, check=True)
    return json.loads(proc.stdout)


def host_clients():
    return {c["address"]: c for c in host_json(["hyprctl", "-j", "clients"])}


def host_workspace_ids():
    return sorted(w["id"] for w in host_json(["hyprctl", "-j", "workspaces"]))


def host_activation_env():
    proc = subprocess.run(
        ["systemctl", "--user", "show-environment"],
        capture_output=True, text=True, timeout=DEFAULT_TIMEOUT_S, check=True,
    )
    return proc.stdout


def host_user_scopes():
    proc = subprocess.run(
        ["systemctl", "--user", "list-units", "--type=scope", "--all", "--no-legend", "--plain"],
        capture_output=True, text=True, timeout=DEFAULT_TIMEOUT_S, check=True,
    )
    return sorted(line.split()[0] for line in proc.stdout.splitlines() if line.strip())


def host_processes():
    """Map pid -> (comm, cmdline) for processes visible to the test."""
    result = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text().strip()
            cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="replace")
        except OSError:
            continue
        result[int(entry.name)] = (comm, cmdline)
    return result


def count_comm(processes, prefix):
    return sum(1 for comm, _ in processes.values() if comm.startswith(prefix))


def pids_with_token(token):
    return sorted(pid for pid, (_, cmdline) in host_processes().items() if token in cmdline)


def stat_identity(path):
    st = os.stat(path)
    return f"{st.st_dev}:{st.st_ino}"


def png_size(path):
    with open(path, "rb") as fh:
        header = fh.read(24)
    if len(header) < 24 or header[:8] != PNG_SIGNATURE or header[12:16] != b"IHDR":
        return None
    return struct.unpack(">II", header[16:24])


@unittest.skipUnless(LIVE, SKIP_REASON)
class LiveRealmLifecycle(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        require_binary(self)
        for tool in ("hyprctl", "systemctl", "bwrap", "pasta", FIXTURE_ARGV[0]):
            self.assertIsNotNone(shutil.which(tool), f"live prerequisite missing on host: {tool}")
        self.assertTrue(os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"), "no host Hyprland session")
        self.assertTrue(os.environ.get("XDG_RUNTIME_DIR"), "no XDG_RUNTIME_DIR")

        self.token = secrets.token_hex(8)
        self.realm = f"acc-{self.token[:8]}"
        self.tmp = Path(tempfile.mkdtemp(prefix="mini-hypr-live-"))
        self.socket = self.tmp / "run" / "mini-hypr.sock"
        self.workspace = self.tmp / "workspace"
        self.workspace.mkdir()
        self.state_home = self.tmp / "xdg-state"
        self.env = dict(os.environ)
        self.env["XDG_STATE_HOME"] = str(self.state_home)
        self.env["MINI_HYPR_ACCEPTANCE_HOST_SECRET"] = f"host-secret-{self.token}"

        self.daemon = None
        self.sentinel_proc = None
        self.listener = None
        self.sentinel_file = Path.home() / f".mini-hypr-acceptance-sentinel-{self.token}"
        self.realm_created = False

    def tearDown(self):
        errors = []
        if self.realm_created:
            try:
                self.cli("stop", self.realm, timeout=STOP_TIMEOUT_S)
            except Exception as exc:  # report, never hide
                errors.append(f"cleanup stop failed: {exc!r}")
        if self.daemon is not None:
            self.daemon.send_signal(signal.SIGTERM)
            try:
                self.daemon.wait(timeout=DEFAULT_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                self.daemon.kill()
                self.daemon.wait(timeout=DEFAULT_TIMEOUT_S)
                errors.append("daemon ignored SIGTERM and was killed")
        if self.sentinel_proc is not None:
            self.sentinel_proc.kill()
            self.sentinel_proc.wait(timeout=DEFAULT_TIMEOUT_S)
        if self.listener is not None:
            self.listener.close()
        self.sentinel_file.unlink(missing_ok=True)
        shutil.rmtree(self.tmp, ignore_errors=True)
        leftovers = pids_with_token(self.token)
        if leftovers:
            for pid in leftovers:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            errors.append(f"processes carrying the test token survived teardown: {leftovers}")
        if errors:
            self.fail("; ".join(errors))

    # helpers

    def cli(self, *args, timeout=DEFAULT_TIMEOUT_S):
        return run_cli(self, args, socket=self.socket, env=self.env, timeout=timeout)

    def ok(self, kind, *args, timeout=DEFAULT_TIMEOUT_S):
        return assert_ok(self, self.cli(*args, timeout=timeout), kind)

    def exec_in_realm(self, argv):
        body = self.ok("exec", "exec", self.realm, "--argv-json", json.dumps(argv), timeout=EXEC_TIMEOUT_S)
        return body["result"]

    def exec_sh(self, script):
        return self.exec_in_realm(["sh", "-c", script])

    def status(self):
        return self.ok("realm", "status", self.realm)["realm"]

    def start_daemon(self):
        log = open(self.tmp / "daemon.log", "wb")
        self.addCleanup(log.close)
        daemon = self.daemon = subprocess.Popen(
            [str(require_binary(self)), "--socket", str(self.socket), "daemon"],
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=self.env,
        )
        ready = wait_until(
            lambda: daemon.poll() is not None or self.cli("list").returncode == 0,
            DAEMON_START_TIMEOUT_S,
        )
        self.assertIsNone(daemon.poll(), f"daemon exited early: {(self.tmp / 'daemon.log').read_text(errors='replace')}")
        self.assertTrue(ready, "daemon did not answer `list` in time")
        mode = self.socket.parent.stat().st_mode & 0o777
        self.assertEqual(mode & 0o077, 0, f"socket directory mode is {oct(mode)}")

    def snapshot_host(self):
        processes = host_processes()
        return {
            "clients": host_clients(),
            "workspaces": host_workspace_ids(),
            "activation_env": host_activation_env(),
            "scopes": host_user_scopes(),
            "hyprland": count_comm(processes, "Hyprland"),
            "pasta": count_comm(processes, "pasta"),
            "bwrap": count_comm(processes, "bwrap"),
        }

    # the scenario

    def test_full_lifecycle_and_isolation(self):
        self.start_daemon()

        probe = self.cli("probe")
        self.assertEqual(probe.returncode, 0, probe.describe())
        parse_json_stdout(self, probe)

        before = self.snapshot_host()
        self.assertEqual(self.ok("realms", "list")["realms"], [])

        self.realm_created = True
        created = self.ok(
            "realm", "create", self.realm, "--workspace", str(self.workspace), timeout=CREATE_TIMEOUT_S
        )["realm"]
        self.assertEqual(
            created,
            {"id": self.realm, "state": "ready", "options": DEFAULT_OPTIONS, "input_blocked": False},
        )
        assert_error(
            self,
            self.cli("create", self.realm, "--workspace", str(self.workspace), timeout=CREATE_TIMEOUT_S),
            {"code": "realm_already_exists", "realm": self.realm},
        )
        self.assertEqual(self.status(), created)
        self.assertEqual(self.ok("realms", "list")["realms"], [created])

        during = self.snapshot_host()
        new_clients = sorted(set(during["clients"]) - set(before["clients"]))
        self.assertEqual(len(new_clients), 1, f"expected exactly one new host window, got {new_clients}")
        self.assertEqual(during["hyprland"], before["hyprland"] + 1)
        self.assertEqual(during["pasta"], before["pasta"] + 1)
        self.assertGreaterEqual(during["bwrap"], before["bwrap"] + 1)
        self.assertEqual(during["activation_env"], before["activation_env"])

        with self.subTest(step="exec"):
            self.check_exec()
        with self.subTest(step="isolation"):
            self.check_isolation()
        with self.subTest(step="window-capture-input"):
            self.check_window_capture_input()
        with self.subTest(step="pause-takeover"):
            self.check_pause_and_takeover()

        sandbox_token = f"sandbox-{self.token}"
        self.ok("launched", "launch", self.realm, "--argv-json",
                json.dumps(["sh", "-c", f"sleep 600; : {sandbox_token}"]))
        self.assertTrue(wait_until(lambda: pids_with_token(sandbox_token), OBSERVE_TIMEOUT_S),
                        "sandbox sentinel process never appeared in host /proc")

        self.assertEqual(self.ok("ack", "stop", self.realm, timeout=STOP_TIMEOUT_S), {"kind": "ack"})
        self.realm_created = False

        stopped = self.status()
        self.assertEqual(stopped["state"], "stopped")
        self.assertEqual(stopped["id"], self.realm)
        assert_error(self, self.cli("exec", self.realm, "--argv-json", '["true"]'),
                     {"code": "realm_not_ready", "realm": self.realm, "state": "stopped"})
        assert_error(self, self.cli("type", self.realm, "x"),
                     {"code": "realm_not_ready", "realm": self.realm, "state": "stopped"})
        assert_error(self, self.cli("resume", self.realm),
                     {"code": "invalid_transition", "from": "stopped", "to": "ready"})

        self.assertEqual(pids_with_token(sandbox_token), [], "sandbox process survived stop")
        after = self.snapshot_host()
        self.assertEqual(sorted(after["clients"]), sorted(before["clients"]))
        self.assertEqual(after["workspaces"], before["workspaces"])
        self.assertEqual(after["activation_env"], before["activation_env"])
        self.assertEqual(after["scopes"], before["scopes"])
        self.assertEqual(after["hyprland"], before["hyprland"])
        self.assertEqual(after["pasta"], before["pasta"])
        self.assertEqual(after["bwrap"], before["bwrap"])
        self.assertEqual(sorted(p.name for p in self.workspace.iterdir()),
                         ["out.txt", "typed.txt"], "workspace contents after stop")

    def check_exec(self):
        result = self.exec_sh("printf hello; printf err >&2; exit 3")
        self.assertEqual(result, {
            "exit_code": 3, "signal": None, "timed_out": False,
            "duration_ms": result["duration_ms"],
            "stdout": "hello", "stderr": "err",
            "stdout_truncated": False, "stderr_truncated": False,
        })
        self.assertIsInstance(result["duration_ms"], int)
        self.assertGreaterEqual(result["duration_ms"], 0)

        result = self.exec_in_realm(["sh", "-c", "printf data > out.txt"])
        self.assertEqual(result["exit_code"], 0, result)
        self.assertEqual((self.workspace / "out.txt").read_text(), "data")

        result = self.exec_sh("kill -TERM $$")
        self.assertEqual((result["exit_code"], result["signal"], result["timed_out"]),
                         (None, 15, False), result)

        result = self.exec_in_realm(["mini-hypr-acceptance-no-such-program"])
        self.assertNotEqual(result["exit_code"], 0, result)

    def check_isolation(self):
        # Host sentinel file in the host home is invisible.
        self.sentinel_file.write_text(f"sentinel-{self.token}")
        result = self.exec_in_realm(["cat", str(self.sentinel_file)])
        self.assertNotEqual(result["exit_code"], 0, result)
        self.assertNotIn(self.token, result["stdout"] + result["stderr"])

        # Host runtime sockets: Hyprland IPC, Wayland, D-Bus, SSH agent. If the
        # same path exists in the sandbox it must be a different file.
        runtime = Path(os.environ["XDG_RUNTIME_DIR"])
        host_paths = []
        hypr_dir = runtime / "hypr"
        if hypr_dir.is_dir():
            host_paths += [p for p in hypr_dir.glob("*/.socket*.sock")]
        self.assertTrue(host_paths, "no host Hyprland IPC sockets found to check")
        if os.environ.get("WAYLAND_DISPLAY"):
            host_paths.append(runtime / os.environ["WAYLAND_DISPLAY"])
        host_paths.append(runtime / "bus")
        if os.environ.get("SSH_AUTH_SOCK"):
            host_paths.append(Path(os.environ["SSH_AUTH_SOCK"]))
        host_paths.append(Path("/tmp/.X11-unix"))
        for path in host_paths:
            if not path.exists():
                continue
            with self.subTest(host_path=str(path)):
                result = self.exec_in_realm(["stat", "-L", "-c", "%d:%i", str(path)])
                if result["exit_code"] == 0:
                    self.assertNotEqual(result["stdout"].strip(), stat_identity(path),
                                        f"host {path} is visible inside the sandbox")

        # No Hyprland IPC socket of any compositor is reachable.
        result = self.exec_sh(
            "find / \\( -path /proc -o -path /sys -o -path /dev \\) -prune -o "
            "\\( -name '.socket.sock' -o -name '.socket2.sock' \\) -print 2>/dev/null; true"
        )
        self.assertEqual(result["stdout"], "", "Hyprland IPC socket reachable in sandbox")

        # Environment carries no host plumbing or host secrets.
        env_result = self.exec_in_realm(["env", "-0"])
        self.assertEqual(env_result["exit_code"], 0, env_result)
        sandbox_env = dict(
            item.split("=", 1) for item in env_result["stdout"].split("\x00") if "=" in item
        )
        for name in ("HYPRLAND_INSTANCE_SIGNATURE", "SSH_AUTH_SOCK", "SSH_AGENT_PID",
                     "DISPLAY", "XAUTHORITY", "LD_PRELOAD", "MINI_HYPR_ACCEPTANCE_HOST_SECRET"):
            self.assertNotIn(name, sandbox_env)
        self.assertNotIn(self.token, env_result["stdout"])
        self.assertIn("WAYLAND_DISPLAY", sandbox_env)
        self.assertNotEqual(sandbox_env.get("HOME"), str(Path.home()))

        # Host processes are invisible; PID 1 is realm-init.
        self.sentinel_proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(600)", f"host-{self.token}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        result = self.exec_sh("cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' ' '; true")
        self.assertNotIn(f"host-{self.token}", result["stdout"])
        self.assertNotIn("--socket", result["stdout"], "host daemon visible in sandbox")
        self.assertEqual(self.exec_in_realm(["cat", "/proc/1/comm"])["stdout"], "realm-init\n")

        # Private Pasta network namespace with a default route; host loopback
        # services are not reachable.
        result = self.exec_in_realm(["readlink", "/proc/self/ns/net"])
        self.assertEqual(result["exit_code"], 0, result)
        self.assertNotEqual(result["stdout"].strip(), os.readlink("/proc/self/ns/net"))
        routes = self.exec_in_realm(["cat", "/proc/net/route"])["stdout"].splitlines()[1:]
        self.assertTrue(any(line.split()[1] == "00000000" for line in routes if line.split()),
                        f"no default route in sandbox: {routes}")

        self.listener = socketlib.socket(socketlib.AF_INET, socketlib.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.setblocking(False)
        port = self.listener.getsockname()[1]
        result = self.exec_in_realm(
            ["bash", "-c", f"exec 3<>/dev/tcp/127.0.0.1/{port} && echo connected"]
        )
        self.assertNotIn("connected", result["stdout"])
        self.assertNotEqual(result["exit_code"], 0, result)
        try:
            conn, _ = self.listener.accept()
            conn.close()
            self.fail("host loopback listener accepted a connection from the sandbox")
        except BlockingIOError:
            pass

    def find_fixture_window(self):
        windows = self.ok("windows", "windows", self.realm)["windows"]
        return next((w for w in windows if w["class"] == FIXTURE_CLASS), None)

    def check_window_capture_input(self):
        launched = self.ok("launched", "launch", self.realm, "--argv-json", json.dumps(FIXTURE_ARGV))
        self.assertEqual(sorted(launched), ["kind", "pid"])
        self.assertIsInstance(launched["pid"], int)
        self.assertGreater(launched["pid"], 1)

        window = wait_until(self.find_fixture_window, WINDOW_TIMEOUT_S)
        if window is None:
            self.fail("fixture window never appeared in the realm")
        self.assertEqual(sorted(window), ["address", "class", "height", "title", "width", "x", "y"])
        self.assertGreater(window["width"], 0)
        self.assertGreater(window["height"], 0)
        self.assertNotIn(FIXTURE_CLASS, [c.get("class") for c in host_clients().values()],
                         "fixture leaked onto the host compositor")

        captured = self.ok("captured", "capture", self.realm)
        self.assertEqual(sorted(captured), ["height", "kind", "png_path", "width"])
        png = Path(captured["png_path"])
        self.assertTrue(png.is_absolute(), png)
        self.assertTrue(png.resolve().is_relative_to(self.state_home.resolve()),
                        f"capture not under the state directory: {png}")
        self.assertFalse(png.resolve().is_relative_to(self.workspace.resolve()))
        self.assertEqual(png_size(png), (captured["width"], captured["height"]))
        self.assertGreater(captured["width"], 0)
        self.assertGreater(captured["height"], 0)

        cx = window["x"] + window["width"] // 2
        cy = window["y"] + window["height"] // 2
        self.assertEqual(self.ok("ack", "click", self.realm, str(cx), str(cy), "left"), {"kind": "ack"})
        self.assertEqual(self.ok("ack", "type", self.realm, "printf typed > typed.txt"), {"kind": "ack"})
        self.assertEqual(self.ok("ack", "key", self.realm, "Return"), {"kind": "ack"})
        typed = self.workspace / "typed.txt"
        self.assertTrue(wait_until(lambda: typed.exists() and typed.read_text() == "typed", OBSERVE_TIMEOUT_S),
                        "typed text had no observable effect")
        self.assertEqual(self.ok("ack", "key", self.realm, "l", "--modifier", "ctrl"), {"kind": "ack"})

    def assert_input_blocked(self):
        blocked = {"code": "input_blocked", "realm": self.realm}
        assert_error(self, self.cli("click", self.realm, "1", "1", "left"), blocked)
        assert_error(self, self.cli("type", self.realm, "rm -rf ~; printf leak > blocked.txt"), blocked)
        assert_error(self, self.cli("key", self.realm, "Return"), blocked)
        for op in ("exec", "launch"):
            result = self.cli(op, self.realm, "--argv-json", json.dumps(["sh", "-c", "printf x > blocked.txt"]))
            value = parse_json_stdout(self, result)
            self.assertEqual(result.returncode, 1, result.describe())
            self.assertIn(value, (
                {"error": blocked},
                {"error": {"code": "realm_not_ready", "realm": self.realm, "state": "paused"}},
            ))
        self.assertFalse((self.workspace / "blocked.txt").exists())

    def check_pause_and_takeover(self):
        for op in ("pause", "takeover"):
            with self.subTest(op=op):
                self.assertEqual(self.ok("ack", op, self.realm), {"kind": "ack"})
                status = self.status()
                self.assertEqual((status["state"], status["input_blocked"]), ("paused", True))
                self.assert_input_blocked()
                assert_error(self, self.cli(op, self.realm),
                             {"code": "invalid_transition", "from": "paused", "to": "paused"})
                self.assertEqual(self.ok("ack", "resume", self.realm), {"kind": "ack"})
                status = self.status()
                self.assertEqual((status["state"], status["input_blocked"]), ("ready", False))
                assert_error(self, self.cli("resume", self.realm),
                             {"code": "invalid_transition", "from": "ready", "to": "ready"})
                self.assertEqual(self.exec_in_realm(["true"])["exit_code"], 0)
        time.sleep(1)
        self.assertFalse((self.workspace / "blocked.txt").exists())


if __name__ == "__main__":
    unittest.main()
