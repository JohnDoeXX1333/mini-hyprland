"""Black-box CLI contract tests for `mini-hypr`.

These tests need no daemon and no Hyprland. Every request here is invalid, so
the CLI must reject it locally, before it touches the socket. The socket path
points into a fresh temporary directory and must never be created.

Frozen CLI shape (see README.md):

    mini-hypr [--json] [--socket PATH] <subcommand> ...

With `--json`, stdout is exactly one JSON object: the protocol `outcome`
(`{"ok": {...}}` or `{"error": {...}}`). Exit code 0 means `ok`, 1 means an
`error` outcome, 2 means a command-line usage error.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BINARY_MISSING_MARKER = "MINI_HYPR_BINARY_MISSING"
CLI_TIMEOUT_S = 10

SUBCOMMANDS = (
    "daemon",
    "probe",
    "list",
    "status",
    "create",
    "exec",
    "launch",
    "windows",
    "capture",
    "click",
    "type",
    "key",
    "pause",
    "resume",
    "takeover",
    "stop",
)

PROTOCOL_ERROR_CODES = frozenset(
    {
        "unsupported_version",
        "malformed",
        "frame_too_large",
        "invalid_realm_id",
        "invalid_request",
        "realm_not_found",
        "realm_already_exists",
        "realm_limit_reached",
        "invalid_transition",
        "realm_not_ready",
        "input_blocked",
        "feature_unavailable",
        "internal",
    }
)

EXIT_OK = 0
EXIT_ERROR_OUTCOME = 1
EXIT_USAGE = 2


def binary_path() -> Path:
    override = os.environ.get("MINI_HYPR_BIN")
    if override:
        return Path(override).resolve()
    return REPO_ROOT / "target" / "debug" / "mini-hypr"


def require_binary(test: unittest.TestCase) -> Path:
    path = binary_path()
    if not (path.is_file() and os.access(path, os.X_OK)):
        raise test.failureException(f"{BINARY_MISSING_MARKER}: no executable at {path}")
    return path


class CliResult:
    def __init__(self, proc: subprocess.CompletedProcess):
        self.returncode = proc.returncode
        self.stdout = proc.stdout
        self.stderr = proc.stderr

    def describe(self) -> str:
        return (
            f"exit={self.returncode}\n--- stdout ---\n{self.stdout}"
            f"\n--- stderr ---\n{self.stderr}"
        )


def run_cli(test, args, *, socket, env=None, timeout=CLI_TIMEOUT_S, json_mode=True):
    """Run the CLI with global flags placed before the subcommand."""
    binary = require_binary(test)
    argv = [str(binary)]
    if json_mode:
        argv.append("--json")
    if socket is not None:
        argv += ["--socket", str(socket)]
    argv += list(args)
    proc = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    return CliResult(proc)


def parse_json_stdout(test, result: CliResult):
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise test.failureException(
            f"stdout is not a single JSON document ({exc})\n{result.describe()}"
        ) from exc
    test.assertIsInstance(value, dict, result.describe())
    return value


def assert_error(test, result: CliResult, expected_error: dict):
    test.assertEqual(result.returncode, EXIT_ERROR_OUTCOME, result.describe())
    test.assertEqual(
        parse_json_stdout(test, result), {"error": expected_error}, result.describe()
    )


def assert_ok(test, result: CliResult, kind: str) -> dict:
    test.assertEqual(result.returncode, EXIT_OK, result.describe())
    value = parse_json_stdout(test, result)
    test.assertEqual(list(value.keys()), ["ok"], result.describe())
    test.assertEqual(value["ok"].get("kind"), kind, result.describe())
    return value["ok"]


class IsolatedCliCase(unittest.TestCase):
    """Gives each test a private socket path, state dir and runtime dir."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mini-hypr-contract-"))
        self.socket = self.tmp / "run" / "mini-hypr.sock"
        self.workspace = self.tmp / "workspace"
        self.workspace.mkdir()
        runtime = self.tmp / "xdg-runtime"
        runtime.mkdir(mode=0o700)
        self.env = dict(os.environ)
        self.env.update(
            {
                "XDG_RUNTIME_DIR": str(runtime),
                "XDG_STATE_HOME": str(self.tmp / "xdg-state"),
                "XDG_CONFIG_HOME": str(self.tmp / "xdg-config"),
                "XDG_DATA_HOME": str(self.tmp / "xdg-data"),
            }
        )
        for name in ("WAYLAND_DISPLAY", "HYPRLAND_INSTANCE_SIGNATURE", "DISPLAY"):
            self.env.pop(name, None)

    def tearDown(self):
        try:
            self.assertFalse(
                self.socket.exists(),
                "local validation failure must not create or bind the daemon socket",
            )
        finally:
            shutil.rmtree(self.tmp, ignore_errors=True)

    def cli(self, *args, json_mode=True):
        return run_cli(self, args, socket=self.socket, env=self.env, json_mode=json_mode)


class HelpContract(IsolatedCliCase):
    def test_top_level_help_lists_every_subcommand_and_global_flags(self):
        result = self.cli("--help", json_mode=False)
        self.assertEqual(result.returncode, EXIT_OK, result.describe())
        for name in SUBCOMMANDS:
            with self.subTest(subcommand=name):
                self.assertRegex(
                    result.stdout,
                    re.compile(rf"^\s+{re.escape(name)}(\s|$)", re.MULTILINE),
                    result.describe(),
                )
        self.assertIn("--json", result.stdout, result.describe())
        self.assertIn("--socket", result.stdout, result.describe())

    def test_each_subcommand_has_help(self):
        for name in SUBCOMMANDS:
            with self.subTest(subcommand=name):
                result = self.cli(name, "--help", json_mode=False)
                self.assertEqual(result.returncode, EXIT_OK, result.describe())
                self.assertNotEqual(result.stdout.strip(), "", result.describe())

    def test_subcommand_help_documents_frozen_flags(self):
        expected = {
            "create": ["--workspace"],
            "exec": ["--argv-json"],
            "launch": ["--argv-json"],
            "key": ["--modifier"],
        }
        for name, flags in expected.items():
            result = self.cli(name, "--help", json_mode=False)
            self.assertEqual(result.returncode, EXIT_OK, result.describe())
            for flag in flags:
                with self.subTest(subcommand=name, flag=flag):
                    self.assertIn(flag, result.stdout, result.describe())


SHELL_OPTION = re.compile(
    r"(?<![\w-])(--(shell|sh|bash|command|cmd|script|eval|shell-command|command-string)"
    r"|-c)(?![\w-])"
)


class NoShellStringContract(IsolatedCliCase):
    def test_help_offers_no_shell_string_option(self):
        for name in (None, "exec", "launch"):
            args = ["--help"] if name is None else [name, "--help"]
            with self.subTest(subcommand=name):
                result = self.cli(*args, json_mode=False)
                self.assertEqual(result.returncode, EXIT_OK, result.describe())
                self.assertIsNone(SHELL_OPTION.search(result.stdout), result.describe())

    def test_shell_string_flags_are_usage_errors(self):
        for name in ("exec", "launch"):
            for flag in ("--shell", "--command", "--cmd", "-c"):
                with self.subTest(subcommand=name, flag=flag):
                    result = self.cli(name, "dev", flag, "touch pwned")
                    self.assertEqual(result.returncode, EXIT_USAGE, result.describe())

    def test_positional_command_is_rejected(self):
        for name in ("exec", "launch"):
            for tail in (["touch", "pwned"], ["--", "touch", "pwned"]):
                with self.subTest(subcommand=name, tail=tail):
                    result = self.cli(name, "dev", "--argv-json", '["true"]', *tail)
                    self.assertEqual(result.returncode, EXIT_USAGE, result.describe())

    def test_argv_json_is_required(self):
        for name in ("exec", "launch"):
            with self.subTest(subcommand=name):
                result = self.cli(name, "dev")
                self.assertEqual(result.returncode, EXIT_USAGE, result.describe())

    def test_json_string_argv_is_malformed_not_split(self):
        for name in ("exec", "launch"):
            with self.subTest(subcommand=name):
                result = self.cli(name, "dev", "--argv-json", '"touch pwned"')
                self.assertEqual(result.returncode, EXIT_ERROR_OUTCOME, result.describe())
                value = parse_json_stdout(self, result)
                self.assertEqual(list(value.keys()), ["error"], result.describe())
                error = value["error"]
                self.assertEqual(sorted(error.keys()), ["code", "message"], result.describe())
                self.assertEqual(error["code"], "malformed", result.describe())
                self.assertIsInstance(error["message"], str)
                self.assertNotEqual(error["message"], "")
        self.assertFalse((self.tmp / "pwned").exists())
        self.assertFalse(Path("pwned").exists())


INVALID_REALM_IDS = (
    ("", "empty"),
    ("a" * 33, "too_long"),
    ("9lives", "invalid_start"),
    ("Dev", "invalid_start"),
    ("dev_box", "invalid_char"),
    ("dev.box", "invalid_char"),
    ("devbox-", "trailing_hyphen"),
    ("dev--box", "consecutive_hyphens"),
)


def realm_invocations(realm: str, workspace: Path):
    return {
        "status": ["status", realm],
        "create": ["create", realm, "--workspace", str(workspace)],
        "exec": ["exec", realm, "--argv-json", '["true"]'],
        "launch": ["launch", realm, "--argv-json", '["true"]'],
        "windows": ["windows", realm],
        "capture": ["capture", realm],
        "click": ["click", realm, "10", "20", "left"],
        "type": ["type", realm, "hello"],
        "key": ["key", realm, "Return"],
        "pause": ["pause", realm],
        "resume": ["resume", realm],
        "takeover": ["takeover", realm],
        "stop": ["stop", realm],
    }


class RealmIdContract(IsolatedCliCase):
    def test_every_invalid_realm_id_reason(self):
        for realm, reason in INVALID_REALM_IDS:
            with self.subTest(realm=realm, reason=reason):
                result = self.cli("status", realm)
                assert_error(self, result, {"code": "invalid_realm_id", "reason": reason})

    def test_every_realm_subcommand_rejects_invalid_id(self):
        for name, args in realm_invocations("9lives", self.workspace).items():
            with self.subTest(subcommand=name):
                result = self.cli(*args)
                assert_error(
                    self, result, {"code": "invalid_realm_id", "reason": "invalid_start"}
                )

    def test_boundary_length_id_is_not_rejected_as_invalid_id(self):
        # 32 bytes is valid, so the CLI must get past id validation and fail
        # later for a different reason (no daemon behind the socket).
        result = self.cli("status", "a" * 32)
        self.assertNotEqual(result.returncode, EXIT_OK, result.describe())
        self.assertNotEqual(result.returncode, EXIT_USAGE, result.describe())
        value = parse_json_stdout(self, result)
        self.assertEqual(list(value.keys()), ["error"], result.describe())
        self.assertIn(value["error"].get("code"), PROTOCOL_ERROR_CODES, result.describe())
        self.assertNotEqual(value["error"]["code"], "invalid_realm_id", result.describe())


def invalid_request(detail: dict) -> dict:
    return {"code": "invalid_request", "detail": detail}


class ExecArgvContract(IsolatedCliCase):
    CASES = (
        ("[]", {"reason": "empty_argv"}),
        ('[""]', {"reason": "empty_program"}),
        (json.dumps(["x"] * 257), {"reason": "too_many_args", "max": 256}),
        (json.dumps(["true", "a" * 4097]), {"reason": "arg_too_long", "index": 1, "max": 4096}),
        (json.dumps(["tr\x00ue"]), {"reason": "arg_contains_nul", "index": 0}),
        (json.dumps(["true", "ok", "b\x00d"]), {"reason": "arg_contains_nul", "index": 2}),
    )

    def test_invalid_argv_is_rejected_with_exact_detail(self):
        for name in ("exec", "launch"):
            for argv_json, detail in self.CASES:
                with self.subTest(subcommand=name, argv=argv_json[:40]):
                    result = self.cli(name, "dev", "--argv-json", argv_json)
                    assert_error(self, result, invalid_request(detail))

    def test_non_array_or_non_string_argv_is_malformed(self):
        for name in ("exec", "launch"):
            for argv_json in ('{"argv": ["true"]}', '["true", 1]', "[null]", "not json", "true"):
                with self.subTest(subcommand=name, argv=argv_json):
                    result = self.cli(name, "dev", "--argv-json", argv_json)
                    self.assertEqual(result.returncode, EXIT_ERROR_OUTCOME, result.describe())
                    value = parse_json_stdout(self, result)
                    self.assertEqual(list(value.keys()), ["error"], result.describe())
                    self.assertEqual(value["error"].get("code"), "malformed", result.describe())
                    self.assertEqual(
                        sorted(value["error"].keys()), ["code", "message"], result.describe()
                    )

    def test_realm_id_is_validated_before_argv(self):
        result = self.cli("exec", "Dev", "--argv-json", "[]")
        assert_error(self, result, {"code": "invalid_realm_id", "reason": "invalid_start"})


class InputArgumentContract(IsolatedCliCase):
    def test_click_coordinates_out_of_range(self):
        cases = (
            (["16384", "0"], {"reason": "out_of_range", "field": "x", "min": 0, "max": 16383, "actual": 16384}),
            (["0", "16384"], {"reason": "out_of_range", "field": "y", "min": 0, "max": 16383, "actual": 16384}),
        )
        for coords, detail in cases:
            with self.subTest(coords=coords):
                result = self.cli("click", "dev", *coords, "left")
                assert_error(self, result, invalid_request(detail))

    def test_click_rejects_unknown_button_as_usage_error(self):
        result = self.cli("click", "dev", "1", "1", "top")
        self.assertEqual(result.returncode, EXIT_USAGE, result.describe())

    def test_type_text_validation(self):
        cases = (
            ("", {"reason": "text_empty"}),
            ("a" * 4097, {"reason": "text_too_long", "max": 4096}),
        )
        for text, detail in cases:
            with self.subTest(length=len(text)):
                result = self.cli("type", "dev", text)
                assert_error(self, result, invalid_request(detail))

    def test_key_validation(self):
        for key in ("Return!", "a" * 33, "", "semi colon"):
            with self.subTest(key=key):
                result = self.cli("key", "dev", key)
                assert_error(self, result, invalid_request({"reason": "invalid_key", "key": key}))

    def test_duplicate_modifier(self):
        result = self.cli("key", "dev", "l", "--modifier", "ctrl", "--modifier", "ctrl")
        assert_error(
            self, result, invalid_request({"reason": "duplicate_modifier", "modifier": "ctrl"})
        )

    def test_unknown_modifier_is_usage_error(self):
        result = self.cli("key", "dev", "l", "--modifier", "hyper")
        self.assertEqual(result.returncode, EXIT_USAGE, result.describe())


class DaemonUnavailableContract(IsolatedCliCase):
    def test_valid_request_without_daemon_is_json_error(self):
        result = self.cli("list")
        self.assertEqual(result.returncode, EXIT_ERROR_OUTCOME, result.describe())
        value = parse_json_stdout(self, result)
        self.assertEqual(list(value.keys()), ["error"], result.describe())
        self.assertIn(value["error"].get("code"), PROTOCOL_ERROR_CODES, result.describe())


if __name__ == "__main__":
    unittest.main()
