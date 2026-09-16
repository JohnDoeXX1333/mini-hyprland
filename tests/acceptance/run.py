#!/usr/bin/env python3
"""Run the mini-hypr acceptance suite and classify the result.

Verdicts (every failure is still printed in full):

  PASS          all tests passed; skips are listed.            exit 0
  EXPECTED-RED  the binary does not exist and every failure    exit 3
                is the missing-binary failure. Prints the
                MINI_HYPR_ACCEPTANCE_RED marker.
  FAIL          any other failure or error.                    exit 1
"""

import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from test_cli_contract import BINARY_MISSING_MARKER, binary_path  # noqa: E402

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_EXPECTED_RED = 3


def main() -> int:
    suite = unittest.defaultTestLoader.discover(str(HERE), pattern="test_*.py", top_level_dir=str(HERE))
    runner = unittest.TextTestRunner(verbosity=2, stream=sys.stderr)
    result = runner.run(suite)

    binary = binary_path()
    binary_exists = binary.is_file() and os.access(binary, os.X_OK)
    problems = [(test, text) for test, text in result.failures + result.errors]
    problems += [(test, "unexpected success") for test in result.unexpectedSuccesses]
    missing_binary = [text for _, text in problems if BINARY_MISSING_MARKER in text]
    other = len(problems) - len(missing_binary)

    print()
    print(f"binary: {binary} ({'present' if binary_exists else 'missing'})")
    print(f"live: MINI_HYPR_LIVE={os.environ.get('MINI_HYPR_LIVE', '<unset>')}")
    print(
        f"ran={result.testsRun} failures={len(result.failures)} errors={len(result.errors)} "
        f"skipped={len(result.skipped)} missing_binary={len(missing_binary)} other={other}"
    )
    for test, reason in result.skipped:
        print(f"SKIP {test.id()}: {reason}")

    if not problems and result.testsRun > 0:
        print("VERDICT: PASS")
        return EXIT_PASS
    if not binary_exists and problems and other == 0:
        print(
            f"MINI_HYPR_ACCEPTANCE_RED: {len(missing_binary)} test(s) fail only because "
            f"mini-hypr does not exist at {binary}"
        )
        print("VERDICT: EXPECTED-RED")
        return EXIT_EXPECTED_RED
    if result.testsRun == 0:
        print("no tests ran")
    print("VERDICT: FAIL")
    return EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
