"""Exercise the real gate with controlled Cargo exits in a disposable checkout."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


GATE = Path(__file__).resolve().parents[1] / "byte-gate.sh"


class ByteGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pnp-byte-gate-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "ci").mkdir()
        shutil.copyfile(GATE, self.root / "ci/byte-gate.sh")
        self.golden = self.root / "rust/crates/test/pnp-conformance/goldens/proofs.txt"
        self.golden.parent.mkdir(parents=True)
        self.golden.write_text("committed proof\n")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Gate Test", "-c", "user.email=gate@example.invalid",
                 "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                 "commit", "-qm", "fixture")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        cargo = self.bin / "cargo"
        cargo.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
import sys
counter = Path(os.environ['PNP_TEST_COUNTER'])
stage = int(counter.read_text()) + 1
counter.write_text(str(stage))
if stage == int(os.environ.get('PNP_TEST_FAIL_STAGE', '0')):
    # A killed Cargo may leave no recognizable test/error summary at all.
    print('diagnostic from failed cargo stage', stage)
    sys.exit(int(os.environ['PNP_TEST_EXIT']))
if os.environ.get('PNP_TEST_QUIET') != '1':
    print('test result: ok. 1 passed; 0 failed; 0 ignored')
""")
        cargo.chmod(0o755)
        self.counter = self.root / "counter"

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, check=True,
                              capture_output=True, text=True)

    def run_gate(self, **overrides):
        self.counter.write_text("0")
        env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                   PNP_TEST_COUNTER=str(self.counter), PNP_TEST_FAIL_STAGE="0",
                   PNP_TEST_QUIET="0")
        env.update(overrides)
        return subprocess.run(["bash", "ci/byte-gate.sh"], cwd=self.root, env=env,
                              capture_output=True, text=True)

    def test_each_cargo_failure_is_fatal_and_prints_its_log(self):
        for stage in (1, 2, 3):
            for status in (1, 101, 137):
                with self.subTest(stage=stage, status=status):
                    result = self.run_gate(PNP_TEST_FAIL_STAGE=str(stage),
                                           PNP_TEST_EXIT=str(status))
                    self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                    self.assertIn("diagnostic from failed cargo stage", result.stdout)
                    self.assertNotIn("byte gate: ok", result.stdout)
                    self.assertEqual(int(self.counter.read_text()), stage)

    def test_success_does_not_depend_on_grep_matching(self):
        for quiet in ("0", "1"):
            with self.subTest(quiet=quiet):
                result = self.run_gate(PNP_TEST_QUIET=quiet)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.counter.read_text(), "3")
                self.assertIn("byte gate: ok", result.stdout)

    def test_unstaged_golden_change_is_rejected(self):
        self.golden.write_text("changed proof\n")
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("goldens MOVED", result.stdout)

    def test_staged_golden_change_is_rejected(self):
        self.golden.write_text("changed proof\n")
        self.git("add", str(self.golden))
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("goldens MOVED", result.stdout)


if __name__ == "__main__":
    unittest.main()
