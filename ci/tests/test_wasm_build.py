"""A failed real build script must never publish an artifact from an older run."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[2]


class WasmBuildTests(unittest.TestCase):
    def run_build(self, arm, status):
        with tempfile.TemporaryDirectory(prefix="pnp-wasm-build-") as tmp:
            root = Path(tmp)
            for name in ("scripts", "web/ext", "packages/core/src", "packages/web/src", "bin",
                         "rust/crates/test/pnp-conformance/goldens",
                         "target/wasm32-unknown-unknown/release"):
                (root / name).mkdir(parents=True)
            shutil.copyfile(REPO / "scripts/build-wasm.sh", root / "scripts/build-wasm.sh")
            # The build machine's path remaps and the check that no path of it
            # is left in a module are not what this test is about.
            remap = root / "scripts/path-remap.sh"
            remap.write_text("#!/bin/sh\nexit 0\n")
            remap.chmod(0o755)
            (root / "packages/scripts").mkdir(parents=True)
            (root / "packages/scripts/check-no-home-paths.mjs").write_text("// fixture\n")
            for name in ("pnp-loader.mjs", "pnp-ring.mjs", "sha256.mjs", "manifests.mjs"):
                (root / "packages/core/src" / name).write_text("// fixture\n")
            (root / "packages/web/src/gpu-agent.js").write_text("// fixture\n")
            (root / "rust/crates/test/pnp-conformance/goldens/proofs.txt").write_text("fixture\n")
            for name in ("pnp_wasm.wasm", "pnp_gpu_agent.wasm"):
                (root / "target/wasm32-unknown-unknown/release" / name).write_bytes(b"old artifact")
            commands = {
                "cargo": '#!/bin/sh\necho "    Compiling diagnostic hidden by filter"\nexit "$PNP_TEST_STATUS"\n',
                "rustup": '#!/bin/sh\ncase "$1" in component) echo rust-src;; *) echo wasm32-unknown-unknown;; esac\n',
                "rustc": '#!/bin/sh\necho "rustc fixture"\n',
                "clang": '#!/bin/sh\ncat >/dev/null\n',
                "llvm-ar": '#!/bin/sh\nexit 0\n',
                "wasm-bindgen": '#!/bin/sh\ntouch bindgen-ran web/out/pnp_gpu_agent_bg.wasm\n',
                "bc": '#!/bin/sh\ncat >/dev/null\necho 0\n',
            }
            for name, script in commands.items():
                p = root / "bin" / name
                p.write_text(script)
                p.chmod(0o755)
            env = dict(os.environ, PATH=str(root / "bin") + os.pathsep + os.environ["PATH"],
                       CC_wasm32_unknown_unknown=str(root / "bin/clang"),
                       AR_wasm32_unknown_unknown=str(root / "bin/llvm-ar"),
                       PNP_WASM_TARGET_DIR=str(root / "target"),
                       PNP_WASM_THREADS_TARGET_DIR=str(root / "target"),
                       PNP_TEST_STATUS=str(status))
            env.pop("PNP_WASM_OPT", None)
            result = subprocess.run(["bash", "scripts/build-wasm.sh", arm], cwd=root,
                                    env=env, input="", capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, status, result.stdout + result.stderr)
            published = [p for base in ("web/out", "web/ext")
                         for p in (root / base).glob("*.wasm")]
            if status:
                self.assertIn("diagnostic hidden by filter", result.stderr)
                self.assertEqual(published, [])
                self.assertFalse((root / "bindgen-ran").exists())
            else:
                self.assertTrue(published, result.stdout + result.stderr)

    def test_all_cargo_paths_reject_failed_build_with_stale_artifacts(self):
        for arm in ("host", "threads", "stand", "stand-threads", "gpu"):
            for status in (1, 101, 137):
                with self.subTest(arm=arm, status=status):
                    self.run_build(arm, status)

    def test_success_when_filter_has_no_output(self):
        for arm in ("host", "threads", "stand", "stand-threads", "gpu"):
            with self.subTest(arm=arm):
                self.run_build(arm, 0)


if __name__ == "__main__":
    unittest.main()
