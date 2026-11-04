"""The one mode resolver: Rust by default, HYDRALYSIS_IMPL=python as the fallback, one notice and no exception when the extension
cannot serve. Child processes start with a clean view of the variables, as a fresh `hydralysis` would."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hydralysis import _mode, durable, mcp_launch, rust_frida

REPOSITORY = Path(__file__).resolve().parent.parent
SOURCE = REPOSITORY / "src"
SWITCHES = ("HYDRALYSIS_IMPL", "HYDRALYSIS_NATIVE", "HYDRALYSIS_MCP", "RUSTICRE_MCP")


def child(code: str, path=SOURCE, **variables) -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items() if key not in SWITCHES}
    env.update(variables, PYTHONPATH=str(path))
    return subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120, check=False)


REPORT = "import hydralysis.durable, hydralysis._mode as m; print(m.mode())"


class Requested(unittest.TestCase):
    def test_the_values(self):
        for env, want in (({}, "rust"), ({"HYDRALYSIS_IMPL": ""}, "rust"), ({"HYDRALYSIS_IMPL": "auto"}, "rust"),
                          ({"HYDRALYSIS_IMPL": " RUST "}, "rust"), ({"HYDRALYSIS_IMPL": "python"}, "python"),
                          ({"HYDRALYSIS_IMPL": "Python"}, "python"), ({"HYDRALYSIS_IMPL": "something"}, "python"),
                          ({"HYDRALYSIS_NATIVE": "0"}, "python"), ({"HYDRALYSIS_NATIVE": "1"}, "rust"),
                          ({"HYDRALYSIS_IMPL": "rust", "HYDRALYSIS_NATIVE": "0"}, "python")):
            self.assertEqual(_mode.requested(env), want, env)

    def test_the_mcp_server_follows_the_mode_unless_named(self):
        for env, want in (({}, "auto"), ({"HYDRALYSIS_IMPL": "python"}, "python"), ({"HYDRALYSIS_MCP": "python"}, "python"),
                          ({"HYDRALYSIS_MCP": "native", "HYDRALYSIS_IMPL": "python"}, "native"),
                          ({"RUSTICRE_MCP": "native"}, "native"), ({"HYDRALYSIS_MCP": "other"}, "auto")):
            self.assertEqual(mcp_launch.mode(env), want, env)

    def test_no_module_reads_the_switches_itself(self):
        reads = re.compile(r"environ[^\n]*HYDRALYSIS_(IMPL|NATIVE|MCP\b)|environ[^\n]*RUSTICRE_MCP|HYDRALYSIS_RS_DIR|HYDRALYSIS_RT_PYD|"
                           r"import hydralysis_(native|rs|rt)|from hydralysis_(native|rs|rt)")
        found = [path.name for path in (SOURCE / "hydralysis").rglob("*.py")
                 if path.name != "_mode.py" and reads.search(path.read_text(encoding="utf-8"))]
        self.assertEqual(found, [])


class Fallback(unittest.TestCase):
    """A copy of the package without a usable extension: no ImportError anywhere, Python answers, one notice."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.bare = Path(cls.folder.name) / "bare"
        target = cls.bare / "hydralysis"
        target.mkdir(parents=True)
        for path in (SOURCE / "hydralysis").glob("*.py"):
            (target / path.name).write_bytes(path.read_bytes())

    def test_a_missing_extension_falls_back_with_one_notice(self):
        for variables in ({}, {"HYDRALYSIS_IMPL": "rust"}):
            done = child("import hydralysis.durable, hydralysis.evidence, hydralysis.storelog, hydralysis.lineage,"
                         "hydralysis._mode as m; m.mode(); print(m.mode(), hydralysis.durable.atomic_write.__module__)",
                         path=self.bare, **variables)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(done.stdout.split(), ["python", "hydralysis.durable"])
            self.assertEqual(done.stderr.count("using the Python implementation"), 1, done.stderr)

    def test_a_forced_python_says_nothing(self):
        done = child(REPORT, path=self.bare, HYDRALYSIS_IMPL="python")
        self.assertEqual((done.returncode, done.stdout.strip(), done.stderr), (0, "python", ""))

    def test_a_stale_stamp_is_not_used(self):
        target = self.bare.parent / "stale" / "hydralysis"
        target.mkdir(parents=True)
        for path in (self.bare / "hydralysis").glob("*.py"):
            (target / path.name).write_bytes(path.read_bytes())
        (target / "_native.py").write_text('STAMP = "0.0.0-other"\n', encoding="utf-8")
        done = child(REPORT, path=target.parent)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "python"), done.stderr)
        self.assertIn("stamped 0.0.0-other", done.stderr)
        self.assertEqual(done.stderr.count("\n"), 1)

    def test_the_report_names_the_reason(self):
        done = child("import json, hydralysis._mode as m; print(json.dumps(m.report()))", path=self.bare)
        report = json.loads(done.stdout)
        self.assertEqual(report["mode"], "python")
        self.assertIn("not available", report["reason"])
        self.assertIsNone(report["extension"])
        self.assertIsNone(report["agent_dll"])


@unittest.skipIf(_mode.native() is None, "the extension is not built (python tools/build_native.py)")
class WithTheExtension(unittest.TestCase):
    def test_rust_is_the_default_and_python_the_override(self):
        self.assertEqual(child(REPORT).stdout.strip(), "rust")
        self.assertEqual(child(REPORT, HYDRALYSIS_IMPL="python").stdout.strip(), "python")

    def test_python_mode_does_not_load_the_extension(self):
        code = "import sys, hydralysis.durable, hydralysis.engine_client, hydralysis.trace_pump; print('hydralysis._native' in sys.modules)"
        self.assertEqual(child(code, HYDRALYSIS_IMPL="python").stdout.strip(), "False")
        self.assertEqual(child(code).stdout.strip(), "True")

    def test_the_stamp_is_the_package_version(self):
        self.assertEqual(_mode.native().STAMP, __import__("hydralysis").__version__)

    def test_one_extension_with_the_three_surfaces(self):
        module = _mode.native()
        self.assertEqual(module.__name__, "hydralysis._native")
        for surface, name in ((module, "frame_lines"), (module.rs, "canonical"), (module.rt, "RtSession")):
            self.assertTrue(hasattr(surface, name), name)
        self.assertEqual(module.rt.RtSession.__module__, "hydralysis._native.rt")


class TheMatrixRunsWhatItAsked(unittest.TestCase):
    """CI and tools/run_tests.py --mode set this, so a broken build cannot pass as a Rust run while Python answers."""

    @unittest.skipUnless(os.environ.get("HYDRALYSIS_EXPECT_MODE"), "not a matrix run")
    def test_the_mode(self):
        self.assertEqual(_mode.mode(), os.environ["HYDRALYSIS_EXPECT_MODE"], _mode.why_not_rust())

    def test_durable_is_routed_by_the_mode(self):
        rust = _mode.rust()
        self.assertEqual(durable.atomic_write.__module__ != "hydralysis.durable", rust)


class Entry(unittest.TestCase):
    def test_the_mcp_launcher_does_not_import_the_command_line(self):
        code = "import sys, hydralysis._entry, hydralysis.mcp_launch; print([m for m in ('hydralysis.cli', 'hydralysis.api', 'hydralysis._native') if m in sys.modules])"
        self.assertEqual(child(code).stdout.strip(), "[]")

    def test_other_commands_reach_the_command_line(self):
        done = child("import hydralysis._entry as e, sys; sys.exit(e.main(['tools']))", HYDRALYSIS_IMPL="python")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("fingerprint", done.stdout)


class ThirtyTwoBit(unittest.TestCase):
    """The Rust agent is x64 only: 32-bit targets go to the optional Frida binding, or are refused with the reason."""

    def image(self, machine: int) -> Path:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "target.exe"
        path.write_bytes(b"MZ" + b"\0" * 58 + (64).to_bytes(4, "little") + b"PE\0\0" + machine.to_bytes(2, "little") + b"\0" * 64)
        return path

    def device(self, frida_module) -> rust_frida.RustDevice:
        with patch.object(rust_frida, "_load_rt", return_value=object()):
            device = rust_frida.RustDevice()
        return device

    def test_the_machine_is_read_from_the_image(self):
        self.assertTrue(rust_frida.is_32bit_image(self.image(0x14C)))
        self.assertFalse(rust_frida.is_32bit_image(self.image(0x8664)))
        self.assertFalse(rust_frida.is_32bit_image(self.image(0x14C).with_name("absent.exe")))

    def test_a_32_bit_spawn_goes_to_frida(self):
        class FakeDevice:
            calls: list = []

            def spawn(self, argv, envp=None, cwd=None, **options):
                self.calls.append(("spawn", argv[0]))
                return 77

            def attach(self, pid):
                self.calls.append(("attach", pid))
                return "frida-session"

            def resume(self, pid):
                self.calls.append(("resume", pid))

        fake = type("frida", (), {"get_local_device": staticmethod(FakeDevice)})
        device = self.device(fake)
        target = str(self.image(0x14C))
        with patch.dict(sys.modules, {"frida": fake}):
            self.assertEqual(device.spawn([target]), 77)
            self.assertEqual(device.attach(77), "frida-session")
            device.resume(77)
        self.assertEqual(FakeDevice.calls, [("spawn", target), ("attach", 77), ("resume", 77)])

    def test_without_frida_a_32_bit_target_is_refused_with_the_reason(self):
        device = self.device(None)
        with patch.dict(sys.modules, {"frida": None}), self.assertRaisesRegex(RuntimeError, "32-bit"):
            device.spawn([str(self.image(0x14C))])


if __name__ == "__main__":
    unittest.main()
