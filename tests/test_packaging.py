"""A release carries the product, not its tests: maturin builds the wheel from src/ and the extension crate, and the sdist leaves out
the crates' tests and test data. HYDRALYSIS_TEST_DIST names a folder with the built files (tools/build_wheel.py --out), which are then
checked themselves; CI's release job and tools/build_wheel.py run the same check."""

import os
import re
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_wheel  # noqa: E402


def pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


class ReleaseContents(unittest.TestCase):
    def test_the_build_backend_is_maturin_with_the_one_extension(self):
        config = pyproject()
        self.assertEqual(config["build-system"]["build-backend"], "maturin")
        maturin = config["tool"]["maturin"]
        self.assertEqual(maturin["python-source"], "src")
        self.assertEqual(maturin["module-name"], "hydralysis._native")
        self.assertEqual(maturin["manifest-path"], "native/Cargo.toml")

    def test_the_sdist_leaves_out_the_tests_and_test_data_of_the_crates(self):
        patterns = {(entry["path"], entry["format"]) for entry in pyproject()["tool"]["maturin"]["exclude"]}
        for path in ("rust/crates/*/tests/**", "native/**/tests/**", "**/tests.rs"):
            self.assertIn((path, "sdist"), patterns)

    def test_the_console_scripts_use_the_lean_entry(self):
        self.assertEqual(pyproject()["project"]["scripts"], {"hydralysis": "hydralysis._entry:main", "rusticre": "hydralysis._entry:main"})

    def test_the_wheel_is_built_from_src_only(self):
        self.assertEqual(pyproject()["tool"]["maturin"]["python-source"], "src")
        self.assertFalse((ROOT / "MANIFEST.in").exists())

    def test_no_package_module_lives_in_a_tests_directory(self):
        offenders = [str(p.relative_to(ROOT)) for p in (ROOT / "src").rglob("*") if "tests" in p.relative_to(ROOT / "src").parts]
        self.assertEqual(offenders, [])

    def test_the_extension_stamp_is_the_package_version(self):
        version = pyproject()["project"]["version"]
        crate = tomllib.loads((ROOT / "native" / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
        init = re.search(r'__version__ = "([^"]+)"', (ROOT / "src" / "hydralysis" / "__init__.py").read_text(encoding="utf-8")).group(1)
        host = tomllib.loads((ROOT / "native" / "hydralysis-mcp" / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
        self.assertEqual({version, crate, init, host}, {version})

    def test_one_workspace_one_lockfile(self):
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
        for member in ("rust/crates/*", "native", "native/hydralysis-mcp"):
            self.assertIn(member, manifest["members"])
        locks = [str(p.relative_to(ROOT)) for folder in ("native", "rust") for p in (ROOT / folder).rglob("Cargo.lock") if "target" not in p.parts]
        self.assertEqual(locks, [])
        self.assertTrue((ROOT / "Cargo.lock").is_file())

    def test_the_forbidden_names(self):
        bad = ["rust/crates/hy-static/tests/fixtures/a.exe", "native/vendor/x/src/tests.rs", "hydralysis/test_x.py", "tests/a.py",
               "rust/crates/hy-views/TESTMAP.md", "x/testdata/a", "hydralysis/__pycache__/a.pyc", "benchmarks/a.py", "hydralysis/bin/hy-recorder-worker.exe"]
        good = ["hydralysis/resources/scripts/RusticQuery.java", "hydralysis/resources/trace_schema/a.json", "hydralysis/bin/hy_agent_dll.dll",
                "rust/crates/hy-trace/src/latest.rs", "hydralysis/contest.py"]
        self.assertEqual(build_wheel.forbidden(bad + good), sorted(bad))


class SingleExecutable(unittest.TestCase):
    """The product is one file, hydralysis.exe (`cargo xtask dist`): the host crate's binary, both agent libraries embedded, a static C
    runtime, no Python on any path. tests/test_single_exe.py runs the built file from an empty folder."""

    def cargo(self) -> dict:
        return tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))

    def test_the_host_crate_builds_hydralysis_exe(self):
        host = tomllib.loads((ROOT / "native" / "hydralysis-mcp" / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual([entry["name"] for entry in host["bin"]], ["hydralysis"])
        self.assertIn("sha2", host["build-dependencies"])
        self.assertIn("HYDRALYSIS_EMBED_AGENTS", (ROOT / "native" / "hydralysis-mcp" / "build.rs").read_text(encoding="utf-8"))

    def test_the_c_runtime_is_static_and_no_cpu_is_assumed(self):
        config = tomllib.loads((ROOT / ".cargo" / "config.toml").read_text(encoding="utf-8"))
        for target in ("x86_64-pc-windows-msvc", "i686-pc-windows-msvc"):
            flags = config["target"][target]["rustflags"]
            self.assertIn("target-feature=+crt-static", flags)
            self.assertFalse([flag for flag in flags if "target-cpu" in flag], flags)
        self.assertNotIn("rustflags", config.get("build", {}))

    def test_every_image_is_linked_reproducibly(self):
        """No link time and no build folder in an image: a rebuild of the same sources gives the same bytes (the fixtures a
        recording names, the agent libraries whose hash is recorded, the product)."""
        config = tomllib.loads((ROOT / ".cargo" / "config.toml").read_text(encoding="utf-8"))
        for target in ("x86_64-pc-windows-msvc", "i686-pc-windows-msvc"):
            flags = config["target"][target]["rustflags"]
            for needed in ("link-arg=/Brepro", "link-arg=/PDBALTPATH:%_PDB%"):
                self.assertIn(needed, flags, target)

    def test_the_exe_profile(self):
        profile = self.cargo()["profile"]["exe"]
        self.assertEqual((profile["inherits"], profile["lto"], profile["codegen-units"], profile["opt-level"]), ("release", "fat", 1, 3))
        # On MSVC, strip would also drop the PDB; debug info goes to hydralysis.pdb and the image keeps only its name.
        self.assertEqual(profile["strip"], "none")
        self.assertNotIn(profile["debug"], (0, False, "none"))
        self.assertNotIn("panic", profile)
        host = self.cargo()["profile"]["exe"]["package"]["hydralysis-mcp"]
        self.assertEqual((host["opt-level"], host["strip"]), (3, "none"))

    def test_xtask_dist_is_the_build(self):
        self.assertEqual(tomllib.loads((ROOT / ".cargo" / "config.toml").read_text(encoding="utf-8"))["alias"]["xtask"], "run --locked -p xtask --")
        source = (ROOT / "rust" / "crates" / "xtask" / "src" / "main.rs").read_text(encoding="utf-8")
        for needed in ("i686-pc-windows-msvc", "HYDRALYSIS_EMBED_AGENTS", "/PDBALTPATH:%_PDB%", "hydralysis.pdb", "hydralysis.exe.sha256"):
            self.assertIn(needed, source)

    def test_the_product_resources_are_beside_the_host(self):
        resources = ROOT / "native" / "hydralysis-mcp" / "resources"
        for name in ("scripts/RusticQuery.java", "scripts/RusticSetup.java", "profiles/baseline_fixtures.toml", "trace_schema/event.schema.json"):
            self.assertTrue((resources / name).is_file(), name)
        for name in ("scripts", "trace_schema", "profiles/baseline_fixtures.toml"):
            self.assertFalse((ROOT / "src" / "hydralysis" / name).exists(), name)

    def test_no_host_source_starts_python(self):
        offenders = []
        for path in sorted((ROOT / "native" / "hydralysis-mcp" / "src").rglob("*.rs")):
            # Code only: a comment may say what is not read.
            text = "\n".join(line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("//"))
            for needle in ("HYDRALYSIS_PYTHON", 'Command::new("python', "Command::new(&python", "hydralysis.cli", "hydralysis.worker"):
                if needle in text:
                    offenders.append("%s: %s" % (path.relative_to(ROOT), needle))
        self.assertEqual(offenders, [])


@unittest.skipUnless(os.environ.get("HYDRALYSIS_TEST_DIST"), "HYDRALYSIS_TEST_DIST does not name built files")
class BuiltFiles(unittest.TestCase):
    def test_the_built_files(self):
        folder = Path(os.environ["HYDRALYSIS_TEST_DIST"])
        wheels, sdists = list(folder.glob("hydralysis-*.whl")), list(folder.glob("hydralysis-*.tar.gz"))
        self.assertTrue(wheels)
        self.assertTrue(sdists)
        for wheel in wheels:
            self.assertEqual(build_wheel.check_wheel(wheel), [])
        for sdist in sdists:
            self.assertEqual(build_wheel.check_sdist(sdist), [])


if __name__ == "__main__":
    unittest.main()
