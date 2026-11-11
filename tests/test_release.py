"""Release preparation (Z14): version consistency, the changelog, the policy text and the release workflow.

Text checks only: nothing here tags, builds or publishes, and the workflow itself was never run. The workflow
checks parse release.yml into its steps (no YAML dependency) and assert on the commands a step really runs: a
command that is commented out, moved to another step, guarded by `if:`, allowed to fail or reordered fails them.
"""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path

from testlib import RELEASE

ROOT = Path(__file__).resolve().parent.parent
# The product's version: the executable's crate (native/hydralysis-mcp), which `hydralysis --version` prints.
VERSION = tomllib.loads((ROOT / "native" / "hydralysis-mcp" / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def workflow_steps(text: str) -> list[dict]:
    """The steps of release.yml's build job: name, uses, if, shell, continue-on-error, with, and run lines.

    Enough YAML for this file: a step starts with `- ` at the steps' indent; `run: |` collects the deeper lines.
    """
    lines = text.splitlines()
    build = next(i for i, line in enumerate(lines) if line == "  build:")
    start = next(i for i, line in enumerate(lines) if i > build and line.strip() == "steps:")
    steps: list[dict] = []
    item_indent = None
    i = start + 1
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        indent = len(line) - len(line.lstrip())
        if item_indent is None:
            item_indent = indent
        if indent < item_indent:
            break
        if indent == item_indent:
            if not line.lstrip().startswith("- "):
                break
            steps.append({"run": [], "with": {}})
            body = line.lstrip()[2:]
            key_indent = indent + 2
        else:
            body = line.strip()
        key, _, value = body.partition(":")
        key, value = key.strip(), value.strip()
        step = steps[-1]
        if indent > key_indent and step.get("_in") == "with":
            step["with"][key] = value
        elif key == "run" and value in ("|", "|-", ">"):
            i += 1
            while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > key_indent):
                step["run"].append(lines[i].strip())
                i += 1
            continue
        elif key == "run":
            step["run"].append(value)
        elif key == "with":
            step["_in"] = "with"
        else:
            step[key] = re.sub(r"\s+#.*$", "", value)
            step["_in"] = key
        i += 1
    return steps


def live(run: list[str]) -> list[str]:
    """The lines a shell executes: no blank lines, no comments."""
    return [line for line in run if line and not line.startswith("#")]


class VersionTests(unittest.TestCase):
    def test_the_executable_and_its_catalog_agree(self):
        catalog = json.loads(read("native/hydralysis-mcp/catalog.json"))
        self.assertEqual(catalog["version"], VERSION)

    def test_changelog_names_the_version_family(self):
        family = ".".join(VERSION.split(".")[:2])
        self.assertIn("(%s.0" % family, read("CHANGELOG.md"))


class ChangelogTests(unittest.TestCase):
    def test_carries_the_050_note(self):
        text = read("CHANGELOG.md")
        for needle in ("`saved`", "`overlay_save_debounce_s`", "`.sync.lock`", "`options.as`", "hydra.4"):
            self.assertIn(needle, text)

    def test_states_the_limits(self):
        text = read("CHANGELOG.md")
        for needle in ("Windows x64", "ReFS", "one-way upgrade", "restart"):
            self.assertIn(needle, text)

    def test_no_strong_claims_or_gui(self):
        for rel in ("CHANGELOG.md", "docs/versioning.md"):
            text = read(rel).lower()
            for banned in ("never corrupt", "never block", "any number of", " gui"):
                self.assertNotIn(banned, text, rel)


class VersioningTests(unittest.TestCase):
    def test_policy_sections(self):
        text = read("docs/versioning.md")
        for needle in ("What a version means", "Which release pins which engine", "Rolling back a pin",
                       "Upgrade and backup policy", "bump_hydra.py", "confirm_one_way_upgrade", "private"):
            self.assertIn(needle, text)

    def test_current_pin_is_in_the_table(self):
        self.assertIn(RELEASE, read("docs/versioning.md"))


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = read(".github/workflows/release.yml")

    def test_triggers_are_dispatch_and_tag_only(self):
        self.assertIn("workflow_dispatch:", self.text)
        self.assertIn('tags: ["v*"]', self.text)
        self.assertNotIn("pull_request", self.text)

    def step(self, name_prefix: str) -> tuple[int, dict]:
        steps = workflow_steps(self.text)
        found = [(i, st) for i, st in enumerate(steps) if st.get("name", "").startswith(name_prefix)]
        self.assertEqual(len(found), 1, name_prefix)
        return found[0]

    def assert_unconditional(self, step: dict) -> None:
        self.assertNotIn("if", step, step.get("name"))
        self.assertNotIn("continue-on-error", step, step.get("name"))
        for line in live(step["run"]):
            self.assertNotRegex(line, r"\|\|\s*(true|:)(\s|$)|set \+e", line)

    def test_no_step_may_fail_silently(self):
        self.assertNotIn("continue-on-error", self.text)

    def test_builds_the_executable_and_checksums(self):
        build_i, build = self.step("Build the single executable")
        self.assert_unconditional(build)
        self.assertEqual(live(build["run"]), ["cargo xtask dist --out dist"])
        sums_i, sums = self.step("SHA256SUMS")
        self.assert_unconditional(sums)
        self.assertEqual(sums.get("shell"), "bash")  # bash -eo pipefail: a failing line fails the step
        self.assertEqual(live(sums["run"])[:2], ["cd dist", "sha256sum hydralysis.exe hydralysis.pdb > SHA256SUMS"])
        steps = workflow_steps(self.text)
        upload = [(i, st) for i, st in enumerate(steps) if st.get("uses", "").startswith("actions/upload-artifact@")]
        self.assertEqual(len(upload), 1)
        upload_i, upload_step = upload[0]
        # a dry run uploads the artifact; a tag push attaches the same files to the draft release instead
        self.assertEqual(upload_step.get("if"), "github.ref_type != 'tag'")
        self.assertEqual(upload_step["with"].get("path"), "dist/*")
        self.assertEqual(upload_step["with"].get("if-no-files-found"), "error")
        verify_i, _ = self.step("Verify the executable alone in an empty folder")
        self.assertLess(build_i, sums_i)
        self.assertLess(sums_i, upload_i)
        self.assertLess(build_i, verify_i)
        self.assertLess(verify_i, upload_i)  # nothing is attached before the executable was checked

    def test_no_python_package_is_built_or_installed(self):
        for banned in ("maturin", "build_wheel", "smoke_wheel", "pip install", "build_native", "*.whl"):
            self.assertNotIn(banned, self.text)

    def test_tag_must_equal_version(self):
        self.assertIn('"${GITHUB_REF_NAME}" != "v${version}"', self.text)

    def test_release_is_a_draft_on_tags_only(self):
        self.assertIn("--draft", self.text)
        self.assertIn("github.ref_type == 'tag'", self.text)
        self.assertNotIn("--latest", self.text)
        self.assertNotIn("gh repo edit", self.text)
        self.assertNotIn("visibility", self.text)

    def test_actions_are_pinned_by_sha(self):
        for line in self.text.splitlines():
            m = re.match(r"\s*(?:- )?uses:\s+(\S+)", line)
            if m and not m.group(1).startswith("./.github/workflows/"):   # a workflow of this repository, same commit
                self.assertRegex(m.group(1), r"@[0-9a-f]{40}$", line)

    def test_the_draft_body_is_this_versions_section_only(self):
        self.assertNotIn("--notes-file CHANGELOG.md", self.text)
        self.assertIn("awk -v h=\"## ${VERSION}\"", self.text)
        self.assertIn('--notes-file "$RUNNER_TEMP/notes.md"', self.text)

    def test_the_release_waits_for_the_unit_and_engine_jobs(self):
        # tests.yml runs unless .github/local-test-record.json covers this commit (only documents or workflows changed)
        self.assertRegex(self.text, r"\n  tests:\n    needs: local\n    if: needs\.local\.outputs\.tested != 'true'\n"
                                    r"    uses: \./\.github/workflows/tests\.yml\n")
        self.assertRegex(self.text, r"\n  build:\n    needs: \[local, tests\]\n")
        self.assertIn("needs.tests.result == 'success' || needs.tests.result == 'skipped'", self.text)
        self.assertIn(r"grep -v -E '\.md$|^\.github/'", self.text)
        tests = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
        self.assertIn("\n  workflow_call:\n", tests)
        self.assertRegex(tests, r"\n  unit:\n")
        self.assertRegex(tests, r"\n  engine:\n")

    def test_checks_the_executable_alone(self):
        # In an empty folder the built executable reports the tag version and `backend inspect` reports ready. The tag step is
        # the one that fails on a tag other than v<version> and exports VERSION.
        tag_i, tag = self.step("Tag matches the executable's version")
        self.assert_unconditional(tag)
        self.assertEqual(tag.get("shell"), "bash")
        tag_lines = live(tag["run"])
        self.assertTrue(any('"${GITHUB_REF_NAME}" != "v${version}"' in line for line in tag_lines))
        self.assertTrue(any("native/hydralysis-mcp/Cargo.toml" in line for line in tag_lines))
        self.assertIn('echo "VERSION=$version" >> "$GITHUB_ENV"', tag_lines)
        build_i, _ = self.step("Build the single executable")
        verify_i, verify = self.step("Verify the executable alone in an empty folder")
        self.assert_unconditional(verify)
        self.assertEqual(verify.get("shell"), "bash")
        self.assertLess(tag_i, verify_i)
        self.assertLess(build_i, verify_i)
        lines = live(verify["run"])
        expected = [
            ('cp dist/hydralysis.exe "$RUNNER_TEMP/fresh/"',),
            ('test "$(./hydralysis.exe --version)" = "hydralysis ${VERSION}"',),
            ("./hydralysis.exe backend inspect", "inspect.json"),
            ("python -c", "json.load(open('inspect.json'))", "assert r.get('ready') is True"),
        ]
        at = -1
        for parts in expected:
            hits = [n for n, line in enumerate(lines) if line.startswith(parts[0]) and all(p in line for p in parts[1:])]
            self.assertTrue(hits, parts)
            self.assertGreater(hits[0], at, parts)  # in this order
            at = hits[0]


if __name__ == "__main__":
    unittest.main()
