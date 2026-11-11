"""Annotation bundles (`type_edit kind=export_bundle` / `import_bundle`) through `hydralysis.exe`, against Python's recorded answers.

At b8dd152 the Python package had `annotations.export_bundle` and `annotations.import_bundle`, but no tool, command or client
reached them: `ghidra_query type_edit` validated `options.kind` against its edit kinds first (`analysis.validate_options`), and
the help listed both kinds as planned. A caller of the Python server or CLI got the refusal recorded here, and so does a caller of
the executable. The two library functions were deleted with the package (tests/REMOVED.md); this module holds the executable to
Python's answer on the tool surface, on a world with an engine ready, so the refusal is the kind's and not the engine's.
"""

from __future__ import annotations

import json
import unittest

from recordings import Recording
from test_views_native import ViewWorld

KINDS = ("export_bundle", "import_bundle")
EXTRAS = ({}, {"path": "x.hydralysis-annot.json"}, {"view": "one", "path": "x.hydralysis-annot.json"},
          {"bundle": "x.hydralysis-annot.json", "apply": True, "view": "one", "expect_revision": 0})


class BundleKinds(ViewWorld):
    def test_the_bundle_kinds_are_refused_as_python_refused_them(self):
        recording = Recording(self)
        for kind in KINDS:
            for extra in EXTRAS:
                options = {"kind": kind, "source": "cited test evidence", **extra}
                with self.subTest(options=options):
                    reply = self.host.call("ghidra_query", {"target": "owned", "action": "type_edit", "options": options})
                    expected = recording.reference(json.dumps(options, sort_keys=True))
                    self.assertTrue(reply.get("isError"), reply)
                    self.assertEqual(expected, reply["content"][0]["text"])

    def test_a_refused_bundle_kind_changes_nothing(self):
        self.edit("Kept", view="one")
        before = self.status("one")
        for kind in KINDS:
            reply = self.host.call("ghidra_query", {"target": "owned", "action": "type_edit",
                                                    "options": {"kind": kind, "source": "s", "view": "one"}})
            self.assertTrue(reply.get("isError"), reply)
        self.assertEqual(before["overlays"]["revision"], self.status("one")["overlays"]["revision"])
        self.assertEqual("Kept", self.name_of(view="one"))


if __name__ == "__main__":
    unittest.main()
