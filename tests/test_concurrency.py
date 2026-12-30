"""Synthetic local tests for optional concurrency review."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import workflow_policy_audit as audit


FIXTURE = "on: [push]\npermissions: {}\nconcurrency:\n  group: Synthetic-Group\n  cancel-in-progress: true\njobs:\n  first:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    concurrency: synthetic-group\n    steps:\n      - run: echo synthetic\n  second:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    concurrency:\n      group: review-${{ github.ref }}\n      cancel-in-progress: ${{ inputs.synthetic }}\n    steps:\n      - run: echo synthetic\n"
BASE = """on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo synthetic
"""


class ConcurrencyTests(unittest.TestCase):
    def check(self, source=FIXTURE, selected=True):
        return audit.audit_document(audit.parse_workflow(source), "fixture.yml", review_concurrency=selected)

    def root(self, declaration):
        return BASE.replace("jobs:", "concurrency: " + declaration + "\njobs:")

    def test_default_and_opt_in_order(self):
        self.assertEqual(self.check(selected=False), [])
        found = self.check()
        self.assertEqual([f.code for f in found], ["CONC001", "CONC004", "CONC002", "CONC003"])
        self.assertEqual([f.location for f in found], [
            "workflow.concurrency.cancel-in-progress", "job[1].concurrency.group",
            "job[2].concurrency.cancel-in-progress", "job[2].concurrency.group"])

    def test_omission_and_valid_non_canceling_configurations(self):
        self.assertEqual(self.check(BASE), [])
        for value in ("synthetic", "{group: synthetic}", "{group: synthetic, cancel-in-progress: false}", "{group: synthetic, queue: max}"):
            self.assertEqual(self.check(self.root(value)), [])

    def test_selected_invalid_declarations(self):
        for value in ("null", "true", "12", "[]", "{}", "{group: null}", "{group: false}", "{group: ' '}",
                      "{group: x, cancel-in-progress: null}", "{group: x, cancel-in-progress: 'true'}",
                      "{group: x, cancel-in-progress: []}", "{group: x, queue: wrong}",
                      "{group: x, queue: max, cancel-in-progress: true}"):
            with self.subTest(value=value):
                self.assertEqual(self.check(self.root(value), selected=False), [])
                with self.assertRaises(audit.InputError):
                    self.check(self.root(value))

    def test_expression_group_interpolated_and_non_ascii(self):
        for group in ("'prefix-${{ github.ref }}'", "'${{ inputs.group }}'"):
            self.assertEqual([f.code for f in self.check(self.root(group))], ["CONC003"])
        self.assertEqual([f.code for f in self.check(self.root("'éclair'"))], ["CONC005"])

    def test_scope_and_reusable_callers(self):
        reusable = """on: [push]
permissions: {}
concurrency: shared
jobs:
  called:
    uses: example/example/.github/workflows/test.yml@""" + "a" * 40 + """
    concurrency: SHARED
"""
        self.assertEqual([f.code for f in self.check(reusable)], ["CONC004"])
        # The comparison state resets for each file/document.
        self.assertEqual(self.check(self.root("shared")), [])

    def test_case_insensitive_repeated_sibling_group(self):
        src = FIXTURE.replace("group: Synthetic-Group", "group: another").replace("group: review-${{ github.ref }}", "group: SYNTHETIC-GROUP").replace("cancel-in-progress: true", "cancel-in-progress: false").replace("cancel-in-progress: ${{ inputs.synthetic }}", "cancel-in-progress: false")
        self.assertEqual([f.code for f in self.check(src)], ["CONC004"])

    def test_cli_redaction_and_threshold(self):
        with tempfile.TemporaryDirectory() as root:
            d = Path(root) / ".github" / "workflows"
            d.mkdir(parents=True)
            path = d / "check.yml"
            path.write_text(FIXTURE, encoding="utf-8")
            for flags, expected in [
                ([], 0), (["--review-concurrency"], 0),
                (["--review-concurrency", "--fail-on", "warning"], 1)
            ]:
                stream = io.StringIO()
                with contextlib.redirect_stdout(stream):
                    self.assertEqual(audit.main([root, "--format", "json", *flags]), expected)
                raw = stream.getvalue()
                parsed = json.loads(raw)
                self.assertEqual(parsed["schema"], 1)
                self.assertEqual(parsed["exit_code"], expected)
                self.assertNotIn("Synthetic-Group", raw)
                self.assertNotIn("synthetic-group", raw)
                self.assertNotIn("inputs.synthetic", raw)
            path.write_text(self.root("{group: x, queue: sensitive_marker}"), encoding="utf-8")
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream):
                self.assertEqual(audit.main([root, "--format", "json", "--review-concurrency"]), 2)
            self.assertNotIn("sensitive_marker", stream.getvalue())


if __name__ == "__main__":
    unittest.main()
