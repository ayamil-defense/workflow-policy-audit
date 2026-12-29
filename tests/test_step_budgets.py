"""Offline, synthetic regression coverage for explicit per-step time budgets."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import workflow_policy_audit as audit


FIXTURE = "on: [push]\npermissions: {}\njobs:\n  local:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n    steps:\n      - run: echo synthetic\n      - run: echo synthetic\n        timeout-minutes: 16\n      - uses: example/example@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n        timeout-minutes: ${{ inputs.synthetic }}\n      - run: echo synthetic\n        timeout-minutes: 10\n"
CLEAN = """on: [push]
permissions: {}
jobs:
  local:
    runs-on: windows-latest
    timeout-minutes: 15
    steps:
      - run: echo synthetic
        timeout-minutes: 10
"""


class StepBudgetTests(unittest.TestCase):
    def review(self, source, **kwargs):
        return audit.audit_document(audit.parse_workflow(source), "synthetic.yml", **kwargs)

    def test_opt_in_and_locations(self):
        self.assertEqual(self.review(FIXTURE), [])
        found = self.review(FIXTURE, step_max_timeout=10)
        self.assertEqual([f.code for f in found], ["STEP001", "STEP002", "STEP004", "STEP003"])
        self.assertEqual([f.location for f in found], [
            "job[1].step[1].timeout-minutes", "job[1].step[2].timeout-minutes",
            "job[1].step[2].timeout-minutes", "job[1].step[3].timeout-minutes"])
        self.assertTrue(all(f.level == "warning" for f in found))

    def test_equal_bounds_and_uses(self):
        src = CLEAN.replace("timeout-minutes: 15", "timeout-minutes: 10")
        self.assertEqual(self.review(src, step_max_timeout=10), [])
        src = src.replace("run: echo synthetic", "uses: fake/fake@" + "a" * 40)
        self.assertEqual(self.review(src, step_max_timeout=10), [])

    def test_positive_360_boundary(self):
        src = CLEAN.replace("timeout-minutes: 15", "timeout-minutes: 360").replace("timeout-minutes: 10", "timeout-minutes: 360")
        self.assertEqual(self.review(src, max_timeout=360, step_max_timeout=360), [])

    def test_only_enclosing_literal_budget(self):
        found = self.review(CLEAN.replace("timeout-minutes: 15", "timeout-minutes: 5"), step_max_timeout=10)
        self.assertEqual([f.code for f in found], ["STEP004"])
        dyn = CLEAN.replace("timeout-minutes: 15", "timeout-minutes: ${{ inputs.synthetic_job }}")
        self.assertEqual([f.code for f in self.review(dyn, step_max_timeout=10)], ["TIME003"])

    def test_malformed_selected_values_and_default_unchanged(self):
        for value in ["null", "true", "0", "-1", "361", "2.5", "'10'", "{}", "[]", "'${{ '", "'${{ }}'", "sensitive_marker"]:
            with self.subTest(value=value):
                src = CLEAN.replace("timeout-minutes: 10", "timeout-minutes: " + value)
                self.assertEqual(self.review(src), [])
                with self.assertRaises(audit.InputError):
                    self.review(src, step_max_timeout=20)

    def test_reusable_caller_not_traversed(self):
        src = """on: [push]
permissions: {}
jobs:
  child:
    uses: fake/fake/.github/workflows/test.yml@""" + "a" * 40 + "\n"
        self.assertEqual(self.review(src, step_max_timeout=10), [])

    def test_cli_json_threshold_and_redaction(self):
        with tempfile.TemporaryDirectory() as root:
            d = Path(root) / ".github" / "workflows"
            d.mkdir(parents=True)
            (d / "check.yml").write_text(FIXTURE, encoding="utf-8")
            for flags, expected in [([], 0), (["--step-max-timeout", "10"], 0), (["--step-max-timeout", "10", "--fail-on", "warning"], 1)]:
                stream = io.StringIO()
                with contextlib.redirect_stdout(stream):
                    self.assertEqual(audit.main([root, "--format", "json", *flags]), expected)
                raw = stream.getvalue()
                result = json.loads(raw)
                self.assertEqual(result["schema"], 1)
                self.assertEqual(result["exit_code"], expected)
                self.assertNotIn("synthetic", raw)
            (d / "check.yml").write_text(CLEAN.replace("timeout-minutes: 10", "timeout-minutes: sensitive_marker"), encoding="utf-8")
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream):
                self.assertEqual(audit.main([root, "--format", "json", "--step-max-timeout", "10"]), 2)
            self.assertNotIn("sensitive_marker", stream.getvalue())

    def test_invalid_cli_bounds(self):
        for value in ("0", "361", "-1"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                audit.main(["unused", "--step-max-timeout", value])
            self.assertEqual(exc.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
