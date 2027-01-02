"""Synthetic source identifiers and bounded local evidence tests."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import workflow_policy_audit as audit

BASE = """on: push
permissions: {}
jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo synthetic
        id: local_marker
      - run: echo synthetic
        id: local_marker
"""
SCRIPT = Path(audit.__file__).resolve()


class StepIdentifierTests(unittest.TestCase):
    def check(self, source=BASE, **kwargs):
        return audit.audit_document(audit.parse_workflow(source), "synthetic.yml", **kwargs)

    def test_opt_in_duplicate_and_redaction(self):
        self.assertEqual(self.check(), [])
        results = self.check(review_step_identifiers=True)
        self.assertEqual([(f.level, f.code, f.location) for f in results],
                         [("error", "STEPID001", "job[1].step[2].id")])
        self.assertNotIn("local_marker", str(results))

    def test_distinct_case_and_other_job_scope(self):
        source = BASE.rsplit("local_marker", 1)[0] + "LOCAL_MARKER\n"
        self.assertEqual(self.check(source, review_step_identifiers=True), [])
        source = BASE.rsplit("      - run:", 1)[0] + """  other:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo synthetic
        id: local_marker
"""
        self.assertEqual(self.check(source, review_step_identifiers=True), [])

    def test_selected_malformed_identifier(self):
        for value in ("null", "true", "[]", "23", "''", "'two words'", "'1marker'"):
            with self.subTest(value=value), self.assertRaises(audit.InputError):
                self.check(BASE.replace("id: local_marker", "id: " + value),
                           review_step_identifiers=True)

    def test_empty_or_non_string_run_is_incomplete_without_opt_in(self):
        for value in ("null", "false", "[]", "3", "''", "'   '"):
            with self.subTest(value=value), self.assertRaises(audit.InputError):
                self.check(BASE.replace("run: echo synthetic", "run: " + value))
        self.assertEqual(self.check(BASE.replace("run: echo synthetic", "run: |\n          echo synthetic")), [])


class EvidenceCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.directory = self.root / ".github/workflows"
        self.directory.mkdir(parents=True)

    def run_cli(self, *args, text=False):
        command = [sys.executable, str(SCRIPT), str(self.root), *args]
        if not text:
            command += ["--format", "json"]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(result.stderr, "")
        return result.returncode, result.stdout if text else json.loads(result.stdout)

    def test_exact_bytes_and_optional_contract(self):
        raw = b"\xef\xbb\xbf" + BASE.encode().replace(b"\n", b"\r\n")
        (self.directory / "valid.yml").write_bytes(raw)
        code, default = self.run_cli()
        self.assertEqual((code, default["schema"]), (0, 1))
        self.assertNotIn("evidence", default)
        code, report = self.run_cli("--include-evidence", "--review-step-identifiers")
        self.assertEqual((code, report["schema"]), (1, 2))
        self.assertEqual(report["evidence"]["audited"], 1)
        self.assertEqual(report["evidence"]["files"], [{
            "file": ".github/workflows/valid.yml", "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(), "status": "audited"}])
        self.assertNotIn("local_marker", json.dumps(report))
        self.assertEqual(self.run_cli("--include-evidence", "--review-step-identifiers")[1], report)

    def test_incomplete_evidence_does_not_claim_compliance(self):
        (self.directory / "a.yml").write_bytes(b"\xff")
        (self.directory / "b.yml").write_text(BASE, encoding="utf-8")
        code, report = self.run_cli("--include-evidence")
        self.assertEqual(code, 2)
        e = report["evidence"]
        self.assertEqual((e["discovered"], e["audited"], e["not_audited"]), (2, 1, 1))
        self.assertEqual([row["status"] for row in e["files"]], ["input_error", "audited"])

    def test_text_evidence_and_missing_directory(self):
        (self.directory / "valid.yml").write_text(BASE, encoding="utf-8")
        code, output = self.run_cli("--include-evidence", text=True)
        self.assertEqual(code, 0)
        self.assertIn("1/1 candidates audited", output)
        self.assertNotIn("local_marker", output)
        (self.directory / "valid.yml").unlink()
        code, report = self.run_cli("--include-evidence")
        self.assertEqual(code, 2)
        self.assertEqual(report["evidence"]["files"], [])


if __name__ == "__main__":
    unittest.main()
