import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import workflow_policy_audit as audit


CLEAN = """on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - run: echo test
"""


class ParserTests(unittest.TestCase):
    def test_on_key(self):
        self.assertIn("on", audit.parse_workflow(CLEAN))

    def test_duplicate_key(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow(CLEAN + "permissions: {}\n")

    def test_duplicates_nested(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow(CLEAN.replace("timeout-minutes: 15", "timeout-minutes: 15\n    timeout-minutes: 20"))

    def test_anchor_rejected(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow(CLEAN.replace("permissions: {}", "permissions: &p {}"))

    def test_explicit_tag_rejected(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow(CLEAN.replace("permissions: {}", "permissions: !!map {}"))

    def test_deep_data_rejected(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow(CLEAN + "extra: " + "[" * 50 + "0" + "]" * 50)

    def test_multiple_docs_rejected(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow(CLEAN + "---\n" + CLEAN)

    def test_invalid_yaml(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow("bad: [")

    def test_missing_jobs(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow("on: [push]\n")

    def test_empty_jobs(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow("on: [push]\njobs: {}\n")

    def test_null_event(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow(CLEAN.replace('on: [push]', 'on: null'))

    def test_event_limit(self):
        with patch.object(audit, 'MAX_EVENTS', 4):
            with self.assertRaises(audit.InputError):
                audit.parse_workflow(CLEAN)

    def test_missing_event(self):
        with self.assertRaises(audit.InputError):
            audit.parse_workflow(CLEAN.replace("on: [push]\n", ""))


class PolicyTests(unittest.TestCase):
    def check(self, source=CLEAN, **kwargs):
        return audit.audit_document(audit.parse_workflow(source), "test.yml", **kwargs)

    def test_clean(self):
        self.assertEqual(self.check(), [])

    def test_empty_permissions_inherited(self):
        self.assertEqual(self.check(), [])

    def test_explicit_job_override(self):
        self.assertEqual(self.check(CLEAN.replace("permissions: {}\n", "").replace("runs-on:", "permissions: {}\n    runs-on:")), [])

    def test_missing_permissions(self):
        self.assertEqual([f.code for f in self.check(CLEAN.replace("permissions: {}\n", ""))], ["PERM004"])

    def test_broad_write(self):
        self.assertEqual([f.code for f in self.check(CLEAN.replace("permissions: {}", "permissions: write-all"))], ["PERM001"])

    def test_broad_read(self):
        self.assertEqual([f.code for f in self.check(CLEAN.replace("permissions: {}", "permissions: read-all"))], ["PERM002"])

    def test_specific_write(self):
        self.assertEqual([f.code for f in self.check(CLEAN.replace("permissions: {}", "permissions: {contents: write}"))], ["PERM003"])

    def test_allowed_write(self):
        self.assertEqual(self.check(CLEAN.replace("permissions: {}", "permissions: {contents: write}"), allowed_write=["contents"]), [])

    def test_unknown_permission_value(self):
        with self.assertRaises(audit.InputError):
            self.check(CLEAN.replace("permissions: {}", "permissions: {contents: bogus}"))

    def test_no_timeout(self):
        self.assertEqual([f.code for f in self.check(CLEAN.replace("    timeout-minutes: 15\n", ""))], ["TIME001"])

    def test_timeout_off_policy(self):
        self.assertEqual([f.code for f in self.check(CLEAN, max_timeout=10)], ["TIME002"])

    def test_timeout_expression(self):
        self.assertEqual([f.code for f in self.check(CLEAN.replace("15", "${{ inputs.duration }}"))], ["TIME003"])

    def test_timeout_boolean_invalid(self):
        with self.assertRaises(audit.InputError):
            self.check(CLEAN.replace("15", "true"))

    def test_timeout_zero_invalid(self):
        with self.assertRaises(audit.InputError):
            self.check(CLEAN.replace("15", "0"))

    def test_remote_sha(self):
        self.assertEqual(self.check(CLEAN.replace("run: echo test", "uses: sample/action@" + "a" * 40)), [])

    def test_remote_ref_warning(self):
        self.assertEqual([f.code for f in self.check(CLEAN.replace("run: echo test", "uses: sample/action@v1"))], ["REF001"])

    def test_local_reference(self):
        self.assertEqual([f.code for f in self.check(CLEAN.replace("run: echo test", "uses: ./local"))], ["REF003"])

    def test_digest(self):
        self.assertEqual(self.check(CLEAN.replace("run: echo test", "uses: docker://example/image@sha256:" + "a" * 64)), [])

    def test_container_tag(self):
        self.assertEqual([f.code for f in self.check(CLEAN.replace("run: echo test", "uses: docker://example/image:tag"))], ["REF002"])

    def test_reusable_job(self):
        self.assertEqual(self.check("on: push\npermissions: {}\njobs:\n  call:\n    uses: demo/example/.github/workflows/test.yml@" + "b" * 40), [])

    def test_bad_job_structure(self):
        with self.assertRaises(audit.InputError):
            self.check("on: push\njobs: {call: {uses: './example', steps: []}}")

    def test_bad_step_structure(self):
        with self.assertRaises(audit.InputError):
            self.check(CLEAN.replace("run: echo test", "{run: test, uses: './a'}"))

    def test_value_redaction(self):
        fs = self.check(CLEAN.replace("run: echo test", "uses: demo/private-marker@v1"))
        self.assertNotIn("private-marker", str(fs))


class FileAndCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.directory = self.root / ".github/workflows"
        self.directory.mkdir(parents=True)

    def write(self, content=CLEAN, name="test.yml"):
        p = self.directory / name
        p.write_text(content, encoding="utf-8")
        return p

    def run_cli(self, *args):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = audit.main([str(self.root), "--format", "json", *args])
        return code, json.loads(stream.getvalue())

    def test_clean_cli(self):
        self.write()
        code, obj = self.run_cli()
        self.assertEqual((code, obj["files"], obj["exit_code"]), (0, 1, 0))

    def test_empty_dir(self):
        self.assertEqual(self.run_cli()[0], 2)

    def test_bad_file_and_good_file(self):
        self.write("not: [valid", "a.yml")
        self.write(CLEAN, "b.yaml")
        code, obj = self.run_cli()
        self.assertEqual((code, obj["files"], len(obj["input_errors"])), (2, 2, 1))

    def test_ignore_other_files(self):
        self.write()
        self.write("invalid", "notes.txt")
        self.assertEqual(self.run_cli()[1]["files"], 1)

    def test_error_exit(self):
        self.write(CLEAN.replace("permissions: {}", "permissions: write-all"))
        self.assertEqual(self.run_cli()[0], 1)

    def test_warning_gating(self):
        self.write(CLEAN.replace("permissions: {}", "permissions: read-all"))
        self.assertEqual(self.run_cli()[0], 0)
        self.assertEqual(self.run_cli("--fail-on", "warning")[0], 1)

    def test_max_timeout(self):
        self.write()
        self.assertEqual(self.run_cli("--max-timeout", "10", "--fail-on", "warning")[0], 1)

    def test_bounded_file(self):
        p = self.directory / "huge.yml"
        p.write_bytes(b"x" * (audit.MAX_BYTES + 1))
        self.assertEqual(self.run_cli()[0], 2)

    def test_file_symlink_rejected(self):
        p = self.write(CLEAN, "real.txt")
        try:
            (self.directory / "link.yml").symlink_to(p)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        self.assertEqual(self.run_cli()[0], 2)

    def test_invalid_encoding(self):
        (self.directory / "test.yml").write_bytes(b"\xff\x00")
        self.assertEqual(self.run_cli()[0], 2)

    def test_report_omits_absolute_root_and_raw_values(self):
        self.write(CLEAN.replace("run: echo test", "uses: demo/private-marker@v1"))
        _, obj = self.run_cli()
        self.assertNotIn(str(self.root), json.dumps(obj))
        self.assertNotIn("private-marker", json.dumps(obj))

    def test_file_count_limit(self):
        self.write(CLEAN, 'a.yml')
        self.write(CLEAN, 'b.yml')
        with patch.object(audit, 'MAX_FILES', 1):
            self.assertEqual(self.run_cli()[0], 2)

    def test_aggregate_input_limit(self):
        self.write(CLEAN, 'a.yml')
        self.write(CLEAN, 'b.yml')
        with patch.object(audit, 'MAX_TOTAL_BYTES', len(CLEAN) + 1):
            self.assertEqual(self.run_cli()[0], 2)

    def test_aggregate_finding_limit(self):
        self.write(CLEAN.replace('permissions: {}', 'permissions: read-all'), 'a.yml')
        self.write(CLEAN.replace('permissions: {}', 'permissions: read-all'), 'b.yml')
        with patch.object(audit, 'MAX_FINDINGS', 1):
            code, obj = self.run_cli()
            self.assertEqual((code, obj['counts']['warning']), (2, 1))

    def test_directory_symlink_rejected(self):
        p = self.root / 'alternate'
        p.mkdir()
        self.directory.rmdir()
        try:
            self.directory.symlink_to(p, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest('directory symlink unavailable')
        self.assertEqual(self.run_cli()[0], 2)

    def test_sorted_paths(self):
        self.write(CLEAN.replace("permissions: {}", "permissions: read-all"), "z.yml")
        self.write(CLEAN.replace("permissions: {}", "permissions: read-all"), "a.yml")
        obj = self.run_cli()[1]
        self.assertEqual([f["file"].split("/")[-1] for f in obj["findings"]], ["a.yml", "z.yml"])


if __name__ == "__main__":
    unittest.main()
