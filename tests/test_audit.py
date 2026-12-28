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

    def matrix(self, cap=None, matrix=" {python: ['3.10', '3.13']}"):
        block = "    strategy:\n      matrix:" + matrix + "\n"
        if cap is not None:
            block += "      max-parallel: " + cap + "\n"
        return CLEAN.replace("    runs-on:", block + "    runs-on:")

    def test_matrix_opt_in_only(self):
        self.assertEqual(self.check(self.matrix()), [])

    def test_nonmatrix_ignored(self):
        self.assertEqual(self.check(CLEAN, matrix_max_parallel=4), [])

    def test_matrix_exact_and_below_bound(self):
        for cap in ("1", "4"):
            with self.subTest(cap=cap):
                self.assertEqual(self.check(self.matrix(cap), matrix_max_parallel=4), [])

    def test_matrix_missing(self):
        finding, = self.check(self.matrix(), matrix_max_parallel=4)
        self.assertEqual((finding.level, finding.code, finding.location),
                         ("warning", "MATRIX001", "job[1].strategy.max-parallel"))

    def test_matrix_over_policy(self):
        finding, = self.check(self.matrix("5"), matrix_max_parallel=4)
        self.assertEqual(finding.code, "MATRIX002")

    def test_matrix_dynamic_limit_redacted(self):
        finding, = self.check(self.matrix("${{ vars.sensitive_marker }}"), matrix_max_parallel=4)
        self.assertEqual(finding.code, "MATRIX003")
        self.assertNotIn("sensitive_marker", str(finding))

    def test_dynamic_matrix_with_literal_cap(self):
        self.assertEqual(self.check(self.matrix("2", " ${{ fromJSON(inputs.plan) }}"),
                                    matrix_max_parallel=4), [])

    def test_matrix_invalid_caps(self):
        for cap in ("0", "-1", "true", "1.5", "null", "'2'", "'${{'", "'${{ }}'"):
            with self.subTest(cap=cap), self.assertRaises(audit.InputError):
                self.check(self.matrix(cap), matrix_max_parallel=4)

    def test_matrix_unsupported_strategy(self):
        with self.assertRaises(audit.InputError):
            self.check(CLEAN.replace("    runs-on:", "    strategy: null\n    runs-on:"),
                       matrix_max_parallel=4)

    def test_matrix_unsupported_value(self):
        with self.assertRaises(audit.InputError):
            self.check(self.matrix("2", " []"), matrix_max_parallel=4)

    def test_reusable_matrix_job(self):
        source = ("on: push\npermissions: {}\njobs:\n  call:\n"
                  "    strategy:\n      matrix: {n: [1, 2]}\n"
                  "    uses: sample/action/.github/workflows/check.yml@" + "b" * 40)
        finding, = self.check(source, matrix_max_parallel=4)
        self.assertEqual(finding.code, "MATRIX001")

    def failure_job(self, value):
        return CLEAN.replace("    runs-on:", "    continue-on-error: " + value + "\n    runs-on:")

    def failure_step(self, value):
        return CLEAN.replace("      - run: echo test", "      - run: echo test\n        continue-on-error: " + value)

    def test_failure_tolerance_opt_in_only(self):
        self.assertEqual(self.check(self.failure_job("true")), [])
        self.assertEqual(self.check(self.failure_step("true")), [])
        self.assertEqual(self.check(self.failure_job("null")), [])

    def test_failure_tolerance_omitted_and_false(self):
        for source in (CLEAN, self.failure_job("false"), self.failure_step("false")):
            with self.subTest(source=source):
                self.assertEqual(self.check(source, review_failure_tolerance=True), [])

    def test_failure_tolerance_job_literal(self):
        finding, = self.check(self.failure_job("true"), review_failure_tolerance=True)
        self.assertEqual((finding.level, finding.code, finding.location),
                         ("warning", "FAIL001", "job[1].continue-on-error"))

    def test_failure_tolerance_step_literal(self):
        finding, = self.check(self.failure_step("true"), review_failure_tolerance=True)
        self.assertEqual((finding.level, finding.code, finding.location),
                         ("warning", "FAIL001", "job[1].step[1].continue-on-error"))

    def test_failure_tolerance_dynamic_job_and_step(self):
        for source in (self.failure_job("${{ vars.synthetic_marker }}"),
                       self.failure_step("${{ vars.synthetic_marker }}")):
            with self.subTest(source=source):
                finding, = self.check(source, review_failure_tolerance=True)
                self.assertEqual(finding.code, "FAIL002")
                self.assertNotIn("synthetic_marker", str(finding))

    def test_failure_tolerance_action_step(self):
        source = self.failure_step("true").replace("run: echo test", "uses: example/action@" + "a" * 40)
        finding, = self.check(source, review_failure_tolerance=True)
        self.assertEqual(finding.location, "job[1].step[1].continue-on-error")

    def test_failure_tolerance_invalid_types(self):
        for value in ("null", "0", "1", "1.5", "'true'", "'false'", "[]", "{}", "'${{ }}'", "'${{'", "'true-ish'"):
            for source in (self.failure_job(value), self.failure_step(value)):
                with self.subTest(source=source), self.assertRaises(audit.InputError):
                    self.check(source, review_failure_tolerance=True)

    def test_failure_tolerance_scope_and_order(self):
        source = CLEAN.replace("    runs-on:", "    continue-on-error: true\n    runs-on:").replace(
            "      - run: echo test", "      - run: echo test\n        continue-on-error: false\n"
            "      - run: echo example\n        continue-on-error: ${{ inputs.optional }}")
        findings = self.check(source, review_failure_tolerance=True)
        self.assertEqual([(f.code, f.location) for f in findings], [
            ("FAIL001", "job[1].continue-on-error"), ("FAIL002", "job[1].step[2].continue-on-error")])

    def test_failure_tolerance_ignores_other_settings(self):
        source = CLEAN.replace("    runs-on:", "    strategy: {fail-fast: false}\n    runs-on:").replace(
            "run: echo test", "run: echo continue-on-error")
        self.assertEqual(self.check(source, review_failure_tolerance=True), [])

    def test_failure_tolerance_reusable_boundary(self):
        source = "on: push\npermissions: {}\njobs:\n  call:\n    uses: example/action/.github/workflows/example.yml@" + "a" * 40
        self.assertEqual(self.check(source, review_failure_tolerance=True), [])
        with self.assertRaises(audit.InputError):
            self.check(source + "\n    continue-on-error: true\n", review_failure_tolerance=True)

    def graph(self, dependencies):
        """Synthetic graph with harmless step bodies, independent of real projects."""
        jobs = {}
        for job_id, dependencies_value in dependencies.items():
            job = {"runs-on": "ubuntu-latest", "timeout-minutes": 5,
                   "steps": [{"run": "echo synthetic check"}]}
            if dependencies_value is not None:
                job["needs"] = dependencies_value
            jobs[job_id] = job
        return {"on": "push", "permissions": {}, "jobs": jobs}

    def graph_check(self, dependencies, **kwargs):
        return audit.audit_document(self.graph(dependencies), "test.yml",
                                    review_job_dependencies=True, **kwargs)

    def test_job_dependency_opt_in_only(self):
        findings = audit.audit_document(self.graph({"a": "unknown"}), "test.yml")
        self.assertEqual(findings, [])

    def test_job_dependency_clean_forward_and_diamond(self):
        self.assertEqual(self.graph_check({"end": ["left", "right"],
                                           "left": "start", "right": ["start"], "start": None}), [])

    def test_job_dependency_empty_sequence_and_omitted(self):
        self.assertEqual(self.graph_check({"first": [], "second": None}), [])

    def test_job_dependency_unknown_redacted(self):
        finding, = self.graph_check({"a": "private_marker"})
        self.assertEqual((finding.level, finding.code, finding.location),
                         ("error", "DEP001", "job[1].needs"))
        self.assertNotIn("private_marker", str(finding))

    def test_job_dependency_exact_match(self):
        finding, = self.graph_check({"Build": None, "test": "build"})
        self.assertEqual(finding.code, "DEP001")

    def test_job_dependency_duplicate(self):
        finding, = self.graph_check({"a": None, "b": ["a", "a"]})
        self.assertEqual((finding.level, finding.code, finding.location),
                         ("warning", "DEP002", "job[2].needs"))

    def test_job_dependency_duplicate_unknown(self):
        findings = self.graph_check({"a": ["missing", "missing"]})
        self.assertEqual([f.code for f in findings], ["DEP002", "DEP001"])

    def test_job_dependency_self_cycle(self):
        finding, = self.graph_check({"a": "a"})
        self.assertEqual((finding.level, finding.code, finding.location),
                         ("error", "DEP003", "workflow.jobs"))

    def test_job_dependency_cycle_with_downstream(self):
        findings = self.graph_check({"a": "b", "b": "a", "c": ["a"], "d": None})
        self.assertEqual([f.code for f in findings], ["DEP003"])

    def test_job_dependency_unknown_without_cycle(self):
        self.assertEqual([f.code for f in self.graph_check({"a": "b", "b": "missing"})], ["DEP001"])

    def test_job_dependency_unknown_and_known_cycle(self):
        findings = self.graph_check({"a": ["b", "missing"], "b": "a"})
        self.assertEqual([f.code for f in findings], ["DEP001", "DEP003"])

    def test_job_dependency_malformed_needs(self):
        for value in (False, 0, {}, ["a", 1], [None], ["a b"], "", "${{ inputs.name }}"):
            with self.subTest(value=value), self.assertRaises(audit.InputError):
                self.graph_check({"a": value})

    def test_job_dependency_null_needs_invalid(self):
        doc = self.graph({"a": None})
        doc["jobs"]["a"]["needs"] = None
        with self.assertRaises(audit.InputError):
            audit.audit_document(doc, "test.yml", review_job_dependencies=True)

    def test_job_dependency_reusable_caller(self):
        doc = self.graph({"a": None, "b": "a"})
        doc["jobs"]["b"] = {"needs": "a", "uses": "example/action/.github/workflows/test.yml@" + "a" * 40}
        self.assertEqual(audit.audit_document(doc, "test.yml", review_job_dependencies=True), [])

    def test_job_dependency_condition_not_evaluated(self):
        doc = self.graph({"a": "missing"})
        doc["jobs"]["a"]["if"] = "always()"
        finding, = audit.audit_document(doc, "test.yml", review_job_dependencies=True)
        self.assertEqual(finding.code, "DEP001")

    def test_job_dependency_bounds(self):
        with patch.object(audit, "MAX_DEP_JOBS", 1):
            with self.assertRaises(audit.InputError):
                self.graph_check({"a": None, "b": None})
        with patch.object(audit, "MAX_DEP_EDGES", 1):
            with self.assertRaises(audit.InputError):
                self.graph_check({"a": None, "b": ["a", "a"]})

    def test_job_dependency_long_chain_iterative(self):
        dependencies = {f"job{i}": (f"job{i-1}" if i else None) for i in range(1_200)}
        self.assertEqual(self.graph_check(dependencies), [])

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

    def test_matrix_gate_and_default_compatibility(self):
        self.write(CLEAN.replace("    runs-on:", "    strategy:\n      matrix: {n: [1, 2]}\n    runs-on:"))
        self.assertEqual(self.run_cli("--fail-on", "warning")[0], 0)
        self.assertEqual(self.run_cli("--matrix-max-parallel", "2")[0], 0)
        code, obj = self.run_cli("--matrix-max-parallel", "2", "--fail-on", "warning")
        self.assertEqual((code, obj["schema"], obj["findings"][0]["code"]), (1, 1, "MATRIX001"))

    def test_matrix_bad_argument_range(self):
        self.write()
        for cap in ("0", "-1", "257", "bad"):
            with self.subTest(cap=cap), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
                self.run_cli("--matrix-max-parallel", cap)
            self.assertEqual(err.exception.code, 2)

    def test_matrix_invalid_input_cli(self):
        self.write(CLEAN.replace("    runs-on:", "    strategy:\n      matrix: {n: [1]}\n      max-parallel: false\n    runs-on:"))
        self.assertEqual(self.run_cli("--matrix-max-parallel", "2")[0], 2)

    def test_bundled_failure_tolerance_fixture(self):
        fixture = Path(__file__).resolve().parents[1] / "examples" / "failure-tolerance"
        findings, errors, count = audit.scan(fixture, review_failure_tolerance=True)
        self.assertEqual((count, errors, [f.code for f in findings]), (1, [], ["FAIL001", "FAIL001", "FAIL002"]))
        findings, errors, count = audit.scan(fixture)
        self.assertEqual((count, errors, findings), (1, [], []))

    def test_failure_tolerance_cli_compatibility_and_gate(self):
        self.write(CLEAN.replace("    runs-on:", "    continue-on-error: true\n    runs-on:"))
        self.assertEqual(self.run_cli("--fail-on", "warning")[0], 0)
        code, obj = self.run_cli("--review-failure-tolerance")
        self.assertEqual((code, obj["schema"], obj["counts"]["warning"]), (0, 1, 1))
        code, obj = self.run_cli("--review-failure-tolerance", "--fail-on", "warning")
        self.assertEqual((code, obj["exit_code"], obj["findings"][0]["code"]), (1, 1, "FAIL001"))

    def test_failure_tolerance_cli_invalid_input(self):
        self.write(CLEAN.replace("    runs-on:", "    continue-on-error: 1\n    runs-on:"))
        code, obj = self.run_cli("--review-failure-tolerance")
        self.assertEqual((code, obj["exit_code"], len(obj["input_errors"])), (2, 2, 1))

    def test_failure_tolerance_cli_with_matrix_policy(self):
        self.write(CLEAN.replace("    runs-on:", "    strategy:\n      matrix: {n: [1, 2]}\n"
                                 "    continue-on-error: true\n    runs-on:"))
        code, obj = self.run_cli("--review-failure-tolerance", "--matrix-max-parallel", "2", "--fail-on", "warning")
        self.assertEqual(code, 1)
        self.assertEqual([f["code"] for f in obj["findings"]], ["MATRIX001", "FAIL001"])

    def test_job_dependency_cli_compatibility_and_error(self):
        self.write(CLEAN.replace("    runs-on:", "    needs: absent_marker\n    runs-on:"))
        self.assertEqual(self.run_cli("--fail-on", "warning")[0], 0)
        code, obj = self.run_cli("--review-job-dependencies")
        self.assertEqual((code, obj["schema"], obj["findings"][0]["code"]), (1, 1, "DEP001"))
        self.assertNotIn("absent_marker", json.dumps(obj))

    def test_job_dependency_cli_malformed_input(self):
        self.write(CLEAN.replace("    runs-on:", "    needs: null\n    runs-on:"))
        code, obj = self.run_cli("--review-job-dependencies")
        self.assertEqual((code, obj["exit_code"], len(obj["input_errors"])), (2, 2, 1))

    def test_bundled_job_dependencies_fixture(self):
        fixture = Path(__file__).resolve().parents[1] / "examples" / "job-dependencies"
        findings, errors, count = audit.scan(fixture, review_job_dependencies=True)
        self.assertEqual((count, errors, [f.code for f in findings]), (1, [], ["DEP002", "DEP001", "DEP003"]))
        findings, errors, count = audit.scan(fixture)
        self.assertEqual((count, errors, findings), (1, [], []))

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
