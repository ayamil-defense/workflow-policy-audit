import contextlib, io, json, tempfile, unittest
from pathlib import Path
import workflow_policy_audit as a
BASE="on: [push]\npermissions: {}\njobs:\n  test:\n    runs-on: RUNNER\n    timeout-minutes: 10\n    steps:\n      - run: echo synthetic\n"
class RunnerSelection(unittest.TestCase):
    def check(self,value,selected=True):
        return a.audit_document(a.parse_workflow(BASE.replace("RUNNER",value)),"sample.yml",review_runner_selection=selected)
    def test_default_and_selected(self):
        self.assertEqual([],self.check("[self-hosted, private-label]",False))
        self.assertEqual(["RUNNER001"],[f.code for f in self.check("[self-hosted, private-label]")])
        self.assertEqual([],self.check("ubuntu-latest"))
    def test_group_and_dynamic(self):
        value="'review-${{ inputs.runner }}'"
        self.assertEqual(["RUNNER002"],[f.code for f in self.check(value)])
        self.assertEqual(["RUNNER003","RUNNER001"],[f.code for f in self.check("{group: private-group, labels: [self-hosted, private-label]}")])
        self.assertEqual(["RUNNER003"],[f.code for f in self.check("{group: private-group}")])
    def test_invalid_shapes(self):
        for value in ("[]","true","{}", "{group: null}", "{labels: []}", "[false]", "{other: x}"):
            with self.subTest(value=value):
                self.assertEqual([],self.check(value,False))
                with self.assertRaises(a.InputError):self.check(value)
    def test_cli_warning_gate_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)/".github/workflows";directory.mkdir(parents=True)
            (directory/"sample.yml").write_text(BASE.replace("RUNNER","{group: private-label, labels: self-hosted}"))
            output=io.StringIO()
            with contextlib.redirect_stdout(output):
                result=a.main([tmp,"--review-runner-selection","--fail-on","warning","--format","json"])
            self.assertEqual(1,result);self.assertNotIn("private-label",output.getvalue())
            self.assertEqual(2,json.loads(output.getvalue())["counts"]["warning"])
