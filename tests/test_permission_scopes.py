import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import workflow_policy_audit as a

BASE = {'on':'push', 'permissions':{}, 'jobs':{'check':{'runs-on':'ubuntu-latest','timeout-minutes':10,'steps':[{'run':'echo synthetic'}]}}}
class PermissionScopes(unittest.TestCase):
    def check(self, permissions, **kwargs):
        return a.audit_document({**BASE, 'permissions':permissions}, 'synthetic.yml', **kwargs)

    def test_documented_read_only(self):
        self.assertEqual([], self.check({'vulnerability-alerts':'read'}))
        self.assertEqual([], self.check({'vulnerability-alerts':'none'}))
        with self.assertRaises(a.InputError):
            self.check({'vulnerability-alerts':'write'})

    def test_write_only_scopes(self):
        for scope in ('id-token','copilot-requests'):
            with self.subTest(scope=scope):
                with self.assertRaises(a.InputError):
                    self.check({scope:'read'})
                self.assertEqual(['PERM003'], [f.code for f in self.check({scope:'write'})])
                self.assertEqual([], self.check({scope:'write'},allowed_write=[scope]))

    def test_code_quality(self):
        self.assertEqual([], self.check({'code-quality':'read'}))
        self.assertEqual([], self.check({'code-quality':'write'},allowed_write=['code-quality']))
        self.assertEqual(['PERM003'], [f.code for f in self.check({'code-quality':'write'})])

    def test_unknown_scope_every_access(self):
        for access in ('read','write','none'):
            with self.subTest(access=access), self.assertRaises(a.InputError):
                self.check({'unknown-synthetic-scope':access})

    def test_cli_unknown_scope_is_incomplete_without_raw_name(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'.github'/'workflows'
            p.mkdir(parents=True)
            (p/'check.yml').write_text('on: push\npermissions: {unknown-synthetic-scope: read}\njobs:\n  check:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: echo synthetic\n',encoding='utf-8')
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream):
                code = a.main([td,'--format','json'])
            report = json.loads(stream.getvalue())
            self.assertEqual(2,code)
            self.assertEqual(1,len(report['input_errors']))
            self.assertNotIn('unknown-synthetic-scope',stream.getvalue())
