"""Tests for tools/check_implementations.py. Run: python3 -I tools/test_check_implementations.py"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("check_implementations", os.path.join(HERE, "check_implementations.py"))
ci = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ci)

REPO = "https://example.org/suite"
VIOLATED = {"outcome": "violated", "invariant": "I6"}


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))


class Check(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.suite = os.path.join(self.tmp, "suite")
        self.impls = os.path.join(self.tmp, "impls")
        self.vector = {"name": "x", "expect": VIOLATED, "packet": {}}
        write(os.path.join(self.suite, "v", "a.json"), self.vector)
        write(os.path.join(self.suite, "index.json"), {"a": VIOLATED, "b": VIOLATED})

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def entry(self, reported="as expected", expected=VIOLATED, **extra):
        data = ci.read_bytes(os.path.join(self.suite, "v", "a.json"))
        res = {"case": "a", "file": "v/a.json", "sha256": hashlib.sha256(data).hexdigest(), "expected": expected,
               "reported": reported}
        e = {"id": "someone", "implementer": {"name": "Someone"}, "implementation": {"name": "thing"},
             "implements": "it", "status": "reported", "listing": "listed pending the implementer's OK",
             "runs": [{"suite": "v", "repository": REPO, "commit": "0" * 40, "date": "2026-12-16",
                       "reported": "1/1", "sources": ["https://example.org/run"], "results": [res],
                       "cases_from": {"file": "index.json"}}]}
        e.update(extra)
        write(os.path.join(self.impls, "someone.json"), e)

    def run_check(self, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ci.main(["--dir", self.impls, "--root", f"{REPO}={self.suite}", *extra])
        return code, out.getvalue()

    def test_current(self):
        self.entry()
        code, out = self.run_check()
        self.assertEqual(code, 0)
        self.assertIn("1 current", out)
        self.assertIn("new since the run: 1 (b)", out)

    def test_changed_bytes_are_stale(self):
        self.entry()
        self.vector["name"] = "y"
        write(os.path.join(self.suite, "v", "a.json"), self.vector)
        code, out = self.run_check()
        self.assertEqual(code, 0)
        self.assertIn("1 stale", out)
        self.assertEqual(self.run_check("--strict")[0], 1)

    def test_changed_expected_is_stale(self):
        self.entry()
        self.vector["expect"] = {"outcome": "unresolved", "invariant": "I6"}
        write(os.path.join(self.suite, "v", "a.json"), self.vector)
        code, out = self.run_check()
        self.assertIn("expected result changed", out)
        self.assertIn("1 stale", out)

    def test_disagreement_is_a_finding(self):
        self.entry(reported={"outcome": "preserved"})
        code, out = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("1 findings", out)

    def test_agreeing_result_object(self):
        self.entry(reported={"outcome": "violated"})
        self.assertEqual(self.run_check()[0], 0)

    def test_unavailable_repository_is_unchecked(self):
        self.entry()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ci.main(["--dir", self.impls])
        self.assertEqual(code, 0)
        self.assertIn("1 unchecked", out.getvalue())

    def test_status_must_be_reported_and_listing_present(self):
        self.entry(status="independently verified")
        self.assertEqual(self.run_check()[0], 1)
        self.entry(listing="")
        self.assertEqual(self.run_check()[0], 1)


class Committed(unittest.TestCase):
    def test_committed_entries_are_well_formed_with_no_findings(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ci.main([])
        self.assertEqual(code, 0, out.getvalue())
        self.assertNotIn("MALFORMED", out.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=1)
