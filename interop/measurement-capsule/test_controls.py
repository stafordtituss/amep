"""Distinguishing controls on the supplied four vectors. Run with python test_controls.py."""
import copy
import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from rfc8785 import dumps as jcs

import verify

DATA = Path(__file__).resolve().parent / "data"


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with redirect_stdout(io.StringIO()):
            cls.rows = verify.run(DATA)
        cls.model = json.loads((DATA / "control-record.json").read_bytes())

    def copy_data(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "data"
        shutil.copytree(DATA, root)
        return root

    def test_common_capture_still_identifiable_without_control_attribution(self):
        self.assertEqual(verify.assess(self.rows[:2], None), "one signed capture")

    def test_separate_signatures_without_topology(self):
        self.assertEqual(verify.assess(self.rows[2:], None), "source separation unresolved")

    def test_empty_upstream_lists_without_completeness_premise(self):
        model = copy.deepcopy(self.model)
        model["closed_scope"].remove(verify.CAPTURE_SCOPE)
        self.assertEqual(verify.assess(self.rows[2:], model), "source separation unresolved")

    def test_distinct_collectors_with_common_admin(self):
        model = copy.deepcopy(self.model)
        model["collectors"]["south-tap"]["capture_admin"] = model["collectors"]["north-tap"]["capture_admin"]
        self.assertEqual(verify.assess(self.rows[2:], model), "shared acquisition dependency")

    def test_modified_batch_signature(self):
        root = self.copy_data()
        p = root / "shared/north/batch.cose"
        raw = bytearray(p.read_bytes())
        raw[-1] ^= 1
        p.write_bytes(raw)
        with self.assertRaises(InvalidSignature):
            verify.run(root)

    def test_capture_log_substitution(self):
        root = self.copy_data()
        logs = root / "evidence/logs"
        shutil.copyfile(logs / "north-tap.jsonl", logs / "actor-feed.jsonl")
        with self.assertRaises(KeyError):
            verify.run(root)

    def test_other_valid_intake_substituted(self):
        root = self.copy_data()
        shutil.copyfile(root / "control/north/issuer-intake.json", root / "shared/north/issuer-intake.json")
        with self.assertRaises((KeyError, ValueError)):
            verify.run(root)

    def test_issue7_extension_in_published_body(self):
        root = self.copy_data()
        p = root / "shared/north/capsules.jsonl"
        c = json.loads(p.read_bytes())
        c["measurer_relation"] = ["NONE_OF_LISTED_RELATIONS"]
        c["capsule_id"] = verify.sha(jcs({k: v for k, v in c.items() if k != "capsule_id"}))
        p.write_bytes(jcs(c) + b"\n")
        with self.assertRaisesRegex(ValueError, "unexpected /0.2 capsule shape"):
            verify.run(root)


if __name__ == "__main__":
    unittest.main(verbosity=2)
