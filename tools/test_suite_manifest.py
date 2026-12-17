"""Tests for tools/suite_manifest.py. Run: python3 -I tools/test_suite_manifest.py"""
import copy
import importlib.util
import json
import os
import shutil
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("suite_manifest", os.path.join(HERE, "suite_manifest.py"))
sm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sm)


def write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class Canonical(unittest.TestCase):
    def test_sorted_compact_utf8(self):
        self.assertEqual(sm.canon({"b": 1, "a": [True, None, "é"]}), '{"a":[true,null,"é"],"b":1}'.encode("utf-8"))

    def test_escapes_as_jcs(self):
        self.assertEqual(sm.canon("\n\t\"\\\x01\x7f"), b'"\\n\\t\\"\\\\\\u0001\x7f"')

    def test_member_order_is_utf16(self):
        # U+1F600 is D83D DE00 in UTF-16, which sorts before U+FB01; by code point it would sort after.
        self.assertEqual(sm.canon({"ﬁ": 1, "\U0001F600": 2}), '{"\U0001F600":2,"ﬁ":1}'.encode("utf-8"))

    def test_floats_refused(self):
        with self.assertRaises(sm.ManifestError):
            sm.canon({"x": 1.5})


class Tree(unittest.TestCase):
    def test_known_answers(self):
        h = [sm.leaf_hash({"i": i}) for i in range(3)]
        self.assertEqual(sm.merkle_root([]).hex(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(sm.merkle_root(h[:1]), h[0])
        self.assertEqual(sm.merkle_root(h), sm._node(sm._node(h[0], h[1]), h[2]))

    def test_every_path_verifies_and_no_other(self):
        for n in range(1, 40):
            hashes = [sm.leaf_hash({"i": i}) for i in range(n)]
            root = sm.merkle_root(hashes)
            for i in range(n):
                path = sm.audit_path(i, hashes)
                self.assertEqual(sm.root_from_path(i, n, hashes[i], path), root, (n, i))
                if n > 1:
                    self.assertNotEqual(sm.root_from_path(i, n, hashes[(i + 1) % n], path), root)
            self.assertIsNone(sm.root_from_path(n, n, hashes[0], []))


class Suite(unittest.TestCase):
    """On a copy of a small slice of the real suite, so the tests run in a second."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        real = os.path.join(HERE, "..")
        os.makedirs(os.path.join(self.tmp, "spec"))
        for sub in ("positive", "must-reject"):
            os.makedirs(os.path.join(self.tmp, "vectors", sub))
            for f in sorted(os.listdir(os.path.join(real, "vectors", sub)))[:3]:
                shutil.copy(os.path.join(real, "vectors", sub, f), os.path.join(self.tmp, "vectors", sub, f))
        shutil.copy(os.path.join(real, "vectors", "keys.json"), os.path.join(self.tmp, "vectors", "keys.json"))
        write(os.path.join(self.tmp, "vectors", "CREDITS.md"), "credit is not suite content\n")
        self.spec("Suite v9.9.9 has 6 vectors (3 positive, 3 must-reject).")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def spec(self, line):
        write(os.path.join(self.tmp, "spec", "amep-v0.2.md"), f"# AMEP\n\n{line}\n")

    def run_main(self, *args):
        return sm.main(list(args) + ["--root", self.tmp])

    def test_write_then_check(self):
        self.assertEqual(self.run_main("--write"), 0)
        m = sm.load(sm.manifest_path(self.tmp, "v9.9.9"))
        self.assertEqual(m["head"]["leaves"], 7)
        self.assertEqual(sm.self_consistent(m), [])
        self.assertEqual(self.run_main("--check"), 0)

    def test_declared_count_must_match(self):
        self.spec("Suite v9.9.9 has 7 vectors (4 positive, 3 must-reject).")
        with self.assertRaises(sm.ManifestError):
            sm.build(self.tmp)

    def test_changed_vector_fails_check(self):
        self.run_main("--write")
        f = os.path.join(self.tmp, "vectors", "positive", sorted(os.listdir(os.path.join(self.tmp, "vectors", "positive")))[0])
        d = json.loads(sm.read_bytes(f))
        d["name"] += " (edited)"
        write(f, json.dumps(d))
        self.assertEqual(self.run_main("--check"), 1)

    def test_edited_manifest_is_inconsistent(self):
        m = sm.build(self.tmp)
        bad = copy.deepcopy(m)
        bad["vectors"][1]["expect"] = {"outcome": "preserved", "invariant": "-"}
        self.assertTrue(any("merkle_root" in p for p in sm.self_consistent(bad)))
        bad = copy.deepcopy(m)
        bad["head"]["version"] = "v0.0.1"
        self.assertTrue(any("root" in p for p in sm.self_consistent(bad)))

    def test_proof_round_trip_and_tamper(self):
        m = sm.build(self.tmp)
        for it in m["vectors"]:
            proof = sm.prove(m, it["path"])
            data = sm.read_bytes(os.path.join(self.tmp, it["path"]))
            self.assertEqual(sm.check_proof(proof, data), [])
        proof = sm.prove(m, m["vectors"][2]["path"])
        forged = copy.deepcopy(proof)
        forged["leaf"]["expect"] = {"outcome": "preserved", "invariant": "-"}
        self.assertNotEqual(sm.check_proof(forged), [])
        self.assertNotEqual(sm.check_proof(proof, b"{}"), [])

    def test_anchor_is_kept_and_outside_the_root(self):
        self.run_main("--write")
        path = sm.manifest_path(self.tmp, "v9.9.9")
        m = sm.load(path)
        m["anchor"] = {"status": "anchored", "log": "example", "entry": "1", "receipt": "r"}
        write(path, sm.dumps(m))
        self.assertEqual(self.run_main("--check"), 0)
        self.assertEqual(self.run_main("--write"), 0)
        self.assertEqual(sm.load(path)["anchor"]["status"], "anchored")


class CommittedManifest(unittest.TestCase):
    def test_current_suite_matches_its_manifest(self):
        self.assertEqual(sm.main(["--check"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
