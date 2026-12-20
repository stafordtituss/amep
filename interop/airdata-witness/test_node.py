"""Tests for the independent AIRDATA witness node. Standard library only; the signing tests run if `cryptography` is
installed. Run: python3 -I -m unittest discover -s interop/airdata-witness -v   (or: cd there and python3 -I test_node.py)
No test touches the network."""
import hashlib
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import node  # noqa: E402


def ref_mth(hashes):
    """RFC 6962 section 2.1, written out as the RFC states it: split at the largest power of two below n."""
    n = len(hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashes[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return hashlib.sha256(b"\x01" + ref_mth(hashes[:k]) + ref_mth(hashes[k:])).digest()


def chain(n, start=1000, seed="t"):
    """n linked blocks: each prev_hash is the audit_hash before it."""
    blocks, prev = [], hashlib.sha256(f"{seed}-genesis".encode()).hexdigest()
    for i in range(n):
        audit = hashlib.sha256(f"{seed}-{start + i}".encode()).hexdigest()
        blocks.append([start + i, prev, audit])
        prev = audit
    return blocks


def payload(blocks, segment=7):
    return {"segment": segment, "first_block": blocks[0][0] if blocks else 1, "last_block": blocks[-1][0] if blocks else 0,
            "blocks": blocks}


class Rfc6962(unittest.TestCase):
    # The RFC 6962 reference vectors (as used by the certificate-transparency test suites): leaf inputs and the root
    # of the first n of them.
    LEAVES = [bytes.fromhex(x) for x in ("", "00", "10", "2021", "3031", "40414243", "5051525354555657",
                                         "606162636465666768696a6b6c6d6e6f")]
    ROOTS = ["6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
             "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
             "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
             "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
             "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
             "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
             "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
             "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"]

    def test_empty(self):
        self.assertEqual(node.mth([]).hex(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(node.segment_root([]), hashlib.sha256(b"").hexdigest())

    def test_published_vectors(self):
        for n in range(1, 9):
            self.assertEqual(node.mth(self.LEAVES[:n]).hex(), self.ROOTS[n - 1], f"n={n}")

    def test_one_leaf(self):
        b = chain(1)
        want = hashlib.sha256(b"\x00" + b[0][0].to_bytes(8, "big") + bytes.fromhex(b[0][2])).hexdigest()
        self.assertEqual(node.segment_root(node.check_blocks(b)), want)

    def test_uneven_trees_against_reference(self):
        for n in list(range(0, 40)) + [127, 255, 256, 257, 300]:
            b = node.check_blocks(chain(n))
            leaves = [node.leaf_hash(i, a) for i, _, a in b]
            self.assertEqual(node.segment_root(b), ref_mth(leaves).hex(), f"n={n}")

    def test_leaf_binds_id_and_audit_hash_only(self):
        b = node.check_blocks(chain(5))
        other_id = [(i + 1 if k == 2 else i, p, a) for k, (i, p, a) in enumerate(b)]
        other_prev = [(i, "0" * 64 if k == 2 else p, a) for k, (i, p, a) in enumerate(b)]
        self.assertNotEqual(node.segment_root(b), node.segment_root(other_id))
        self.assertEqual(node.segment_root(b), node.segment_root(other_prev))   # prev_hash is not in the leaf

    def test_two_block_window_cross_check(self):
        with open(os.path.join(HERE, "fixtures", "window-76147-76148.json")) as f:
            p = json.load(f)
        r = node.witness(p)
        self.assertEqual(r, {"root": "66af0b994e9b4c042bb69182b37640aa1db5690dd4161d60f1a2dc5554dd4627",
                             "links_ok": True, "ids_ok": True, "blocks": 2})


class LinksAndIds(unittest.TestCase):
    def test_links_ok_true(self):
        self.assertTrue(node.witness(payload(chain(256)))["links_ok"])

    def test_links_ok_false(self):
        b = chain(256)
        b[100][1] = hashlib.sha256(b"x").hexdigest()
        self.assertFalse(node.witness(payload(b))["links_ok"])

    def test_first_prev_hash_is_not_checked_inside_the_segment(self):
        b = chain(3)
        b[0][1] = "f" * 64
        self.assertTrue(node.witness(payload(b))["links_ok"])

    def test_ids_ok(self):
        b = chain(10)
        self.assertTrue(node.witness(payload(b))["ids_ok"])
        gap = b[:4] + b[5:]
        self.assertFalse(node.witness({**payload(b), "blocks": gap})["ids_ok"])
        self.assertFalse(node.witness({**payload(b), "last_block": b[-1][0] + 1})["ids_ok"])
        swapped = [b[1], b[0]] + b[2:]
        self.assertFalse(node.witness({**payload(b), "blocks": swapped})["ids_ok"])

    def test_malformed_refused(self):
        for bad in ([[1, "A" * 64, "a" * 64]], [[1, "a" * 64, "a" * 63]], [[True, "a" * 64, "a" * 64]],
                    [[-1, "a" * 64, "a" * 64]], [[2 ** 64, "a" * 64, "a" * 64]], [[1, "a" * 64]], "x"):
            with self.assertRaises(node.Malformed):
                node.witness({"segment": 1, "first_block": 1, "last_block": 1, "blocks": bad})


class Remembered(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = node.Store(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def answer(self, p, returned=True):
        return node.record_witness(self.store, p, node.witness(p), returned=returned, job_id=1)

    def test_first_time_is_null_then_first_root(self):
        p = payload(chain(256))
        self.assertIsNone(self.answer(p)["remembered_root"])
        root = node.witness(p)["root"]
        self.assertEqual(self.answer(p)["remembered_root"], root)
        self.assertEqual(self.store.read("evidence.jsonl"), [])

    def test_dry_run_roots_are_not_remembered_as_returned(self):
        p = payload(chain(4))
        self.answer(p, returned=False)
        self.assertIsNone(self.answer(p)["remembered_root"])

    def test_mismatch_writes_evidence_and_keeps_the_first_root(self):
        b = chain(256)
        p1 = payload(b)
        r1 = node.witness(p1)["root"]
        self.answer(p1)
        b2 = [list(x) for x in b]
        b2[17][2] = hashlib.sha256(b"rewritten").hexdigest()
        b2[18][1] = b2[17][2]                          # the rewrite keeps the links intact
        p2 = payload(b2)
        seen = self.answer(p2)
        self.assertTrue(seen["changed"])
        self.assertEqual(seen["remembered_root"], r1)
        ev = self.store.read("evidence.jsonl")
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["type"], "root_changed")
        self.assertEqual(ev[0]["earlier_roots"], [r1])
        self.assertEqual(ev[0]["changed_block_ids"], [b[17][0], b[18][0]])
        # a third answer, back to the original, still remembers the first root, and is still a change against the second
        seen3 = self.answer(p1)
        self.assertEqual(seen3["remembered_root"], r1)
        self.assertEqual(len(self.store.read("evidence.jsonl")), 2)

    def test_cross_segment_link(self):
        b = chain(512)
        self.answer(payload(b[:256], segment=1))
        self.assertTrue(self.answer(payload(b[256:], segment=2))["record"]["cross_segment_link"])
        c = [list(x) for x in b[256:]]
        c[0][1] = "0" * 64
        self.assertFalse(self.answer(payload(c, segment=3))["record"]["cross_segment_link"])

    def test_feedback_with_another_expected_root_is_evidence(self):
        node.note_feedback(self.store, {"accepted": True, "verified": False, "expected": "b" * 64, "confirmations": 0},
                           {"job_id": 9, "segment": 3, "root": "a" * 64})
        self.assertEqual(self.store.read("evidence.jsonl")[0]["type"], "service_expected_other_root")


class FileJobs(unittest.TestCase):
    def test_url_rules(self):
        ok = ["/airdata/file/abc", "https://sebbi.pro/x/y?z=1", "/a%20b"]
        bad = ["https://evil.example/x", "http://sebbi.pro/x", "https://sebbi.pro:8443/x", "https://user@sebbi.pro/x",
               "//evil.example/x", "https://sebbi.pro.evil.example/x", "/x/../../etc", "/x/%2e%2e/y", "/a\\b", "x/y",
               "file:///etc/passwd", "https://SEBBI.PRO/x", "/x\n", "", None, 5, "https://sebbi.pro", "/@evil.example"]
        for u in ok:
            self.assertTrue(node.file_url_allowed(u), u)
        for u in bad:
            self.assertIsNone(node.file_url_allowed(u), repr(u))

    def test_file_jobs_always_refused(self):
        with tempfile.TemporaryDirectory() as d:
            store = node.Store(d)
            for url in ("/airdata/file/abc", "https://evil.example/x"):
                job_id, result, ms, note = node.handle_job(store, {"job_id": 4, "kind": "file", "payload": {"url": url}}, None)
                self.assertIsNone(result)
                self.assertIn("refused", note)
            job_id, result, _, note = node.handle_job(store, {"job_id": 5, "kind": "exec", "payload": "rm -rf /"}, None)
            self.assertIsNone(result)
            self.assertIn("refused", note)

    def test_witness_job_answered(self):
        with tempfile.TemporaryDirectory() as d:
            store = node.Store(d)
            job = {"job_id": 6, "kind": "witness", "ref": "7", "payload": payload(chain(256)), "probation": False}
            job_id, result, ms, note = node.handle_job(store, job, None)
            self.assertEqual(job_id, 6)
            self.assertEqual(set(result), {"root", "links_ok", "ids_ok", "remembered_root", "blocks"})
            self.assertEqual(result["blocks"], 256)


class Network(unittest.TestCase):
    def test_only_documented_endpoints(self):
        with self.assertRaises(ValueError):
            node.post("attest", {})
        for path in node.ENDPOINTS.values():
            self.assertTrue(path.startswith("/x/airdata/"))
        self.assertEqual(node.ORIGIN, "https://sebbi.pro")


class Canonical(unittest.TestCase):
    def test_jcs(self):
        self.assertEqual(node.jcs({"b": 1, "a": [True, None, "é"]}), '{"a":[true,null,"é"],"b":1}')
        with self.assertRaises(ValueError):
            node.jcs({"x": 1.5})

    def test_matches_amep_reference_package(self):
        src = os.path.join(HERE, "..", "..", "packages", "python", "src")
        sys.path.insert(0, src)
        try:
            from amep_protocol.core import canon, signing_input
        except ImportError:
            self.skipTest("amep_protocol not importable")
        finally:
            sys.path.remove(src)
        cp = node.segment_checkpoint(311, 79617, 79872, 256, "a" * 64)
        self.assertEqual(node.jcs(cp).encode(), canon(cp))
        w = {"kind": "witnessing", "checkpoint": node.amep_digest(cp), "t": "2026-12-20T17:00:00.000Z",
             "proof": {"kid": "k", "alg": "Ed25519", "v": 2}}
        self.assertEqual(node.amep_signing_input(w), signing_input(w))


@unittest.skipUnless(node.have_crypto(), "cryptography not installed")
class Signing(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            key = node.WitnessKey(d, "w-1")
            self.assertEqual(os.stat(os.path.join(d, "witness-key.pem")).st_mode & 0o777, 0o600)
            cp = node.segment_checkpoint(311, 79617, 79872, 256, "a" * 64)
            w = key.witnessing(cp, "2026-12-20T17:00:00.000Z")
            pub = key.public()["x"]
            self.assertTrue(node.verify_witnessing(w, pub))
            self.assertEqual(w["checkpoint"], node.amep_digest(cp))
            self.assertFalse(node.verify_witnessing({**w, "t": "2026-12-20T17:00:01.000Z"}, pub))
            self.assertFalse(node.verify_witnessing({**w, "checkpoint": node.amep_digest({**cp, "root": "b" * 64})}, pub))
            again = node.WitnessKey(d, "w-1")          # the stored key is loaded, not replaced
            self.assertEqual(again.public()["x"], pub)


if __name__ == "__main__":
    unittest.main()
