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


def full(segment=7, seed="t"):
    """A full 1.3 segment: 256 blocks from segment x 256 + 1, with prev_audit_hash."""
    b = chain(256, start=segment * 256 + 1, seed=seed)
    return {**payload(b, segment), "prev_audit_hash": b[0][1]}


# The three live segments, as GET /x/airdata/segment?seg=N&blocks=1 answered on 20 December 2026: the payloads are in
# fixtures/, and these are the service's own values from the same answers.
SERVICE = {
    1: {"root": "b118e9053ba3d736fb688368a247ab41aec23aa23475e69a7f7f00c858523c37",
        "links_ok": True, "ids_ok": True, "edge_ok": True},
    100: {"root": "40d72f434ab094299aeafa7e18b36970c9e661dc4c7f9b5dd2b1cd76efe7183b",
          "links_ok": True, "ids_ok": True, "edge_ok": True},
    297: {"root": "29c6becf1536e403ef93c7e040e6bde5b2207fb666c07fb22ba834d23bb4145e",
          "links_ok": True, "ids_ok": True, "edge_ok": True},
}


def fixture(name):
    with open(os.path.join(HERE, "fixtures", name), encoding="utf-8") as f:
        return json.load(f)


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
        p = fixture("window-76147-76148.json")
        r = node.witness(p, full_size=None)
        self.assertEqual(r, {"root": "66af0b994e9b4c042bb69182b37640aa1db5690dd4161d60f1a2dc5554dd4627",
                             "links_ok": True, "ids_ok": True, "blocks": 2})
        self.assertFalse(node.witness(p)["ids_ok"])     # rule 2: two blocks is not a full segment

    def test_window_blocks_are_inside_live_segment_297(self):
        seg = {b[0]: b for b in fixture("segment-297.json")["blocks"]}
        for b in fixture("window-76147-76148.json")["blocks"]:
            self.assertEqual(seg[b[0]], b)


class LiveSegments(unittest.TestCase):
    """The node reproduces the service's root, links_ok, ids_ok and edge_ok on three live segments."""

    def test_matches_service(self):
        for n, want in SERVICE.items():
            p = fixture(f"segment-{n}.json")
            self.assertEqual(p["segment"], n)
            self.assertEqual(len(p["blocks"]), 256)
            self.assertEqual(p["first_block"], n * 256 + 1)
            got = node.witness(p)
            self.assertEqual({k: got[k] for k in want}, want, f"segment {n}")
            self.assertEqual(got["blocks"], 256)
            self.assertEqual(node.range_notes(p), [])

    def test_one_changed_hash_is_caught(self):
        p = fixture("segment-100.json")
        b = [list(x) for x in p["blocks"]]
        b[0][1] = "0" * 64
        self.assertFalse(node.witness({**p, "blocks": b})["edge_ok"])
        b = [list(x) for x in p["blocks"]]
        b[5][2] = "0" * 64
        got = node.witness({**p, "blocks": b})
        self.assertNotEqual(got["root"], SERVICE[100]["root"])
        self.assertFalse(got["links_ok"])

    def test_dry_run_compares_with_the_service(self):
        with tempfile.TemporaryDirectory() as d:
            for n, want in SERVICE.items():
                path = os.path.join(d, f"seg-{n}.json")
                with open(path, "w") as f:
                    json.dump({"protocol": "airdata/1.3", "segment": n, **want, "payload": fixture(f"segment-{n}.json")}, f)
                payload_, service, proto = node.read_segment_file(path)
                self.assertEqual((service, proto), (want, "airdata/1.3"))
                self.assertTrue(node.compare_with_service(node.witness(payload_), service)["all_match"])
                with open(os.devnull, "w") as devnull:
                    old, sys.stdout = sys.stdout, devnull
                    try:
                        rc = node.main(["--dry-run", path, "--data-dir", os.path.join(d, "data")])
                    finally:
                        sys.stdout = old
                self.assertEqual(rc, 0)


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

    def test_edge_ok(self):
        p = full()
        self.assertTrue(node.witness(p)["edge_ok"])
        self.assertFalse(node.witness({**p, "prev_audit_hash": "e" * 64})["edge_ok"])
        self.assertNotIn("edge_ok", node.witness({**p, "prev_audit_hash": None}))  # 1.4, rule 26: null is not ok off segment 0
        self.assertTrue(node.witness({**full(segment=0), "prev_audit_hash": None})["edge_ok"])    # rule 1: segment 0
        self.assertTrue(node.witness(p)["links_ok"])
        self.assertNotIn("edge_ok", node.witness({k: v for k, v in p.items() if k != "prev_audit_hash"}))
        for bad in ("E" * 64, "e" * 63, 5, True):
            with self.assertRaises(node.Malformed):
                node.witness({**p, "prev_audit_hash": bad})
        self.assertFalse(node.edge_ok([], "e" * 64))
        self.assertTrue(node.edge_ok([], None))

    def test_ids_ok(self):
        p = full()
        b = p["blocks"]
        self.assertTrue(node.witness(p)["ids_ok"])
        gap = b[:4] + b[5:]
        self.assertFalse(node.witness({**p, "blocks": gap})["ids_ok"])
        self.assertFalse(node.witness({**p, "last_block": b[-1][0] + 1})["ids_ok"])
        swapped = [b[1], b[0]] + b[2:]
        self.assertFalse(node.witness({**p, "blocks": swapped})["ids_ok"])
        dup = b[:255] + [b[254]]
        self.assertFalse(node.witness({**p, "blocks": dup})["ids_ok"])

    def test_ids_ok_needs_a_full_segment(self):
        b = chain(10, start=7 * 256 + 1)
        self.assertFalse(node.witness(payload(b))["ids_ok"])                    # rule 2: any other count is false
        self.assertTrue(node.witness(payload(b), full_size=None)["ids_ok"])
        b = chain(257, start=7 * 256 + 1)
        self.assertFalse(node.witness(payload(b))["ids_ok"])

    def test_range_notes(self):
        self.assertEqual(node.range_notes(full()), [])
        self.assertEqual(len(node.range_notes(payload(chain(256, start=5000)))), 1)
        self.assertEqual(len(node.range_notes({**full(), "prev_audit_hash": None})), 1)
        self.assertEqual(node.range_notes({**full(segment=0), "prev_audit_hash": None}), [])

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
        p = full()
        self.assertIsNone(self.answer(p)["remembered_root"])
        root = node.witness(p)["root"]
        self.assertEqual(self.answer(p)["remembered_root"], root)
        self.assertEqual(self.store.read("evidence.jsonl"), [])

    def test_dry_run_roots_are_not_remembered_as_returned(self):
        p = payload(chain(4))
        self.answer(p, returned=False)
        self.assertIsNone(self.answer(p)["remembered_root"])

    def test_mismatch_writes_evidence_and_keeps_the_first_root(self):
        b = chain(256, start=7 * 256 + 1)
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

    def test_same_segment_with_another_range_is_evidence(self):
        self.answer(full())
        self.answer(payload(chain(256, start=9000)))
        types = [e["type"] for e in self.store.read("evidence.jsonl")]
        self.assertIn("segment_range_changed", types)
        self.assertIn("range_note", types)

    def test_edge_ok_against_memory(self):
        b = chain(512, start=1)
        self.answer({**payload(b[:256], segment=0), "prev_audit_hash": None})
        self.answer({**payload(b[256:], segment=1), "prev_audit_hash": "a" * 64})
        ev = [e for e in self.store.read("evidence.jsonl") if e["type"] == "edge_disagrees_with_memory"]
        self.assertEqual(len(ev), 1)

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
        ok = ["/airdata/file/abc", "/x/y?z=1", "/a%20b", "/", "/a/b.c/d..e"]
        bad = ["https://sebbi.pro/x/y?z=1",                                    # rule 17: a path only, never a full URL
               "/x/%2E/y", "/x/.", "/x\x7f", "/%2f%2fevil.example/x", "/a%5cb", "/a%40b", "/a%00b", "/x#frag",
               "/a b", "/" + "a" * 2048,
               "https://evil.example/x", "http://sebbi.pro/x", "https://sebbi.pro:8443/x", "https://user@sebbi.pro/x",
               "//evil.example/x", "https://sebbi.pro.evil.example/x", "/x/../../etc", "/x/%2e%2e/y", "/a\\b", "x/y",
               "file:///etc/passwd", "https://SEBBI.PRO/x", "/x\n", "", None, 5, "https://sebbi.pro", "/@evil.example"]
        for u in ok:
            self.assertEqual(node.file_url_allowed(u), "https://sebbi.pro" + u, u)
        for u in bad:
            self.assertIsNone(node.file_url_allowed(u), repr(u))

    def test_file_jobs_always_refused(self):
        with tempfile.TemporaryDirectory() as d:
            store = node.Store(d)
            for url, where in (("/airdata/file/abc", "allowed"), ("https://evil.example/x", "refused")):
                job_id, result, ms, note, reason = node.handle_job(store, {"job_id": 4, "kind": "file", "payload": {"url": url}}, None)
                self.assertIsNone(result)
                self.assertTrue(reason.startswith("file job on a witness-only node"))
                self.assertIn(f"path {where} by rule 17", reason)
            _, _, _, _, reason = node.handle_job(store, {"job_id": 4, "kind": "file", "payload": {}}, None, echo_ok=False)
            self.assertIn("did not echo witness_only", reason)
            job_id, result, _, note, reason = node.handle_job(store, {"job_id": 5, "kind": "exec", "payload": "echo hi"}, None)
            self.assertIsNone(result)
            self.assertIn("unknown job kind", reason)

    def test_size_cap(self):
        self.assertTrue(node.file_size_allowed(52_428_800))                   # rule 30: 50 x 1024 x 1024
        self.assertFalse(node.file_size_allowed(52_428_800 + 1))
        for bad in (None, -1, True, "1", 1.0):
            self.assertFalse(node.file_size_allowed(bad))

    def test_malformed_witness_job_refused_and_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            store = node.Store(d)
            p = full()
            p["blocks"][3] = [p["blocks"][3][0], p["blocks"][3][1].upper(), p["blocks"][3][2]]
            job_id, result, _, _, reason = node.handle_job(store, {"job_id": 8, "kind": "witness", "payload": p}, None)
            self.assertEqual(job_id, 8)
            self.assertIsNone(result)
            self.assertIn("malformed", reason)
            self.assertEqual(store.read("evidence.jsonl")[0]["type"], "malformed_job")

    @unittest.skipUnless(node.have_crypto(), "cryptography not installed")
    def test_witness_job_answered(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.generate()          # 1.4: a witness job is answered only with a valid signed statement
        pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        with tempfile.TemporaryDirectory() as d:
            store = node.Store(d)
            job = {"job_id": 6, "kind": "witness", "ref": "7", "payload": full(), "probation": False}
            job["statement"] = node.build_statement(6, job["payload"], "1798000000", "test-anchor")
            job["signature"] = k.sign(job["statement"].encode()).hex()
            job_id, result, ms, note, reason = node.handle_job(store, job, None, service_key=pub)
            self.assertEqual(job_id, 6)
            self.assertIsNone(reason)
            self.assertEqual(set(result), {"root", "links_ok", "ids_ok", "edge_ok", "remembered_root", "blocks"})
            self.assertEqual(result["blocks"], 256)
            self.assertTrue(result["edge_ok"] and result["ids_ok"] and result["links_ok"])


class Network(unittest.TestCase):
    def test_only_documented_endpoints(self):
        with self.assertRaises(ValueError):
            node.post("attest", {})
        for path in node.ENDPOINTS.values():
            self.assertTrue(path.startswith("/x/airdata/"))
        self.assertEqual(node.ORIGIN, "https://sebbi.pro")

    def test_every_request_sends_the_protocol(self):
        self.assertEqual(node.PROTOCOL, "airdata/1.4")
        self.assertEqual(node.request_body({"a": 1}), {"a": 1, "protocol": "airdata/1.4"})

    def test_protocol_check(self):
        st = lambda p: node.protocol_status({"protocol": p} if p is not None else {})[0]
        self.assertEqual(st("airdata/1.4"), "ok")
        self.assertEqual(st("airdata/1.5"), "newer_minor")
        self.assertEqual(st("airdata/1.3"), "older_minor")
        self.assertEqual(st("airdata/2.0"), "major")
        self.assertEqual(st("airdata/0.9"), "major")
        self.assertEqual(st("nonsense"), "major")
        self.assertEqual(st(None), "missing")

    def test_work_bodies(self):
        creds = {"node_id": "n-1", "node_token": "t"}
        r = {"job_id": 5531, "ms": 42, "result": {"root": "a" * 64}}
        self.assertEqual(node.work_body(creds, None, False), creds)
        self.assertEqual(node.work_body(creds, r, False), {**creds, "job_id": 5531, "ms": 42, "result": r["result"]})
        self.assertIs(node.work_body(creds, r, True)["no_next"], True)
        refuse = {"refuse": {"job_id": 5532, "reason": "file job on a witness-only node"}}
        body = node.work_body(creds, refuse, False)
        self.assertEqual(body, {**creds, "refuse": refuse["refuse"]})
        self.assertNotIn("job_id", body)

    def test_pacing(self):
        self.assertEqual(node.own_window({"online_window_seconds": 90}, 10.0), 90.0)
        self.assertEqual(node.own_window({}, 10.0), 45.0)
        self.assertEqual(node.own_window({}, 40.0), 60.0)                      # 1.5 x a gap slower than 30 s
        self.assertEqual(node.pace(10.0, 45.0, 6.0), (10.0, None))
        self.assertEqual(node.pace(None, 45.0, 6.0), (6.0, None))
        self.assertEqual(node.pace(0.2, 45.0, 6.0), (1.0, None))
        self.assertIsNotNone(node.pace(50, 45.0, 6.0)[1])

    def test_witness_only_echo(self):
        self.assertTrue(node.witness_only_echo({"witness_only": True}))
        self.assertFalse(node.witness_only_echo({"witness_only": False}))
        self.assertFalse(node.witness_only_echo({}))


class AuditHash(unittest.TestCase):
    """Rule 21, used only for the optional local check."""

    def test_exact_bytes(self):
        b = node.audit_hash_bytes("ab" * 32, 1797023816.4412713, "caf\u00e9", {"ok": True, "n": [1, 2.5]})
        self.assertEqual(b, ('{"event": "caf\\u00e9", "prev_hash": "' + "ab" * 32 + '", '
                             '"result": {"n": [1, 2.5], "ok": true}, "ts": 1797023816.4412713}').encode())

    def test_check_audit(self):
        blk = {"prev_hash": "0" * 64, "ts": 1797023816.4412713, "event": "x", "result": None}
        blk["audit_hash"] = hashlib.sha256(json.dumps(blk, sort_keys=True).encode()).hexdigest()
        self.assertTrue(node.check_audit(blk)["match"])
        compact = hashlib.sha256(json.dumps({k: blk[k] for k in ("prev_hash", "ts", "event", "result")},
                                            sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.assertFalse(node.check_audit({**blk, "audit_hash": compact})["match"])
        with self.assertRaises(node.Malformed):
            node.check_audit({"prev_hash": "0" * 64})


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
