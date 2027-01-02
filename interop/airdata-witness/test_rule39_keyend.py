"""Rule 39 (anchor line) and rule 43 (key end notices): runs every vector in fixtures/vectors-rule39-keyend.json,
written by make_vectors_rule39_keyend.py before node.py was changed, and checks the result it names. Also checks the
two command-line entry points and the run loop's handling of end_notices with a stand-in for the network. Needs the
`cryptography` package. No test touches the network.
Run: python3 -I -m unittest discover -s interop/airdata-witness -v"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import node  # noqa: E402

with open(os.path.join(HERE, "fixtures", "vectors-rule39-keyend.json"), encoding="utf-8") as _f:
    VEC = json.load(_f)
G = VEC["groups"]
JOBS = VEC["jobs"]
KEY_A, KEY_B = VEC["test_public_key_a"], VEC["test_public_key_b"]


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = node.Store(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def fresh(self):
        self.tearDown()
        self.setUp()


class AnchorForms(unittest.TestCase):
    def test_grammar(self):
        self.assertEqual(VEC["protocol"], node.PROTOCOL)
        for v in G["anchor_forms"]:
            with self.subTest(v["name"]):
                if v["valid"]:
                    self.assertEqual(node.statement_fields(v["statement"])["anchor"], v["anchor"])
                else:
                    with self.assertRaises(node.StatementRefused) as cm:
                        node.statement_fields(v["statement"])
                    self.assertEqual(cm.exception.cls, "statement_mismatch")

    def test_parse_anchor(self):
        self.assertIsNone(node.parse_anchor("none yet"))
        r = "ab" * 32
        self.assertEqual(node.parse_anchor(f"notary-batch 7 1536 {r} confirmed 870123"),
                         {"batch": 7, "chain_size": 1536, "root": r, "state": "confirmed", "height": 870123})
        self.assertEqual(node.parse_anchor(f"notary-batch 0 1 {r} new -")["height"], None)
        with self.assertRaises(ValueError):
            node.parse_anchor(f"notary-batch 7 1536 {r} pending 5")


@unittest.skipUnless(node.have_crypto(), "cryptography not installed")
class AnchorJobs(Tmp):
    def test_every_job(self):
        for v in G["anchor_jobs"]:
            with self.subTest(v["name"]):
                self.fresh()
                j = JOBS[v["job"]]
                job_id, result, _ms, _note, reason = node.handle_job(self.store, j, None, service_key=KEY_A)
                self.assertEqual(job_id, j["job_id"])
                exp = v["expect"]
                if exp["outcome"] == "answer":
                    self.assertIsNone(reason)
                    self.assertEqual({k: result.get(k) for k in exp["result"]}, exp["result"])
                else:
                    self.assertIsNone(result)
                    self.assertTrue(reason.startswith(node.REFUSAL[exp["class"]]), reason)


class Bundles(unittest.TestCase):
    def test_every_bundle(self):
        for v in G["bundles"]:
            with self.subTest(v["name"]):
                f = node.statement_fields(v["statement"])
                r = node.verify_anchor(f, v["bundle"], v["audit_hash"])
                e = v["expect"]
                self.assertEqual(r["line_match"], e["line_match"])
                self.assertEqual(r["inclusion"], e["inclusion"])
                self.assertEqual(r["ots"]["state"], "not_checked")
                self.assertEqual({k: r["ots"][k] for k in ("state", "proof_present", "digest_is_root")}, e["ots"])
                self.assertTrue(r["ots"]["reason"])
                self.assertEqual(r["checked_against"], e["checked_against"])
                self.assertEqual(sorted({n["code"] for n in r["notes"]}), e["notes"])

    def test_results_are_never_merged(self):
        for v in G["bundles"]:
            r = node.verify_anchor(node.statement_fields(v["statement"]), v["bundle"], v["audit_hash"])
            self.assertLessEqual({"line_match", "inclusion", "ots", "notes"}, set(r))
            self.assertNotIn("ok", r)
            self.assertNotEqual(r["ots"]["state"], "ok")

    def test_inclusion_against_the_recursive_definition(self):
        """verify_inclusion (iterative, RFC 6962 2.1.1) against paths and roots from the recursive definitions, for
        every index of every tree size up to 40 and 257, with one wrong size and one wrong index each."""
        import hashlib

        def split(n):
            k = 1
            while k * 2 < n:
                k *= 2
            return k

        def mth(L):
            if len(L) == 1:
                return L[0]
            k = split(len(L))
            return node.node_hash(mth(L[:k]), mth(L[k:]))

        def path(m, L):
            if len(L) == 1:
                return []
            k = split(len(L))
            return path(m, L[:k]) + [mth(L[k:])] if m < k else path(m - k, L[k:]) + [mth(L[:k])]

        for n in list(range(1, 41)) + [257]:
            L = [node.notary_leaf(hashlib.sha256(f"t{i}".encode()).hexdigest()) for i in range(n)]
            root = mth(L)
            for m in range(n):
                p = path(m, L)
                self.assertTrue(node.verify_inclusion(m, n, L[m], p, root), (n, m))
                if n > 1:
                    self.assertFalse(node.verify_inclusion((m + 1) % n, n, L[m], p, root), (n, m))
                self.assertFalse(node.verify_inclusion(m, n, L[m], p + [root], root), (n, m))
            self.assertFalse(node.verify_inclusion(n, n, L[0], [], root))


@unittest.skipUnless(node.have_crypto(), "cryptography not installed")
class KeyEndNotices(Tmp):
    def test_every_notice(self):
        for v in G["key_end_notices"]:
            with self.subTest(v["name"]):
                r = node.read_end(v["notice"], v["signature"], v["pinned_keys"])
                self.assertEqual({k: r[k] for k in v["expect"]}, v["expect"])

    def test_every_sequence(self):
        for v in G["key_end_sequences"]:
            with self.subTest(v["name"]):
                self.fresh()
                for n in v["notices"]:
                    node.take_end_notice(self.store, n["notice"], n["signature"], v["pinned_keys"], seen_at=n["seen_at"])
                e = v["expect"]
                got = node.ended_keys(self.store, v["pinned_keys"])
                self.assertEqual({k: {x: g[x] for x in ("end", "reason", "first_seen_at")} for k, g in got.items()},
                                 e["effective"])
                usable = node.usable_keys(self.store, v["pinned_keys"])
                self.assertEqual(usable, e["usable_keys"])
                self.assertEqual(not usable, e["stop"])
                self.assertEqual(len(self.store.read("key_ends.jsonl")), e["stored"])

    def test_every_job_after_an_end(self):
        for v in G["key_end_jobs"]:
            with self.subTest(v["name"]):
                self.fresh()
                for n in v["notices"]:
                    node.take_end_notice(self.store, n["notice"], n["signature"], v["pinned_keys"], seen_at=n["seen_at"])
                j = JOBS[v["job"]]
                self.assertEqual(node.pick_key(j, self.store, v["pinned_keys"]), v["service_key"])
                job_id, result, _ms, _note, reason = node.handle_job(self.store, j, None, service_key=v["service_key"])
                exp = v["expect"]
                if exp["outcome"] == "answer":
                    self.assertIsNone(reason)
                    self.assertEqual({k: result.get(k) for k in exp["result"]}, exp["result"])
                else:
                    self.assertIsNone(result)
                    self.assertTrue(reason.startswith(node.REFUSAL[exp["class"]]), reason)
                    self.assertEqual(self.store.read("statements.jsonl"), [])      # nothing taken under the key
                    ev = [x for x in self.store.read("evidence.jsonl") if x["type"] == "job_under_ended_key"]
                    self.assertEqual(len(ev), 1)

    def test_every_classification(self):
        for v in G["kept_statements"]:
            with self.subTest(v["name"]):
                self.fresh()
                for rec in v["statements"]:
                    self.store.append_atomic("statements.jsonl", rec)
                n = v["notice"]
                node.take_end_notice(self.store, n["notice"], n["signature"], v["pinned_keys"], seen_at=n["seen_at"])
                e = v["expect"]
                r = node.classify_kept_statements(self.store, e["key"], v["pinned_keys"])
                self.assertEqual((r["key"], r["reason"], r["end"]), (e["key"], e["reason"], e["end"]))
                self.assertEqual(r["counts"], e["counts"])
                self.assertEqual(r["by_job"], e["by_job"])

    def test_refusal_classes(self):
        import json as _j
        with open(os.path.join(HERE, "fixtures", "vectors-1.4.json"), encoding="utf-8") as f:
            v14 = _j.load(f)
        self.assertEqual(set(v14["refusal_classes"]) | set(VEC["refusal_classes"]), set(node.REFUSAL))

    def test_notice_is_on_disk_and_never_withdrawn(self):
        s = G["key_end_sequences"][0]
        n = s["notices"][0]
        node.take_end_notice(self.store, n["notice"], n["signature"], s["pinned_keys"], seen_at=n["seen_at"])
        with open(self.store.path("key_ends.jsonl"), encoding="utf-8") as f:
            self.assertEqual(json.loads(f.readline())["notice"], n["notice"])
        # a later notice with a later end does not move it; an invalid one is evidence, once
        later = G["key_end_sequences"][3]["notices"][1]
        node.take_end_notice(self.store, later["notice"], later["signature"], s["pinned_keys"])
        self.assertEqual(node.ended_keys(self.store, s["pinned_keys"])[KEY_A]["end"], VEC["end"])
        bad = G["key_end_notices"][2]
        for _ in range(2):
            node.take_end_notice(self.store, bad["notice"], bad["signature"], bad["pinned_keys"])
        self.assertEqual(len([e for e in self.store.read("evidence.jsonl")
                              if e["type"] == "key_end_notice_refused"]), 1)

    def test_a_tampered_stored_notice_ends_nothing(self):
        s = G["key_end_sequences"][0]
        n = s["notices"][0]
        node.take_end_notice(self.store, n["notice"], n["signature"], s["pinned_keys"], seen_at=n["seen_at"])
        rec = self.store.read("key_ends.jsonl")[0]
        rec["notice"] = rec["notice"].replace(str(VEC["end"]), str(VEC["end"] - 100000), 1)
        with open(self.store.path("key_ends.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        self.assertEqual(node.ended_keys(self.store, s["pinned_keys"]), {})


@unittest.skipUnless(node.have_crypto(), "cryptography not installed")
class CommandLine(Tmp):
    def run_main(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = node.main(argv)
        return rc, out.getvalue()

    def test_verify_anchor(self):
        by = {v["name"]: v for v in G["bundles"]}
        for name, want_rc in (("match_size_8", 0), ("answered_by_later", 0), ("mismatch_root", 4),
                              ("informational_index_would_mislead", 4)):
            v = by[name]
            st, bd = os.path.join(self.tmp.name, "st.txt"), os.path.join(self.tmp.name, "b.json")
            with open(st, "w", encoding="utf-8", newline="") as f:
                f.write(v["statement"])
            with open(bd, "w", encoding="utf-8") as f:
                json.dump(v["bundle"], f)
            rc, out = self.run_main(["--verify-anchor", st, bd, "--audit-hash", v["audit_hash"]])
            self.assertEqual(rc, want_rc, name)
            r = json.loads(out)
            self.assertEqual((r["line_match"], r["inclusion"], r["ots"]["state"]),
                             (v["expect"]["line_match"], v["expect"]["inclusion"], "not_checked"))
        rc, _ = self.run_main(["--verify-anchor", st, bd])                  # no audit_hash anywhere
        self.assertEqual(rc, 1)

    def test_end_notice(self):
        v = G["kept_statements"][0]
        for rec in v["statements"]:
            self.store.append_atomic("statements.jsonl", rec)
        p = os.path.join(self.tmp.name, "notices.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"end_notices": [{k: v["notice"][k] for k in ("notice", "signature")}]}, f)
        old = node.PINNED_KEYS
        node.PINNED_KEYS = (KEY_A, KEY_B)
        try:
            rc, out = self.run_main(["--end-notice", p, "--data-dir", self.tmp.name])
        finally:
            node.PINNED_KEYS = old
        self.assertEqual(rc, 0)
        r = json.loads(out)
        self.assertEqual(r["usable_keys"], [KEY_B])
        self.assertEqual(r["kept_statements"][KEY_A]["counts"], v["expect"]["counts"])
        vs = node.verify_statements(self.tmp.name, KEY_A)
        self.assertEqual(vs["key_end"]["counts"], v["expect"]["counts"])


@unittest.skipUnless(node.have_crypto(), "cryptography not installed")
class RunLoop(Tmp):
    """_run_loop with node.post replaced: a work reply carrying an end notice for the only pinned key, and a job
    under it in the same reply. The notice is stored before the job is looked at, the job is refused key_ended, and
    the next call carries the refusal, anomaly key_ended and no_next, after which the node stops (exit 6)."""

    def test_end_notice_in_a_work_reply_stops_the_node(self):
        seq = G["key_end_sequences"][0]
        n = seq["notices"][0]
        j = JOBS["keyend_A"]
        with open(os.path.join(self.tmp.name, "identity.json"), "w") as f:
            json.dump({"node_id": "n-test", "node_token": "t", "gap_seconds": 1.0, "witness_only": True}, f)
        sent = []
        replies = [{"protocol": node.PROTOCOL, "wait_seconds": 1, "gate": {"decision": "ALLOW"}, "job": j,
                    "end_notices": [{"notice": n["notice"], "signature": n["signature"]}]},
                   {"protocol": node.PROTOCOL, "wait_seconds": 1}]

        def fake_post(endpoint, body, timeout=30.0):
            sent.append(body)
            return replies[len(sent) - 1]

        old_post, old_pinned, old_sleep = node.post, node.PINNED_KEYS, node.time.sleep
        node.post, node.PINNED_KEYS, node.time.sleep = fake_post, (KEY_A,), lambda s: None
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = node.main(["--run", "--data-dir", self.tmp.name])
                again = node.main(["--run", "--data-dir", self.tmp.name])
        finally:
            node.post, node.PINNED_KEYS, node.time.sleep = old_post, old_pinned, old_sleep
        self.assertEqual(rc, 6)
        self.assertEqual(len(sent), 2)                          # the second run stops before any call
        self.assertEqual(again, 6)
        last = sent[1]
        self.assertTrue(last["no_next"])
        self.assertEqual(last["refuse"]["job_id"], j["job_id"])
        self.assertTrue(last["refuse"]["reason"].startswith(node.REFUSAL["key_ended"]))
        self.assertEqual(last["anomaly"]["kind"], "key_ended")
        self.assertEqual(len(self.store.read("key_ends.jsonl")), 1)
        self.assertEqual(self.store.read("statements.jsonl"), [])


if __name__ == "__main__":
    unittest.main()
