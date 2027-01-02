"""airdata/1.4 tests: runs every vector in fixtures/vectors-1.4.json (written by make_vectors_14.py before the node was
changed for 1.4) and checks the outcome it names, then the 1.4 housekeeping, the equivocation record and the offline
verify-statements check. The signing tests need the `cryptography` package. No test touches the network: the redirect
test uses a server on 127.0.0.1 that this test starts.
Run: python3 -I -m unittest discover -s interop/airdata-witness -v"""
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import node  # noqa: E402

with open(os.path.join(HERE, "fixtures", "vectors-1.4.json"), encoding="utf-8") as _f:
    VEC = json.load(_f)
TEST_KEY = VEC["test_public_key"]
BY_NAME = {v["name"]: v for v in VEC["vectors"]}


def run_steps(store, steps):
    """Each step's job through handle_job with the TEST key as the service key; returns the outcomes."""
    out = []
    for s in steps:
        out.append(node.handle_job(store, s["job"], None, service_key=TEST_KEY))
    return out


@unittest.skipUnless(node.have_crypto(), "cryptography not installed")
class Vectors(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = node.Store(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def check_vector(self, v):
        for step, (job_id, result, _ms, note, reason) in zip(v["steps"], run_steps(self.store, v["steps"])):
            exp = step["expect"]
            self.assertEqual(job_id, step["job"]["job_id"])
            if exp["outcome"] == "answer":
                self.assertIsNone(reason, f"{v['name']}: {reason}")
                self.assertEqual({k: result.get(k) for k in exp["result"]}, exp["result"], v["name"])
                for k in v.get("absent", []):
                    self.assertNotIn(k, result, v["name"])
            else:
                self.assertIsNone(result, v["name"])
                self.assertTrue(reason.startswith(node.REFUSAL[exp["class"]]), f"{v['name']}: {reason!r}")

    def test_every_vector(self):
        self.assertEqual(VEC["protocol"], node.PROTOCOL)
        for v in VEC["vectors"]:
            if not v["steps"]:
                continue
            with self.subTest(v["name"]):
                self.tearDown()
                self.setUp()
                self.check_vector(v)

    def test_vector_list_covers_the_cases(self):
        want = {"valid_statement", "bad_signature", "digest_mismatch", "non_hex_prev_hash", "genesis_in_block_1",
                "genesis_in_block_2", "trailing_newline_audit_hash", "wrong_segment_range", "ref_differs_from_segment",
                "file_job", "missing_prev_audit_hash_segment_0", "missing_prev_audit_hash_segment_5",
                "equivocating_pair", "redirect"}
        self.assertLessEqual(want, set(BY_NAME))
        # key_ended (rule 43) is listed in vectors-rule39-keyend.json; test_rule39_keyend.py checks the union
        self.assertEqual(set(VEC["refusal_classes"]), set(node.REFUSAL) - {"key_ended"})

    def test_statement_is_kept_with_the_root(self):
        v = BY_NAME["valid_statement"]
        self.check_vector(v)
        j = v["steps"][0]["job"]
        roots = self.store.read("roots.jsonl")
        self.assertEqual((roots[-1]["statement"], roots[-1]["signature"]), (j["statement"], j["signature"]))
        st = self.store.read("statements.jsonl")
        self.assertEqual(len(st), 1)
        self.assertEqual((st[0]["statement"], st[0]["signature"], st[0]["service_key"]),
                         (j["statement"], j["signature"], TEST_KEY))
        self.assertEqual(st[0]["payload_digest"], node.payload_digest(j["payload"]["blocks"]))

    def test_the_real_service_key_does_not_verify_test_statements(self):
        j = BY_NAME["valid_statement"]["steps"][0]["job"]
        self.assertEqual(node.SERVICE_PUBLIC_KEY, "cfa906f76a06185b9a7cdb5f98a70a14c5234b7d61b74ec6733a9a524d88bf57")
        _, result, _, _, reason = node.handle_job(self.store, j, None)          # the pinned service key by default
        self.assertIsNone(result)
        self.assertTrue(reason.startswith(node.REFUSAL["bad_signature"]))

    def test_unsigned_witness_job_refused(self):
        j = dict(BY_NAME["valid_statement"]["steps"][0]["job"])
        for drop in ("statement", "signature"):
            _, result, _, _, reason = node.handle_job(self.store, {k: x for k, x in j.items() if k != drop}, None,
                                                      service_key=TEST_KEY)
            self.assertIsNone(result)
        for sig in (j["signature"].upper(), j["signature"] + "\n", j["signature"][:-2]):
            _, result, _, _, reason = node.handle_job(self.store, {**j, "signature": sig}, None, service_key=TEST_KEY)
            self.assertIsNone(result)
            self.assertTrue(reason.startswith(node.REFUSAL["bad_signature"]))

    def test_digest_mismatch_with_a_valid_signature_is_evidence(self):
        self.check_vector(BY_NAME["digest_mismatch"])
        ev = [e for e in self.store.read("evidence.jsonl") if e["type"] == "statement_mismatch"]
        self.assertEqual(len(ev), 1)
        self.assertTrue(ev[0]["signature_valid"])
        self.assertNotEqual(ev[0]["payload_digest_served"], ev[0]["statement_fields"]["payload_digest"])

    def test_equivocation_record(self):
        v = BY_NAME["equivocating_pair"]
        self.check_vector(v)
        ev = [e for e in self.store.read("evidence.jsonl") if e["type"] == "equivocation"]
        self.assertEqual(len(ev), 1)
        e = ev[0]
        self.assertEqual(e["segment"], v["equivocation_segment"])
        a, b = v["steps"][0]["job"], v["steps"][1]["job"]
        self.assertEqual([(s["statement"], s["signature"]) for s in e["statements"]],
                         [(a["statement"], a["signature"]), (b["statement"], b["signature"])])
        for s in e["statements"]:
            self.assertTrue(node.verify_statement_signature(s["statement"], s["signature"], TEST_KEY))
        self.assertEqual(e["service_key"], TEST_KEY)
        self.assertEqual(len({s["payload_digest"] for s in e["statements"]}), 2)
        # every statement is kept, also the refused ones; only the first job's root was returned
        self.assertEqual(len(self.store.read("statements.jsonl")), 3)
        self.assertEqual([r["job_id"] for r in self.store.read("roots.jsonl")], [a["job_id"]])
        self.assertEqual(node.stopped_segments(self.store), {v["equivocation_segment"]})

    def test_refusals_send_no_exception_text(self):
        for name in ("non_hex_prev_hash", "genesis_in_block_2", "trailing_newline_audit_hash", "non_integer_block_id"):
            _, _, _, _, reason = run_steps(self.store, BY_NAME[name]["steps"])[0]
            self.assertEqual(reason, node.REFUSAL["malformed"] + " (Malformed)", name)
        ev = [e for e in self.store.read("evidence.jsonl") if e["type"] == "malformed_job"]
        self.assertEqual(len(ev), 4)
        self.assertTrue(all(e["reason"] for e in ev))         # the detail stays in the local evidence file


@unittest.skipUnless(node.have_crypto(), "cryptography not installed")
class VerifyStatements(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = node.Store(self.tmp.name)
        for name in ("valid_statement", "genesis_in_block_1", "missing_prev_audit_hash_segment_5", "equivocating_pair"):
            run_steps(self.store, BY_NAME[name]["steps"])

    def tearDown(self):
        self.tmp.cleanup()

    def test_clean_record(self):
        r = node.verify_statements(self.tmp.name, TEST_KEY)
        self.assertTrue(r["ok"], json.dumps(r["problems"]))
        self.assertEqual(r["statements"], {"checked": 6, "valid": 6})
        self.assertEqual(r["roots"]["with_statement"], 4)
        self.assertEqual(len(r["equivocations"]), 1)
        self.assertEqual(r["equivocations"][0]["segment"], 9)

    def test_wrong_key(self):
        r = node.verify_statements(self.tmp.name, node.SERVICE_PUBLIC_KEY)
        self.assertFalse(r["ok"])

    def test_pre_14_roots_are_counted_not_failed(self):
        self.store.append_atomic("roots.jsonl", {"type": "root", "segment": 3, "root": "a" * 64, "returned": True})
        r = node.verify_statements(self.tmp.name, TEST_KEY)
        self.assertTrue(r["ok"])
        self.assertEqual(r["roots"]["without_statement"], 1)

    def test_tampered_root_is_caught(self):
        roots = self.store.read("roots.jsonl")
        roots[0]["root"] = "0" * 64
        with open(self.store.path("roots.jsonl"), "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(x) + "\n" for x in roots))
        r = node.verify_statements(self.tmp.name, TEST_KEY)
        self.assertFalse(r["ok"])
        self.assertTrue(any("root" in p for p in r["problems"]))

    def test_tampered_statement_is_caught(self):
        st = self.store.read("statements.jsonl")
        st[0]["statement"] = st[0]["statement"].replace("\n5\n", "\n6\n", 1)
        with open(self.store.path("statements.jsonl"), "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(x) + "\n" for x in st))
        self.assertFalse(node.verify_statements(self.tmp.name, TEST_KEY)["ok"])

    def test_command_line(self):
        with open(os.devnull, "w") as devnull:
            old, sys.stdout = sys.stdout, devnull
            try:
                ok = node.main(["--verify-statements", "--data-dir", self.tmp.name, "--service-key", TEST_KEY])
                bad = node.main(["--verify-statements", "--data-dir", self.tmp.name])
            finally:
                sys.stdout = old
        self.assertEqual((ok, bad), (0, 4))


class Housekeeping(unittest.TestCase):
    def test_protocol(self):
        self.assertEqual(node.PROTOCOL, "airdata/1.4")
        self.assertEqual(node.protocol_status({"protocol": "airdata/1.4"})[0], "ok")

    def test_wait_is_clamped(self):
        self.assertEqual(node.pace(0.01, 45.0, 6.0)[0], 1.0)
        self.assertEqual(node.pace(99999, 45.0, 6.0)[0], 3600.0)
        self.assertEqual(node.pace(float("inf"), 45.0, 6.0)[0], 3600.0)
        self.assertEqual(node.pace(float("nan"), 45.0, 6.0)[0], 6.0)

    def test_format_checks_reject_a_trailing_newline(self):
        for bad in ("a" * 64 + "\n", "a" * 64 + "\r", " " + "a" * 64):
            self.assertFalse(node.is_hex64(bad))
        self.assertTrue(node.is_hex64("a" * 64))
        self.assertIsNone(node.protocol_parts("airdata/1.4\n"))

    def test_roots_written_atomically(self):
        with tempfile.TemporaryDirectory() as d:
            s = node.Store(d)
            s.append_atomic("roots.jsonl", {"n": 1})
            s.append_atomic("roots.jsonl", {"n": 2})
            self.assertEqual(s.read("roots.jsonl"), [{"n": 1}, {"n": 2}])
            self.assertEqual([f for f in os.listdir(d) if f.startswith(".")], [])   # no temp file left behind

    def test_unreadable_roots_file_stops_the_node(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "identity.json"), "w") as f:
                json.dump({"node_id": "n-test", "node_token": "t", "gap_seconds": 10.0, "witness_only": True}, f)
            with open(os.path.join(d, "roots.jsonl"), "w") as f:
                f.write('{"segment": 1, "root": "ab')                  # a torn last line
            with self.assertRaises(node.StoreUnreadable):
                node.Store(d).read("roots.jsonl")
            called = []
            old = node.post
            node.post = lambda *a, **k: called.append(a) or {}
            try:
                with open(os.devnull, "w") as devnull:
                    olderr, sys.stderr = sys.stderr, devnull
                    try:
                        rc = node.main(["--run", "--data-dir", d, "--max-jobs", "1"])
                    finally:
                        sys.stderr = olderr
            finally:
                node.post = old
            self.assertEqual(rc, 5)
            self.assertEqual(called, [])                              # it stops before any network call

    def test_redirect_refused(self):
        hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                hits.append(self.path)
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/target")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"{}")

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/start", data=b"{}", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as cm:
                node._OPENER.open(req, timeout=5)
            self.assertEqual(cm.exception.code, 302)
            cm.exception.close()
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(hits, ["/start"])
        self.assertEqual(BY_NAME["redirect"]["redirect"], {"status": 302, "followed": False})


if __name__ == "__main__":
    unittest.main()
