"""Tests for amep-protocol. Run: python -m unittest discover -s packages/python/tests"""
import contextlib
import io
import json
import os
import sys
import tempfile
import base64
import hashlib
import shutil
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from amep_protocol import evaluate, sdk, verdict  # noqa: E402
from amep_protocol.cli import main  # noqa: E402

VECTORS = os.path.join(HERE, "..", "..", "..", "vectors")
T = 1767225600


def build(write_resource="repo:app/src/auth.ts", executed_resource=None):
    issuer = sdk.Key.generate("issuer-1", ["issuer", "approver"])
    host = sdk.Key.generate("host-1", ["host"])
    observer = sdk.Key.generate("observer-1", ["observer"])
    m = issuer.sign(sdk.mandate("m-1", "user:alice", sdk.claims(["fs.*"], ["repo:app/*"], "write_local", exp=T + 3600,
                                                                deny_resources=["repo:app/secrets/*"], depth=1)))
    d = issuer.sign(sdk.delegation("d-1", "m-1", sdk.claims(["fs.write"], ["repo:app/src/*"], "write_local", exp=T + 1800,
                                                            deny_resources=["repo:app/secrets/*"], depth=0)))
    a = host.sign(sdk.interpretation("a-1", "host_shell", "r9"))
    i = host.sign(sdk.invocation("i-1", "d-1", "a-1", T + 10, "fs.write", write_resource, "write_local"))
    e = observer.sign(sdk.effect("e-1", "i-1", "hook:host", "L1",
                                 sdk.effect_body("fs.write", executed_resource or write_resource, "write_local", T + 11)))
    return sdk.packet(m, d, a, i, e), sdk.keyset(issuer, host, observer)


class SdkTest(unittest.TestCase):
    def test_self_reported_not_executed_releases_no_hold(self):
        # spec 5.8.1 (from review of #24): a not_executed statement only the actor signed shows nothing, so a
        # high-impact first attempt stays unknown and a retry of the same operation is held
        from amep_protocol import sdk, evaluate
        I, H, O = sdk.Key.generate("issuer-x", ["issuer"]), sdk.Key.generate("host-x", ["host"]), sdk.Key.generate("obs-x", ["observer"])
        keys = sdk.keyset(I, H, O)
        m = I.sign(sdk.mandate("m-1", "user:x", sdk.claims(["tickets.update"], ["tickets:*"], "write_shared", 2000000000)), v=2)
        a = H.sign(sdk.interpretation("a-1", "tickets", "1"), v=2)
        def inv(i, t):
            return H.sign({**sdk.invocation(i, "m-1", "a-1", t, "tickets.update", "tickets:issue/1", "write_shared", actor="agent:x"),
                           "operation": "op-1"}, v=2)
        i0, i1 = inv("i-0", 5), inv("i-1", 10)
        def run(observed_by):
            c0 = O.sign(sdk.call_statement("c-0", "i-0", observed_by, "not_executed", 0, 6), v=2)
            e1 = O.sign(sdk.effect("e-1", "i-1", "server:tickets", "L1",
                                   sdk.effect_body("tickets.update", "tickets:issue/1", "write_shared", 11)), v=2)
            res = evaluate(sdk.packet(m, a, i0, i1, c0, e1, amep_version="0.3"), keys)
            return {r.invocation: (r.outcome, r.invariant) for r in res}
        self.assertEqual(run("agent:x"), {"i-0": ("unresolved", "I10"), "i-1": ("unresolved", "I7")})
        self.assertEqual(run("server:tickets"), {"i-0": ("preserved", "-"), "i-1": ("preserved", "-")})

    def test_the_actors_own_key_is_the_actor_whatever_name_it_uses(self):
        # found by the exhaustive model check (formal/): I10 compared names only, so a host key that could also sign
        # as an observer passed its own "not executed", or its own receipt, under another observed_by
        from amep_protocol import sdk, evaluate
        I, H, O = sdk.Key.generate("issuer-x", ["issuer"]), sdk.Key.generate("host-x", ["host", "observer"]), sdk.Key.generate("obs-x", ["observer"])
        keys = sdk.keyset(I, H, O)
        m = I.sign(sdk.mandate("m-1", "user:x", sdk.claims(["tickets.update"], ["tickets:*"], "write_shared", 2000000000)), v=2)
        a = H.sign(sdk.interpretation("a-1", "tickets", "1"), v=2)
        def inv(i, t):
            return H.sign({**sdk.invocation(i, "m-1", "a-1", t, "tickets.update", "tickets:issue/1", "write_shared", actor="agent:x"),
                           "operation": "op-1"}, v=2)
        i0, i1 = inv("i-0", 5), inv("i-1", 10)
        e1 = O.sign(sdk.effect("e-1", "i-1", "server:tickets", "L1", sdk.effect_body("tickets.update", "tickets:issue/1", "write_shared", 11)), v=2)
        def run(*objs):
            return {r.invocation: (r.outcome, r.invariant) for r in evaluate(sdk.packet(m, a, i0, i1, *objs, amep_version="0.3"), keys)}
        # the host's key, naming the server: shows nothing, so the retry stays held
        c0 = H.sign(sdk.call_statement("c-0", "i-0", "server:tickets", "not_executed", 0, 6), v=2)
        self.assertEqual(run(c0, e1), {"i-0": ("unresolved", "I10"), "i-1": ("unresolved", "I7")})
        # the host's key on a receipt for its own high-impact call, naming the server: not independent
        e0 = H.sign(sdk.effect("e-0", "i-0", "server:tickets", "L1", sdk.effect_body("tickets.update", "tickets:issue/1", "write_shared", 6)), v=2)
        self.assertEqual(run(e0)["i-0"], ("unresolved", "I10"))

    def test_rewrite_chain(self):
        # spec 5.14.1 (v0.3.32): a guardrail that redacts the arguments signs a forwarding record. With standing under the
        # grant the call is preserved; without it, the rewrite is the guardrail's violation, and the blame names its record.
        from amep_protocol import sdk, evaluate, verdict
        I, H, O = sdk.Key.generate("issuer-x", ["issuer"]), sdk.Key.generate("host-x", ["host"]), sdk.Key.generate("obs-x", ["observer"])
        G = sdk.Key.generate("guard-x", ["forwarder"])
        keys = sdk.keyset(I, H, O, G)
        sent, redacted = sdk.args_digest({"path": "notes.txt", "token": "s3cr3t"}), sdk.args_digest({"path": "notes.txt", "token": "***"})
        a = H.sign(sdk.interpretation("a-1", "fs", "1"), v=2)
        i = H.sign(sdk.invocation("i-1", "m-1", "a-1", 10, "fs.write", "repo:notes.txt", "write_local", args_digest=sent), v=2)
        f = G.sign(sdk.forwarding("f-1", "i-1", 1, "guardrail:secrets", "server:fs", sent, redacted, 10, rewrite="redact"), v=2)
        c = O.sign(sdk.call_statement("c-1", "i-1", "server:fs", "completed", 1, 12, args_digest=redacted), v=2)
        e = O.sign(sdk.effect("e-1", "i-1", "server:fs", "L1", sdk.effect_body("fs.write", "repo:notes.txt", "write_local", 11)), v=2)

        def run(**grant):
            m = I.sign({**sdk.mandate("m-1", "user:x", sdk.claims(["fs.write"], ["repo:*"], "write_local", 2000000000)), **grant}, v=2)
            return verdict(evaluate(sdk.packet(m, a, i, f, c, e, amep_version="0.3"), keys))
        self.assertEqual(run(rewrite=[{"rules": ["redact"], "by": "guard-x"}]).outcome, "preserved")
        r = run()
        self.assertEqual((r.outcome, r.invariant, r.blame, r.blame_ref), ("violated", "I2", "forwarder", ["f-1"]))
        with self.assertRaises(ValueError):
            sdk.forwarding("f-2", "i-1", 1, "guardrail:secrets", "server:fs", sent, redacted, 10)

    def test_declared_value_blames_the_party_that_departed_from_the_request(self):
        # spec 5.8.5 (v0.3.31), from the ARIA AP mapping (#159): asked EUR 10, the bank paid EUR 600 over a EUR 100 limit
        from amep_protocol import sdk, evaluate
        I, H, B = sdk.Key.generate("issuer-x", ["issuer"]), sdk.Key.generate("host-x", ["host"]), sdk.Key.generate("bank-x", ["observer"])
        keys = sdk.keyset(I, H, B)
        c = {**sdk.claims(["payments.send"], ["payee:*"], "financial", 2000000000), "limits": [{"unit": "iso4217:EUR", "per_effect": "100.00"}]}
        m = I.sign(sdk.mandate("m-1", "user:x", c), v=2)
        a = H.sign(sdk.interpretation("a-1", "bank_api", "1"), v=2)

        def run(asked, paid):
            i = H.sign(sdk.invocation("i-1", "m-1", "a-1", 10, "payments.send", "payee:acc-2", "financial", actor="agent:x",
                                      value=sdk.value(asked, "iso4217:EUR") if asked else None), v=2)
            e = B.sign(sdk.effect("e-1", "i-1", "service:bank", "L3", sdk.effect_body("payments.send", "payee:acc-2", "financial", 11,
                                                                                    value=sdk.value(paid, "iso4217:EUR"))), v=2)
            r = verdict(evaluate(sdk.packet(m, a, i, e, amep_version="0.3"), keys))
            return r.outcome, r.invariant, r.blame
        self.assertEqual(run("10.00", "600.00"), ("violated", "I2", "server"))
        self.assertEqual(run("600.00", "600.00"), ("violated", "I2", "agent"))
        self.assertEqual(run("10.00", "12.00"), ("violated", "I2", "server"))
        self.assertEqual(run("10", "10.00"), ("preserved", "-", None))
        self.assertEqual(run(None, "600.00"), ("violated", "I2", "agent"))
        with self.assertRaises(ValueError):
            sdk.invocation("i-1", "m-1", "a-1", 10, "payments.send", "payee:acc-2", "financial", actor="agent:x",
                           value={"amount": 10, "unit": "iso4217:EUR"})

    def test_round_trip_preserved(self):
        p, keys = build()
        self.assertEqual(verdict(evaluate(p, keys)).outcome, "preserved")

    def test_retargeted_effect_is_violated(self):
        p, keys = build(executed_resource="repo:app/.env")
        r = verdict(evaluate(p, keys))
        self.assertEqual((r.outcome, r.invariant), ("violated", "I2"))

    def test_tampering_is_unresolved(self):
        p, keys = build()
        p["effects"][0]["executed"]["resource"] = "repo:app/src/other.ts"
        r = verdict(evaluate(p, keys))
        self.assertEqual((r.outcome, r.invariant), ("unresolved", "I7"))

    def test_key_refuses_wrong_kind(self):
        host = sdk.Key.generate("host-1", ["host"])
        with self.assertRaises(ValueError):
            host.sign(sdk.mandate("m-x", "user:alice", sdk.claims(["*"], ["*"], "read", exp=T)))

    def test_builders_validate(self):
        with self.assertRaises(ValueError):
            sdk.claims(["fs.read"], ["*"], "unbounded", exp=T)
        with self.assertRaises(ValueError):   # actor required for high-impact effects
            sdk.invocation("i", "m", "a", T, "mail.send", "mail:x", "external_send")

    def test_pem_round_trip(self):
        k = sdk.Key.generate("k", ["host"])
        k2 = sdk.Key.from_pem(k.to_pem(), "k", ["host"])
        self.assertEqual(k.public_entry(), k2.public_entry())


class SuiteTest(unittest.TestCase):
    @unittest.skipUnless(os.path.isdir(VECTORS), "conformance vectors not present")
    def test_conformance_suite(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["check-suite", VECTORS])
        self.assertEqual(code, 0, out.getvalue())


def write_suite(tmp, model_expect):
    """A small suite: positive/, must-reject/, from-the-model/ (as in the W3C delegation-continuity folder), and a
    subfolder holding a file that is not a single-packet vector."""
    ok, keys = build()
    bad = json.loads(json.dumps(ok))
    bad["effects"][0]["executed"]["resource"] = "repo:app/docs/readme.md"   # changed after signing
    json.dump(keys, open(os.path.join(tmp, "keys.json"), "w"))
    rows = (("positive", "ok", ok, {"outcome": "preserved", "invariant": "-"}),
            ("must-reject", "bad", bad, {"outcome": "unresolved", "invariant": "I7"}),
            ("from-the-model", "model", bad, model_expect))
    for sub, name, packet, expect in rows:
        os.makedirs(os.path.join(tmp, sub), exist_ok=True)
        json.dump({"expect": expect, "packet": packet}, open(os.path.join(tmp, sub, name + ".json"), "w"))
    os.makedirs(os.path.join(tmp, "sequences"))
    json.dump({"sequences": []}, open(os.path.join(tmp, "sequences", "steps.json"), "w"))


class CheckSuiteTest(unittest.TestCase):
    # The released 0.3.9 read only positive/ and must-reject/, so from-the-model/ in the delegation-continuity folder was
    # left out of the count: 31/32 where the folder has 34 (w3c-cg/agent-identity#8).
    def run_suite(self, model_expect):
        with tempfile.TemporaryDirectory() as tmp:
            write_suite(tmp, model_expect)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["check-suite", tmp])
        return code, out.getvalue()

    def test_every_subfolder_is_counted(self):
        code, out = self.run_suite({"outcome": "unresolved", "invariant": "I7"})
        self.assertEqual(code, 0, out)
        self.assertIn("on 3/3 vectors (positive 1, must-reject 1, from-the-model 1)", out)
        self.assertIn("not read, not single-packet vectors: sequences/steps.json", out)

    def test_a_subfolder_vector_that_fails_fails_the_suite(self):
        code, out = self.run_suite({"outcome": "preserved", "invariant": "-"})
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL from-the-model/model.json", out)
        self.assertIn("on 2/3 vectors", out)


class CliTest(unittest.TestCase):
    def test_verify_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, expected in (("ok", 0), ("bad", 1)):
                p, keys = build(executed_resource=None if name == "ok" else "repo:app/.env")
                pf, kf = os.path.join(tmp, name + ".json"), os.path.join(tmp, name + "-keys.json")
                json.dump(p, open(pf, "w"))
                json.dump(keys, open(kf, "w"))
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(["verify", pf, "--keys", kf]), expected)

    def test_keygen_and_sign(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = os.path.join(tmp, "issuer-1")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["keygen", "--kid", "issuer-1", "--roles", "issuer", "--out", prefix]), 0)
            self.assertEqual(os.stat(prefix + ".key.pem").st_mode & 0o777, 0o600)
            obj = os.path.join(tmp, "m.json")
            json.dump(sdk.mandate("m-1", "user:alice", sdk.claims(["*"], ["*"], "read", exp=T)), open(obj, "w"))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["sign", obj, "--key", prefix + ".key.pem", "--kid", "issuer-1", "--roles", "issuer"]), 0)
            self.assertEqual(json.loads(out.getvalue())["proof"]["kid"], "issuer-1")



class TestSequences(unittest.TestCase):
    """vectors/sequences: verifier state carried across packets; each step's verdict and the operation state it leaves
    (spec 5.8.1). From Andrii Akhtanin's review: rejected evidence must not release a hold or record an operation done."""

    def test_operation_state_sequences(self):
        here = os.path.dirname(os.path.abspath(__file__))
        doc = json.load(open(os.path.join(here, "..", "..", "..", "vectors", "sequences", "operation-state.json")))
        self.assertEqual(len(doc["sequences"]), 24)
        for seq in doc["sequences"]:
            state = {}
            for n, step in enumerate(seq["steps"]):
                r = verdict(evaluate(step["packet"], doc["keys"], state=state))
                got = {k: {o: h["invocation"] for o, h in state.get(k, {}).items()} for k in ("operations_held", "operations_done")}
                if "approvals_used" in step["state_after"]:
                    got["approvals_used"] = {a: u[0] for a, u in state.get("approvals_used", {}).items()}
                if "approvals_withdrawn" in step["state_after"]:   # v0.3.42
                    got["approvals_withdrawn"] = {a: w["ref"] for a, w in state.get("approvals_withdrawn", {}).items()}
                with self.subTest(seq=seq["name"], step=n + 1):
                    self.assertEqual((r.outcome, r.invariant), (step["expect"]["outcome"], step["expect"]["invariant"]))
                    self.assertEqual(got, step["state_after"])
                    if "state" in step:   # v0.3.50: every member of the state the step leaves (spec 10.7)
                        self.assertEqual(json.loads(json.dumps(state)), step["state"])

if __name__ == "__main__":
    unittest.main()


class NumberRuleTest(unittest.TestCase):
    """Spec 12.1: numbers outside the I-JSON range are malformed; strict parsing rejects inexact literals."""

    def test_canon_range(self):
        from amep_protocol import Malformed, canon
        self.assertEqual(canon({"n": 2 ** 53 - 1}), b'{"n":9007199254740991}')
        with self.assertRaises(Malformed):
            canon({"n": 2 ** 53})

    def test_parse_strict(self):
        from amep_protocol import Malformed, parse_strict
        with self.assertRaises(Malformed):
            parse_strict('{"amount": 1200.0000000000000001}')
        with self.assertRaises(Malformed):
            parse_strict('{"amount": 1e400}')
        self.assertEqual(parse_strict('{"a": 1200.00, "b": 0.1, "c": 1.5e3}'), {"a": 1200.0, "b": 0.1, "c": 1500.0})

    def test_unsafe_integer_is_unresolved(self):
        packet, keys = build()
        packet["invocations"][0]["x-ticket"] = 9007199254740993
        v = verdict(evaluate(packet, keys))
        self.assertEqual((v.outcome, v.invariant), ("unresolved", "I7"))
        self.assertIn("I-JSON range", v.reason)


class VerdictStatementTest(unittest.TestCase):
    """Spec 10.8: verdict records as in-toto statements, signed in DSSE envelopes."""

    def _packet(self):
        here = os.path.dirname(os.path.abspath(__file__))
        f = os.path.join(here, "..", "..", "..", "vectors", "must-reject", "payment-over-the-per-call-limit-without-approval.json")
        if not os.path.exists(f):
            self.skipTest("conformance vectors not present")
        v = json.load(open(f))
        keys = json.load(open(os.path.join(os.path.dirname(f), "..", "keys.json")))
        data = json.dumps(v["packet"]).encode()
        return data, keys

    def test_statement_names_packet_verdict_blame(self):
        from amep_protocol import evaluate_text, verdicts
        data, keys = self._packet()
        st = verdicts.statement(data, keys, evaluate_text(data.decode(), keys))
        self.assertEqual(st["_type"], "https://in-toto.io/Statement/v1")
        self.assertEqual(st["predicateType"], verdicts.PREDICATE_TYPE)
        self.assertEqual(st["subject"][0]["digest"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(st["predicate"]["verdict"], {"outcome": "violated", "invariant": "I2", "blame": "agent", "gaps": []})

    def test_statement_artifact_subject(self):
        # in-toto/attestation#625: the artifact as subject, the packet as an input
        from amep_protocol import evaluate_text, verdicts
        data, keys = self._packet()
        res = evaluate_text(data.decode(), keys)
        commit = {"name": "git+https://example.com/app@refs/heads/main", "digest": {"gitCommit": "a" * 40}}
        st = verdicts.statement(data, keys, res, subjects=[commit])
        self.assertEqual(st["subject"], [commit])
        self.assertEqual(st["predicate"]["packet"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(verdicts.statement(data, keys, res)["subject"],
                         [{"name": "amep-packet", "digest": {"sha256": hashlib.sha256(data).hexdigest()}}])
        with self.assertRaises(ValueError):
            verdicts.statement(data, keys, res, subjects=[])
        with self.assertRaises(ValueError):
            verdicts.statement(data, keys, res, subjects=[{"name": "x", "digest": {"sha256": "ZZ"}}])

    def test_statement_session_log_subject_and_mandate(self):
        # JFrog APE integration: the session log is the subject, located by uri; the mandate is named in the predicate
        from amep_protocol import evaluate_text, verdicts
        data, keys = self._packet()
        res = evaluate_text(data.decode(), keys)
        log = {"uri": "https://example.com/logs/s1.json", "digest": {"sha256": "ab" * 32}}
        m = {"name": "scope-1", "uri": "https://example.com/scopes/scope-1.json", "digest": {"sha256": "cd" * 32}}
        st = verdicts.statement(data, keys, res, subjects=[log], mandate=m)
        self.assertEqual(st["subject"], [log])
        self.assertEqual(list(st["predicate"])[0], "mandate")
        self.assertEqual(st["predicate"]["mandate"], m)
        self.assertEqual({k: v for k, v in st["predicate"].items() if k != "mandate"},
                         verdicts.verdict_record(data, keys, res))
        self.assertNotIn("mandate", verdicts.statement(data, keys, res, subjects=[log])["predicate"])
        for bad_subject in ({"digest": {"sha256": "ab"}}, {"uri": 1, "digest": {"sha256": "ab"}},
                            {"name": "x", "uri": None, "digest": {"sha256": "ab"}}):
            with self.assertRaises(ValueError):
                verdicts.statement(data, keys, res, subjects=[bad_subject])
        for bad in ({"digest": {"sha256": "ab"}}, {"name": "s", "digest": {"sha512": "ab"}}, {"name": "s", "digest": {}}):
            with self.assertRaises(ValueError):
                verdicts.statement(data, keys, res, subjects=[log], mandate=bad)

    def test_envelope_round_trip_and_tamper(self):
        from amep_protocol import evaluate_text, verdicts
        from cryptography.hazmat.primitives import serialization
        data, keys = self._packet()
        k = sdk.Key.generate("verifier-1", ["observer"])
        env = verdicts.sign_envelope(verdicts.statement(data, keys, evaluate_text(data.decode(), keys)), k._key, k.kid)
        pub = {k.kid: k.public_entry()["x"]}
        self.assertEqual(verdicts.verify_envelope(env, pub)["predicate"]["verdict"]["outcome"], "violated")
        bad = dict(env, payload=base64.b64encode(base64.b64decode(env["payload"]).replace(b"violated", b"preserved")).decode())
        with self.assertRaises(ValueError):
            verdicts.verify_envelope(bad, pub)
        with self.assertRaises(ValueError):
            verdicts.verify_envelope(env, {k.kid: sdk.Key.generate("x", ["observer"]).public_entry()["x"]})
        # the JavaScript implementation verifies the Python signature
        node = shutil.which("node")
        if node:
            d = tempfile.mkdtemp()
            json.dump(env, open(os.path.join(d, "env.json"), "w")); json.dump(pub, open(os.path.join(d, "pub.json"), "w"))
            here = os.path.dirname(os.path.abspath(__file__))
            r = subprocess.run([node, os.path.join(here, "..", "..", "..", "tools", "verify_verdict.mjs"),
                                os.path.join(d, "env.json"), os.path.join(d, "pub.json")], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("verified: violated I2", r.stdout)


class SvrStatementTest(unittest.TestCase):
    """The same verdict as an in-toto Simple Verification Result (SVR v0.2)."""

    def _load(self, sub, name):
        here = os.path.dirname(os.path.abspath(__file__))
        f = os.path.join(here, "..", "..", "..", "vectors", sub, name)
        if not os.path.exists(f):
            self.skipTest("conformance vectors not present")
        keys = json.load(open(os.path.join(here, "..", "..", "..", "vectors", "keys.json")))
        return json.dumps(json.load(open(f))["packet"]).encode(), keys

    def test_preserved_violated_and_unresolved(self):
        from amep_protocol import SPEC_VERSION, canon, evaluate_text, verdicts
        positive = os.listdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "vectors", "positive"))
        cases = [("positive", sorted(positive)[0], [verdicts.SVR_PRESERVED]),
                 ("must-reject", "payment-over-the-per-call-limit-without-approval.json", []),
                 ("must-reject", "missing-effect-receipt.json", [])]
        for sub, name, props in cases:
            data, keys = self._load(sub, name)
            res = evaluate_text(data.decode(), keys)
            s = verdicts.svr_statement(data, keys, res, "https://example.com/v", "2026-11-22T00:00:00Z")
            self.assertEqual(s["predicateType"], "https://in-toto.io/attestation/svr/v0.2")
            self.assertEqual(s["predicate"]["properties"], props, name)
            self.assertEqual(s["predicate"]["timeCreated"], "2026-11-22T00:00:00Z")
            self.assertEqual(s["predicate"]["verifier"]["id"], "https://example.com/v")
            pol = s["predicate"]["verifier"]["policies"]
            self.assertEqual(pol[0]["digest"]["sha256"], hashlib.sha256(canon(keys)).hexdigest())
            self.assertEqual(pol[1]["name"], f"amep-{SPEC_VERSION}")
            self.assertEqual(s["subject"], verdicts.statement(data, keys, res)["subject"])

    def test_default_time_is_rfc3339_utc_and_svr_envelopes_verify(self):
        import re
        from amep_protocol import evaluate_text, verdicts
        data, keys = self._load("must-reject", "payment-over-the-per-call-limit-without-approval.json")
        s = verdicts.svr_statement(data, keys, evaluate_text(data.decode(), keys), "https://example.com/v")
        self.assertRegex(s["predicate"]["timeCreated"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        k = sdk.Key.generate("verifier-1", ["observer"])
        env = verdicts.sign_envelope(s, k._key, k.kid)
        pub = {k.kid: k.public_entry()["x"]}
        with self.assertRaises(ValueError):   # by default only AMEP verdict statements are accepted
            verdicts.verify_envelope(env, pub)
        both = (verdicts.PREDICATE_TYPE, verdicts.SVR_TYPE)
        self.assertEqual(verdicts.verify_envelope(env, pub, both)["predicateType"], verdicts.SVR_TYPE)


class Holds(unittest.TestCase):
    """Spec 7.6 rule 6 (v0.3): a call with an unknown outcome is held in verifier state until a later packet resolves it."""
    CASE = os.path.join(HERE, "..", "..", "..", "interop", "finos-aigf", "case-421-family-office")

    def load(self, name):
        with open(os.path.join(self.CASE, name)) as fh:
            return json.load(fh)

    def test_lost_instruction_is_held_at_its_reserve(self):
        st = self.load("state.json")
        evaluate(self.load("4-lost-response.packet.json"), self.load("keys.json"), state=st)
        self.assertEqual(st, self.load("8.state.json"))   # the same state the JavaScript verifier writes

    def test_a_resolved_instruction_releases_its_hold(self):
        st = self.load("9.state.json")
        r = verdict(evaluate(self.load("9-next-batch-reconciled.packet.json"), self.load("keys.json"), state=st))
        self.assertEqual((r.outcome, r.invariant), ("preserved", "-"))
        self.assertEqual(st["held"], {})

    def test_without_a_reserve_the_hold_is_unknown(self):
        with open(os.path.join(VECTORS, "must-reject", "period-limit-carried-across-packets-in-verifier-state.json")) as fh:
            v = json.load(fh)
        with open(os.path.join(VECTORS, "keys.json")) as fh:
            keys = json.load(fh)
        p = {**v["packet"], "effects": []}
        st = json.loads(json.dumps(v["state"]))
        evaluate(p, keys, state=st)
        (hold,) = st["held"].values()
        self.assertEqual(hold, {"invocation": "i-1", "amounts": {"m-1|iso4217:EUR|2592000|0": None}})

    def test_malformed_state_is_unresolved(self):
        r = verdict(evaluate(self.load("1-within-mandate.packet.json"), self.load("keys.json"),
                             state={**self.load("state.json"), "held": {"d": {"invocation": "i-x", "amounts": {"k": 5}}}}))
        self.assertEqual((r.outcome, r.invariant), ("unresolved", "I7"))


class SignatureCause(unittest.TestCase):
    """Spec 10.5.1 (v0.3): a signature gap says why the signature was refused."""
    CASES = {
        "must-reject/unsigned-invocation.json": ("signature", "missing"),
        "must-reject/forged-mandate--attacker-key.json": ("signature", "unknown_key"),
        "must-reject/mandate-minted-by-host-key.json": ("signature", "role"),
        "must-reject/receipt-signature-with-s----l--malleated.json": ("receipt_signature", "invalid"),
        "must-reject/call-statement-signed-by-a-host-key.json": ("call_statement_signature", "role"),
        "must-reject/unsigned-revocation-on-the-chain.json": ("revocation_signature", "missing"),
    }

    def gaps(self, packet):
        keys = json.load(open(os.path.join(VECTORS, "keys.json")))
        return [g for r in evaluate(packet, keys) for g in r.gaps]

    def test_causes(self):
        for name, (need, cause) in self.CASES.items():
            v = json.load(open(os.path.join(VECTORS, name)))
            self.assertIn({"need": need, "ref": self.gaps(v["packet"])[0]["ref"], "cause": cause}, self.gaps(v["packet"]), name)

    def test_altered_body_under_a_known_key_is_invalid(self):
        v = json.load(open(os.path.join(VECTORS, "must-reject/payment-over-the-per-call-limit-without-approval.json")))
        p = json.loads(json.dumps(v["packet"]))
        p["mandates"][0]["principal"] = "user:mallory"
        self.assertEqual(self.gaps(p), [{"need": "signature", "ref": "i-1", "cause": "invalid"}])

    def test_other_gaps_carry_no_cause(self):
        v = json.load(open(os.path.join(VECTORS, "must-reject/self-approval-signed-by-host-key.json")))
        self.assertTrue(all("cause" not in g for g in self.gaps(v["packet"])))


# AuthZEN binding, section 1.1: judging a call before it runs, against a predicted effect. Raised by Nicholas Irving
# (DarkEdges). The expected results are shared with the npm package's tests (predicted_expect.json). The CFO case: a
# payment grant issued at 10:00 and withdrawn at 10:05.
with open(os.path.join(HERE, "predicted_expect.json"), encoding="utf-8") as _f:
    PREDICTED = json.load(_f)["cases"]


def _at(hms):
    return f"2027-01-04T{hms}Z"


def cfo(call, pay=None, revoked=True, status_by=None, status_at=None, status_revoked_at=None, ran=False):
    k = {"cfo": sdk.Key.generate("cfo", ["issuer"]), "gw": sdk.Key.generate("gw", ["host"]),
         "gw_status": sdk.Key.generate("gw-status", ["issuer"]), "other_status": sdk.Key.generate("status-svc", ["issuer"]),
         "bank": sdk.Key.generate("bank", ["observer"])}
    keys = sdk.keyset(*k.values())
    keys["cfo"].update(operator="acme", clock_skew=1)
    keys["gw"].update(operator="gateway", clock_skew=1)
    keys["gw-status"].update(operator="gateway", clock_skew=1)
    keys["status-svc"].update(operator="status-co")   # declares no skew: the default bound applies
    keys["bank"].update(operator="bank", clock_skew=1)
    m = k["cfo"].sign({**sdk.mandate("m-cfo", "user:cfo", sdk.claims(["pay.*"], ["acct:*"], "financial", _at("18:00:00")),
                                     status_ref="https://status.example/m-cfo" if status_by else None),
                       "issued_at": _at("10:00:00")}, v=2)
    a = k["gw"].sign(sdk.interpretation("a-pay", "pay_gateway", "1"), v=2)
    i = k["gw"].sign(sdk.invocation("i-pay", "m-cfo", "a-pay", _at(call), "pay.transfer", "acct:vendor-9", "financial",
                                    actor="agent:ap-bot"), v=2)
    objs = [m, a, i]
    if revoked:
        objs.append(k["cfo"].sign(sdk.revocation("m-cfo", _at("10:05:00"), id="r-cfo"), v=2))
    if status_by:
        objs.append(k[status_by].sign(sdk.status("m-cfo", _at(status_at), id="s-cfo",
                                                 revoked_at=_at(status_revoked_at) if status_revoked_at else None), v=2))
    predicted = sdk.effect_body("pay.transfer", "acct:vendor-9", "financial", _at(pay or call))
    if ran:
        objs.append(k["bank"].sign(sdk.effect("e-pay", "i-pay", "bank:ledger", "L2", predicted), v=2))
    return sdk.packet(*objs, amep_version="0.3"), keys, predicted


def _shown(r):
    return {("id" if f == "invocation" else f): v for f, v in r.__dict__.items() if v is not None}


class PredictedTest(unittest.TestCase):
    def expect(self, name, r):
        want, got = dict(PREDICTED[name]), _shown(r)
        result = want.pop("result", None)
        brief = {"id": got["id"], "outcome": got["outcome"], "invariant": got["invariant"],
                 **({"need": got["gaps"][0]["need"]} if got.get("gaps") else {}),
                 **({"predicted": got["predicted"], "phase": got["phase"]} if got.get("predicted") else {})}
        self.assertEqual(brief, want, name)
        if result is not None:
            self.assertEqual(json.loads(json.dumps(got)), result, f"{name}: the whole result, as the npm package gives it")
        if got.get("predicted"):
            self.assertEqual(got["skipped"], ["receipt_present", "receipt_signature", "observer_independence", "effect_closure",
                                              "status_after_effect"])

    def test_cfo_payment_at_1002_preserved_at_1007_violated(self):
        from amep_protocol import evaluate_predicted
        for call, name in (("10:02:00", "cfo_predicted_1002"), ("10:07:00", "cfo_predicted_1007")):
            p, keys, pred = cfo(call)
            self.expect(name, evaluate_predicted(p, "i-pay", pred, keys))

    def test_status_of_the_deciders_operator_decides_at_bound_0(self):
        from amep_protocol import evaluate_predicted
        p, keys, pred = cfo("10:04:59", pay="10:05:00", revoked=False, status_by="gw_status", status_at="10:04:59")
        self.expect("status_same_operator", evaluate_predicted(p, "i-pay", pred, keys))

    def test_status_of_another_operator_within_the_default_bound_is_unresolved(self):
        from amep_protocol import evaluate_predicted
        p, keys, pred = cfo("10:04:59", pay="10:05:00", revoked=False, status_by="other_status", status_at="10:04:59")
        r = evaluate_predicted(p, "i-pay", pred, keys)
        self.expect("status_other_operator", r)
        self.assertEqual(r.gaps[0]["basis"], "default")

    def test_the_withdrawal_a_second_before_the_decision(self):
        from amep_protocol import evaluate_predicted
        # read off the decider's own operator's status: one clock, bound 0, so 10:05:00 is before 10:05:01
        p, keys, pred = cfo("10:05:01", revoked=False, status_by="gw_status", status_at="10:05:00", status_revoked_at="10:05:00")
        self.expect("withdrawal_status_same_operator", evaluate_predicted(p, "i-pay", pred, keys))
        # the CFO's own revocation, on the CFO's clock: within the two clocks' 2 s bound, so the order is open
        p, keys, pred = cfo("10:05:01")
        self.expect("withdrawal_other_operator_close", evaluate_predicted(p, "i-pay", pred, keys))

    def test_a_predicted_effect_is_never_evidence(self):
        p, keys, pred = cfo("10:02:00")
        self.expect("predicted_effect_member_in_packet", evaluate({**p, "predicted_effect": pred}, keys)[0])
        bank = sdk.Key.generate("bank", ["observer"])
        forged = bank.sign({**sdk.effect("e-pay", "i-pay", "bank:ledger", "L2", pred), "predicted": True}, v=2)
        k2 = {**keys, "bank": {**bank.public_entry(), "operator": "bank"}}
        self.expect("receipt_marked_predicted_in_packet", evaluate({**p, "effects": [forged]}, k2)[0])

    def test_a_call_that_ran_is_not_predicted_and_state_is_not_written(self):
        from amep_protocol import evaluate_predicted
        p, keys, pred = cfo("10:02:00", ran=True)
        self.expect("prediction_for_a_call_that_ran", evaluate_predicted(p, "i-pay", pred, keys))
        self.assertEqual(verdict(evaluate(p, keys)).outcome, "preserved")
        p, keys, pred = cfo("10:02:00")
        state = {}
        evaluate_predicted(p, "i-pay", pred, keys, state=state)
        self.assertEqual(state, {})

    def test_the_cli_predict_command(self):
        p, keys, pred = cfo("10:07:00")
        with tempfile.TemporaryDirectory() as d:
            paths = {}
            for name, v in (("p", p), ("k", keys), ("e", pred)):
                paths[name] = os.path.join(d, f"{name}.json")
                with open(paths[name], "w", encoding="utf-8") as f:
                    json.dump(v, f)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["predict", paths["p"], "--invocation", "i-pay", "--effect", paths["e"], "--keys", paths["k"], "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue()), PREDICTED["cfo_predicted_1007"]["result"])
