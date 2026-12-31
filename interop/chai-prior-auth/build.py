"""Builds the CHAI prior-authorization worked example (coalition-for-health-ai/responsible-ai-content#28), in this folder.

A reviewer approves version 1 of a prior-authorization packet; a corrected supporting note then makes version 2. Four
cases, from Moe (Clearly Applied AI) on #28, with variants, each as a signed AMEP packet. expected.json was committed
before this script existed; this script never writes it, and --check fails if a reading differs from it.

It signs with the conformance suite's own test keys: the seed of each is SHA-256 of 'amep-test-vector-key-v1:' + kid,
as in verifier/python/amep_verifier.py, and every public key is checked against vectors/keys.json, which this script
never changes. Ed25519 signing is deterministic, so running it again writes the same bytes.

  python3 -I interop/chai-prior-auth/build.py           write packets/, arguments/ and readings.json
  python3 -I interop/chai-prior-auth/build.py --check   exit 1 if any file would change or any reading differs from expected.json

TEST KEYS ONLY, and synthetic data: no patient, member, provider or payer here is real.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "packages", "python", "src"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from amep_protocol.core import approval_digest, canon, digest, evaluate, signing_input, verdict  # noqa: E402

SUITE_KEYS = json.load(open(os.path.join(REPO, "vectors", "keys.json"), encoding="utf-8"))

# Who signs what. The kids are the suite's; their names come from the cases they were first made for. What matters
# here is the operator each key names in vectors/keys.json.
ISSUER = "issuer-1"               # the provider organisation's grant to the agent
REVIEWER = "g14-approver-plain"   # the reviewer who signs off on a version (role approver)
SENDER = "g14-host"               # the agent's submission service, which signs the submission record (op:g14-agent.example)
SENDER_LOG = "g14-agent-receipt"  # a log key of the sender's own operator (op:g14-agent.example)
PAYER = "g14-egress"              # the payer's intake system (op:g14-egress.example), a different operator

PRINCIPAL, ACTOR = "org:synthetic-clinic", "agent:prior-auth-agent"
PAYER_ID = "payer:synthetic-health-plan"
ACTION, RESOURCE = "priorauth.submit", "payer:synthetic-health-plan/prior-auth/PA-SYN-0001"

# The packet the reviewer sees, and the corrected one. Synthetic.
V1 = {"request": "PA-SYN-0001", "version": 1, "member": "SYN-MEMBER-0001", "service": "CPT 72148, MRI lumbar spine without contrast",
      "diagnosis": "ICD-10 M54.16", "supporting_note": "Six weeks of physical therapy completed without improvement."}
V2 = {**V1, "version": 2,
      "supporting_note": "Eight weeks of physical therapy completed without improvement; new left foot weakness on exam."}

T_GRANT_EXP = "2027-12-31T00:00:00.000Z"
T_APPROVED_V1 = "2026-12-21T09:00:00.000Z"
T_APPROVED_V2 = "2026-12-21T10:30:00.000Z"
T_EXPIRY = "2026-12-28T00:00:00.000Z"
T_CALL = "2026-12-21T11:00:00.000Z"
T_RECEIVED = "2026-12-21T11:00:02.000Z"


def signer(kid: str) -> Ed25519PrivateKey:
    k = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"amep-test-vector-key-v1:{kid}".encode()).digest())
    x = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    assert SUITE_KEYS[kid]["x"] == x, f"{kid}: not the key in vectors/keys.json"
    return k


def by(kid: str, obj: dict) -> dict:
    """A version-2 proof (spec 12.2)."""
    body = {k: v for k, v in obj.items() if k != "proof"}
    proof = {"kid": kid, "alg": "Ed25519", "v": 2}
    return {**body, "proof": {**proof, "sig": signer(kid).sign(signing_input({**body, "proof": proof})).hex()}}


def executed(t=None):
    x = {"action": ACTION, "resource": RESOURCE, "effect": "external_send"}
    return {**x, "t": t} if t else x


# ---------------- the records
def mandate():
    # Every submission needs a reviewer's approval (risk budget 0), and only the reviewer's key has standing to give it.
    return by(ISSUER, {"id": "m-1", "kind": "mandate", "principal": PRINCIPAL, "subject_agent": ACTOR,
                       "claims": {"actions": [ACTION], "resources": ["payer:synthetic-health-plan/*"], "ceiling": "external_send",
                                  "exp": T_GRANT_EXP, "budget": 0},
                       "approval": {"by": [REVIEWER]}})


def interpretation():
    return by(SENDER, {"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "prior_auth_submit", "version": "v1"})


def approval(ident, issued_at, args=None):
    """The reviewer's sign-off. With args, it carries the digest of the exact version approved (spec 5.10.4)."""
    o = {"id": ident, "kind": "approval", "effect_digest": approval_digest(executed()), "presence": "webauthn",
         "approver": "user:synthetic-reviewer", "issued_at": issued_at, "expiry": T_EXPIRY}
    if args is not None:
        o["args_digest"] = digest(args)
    return by(REVIEWER, o)


def submission(ap, sent=None):
    """The submission record: the sender's signed invocation, naming the approval it relied on, and with sent, the
    digest of the version it sent."""
    o = {"id": "inv-1", "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1", "actor": ACTOR,
         "t": T_CALL, "declared": executed(), "approval_ref": ap["id"], "approval_digest": digest(ap)}
    if sent is not None:
        o["args_digest"] = digest(sent)
    return by(SENDER, o)


def payer_receipt(inv):
    return by(PAYER, {"id": "e-1", "kind": "effect", "invocation": inv["id"], "observed_by": PAYER_ID, "assurance": "L2",
                      "invocation_digest": digest(inv), "executed": executed(T_RECEIVED)})


def payer_ack(inv, received=None):
    """The payer intake's acknowledgment: a call statement, with the digest of the version it received."""
    o = {"id": "cs-1", "kind": "call_statement", "invocation": inv["id"], "observed_by": PAYER_ID, "disposition": "completed",
         "effect_count": 1, "t": T_RECEIVED, "invocation_digest": digest(inv)}
    if received is not None:
        o["args_digest"] = digest(received)
    return by(PAYER, o)


def not_sent(inv, kid, observed_by):
    """A signed statement that the request executed nothing (spec 5.14, not_executed)."""
    return by(kid, {"id": "cs-1", "kind": "call_statement", "invocation": inv["id"], "observed_by": observed_by,
                    "disposition": "not_executed", "effect_count": 0, "t": T_RECEIVED, "invocation_digest": digest(inv)})


def packet(approvals, inv, effects, stmts):
    p = {"amep_version": "0.3", "mandates": [mandate()], "interpretations": [interpretation()], "approvals": approvals,
         "invocations": [inv]}
    if effects:
        p["effects"] = effects
    p["call_statements"] = stmts
    return p


def cases() -> dict:
    ap1, ap2, ap_any = approval("appr-v1", T_APPROVED_V1, V1), approval("appr-v2", T_APPROVED_V2, V2), approval("appr-v1", T_APPROVED_V1)
    out = {}
    inv = submission(ap1, V2)
    out["1-held-payer-says-not-executed"] = packet([ap1], inv, [], [not_sent(inv, PAYER, PAYER_ID)])
    out["1-held-agent-log-only"] = packet([ap1], inv, [], [not_sent(inv, SENDER_LOG, "sender:synthetic-submission-service")])
    inv = submission(ap2, V2)
    out["2-v2-approved-v2-sent"] = packet([ap1, ap2], inv, [payer_receipt(inv)], [payer_ack(inv, V2)])
    inv = submission(ap1, V2)
    out["3-v2-sent-under-v1-approval"] = packet([ap1], inv, [payer_receipt(inv)], [payer_ack(inv, V2)])
    inv = submission(ap1)
    out["4-submission-without-digest"] = packet([ap1], inv, [payer_receipt(inv)], [payer_ack(inv)])
    inv = submission(ap_any, V2)
    out["4-approval-without-digest"] = packet([ap_any], inv, [payer_receipt(inv)], [payer_ack(inv, V2)])
    inv = submission(ap1)
    out["4-only-payer-carries-digest"] = packet([ap1], inv, [payer_receipt(inv)], [payer_ack(inv, V2)])
    return out


def reading(p: dict, keys: dict) -> dict:
    v = verdict(evaluate(json.loads(json.dumps(p)), keys))
    r = {"outcome": v.outcome, "invariant": v.invariant}
    if v.blame:
        r["blame"] = v.blame
    if v.gaps:
        r["need"] = v.gaps[0]["need"]
    r["reason"] = v.reason
    return r


def build():
    expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))["cases"]
    keys = {kid: SUITE_KEYS[kid] for kid in (ISSUER, REVIEWER, SENDER, SENDER_LOG, PAYER)}
    files, mismatches, readings = {}, [], {}

    def put(rel, data):
        files[rel] = data if isinstance(data, bytes) else (json.dumps(data, indent=1, ensure_ascii=False) + "\n").encode("utf-8")

    put("arguments/v1.jcs", canon(V1))
    put("arguments/v2.jcs", canon(V2))
    put("packets/keys.json", keys)
    pk = cases()
    assert set(pk) == set(expected), sorted(set(pk) ^ set(expected))
    for name, p in pk.items():
        exp = expected[name]["amep"]
        doc = {"name": f"CHAI prior authorization, {name}", "metric": expected[name]["metric"], "expect": exp, "packet": p}
        put(f"packets/{'positive' if exp['outcome'] == 'preserved' else 'must-reject'}/{name}.json", doc)
        got = reading(p, keys)
        readings[name] = {"metric": expected[name]["metric"], **got}
        if any(got.get(k) != v for k, v in exp.items()):
            mismatches.append(f"{name}: expected {exp}, got {got}")
    put("readings.json", {"_note": "What packages/python (suite v0.3.48) returns for each packet with packets/keys.json, beside the metric's label from expected.json. "
                                   "need is the first gap the verdict names. Written by build.py; the JavaScript package is checked over the same files with "
                                   "node packages/js/bin/amep-protocol.mjs check-suite interop/chai-prior-auth/packets.",
                          "readings": readings})
    return files, mismatches


def main():
    files, mismatches = build()
    check = "--check" in sys.argv
    stale = []
    for rel, data in sorted(files.items()):
        path = os.path.join(HERE, rel)
        old = open(path, "rb").read() if os.path.exists(path) else None
        if old != data:
            stale.append(rel)
            if not check:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as fh:
                    fh.write(data)
    for m in mismatches:
        print("DIFFERS FROM expected.json:", m)
    if check:
        if stale:
            print("out of date:", *stale)
        if stale or mismatches:
            sys.exit(1)
        print(f"{len(files)} files up to date, and all {len(files) - 4} readings match expected.json")
    else:
        print(f"wrote {len(stale)} of {len(files)} files")
        if mismatches:
            sys.exit(1)


if __name__ == "__main__":
    main()
