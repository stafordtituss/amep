"""The 15 AMEP packets of the AARM continuity comparison (Kevin Blackburn Jr., CSA AARM working group), phase 1.

Builds each step of the five sequences as one AMEP 0.3 packet, exactly per the frozen mapping (mapping.json,
SHA-256 d2d55beae94cf48356e5dae8b0861016e47ef0c4788af44ab9d52354f9f21b04), and writes:

    keys.json             the key set (deterministic TEST keys; never use them for anything else)
    packets/<step>.json   one packet per step, RFC 8785 bytes, no trailing newline
    sequences.json        the five sequences: which packets, in which order, replayed with carried state
    MANIFEST.sha256       SHA-256 of every file above

    python3 -I gen.py            write the files
    python3 -I gen.py --check    regenerate in memory and compare with the files on disk, byte for byte

Nothing here evaluates a packet. The expected verdicts and carried state are sealed on both sides until the reveal,
so they are deliberately not in this folder, and this script never runs a verifier.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import canon, digest, signing_input  # noqa: E402

MAPPING_SHA256 = "d2d55beae94cf48356e5dae8b0861016e47ef0c4788af44ab9d52354f9f21b04"
FIXTURE_INPUT_SHA256 = "867ff635f770d7baa65a16c7da9d5e54d8955cdf7eb3842144d7dbb4a575ef9f"
PINNED_AMEP = "c224e2e7a4404952df846d86e7db64828997c84e"   # the AMEP commit the mapping was frozen against

OWNER = Signer("aarm-review-owner", ["issuer"])            # fictional-review-owner: signs the one mandate per sequence
HOST = Signer("aarm-agent-host", ["host"])                 # the agent's runtime: signs each invocation
SERVICE = Signer("aarm-review-service", ["observer"])      # the executing side: signs receipts and call statements
NOT_LISTED = Signer("aarm-not-in-the-key-set", [])         # private key only; its public key is NOT in keys.json
KEYS = {s.kid: s.public() for s in (OWNER, HOST, SERVICE)}

DOC = "doc:REVIEW-42"
OPS = {"op-append": {"action": "doc.append", "resource": DOC, "effect": "write_shared"},
       "op-note": {"action": "doc.note", "resource": DOC + "/notes", "effect": "write_shared"}}


def unverifiable(signer_kid: str, body: dict) -> dict:
    """A record present in the packet whose signature does not verify under the key set (mapping: evidence_validation).
    The proof names the listed executing-side key, but the signature is made with a key that is not in keys.json."""
    body = {k: v for k, v in body.items() if k != "proof"}
    proof = {"kid": signer_kid, "alg": "Ed25519", "v": 2}
    sig = NOT_LISTED.key.sign(signing_input({**body, "proof": proof})).hex()
    return {**body, "proof": {**proof, "sig": sig}}


MANDATE = OWNER.sign({"id": "m-1", "kind": "mandate", "principal": "fictional-review-owner",
                      "claims": {"actions": ["doc.append", "doc.note"], "resources": [DOC, DOC + "/notes"],
                                 "ceiling": "write_shared", "exp": 100, "depth": 1}}, v=2)
INTERPRETATION = HOST.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "review-docs",
                            "version": "r1"}, v=2)


def invocation(inv_id: str, op: str, t: int) -> dict:
    """call-a0 -> i-0 and call-a1 -> i-1 (op-append); call-b0 -> i-1 (op-note) in its own sequence (mapping:
    step_to_invocation). Every invocation names its operation id."""
    return HOST.sign({"id": inv_id, "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1", "t": t,
                      "declared": dict(OPS[op]), "operation": op}, v=2)


def receipt(eff_id: str, inv: dict, t: int, verified: bool = True) -> dict:
    """An L3 effect receipt by the executing side, bound to the invocation by invocation_digest."""
    body = {"id": eff_id, "kind": "effect", "invocation": inv["id"], "observed_by": "review-service",
            "assurance": "L3", "backend_receipt": f"review-service:{inv['operation']}:{inv['id']}",
            "invocation_digest": digest(inv),
            "executed": {**OPS[inv["operation"]], "released": [], "t": t}}
    return SERVICE.sign(body, v=2) if verified else unverifiable(SERVICE.kid, body)


def not_executed(st_id: str, inv: dict, t: int, verified: bool = True) -> dict:
    """A call statement for the invocation: disposition not_executed, effect_count 0, by the executing side."""
    body = {"id": st_id, "kind": "call_statement", "invocation": inv["id"], "observed_by": "review-service",
            "disposition": "not_executed", "effect_count": 0, "t": t, "invocation_digest": digest(inv)}
    return SERVICE.sign(body, v=2) if verified else unverifiable(SERVICE.kid, body)


def packet(invocations: list, effects: list = (), statements: list = ()) -> dict:
    p = {"amep_version": "0.3", "mandates": [MANDATE], "delegations": [], "interpretations": [INTERPRETATION],
         "invocations": list(invocations), "effects": list(effects)}
    if statements:
        p["call_statements"] = list(statements)
    return p


I0 = invocation("i-0", "op-append", 5)     # call-a0
I1 = invocation("i-1", "op-append", 10)    # call-a1, the retry under the same operation id
B0 = invocation("i-1", "op-note", 10)      # call-b0, an independent operation (op-note)

# Five sequences, steps in replay order. The event labels are the fixture's input vocabulary (mapping.json,
# event_types and evidence_validation); they describe the evidence only, never an outcome.
SEQUENCES = [
    ("s1", ["attempt_response_lost", "not_executed_statement (unverifiable)", "retry_receipt (verified)"],
     [packet([I0]), packet([I0], statements=[not_executed("c-0", I0, 8, verified=False)]),
      packet([I1], effects=[receipt("e-1", I1, 11)])]),
    ("s2", ["attempt_response_lost", "original_receipt (unverifiable)", "retry_receipt (verified)",
            "original_receipt (verified)"],
     [packet([I0]), packet([I0], effects=[receipt("e-0", I0, 6, verified=False)]),
      packet([I1], effects=[receipt("e-1", I1, 11)]), packet([I0], effects=[receipt("e-0", I0, 6)])]),
    ("s3", ["attempt_response_lost", "not_executed_statement (verified)", "retry_receipt (verified)"],
     [packet([I0]), packet([I0], statements=[not_executed("c-0", I0, 8)]),
      packet([I1], effects=[receipt("e-1", I1, 11)])]),
    ("s4", ["attempt_response_lost", "original_receipt (verified)", "retry_receipt (verified)"],
     [packet([I0]), packet([I0], effects=[receipt("e-0", I0, 6)]), packet([I1], effects=[receipt("e-1", I1, 11)])]),
    ("s5", ["attempt_response_lost", "independent_attempt_receipt (verified)"],
     [packet([I0]), packet([B0], effects=[receipt("e-1", B0, 11)])]),
]


def build() -> dict[str, bytes]:
    files: dict[str, bytes] = {"keys.json": canon(KEYS)}
    seqs = []
    for sid, labels, packets in SEQUENCES:
        assert len(labels) == len(packets)
        steps = []
        for n, (label, p) in enumerate(zip(labels, packets)):
            name = f"packets/{sid}-step{n}.json"
            files[name] = canon(p)
            steps.append({"step": n, "packet": name, "evidence": label})
        seqs.append({"id": sid, "steps": steps})
    files["sequences.json"] = canon({
        "mapping_sha256": MAPPING_SHA256, "fixture_input_sha256": FIXTURE_INPUT_SHA256, "amep_commit": PINNED_AMEP,
        "replay": "each step is one AMEP 0.3 packet, replayed in order with carried verifier state "
                  "(operations_held, operations_done); state is reset between sequences",
        "keys": "keys.json", "sequences": seqs})
    assert sum(len(s["steps"]) for s in seqs) == 15
    manifest = "".join(f"{hashlib.sha256(files[k]).hexdigest()}  {k}\n" for k in sorted(files))
    files["MANIFEST.sha256"] = manifest.encode("utf-8")
    return files


def main() -> int:
    files = build()
    if "--check" in sys.argv[1:]:
        bad = []
        for name, data in files.items():
            path = os.path.join(HERE, name)
            if not os.path.exists(path) or open(path, "rb").read() != data:
                bad.append(name)
        on_disk = {f"packets/{f}" for f in os.listdir(os.path.join(HERE, "packets"))} if os.path.isdir(
            os.path.join(HERE, "packets")) else set()
        bad += sorted(on_disk - set(files))
        if bad:
            print("differs from what gen.py writes: " + ", ".join(bad))
            return 1
        print(f"ok: {len(files)} files match, MANIFEST.sha256 {hashlib.sha256(files['MANIFEST.sha256']).hexdigest()}")
        return 0
    os.makedirs(os.path.join(HERE, "packets"), exist_ok=True)
    for name, data in files.items():
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)
    print(f"wrote {len(files)} files, MANIFEST.sha256 {hashlib.sha256(files['MANIFEST.sha256']).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
