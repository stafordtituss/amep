#!/usr/bin/env python3
"""Map Appendix A.8 of draft-thaha-scitt-agent-execution-evidence (vectors at sijil-ietf commit 8def88a) into one
AMEP 0.3 packet.

    python3 -I interop/scitt/sijil-a8/import_a8.py SIJIL_CHECKOUT [OUT_DIR]

SIJIL_CHECKOUT is a checkout of https://github.com/devinwarp/sijil-ietf at 8def88a. Only its data files are read:
nothing from it is imported or run. OUT_DIR defaults to this folder; the importer writes keys.json and packet.json
there. Every AMEP signature is Ed25519 and deterministic, so two runs give byte-identical files.

Mapping choices (also in README.md):
- Agent Credential (agent-credential.cose) -> mandate m-cred, signed with the draft's Issuer test key (seed 0x11).
  The credential grants no scope, so the claims are "*" on "*", ceiling financial: only time and revocation decide.
- Revocation Statement (agent-credential-revocation.cose, A.8) -> revocation r-a8 of m-cred, t = iat, same key.
- Execution Receipts seq 1 (inference) and seq 3 (send_invoice, the allow after the confirm at seq 2), read from
  complete-bundle.cbor -> invocations signed by the same key, which is the Evidence Service key in the draft.
  Seq 1's effect is the Evidence Service's own record (class read, L1). task_start (seq 0), task_end (seq 4) and the
  confirm (seq 2) are not calls and are not mapped as invocations.
- Admission receipt seq 0 (A.6, vectors.txt, diagnostic notation only) -> the effect of the send_invoice call,
  signed with the draft's serving-party test key (seed 0x44), at L3.
Each AMEP object carries x-sijil: the draft's values it came from. Verifiers ignore x- members (spec 5.2).
"""
import datetime
import hashlib
import json
import os
import re
import sys

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "packages", "python", "src"))
from amep_protocol import sdk  # noqa: E402

COMMIT = "8def88a2b5a30193238dec7c86f574a74c99e684"
PINNED = {   # SHA-256 of each input at 8def88a; the importer refuses any other bytes
    "vectors/agent-credential.cose": "c5244f19affe7869c7831f7232e28cc2df7f0d552d3ac2479045e957cc709ceb",
    "vectors/agent-credential-revocation.cose": "1a6bda1673530e924da2f34f326226a3aefce2cf244cea9c447846f659f3eca5",
    "vectors/complete-bundle.cbor": "51bc26aa687da306e4cd3d441f9cb7db276e1ca24bded5f3dd205e44b27fd159",
    "vectors/vectors.txt": "594f4ef6fe5160b3de70c986708094d7adcf95b25e19b6091b26ca1e05a2071f",
}
HARNESS_SEED, SERVING_SEED = bytes.fromhex("11" * 32), bytes.fromhex("44" * 32)   # Appendix A.1 test seeds
HARNESS_PK = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"           # as stated in A.1
SERVING_PK = "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48"


def need(cond, what):
    if not cond:
        sys.exit(f"import_a8: {what}")


def read(root, rel):
    b = open(os.path.join(root, rel), "rb").read()
    need(hashlib.sha256(b).hexdigest() == PINNED[rel], f"{rel} is not the file at {COMMIT[:7]}")
    return b


def statement_digest(raw: bytes) -> str:
    """The draft's statement digest, for a Signed Statement whose unprotected header is already the empty map."""
    need(cbor2.loads(raw).value[1] == {}, "expected an empty unprotected header")
    return hashlib.sha256(raw).hexdigest()


def cose_verify(tag, pk: bytes):
    """COSE_Sign1 (RFC 9052) EdDSA: the signature is over the canonical Sig_structure. Raises on failure."""
    phdr_b, _, payload, sig = tag.value
    Ed25519PublicKey.from_public_bytes(pk).verify(sig, cbor2.dumps(["Signature1", phdr_b, b"", payload], canonical=True))


def iso_ms(ms: int) -> str:
    """Milliseconds since the epoch as RFC 3339 UTC, in integer arithmetic (no float rounding)."""
    s, m = divmod(ms, 1000)
    d = datetime.datetime.fromtimestamp(s, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{d}.{m:03d}Z" if m else f"{d}Z"


def diag_section(text: str, title: str):
    """Parse one section of vectors.txt: the diagnostic notation subset it uses (maps, arrays, ints, text, h'')."""
    start = text.index(f"--- {title}\n") + len(f"--- {title}\n")
    body = text[start:text.index("\n--- ", start)]
    toks = re.findall(r"h'[0-9a-f]*'|\"(?:[^\"\\]|\\.)*\"|-?\d+|[{}\[\]:,]", body)
    pos = 0

    def val():
        nonlocal pos
        t = toks[pos]
        pos += 1
        if t == "{":
            m = {}
            while toks[pos] != "}":
                k = val()
                need(toks[pos] == ":", "diagnostic notation: expected ':'")
                pos += 1
                m[k] = val()
                if toks[pos] == ",":
                    pos += 1
            pos += 1
            return m
        if t == "[":
            a = []
            while toks[pos] != "]":
                a.append(val())
                if toks[pos] == ",":
                    pos += 1
            pos += 1
            return a
        if t.startswith("h'"):
            return bytes.fromhex(t[2:-1])
        if t.startswith('"'):
            return json.loads(t)
        return int(t)

    v = val()
    need(pos == len(toks), f"trailing tokens in section {title}")
    return v


def main(root, out):
    cred_raw = read(root, "vectors/agent-credential.cose")
    rev_raw = read(root, "vectors/agent-credential-revocation.cose")
    bundle = cbor2.loads(read(root, "vectors/complete-bundle.cbor"))
    vtxt = read(root, "vectors/vectors.txt").decode("utf-8")

    harness = sdk.Key("sijil-harness", ["issuer", "host", "observer"], Ed25519PrivateKey.from_private_bytes(HARNESS_SEED))
    serving = sdk.Key("sijil-serving", ["observer"], Ed25519PrivateKey.from_private_bytes(SERVING_SEED))
    need(harness.public_entry()["x"] == HARNESS_PK and serving.public_entry()["x"] == SERVING_PK,
         "the A.1 seeds do not give the A.1 public keys")

    # The draft's own checks, on its own bytes: signatures, same Issuer, and subject_digest = statement digest.
    cred, rev = cbor2.loads(cred_raw), cbor2.loads(rev_raw)
    cose_verify(cred, bytes.fromhex(HARNESS_PK))
    cose_verify(rev, bytes.fromhex(HARNESS_PK))
    cp, rp = cbor2.loads(cred.value[0]), cbor2.loads(rev.value[0])
    cpl, rpl = cbor2.loads(cred.value[2]), cbor2.loads(rev.value[2])
    need(cp[15]["aee_type"] == 1 and cpl[1] == 1, "agent-credential.cose is not an Agent Credential")
    need(rp[15]["aee_type"] == 8 and rpl[1] == 8, "agent-credential-revocation.cose is not a Revocation")
    need(rp[4] == cp[4] and rp[15][1] == cp[15][1] and rp[15][2] == cp[15][2], "revocation not from the credential's Issuer")
    cred_digest = statement_digest(cred_raw)
    need(rpl[2] == [-16, bytes.fromhex(cred_digest)], "subject_digest is not the credential's statement digest")
    iss, sub = cp[15][1], cp[15][2]

    # The receipts are those of the complete Bundle, under the same credential.
    bcred = [s for s in bundle[1] if cbor2.loads(s.value[0])[15]["aee_type"] == 1]
    need(len(bcred) == 1 and bcred[0].value[2] == cred.value[2] and bcred[0].value[0] == cred.value[0],
         "the Bundle's Agent Credential is not agent-credential.cose")
    recs = {r[2]: r for r in bundle[2]}
    r1, r2, r3 = recs[1], recs[2], recs[3]
    need(r1[4] == 3 and r1[6] == 1, "seq 1 is not an allowed inference")
    need(r2[4] == 4 and r2[6] == 3 and r3[4] == 4 and r3[6] == 1 and r3[19] == 2, "seq 2/3 are not confirm then allow")
    need(all(r[9] == sub for r in recs.values()), "a receipt names another agent_id")
    adm = diag_section(vtxt, "A.6 Admission receipt seq 0")
    need(adm[4] == 7 and adm[6] == 1, "A.6 is not an allowed admission")
    need(adm[29] == r3[29] and adm[25] == r3[25] and adm[20] == sub, "A.6 is not the receiving side of seq 3's call")
    need(adm[21][3] == hashlib.sha256(cbor2.dumps(r3, canonical=True)).digest(), "A.6 caller_ref is not seq 3")
    method, path = adm[16].split(" ", 1)
    host = r3[17]

    validity = cpl[7]
    principal = cpl[10][2]                     # responsible_entity
    model = r1[16]
    resource = f"https://{host}{path}"         # egress_host of seq 3, path of the admission's target
    action = f"http.{method.lower()}"

    sign = lambda k, o: k.sign(o, v=2)  # noqa: E731
    mandate = {**sdk.mandate("m-cred", principal, sdk.claims(["*"], ["*"], "financial", iso_ms(validity[2] * 1000),
                                                               nbf=iso_ms(validity[1] * 1000)),
                             issuer=iss, subject_agent=sub),
               "x-sijil": {"file": "vectors/agent-credential.cose", "aee_type": 1, "statement_digest": cred_digest}}
    revocation = {**sdk.revocation("m-cred", iso_ms(rpl[4] * 1000), id="r-a8",
                                   reason=f"{rpl[5]} (reason_code {rpl[3]}, key-compromise)"),
                  "x-sijil": {"file": "vectors/agent-credential-revocation.cose", "aee_type": 8,
                              "statement_digest": statement_digest(rev_raw), "subject_digest": rpl[2][1].hex(),
                              "reason_code": rpl[3], "iat": rpl[4]}}
    interp = sdk.interpretation("a-1", "sijil-a8-import", "1")

    def rx(r):
        return {"source": "vectors/complete-bundle.cbor", "seq": r[2], "record_type": r[4], "decision": r[6],
                "ts": r[14], "record_hash": hashlib.sha256(cbor2.dumps(r, canonical=True)).hexdigest()}

    t1, t3, ta = iso_ms(r1[14]), iso_ms(r3[14]), iso_ms(adm[14])
    i1 = {**sdk.invocation("i-seq1", "m-cred", "a-1", t1, "model.infer", f"model:{model}", "read", actor=sub),
          "x-sijil": rx(r1)}
    e1 = {**sdk.effect("e-seq1", "i-seq1", iss, "L1", sdk.effect_body("model.infer", f"model:{model}", "read", t1)),
          "x-sijil": {"seq": 1, "note": "the Evidence Service's own record of the inference"}}
    i3 = {**sdk.invocation("i-seq3", "m-cred", "a-1", t3, action, resource, "external_send", actor=sub),
          "x-sijil": {**rx(r3), "confirm_seq": r3[19], "target": r3[16], "txn": r3[25], "call_digest": r3[29][1].hex(),
                      "confirm": rx(r2)}}
    ea = {**sdk.effect("e-adm0", "i-seq3", "https://api.customer.example/evidence", "L3",
                       sdk.effect_body(action, resource, "external_send", ta)),
          "x-sijil": {"source": "vectors/vectors.txt, A.6 Admission receipt seq 0", "record_type": adm[4],
                      "decision": adm[6], "ts": adm[14], "target": adm[16], "txn": adm[25],
                      "caller_ref_record_hash": adm[21][3].hex()}}

    objects = [sign(harness, mandate), sign(harness, interp), sign(harness, i1), sign(harness, e1),
               sign(harness, i3), sign(serving, ea), sign(harness, revocation)]
    packet = sdk.packet(*objects, amep_version="0.3")
    keys = sdk.keyset(harness, serving)
    keys["sijil-harness"]["controller"] = iss
    os.makedirs(out, exist_ok=True)
    for name, obj in (("keys.json", keys), ("packet.json", packet)):
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(obj, indent=1, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__.split("\n\n")[1])
    main(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else HERE)
