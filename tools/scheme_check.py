"""Signature schemes: the entry exam in both languages, and a differential check where they must agree on every case.

  python3 -I tools/scheme_check.py

1. The Python BIP-340 (tools/schemes/bip340.py) takes the exam: the BIP's official vectors, pinned by SHA-256
   (packages/conformance/src/schemes/vectors/bip340/). So does the JavaScript one, through scheme-batch.mjs. Both must
   be certified, 19 of 19, with the same exam record apart from the verifier's name.
2. Mutations of every official vector, where Python and JavaScript must agree on every case: bit flips in the
   signature, the message and the key; r = p and above; s = n and above; keys off the curve and at or above p; wrong
   lengths; and signatures made by a TEST-ONLY signer below, from the vectors' own secret keys: well-formed ones (must
   verify), ones whose R has an odd y (wrong parity, must not), and ones with s negated (must not). Cases with a known
   answer must also give it.
3. babyblueviper1's real exhibit3 events, and the BIP-340 rows of the AP2 amount fixture: the NIP-01 id and the
   signature, in both languages.
4. The plug-in path, in both languages: a toy that accepts every signature fails the exam; AMEP's own BIP-340,
   registered as a plug-in, passes it.
Exit 1 on any failure.
"""
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools", "schemes"))

import bip340  # noqa: E402
from registry import bip340_scheme, bip340_vectors, create_registry, parse_bip340_csv  # noqa: E402

failures = []


def check(cond, what):
    if not cond:
        failures.append(what)
    return cond


# --- 1. the exam, in Python -------------------------------------------------------------------------------------
reg = create_registry()
py_exam = reg.exam("nostr-bip340/1")
check(py_exam["status"] == "certified" and py_exam["passed"] == 19 and not py_exam["failed"],
      "Python BIP-340 exam: %s" % json.dumps(py_exam))

# --- 2. mutations -------------------------------------------------------------------------------------------------
p, n, G = bip340.p, bip340.n, bip340.G
vectors = parse_bip340_csv(bip340_vectors()["bytes"])
csv_rows = bip340_vectors()["bytes"].decode().splitlines()[1:]
secret = {r.split(",")[0]: r.split(",")[1] for r in csv_rows}


def b32(x):
    return x.to_bytes(32, "big")


def flip(b, bit):
    b = bytearray(b)
    b[bit // 8] ^= 0x80 >> (bit % 8)
    return bytes(b)


def test_sign(sk, msg, label, parity="even", negate_s=False):
    """TEST-ONLY BIP-340 signing, to build the wrong-parity cases. Deterministic, not the BIP's nonce rule, and never
    used outside this check."""
    d0 = int.from_bytes(bytes.fromhex(sk), "big")
    P = bip340.point_mul(G, d0)
    d = d0 if P[1] % 2 == 0 else n - d0
    ctr = 0
    while True:
        k = int.from_bytes(hashlib.sha256(b"amep-test-nonce|" + label.encode() + bytes([ctr]) + msg).digest(), "big") % n
        R = bip340.point_mul(G, k)
        if k and (R[1] % 2 == 0) == (parity == "even"):
            break
        ctr += 1
    e = int.from_bytes(bip340.tagged_hash("BIP0340/challenge", b32(R[0]) + b32(P[0]) + msg), "big") % n
    s = (k + e * d) % n
    if negate_s:
        s = (n - s) % n
    return b32(P[0]), b32(R[0]) + b32(s)


def off_curve_x(start):
    x = start
    while bip340.lift_x(x) is not None:
        x += 1
    return x


cases = []  # (label, pk, msg, sig, expect or None)
for v in vectors:
    pk, msg, sig, ok = v["input"]["publicKey"], v["input"]["message"], v["input"]["signature"], v["expect"]
    i = v["id"]
    known = False if ok else None  # a mutation of a valid signature must fail; of an invalid one, only agreement counts
    for bit in (0, 1, 7, 128, 255, 256, 300, 511):
        cases.append(("v%s sig bit %d" % (i, bit), pk, msg, flip(sig, bit), known))
    for bit in (0, 7, 255):
        cases.append(("v%s pk bit %d" % (i, bit), flip(pk, bit), msg, sig, known))
    if msg:
        for bit in (0, len(msg) * 8 - 1):
            cases.append(("v%s msg bit %d" % (i, bit), pk, flip(msg, bit), sig, known))
    cases.append(("v%s msg + 1 byte" % i, pk, msg + b"\x00", sig, known))
    r, s = sig[:32], sig[32:]
    for name, rr in (("r = p", p), ("r = p + 1", p + 1), ("r = 2^256 - 1", 2 ** 256 - 1)):
        cases.append(("v%s %s" % (i, name), pk, msg, b32(rr) + s, False))
    for name, ss in (("s = n", n), ("s = n + 1", n + 1), ("s = 2^256 - 1", 2 ** 256 - 1)):
        cases.append(("v%s %s" % (i, name), pk, msg, r + b32(ss), False))
    for name, x in (("pk off curve", off_curve_x(int.from_bytes(pk, "big") % p)), ("pk = p", p), ("pk = 2^256 - 1", 2 ** 256 - 1)):
        cases.append(("v%s %s" % (i, name), b32(x), msg, sig, False))
    cases.append(("v%s sig 63 bytes" % i, pk, msg, sig[:63], False))
    cases.append(("v%s sig 65 bytes" % i, pk, msg, sig + b"\x00", False))
    cases.append(("v%s pk 31 bytes" % i, pk[1:], msg, sig, False))
    cases.append(("v%s pk 33 bytes" % i, b"\x02" + pk, msg, sig, False))
    if secret.get(i):
        for j, m in enumerate((msg, b"", b"amep", hashlib.sha256(i.encode()).digest())):
            tag = "v%s m%d" % (i, j)
            spk, good = test_sign(secret[i], m, tag)
            cases.append((tag + " test-signed", spk, m, good, True))
            spk, odd = test_sign(secret[i], m, tag, parity="odd")
            cases.append((tag + " odd-y R (wrong parity)", spk, m, odd, False))
            spk, neg = test_sign(secret[i], m, tag, negate_s=True)
            cases.append((tag + " s negated", spk, m, neg, False))

py_results = [bip340.verify(pk, m, sg) for (_, pk, m, sg, _) in cases]

# --- 3. Nostr events --------------------------------------------------------------------------------------------
with open(os.path.join(ROOT, "interop", "ap2", "exhibit3", "exhibit3_settled_receipt.json"), encoding="utf-8") as f:
    ex3 = json.load(f)
with open(os.path.join(ROOT, "packages", "conformance", "test", "fixtures", "ap2", "amount-bundles.json"), encoding="utf-8") as f:
    amount = json.load(f)
events = [("exhibit3 verdict event", ex3["request"]["event"], True), ("exhibit3 payment receipt event", ex3["response"]["event"], True)]
for bid, b in amount["bundles"].items():
    for s in b.get("settlements", []):
        if isinstance(s, dict) and s.get("scheme") == "nostr-bip340/1":
            events.append(("amount-bundles.json " + bid, s["event"], bid == "obs-exhibit3-real"))
py_events = [bip340.verify_nostr_event(e) for (_, e, _) in events]

# --- 4. plug-ins, in Python -------------------------------------------------------------------------------------
preg = create_registry(builtins=False)
toy = preg.register_scheme({"name": "x-toy-accept-all/1", "verifier": {"name": "toy", "version": "0"},
                            "verify": lambda i: True, "vectors": bip340_vectors()})
plug = preg.register_scheme({**bip340_scheme(), "name": "x-bip340-plugin/1"})
py_plugins = {"toy": {"status": toy["status"], "passed": toy["passed"], "failed": len(toy["failed"])},
              "bip340": {"status": plug["status"], "passed": plug["passed"], "by": plug["by"]}}
check(py_plugins == {"toy": {"status": "failed", "passed": 9, "failed": 10}, "bip340": {"status": "certified", "passed": 19, "by": "plug-in"}},
      "Python plug-ins: %s" % py_plugins)
check(preg.status("x-toy-accept-all/1") == "unsupported", "a failed plug-in reads unsupported")

# --- the JavaScript side ----------------------------------------------------------------------------------------
payload = json.dumps({"cases": [{"pk": pk.hex(), "msg": m.hex(), "sig": sg.hex()} for (_, pk, m, sg, _) in cases],
                      "events": [e for (_, e, _) in events]})
proc = subprocess.run(["node", os.path.join(ROOT, "packages", "conformance", "test", "scheme-batch.mjs")],
                      input=payload.encode(), capture_output=True, check=False)
if proc.returncode != 0:
    sys.exit("scheme-batch.mjs failed: " + proc.stderr.decode(errors="replace"))
js = json.loads(proc.stdout)


def comparable(e):
    return {k: v for k, v in e.items() if k != "verifier"}


check(js["exam"]["status"] == "certified" and js["exam"]["passed"] == 19, "JS BIP-340 exam: %s" % json.dumps(js["exam"]))
check(comparable(js["exam"]) == comparable(py_exam), "the two exam records differ:\n  js %s\n  py %s" % (comparable(js["exam"]), comparable(py_exam)))
check(js["plugins"] == py_plugins, "plug-in exams differ: js %s, py %s" % (js["plugins"], py_plugins))

disagree = known_wrong = 0
for (label, _, _, _, expect), a, b in zip(cases, py_results, js["results"]):
    if a is not b:
        disagree += 1
        check(False, "disagree on %s: python %s, js %s" % (label, a, b))
    elif expect is not None and a is not expect:
        known_wrong += 1
        check(False, "%s: both say %s, expected %s" % (label, a, expect))
for (label, _, expect), a, b in zip(events, py_events, js["events"]):
    check(a == b, "disagree on %s: python %s, js %s" % (label, a, b))
    check(a["ok"] is expect, "%s: ok %s, expected %s" % (label, a["ok"], expect))

known = sum(1 for c in cases if c[4] is not None)
print("BIP-340 exam (official vectors, sha256 %s): python %d/19, js %d/19"
      % (py_exam["vectors"]["sha256"][:12], py_exam["passed"], js["exam"]["passed"]))
print("differential: %d cases (%d with a known answer, %d test-signed valid), %d disagreements, %d wrong known answers"
      % (len(cases), known, sum(1 for c in cases if c[4] is True), disagree, known_wrong))
print("nostr events: %d checked in both (%s)" % (len(events), ", ".join("%s: %s" % (l, "ok" if r["ok"] else "fails") for (l, _, _), r in zip(events, py_events))))
print("plug-ins: toy accept-all %s (%d/19), BIP-340 via the plug-in API %s (%d/19), in both" % (
    py_plugins["toy"]["status"], py_plugins["toy"]["passed"], py_plugins["bip340"]["status"], py_plugins["bip340"]["passed"]))
if failures:
    for f in failures[:40]:
        print("FAIL:", f)
    sys.exit(1)
print("ok")
