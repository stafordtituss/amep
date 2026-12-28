"""Six inputs that spec/verify-by-hand.md accepted on 962f932e and the spec refuses, built from the d1 and d2 dispute
packages, and the check that the page's steps and both reference verifiers refuse each of them.

Found by Laurie Scheepers (GRASP), who checked d1 and d2 by the page's steps without AMEP's code
(CodeTonight-SA/grasp#48). expected.json was committed before the page, tools/verify_by_hand.sh and the cases changed.

  python3 -I interop/payment-dispute/by-hand/check.py           write cases/ and check
  python3 -I interop/payment-dispute/by-hand/check.py --check   rebuild in memory, compare with cases/, and check

The JavaScript verifier runs through its CLI, verifier/typescript/amep_verifier.mjs --packet. The by-hand steps run through tools/verify_by_hand.sh, which needs jq, xxd, shasum and OpenSSL 3 or later (set OPENSSL,
or it tries /opt/homebrew/bin/openssl and then openssl). Without them that part is skipped and says so.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DISPUTE = os.path.dirname(HERE)
ROOT = os.path.abspath(os.path.join(DISPUTE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import evaluate_text  # noqa: E402


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def build() -> dict:
    """{case: {"packet.json": text, "keys.json": text}}, each a small change to d1 or d2 as published."""
    d1 = read(os.path.join(DISPUTE, "cases", "d1-approved-purchase", "packet.json"))
    d2 = read(os.path.join(DISPUTE, "cases", "d2-off-intent-purchase", "packet.json"))
    keys = json.loads(read(os.path.join(DISPUTE, "keys.json")))
    dump = lambda o: json.dumps(o, indent=1) + "\n"   # noqa: E731
    out = {}

    # 12.1: "limits": [] before the mandate's real limits. jq keeps the last, a first-wins parser the empty one.
    text = d1.replace('"limits": [', '"limits": [],\n    "limits": [', 1)
    assert text != d1
    out["h1-duplicate-limits"] = {"packet.json": text, "keys.json": dump(keys)}

    # 12.2: the receipt signed again by the bank's own key, as a version-1 proof, in a packet that declares 0.3
    p = json.loads(d1)
    p["effects"][0] = Signer("issuing-bank-payments").sign(p["effects"][0], v=1)
    out["h2-version-1-proof-in-a-0.3-packet"] = {"packet.json": dump(p), "keys.json": dump(keys)}

    # 12.2: the receipt's proof names ES256; its key is Ed25519. The signature itself is untouched.
    p = json.loads(d1)
    p["effects"][0]["proof"]["alg"] = "ES256"
    out["h3-proof-alg-differs-from-the-key"] = {"packet.json": dump(p), "keys.json": dump(keys)}

    # 12.4: the bank's key marked revoked
    k = json.loads(json.dumps(keys))
    k["issuing-bank-payments"]["revoked"] = True
    out["h4-key-marked-revoked"] = {"packet.json": d1, "keys.json": dump(k)}

    # 12.4: the bank's key expires one second before the receipt's executed.t
    k = json.loads(json.dumps(keys))
    k["issuing-bank-payments"]["exp"] = json.loads(d1)["effects"][0]["executed"]["t"] - 1
    out["h5-object-after-its-key-s-exp"] = {"packet.json": d1, "keys.json": dump(k)}

    # 5.14: d1's receipt in d2. Both use the ids i-1 and e-1; invocation_digest is what tells them apart.
    p = json.loads(d2)
    p["effects"][0] = json.loads(d1)["effects"][0]
    out["h6-d1-receipt-in-d2"] = {"packet.json": dump(p), "keys.json": dump(keys)}
    return out


def openssl3():
    for c in (os.environ.get("OPENSSL"), "/opt/homebrew/bin/openssl", "openssl"):
        if not c or not shutil.which(c):
            continue
        r = subprocess.run([c, "version"], capture_output=True, text=True, encoding="utf-8")
        if r.returncode == 0 and r.stdout.startswith("OpenSSL") and r.stdout.split()[1][0] in "3456789":
            return c
    return None


def main() -> int:
    cases = build()
    expected = json.loads(read(os.path.join(HERE, "expected.json")))["cases"]
    if sorted(cases) != sorted(expected):
        print("cases and expected.json name different cases"); return 1
    if "--check" in sys.argv:
        stale = [f"{n}/{f}" for n, files in cases.items() for f, c in files.items()
                 if not os.path.exists(os.path.join(HERE, "cases", n, f)) or read(os.path.join(HERE, "cases", n, f)) != c]
        if stale:
            print("out of date:", ", ".join(stale)); return 1
    else:
        for n, files in cases.items():
            os.makedirs(os.path.join(HERE, "cases", n), exist_ok=True)
            for f, c in files.items():
                with open(os.path.join(HERE, "cases", n, f), "w", encoding="utf-8") as fh:
                    fh.write(c)

    js = {}   # the JavaScript reference verifier's CLI, one case at a time, each with its own key set
    for n in cases:
        r = subprocess.run(["node", os.path.join(ROOT, "verifier", "typescript", "amep_verifier.mjs"), "--packet",
                            os.path.join(HERE, "cases", n, "packet.json"), os.path.join(HERE, "cases", n, "keys.json")],
                           capture_output=True, text=True, encoding="utf-8")
        rows = [line.split("\t") for line in r.stdout.splitlines() if not line.startswith("verdict:")]
        js[n] = {row[0]: [row[1], row[2]] for row in rows if len(row) >= 3}
    ossl = openssl3()
    tools = all(shutil.which(t) for t in ("jq", "xxd", "shasum", "bash"))
    bad = 0
    for n, want in expected.items():
        py = {r.invocation: [r.outcome, r.invariant] for r in
              evaluate_text(cases[n]["packet.json"], json.loads(cases[n]["keys.json"]))}
        notes = []
        if py != want["verifiers"]:
            notes.append(f"python={json.dumps(py)}")
        if js[n] != want["verifiers"]:
            notes.append(f"js={json.dumps(js[n])}")
        if ossl and tools:
            r = subprocess.run(["bash", os.path.join(ROOT, "tools", "verify_by_hand.sh"), os.path.join(HERE, "cases", n, "packet.json"),
                                want["path"], os.path.join(HERE, "cases", n, "keys.json")],
                               capture_output=True, text=True, encoding="utf-8", env={**os.environ, "OPENSSL": ossl})
            last = (r.stdout.strip().splitlines() or [""])[-1]
            if r.returncode == 0 or want["by_hand"]["says"] not in last:
                notes.append(f"by hand: {last!r}")
            by_hand = last
        else:
            by_hand = "by hand: skipped (needs jq, xxd, shasum and OpenSSL 3)"
        bad += bool(notes)
        print(f"{'FAIL' if notes else 'ok  '} {n:36} verifiers={json.dumps(py)}  {by_hand}" + ("  " + "; ".join(notes) if notes else ""))
    print(f"{len(expected) - bad}/{len(expected)} cases: refused by both verifiers" + (" and by hand" if ossl and tools else "")
          + ", as expected.json says")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
