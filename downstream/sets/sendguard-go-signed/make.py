"""Writes the three packets that interop/sendguard-email/shared-vector/verify-theirs.py builds around the approval
Sokos Lee (SendGuard) signed in Go (go-signed/approval.json, #243), so the downstream canary can run them through both
CLIs. The approval is his, unchanged; the grant, invocation, call statement and effect are the shared vector's,
re-signed with its published test seeds, exactly as verify-theirs.py does.

  python3 -I downstream/sets/sendguard-go-signed/make.py          (rewrite)
  python3 -I downstream/sets/sendguard-go-signed/make.py --check  (exit 1 if a file would change)
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SV = os.path.join(HERE, "..", "..", "..", "interop", "sendguard-email", "shared-vector")
sys.dont_write_bytecode = True
sys.path.insert(0, SV)
import build as B  # noqa: E402
from amep_protocol.core import digest  # noqa: E402



def load(p):
    with open(p, "rb") as fh:
        return json.loads(fh.read().decode("utf-8"))


ap = load(os.path.join(SV, "go-signed", "approval.json"))
kid = ap["proof"]["kid"]
x = __import__("base64").urlsafe_b64decode([k for k in load(os.path.join(SV, "go-signed", "jwks.json"))["keys"]
                                            if k["kid"] == kid][0]["x"] + "==").hex()
keys = B.keyset()
keys[kid] = {"kid": kid, "alg": "Ed25519", "x": x, "roles": ["approver"], "controller": "service:sendguard",
             "operator": "op:sendguard", "clock_skew": B.CLOCK_SKEW}
m = B.by("acme-issuer-test-1", {**{k: v for k, v in B.mandate().items() if k != "proof"}, "approval": {"by": [kid]}})
files = {"keys.json": keys}
inv = B.invocation(ap)
files["S01-preserved.json"] = B.packet(ap, inv, B.call_statement(inv), m=m)
inv = B.invocation(ap, args_digest=digest(B.ARGS_EDITED))
files["S02-tampered-edited-body.json"] = B.packet(ap, inv, B.call_statement(inv, args_digest=digest(B.ARGS_EDITED)), m=m)
inv = B.invocation(ap)
files["S03-tampered-transit-change.json"] = B.packet(ap, inv, B.call_statement(inv, args_digest=digest(B.ARGS_EDITED)), m=m)

stale = False
for name, obj in files.items():
    path, text = os.path.join(HERE, name), json.dumps(obj, indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
            print(f"stale: {name}")
            stale = True
    else:
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
print(f"{len(files) - 1} packets" + (", some stale" if stale else ""))
sys.exit(1 if stale else 0)
