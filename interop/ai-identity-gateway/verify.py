#!/usr/bin/env python3
"""Check AI Identity gateway OCSF events: ECDSA P-256 signatures and chain links.

Usage:
  python3 -I verify.py [packets/gateway-grant-epoch-slice.ocsf.ndjson]
         [--jwks keys.json | --jwks https://api.ai-identity.co/.well-known/ai-identity-public-keys.json]
         [--json] [--selftest]

Needs only the `cryptography` package. With no --jwks it reads keys.json next to this file,
so the check runs offline. Pass the URL to check against the live JWKS instead.

What a pass means: every event's signature verifies over bytes.fromhex(chain hash) under the
JWKS key named by unmapped.signature_key_id, org_chain_seq is contiguous, and each event's
prev_event fingerprint equals the previous event's fingerprint. It does NOT recompute the chain
hash: that is HMAC-SHA-256 under the org's key, so the event's visible fields (decision, policy
version, operation) are bound to the signed hash only for the key holder. --selftest shows this.
"""
import argparse, base64, copy, json, os, sys, urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

HERE = os.path.dirname(os.path.abspath(__file__))


def b64u_int(s):
    return int.from_bytes(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)), "big")


def load_jwks(src):
    if src.startswith("https://"):
        with urllib.request.urlopen(src, timeout=30) as r:
            doc = json.load(r)
    else:
        with open(src, encoding="utf-8") as f:
            doc = json.load(f)
    keys = {}
    for k in doc.get("keys", []):
        if k.get("kty") == "EC" and k.get("crv") == "P-256":
            keys[k["kid"]] = ec.EllipticCurvePublicNumbers(
                b64u_int(k["x"]), b64u_int(k["y"]), ec.SECP256R1()).public_key()
    return keys


def check(events, keys):
    """Return (ok, rows). Events are checked in org_chain_seq order."""
    evs = sorted(events, key=lambda e: e["unmapped"]["org_chain_seq"])
    rows, ok, prev_fp, prev_seq = [], True, None, None
    for e in evs:
        u = e["unmapped"]
        att = e["attestation_list"][0]
        fp = att["fingerprint"]["value"]
        seq = u["org_chain_seq"]
        problems = []
        key = keys.get(u.get("signature_key_id"))
        if key is None:
            problems.append("unknown kid")
        else:
            try:
                key.verify(base64.b64decode(u["signature_b64"]), bytes.fromhex(fp),
                           ec.ECDSA(hashes.SHA256()))
            except (InvalidSignature, ValueError):
                problems.append("signature")
        sig_digest = (att.get("signatures") or [{}])[0].get("digest", {}).get("value")
        if sig_digest is not None and sig_digest != fp:
            problems.append("signature digest != fingerprint")
        if prev_seq is not None:
            if seq != prev_seq + 1:
                problems.append("seq gap")
            if att.get("prev_event", {}).get("fingerprint", {}).get("value") != prev_fp:
                problems.append("prev_event link")
        ok &= not problems
        rows.append({
            "seq": seq, "agent": e["ai_agent"].get("name"),
            "call": f'{e["http_request"]["http_method"]} {e["api"]["operation"]}',
            "decision": e["action"], "policy_version": u.get("policy_version"),
            "result": "ok" if not problems else "FAIL: " + ", ".join(problems)})
        prev_fp, prev_seq = fp, seq
    return ok, rows


def selftest(events, keys):
    """Mutations a public verifier must catch, and one it cannot (by design)."""
    def mut(name, fn, expect_ok):
        evs = copy.deepcopy(events)
        fn(evs)
        got, _ = check(evs, keys)
        return {"case": name, "expected": "pass" if expect_ok else "fail",
                "got": "pass" if got else "fail", "as_expected": got == expect_ok}

    def by_seq(evs, s):
        return next(e for e in evs if e["unmapped"]["org_chain_seq"] == s)

    def flip_sig(evs):
        e = by_seq(evs, 112)
        b = bytearray(base64.b64decode(e["unmapped"]["signature_b64"]))
        b[-1] ^= 1
        e["unmapped"]["signature_b64"] = base64.b64encode(bytes(b)).decode()

    def change_fp(evs):
        a = by_seq(evs, 112)["attestation_list"][0]
        a["fingerprint"]["value"] = "00" * 32

    def drop(evs):
        evs.remove(by_seq(evs, 111))

    def deny_to_allow(evs):
        e = by_seq(evs, 110)
        e["action"], e["action_id"] = "Allowed", 1

    def policy_change(evs):
        by_seq(evs, 112)["unmapped"]["policy_version"] = 23

    return [
        mut("published events unchanged", lambda evs: None, True),
        mut("seq 112 signature byte flipped", flip_sig, False),
        mut("seq 112 chain hash replaced", change_fp, False),
        mut("seq 111 removed from the run", drop, False),
        # Not detectable without the org's HMAC key: the signature covers the chain hash,
        # and the visible fields are bound to that hash only by HMAC.
        mut("seq 110 decision edited Denied -> Allowed (public check cannot see this)",
            deny_to_allow, True),
        mut("seq 112 policy_version edited 30 -> 23 (public check cannot see this)",
            policy_change, True),
    ]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", nargs="?",
                    default=os.path.join(HERE, "packets", "gateway-grant-epoch-slice.ocsf.ndjson"))
    ap.add_argument("--jwks", default=os.path.join(HERE, "keys.json"))
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    with open(a.path, encoding="utf-8") as f:
        events = [json.loads(line) for line in f if line.strip()]
    keys = load_jwks(a.jwks)
    ok, rows = check(events, keys)
    out = {"file": os.path.basename(a.path), "events": len(rows), "all_ok": ok, "rows": rows}
    if a.selftest:
        out["selftest"] = selftest(events, keys)
        ok &= all(c["as_expected"] for c in out["selftest"])
    if a.json:
        print(json.dumps(out, indent=1))
    else:
        for r in rows:
            print(r["seq"], r["agent"], r["call"], r["decision"],
                  "policy", r["policy_version"], r["result"])
        for c in out.get("selftest", []):
            print("selftest:", c["case"], "->", c["got"],
                  "(as expected)" if c["as_expected"] else "(UNEXPECTED)")
        print("ALL OK" if ok else "FAILURES")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
