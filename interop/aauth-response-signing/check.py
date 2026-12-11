"""Reference checker for AAuth response signing through intermediaries (Nicholas Irving's section 6 text, with the three
refinements proposed on openid-specs-aauth, 11 Dec 2026). It verifies an RFC 9421 response-signature chain back to the
resource and reports which party produced each version. It does not decide whether a change was permitted (Section 7).

Run:  python3 -I check.py            (checks every fixture in fixtures/ against expected.json)
      python3 -I check.py FIXTURE    (one fixture, prints the result)

Rules implemented:
- 6.1  A response no intermediary modified verifies end to end.
- 6.3  A re-signer covers the upstream signature ("signature";key=...), its own AAuth-Received-Digest entry, content-digest,
       content-type and @status. Its received-digest entry holds the Content-Digest field value exactly as it received it.
- 6.4  Start at the outermost signature (the one no other signature covers) and follow each covered upstream signature
       back to the resource, rebuilding each upstream base with the next signer's received digest as content-digest.
- Refinement 1: exactly one outermost signature, each label covered at most once, no cycles, labels unique.
- Refinement 2: the received digest is the full field value, algorithm included, used byte for byte.
- Refinement 3: an optional modification class on the received-digest entry (;mod=none|redact|narrow), reported.
"""
from __future__ import annotations

import base64
import json
import os
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = os.path.dirname(os.path.abspath(__file__))
MODS = ("none", "redact", "narrow")


# ---- a minimal RFC 8941 reader for the shapes these fixtures use ----
def split_top(s: str) -> list[str]:
    """Split a dictionary field on top-level commas (outside strings, parentheses and byte sequences)."""
    out, cur, depth, q, b = [], "", 0, False, False
    for ch in s:
        if q:
            cur += ch
            q = ch != '"' or cur.endswith('\\"')
            continue
        if ch == '"':
            q = True
        elif ch == ":" and depth == 0:
            b = not b
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0 and not b:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def dict_members(field: str) -> list[tuple[str, str]]:
    """(key, raw member value including parameters), in order, keeping duplicates so they can be rejected."""
    out = []
    for m in split_top(field):
        k, _, v = m.partition("=")
        out.append((k.strip(), v.strip()))
    return out


def params(raw: str) -> dict:
    out = {}
    for p in re.findall(r';\s*([a-z0-9_.*-]+)(?:=("(?:[^"\\]|\\.)*"|[^;]*))?', raw):
        k, v = p
        out[k] = v.strip('"') if v else True
    return out


def inner_list(raw: str) -> tuple[list[str], str]:
    """'("a" "b";key="x");created=1' -> (['"a"', '"b";key="x"'], ';created=1')."""
    body, rest = raw[1:raw.index(")")], raw[raw.index(")") + 1:]
    items = re.findall(r'"[^"]*"(?:;[a-z]+(?:="[^"]*")?)*', body)
    return items, rest


def byte_seq(raw: str) -> bytes:
    return base64.b64decode(raw.split(":")[1])


# ---- RFC 9421 signature base ----
def component_value(cid: str, view: dict, sigs: dict, rdig: dict) -> str | None:
    name = re.match(r'"([^"]+)"', cid).group(1)
    p = params(cid[cid.index('"', 1) + 1:])
    if "req" in p:
        return {"@method": view["request"]["method"], "@target-uri": view["request"]["target_uri"]}.get(name)
    if name == "@status":
        return str(view["status"])
    if name == "signature":
        return sigs.get(p.get("key"), {}).get("raw_sig")
    if name == "aauth-received-digest":
        return rdig.get(p.get("key"))
    return view["headers"].get(name)


def base(items: list[str], rest: str, view: dict, sigs: dict, rdig: dict) -> bytes | None:
    lines = []
    for cid in items:
        v = component_value(cid, view, sigs, rdig)
        if v is None:
            return None
        lines.append(f"{cid}: {v}")
    lines.append(f'"@signature-params": ({" ".join(items)}){rest}')
    return "\n".join(lines).encode()


def check(fx: dict, jwks: dict) -> dict:
    keys = {k["kid"]: k for k in jwks["keys"]}
    hdrs = {}
    for n, v in fx["response"]["headers"]:
        hdrs.setdefault(n.lower(), []).append(v)
    headers = {n: ", ".join(vs) for n, vs in hdrs.items()}
    inputs, sigvals = dict_members(headers.get("signature-input", "")), dict_members(headers.get("signature", ""))
    labels = [k for k, _ in inputs]
    if len(set(labels)) != len(labels) or len({k for k, _ in sigvals}) != len(sigvals):
        return {"verified": False, "reason": "duplicate_label"}
    sigs = {}
    for k, raw in inputs:
        items, rest = inner_list(raw)
        sigs[k] = {"items": items, "rest": rest, "params": params(rest)}
    for k, raw in sigvals:
        if k in sigs:
            sigs[k]["raw_sig"], sigs[k]["sig"] = raw, byte_seq(raw)
    rdig_raw = dict_members(headers.get("aauth-received-digest", ""))
    rdig = {k: v for k, v in rdig_raw}
    # refinement 1: one chain
    covers = {k: [params(c[c.index('"', 1) + 1:]).get("key") for c in s["items"] if c.startswith('"signature"')] for k, s in sigs.items()}
    covered = [u for us in covers.values() for u in us]
    if len(set(covered)) != len(covered) or any(len(us) > 1 for us in covers.values()):
        return {"verified": False, "reason": "ambiguous_chain"}
    outer = [k for k in sigs if k not in covered]
    if len(outer) != 1:
        return {"verified": False, "reason": "ambiguous_chain"}
    chain, cur, seen = [], outer[0], set()
    view = {"request": fx["request"], "status": fx["response"]["status"], "headers": dict(headers)}
    mods = {}
    while True:
        if cur in seen or cur not in sigs:
            return {"verified": False, "reason": "ambiguous_chain"}
        seen.add(cur)
        s = sigs[cur]
        k = keys.get(s["params"].get("keyid"))
        if not k or "raw_sig" not in s:
            return {"verified": False, "reason": "unknown_key"}
        b = base(s["items"], s["rest"], view, sigs, rdig)
        if b is None:
            return {"verified": False, "reason": "missing_received_digest" if covers[cur] else "missing_component"}
        try:
            Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(k["x"] + "==")).verify(s["sig"], b)
        except InvalidSignature:
            return {"verified": False, "reason": "signature_invalid" if cur == outer[0] else "upstream_signature_invalid"}
        chain.append(cur)
        if not covers[cur]:
            break
        # 6.4: rebuild the upstream view with this signer's received digest as content-digest (refinement 2: byte for byte)
        entry = rdig.get(cur)
        if entry is None:
            return {"verified": False, "reason": "missing_received_digest"}
        received = re.match(r'"((?:[^"\\]|\\.)*)"', entry).group(1)
        mod = params(entry[entry.index('"', 1) + 1:]).get("mod")
        if mod is not None:
            if mod not in MODS:
                return {"verified": False, "reason": "unknown_modification_class"}
            mods[cur] = mod
        view = {**view, "headers": {**view["headers"], "content-digest": received}}
        cur = covers[cur][0]
    if "resource" not in keys[sigs[chain[-1]]["params"]["keyid"]].get("roles", []):
        return {"verified": False, "reason": "chain_does_not_end_at_the_resource"}
    out = {"verified": True, "chain": chain}
    if mods:
        out["mods"] = mods
    return out


def main(argv: list[str]) -> int:
    jwks = json.load(open(os.path.join(HERE, "keys.json")))
    if argv:
        print(json.dumps(check(json.load(open(argv[0])), jwks), indent=1))
        return 0
    expected = json.load(open(os.path.join(HERE, "expected.json")))
    bad = 0
    for name in sorted(expected):
        got = check(json.load(open(os.path.join(HERE, "fixtures", name + ".json"))), jwks)
        ok = got == expected[name]
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name:42} {json.dumps(got)}")
    print(f"{len(expected) - bad}/{len(expected)} fixtures as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
