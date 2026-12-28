"""Exact clock bounds (spec 5.12.2 and 5.12.3, v0.3.50): both reference verifiers against an exact reference, at every edge.

stafordtituss/amep#254 (Konrad Gruszka, point 2): with times and skews compared as binary floating point, an action exactly on
a clock bound came out `preserved` or `violated` in about 30% of cases, where the spec says `unresolved`. This generates, from
one vector of the suite, packets where an effect falls at t = b - S, b + S, and 1 ms either side of each, for revocations at
times with every kind of millisecond part (small numbers, and real dates as RFC 3339 strings), and for several pairs of
declared skews, and the same around a grant's `exp` (spec 5.12.3). The reference is computed with Python's fractions, from
the decimal digits as written: on the bound and within it, `unresolved`; outside it, the order as given.

Run from the repo root:  python3 -I tools/clock_boundary_check.py
"""
import json
import os
import sys
from datetime import datetime, timezone
from decimal import Decimal
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "verifier", "python"))
from variant_runner import ROOT, both  # noqa: E402
from amep_verifier import Signer, patch_packet  # noqa: E402

TEMPLATE = "vectors/must-reject/revocation-and-effect-on-different-operators--clocks--within-their-skew.json"
SKEWS = ("0.001", "0.1", "1", "2", "2.5")
PAIRS = (("2", "0.1"), ("0.001", "1"), ("1", "0.001"), ("2.5", "2"), ("0.1", "0.1"))
SMALL = [Decimal(12) + Decimal(k) / 1000 for k in (0, 1, 2, 3, 7, 99, 100, 101, 333, 500, 899, 900, 901, 998, 999)]
DATES = [Decimal("1796484116") + Decimal(k) / 1000 for k in (0, 1, 2, 3, 99, 100, 101, 500, 899, 901, 909, 998, 999)]   # 5 Dec 2026, 15:21:56


def form(x, iso):
    """A time as written in the packet: the decimal number, or for a date an RFC 3339 string with milliseconds."""
    if not iso:
        return float(x)
    ms = int(x * 1000)
    return datetime.fromtimestamp(ms // 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{ms % 1000:03d}Z"


def main():
    keys = json.load(open(os.path.join(ROOT, "vectors", "keys.json"), encoding="utf-8"))
    rev = {s: Signer(f"boundary-issuer-{s}", ["issuer"]) for s in SKEWS}
    obs = {s: Signer(f"boundary-observer-{s}", ["observer"]) for s in SKEWS}
    for s in SKEWS:
        keys[rev[s].kid] = {**rev[s].public(), "operator": "op:boundary-authority.example", "clock_skew": float(s) if "." in s else int(s)}
        keys[obs[s].kid] = {**obs[s].public(), "operator": "op:boundary-store.example", "clock_skew": float(s) if "." in s else int(s)}
    tpl = json.load(open(os.path.join(ROOT, TEMPLATE), encoding="utf-8"))["packet"]
    cases, want = [], []
    for times, iso in ((SMALL, False), (DATES, True)):
        for b in times:
            far = b + 100000
            for rs, os_ in PAIRS:
                S = Decimal(rs) + Decimal(os_)
                for side in (-1, 1):
                    for d in (Decimal(0), Decimal("0.001"), Decimal("-0.001")):
                        t = b + side * (S + d)
                        # a revocation at b and the effect at t (spec 5.12.2); the call well before both, the grant valid long after
                        ops = [["set", ["invocations", 0, "t"], form(b - 100, iso)], ["set", ["revocations", 0, "t"], form(b, iso)],
                               ["set", ["effects", 0, "executed", "t"], form(t, iso)], ["set", ["mandates", 0, "claims", "exp"], form(far, iso)],
                               ["set", ["delegations", 0, "claims", "exp"], form(far, iso)],
                               ["sign_as", ["revocations", 0], rev[rs].kid], ["sign_as", ["effects", 0], obs[os_].kid]]
                        T, B, SS = Fraction(t), Fraction(b), Fraction(S)
                        exp = ("unresolved", "I6") if abs(T - B) <= SS else ("preserved", "-") if T < B else ("violated", "I6")
                        cases.append({"name": f"revocation at {form(b, iso)}, effect at {form(t, iso)}, skews {rs}+{os_}", "keys": keys,
                                      "packet": patch_packet(tpl, ops, keys)})
                        want.append(exp)
                        # the grant's exp at b, no revocation, the effect at t on a key declaring os_ (spec 5.12.3)
                        if rs == PAIRS[0][0]:
                            continue
                        ops = [["set", ["invocations", 0, "t"], form(b - 100, iso)], ["set", ["effects", 0, "executed", "t"], form(b + side * (Decimal(os_) + d), iso)],
                               ["set", ["mandates", 0, "claims", "exp"], form(far, iso)], ["set", ["delegations", 0, "claims", "exp"], form(b, iso)],
                               ["sign_as", ["effects", 0], obs[os_].kid]]
                        q = patch_packet(tpl, ops, keys)
                        q.pop("revocations")
                        T, E, SE = Fraction(b + side * (Decimal(os_) + d)), Fraction(b), Fraction(Decimal(os_))
                        exp = ("violated", "I2") if T - SE > E else ("unresolved", "I2") if T + SE > E else ("preserved", "-")
                        cases.append({"name": f"exp at {form(b, iso)}, effect at {form(b + side * (Decimal(os_) + d), iso)}, skew {os_}", "keys": keys, "packet": q})
                        want.append(exp)
    bad = []
    for c, w, (py, js) in zip(cases, want, both(cases)):
        for who, rs in (("python", py), ("javascript", js)):
            got = (rs[0]["outcome"], rs[0]["invariant"]) if rs else None
            if got != w:
                bad.append((who, c["name"], w, got))
    for who, name, w, got in bad[:20]:
        print(f"OFF THE BOUND ({who}) {name}: exact {w[0]} {w[1]}, got {got}")
    print(f"{len(cases)} packets at clock bounds: " + ("both verifiers agree with the exact reference on every one" if not bad
                                                     else f"{len(bad)} result(s) differ from the exact reference"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
