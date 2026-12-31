"""amep-protocol command-line tool.

  amep-protocol verify PACKET --keys KEYS [--state FILE] [--state-out FILE] [--protected PATH ...] [--json]
                         [--verdict-out FILE] [--svr-out FILE [--verifier-id URI]] [--sign-with KEY --sign-kid KID]
  amep-protocol predict PACKET --invocation ID --effect BODY --keys KEYS [--decider KID] [--state FILE] [--json]
  amep-protocol check-suite DIR
  amep-protocol keygen --kid KID --roles issuer,approver --out PREFIX
  amep-protocol sign OBJECT --key PEM --kid KID [--roles ROLES]
  amep-protocol approval-digest BODY
  amep-protocol version

Exit codes for verify and predict: 0 preserved, 1 violated, 2 unresolved, 3 usage or input error. predict judges one call
before it runs, against the effect body it is expected to have (AuthZEN binding, section 1.1); its result is a prediction.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

if __package__ in (None, ""):
    # Run as a file from a checkout (python3 packages/python/src/amep_protocol/cli.py ...):
    # put the package's parent on the path so the relative imports below resolve.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import amep_protocol  # noqa: E402
    __package__ = "amep_protocol"

from . import SPEC_VERSION, __version__, sdk
from .core import approval_digest, evaluate, evaluate_predicted, evaluate_text, parse_strict, verdict

EXIT = {"preserved": 0, "violated": 1, "unresolved": 2}


def _load(path):
    if path == "-":   # stdin is read as bytes and decoded as UTF-8, not in the locale's encoding
        return parse_strict(sys.stdin.buffer.read().decode("utf-8"))
    with open(path, encoding="utf-8") as f:
        return parse_strict(f.read())   # spec 12.1: rejects number literals a double cannot represent exactly


def cmd_verify(a):
    keys = _load(a.keys)
    state = _load(a.state) if a.state else {}
    with (sys.stdin.buffer if a.packet == "-" else open(a.packet, "rb")) as f:
        data = f.read()
    text = data.decode("utf-8", "surrogatepass")
    # parsed strictly inside evaluate_text, so malformed text yields unresolved (I7) instead of an exception
    results = evaluate_text(text, keys, extra_protected=tuple(a.protected or ()), state=state)
    v = verdict(results)
    if a.state_out:
        with open(a.state_out, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=1)
    if a.verdict_out:   # spec 10.8: an in-toto statement of this verdict, signed in a DSSE envelope with --sign-with
        from . import __version__
        from .verdicts import sign_envelope, statement
        stmt = statement(data, keys, results, {"name": "amep-protocol", "version": __version__})
        if a.sign_with:
            signer = sdk.Key.from_pem(open(a.sign_with, "rb").read(), a.sign_kid or "verifier", ["observer"])
            stmt = sign_envelope(stmt, signer._key, signer.kid)
        with open(a.verdict_out, "w", encoding="utf-8") as f:
            json.dump(stmt, f, indent=1)
    if a.svr_out:   # the same verdict as an in-toto Simple Verification Result, for policy engines that read SVRs
        from .verdicts import sign_envelope, svr_statement
        svr = svr_statement(data, keys, results, a.verifier_id or f"https://pypi.org/project/amep-protocol/{__version__}/")
        if a.sign_with:
            signer = sdk.Key.from_pem(open(a.sign_with, "rb").read(), a.sign_kid or "verifier", ["observer"])
            svr = sign_envelope(svr, signer._key, signer.kid)
        with open(a.svr_out, "w", encoding="utf-8") as f:
            json.dump(svr, f, indent=1)
    if a.json:
        print(json.dumps({"verdict": {"outcome": v.outcome, "invariant": v.invariant, "reason": v.reason},
                          "results": [r.__dict__ for r in results]}, indent=1))
    else:
        for r in results:
            print(f"{r.invocation}\t{r.outcome}\t{r.invariant}\t{r.reason}")
        print(f"verdict: {v.outcome} {v.invariant}")
    return EXIT[v.outcome]


def cmd_predict(a):
    # AuthZEN binding, section 1.1: one call judged before it runs; the carried state is read, never written
    r = evaluate_predicted(_load(a.packet), a.invocation, _load(a.effect), _load(a.keys), decider=a.decider,
                           extra_protected=tuple(a.protected or ()), state=_load(a.state) if a.state else {})
    if a.json:
        print(json.dumps({("id" if k == "invocation" else k): v for k, v in r.__dict__.items() if v is not None}, indent=1))
    else:
        print(f"{r.invocation}\t{r.outcome}\t{r.invariant}\t{r.reason}")
        print(f"predicted: {r.outcome} {r.invariant} (skipped: {', '.join(r.skipped)})")
    return EXIT[r.outcome]


def _meets(r, expect):
    # spec 15.2: outcome and deciding invariant, plus whatever else the vector's `expect` pins. `need` passes when one of
    # the verdict's gaps has that need; the gap's ref and bounds are not compared.
    return (r.outcome, r.invariant) == (expect["outcome"], expect["invariant"]) and \
        all(getattr(r, m) == expect[m] for m in ("within_window", "basis", "with_notice", "blame", "blame_ref", "gaps", "reliance") if m in expect) and \
        ("need" not in expect or any(g.get("need") == expect["need"] for g in (r.gaps or [])))


def _suite_folders(d):
    # positive/ and must-reject/ first, then every other subfolder (from-the-model/ in the delegation-continuity folder),
    # so that no folder of vectors is left out of the count without saying so
    subs = sorted(s for s in os.listdir(d) if not s.startswith(".") and os.path.isdir(os.path.join(d, s)))
    return [s for s in ("positive", "must-reject") if s in subs] + [s for s in subs if s not in ("positive", "must-reject")]


def cmd_check_suite(a):
    keys = _load(os.path.join(a.dir, "keys.json"))
    n = ok = 0
    per, other = [], []
    for sub in _suite_folders(a.dir):
        m = 0
        for f in sorted(os.listdir(os.path.join(a.dir, sub))):
            if not f.endswith(".json"):
                continue
            v = _load(os.path.join(a.dir, sub, f))
            if not (isinstance(v, dict) and ("packet" in v or "packet_text" in v)):
                other.append(f"{sub}/{f}")   # not a single-packet vector (vectors/sequences/, for one): listed, not counted
                continue
            n += 1
            m += 1
            if not isinstance(v.get("expect"), dict):
                print(f"FAIL {sub}/{f}: no expect")
                continue
            r = verdict(evaluate_text(v["packet_text"], keys, state=v.get("state")) if "packet_text" in v
                        else evaluate(v["packet"], keys, state=v.get("state")))
            if _meets(r, v["expect"]):
                ok += 1
            else:
                print(f"FAIL {sub}/{f}: got {r.outcome}/{r.invariant} ({r.reason})")
        if m:
            per.append(f"{sub} {m}")
    print(f"amep-protocol {__version__} agrees with expected outcomes on {ok}/{n} vectors ({', '.join(per) or 'none found'})")
    if other:
        print(f"not read, not single-packet vectors: {', '.join(other)}")
    return 0 if ok == n and n else 1


def cmd_keygen(a):
    key = sdk.Key.generate(a.kid, [r for r in a.roles.split(",") if r])
    path = a.out + ".key.pem"
    if os.path.exists(path):
        print(f"refusing to overwrite {path}", file=sys.stderr)
        return 3
    key.save(path)
    print(json.dumps({a.kid: key.public_entry()}, indent=1))
    print(f"private key written to {path} (mode 0600); add the entry above to your key set", file=sys.stderr)
    return 0


def cmd_sign(a):
    with open(a.key, "rb") as f:
        key = sdk.Key.from_pem(f.read(), a.kid, [r for r in (a.roles or "").split(",") if r]
                               or list(sdk.ROLES))
    print(json.dumps(key.sign(_load(a.object)), indent=1, ensure_ascii=False))
    return 0


def cmd_digest(a):
    print(approval_digest(_load(a.body)))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="amep-protocol", description="Verify and produce AMEP evidence.")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="evaluate a packet (spec section 10)")
    v.add_argument("packet", help="packet JSON file, or - for stdin")
    v.add_argument("--keys", required=True, help="key set JSON file")
    v.add_argument("--state", help="verifier state from earlier packets (spec 10.7)")
    v.add_argument("--state-out", help="write the updated state here")
    v.add_argument("--protected", action="append", help="extra protected path marker (spec 8.1); repeatable")
    v.add_argument("--json", action="store_true", help="print results as JSON")
    v.add_argument("--verdict-out", help="write the verdict as an in-toto statement (spec 10.8)")
    v.add_argument("--sign-with", help="Ed25519 key file (PKCS#8) to sign the statement in a DSSE envelope")
    v.add_argument("--sign-kid", help="key id to record in the DSSE signature")
    v.add_argument("--svr-out", help="also write the verdict as an in-toto Simple Verification Result")
    v.add_argument("--verifier-id", help="verifier URI for the SVR (default: this package's PyPI URL)")
    v.set_defaults(fn=cmd_verify)
    pr = sub.add_parser("predict", help="judge one call before it runs, against a predicted effect (AuthZEN binding 1.1)")
    pr.add_argument("packet", help="packet JSON file with the call's evidence and no receipt for it, or - for stdin")
    pr.add_argument("--invocation", required=True, help="id of the invocation to judge")
    pr.add_argument("--effect", required=True, help="the predicted effect: an executed-effect body (spec 5.9) as JSON file")
    pr.add_argument("--keys", required=True, help="key set JSON file")
    pr.add_argument("--decider", help="key id whose clock the predicted effect's t is read off (default: the invocation's)")
    pr.add_argument("--state", help="verifier state from earlier packets (spec 10.7); read, never written")
    pr.add_argument("--protected", action="append", help="extra protected path marker (spec 8.1); repeatable")
    pr.add_argument("--json", action="store_true", help="print the result as JSON")
    pr.set_defaults(fn=cmd_predict)
    c = sub.add_parser("check-suite", help="run a conformance suite directory")
    c.add_argument("dir")
    c.set_defaults(fn=cmd_check_suite)
    k = sub.add_parser("keygen", help="create an Ed25519 key with roles")
    k.add_argument("--kid", required=True)
    k.add_argument("--roles", required=True, help="comma-separated: issuer, host, observer, approver")
    k.add_argument("--out", required=True, help="file prefix; writes PREFIX.key.pem")
    k.set_defaults(fn=cmd_keygen)
    s = sub.add_parser("sign", help="sign an AMEP object")
    s.add_argument("object")
    s.add_argument("--key", required=True, help="PKCS#8 PEM private key")
    s.add_argument("--kid", required=True)
    s.add_argument("--roles", help="comma-separated roles of the key, to refuse kinds it may not sign")
    s.set_defaults(fn=cmd_sign)
    d = sub.add_parser("approval-digest", help="digest of an effect body for an approval (spec 5.10)")
    d.add_argument("body")
    d.set_defaults(fn=cmd_digest)
    ver = sub.add_parser("version")
    ver.set_defaults(fn=lambda a: print(f"amep-protocol {__version__} (AMEP {SPEC_VERSION})") or 0)
    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except (OSError, ValueError, KeyError) as e:
        print(f"amep-protocol: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
