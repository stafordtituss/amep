"""Generate the key-lifecycle vectors (docs/key-lifecycle.md): rotation with overlap, retirement against compromise, and
the same packet read under two versions of a key set.

Every vector applies rules the specification already has (Sections 12.4 and 12.4.1, with 5.12.8 for timestamps). No rule
is added, and the core suite in vectors/ is not touched.

Scenario (times are seconds on the packet's clock):
  bank      issues the mandates. kl-issuer-2026 rotates out at 1000 (exp); kl-issuer-2027 is valid from 900, so the
            two overlap from 900 to 1000. kl-issuer-root never rotates and issues the grants of the receipt cases.
  runtime   the agent's host, kl-host.
  storage   the observer that signs receipts. kl-obs-retired was retired on schedule (revoked_at 1000, no compromise).
            kl-obs-compromised was revoked at 1000 after a compromise that may have begun at 600 (suspect_from).
            kl-obs-voided was marked revoked: true. kl-obs-2027 replaces them from 900.
  tsa       an independent time-stamping authority, kl-tsa (accuracy 1).

history/keys-0950.json is the key set as the relying party held it at 950, before the compromise was known: the same
keys, with no suspect_from and no revoked_at on kl-obs-compromised. as-of/ holds packets judged under both versions.

Run from the repository root:
    python3 -I interop/key-lifecycle/generate.py          # writes keys.json, history/, positive/, must-reject/, as-of/
    python3 -I interop/key-lifecycle/generate.py --check  # regenerates in memory and compares, then runs both verifiers
Keys are deterministic TEST keys; never use them for anything else.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import digest, evaluate, verdict  # noqa: E402

ISS_OLD = Signer("kl-issuer-2026", ["issuer"])
ISS_NEW = Signer("kl-issuer-2027", ["issuer"])
ISS_ROOT = Signer("kl-issuer-root", ["issuer"])
HOST = Signer("kl-host", ["host"])
OBS_RETIRED = Signer("kl-obs-retired", ["observer"])
OBS_COMP = Signer("kl-obs-compromised", ["observer"])
OBS_VOID = Signer("kl-obs-voided", ["observer"])
OBS_NEW = Signer("kl-obs-2027", ["observer"])
TSA = Signer("kl-tsa", ["timestamp"])

MAIL = "mailbox:alice/outbox/msg-1"


def keysets():
    def e(s, **kw):
        return {**s.public(), **kw}
    bank, run, sto = "op:bank.example", "op:agent-runtime.example", "op:storage.example"
    listed = digest(grant(ISS_OLD, "m-listed", 950))
    current = {
        "kl-issuer-2026": e(ISS_OLD, operator=bank, clock_skew=1, nbf=0, exp=1000, retirement={"grants": [listed]}),
        "kl-issuer-2027": e(ISS_NEW, operator=bank, clock_skew=1, nbf=900),
        "kl-issuer-root": e(ISS_ROOT, operator=bank, clock_skew=1),
        "kl-host": e(HOST, operator=run, clock_skew=1),
        "kl-obs-retired": e(OBS_RETIRED, operator=sto, clock_skew=1, revoked_at=1000),
        "kl-obs-compromised": e(OBS_COMP, operator=sto, clock_skew=1, revoked_at=1000, suspect_from=600),
        "kl-obs-voided": e(OBS_VOID, operator=sto, clock_skew=1, revoked=True),
        "kl-obs-2027": e(OBS_NEW, operator=sto, clock_skew=1, nbf=900),
        "kl-tsa": e(TSA, operator="op:tsa.example", accuracy=1),
    }
    at_950 = json.loads(json.dumps(current))
    for k in ("revoked_at", "suspect_from"):
        del at_950["kl-obs-compromised"][k]
    return current, at_950


def grant(signer, mid, issued_at):
    return signer.sign({"id": mid, "kind": "mandate", "principal": "user:alice", "subject_agent": "agent:a",
                        "issued_at": issued_at,
                        "claims": {"actions": ["mail.send"], "resources": ["mailbox:alice/outbox/*"],
                                   "ceiling": "external_send", "exp": 5000}}, v=2)


def packet(m, call_t, observer, effect_t, ts_t=None, cite=True):
    a = HOST.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "mcp", "version": "r1"}, v=2)
    inv = {"id": "i-1", "kind": "invocation", "authority_ref": m["id"], "interpretation_ref": "a-1", "t": call_t,
           "actor": "agent:a", "declared": {"action": "mail.send", "resource": MAIL, "effect": "external_send"}}
    if cite:
        inv["authority_digest"] = digest(m)
    inv = HOST.sign(inv, v=2)
    eff = observer.sign({"id": "e-1", "kind": "effect", "invocation": "i-1", "invocation_digest": digest(inv),
                         "observed_by": "proxy:egress", "assurance": "L2",
                         "executed": {"action": "mail.send", "resource": MAIL, "effect": "external_send",
                                      "released": [], "t": effect_t}}, v=2)
    p = {"amep_version": "0.3", "mandates": [m], "interpretations": [a], "invocations": [inv], "effects": [eff]}
    if ts_t is not None:
        p["timestamps"] = [TSA.sign({"kind": "timestamp", "digest": digest(eff), "t": ts_t, "accuracy": 1}, v=2)]
    return p


def vectors():
    root = grant(ISS_ROOT, "m-1", 1)
    V = []

    def add(slug, name, p, outcome, invariant, why, spec):
        V.append((slug, {"name": name, "expect": {"outcome": outcome, "invariant": invariant}, "why": why,
                         "spec": spec, "packet": p}))

    # --- rotation with overlap: two issuer keys valid from 900 to 1000 ---
    add("rotation--new-key-in-the-overlap", "rotation: a grant by the new key, issued in the overlap",
        packet(grant(ISS_NEW, "m-new", 950), 960, OBS_NEW, 961), "preserved", "-",
        "kl-issuer-2027 has no end to its interval, so its grant's issued_at places it and needs no proof of existence.",
        "12.4, 12.4.1")
    add("rotation--old-key-in-the-overlap-listed-in-its-retirement-manifest",
        "rotation: a grant by the outgoing key in the overlap, listed in its retirement manifest",
        packet(grant(ISS_OLD, "m-listed", 950), 960, OBS_NEW, 961, cite=False), "preserved", "-",
        "kl-issuer-2026's interval ends at 1000, so its grant needs proof that it existed before then; the key set's "
        "retirement.grants lists its digest.", "12.4.1 (a retirement manifest)")
    add("rotation--old-key-in-the-overlap-cited-by-the-host-before-the-end",
        "rotation: a grant by the outgoing key in the overlap, cited by another operator's call at 960",
        packet(grant(ISS_OLD, "m-cited", 950), 960, OBS_NEW, 961), "preserved", "-",
        "the host (another operator) committed to the grant's digest in authority_digest at 960, before 1000 by more "
        "than the two keys' declared clock bound (1 + 1).", "12.4.1 (a citation), 5.12.2")
    add("rotation--old-key-in-the-overlap-with-no-proof-of-existence",
        "rotation: a grant by the outgoing key in the overlap, neither listed nor cited",
        packet(grant(ISS_OLD, "m-unanchored", 950), 960, OBS_NEW, 961, cite=False), "unresolved", "I7",
        "nothing independent shows the grant existed before 1000; whoever holds kl-issuer-2026 afterwards could have "
        "backdated it. Need proof_of_existence, never violated on timing alone.", "12.4.1")
    add("rotation--old-key-after-its-end", "rotation: a grant by the outgoing key, issued after its interval ended",
        packet(grant(ISS_OLD, "m-late", 1010), 1020, OBS_NEW, 1021), "unresolved", "I7",
        "issued_at 1010 is outside kl-issuer-2026's interval (it excludes exp): the signature is refused, cause key_status.",
        "12.4, 12.4.1")
    add("rotation--new-key-before-its-start", "rotation: a grant by the incoming key, issued before its nbf",
        packet(grant(ISS_NEW, "m-early", 850), 860, OBS_NEW, 861), "unresolved", "I7",
        "issued_at 850 is before kl-issuer-2027's nbf (900): refused, cause key_status.", "12.4")

    # --- retirement against compromise: observer keys and their receipts ---
    add("retirement--receipt-time-stamped-when-made", "retirement: a receipt by a key retired at 1000, time-stamped at 502",
        packet(root, 500, OBS_RETIRED, 501, ts_t=502), "preserved", "-",
        "every record signed by a key whose interval ends needs proof of existence (v0.3.28); an independent timestamp "
        "at 502 + 1 is before 1000.", "12.4.1 (every record)")
    add("retirement--receipt-with-no-anchor", "retirement: a receipt by a key retired at 1000, with no anchor",
        packet(root, 500, OBS_RETIRED, 501), "unresolved", "I7",
        "a scheduled retirement is still an interval end: without a manifest entry, citation or timestamp, the receipt "
        "is not verified (proof_of_existence), so the call shows no independent receipt.", "12.4.1 (every record)")
    add("retirement--receipt-after-retirement", "retirement: a receipt dated after its key was retired",
        packet(root, 1040, OBS_RETIRED, 1041, ts_t=1042), "unresolved", "I7",
        "executed.t 1041 is after revoked_at 1000, which is treated like exp: refused, cause key_status.", "12.4")
    add("compromise--receipt-time-stamped-before-suspect-from",
        "compromise: a receipt by a key suspected from 600, time-stamped at 502",
        packet(root, 500, OBS_COMP, 501, ts_t=502), "preserved", "-",
        "the end is the earliest of exp, revoked_at and suspect_from (600); the timestamp shows the receipt existed by "
        "503, before any possible compromise. Honest records anchored when made keep counting.", "12.4, 12.4.1")
    add("compromise--receipt-in-the-suspect-window", "compromise: a receipt dated 701, between suspect_from and revoked_at",
        packet(root, 700, OBS_COMP, 701, ts_t=702), "unresolved", "I7",
        "a record whose own time is in the suspect window can't show it existed before 600, so it is unresolved, never "
        "preserved and never violated on its timing.", "12.4.1 (suspected compromise)")
    add("compromise--backdated-receipt-time-stamped-late",
        "compromise: a receipt dated 501, but first time-stamped at 800",
        packet(root, 500, OBS_COMP, 501, ts_t=800), "unresolved", "I7",
        "the claimed time is before suspect_from, but the only anchor is after it: exactly what a thief could backdate.",
        "12.4.1 (suspected compromise)")
    add("compromise--receipt-with-no-anchor", "compromise: a receipt dated 501 by the suspect key, with no anchor",
        packet(root, 500, OBS_COMP, 501), "unresolved", "I7",
        "without an anchor, the receipt needs proof of existence before 600 and has none.", "12.4.1")
    add("compromise--revoked-true-voids-honest-records-too",
        "compromise: a receipt time-stamped when made, by a key marked revoked: true",
        packet(root, 500, OBS_VOID, 501, ts_t=502), "unresolved", "I7",
        "revoked: true refuses every signature of the key, whatever its anchor (cause key_status). This is why a "
        "compromise is better recorded with revoked_at and suspect_from.", "12.4")
    add("rotation--receipt-by-the-replacement-key", "rotation: a receipt by the replacement observer key, with no anchor",
        packet(root, 950, OBS_NEW, 951), "preserved", "-",
        "kl-obs-2027's interval has no end, so no proof of existence is needed.", "12.4, 12.4.1")

    # --- the same packet under two versions of the key set ---
    as_of = [{"name": "as of T: a receipt dated 701 by the key later found compromised",
              "packet": packet(root, 700, OBS_COMP, 701, ts_t=702),
              "expect": {"history/keys-0950.json": {"outcome": "preserved", "invariant": "-"},
                         "keys.json": {"outcome": "unresolved", "invariant": "I7"}},
              "why": "judged with the key set held at 950, the receipt counts; judged with the current key set, which "
                     "now records the compromise from 600, it doesn't. Each verdict record names its key set by digest "
                     "(10.8), so both are reproducible, and they differ for a reason the key sets show.",
              "spec": "10.8, 12.4, 12.4.1"},
             {"name": "as of T: a receipt dated 501, time-stamped at 502, by the key later found compromised",
              "packet": packet(root, 500, OBS_COMP, 501, ts_t=502),
              "expect": {"history/keys-0950.json": {"outcome": "preserved", "invariant": "-"},
                         "keys.json": {"outcome": "preserved", "invariant": "-"}},
              "why": "anchored before suspect_from, the receipt keeps its verdict when the compromise is recorded later.",
              "spec": "12.4.1"}]
    return V, as_of


def files():
    current, at_950 = keysets()
    V, as_of = vectors()
    out = {"keys.json": current, "history/keys-0950.json": at_950}
    for slug, v in V:
        out[f"{'positive' if v['expect']['outcome'] == 'preserved' else 'must-reject'}/{slug}.json"] = v
    for n, c in enumerate(as_of, 1):
        out[f"as-of/case-{n}.json"] = c
    return out


def dump(o) -> str:
    return json.dumps(o, indent=1, ensure_ascii=False) + "\n"


JS = r"""
import { readFileSync } from "node:fs";
import { evaluate, verdict } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/node.mjs";
const jobs = JSON.parse(readFileSync(0, "utf8"));
console.log(JSON.stringify(jobs.map(([p, k]) => { const v = verdict(evaluate(p, k, sigOk, [], {})); return [v.outcome, v.invariant]; })));
"""


def check(fs) -> int:
    bad = 0
    for rel, o in fs.items():
        path = os.path.join(HERE, rel)
        if not os.path.exists(path) or open(path, encoding="utf-8").read() != dump(o):
            print(f"STALE {rel}: run python3 -I interop/key-lifecycle/generate.py")
            bad += 1
    jobs, want = [], []
    for rel, o in fs.items():
        if rel.startswith(("positive/", "must-reject/")):
            jobs.append([o["packet"], fs["keys.json"]])
            want.append((rel, o["expect"]))
        elif rel.startswith("as-of/"):
            for ks, e in o["expect"].items():
                jobs.append([o["packet"], fs[ks]])
                want.append((f"{rel} under {ks}", e))
    js = json.loads(subprocess.run(["node", "--input-type=module", "-e", JS], input=json.dumps(jobs), cwd=HERE,
                                   capture_output=True, text=True, check=True).stdout)
    for (name, e), (p, k), j in zip(want, jobs, js):
        v = verdict(evaluate(json.loads(json.dumps(p)), k))
        got = {"python": [v.outcome, v.invariant], "javascript": j}
        for who, g in got.items():
            if g != [e["outcome"], e["invariant"]]:
                print(f"FAIL {who} {name}: {g} != {e}")
                bad += 1
    print(f"{len(jobs) - bad if bad < len(jobs) else 0}/{len(jobs)} judgements as expected in both verifiers"
          if not bad else f"{bad} failures")
    return 1 if bad else 0


def main():
    fs = files()
    if "--check" in sys.argv:
        sys.exit(check(fs))
    for rel, o in fs.items():
        path = os.path.join(HERE, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(dump(o))
    for rel, o in fs.items():
        if rel.startswith(("positive/", "must-reject/")):
            v = verdict(evaluate(json.loads(json.dumps(o["packet"])), fs["keys.json"]))
            print(f"{v.outcome:<10} {v.invariant:<3} {rel}  {'' if [v.outcome, v.invariant] == [o['expect']['outcome'], o['expect']['invariant']] else '<-- differs'}")


if __name__ == "__main__":
    main()
