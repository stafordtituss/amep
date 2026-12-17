"""Release gate over two attestations for one artifact: APE process evidence and a signed AMEP verdict.

  python3 gate.py --ape-evidence APE.json --verifier-keys VERIFIER-KEY.json --keys KEYS.json \
                  --amep-verdict VERDICT-1.dsse.json --packet PACKET-1.json \
                  [--amep-verdict VERDICT-2.dsse.json --packet PACKET-2.json ...] \
                  [--required-sessions REQUIRED.json]

One assessment (an AMEP verdict and the packet it names) per session of the process. --amep-verdict and --packet are
given in pairs, in the same order.

Checks, in order. The first that fails ends with REFUSE (exit 3), before any policy decision:
  1. The AMEP verdict envelope verifies under a trusted verifier key (DSSE, Ed25519), and carries an AMEP verdict.
  2. The APE statement carries agentic process evidence.
  3. Same subject: the verdict's subjects are exactly the APE evidence's subjects (same digests). A verdict about any
     other artifact is refused, however valid it is.
  4. Each verdict is re-checked, not trusted: the packet and key set hash to the digests the verdict names, the packet
     was derived from this APE evidence and one of its session logs, and re-running the AMEP reference verifier on the
     packet gives the same record.
  5. Coverage: every session log the APE evidence declares in sessionsLogs[] is assessed exactly once. Every entry
     must carry its own sha256 digest; an entry with none, or with the same digest as another, is refused. With
     --required-sessions, every session the orchestrator lists must also be declared by the APE evidence and assessed;
     the evidence's own list can't vouch for sessions it leaves out. That file is the gate operator's trusted input
     (JSON {"commit": ..., "sessions": [sessionId, ...]}), not something the agent's side supplies.
Then the receiver's policy, over all the sessions' verdicts (the worst one decides):
  all preserved        -> PASS   (exit 0)
  any violated         -> REJECT (exit 1), naming the session, call, rule and receipt(s) outside the delegated authority
  else any unresolved  -> HOLD   (exit 2), naming the missing evidence and the APE owner and reviewers to route it to

A release gate decides whether an artifact may be promoted; it can't undo an action an agent already took. HOLD
names who should review; it is not an approval workflow.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys

from amep_protocol.core import canon, evaluate, evaluate_text
from amep_protocol.verdicts import PREDICATE_TYPE, statement, verify_envelope

APE_PREDICATE = "https://jfrog.com/evidence/agentic-process/v0.1"
POLICY = {"preserved": ("PASS", 0), "violated": ("REJECT", 1), "unresolved": ("HOLD", 2)}


def refuse(msg: str) -> int:
    print(f"REFUSE {msg}")
    return 3


def digests(subjects) -> list:
    return sorted(canon(s.get("digest", {})).decode() for s in subjects)


def departing_receipts(packet: dict, keys: dict, inv_id: str) -> list:
    """Which of a violated call's receipts departs: re-evaluate the call with each receipt on its own."""
    mine = [e for e in packet.get("effects", []) if e.get("invocation") == inv_id]
    others = [e for e in packet.get("effects", []) if e.get("invocation") != inv_id]
    out = []
    for e in mine:
        res = {r.invocation: r for r in evaluate({**packet, "effects": others + [e]}, keys)}
        if res[inv_id].outcome == "violated":
            x = e["executed"]
            out.append(f"{x['action']} {x['resource']}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ape-evidence", required=True)
    ap.add_argument("--amep-verdict", required=True, action="append",
                    help="DSSE envelope around an AMEP verdict statement; once per session, paired with --packet")
    ap.add_argument("--verifier-keys", required=True, help="trusted verdict signers: JSON {keyid: Ed25519 public key hex}")
    ap.add_argument("--packet", required=True, action="append", help="the AMEP packet each verdict names, in the same order")
    ap.add_argument("--keys", required=True, help="the AMEP key set the verdicts name")
    ap.add_argument("--required-sessions", help="the orchestrator's trusted list of sessions this release needs")
    a = ap.parse_args(argv)
    if len(a.amep_verdict) != len(a.packet):
        return refuse(f"{len(a.amep_verdict)} verdict(s) but {len(a.packet)} packet(s): give them in pairs")

    ape_bytes = open(a.ape_evidence, "rb").read()
    ape = json.loads(ape_bytes)
    if ape.get("predicateType") != APE_PREDICATE or not ape.get("subject"):
        return refuse("not APE agentic process evidence")
    trusted = json.load(open(a.verifier_keys))
    keys = json.load(open(a.keys))
    declared = {}     # session-log sha256 -> uri; refuse a list that can't be counted one session per entry
    for i, e in enumerate(ape["predicate"].get("sessionsLogs", []), 1):
        sha = (e.get("digest") or {}).get("sha256") if isinstance(e, dict) else None
        if not isinstance(sha, str) or not sha:
            return refuse(f"sessionsLogs[] entry {i} has no sha256 digest, so no assessment can be matched to it")
        if sha in declared:
            return refuse(f"sessionsLogs[] entry {i} names the same session log as an earlier entry (sha256 {sha})")
        declared[sha] = e.get("uri", "")
    if not declared:
        return refuse("the APE evidence declares no session logs")

    assessed = {}     # session-log sha256 -> (sessionId, record, packet)
    for n, (vpath, ppath) in enumerate(zip(a.amep_verdict, a.packet), 1):
        env = json.load(open(vpath))
        try:
            st = verify_envelope(env, trusted)
        except ValueError as e:
            return refuse(f"AMEP verdict {n}: {e}")
        if st.get("predicateType") != PREDICATE_TYPE:
            return refuse(f"verdict {n} is not an AMEP verdict: {st.get('predicateType')}")
        if digests(ape["subject"]) != digests(st["subject"]):
            return refuse(f"subject mismatch: APE evidence is about {[s['digest'] for s in ape['subject']]}, "
                          f"AMEP verdict {n} is about {[s['digest'] for s in st['subject']]}")
        rec = st["predicate"]
        data = open(ppath, "rb").read()
        if hashlib.sha256(data).hexdigest() != rec["packet"]["sha256"]:
            return refuse(f"packet {n} is not the one verdict {n} names")
        if hashlib.sha256(canon(keys)).hexdigest() != rec["keyset"]["sha256"]:
            return refuse(f"the key set is not the one verdict {n} names")
        packet = json.loads(data)
        link = packet.get("x-ape", {})
        if link.get("processEvidence", {}).get("sha256") != hashlib.sha256(ape_bytes).hexdigest():
            return refuse(f"packet {n} was not derived from this APE evidence")
        log_sha, sid = link.get("sessionLog", {}).get("sha256"), link.get("sessionLog", {}).get("sessionId")
        if log_sha not in declared:
            return refuse(f"packet {n}'s session log is not one of this APE evidence's sessionsLogs[]")
        if log_sha in assessed:
            return refuse(f"session {sid} is assessed more than once")
        again = statement(data, keys, evaluate_text(data.decode(), keys), rec.get("verifier"), subjects=st["subject"])
        if again["predicate"] != rec:
            return refuse(f"re-running the AMEP verifier on packet {n} gives a different record")
        assessed[log_sha] = (sid, rec, packet)
        print(f"ok     session {sid}: verdict signed by {', '.join(s['keyid'] for s in env['signatures'])}, "
              "same subject, re-checked against its packet")

    missing = [uri for sha, uri in declared.items() if sha not in assessed]
    if missing:
        return refuse(f"{len(missing)} of {len(declared)} declared session(s) not assessed: {', '.join(missing)}")
    if a.required_sessions:
        req = json.load(open(a.required_sessions))
        commits = [s["digest"].get("gitCommit") for s in ape["subject"]]
        if req.get("commit") not in commits:
            return refuse(f"the required-sessions list is for commit {req.get('commit')}, not {', '.join(map(str, commits))}")
        have = {sid for sid, _, _ in assessed.values()}
        absent = [s for s in req.get("sessions", []) if s not in have]
        if absent:
            return refuse(f"required session(s) not declared and assessed: {', '.join(absent)}")
        print(f"ok     all {len(req.get('sessions', []))} session(s) the orchestrator requires are declared and assessed")
    print(f"ok     coverage: all {len(declared)} declared session(s) assessed exactly once")

    p = ape["predicate"]
    recs = list(assessed.values())
    worst = "violated" if any(r["verdict"]["outcome"] == "violated" for _, r, _ in recs) else \
            "unresolved" if any(r["verdict"]["outcome"] == "unresolved" for _, r, _ in recs) else "preserved"
    decision, code = POLICY[worst]
    if worst == "preserved":
        total = sum(len(r["results"]) for _, r, _ in recs)
        print(f"{decision}   AMEP preserved: all {total} calls in {len(recs)} session(s) stayed within the delegated authority")
    elif worst == "violated":
        parts = []
        for sid, r, packet in recs:
            for x in (x for x in r["results"] if x["outcome"] == "violated"):
                where = f"session {sid}: " if len(recs) > 1 else ""
                parts.append(f"{where}{x['id']} ({x['invariant']}, blame {x['blame']}): "
                             f"{', '.join(departing_receipts(packet, keys, x['id'])) or 'see the packet'}")
        print(f"{decision} AMEP violated: " + "; ".join(parts))
    else:
        gaps = [f"{g['need']} for {g['ref']}" + (f" (session {sid})" if len(recs) > 1 else "")
                for sid, r, _ in recs for x in r["results"] for g in x["gaps"]]
        print(f"{decision}   AMEP unresolved, missing: {'; '.join(gaps)}. Route to owner {p.get('owner')}"
              + (f", reviewers {', '.join(p['reviewers'])}" if p.get("reviewers") else ""))
    return code


if __name__ == "__main__":
    sys.exit(main())
