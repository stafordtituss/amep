"""Release gate over APE process evidence and the signed AMEP verdicts on its sessions.

  python3 gate.py --ape-evidence APE.json --verifier-keys VERIFIER-KEY.json --keys KEYS.json \
                  --accepted-mandate SCOPE.json [--accepted-mandate SCOPE-2.json ...] \
                  [--amep-verdict VERDICT-1.dsse.json --packet PACKET-1.json ...] \
                  [--required-sessions REQUIRED.json] [--artifact FILE | --artifact-digest sha256:HEX]

Each AMEP verdict is an in-toto statement whose subject is one session log (the same uri and digest as its entry in
the APE evidence's sessionsLogs[]), and which names in predicate.mandate the owner's delegation scope it was judged
against. --amep-verdict and --packet are given in pairs, in the same order. --accepted-mandate is a delegation scope
this receiver judges against now, as stored: the gate uses the sha256 of the file's bytes and its content.

--artifact is the file being released (or --artifact-digest its sha256). APE's evidence subject is a DigestSet, and for
an artifact it is the artifact digest, so the gate requires the file's sha256 to be one of the APE evidence's
subject[].digest.sha256 values. Without either option the gate doesn't look at the artifact's bytes.

Checks, in order. A failure ends with REFUSE (exit 3), before any policy decision; check 4 only selects. Without APE
process evidence, or with arguments the gate can't use, it refuses too (never exit 2, which means HOLD):
  1. Signature: every verdict envelope verifies under a trusted verifier key (DSSE, Ed25519) and carries an AMEP verdict.
  2. Type: the APE statement carries agentic process evidence, has a subject, and every sessionsLogs[] entry has a
     digest.sha256.
     Artifact: with --artifact or --artifact-digest, the artifact's sha256 is one of the APE subject[].digest.sha256.
     Evidence about another file is not evidence about this release, the same as a verdict about another session.
  3. Session subject: every verdict's one subject digest.sha256 is one of the APE evidence's sessionsLogs[] digests. A
     verdict about any other session is refused, however valid it is.
  4. Mandate: a verdict whose predicate.mandate.digest.sha256 is not an accepted mandate is set aside, not used.
  5. Re-check, for every verdict kept: the packet and key set hash to the digests the verdict names; the packet holds
     the mandate the verdict names (the accepted scope's content, under its id); the packet's x-ape member names this
     APE evidence and the verdict's session log; and re-running the AMEP reference verifier on the packet gives the
     same record.
  6. Coverage: every session log the APE evidence declares has exactly one verdict under an accepted mandate. With
     --required-sessions, every session the orchestrator lists must also be declared by the APE evidence and assessed;
     the evidence's own list can't vouch for sessions it leaves out. That file is the gate operator's trusted input
     (JSON {"commit": ..., "sessions": [sessionId, ...]}), not something the agent's side supplies.
If no session has a verdict under an accepted mandate, checks 5 and 6 don't apply and this gate's policy rejects
(exit 1): a verdict is required.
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


class Parser(argparse.ArgumentParser):
    """argparse exits 2 on a usage error, which a caller would read as HOLD. Refuse (exit 3) instead."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"REFUSE {message}")
        sys.exit(3)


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
    ap = Parser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ape-evidence", help="the APE process evidence on the release (required; without it the gate refuses)")
    art = ap.add_mutually_exclusive_group()
    art.add_argument("--artifact", help="the artifact being released; its sha256 must be an APE subject digest")
    art.add_argument("--artifact-digest", help="the released artifact's digest, as sha256:<hex>, instead of the file")
    ap.add_argument("--amep-verdict", action="append", default=[],
                    help="DSSE envelope around an AMEP verdict statement on one session log; paired with --packet")
    ap.add_argument("--verifier-keys", required=True, help="trusted verdict signers: JSON {keyid: Ed25519 public key hex}")
    ap.add_argument("--packet", action="append", default=[], help="the AMEP packet each verdict names, in the same order")
    ap.add_argument("--keys", required=True, help="the AMEP key set the verdicts name")
    ap.add_argument("--accepted-mandate", required=True, action="append",
                    help="a delegation scope this receiver accepts, as stored (the verdicts name it by sha256)")
    ap.add_argument("--required-sessions", help="the orchestrator's trusted list of sessions this release needs")
    a = ap.parse_args(argv)
    if len(a.amep_verdict) != len(a.packet):
        return refuse(f"{len(a.amep_verdict)} verdict(s) but {len(a.packet)} packet(s): give them in pairs")
    if not a.ape_evidence:
        return refuse("no APE process evidence for this release: nothing declares which sessions it needs, so no "
                      "verdict on its own can stand for them")
    artifact_sha = None
    if a.artifact:
        artifact_sha = hashlib.sha256(open(a.artifact, "rb").read()).hexdigest()
    elif a.artifact_digest is not None:
        algo, _, hexd = a.artifact_digest.partition(":")
        if algo != "sha256" or len(hexd) != 64 or any(ch not in "0123456789abcdef" for ch in hexd):
            return refuse(f"--artifact-digest must be sha256:<64 lowercase hex>, not {a.artifact_digest}")
        artifact_sha = hexd

    trusted = json.load(open(a.verifier_keys))
    keys = json.load(open(a.keys))
    accepted = {}     # sha256 of the stored scope bytes -> the scope
    for path in a.accepted_mandate:
        data = open(path, "rb").read()
        accepted[hashlib.sha256(data).hexdigest()] = json.loads(data)

    # 1. Signature
    verdicts = []
    for n, (vpath, ppath) in enumerate(zip(a.amep_verdict, a.packet), 1):
        env = json.load(open(vpath))
        try:
            st = verify_envelope(env, trusted)
        except ValueError as e:
            return refuse(f"AMEP verdict {n}: {e}")
        if st.get("predicateType") != PREDICATE_TYPE:
            return refuse(f"verdict {n} is not an AMEP verdict: {st.get('predicateType')}")
        verdicts.append((n, env, st, ppath))

    # 2. Type
    ape_bytes = open(a.ape_evidence, "rb").read()
    ape = json.loads(ape_bytes)
    if ape.get("predicateType") != APE_PREDICATE or not ape.get("subject"):
        return refuse("not APE agentic process evidence")
    logs = ape["predicate"].get("sessionsLogs", [])
    if not logs:
        return refuse("the APE evidence declares no session logs")
    if not all(isinstance(e.get("digest", {}).get("sha256"), str) for e in logs):
        return refuse("a sessionsLogs[] entry has no digest.sha256, so no verdict can be bound to it")
    declared = {e["digest"]["sha256"]: e.get("uri", "") for e in logs}

    # 2. Artifact
    if artifact_sha is not None:
        bound = [s.get("digest", {}).get("sha256") for s in ape["subject"] if isinstance(s, dict)]
        bound = [d for d in bound if isinstance(d, str)]
        name = a.artifact or "the released artifact"
        if not bound:
            return refuse(f"artifact: this APE evidence binds no subject by sha256 (its subject is "
                          f"{', '.join(json.dumps(s.get('digest')) for s in ape['subject'])}), so it says nothing about "
                          f"{name} (sha256 {artifact_sha})")
        if artifact_sha not in bound:
            return refuse(f"artifact: {name} has sha256 {artifact_sha}, but the APE evidence binds sha256 "
                          f"{', '.join(bound)}: it is evidence about another file")
        print(f"ok     artifact: sha256 {artifact_sha} is the APE evidence's subject")

    # 3. Session subject, 4. Mandate
    kept = []
    for n, env, st, ppath in verdicts:
        subj = st.get("subject", [])
        log_sha = subj[0].get("digest", {}).get("sha256") if len(subj) == 1 and isinstance(subj[0], dict) else None
        if log_sha not in declared:
            return refuse(f"subject: AMEP verdict {n} is about session log {log_sha or subj}, which this APE evidence "
                          "doesn't declare in sessionsLogs[]")
        m = st["predicate"].get("mandate") or {}
        m_sha = (m.get("digest") or {}).get("sha256")
        if m_sha not in accepted:
            print(f"aside  verdict {n} on {declared[log_sha]}: judged against mandate {m.get('name')} "
                  f"({(m_sha or 'no digest')[:12]}), which this receiver doesn't accept")
            continue
        kept.append((n, env, st, ppath, log_sha, m, m_sha))

    if not kept:
        print(f"REJECT no AMEP verdict under an accepted mandate for any of the {len(declared)} session(s); "
              "a verdict is required")
        return 1

    # 5. Re-check
    assessed = {}     # session-log sha256 -> (sessionId, record, packet)
    for n, env, st, ppath, log_sha, m, m_sha in kept:
        rec = st["predicate"]
        data = open(ppath, "rb").read()
        if hashlib.sha256(data).hexdigest() != rec["packet"]["sha256"]:
            return refuse(f"packet {n} is not the one verdict {n} names: it has sha256 {hashlib.sha256(data).hexdigest()}, "
                          f"the verdict commits to {rec['packet']['sha256']}")
        if hashlib.sha256(canon(keys)).hexdigest() != rec["keyset"]["sha256"]:
            return refuse(f"the key set is not the one verdict {n} names")
        packet = json.loads(data)
        scope = accepted[m_sha]
        if scope.get("id") != m.get("name") or scope not in packet.get("mandates", []):
            return refuse(f"packet {n} doesn't hold the mandate verdict {n} names "
                          f"({m.get('name')}, sha256 {m_sha[:12]}): it was judged against another mandate")
        link = packet.get("x-ape", {})
        if link.get("processEvidence", {}).get("sha256") != hashlib.sha256(ape_bytes).hexdigest():
            return refuse(f"packet {n} was not derived from this APE evidence")
        if link.get("sessionLog", {}).get("sha256") != log_sha:
            return refuse(f"packet {n} was derived from another session log than the one verdict {n} is about")
        sid = link["sessionLog"].get("sessionId")
        if log_sha in assessed:
            return refuse(f"session {sid} is assessed more than once under accepted mandates")
        again = statement(data, keys, evaluate_text(data.decode(), keys), rec.get("verifier"), subjects=st["subject"],
                          mandate=m)
        if again["predicate"] != rec:
            return refuse(f"re-running the AMEP verifier on packet {n} gives a different record")
        assessed[log_sha] = (sid, rec, packet)
        print(f"ok     session {sid}: verdict signed by {', '.join(s['keyid'] for s in env['signatures'])}, "
              f"about its session log, under accepted mandate {m.get('name')}, re-checked against its packet")

    # 6. Coverage
    missing = [uri for sha, uri in declared.items() if sha not in assessed]
    if missing:
        return refuse(f"{len(missing)} of {len(declared)} declared session(s) have no verdict under an accepted "
                      f"mandate (not assessed): {', '.join(missing)}")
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
