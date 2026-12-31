"""AMEP verdicts as WISE events: builds the SET payloads in events/ from four AMEP vectors, and checks them against
expected.json (committed first) and against the WISE draft's own rules for these two events.

    python3 -I gen.py            write events/ and check
    python3 -I gen.py --check    check that events/ is what this script writes, byte for byte

The payloads are unsigned. A real Transmitter signs each as a JWT with header typ "secevent+jwt" (SSF 1.0, 4.1).
WISE: openid/ssf-wise-profile, openid-wise-profile-1_0.md, draft 03. evidence_ref follows the shape proposed in
openid/ssf-wise-profile#62; it is not in draft 03, and SSF 1.0 section 4.2.3 lets a SET carry fields like it.
"""
from __future__ import annotations

import hashlib
import subprocess
import json
import os
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
from amep_protocol.core import evaluate  # noqa: E402

WISE = "https://schemas.openid.net/secevent/wise/event-type/"
PIN = "d1cfc55"                                              # the AMEP commit the verdict records are cited at
RECORDS = "interop/verdict-record/suite/records.jsonl"
PINNED = f"records-{PIN}.jsonl"                             # RECORDS at PIN, for this folder's vectors only
VERIFIER = "https://verifier.example.org/"                   # the AMEP verifier, sending the detection
AUTHORITY = "https://authority.example.com/"                 # the agent's trust domain authority
AUDIENCE = "https://rp.partner.example.net/wise"
# The relying party, not the packet, says which workload an AMEP actor is (as the AMEP key set maps keys to operators).
WORKLOADS = {"agent:a3": "wimse://trust.example.com/agent/a3", "agent:scheduler": "wimse://trust.example.com/agent/scheduler"}

SEVERITY = {"low", "medium", "high", "critical"}
DISABLE_REASONS = {"compromise", "policy_violation", "administrative", "maintenance"}
INITIATORS = {"admin", "user", "policy", "system"}


def record_for(vector_path: str) -> tuple[str, dict]:
    """The vector's verdict record (draft-wright-verdict-record), as the exact line AMEP published at PIN.

    evidence_ref cites RECORDS at PIN, so the digest must be over the line in that file at that commit, not over
    today's records.jsonl, which changes as the suite grows. PINNED holds those lines, copied unchanged from PIN."""
    key = "amep-core-" + os.path.basename(vector_path)[:-5]
    with open(os.path.join(HERE, PINNED), "rb") as f:
        for line in f:
            rec = json.loads(line)
            if rec["key"] == key:
                return line.rstrip(b"\n").decode("utf-8"), rec
    raise SystemExit(f"no verdict record for {key}")


def field(r, k):
    return r.get(k) if isinstance(r, dict) else getattr(r, k, None)


def build(name: str, spec: dict) -> tuple[dict, list[dict]]:
    vec = json.load(open(os.path.join(ROOT, spec["vector"])))
    keys = json.load(open(os.path.join(ROOT, "vectors", "keys.json")))
    (res,) = evaluate(vec["packet"], keys)                     # each vector here has one invocation
    amep = {"outcome": field(res, "outcome"), "invariant": field(res, "invariant"), "blame": field(res, "blame")}
    line, rec = record_for(spec["vector"])
    if rec["check"]["result"]["outcome"] != amep["outcome"] or rec["check"]["result"]["invariant"] != amep["invariant"]:
        raise SystemExit(f"{name}: the published verdict record disagrees with the verifier")
    ts = int(datetime.strptime(rec["act_time"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp())
    ref = {"type": "urn:amep:format:verdict-record",
           "uri": f"https://github.com/stafordtituss/amep/blob/{PIN}/{RECORDS}",
           "digest": "sha-256:" + hashlib.sha256(line.encode("utf-8")).hexdigest()}
    events = []
    if amep["outcome"] != "violated" or amep["blame"] != "agent":
        return amep, events                                    # unresolved and preserved send nothing
    actor = vec["packet"]["invocations"][0]["actor"]
    subject = {"format": "uri", "uri": WORKLOADS[actor]}
    txn = "amep-" + ref["digest"][8:24]
    events.append({"iss": VERIFIER, "jti": f"amep-{name}-1", "iat": ts, "aud": AUDIENCE, "txn": txn, "sub_id": subject,
                   "events": {WISE + "anomalous-behavior-detected": {
                       "anomaly_type": f"amep:violated:{amep['invariant']}", "severity": "high", "event_timestamp": ts,
                       "reason_admin": {"en": f"AMEP verdict: violated ({amep['invariant']}), blamed on the agent. "
                                              f"The verdict record names the packet and key set by SHA-256; re-run it to check."},
                       "evidence_ref": ref}}})
    if amep["invariant"] in spec["authority_disables_on"]:
        events.append({"iss": AUTHORITY, "jti": f"amep-{name}-2", "iat": ts, "aud": AUDIENCE, "txn": txn, "sub_id": subject,
                       "events": {WISE + "workload-disabled": {
                           "reason": "policy_violation", "initiating_entity": "policy", "event_timestamp": ts,
                           "evidence_ref": ref}}})
    return amep, events


def wise_ok(set_: dict) -> list[str]:
    """The WISE draft-03 rules these two events must meet, and SSF 1.0's for the SET around them."""
    p = []
    if "sub" in set_ or "exp" in set_:
        p.append("SSF 4.1: no sub or exp claim")
    if set_.get("sub_id", {}).get("format") != "uri" or not set_["sub_id"].get("uri", "").startswith("wimse://"):
        p.append("subject is not a WIMSE URI")
    ((etype, ev),) = set_["events"].items()
    if not isinstance(ev.get("event_timestamp"), int):
        p.append("event_timestamp is REQUIRED, a NumericDate inside the event")
    if etype.endswith("anomalous-behavior-detected") and ev.get("severity") not in SEVERITY:
        p.append("severity not one of low, medium, high, critical")
    if etype.endswith("workload-disabled") and ev.get("reason") not in DISABLE_REASONS:
        p.append("workload-disabled reason not in the draft's list")
    if "initiating_entity" in ev and ev["initiating_entity"] not in INITIATORS:
        p.append("initiating_entity not admin, user, policy or system")
    if "reason_admin" in ev and not isinstance(ev["reason_admin"], dict):
        p.append("reason_admin must be a language-keyed object")
    return p


def summary(set_: dict) -> dict:
    ((etype, ev),) = set_["events"].items()
    s = {"from": "verifier" if set_["iss"] == VERIFIER else "authority", "type": etype[len(WISE):],
         "subject": set_["sub_id"]["uri"], "evidence_ref": ev["evidence_ref"]["type"]}
    for k in ("severity", "anomaly_type", "reason", "initiating_entity"):
        if k in ev:
            s[k] = ev[k]
    return s


def main(argv: list[str]) -> int:
    check = "--check" in argv
    expected = {k: v for k, v in json.load(open(os.path.join(HERE, "expected.json"))).items() if not k.startswith("_")}
    out, bad = {}, 0
    for name, spec in expected.items():
        amep, events = build(name, spec)
        problems = [f"{e['jti']}: {p}" for e in events for p in wise_ok(e)]
        got = {"amep": amep, "events": [summary(e) for e in events]}
        want = {"amep": spec["amep"], "events": spec["events"]}
        ok = got == want and not problems
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name:36} {amep['outcome']:10} {amep['invariant']:3} -> "
              f"{', '.join(s['type'] for s in got['events']) or 'no event'}")
        for p in problems:
            print("     " + p)
        if got != want:
            print("     expected " + json.dumps(want, sort_keys=True) + "\n     got      " + json.dumps(got, sort_keys=True))
        for e in events:
            out[f"events/{name}--{e['jti'][-1]}.json"] = json.dumps(e, indent=2, sort_keys=True) + "\n"
    if check:
        try:                                                    # PINNED must be RECORDS at PIN, byte for byte
            at_pin = subprocess.run(["git", "-C", ROOT, "show", f"{PIN}:{RECORDS}"], capture_output=True, check=True).stdout
            missing = [l for l in open(os.path.join(HERE, PINNED), "rb").read().splitlines() if l not in at_pin.splitlines()]
            print(f"{PINNED}: " + (f"{len(missing)} line(s) NOT in {RECORDS} at {PIN}" if missing else f"every line is in {RECORDS} at {PIN}"))
            bad += bool(missing)
        except (OSError, subprocess.CalledProcessError):
            print(f"{PINNED}: not compared with {PIN} (no git history here)")
        have = sorted(f"events/{f}" for f in os.listdir(os.path.join(HERE, "events")))
        stale = have != sorted(out) or any(open(os.path.join(HERE, p)).read() != t for p, t in out.items())
        print("events/ is " + ("NOT " if stale else "") + "what gen.py writes")
        bad += stale
    else:
        os.makedirs(os.path.join(HERE, "events"), exist_ok=True)
        for p, t in out.items():
            with open(os.path.join(HERE, p), "w") as f:
                f.write(t)
    print(f"{len(expected) - (bad if not check else 0)}/{len(expected)} as expected" if not check else ("ok" if not bad else "FAIL"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
