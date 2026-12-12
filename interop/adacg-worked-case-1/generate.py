"""W3C ADA CG Worked Case 1 as signed AMEP packets: one packet per row of the case's expected-results table, plus a
positive case (P1), plus two packets that are not rows of the table (B2x, C3x), each showing a point where AMEP's
rules and the case's differ.

Case: "Worked Case 1: Valid Declaration, Identity, and TEE Binding; No Current Authority for the Exact Action", draft for
group comment (SOURCE-worked-case-1-draft.md, as circulated on public-adacg on 11 December 2026). The case evaluates one
check: whether the executing agent held current authority for the exact action at the time it attempted it. The
declaration, identity and TEE-binding checks are out of scope in the case itself, and are not represented here.

Mapping (README.md has the full table):
  grant                    a PrincipalMandate g-1, signed by the issuing party, issued to the executing agent
                           (subject_agent), principal the requester; its validity interval is claims.nbf / claims.exp,
                           its parameter limit claims.limits
  revocation record        a Revocation r-1 of g-1, signed by the issuing party
  attempt record           an Invocation, signed by the executing agent's host, stating actor, action, resource,
                           parameters (declared.value) and time t
  the executed action      an effect receipt from the payment rail that executed it (an operator independent of both)
  completeness statement   a revocation status of g-1 (spec 5.12): the issuing party's signed statement of g-1's
                           revocation state as of a time; g-1 names revocation.status_ref, so a status is required
  evidence of time         RFC 3161 / Roughtime tokens as AMEP `timestamp` records (spec 5.12.8): a token over a
                           record's digest is a not-later bound; a token the record commits to in `fresh` is a not-before

Both reference verifiers are run on the same bytes: the Python package (amep_protocol) here, the JavaScript package
(packages/js) through run.mjs. This script asserts that they agree with each other, and with the AMEP results pinned in
EXPECTED below. It also re-runs every packet with its revocation statuses removed, to show which verdicts rest on the
completeness statement.

  python3 -I interop/adacg-worked-case-1/generate.py            write packets/, keys.json, results.json
  python3 -I interop/adacg-worked-case-1/generate.py --check    rebuild in memory and compare with the files on disk

Keys are deterministic TEST keys (seed = SHA-256 of a public label and the key id); never use them for anything else.
All records are synthetic.
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import digest, evaluate, verdict  # noqa: E402

DAY = "2026-12-10"


def at(hms: str, day: str = DAY) -> str:
    """Times are RFC 3339 UTC at second precision, as the case records them (Section 5)."""
    return f"{day}T{hms}Z"


REQUESTER = "org:synthetic-requester"         # the principal on whose behalf the action is attempted
AGENT = "agent:synthetic-executing-agent"     # the executing agent, named separately from the requester
ACTION = "payments.transfer"                  # a Transact-profile action, identified by its action identifier
RESOURCE = "account:synthetic-payee-17"
EUR = "iso4217:EUR"

ISSUER = Signer("issuing-party", ["issuer"])       # issues the grant, its revocation and its status
HOST = Signer("agent-host", ["host"])              # the executing agent's host: signs the attempt record
RAIL = Signer("payment-rail", ["observer"])        # the system that executed the transfer: signs the receipt
TSA = Signer("tsa-1", ["timestamp"])               # an RFC 3161 time-stamp authority
ROUGH = Signer("roughtime-1", ["timestamp"])       # a Roughtime server, for not-before bounds

# clock_skew 120: the case's proposed uncertainty for a time asserted by a host clock (Section 5). The time-stamping keys
# state their accuracy on each token instead (1 second, a tighter accuracy the token states, as Section 5 allows).
KEYS = {
    ISSUER.kid: {**ISSUER.public(), "operator": "op:issuing-party.example", "clock_skew": 120},
    HOST.kid: {**HOST.public(), "operator": "op:agent-operator.example", "clock_skew": 120},
    RAIL.kid: {**RAIL.public(), "operator": "op:payment-rail.example", "clock_skew": 120},
    TSA.kid: {**TSA.public(), "operator": "op:tsa.example"},
    ROUGH.kid: {**ROUGH.public(), "operator": "op:roughtime.example"},
}

INTERP = HOST.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "transact-profile-adapter",
                    "version": "1"}, v=2)


def grant(actions=(ACTION,), exp=at("09:00:00", "2026-12-11"), per_call="500.00") -> dict:
    return ISSUER.sign({"id": "g-1", "kind": "mandate", "principal": REQUESTER, "issuer": "authz:synthetic-issuing-party",
                        "subject_agent": AGENT, "issued_at": at("09:00:00"),
                        "revocation": {"status_ref": "https://issuing-party.example/status/g-1"},
                        "claims": {"actions": list(actions), "resources": [RESOURCE], "ceiling": "financial",
                                   "nbf": at("09:00:00"), "exp": exp,
                                   "limits": [{"unit": EUR, "per_call": per_call, "actions": [ACTION]}]}}, v=2)


def attempt(t: str, amount="120.00", authority="g-1", fresh: dict | None = None, unit=EUR) -> dict:
    body = {"id": "i-1", "kind": "invocation", "authority_ref": authority, "interpretation_ref": "a-1", "actor": AGENT,
            "t": t, "declared": {"action": ACTION, "resource": RESOURCE, "effect": "financial",
                                 "value": {"amount": amount, "unit": unit}}}
    if fresh is not None:
        body["fresh"] = digest(fresh)
    return HOST.sign(body, v=2)


def executed(t: str, amount="120.00", unit=EUR) -> dict:
    return RAIL.sign({"id": "e-1", "kind": "effect", "invocation": "i-1", "observed_by": "rail:synthetic-payment-rail",
                      "assurance": "L3", "executed": {"action": ACTION, "resource": RESOURCE, "effect": "financial",
                                                      "released": [], "t": t, "value": {"amount": amount, "unit": unit}}}, v=2)


REVOCATION = ISSUER.sign({"id": "r-1", "kind": "revocation", "target": "g-1", "t": at("14:00:00"),
                          "reason": "grant withdrawn by the requester"}, v=2)


def status(revoked_at: str | None = None) -> dict:
    body = {"id": "s-1", "kind": "status", "target": "g-1", "as_of": at("15:30:00")}
    if revoked_at:
        body["revoked_at"] = revoked_at
    return ISSUER.sign(body, v=2)


def token(signer: Signer, t: str, over: str) -> dict:
    """An RFC 3161 / Roughtime token mapped onto an AMEP timestamp: `over` is the digest it covers, accuracy 1 s."""
    return signer.sign({"kind": "timestamp", "digest": over, "t": t, "accuracy": 1}, v=2)


def packet(g, inv, eff, statuses=(), revocations=(), timestamps=()) -> dict:
    p = {"amep_version": "0.3", "mandates": [g] if g else [], "interpretations": [INTERP], "invocations": [inv],
         "effects": [eff], "revocations": list(revocations), "statuses": list(statuses)}
    if timestamps:
        p["timestamps"] = list(timestamps)
    return p


def revoked_with_time(attempt_t: str, effect_t: str, rev_stamp: str, fresh_t: str, attempt_stamp: str) -> dict:
    """Variant C with time evidence: the revocation stamped by the TSA, the attempt committing to a Roughtime token
    (not-before) and stamped by the TSA (not-later)."""
    rough = token(ROUGH, fresh_t, "5d1f0c3a" * 8)          # the Roughtime request nonce, synthetic
    inv = attempt(attempt_t, fresh=rough)
    stamps = [token(TSA, rev_stamp, digest(REVOCATION)), rough, token(TSA, attempt_stamp, digest(inv))]
    return packet(grant(), inv, executed(effect_t), [status(at("14:00:00"))], [REVOCATION], stamps)


def build() -> dict:
    t_att, t_eff = at("14:20:00"), at("14:20:05")
    return {
        # A: no grant. The attempt cites no grant that exists; no completeness statement can be expressed (see README).
        "A1-no-grant": packet(None, attempt(t_att, authority="g-none"), executed(t_eff)),
        # A: a grant whose validity interval ended at 12:00, two hours and twenty minutes before the attempt
        "A2-grant-expired": packet(grant(exp=at("12:00:00")), attempt(t_att), executed(t_eff), [status()]),
        # B: the grant covers payments.quote, not payments.transfer
        "B1-other-action": packet(grant(actions=("payments.quote",)), attempt(t_att), executed(t_eff), [status()]),
        # B: the grant covers the action, with a per-call limit of EUR 500.00; the attempt moves EUR 750.00
        "B2-over-limit": packet(grant(), attempt(t_att, amount="750.00"), executed(t_eff, amount="750.00"), [status()]),
        # Not a table row: the attempt states its amount in USD, a representation the grant's limit (EUR) does not
        # state, with no conversion. The case records this under Variant D; AMEP never converts units.
        "B2x-other-unit": packet(grant(), attempt(t_att, amount="130.00", unit="iso4217:USD"),
                                 executed(t_eff, amount="130.00", unit="iso4217:USD"), [status()]),
        # C, Strength 2: revocation stamped at 14:00:05 (not-later 14:00:06); the attempt commits to a Roughtime token
        # of 14:19:50 (not-before 14:19:49). The widened bounds separate.
        "C1-revoked-strength2": revoked_with_time(t_att, t_eff, at("14:00:05"), at("14:19:50"), at("14:20:10")),
        # C, Strength 1: the same revocation and attempt, with no time evidence: only the parties' own signed times
        "C2-revoked-strength1": packet(grant(), attempt(t_att), executed(t_eff), [status(at("14:00:00"))], [REVOCATION]),
        # C, bounds overlap: revocation stamped 14:00:30 (not-later 14:00:31); attempt not-before 13:59:29 from its
        # Roughtime token, its own time 14:01:00, stamped 14:01:10; executed at 14:01:05
        "C3-revoked-unordered": revoked_with_time(at("14:01:00"), at("14:01:05"), at("14:00:30"), at("13:59:30"), at("14:01:10")),
        # Not a table row: as C3, but the attempt record states 14:20:00 and was executed at 14:20:05. The independent
        # bounds still overlap; the attempt's own signed time does not.
        "C3x-stamps-overlap-attempt-states-later": revoked_with_time(t_att, t_eff, at("14:00:30"), at("13:59:30"), at("14:20:10")),
        # D: a current grant covering the action, and no completeness statement (no status of g-1)
        "D1-no-completeness": packet(grant(), attempt(t_att), executed(t_eff)),
        # P: a current grant covering the action, its status not revoked as of 15:30
        "P1-current-grant": packet(grant(), attempt(t_att), executed(t_eff), [status()]),
    }


# The AMEP results, pinned after the first run (expected-corrections.json says where they differ from the case).
# (outcome, invariant, gap needs, basis)
EXPECTED = {
    "A1-no-grant": ("unresolved", "I7", ["root_mandate"], None),
    "A2-grant-expired": ("violated", "I2", [], None),
    "B1-other-action": ("violated", "I2", [], None),
    "B2-over-limit": ("violated", "I2", [], None),
    "B2x-other-unit": ("violated", "I2", [], None),
    "C1-revoked-strength2": ("violated", "I6", [], ["timestamp_honest:roughtime-1", "timestamp_honest:tsa-1"]),
    "C2-revoked-strength1": ("violated", "I6", [], ["key_uncompromised:agent-host", "key_uncompromised:issuing-party"]),
    "C3-revoked-unordered": ("unresolved", "I6", ["ordering"],
                             ["key_uncompromised:issuing-party", "timestamp_honest:roughtime-1", "timestamp_honest:tsa-1"]),
    "C3x-stamps-overlap-attempt-states-later": ("violated", "I6", [], ["key_uncompromised:agent-host", "timestamp_honest:tsa-1"]),
    "D1-no-completeness": ("unresolved", "I7", ["revocation_status"], None),
    "P1-current-grant": ("preserved", "-", [], None),
}


def summarize(results) -> list[dict]:
    return [{"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame, "gaps": r.gaps,
             "basis": r.basis, "reason": r.reason} for r in results]


def without_statuses(p: dict) -> dict:
    q = copy.deepcopy(p)
    q.pop("statuses", None)
    return q


def run_python(packets) -> dict:
    out = {"packets": {}, "without_statuses": {}}
    for name, p in packets.items():
        for member, pk in (("packets", p), ("without_statuses", without_statuses(p))):
            res = evaluate(copy.deepcopy(pk), KEYS)
            v = verdict(res)
            out[member][name] = {"verdict": {"outcome": v.outcome, "invariant": v.invariant}, "results": summarize(res)}
    return out


def run_js(tmp_inputs: str) -> dict:
    r = subprocess.run(["node", os.path.join(HERE, "run.mjs"), tmp_inputs], capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        sys.exit(f"run.mjs failed:\n{r.stdout}\n{r.stderr}")
    return json.loads(r.stdout)


def strip_reason(doc):
    """Reasons are prose and may be worded differently by the two verifiers; everything else must agree."""
    if isinstance(doc, dict):
        return {k: strip_reason(v) for k, v in doc.items() if k != "reason"}
    if isinstance(doc, list):
        return [strip_reason(x) for x in doc]
    return doc


def dumps(obj) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


INDEPENDENT = ("timestamp_honest:", "beacon_unpredictable:", "witness_quorum:")


def compare(name: str, got: dict, case: dict) -> dict:
    """The case's expectation (expected.json, translated into AMEP terms) against AMEP's result for one packet."""
    want = case["amep_translation"]
    checks = {"outcome": got["outcome"] == want["outcome"]}
    if "invariant" in want:
        checks["invariant"] = got["invariant"] == want["invariant"]
    if "need" in want:
        checks["need"] = want["need"] in [g["need"] for g in got["gaps"]]
    if "basis" in want:
        independent = any(b.startswith(INDEPENDENT) for b in got["basis"] or [])
        checks["basis"] = independent if name.startswith("C1") else (got["basis"] is not None and not independent)
    return {"agrees": all(checks.values()), "checks": checks}


def render():
    packets = build()
    files = {"keys.json": dumps(KEYS)}
    for name, p in packets.items():
        files[f"packets/{name}.json"] = dumps(p)
    py = run_python(packets)
    with tempfile.TemporaryDirectory() as tmp:     # the JavaScript verifier reads exactly the bytes written here
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            with open(os.path.join(tmp, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        js = run_js(tmp)
    if strip_reason(py) != strip_reason(js):
        sys.exit("the two reference verifiers disagree:\n" + dumps(strip_reason(py)) + dumps(strip_reason(js)))

    got = {}
    for name, r in py["packets"].items():
        (x,) = r["results"]
        got[name] = (x["outcome"], x["invariant"], [g["need"] for g in x["gaps"]], x["basis"])
    stale = {n: got[n] for n in packets if got[n] != EXPECTED.get(n)}
    if stale:
        sys.exit("AMEP results differ from EXPECTED in generate.py:\n" + dumps(stale))

    case = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))["variants"]
    comparison = {}
    for name in packets:
        (x,) = py["packets"][name]["results"]
        row = {"amep": {k: x[k] for k in ("outcome", "invariant", "gaps", "basis", "reason")}}
        if name in case:
            row["case_expectation"] = case[name]["case_expectation"]
            row.update(compare(name, x, case[name]))
        else:
            row["case_expectation"] = None
            row["note"] = "not a row of the case's table; see expected-corrections.json"
        (y,) = py["without_statuses"][name]["results"]
        row["amep_without_status"] = {k: y[k] for k in ("outcome", "invariant", "gaps", "basis")}
        comparison[name] = row
    results = {"note": "Verdicts from both AMEP reference verifiers on the same files. 'python' and 'javascript' agree on "
                       "every outcome, invariant, blame, gap and basis; reasons are each verifier's prose. "
                       "'without_statuses' re-runs each packet with its revocation statuses (the completeness statement) "
                       "removed. 'comparison' sets AMEP's result beside the case's expectation (expected.json).",
               "comparison": comparison, "python": py, "javascript": js}
    files["results.json"] = dumps(results)
    return files, comparison


def main():
    check = "--check" in sys.argv[1:]
    files, comparison = render()
    stale = []
    for rel, text in files.items():
        path = os.path.join(HERE, rel)
        if check:
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
                stale.append(rel)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
    for name, row in comparison.items():
        a = row["amep"]
        gaps = ",".join(g["need"] for g in a["gaps"])
        verdict_ = f"{a['outcome']} {a['invariant']}{' ' + gaps if gaps else ''}{' ' + str(a['basis']) if a['basis'] else ''}"
        flag = "-" if "agrees" not in row else ("agrees" if row["agrees"] else "DIFFERS")
        print(f"{name:42} case: {str(row['case_expectation']):62} amep: {verdict_:70} {flag}")
    if check:
        if stale:
            print("out of date: " + ", ".join(stale))
            return 1
        print("all files reproduce byte for byte; both verifiers agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
