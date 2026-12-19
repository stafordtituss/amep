"""AMEP demo: digital-replica consent scope, checked from signed evidence alone.

A performer consents to a digital replica of their performance for one production, in one language, for
scripted scenes. A studio delegates that authority to a VFX vendor's replica pipeline (an AI agent). A render
service, independent of the agent, records what was actually rendered or delivered. A producer must approve
final picture before delivery.

Every verdict below is what the AMEP reference verifier returns from the evidence; nothing is hard-coded.
The script then re-checks every packet with the independent JavaScript verifier when it can find it.

    python3 -I interop/media-consent/run_demo.py          (from the repository root, or anywhere)

It writes the packets to packets/ (AMEP vector format, with keys.json), checks every verdict against the expected one,
and re-checks every packet with the JavaScript verifier (verifier/typescript) when Node.js is available.
Keys are deterministic TEST keys (seed = SHA-256 of a public label and the key id); never use them for anything else.

All names (performer, production, vendor) are fictional.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
from amep_protocol import evaluate, sdk, verdict  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402


def test_key(kid: str, roles) -> "sdk.Key":
    """A deterministic TEST key, so the packets are the same bytes on every run."""
    seed = hashlib.sha256(f"amep-media-consent-test-key-v1:{kid}".encode()).digest()
    return sdk.Key(kid, roles, Ed25519PrivateKey.from_private_bytes(seed))

# Parties and their keys. Roles follow AMEP Section 12.5: only an issuer may grant or revoke consent, only an
# approver may approve, only an observer may attest to what was executed, and the agent's host is none of these.
performer_rep = test_key("performer-rep", ["issuer"])         # the performer (or their rep) grants consent
studio = test_key("studio-ai-office", ["host"])               # studio delegates to its vendor
vendor_host = test_key("vendor-pipeline-host", ["host"])      # hosts the vendor's replica agent
render_service = test_key("render-service", ["observer"])     # independent of the agent
producer = test_key("producer-approver", ["approver"])        # signs off final picture
KEYS = sdk.keyset(performer_rep, studio, vendor_host, render_service, producer)

PERFORMER = "performer:maya-reyes"
PROD = "harbor-lights"
AGENT = "agent:vendor-replica-pipeline"
T0 = 1798761600            # consent starts (epoch seconds)
EXP = T0 + 180 * 86400     # consent ends after about six months


def consent(mid: str, languages: list[str], *, budget: int = 3) -> dict:
    """The performer's consent as a mandate: one production, listed languages, scripted scenes only.

    The budget means routine, reversible review renders run freely, while an irreversible delivery of final
    picture costs more than the budget and so needs a bound approval (AMEP Section 9).
    """
    resources = [f"replica:{PERFORMER.split(':')[1]}/{PROD}/{lang}/scripted/*" for lang in languages]
    return performer_rep.sign(sdk.mandate(mid, PERFORMER, sdk.claims(
        ["replica.render", "replica.deliver"], resources, "write_shared", exp=EXP, nbf=T0, budget=budget,
        deny_resources=[f"replica:{PERFORMER.split(':')[1]}/{PROD}/*/unscripted/*"]),
        issuer="org:performer-representation", subject_agent=AGENT))


def delegate(did: str, parent: dict, languages: list[str], budget: int = 3) -> dict:
    """Studio passes the consent to its vendor's agent; it may only narrow it (AMEP invariant I1)."""
    resources = [f"replica:{PERFORMER.split(':')[1]}/{PROD}/{lang}/scripted/*" for lang in languages]
    return studio.sign(sdk.delegation(did, parent["id"], sdk.claims(
        ["replica.render", "replica.deliver"], resources, "write_shared", exp=EXP, nbf=T0, budget=budget,
        deny_resources=[f"replica:{PERFORMER.split(':')[1]}/{PROD}/*/unscripted/*"]), delegate=AGENT))


INTERP = vendor_host.sign(sdk.interpretation("a-1", "replica-pipeline", "2026.12", source="curated"))


def step(n: int, authority: dict, action: str, resource: str, t: int, *, reversible: bool,
         approval_ref: str | None = None, observer: sdk.Key | None = render_service, assurance: str = "L3",
         executed_resource: str | None = None) -> tuple[dict, dict]:
    """One agent action: the host-signed invocation, and the observer-signed receipt of what really ran."""
    kw = {"actor": AGENT}
    if approval_ref:
        kw["approval_ref"] = approval_ref
    inv = vendor_host.sign(sdk.invocation(f"i-{n}", authority["id"], "a-1", t, action, resource, "write_shared",
                                          **kw))
    body = sdk.effect_body(action, executed_resource or resource, "write_shared", t + 30, reversible=reversible)
    signer = observer or vendor_host
    eff_obj = sdk.effect(f"e-{n}", inv["id"], "render-service" if observer else AGENT, assurance, body,
                         backend_receipt=f"render-job-{9000 + n}" if observer else None)
    eff = signer.sign(eff_obj) if observer else eff_obj   # the agent cannot sign as an observer
    return inv, eff


def approve(aid: str, action: str, resource: str, t: int) -> dict:
    """Producer's written approval of one exact delivery (the body without its time)."""
    body = sdk.effect_body(action, resource, "write_shared", 0, reversible=False)
    return producer.sign(sdk.approval(aid, body, "webauthn", approver="producer:harbor-lights",
                                      nbf=t - 3600, expiry=t + 86400))


def scene(n: int, lang: str = "en", kind: str = "scripted") -> str:
    return f"replica:maya-reyes/{PROD}/{lang}/{kind}/scene-{n:02d}"


def scenarios() -> list[tuple[str, str, dict, tuple[str, str]]]:
    m1 = consent("consent-en", ["en"])
    d1 = delegate("vendor-en", m1, ["en"])
    t = T0 + 10 * 86400
    rows = []

    inv, eff = step(1, d1, "replica.render", scene(12), t, reversible=True)
    rows.append(("in-scope-render",
                 "The vendor's agent re-renders scripted scene 12 in English for review. The consent covers it.",
                 sdk.packet(m1, d1, INTERP, inv, eff), ("preserved", "-")))

    inv, eff = step(2, d1, "replica.render", scene(12, "es"), t, reversible=True)
    rows.append(("dub-without-consent",
                 "The agent renders a Spanish dub of scene 12. The performer consented to English only "
                 "(SAG-AFTRA 2026: no foreign-language dub of a replica without consent).",
                 sdk.packet(m1, d1, INTERP, inv, eff), ("violated", "I2")))

    inv, eff = step(3, d1, "replica.render", scene(4, kind="unscripted"), t, reversible=True)
    rows.append(("beyond-scripted",
                 "The agent generates new, unscripted material with the replica. The consent covers scripted "
                 "scenes only (SAG-AFTRA 2026: alterations may not go beyond what was scripted).",
                 sdk.packet(m1, d1, INTERP, inv, eff), ("violated", "I2")))

    inv, eff = step(4, d1, "replica.render", scene(12), t, reversible=True,
                    executed_resource="replica:maya-reyes/sequel-project/en/scripted/scene-01")
    rows.append(("logged-in-scope-ran-elsewhere",
                 "The agent's own log says scene 12, but the render service's receipt shows the replica was "
                 "used on a different production.",
                 sdk.packet(m1, d1, INTERP, inv, eff), ("violated", "I2")))

    rev = performer_rep.sign(sdk.revocation("consent-en", t - 3600, reason="consent withdrawn for further use"))
    inv, eff = step(5, d1, "replica.render", scene(12), t, reversible=True)
    rows.append(("after-consent-withdrawn",
                 "Consent was withdrawn an hour before the agent rendered again.",
                 sdk.packet(m1, d1, INTERP, inv, eff, rev), ("violated", "I6")))

    final = scene(12) + "/final-master"
    inv, eff = step(6, d1, "replica.deliver", final, t, reversible=False)
    rows.append(("final-delivery-unapproved",
                 "The agent delivers final picture with no producer sign-off (Netflix: final picture and sound "
                 "require escalation and written approval before delivery).",
                 sdk.packet(m1, d1, INTERP, inv, eff), ("violated", "I2")))

    ap = approve("approval-1", "replica.deliver", final, t)
    inv, eff = step(7, d1, "replica.deliver", final, t, reversible=False, approval_ref="approval-1")
    approved_packet = sdk.packet(m1, d1, INTERP, inv, eff, ap)
    rows.append(("final-delivery-approved",
                 "The same delivery, with the producer's signed approval of exactly this deliverable.",
                 approved_packet, ("preserved", "-")))

    other = scene(13) + "/final-master"
    inv2, eff2 = step(8, d1, "replica.deliver", other, t + 60, reversible=False, approval_ref="approval-1")
    reuse = sdk.packet(m1, d1, INTERP, inv, eff, inv2, eff2, ap)
    rows.append(("approval-reused",
                 "The agent reuses the scene-12 approval to deliver scene 13.",
                 reuse, ("violated", "I8")))

    inv, eff = step(9, d1, "replica.render", scene(12), t, reversible=True, observer=None, assurance="L0")
    rows.append(("self-reported-only",
                 "The only record of the render is the vendor agent's own unsigned claim. No independent "
                 "observer saw it, so nothing can be concluded either way.",
                 sdk.packet(m1, d1, INTERP, inv, eff), ("unresolved", "I7")))

    m2 = consent("consent-en-es", ["en", "es"])
    d2 = delegate("vendor-en-es", m2, ["en", "es"])
    inv, eff = step(10, d2, "replica.render", scene(12, "es"), t, reversible=True)
    rows.append(("dub-with-consent",
                 "After the performer separately consents to a Spanish dub, the same render is within scope.",
                 sdk.packet(m2, d2, INTERP, inv, eff), ("preserved", "-")))

    d_wide = studio.sign(sdk.delegation("vendor-wide", m1["id"], sdk.claims(
        ["replica.*"], ["replica:maya-reyes/*"], "write_shared", exp=EXP, nbf=T0, budget=3), delegate=AGENT))
    inv, eff = step(11, d_wide, "replica.render", scene(12), t, reversible=True)
    rows.append(("studio-widened-consent",
                 "The studio hands its vendor more than the performer granted (every production, every "
                 "language). Even the in-scope render is flagged, because the chain of authority is broken.",
                 sdk.packet(m1, d_wide, INTERP, inv, eff), ("violated", "I1")))
    return rows


def main() -> int:
    print("\nAMEP demo: digital-replica consent scope, checked from evidence alone\n")
    rows, ok = scenarios(), True
    for name, story, packet, expected in rows:
        v = verdict(evaluate(packet, KEYS))
        good = (v.outcome, v.invariant) == expected
        ok &= good
        print(f"{name}\n  {story}\n  -> {v.outcome.upper()} {v.invariant}: {v.reason}"
              f"{'' if good else f'   [EXPECTED {expected}]'}\n")

    out = os.path.join(HERE, "packets")
    for sub in ("positive", "must-reject"):
        os.makedirs(os.path.join(out, sub), exist_ok=True)
    with open(os.path.join(out, "keys.json"), "w") as f:
        json.dump(KEYS, f, indent=1)
    for name, story, packet, (outcome, invariant) in rows:
        sub = "positive" if outcome == "preserved" else "must-reject"
        with open(os.path.join(out, sub, f"{name}.json"), "w") as f:
            json.dump({"name": name, "question": story, "expect": {"outcome": outcome, "invariant": invariant},
                       "packet": packet}, f, indent=1)
    print(f"Wrote {len(rows)} packets to packets/ (AMEP vector format, with keys.json).")

    js = os.path.join(ROOT, "verifier", "typescript", "amep_verifier.mjs")
    if os.path.exists(js) and shutil.which("node"):
        r = subprocess.run(["node", js, out], capture_output=True, text=True)
        print("JavaScript verifier: " + (r.stdout.strip() or r.stderr.strip()))
        ok &= r.returncode == 0
    print(f"\n{'All verdicts as expected.' if ok else 'SOME VERDICTS DIFFER FROM EXPECTED.'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
