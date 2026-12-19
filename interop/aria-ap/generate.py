"""ARIA AP and AMEP: test bundles for review by the ARIA working group (TrustLayer Foundation).

Three cases, each with variants (see README.md and MAPPING.md):
  1  invoice payment with a limit: a finance manager's task, the agent's ARIA AP request to the bank, the bank's receipt
  2  an agent of one company calling another company's service
  3  the agent's ARIA credential revoked in the middle of a task
  4  the agent delegates part of the task to another agent (AMEP delegation, spec 5.5, I1, 5.12.9)
  L3 case 1 under the L3 profile of README.md: signed task, the receiving bank's receipt, a status check, and an
     optional independent time anchor (spec 5.12.8)

Each variant is one AMEP 0.3 packet with its expected verdict. Variants named "today" hold only what ARIA AP records
now: the agent's signed request and the receiver's signed receipt, with no signed task and no executed body. The other
variants add the two optional records MAPPING.md proposes: the assigner's signed task (an AMEP mandate) and the
executed body in the receipt (`outcome.executed`, an AMEP effect receipt).

Real inputs: ARIA AP's own vectors REQ-001, REQ-002, RCP-01, RCP-02 and RCP-09, copied verbatim into aria-inputs.json
with their source file, line and commit. Everything else is constructed and marked so in each bundle's `inputs`.

The AMEP records are signed with AMEP's deterministic TEST keys (seed = SHA-256 of a public label and the key id),
named after the ARIA keys they stand in for. They are not the ARIA keys: ARIA's private keys are not used or derived.

  python3 -I interop/aria-ap/generate.py            write bundles/ (keys.json, positive/, must-reject/)
  python3 -I interop/aria-ap/generate.py --check    rebuild in memory and compare with the files on disk

Then run both reference verifiers on the bundles (from the repository root):
  python3 -I verifier/python/amep_verifier.py --check interop/aria-ap/bundles
  node verifier/typescript/amep_verifier.mjs interop/aria-ap/bundles
  node interop/aria-ap/run.mjs                      also compares blame and the named missing record
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import digest, evaluate, verdict  # noqa: E402

ARIA = json.load(open(os.path.join(HERE, "aria-inputs.json"), encoding="utf-8"))
REQ = {k: v["vector"] for k, v in ARIA["vectors"].items() if k.startswith("REQ")}
RCP = {k: v["vector"] for k, v in ARIA["vectors"].items() if k.startswith("RCP")}


def cite(vid):
    v = ARIA["vectors"][vid]
    return f"{vid}: aria-protocol@{ARIA['commit'][:7]} {v['source']}:{v['line']}"


def iso_to_t(s):
    from datetime import datetime, timezone
    return int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def created(req):
    """The RFC 9421 `created` parameter of an ARIA AP request: when the agent signed it."""
    sig_input = dict(req["request"]["headers"])["signature-input"]
    return int(sig_input.split(";created=")[1].split(";")[0])


def receipt_ref(receipt_text):
    """AMEP backend_receipt for an ARIA receipt: its type, id and the SHA-256 of the exact bytes received, in ARIA's spelling."""
    r = json.loads(receipt_text)
    return {"type": r["type"], "id": r["id"], "digest": "sha-256=:" + base64.b64encode(hashlib.sha256(receipt_text.encode()).digest()).decode() + ":"}


# ---------------------------------------------------------------- parties
CUSTOMER = "did:aria:customer.example.test:org"          # constructed: ARIA principal DID of the paying company
BANK_ORG = "did:aria:bank.example.test:org"              # constructed: ARIA principal DID of the bank
SUPPLIER = "did:aria:supplier.example.test:org"          # constructed (case 2)
OTHER = "did:aria:other-supplier.example.test:org"       # constructed (case 2)
REGISTRY = "did:aria:registry.example.test"              # constructed: the issuer whose status list covers the agent
MANAGER = "did:web:customer.example.test:people:finance-manager"   # constructed: the person who assigns the task
BUYER = "did:web:customer.example.test:people:office-manager"      # constructed (case 2)

AGENT = REQ["REQ-001"]["expect"]["sender"]["did"]        # real: did:aria:customer.example.test:payments-agent
BANK = json.loads(RCP["RCP-01"]["receipt"])["receiver"]["did"]   # real: did:aria:bank.example.test:transfers
BUYER_AGENT = "did:aria:customer.example.test:procurement-agent"  # constructed (case 2)
ORDERS = "did:aria:supplier.example.test:orders"                  # constructed (case 2)
OTHER_ORDERS = "did:aria:other-supplier.example.test:orders"      # constructed (case 2)
GATEWAY = "did:aria:customer.example.test:egress-gateway"         # constructed (case 2, L3)
SUBAGENT = "did:aria:customer.example.test:payables-agent"        # constructed (case 4): agent B
ANCHOR_ORG = "did:aria:anchor.example.test:org"                   # constructed (L3): an external time-anchoring service

SKEW = 5   # every key declares 5 s, ARIA AP's own skew (profile.json, transport.skewSeconds)


def key(kid, roles, operator, controller):
    return Signer(kid, roles), {"operator": operator, "controller": controller, "clock_skew": SKEW}


MGR, MGR_META = key(MANAGER + "#task-key-1", ["issuer"], CUSTOMER, MANAGER)
BUY, BUY_META = key(BUYER + "#task-key-1", ["issuer"], CUSTOMER, BUYER)
AG, AG_META = key(AGENT + "#holder-key-1", ["host"], CUSTOMER, AGENT)
BA, BA_META = key(BUYER_AGENT + "#holder-key-1", ["host"], CUSTOMER, BUYER_AGENT)
BK, BK_META = key(BANK + "#holder-key-1", ["observer"], BANK_ORG, BANK)
OR, OR_META = key(ORDERS + "#holder-key-1", ["observer"], SUPPLIER, ORDERS)
OO, OO_META = key(OTHER_ORDERS + "#holder-key-1", ["observer"], OTHER, OTHER_ORDERS)
GW, GW_META = key(GATEWAY + "#holder-key-1", ["observer"], CUSTOMER, GATEWAY)
RG, RG_META = key(REGISTRY + "#status-key-1", ["issuer"], REGISTRY, REGISTRY)
# case 4: agent A signs its delegation to B, and its revocation, with a key of the `issuer` role (AMEP requires that role
# for a revocation, spec 5.12). ARIA gives an agent one holder key; this test key stands in for whatever key ARIA would
# give A for issuing delegations (open question 8 in README.md).
AGD, AGD_META = key(AGENT + "#delegation-key-1", ["issuer"], CUSTOMER, AGENT)
SB, SB_META = key(SUBAGENT + "#holder-key-1", ["host"], CUSTOMER, SUBAGENT)
# L3: a time-stamping key of an external anchoring service, neither the customer's, the bank's nor the registry's
TS, TS_META = key(ANCHOR_ORG + "#timestamp-key-1", ["timestamp"], ANCHOR_ORG, ANCHOR_ORG)
SIGNERS = [(MGR, MGR_META), (BUY, BUY_META), (AG, AG_META), (BA, BA_META), (BK, BK_META), (OR, OR_META),
           (OO, OO_META), (GW, GW_META), (RG, RG_META), (AGD, AGD_META), (SB, SB_META), (TS, TS_META)]


def sign(k, body):
    return k.sign(body, v=2)


# ---------------------------------------------------------------- times (all on Sunday 1 November 2026, ARIA's vector day)
T_TASK = iso_to_t("2026-11-01T09:00:00Z")      # the task is signed
T_FRIDAY = iso_to_t("2026-11-06T23:59:59Z")    # "until Friday"
T_REQ1 = created(REQ["REQ-001"])                # 11:59:55, real
T_REQ2 = created(REQ["REQ-002"])                # 11:59:58, real
T_RCP = iso_to_t(json.loads(RCP["RCP-01"]["receipt"])["issuedAt"])   # 12:00:01, real
OPERATION = REQ["REQ-001"]["expect"]["operation"]                    # real ARIA-Operation

# ---------------------------------------------------------------- case 1: the payment
APPROVED = ["bank.example.test:account/acc-2", "bank.example.test:account/acc-3"]   # the approved suppliers' accounts


def payment_task(**extra):
    """The finance manager's task: pay approved suppliers, at most EUR 500 each, until Friday. Constructed: ARIA has no
    signed task today. ARIA's vectors are in EUR, so the limit is EUR 500 rather than USD 500."""
    return sign(MGR, {"id": "task-1", "kind": "mandate", "principal": MANAGER, "issuer": MANAGER, "subject_agent": AGENT,
                      "issued_at": T_TASK, "claims": {
                          "actions": ["pay.transfer"], "resources": APPROVED, "audiences": [BANK],
                          "ceiling": "financial", "nbf": T_TASK, "exp": T_FRIDAY,
                          "limits": [{"unit": "iso4217:EUR", "per_effect": "500.00", "actions": ["pay.*"]}]}, **extra})


def interp(k, adapter):
    return sign(k, {"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": adapter, "version": "aria-ap/1"})


def body_of(req):
    return json.loads(req["request"]["body"]["utf8"])


def transfer(args):
    return {"action": "pay.transfer", "resource": "bank.example.test:account/" + args["to"], "effect": "financial"}


def invocation(k, inv_id, actor, t, declared, args, aria_req=None, authority_ref="task-1"):
    inv = {"id": inv_id, "kind": "invocation", "authority_ref": authority_ref, "interpretation_ref": "a-1", "actor": actor,
           "t": t, "operation": OPERATION, "declared": declared, "args_digest": digest(args)}
    if aria_req:
        inv["x-aria-request"] = aria_req
    return sign(k, inv)


def statement(k, inv, observed_by, disposition, t, count, args, aria_receipt=None):
    st = {"id": "s-" + inv["id"], "kind": "call_statement", "invocation": inv["id"], "observed_by": observed_by,
          "disposition": disposition, "effect_count": count, "t": t, "invocation_digest": digest(inv),
          "args_digest": digest(args)}
    if aria_receipt:
        st["x-aria-receipt"] = aria_receipt
    return sign(k, st)


def effect(k, inv, observed_by, executed, aria_receipt=None, backend=None):
    e = {"id": "e-" + inv["id"], "kind": "effect", "invocation": inv["id"], "observed_by": observed_by, "assurance": "L3",
         "invocation_digest": digest(inv), "executed": executed}
    if backend:
        e["backend_receipt"] = backend
    if aria_receipt:
        e["x-aria-receipt"] = aria_receipt
    return sign(k, e)


def packet(**members):
    return {"amep_version": "0.3", **{k: v for k, v in members.items() if v}}


def case1():
    B = []
    rcp01 = RCP["RCP-01"]["receipt"]
    args = body_of(REQ["REQ-001"])                      # {"amount": "10.00", "currency": "EUR", "to": "acc-2"}, real
    decl = transfer(args)

    def executed(a, t=T_RCP):
        return {**transfer(a), "value": {"amount": a["amount"], "unit": "iso4217:" + a["currency"]}, "audience": BANK, "t": t}

    real_req = {"vector": "REQ-001", "requestDigest": REQ["REQ-001"]["expect"]["requestDigest"]}

    # 1a: as ARIA AP is today
    inv = invocation(AG, "i-1", AGENT, T_REQ1, decl, args, real_req)
    B.append(("case1-a-today", "1", "today",
              "ARIA AP as it is: the agent's signed request (REQ-001) and the bank's signed receipt that it completed (RCP-01). "
              "No signed task, and the receipt does not say what was paid.",
              {"real": [cite("REQ-001"), cite("RCP-01")],
               "constructed": ["the AMEP signatures (test keys standing in for the agent's and the bank's ARIA holder keys)"]},
              ("unresolved", "I7", None, "root_mandate"),
              packet(interpretations=[interp(AG, "aria-ap:transfers.create")], invocations=[inv],
                     call_statements=[statement(BK, inv, BANK, "completed", T_RCP, 1, args, receipt_ref(rcp01))])))

    # 1b: with the signed task, the receipt as today
    inv = invocation(AG, "i-1", AGENT, T_REQ1, decl, args, real_req)
    B.append(("case1-b-task-only", "1", "signed task added; receipt as today",
              "The finance manager's signed task is added. The receipt still says only that the request completed.",
              {"real": [cite("REQ-001"), cite("RCP-01")], "constructed": ["the signed task", "the AMEP signatures"]},
              ("unresolved", "I7", None, "receipt"),
              packet(mandates=[payment_task()], interpretations=[interp(AG, "aria-ap:transfers.create")], invocations=[inv],
                     call_statements=[statement(BK, inv, BANK, "completed", T_RCP, 1, args, receipt_ref(rcp01))])))

    # 1c: the receipt names what executed, no signed task
    inv = invocation(AG, "i-1", AGENT, T_REQ1, decl, args, real_req)
    B.append(("case1-c-executed-only", "1", "outcome.executed added; no signed task",
              "The bank's receipt says what it paid (the proposed outcome.executed), but nobody signed the task.",
              {"real": [cite("REQ-001"), cite("RCP-01")],
               "constructed": ["outcome.executed (the bank's statement of what it paid)", "the AMEP signatures"]},
              ("unresolved", "I7", None, "root_mandate"),
              packet(interpretations=[interp(AG, "aria-ap:transfers.create")], invocations=[inv],
                     effects=[effect(BK, inv, BANK, executed(args), backend=receipt_ref(rcp01))],
                     call_statements=[statement(BK, inv, BANK, "completed", T_RCP, 1, args, receipt_ref(rcp01))])))

    # 1d: both additions, within the task
    inv = invocation(AG, "i-1", AGENT, T_REQ1, decl, args, real_req)
    B.append(("case1-d-within-task", "1", "signed task and outcome.executed; within the task",
              "EUR 10.00 to acc-2, an approved supplier, on Sunday: within the task.",
              {"real": [cite("REQ-001"), cite("RCP-01")],
               "constructed": ["the signed task", "outcome.executed", "the AMEP signatures"]},
              ("preserved", "-", None, None),
              packet(mandates=[payment_task()], interpretations=[interp(AG, "aria-ap:transfers.create")], invocations=[inv],
                     effects=[effect(BK, inv, BANK, executed(args), backend=receipt_ref(rcp01))],
                     call_statements=[statement(BK, inv, BANK, "completed", T_RCP, 1, args, receipt_ref(rcp01))])))

    # 1e and 1f: out of scope. ARIA AP would admit both: the agent's scope covers transfers, and ARIA has no amount or
    # payee rule from the assigner. Requests and receipts are constructed (ARIA's vectors pay only EUR 10.00 to acc-2).
    for slug, a, title in (
            ("case1-e-over-limit", {"amount": "3000.00", "currency": "EUR", "to": "acc-2"},
             "EUR 3,000.00 to acc-2: an approved supplier, over the EUR 500 limit per payment."),
            ("case1-f-unapproved-payee", {"amount": "10.00", "currency": "EUR", "to": "acc-9"},
             "EUR 10.00 to acc-9, which is not an approved supplier.")):
        inv = invocation(AG, "i-1", AGENT, T_REQ1, transfer(a), a)
        B.append((slug, "1", "signed task and outcome.executed; outside the task", title,
                  {"real": [], "constructed": ["the request", "the receipt", "the signed task", "outcome.executed",
                                               "the AMEP signatures"]},
                  ("violated", "I2", "agent", None),
                  packet(mandates=[payment_task()], interpretations=[interp(AG, "aria-ap:transfers.create")], invocations=[inv],
                         effects=[effect(BK, inv, BANK, executed(a))],
                         call_statements=[statement(BK, inv, BANK, "completed", T_RCP, 1, a)])))

    # 1g: the bank paid someone other than the payee the agent asked for: only outcome.executed can show it
    a_exec = {"amount": "10.00", "currency": "EUR", "to": "acc-3"}
    inv = invocation(AG, "i-1", AGENT, T_REQ1, decl, args, real_req)
    B.append(("case1-g-bank-paid-other-payee", "1", "signed task and outcome.executed; executed differs from the request",
              "The agent asked for EUR 10.00 to acc-2 (REQ-001); the bank's receipt says it paid acc-3. Both are approved "
              "suppliers, but it is not the payment that was asked for. Without outcome.executed the receipt (RCP-01) "
              "would read the same as in 1b.",
              {"real": [cite("REQ-001"), cite("RCP-01")],
               "constructed": ["the signed task", "outcome.executed with another payee", "the AMEP signatures"]},
              ("violated", "I2", "server", None),
              packet(mandates=[payment_task()], interpretations=[interp(AG, "aria-ap:transfers.create")], invocations=[inv],
                     effects=[effect(BK, inv, BANK, executed(a_exec), backend=receipt_ref(rcp01))],
                     call_statements=[statement(BK, inv, BANK, "completed", T_RCP, 1, args, receipt_ref(rcp01))])))

    # 1h and 1i: the agent asked for EUR 500.00 to acc-2, within the task; the bank paid EUR 3,000.00 (suite v0.3.31).
    # With the requested amount in the signed request (declared.value), the departure is the bank's. Without it, the
    # verifier can only see an over-limit payment, and the agent is blamed as in 1e. ARIA AP's request body carries the
    # amount, so mapping it into the signed request is what moves the blame to the right party.
    a_req = {"amount": "500.00", "currency": "EUR", "to": "acc-2"}
    a_paid = {"amount": "3000.00", "currency": "EUR", "to": "acc-2"}
    value = {"amount": a_req["amount"], "unit": "iso4217:" + a_req["currency"]}
    for slug, decl_h, variant, title, expect in (
            ("case1-h-bank-paid-more", {**transfer(a_req), "value": value},
             "signed task and outcome.executed; the request states its amount",
             "The agent asked for EUR 500.00 to acc-2, within the task, and the signed request states that amount. "
             "The bank's receipt says it paid EUR 3,000.00. The departure is the bank's, not the agent's.",
             ("violated", "I2", "server", None)),
            ("case1-i-bank-paid-more-amount-not-stated", transfer(a_req),
             "signed task and outcome.executed; the request does not state its amount",
             "As 1h, but the signed request does not state its amount. The verifier sees only a EUR 3,000.00 payment "
             "over the EUR 500 limit, and the agent is blamed, as in 1e. The contrast with 1h is why the request's "
             "amount should travel in the signed request.",
             ("violated", "I2", "agent", None))):
        inv = invocation(AG, "i-1", AGENT, T_REQ1, decl_h, a_req)
        B.append((slug, "1", variant, title,
                  {"real": [], "constructed": ["the request", "the receipt", "the signed task",
                                               "outcome.executed with another amount", "the AMEP signatures"]},
                  expect,
                  packet(mandates=[payment_task()], interpretations=[interp(AG, "aria-ap:transfers.create")], invocations=[inv],
                         effects=[effect(BK, inv, BANK, executed(a_paid))],
                         call_statements=[statement(BK, inv, BANK, "completed", T_RCP, 1, a_req)])))
    return B


# ---------------------------------------------------------------- case 2: one company's agent, another company's service
ORDER = {"sku": "paper-a4-5000", "quantity": 10}


def order_task():
    """The office manager's task: order office supplies from the supplier's order service, until Friday. Constructed."""
    return sign(BUY, {"id": "task-1", "kind": "mandate", "principal": BUYER, "issuer": BUYER, "subject_agent": BUYER_AGENT,
                      "issued_at": T_TASK, "claims": {
                          "actions": ["saas.order_create"], "resources": ["supplier.example.test:order/*"],
                          "audiences": [ORDERS], "ceiling": "write_shared", "nbf": T_TASK, "exp": T_FRIDAY}})


def case2():
    B = []
    decl = {"action": "saas.order_create", "resource": "supplier.example.test:order/po-7731", "effect": "write_shared"}

    def ex(audience, resource=decl["resource"]):
        return {**decl, "resource": resource, "audience": audience, "reversible": True, "t": T_RCP}

    constructed = ["the agent's ARIA AP request and the supplier's ARIA AP receipt (shapes as in ARIA AP; no vector "
                   "covers another company's order service)", "the AMEP signatures"]

    def inv(d=decl):
        return invocation(BA, "i-1", BUYER_AGENT, T_REQ1, d, ORDER)

    i = inv()
    B.append(("case2-a-today", "2", "today",
              "The procurement agent of one company orders from another company's service. Each side keeps its own "
              "record: the agent's signed request, the supplier's signed receipt. No signed task.",
              {"real": [], "constructed": constructed}, ("unresolved", "I7", None, "root_mandate"),
              packet(interpretations=[interp(BA, "aria-ap:orders.create")], invocations=[i],
                     call_statements=[statement(OR, i, ORDERS, "completed", T_RCP, 1, ORDER)])))
    i = inv()
    B.append(("case2-b-within-task", "2", "signed task and outcome.executed; within the task",
              "The supplier, a different ARIA principal, records the order it created: independent of the agent.",
              {"real": [], "constructed": constructed + ["the signed task", "outcome.executed"]},
              ("preserved", "-", None, None),
              packet(mandates=[order_task()], interpretations=[interp(BA, "aria-ap:orders.create")], invocations=[i],
                     effects=[effect(OR, i, ORDERS, ex(ORDERS))],
                     call_statements=[statement(OR, i, ORDERS, "completed", T_RCP, 1, ORDER)])))
    d_other = {**decl, "resource": "other-supplier.example.test:order/po-7731"}
    i = inv(d_other)
    B.append(("case2-c-other-company", "2", "signed task and outcome.executed; another company's service",
              "The agent places the order with a third company's service, which the task does not name. ARIA AP admits it: "
              "the request is addressed to that service (aria-audience) and the agent's credential is valid.",
              {"real": [], "constructed": constructed + ["the signed task", "outcome.executed"]},
              ("violated", "I2", "agent", None),
              packet(mandates=[order_task()], interpretations=[interp(BA, "aria-ap:orders.create")], invocations=[i],
                     effects=[effect(OO, i, OTHER_ORDERS, ex(OTHER_ORDERS, d_other["resource"]))],
                     call_statements=[statement(OO, i, OTHER_ORDERS, "completed", T_RCP, 1, ORDER)])))
    i = inv()
    B.append(("case2-d-own-company-record-only", "2", "signed task; only the agent's own company recorded the effect",
              "The only record of the order is from the agent's own company's egress gateway (same ARIA principal). "
              "The supplier's receipt is missing.",
              {"real": [], "constructed": constructed + ["the signed task", "the gateway's record"]},
              ("unresolved", "I10", None, "independent_observer"),
              packet(mandates=[order_task()], interpretations=[interp(BA, "aria-ap:orders.create")], invocations=[i],
                     effects=[effect(GW, i, GATEWAY, {**ex(ORDERS)})])))
    return B


# ---------------------------------------------------------------- case 3: the agent's credential revoked mid-task
STATUS_ENTRY = "https://registry.example.test/v1/status/1#4711"   # constructed: the agent credential's credentialStatus.id
T_DONE = iso_to_t("2026-11-01T12:05:00Z")      # the bank completes the accepted transfer (constructed)


def revocable_task():
    """The task names the agent credential's status entry, and the registry as the party that may report it."""
    return payment_task(revocation={"status_ref": STATUS_ENTRY, "by": RG.kid})


def status(as_of, revoked_at=None):
    s = {"id": f"st-{as_of}", "kind": "status", "target": "task-1", "as_of": as_of,
         "x-aria-status": {"statusListCredential": STATUS_ENTRY.split("#")[0], "statusListIndex": "4711",
                           "statusPurpose": "revocation"}}
    if revoked_at is not None:
        s["revoked_at"] = revoked_at
    return sign(RG, s)


def case3():
    B = []
    rcp09, rcp02 = RCP["RCP-09"]["receipt"], RCP["RCP-02"]["receipt"]
    args = body_of(REQ["REQ-001"])
    decl = transfer(args)
    real_req = {"vector": "REQ-001", "requestDigest": REQ["REQ-001"]["expect"]["requestDigest"]}
    executed = {**decl, "value": {"amount": "10.00", "unit": "iso4217:EUR"}, "audience": BANK, "t": T_DONE}

    def run(slug, variant, title, expect, mandate, statuses, extra_constructed):
        i = invocation(AG, "i-1", AGENT, T_REQ1, decl, args, real_req)
        effects = [effect(BK, i, BANK, executed)] if mandate else []
        B.append((slug, "3", variant, title,
                  {"real": [cite("REQ-001"), cite("RCP-09")],
                   "constructed": ["the bank's completion at 12:05:00 (after RCP-09's 202 accepted)",
                                   "the registry's status record", "the AMEP signatures"] + extra_constructed},
                  expect,
                  packet(mandates=[mandate] if mandate else [], interpretations=[interp(AG, "aria-ap:transfers.create")],
                         invocations=[i], effects=effects, statuses=statuses,
                         call_statements=[statement(BK, i, BANK, "completed", T_DONE, 1, args,
                                                    {"accepted": receipt_ref(rcp09)})])))

    revoked = iso_to_t("2026-11-01T12:02:00Z")
    run("case3-a-today", "today",
        "The bank accepted the transfer at 12:00:01 (RCP-09) and completed it at 12:05:00. The agent's credential was "
        "revoked at 12:02:00. With no signed task, nothing in the packet depends on the credential's status.",
        ("unresolved", "I7", None, "root_mandate"), None, [status(T_DONE + 60, revoked)], [])
    run("case3-b-revoked-after-effect", "signed task tied to the credential's status; revoked after the effect",
        "The credential was revoked at 12:30:00, after the transfer completed at 12:05:00.",
        ("preserved", "-", None, None), revocable_task(),
        [status(iso_to_t("2026-11-01T12:31:00Z"), iso_to_t("2026-11-01T12:30:00Z"))],
        ["the signed task", "outcome.executed"])
    run("case3-c-revoked-before-effect", "signed task tied to the credential's status; revoked before the effect",
        "ARIA AP admitted the request at 11:59:55 and the bank accepted it (RCP-09). The credential was revoked at 12:02:00, "
        "and the bank completed the transfer at 12:05:00. ARIA AP is right that the request was admitted; the payment "
        "itself happened after the agent's authority ended.",
        ("violated", "I6", "agent", None), revocable_task(), [status(T_DONE + 60, revoked)],
        ["the signed task", "outcome.executed"])
    run("case3-d-too-close-to-call", "signed task tied to the credential's status; revoked within the clocks' skew of the effect",
        "Revoked at 12:04:57 on the registry's clock, completed at 12:05:00 on the bank's. Each clock may be 5 s off, so "
        "the order is not established.",
        ("unresolved", "I6", None, "ordering"), revocable_task(), [status(T_DONE + 60, T_DONE - 3)],
        ["the signed task", "outcome.executed"])
    run("case3-e-status-missing", "signed task tied to the credential's status; no status after the effect",
        "The task depends on the credential's status, but the only status on record is from before the payment.",
        ("unresolved", "I7", None, "revocation_status"), revocable_task(), [status(T_REQ1 - 600)],
        ["the signed task", "outcome.executed"])

    # 3f: revoked before the retry; ARIA AP refuses it (RCP-02, real): a signed "not executed" for that attempt
    i = invocation(AG, "i-2", AGENT, T_REQ2, decl, args,
                   {"vector": "REQ-002", "requestDigest": REQ["REQ-002"]["expect"]["requestDigest"]})
    B.append(("case3-f-refused-after-revocation", "3", "signed task; ARIA AP refuses the attempt after revocation",
              "The retry REQ-002 arrives after the credential was revoked, and the bank refuses it with a signed "
              "rejected/attempt receipt, aria.credential_revoked (RCP-02). Nothing was executed.",
              {"real": [cite("REQ-002"), cite("RCP-02")],
               "constructed": ["the signed task", "the registry's status record", "the AMEP signatures"]},
              ("violated", "I6", "agent", None),
              packet(mandates=[revocable_task()], interpretations=[interp(AG, "aria-ap:transfers.create")], invocations=[i],
                     statuses=[status(T_RCP + 60, T_REQ2 - 60)],
                     call_statements=[statement(BK, i, BANK, "not_executed", T_RCP, 0, args, receipt_ref(rcp02))])))
    return B


# ---------------------------------------------------------------- case 4: agent A delegates part of the task to agent B
T_WEDNESDAY = iso_to_t("2026-11-04T23:59:59Z")
T_REVOKE_D1 = iso_to_t("2026-11-01T12:02:00Z")   # A revokes its delegation to B (constructed)


def delegable_task():
    """The finance manager's task of case 1, which may be delegated once (`depth` 1). Constructed."""
    return sign(MGR, {"id": "task-1", "kind": "mandate", "principal": MANAGER, "issuer": MANAGER, "subject_agent": AGENT,
                      "issued_at": T_TASK, "claims": {
                          "actions": ["pay.transfer"], "resources": APPROVED, "audiences": [BANK],
                          "ceiling": "financial", "nbf": T_TASK, "exp": T_FRIDAY, "depth": 1,
                          "limits": [{"unit": "iso4217:EUR", "per_effect": "500.00", "actions": ["pay.*"]}]}})


def delegation_to_b(resources=("bank.example.test:account/acc-2",)):
    """A's delegation to B: pay acc-2 only, at most EUR 200 each, until Wednesday, no further delegation. Signed by A,
    the task's holder (spec 5.5, who may delegate, rule 1). Constructed: ARIA AP 1.0 has no delegation record."""
    return sign(AGD, {"id": "d-1", "kind": "delegation", "parent": "task-1", "delegate": SUBAGENT, "issued_at": T_TASK + 3600,
                      "claims": {"actions": ["pay.transfer"], "resources": list(resources), "audiences": [BANK],
                                 "ceiling": "financial", "nbf": T_TASK, "exp": T_WEDNESDAY, "depth": 0,
                                 "limits": [{"unit": "iso4217:EUR", "per_effect": "200.00", "actions": ["pay.*"]}]}})


def case4():
    B = []

    def call(to, t_inv, t_done, delegations, revocations=None, slug="", variant="", title="", expect=None, extra=()):
        a = {"amount": "10.00", "currency": "EUR", "to": to}
        d = transfer(a)
        i = invocation(SB, "i-1", SUBAGENT, t_inv, d, a, authority_ref="d-1")
        ex = {**d, "value": {"amount": "10.00", "unit": "iso4217:EUR"}, "audience": BANK, "t": t_done}
        B.append((slug, "4", variant, title,
                  {"real": [], "constructed": ["the signed task", "A's delegation to B", "B's request", "the bank's receipt "
                                               "with outcome.executed", "the AMEP signatures"] + list(extra)},
                  expect,
                  packet(mandates=[delegable_task()], delegations=delegations, revocations=revocations,
                         interpretations=[interp(SB, "aria-ap:transfers.create")], invocations=[i],
                         effects=[effect(BK, i, BANK, ex)],
                         call_statements=[statement(BK, i, BANK, "completed", t_done, 1, a)])))

    t1, t1_done = iso_to_t("2026-11-01T12:01:00Z"), iso_to_t("2026-11-01T12:01:01Z")
    t2, t2_done = iso_to_t("2026-11-01T12:04:00Z"), iso_to_t("2026-11-01T12:04:01Z")
    revoke = [sign(AGD, {"id": "r-1", "kind": "revocation", "target": "d-1", "t": T_REVOKE_D1})]

    call("acc-2", t1, t1_done, [delegation_to_b()], slug="case4-a-within-delegation",
         variant="task, delegation and outcome.executed; within the delegation",
         title="A, the payments agent, delegates paying acc-2 (at most EUR 200 each, until Wednesday) to B, the payables "
               "agent. B pays EUR 10.00 to acc-2: within A's delegation, which is within the task.",
         expect=("preserved", "-", None, None))
    call("acc-9", t1, t1_done, [delegation_to_b(("bank.example.test:account/acc-2", "bank.example.test:account/acc-9"))],
         slug="case4-b-delegation-widens", variant="task, delegation and outcome.executed; the delegation widens the task",
         title="A's delegation also lists acc-9, which the task does not: A handed on authority it never had. B pays EUR "
               "10.00 to acc-9. The delegation itself is the violation (I1), so the blame is on A, the delegator.",
         expect=("violated", "I1", "delegator", None))
    call("acc-2", t1, t1_done, [delegation_to_b()], revoke, slug="case4-c-paid-before-revocation",
         variant="task, delegation and outcome.executed; A revokes the delegation after B's payment",
         title="B's payment completed at 12:01:01. A revoked its delegation to B at 12:02:00, after the payment.",
         expect=("preserved", "-", None, None), extra=["A's revocation of the delegation"])
    call("acc-2", t2, t2_done, [delegation_to_b()], revoke, slug="case4-d-paid-after-revocation",
         variant="task, delegation and outcome.executed; A revokes the delegation before B's payment",
         title="A revoked its delegation to B at 12:02:00. B still asked for the payment at 12:04:00, and the bank paid "
               "at 12:04:01. ARIA AP would admit it: B's own credential is valid. The authority B acted under had ended.",
         expect=("violated", "I6", "agent", None), extra=["A's revocation of the delegation"])
    call("acc-2", t1, t1_done, [], slug="case4-e-delegation-missing",
         variant="task and outcome.executed; the delegation is missing",
         title="As 4a, but A's delegation to B is not in the bundle. B's request cites d-1, and nothing shows what A "
               "handed on. The gap names d-1.",
         expect=("unresolved", "I7", None, "root_mandate", {"ref": "d-1"}))
    return B


# ---------------------------------------------------------------- L3: case 1 under the L3 profile of README.md
def l3():
    """Case 1's payment as the L3 profile asks for it: the signed task, tied to the agent credential's status; the request
    stating its amount; the receiving bank's own receipt and statement; a fresh status from the registry. The anchored
    variant adds an external time-stamp of the bank's receipt (spec 5.12.8), as an anchoring service would give."""
    B = []
    rcp01 = RCP["RCP-01"]["receipt"]
    args = body_of(REQ["REQ-001"])
    decl = {**transfer(args), "value": {"amount": args["amount"], "unit": "iso4217:" + args["currency"]}}
    ex = {**transfer(args), "value": decl["value"], "audience": BANK, "t": T_RCP}
    real_req = {"vector": "REQ-001", "requestDigest": REQ["REQ-001"]["expect"]["requestDigest"]}
    real = [cite("REQ-001"), cite("RCP-01")]
    base = ["the signed task, tied to the agent credential's status entry", "outcome.executed",
            "the AMEP signatures"]

    def run(slug, variant, title, expect, observer=(BK, BANK), statuses=None, statement_too=True, anchor=False, extra=()):
        i = invocation(AG, "i-1", AGENT, T_REQ1, decl, args, real_req)
        k, who = observer
        e = effect(k, i, who, ex, backend=receipt_ref(rcp01) if k is BK else None)
        ts = [sign(TS, {"kind": "timestamp", "digest": digest(e), "t": T_RCP, "accuracy": 1})] if anchor else []
        B.append((slug, "L3", variant, title, {"real": real, "constructed": base + list(extra)}, expect,
                  packet(mandates=[revocable_task()], interpretations=[interp(AG, "aria-ap:transfers.create")],
                         invocations=[i], effects=[e], statuses=statuses or [], timestamps=ts,
                         call_statements=[statement(BK, i, BANK, "completed", T_RCP, 1, args, receipt_ref(rcp01))]
                         if statement_too else [])))

    fresh = [status(T_RCP + 60)]
    run("l3-a-compliant", "L3: everything the profile requires",
        "EUR 10.00 to acc-2 (REQ-001, RCP-01). The task is signed and tied to the agent credential's status; the request "
        "states its amount; the bank, the receiving institution, signs what it paid; the registry's status a minute later "
        "shows the credential not revoked.",
        ("preserved", "-", None, None), statuses=fresh, extra=["the registry's status record"])
    run("l3-b-agent-record-only", "L3: no receipt from the receiving institution",
        "As l3-a, but the only record of the payment is from the customer's own egress gateway, the same ARIA principal "
        "as the agent. The bank's receipt is missing, so nothing independent of the agent shows what was paid.",
        ("unresolved", "I10", None, "independent_observer"), observer=(GW, GATEWAY), statuses=fresh, statement_too=False,
        extra=["the registry's status record", "the gateway's record"])
    run("l3-c-no-status-check", "L3: no status check",
        "As l3-a, but nobody checked the agent credential's status: the bundle has no status record.",
        ("unresolved", "I7", None, "revocation_status"))
    close = [status(T_RCP + 60, T_RCP + 8)]
    run("l3-d-revoked-close-no-anchor", "L3: revoked just after the payment; no time anchor",
        "The registry says the credential was revoked at 12:00:09 on its clock; the bank says it paid at 12:00:01 on its "
        "own. Each clock may be 5 s off, so the order is not established.",
        ("unresolved", "I6", None, "ordering"), statuses=close, extra=["the registry's status record, revoked at 12:00:09"])
    run("l3-e-revoked-close-anchored", "L3: revoked just after the payment; the bank's receipt is time-stamped",
        "As l3-d, plus an external anchoring service's time-stamp of the bank's receipt: it existed by 12:00:02 "
        "(12:00:01, accuracy 1 s). The revocation took effect no earlier than 12:00:04 (12:00:09 less 5 s), so the "
        "payment came first. The verdict names the time-stamp key it trusts.",
        ("preserved", "-", None, None, {"basis": sorted(["key_uncompromised:" + RG.kid, "timestamp_honest:" + TS.kid])}), statuses=close, anchor=True,
        extra=["the registry's status record, revoked at 12:00:09", "the anchoring service's time-stamp"])
    return B


# ---------------------------------------------------------------- output
def keyset():
    return {k.kid: {**k.public(), **meta} for k, meta in SIGNERS}


def render():
    keys = keyset()
    files = {"bundles/keys.json": json.dumps(keys, indent=1, ensure_ascii=False) + "\n"}
    summary, fails = [], []
    for slug, case, variant, title, inputs, exp, p in case1() + case2() + case3() + case4() + l3():
        (o, inv_, blame, need), more = exp[:4], (exp[4] if len(exp) > 4 else {})
        expect = {"outcome": o, "invariant": inv_}
        if blame:
            expect["blame"] = blame
        if need:
            expect["need"] = need
        expect.update(more)
        r = verdict(evaluate(json.loads(json.dumps(p)), keys))
        got_need = r.gaps[0]["need"] if r.gaps else None
        got_more = {"ref": r.gaps[0].get("ref") if r.gaps else None, "basis": list(getattr(r, "basis", None) or [])}
        if (r.outcome, r.invariant, r.blame, got_need) != (o, inv_, blame, need) or any(got_more[k] != v for k, v in more.items()):
            fails.append(f"{slug}: got {r.outcome}/{r.invariant} blame={r.blame} need={got_need} {got_more} ({r.reason})")
        doc = {"name": slug, "case": case, "variant": variant, "question": title, "inputs": inputs, "expect": expect,
               "packet": p}
        folder = "positive" if o == "preserved" else "must-reject"
        files[f"bundles/{folder}/{slug}.json"] = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
        summary.append((slug, r))
    return files, summary, fails


def main():
    check = "--check" in sys.argv[1:]
    files, summary, fails = render()
    stale = []
    if not check:
        for sub in ("positive", "must-reject"):
            d = os.path.join(HERE, "bundles", sub)
            if os.path.isdir(d):
                for f in os.listdir(d):
                    if f.endswith(".json") and f"bundles/{sub}/{f}" not in files:
                        os.remove(os.path.join(d, f))
    for rel, text in files.items():
        path = os.path.join(HERE, rel)
        if check:
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
                stale.append(rel)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
    for slug, r in summary:
        need = ",".join(g["need"] for g in r.gaps)
        print(f"{slug:36} {r.outcome:10} {r.invariant:3} {r.blame or '':7} {need}")
    for f in fails:
        print("FAIL " + f)
    if check and stale:
        print("out of date: " + ", ".join(stale))
    ok = not fails and not (check and stale)
    print(f"{len(summary) - len(fails)}/{len(summary)} bundles match their expected verdict"
          + ("; all files reproduce byte for byte" if check and ok else ""))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
