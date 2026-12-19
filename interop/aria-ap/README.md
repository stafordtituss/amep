# ARIA AP and AMEP: mapping and first test bundles

| | |
|---|---|
| **Author** | Staford Titus Selvaraj |
| **Date / version** | 2026-12-10 / 0.1 |
| **Status** | Draft for review by Iván Moreno and Adolfo Grego (TrustLayer Foundation, ARIA). Nothing further is built until they have reviewed it. |
| **Home** | This folder, until ARIA's committee picks a joint repository. |
| **Licence** | Apache 2.0. The ARIA vectors in `aria-inputs.json` are from `Trustlayer-Foundation/aria-protocol` (Apache 2.0), unmodified. |

## What it is

- **[MAPPING.md](MAPPING.md):** which ARIA AP fields correspond to which AMEP records, with file and line in ARIA's repository. It marks what ARIA has no record for: the assigner's signed task (G1), and what the receiver executed (G2). It proposes each as an optional addition, for higher trust levels.
- **`bundles/`:** 29 AMEP packets for four cases and the L3 profile, each with its expected verdict.
- **`import_aria.py`:** reads ARIA AP receipts, checks them as ARIA AP's profile says, and maps the valid ones to AMEP records. No network.

## The cases

| Bundle | ARIA records | Expected verdict |
|---|---|---|
| **1. Invoice payment with a limit** (pay approved suppliers, at most EUR 500 each, until Friday) | | |
| `case1-a-today` | request REQ-001, receipt RCP-01 | `unresolved` (I7), need `root_mandate` |
| `case1-b-task-only` | + signed task | `unresolved` (I7), need `receipt`: what was paid is not recorded |
| `case1-c-executed-only` | + `outcome.executed`, no task | `unresolved` (I7), need `root_mandate` |
| `case1-d-within-task` | + both: EUR 10.00 to acc-2 | `preserved` |
| `case1-e-over-limit` | + both: EUR 3,000.00 to acc-2 | `violated` (I2), per-payment limit, blamed on the agent |
| `case1-f-unapproved-payee` | + both: EUR 10.00 to acc-9 | `violated` (I2), payee outside the task, blamed on the agent |
| `case1-g-bank-paid-other-payee` | + both: asked acc-2, the bank paid acc-3 | `violated` (I2), executed differs from the request, blamed on the bank (`server`) |
| `case1-h-bank-paid-more` | + both: asked EUR 500.00 to acc-2, the request states that amount; the bank paid EUR 3,000.00 | `violated` (I2), executed differs from the request, blamed on the bank (`server`) |
| `case1-i-bank-paid-more-amount-not-stated` | as 1h, but the request does not state its amount | `violated` (I2), over the limit, blamed on the agent: without the stated amount the bank's departure looks like the agent's |
| **2. One company's agent calling another company's service** | | |
| `case2-a-today` | request and receipt | `unresolved` (I7), need `root_mandate` |
| `case2-b-within-task` | + both; the supplier signs the receipt | `preserved` |
| `case2-c-other-company` | + both; the order went to a company the task doesn't name | `violated` (I2), blamed on the agent |
| `case2-d-own-company-record-only` | + task; the only record is the agent's own company's gateway | `unresolved` (I10), need `independent_observer` |
| **3. The agent's credential revoked mid-task** (the task names the credential's status entry) | | |
| `case3-a-today` | request REQ-001, accepted RCP-09, completion, status list | `unresolved` (I7), need `root_mandate` |
| `case3-b-revoked-after-effect` | revoked 12:30, paid 12:05 | `preserved` |
| `case3-c-revoked-before-effect` | admitted 11:59:55, revoked 12:02, paid 12:05 | `violated` (I6), blamed on the agent |
| `case3-d-too-close-to-call` | revoked 12:04:57, paid 12:05:00, clocks ±5 s each | `unresolved` (I6), need `ordering` |
| `case3-e-status-missing` | only a status from before the payment | `unresolved` (I7), need `revocation_status` |
| `case3-f-refused-after-revocation` | retry REQ-002 refused by RCP-02 (`aria.credential_revoked`) | `violated` (I6), blamed on the agent: the attempt came after revocation; nothing executed |

| **4. The agent hands part of the task to another agent** (the payments agent A delegates paying acc-2, at most EUR 200 each, until Wednesday, to the payables agent B) | | |
| `case4-a-within-delegation` | task (may be delegated once), A's delegation to B, B's request, the bank's receipt: EUR 10.00 to acc-2 | `preserved` |
| `case4-b-delegation-widens` | as 4a, but A's delegation also lists acc-9, which the task doesn't; B pays acc-9 | `violated` (I1), blamed on the delegator (A) |
| `case4-c-paid-before-revocation` | A revokes the delegation at 12:02:00; B's payment completed at 12:01:01 | `preserved` |
| `case4-d-paid-after-revocation` | A revokes the delegation at 12:02:00; B asks at 12:04:00, the bank pays at 12:04:01 | `violated` (I6), blamed on the agent |
| `case4-e-delegation-missing` | as 4a, but A's delegation is not in the bundle | `unresolved` (I7), need `root_mandate`, naming `d-1` |
| **L3. Case 1 under the L3 profile** (below: signed task, the bank's own receipt, a status check; anchoring optional) | | |
| `l3-a-compliant` | task tied to the credential's status, the request states its amount, the bank's receipt and statement, a fresh status | `preserved` |
| `l3-b-agent-record-only` | as l3-a, but the only record of the payment is the customer's own egress gateway | `unresolved` (I10), need `independent_observer` |
| `l3-c-no-status-check` | as l3-a, with no status | `unresolved` (I7), need `revocation_status` |
| `l3-d-revoked-close-no-anchor` | as l3-a, but revoked 8 s after the payment on the registry's clock, clocks ±5 s each | `unresolved` (I6), need `ordering` |
| `l3-e-revoked-close-anchored` | as l3-d, plus an independent time-stamp of the bank's receipt (accuracy 1 s) | `preserved`; its basis names the anchor's time-stamp key (`timestamp_honest`) and the registry's key (`key_uncompromised`, spec 5.12.8) |

Case 4 uses AMEP's delegation rules (spec 5.5, I1, and 5.12.9 for revoking a hop). ARIA AP 1.0 refuses delegated credentials (`aria.delegation_unsupported`), so in these bundles B sends its request under its own, undelegated ARIA credential, and the authority it acts under travels as an AMEP delegation record signed by A. [`../w3c-agent-identity/delegation-continuity/`](../w3c-agent-identity/delegation-continuity/) has longer chains with ARIA identities.

Both AMEP reference verifiers agree with every expected verdict on all 29 bundles, including blame and the missing record named, and, where a bundle states them, the gap's `ref` (case 4e) and the trust basis (l3-e). The 19 bundles of cases 1 to 3 are unchanged byte for byte; `keys.json` gains three keys (A's delegation key, B's holder key, the anchoring service's time-stamp key).

## An L3 profile for regulated use

Adolfo suggested on 15 December that AMEP evidence could back ARIA's L3 in regulated industries, with external anchoring (such as DEUSPROOF) as an optional extra layer. This is a proposal for that profile, for ARIA to accept, change or drop. It adds nothing to ARIA AP's admission: a relying party at L3 asks for these records beside ARIA AP's, and judges them with AMEP.

At L3, for high-impact scopes (for example `financial`):
1. **The signed task is required** (G1): an AMEP mandate, or an ARIA object that maps onto one, signed by the assigner. Without it every verdict stops at `unresolved` (I7), need `root_mandate` (`case1-a`).
2. **The receipt must come from the receiving institution**, a party independent of the agent's organisation (AMEP I10), and it must say what executed (G2). The agent's own records, or its organisation's gateway, don't count (`l3-b`).
3. **The request states its amount** in the signed request (`declared.value`), so a departure by the receiver is blamed on the receiver (`case1-h` against `case1-i`).
4. **Revocation status must be checked.** The task names the agent credential's status entry (`revocation.status_ref`), and the bundle carries a signed status from after the payment (spec 5.12, rule 3). Without it the result is `unresolved` (I7), need `revocation_status` (`l3-c`).
5. **Anchoring is optional.** Where a revocation and a payment fall within the clocks' skew of each other, the order is not established (`l3-d`). An independent time-stamp of the receiving institution's receipt, from a party that is neither the agent's, the bank's nor the registry's organisation, settles it (spec 5.12.8; `l3-e`). The verdict then names the key it trusts (`timestamp_honest:<kid>`). An anchoring service such as DEUSPROOF would fit here, mapped onto AMEP's abstract `timestamp` record, or onto a log checkpoint with registered or witnessed time (spec 5.12.7, 5.12.11). Without an anchor, L3 still decides every case where the clocks are far enough apart.

**What ARIA would need to decide for L3:**
- whether L3 requires the signed task, and who signs it (the person, or their organisation's identity provider);
- whether L3 requires the receiver's receipt to state what executed (`outcome.executed`, a new receipt type or an extension), and the requested amount to travel in the signed request;
- which scopes count as high-impact, so these records are asked for only there;
- whether the receiver must be a different verified principal from the agent's (an L3 organisation check, which AMEP's I10 relies on);
- how fresh a status must be, and whether the Trust Ledger gives a signed revocation instant (open question 3);
- whether anchoring is named at all, and if so which instruments count (RFC 3161, a transparency log, a service such as DEUSPROOF) and who may run them.

## What is real and what is constructed

- **Real:** ARIA AP's own vectors REQ-001, REQ-002 (`requests.json`), RCP-01, RCP-02 and RCP-09 (`receipts.json`), copied verbatim into `aria-inputs.json` with file, line and commit. Their DIDs, operation id, request bodies, times and receipts are used as they are. Each bundle's `inputs` lists what is real and what is constructed.
- **Constructed:**
  - the signed tasks and every `outcome.executed`;
  - all of case 2 and all of case 4 (agent B, A's delegation and revocation, B's requests and the bank's receipts);
  - in L3, the registry's statuses and the anchoring service's time-stamp;
  - the out-of-scope requests of case 1;
  - the completion and status records of case 3;
  - the principal DIDs used as operators;
  - all AMEP signatures.

  ARIA's vectors pay EUR, so the limit is EUR 500, not USD 500.
- **Keys:** AMEP's deterministic test keys, named after the ARIA holder keys they stand in for. They are not ARIA's keys. Each declares a clock skew of 5 s, ARIA AP's own skew.
- **The importer** checked all 30 receipts of `receipts.json`, and agrees with each vector's own expected result on 30 of 30 (`import-results.json`). Its AMEP records are unsigned: the receiver signed in ARIA's format, and the importer can't sign for it. A packet built only from them is `unresolved` in AMEP. It does not verify the receiver's credential document (composite ML-DSA-65 + Ed25519) or its status, and it checks Ed25519 with AMEP's encoding rules rather than ARIA's torsion-free test. The 23 sequences are mapped in prose only (MAPPING.md), not imported.
- **Not read:** the normative text at aria.bar/spec. The download was quarantined by this machine's safety hook because the page contains a script. Section numbers are quoted from ARIA's repository files that cite them.

## Run it

From the repository root (Python 3.10+ with `cryptography`, Node.js 20+):

```
python3 -I interop/aria-ap/generate.py --check                     # bundles reproduce byte for byte
python3 -I verifier/python/amep_verifier.py --check interop/aria-ap/bundles
node verifier/typescript/amep_verifier.mjs interop/aria-ap/bundles
node interop/aria-ap/run.mjs                                        # also compares blame, need, and ref and basis where stated
python3 -I interop/aria-ap/import_aria.py interop/aria-ap/aria-inputs.json
python3 -I interop/aria-ap/import_aria.py <aria-protocol>/conformance/ap/vectors/receipts.json
```

## Open questions for Iván and Adolfo

1. **The signed task (G1).** Should ARIA carry an assigner's signed task at L2/L3, or leave it to AMEP records travelling beside ARIA AP? Who signs it: the person, or their organisation's identity provider?
2. **What executed (G2).** Would ARIA consider `outcome.executed`, or a digest of it, in a later receipt type? `outcome` allows no extra members today, and receipts are capped at 4096 bytes.
3. **Revocation time.** A status list says a credential is revoked as of the list, not when. AMEP needs an instant to order a revocation against a payment. Could the Trust Ledger record it, signed?
4. **Revoked or superseded.** Revoked and superseded share one status bit. If a task is tied to the agent's credential, a routine reissue would end it. Should a task name the DID rather than the credential instance, or should the two states be told apart?
5. **Accepted, then completed.** In case 3 ARIA AP admits a request and the bank completes it later. ARIA judges the admission when it is made and when it is used (`conformance/ap/profile.json`:150). Is a completion after the agent's revocation something ARIA wants to prevent at the receiver, or only to record?
6. **Which cases next.** Are cases 1 to 4 the right ones, and in this form?
7. **Delegation records (case 4).** ARIA AP 1.0 refuses delegated credentials. When ARIA adds delegation, would a delegated credential (`delegationDepth`, `maxDelegationDepth`) carry the narrowed authority itself (payees, limits, until when), or only the identity, with the narrowed authority in a separate signed record like AMEP's delegation? Today ARIA's `scope` is what the agent declared, not a grant, so it can't show that A narrowed what it handed on.
8. **A's signing key (case 4).** AMEP needs A's delegation and its revocation signed by a key with the `issuer` role. ARIA gives an agent one holder key. Would ARIA let the holder key sign delegations and revocations, or issue a separate key for that? The bundles use a separate test key.
9. **Revoking a delegation (case 4).** Who may revoke A's delegation to B in ARIA: A, the finance manager, the organisation? AMEP's answer (spec 5.12.5, 5.12.9) is A, the task's principal and issuer, and anyone above it, not B. Would that revocation go through the Trust Ledger, with an instant (as in question 3)?
10. **A missing delegation (case 4e).** AMEP names a missing middle hop with the need `root_mandate` and the hop's id as `ref`, the same need as a missing task. AMEP has no separate `delegation` need. That is enough to say what is missing, but if ARIA's reports want to tell the two apart, AMEP would need a new need value. That is an AMEP question, not settled here.
