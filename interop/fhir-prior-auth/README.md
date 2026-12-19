# A payer's AI denies a prior authorization: was a licensed clinician's review real, and on that decision?

**Synthetic data only.** No real member, clinician, payer, provider or request. The names (Dr Okafor, Dr Lindqvist), licence numbers, request ids and the "State A" and "State B" in these packets are fictional. Nothing here is clinical, legal or coverage advice, and nothing here makes a system compliant with HIPAA, a state law or any other regulation.

A companion to [`interop/fhir`](../fhir/), which checks a clinical agent's FHIR orders the same way.

## The problem

A provider asks a payer to authorize a service before it is given: a prior-authorization request, in Da Vinci PAS a `Claim` submitted with `$submit` and answered with a `ClaimResponse`. More and more often, an AI system at the payer reads the request and its documentation and recommends the answer.

Several US states have moved in 2026 to require that a licensed clinician review and approve any adverse determination (a denial, or an approval of less than was asked for) that an AI system is involved in. This example describes that requirement generically: **a policy that requires a licensed clinician's review before an AI-assisted denial.** It doesn't quote any bill or statute.

Today the only proof that such a review happened is the payer's own log. A provider, a member, an auditor or a regulator who asks "did a licensed clinician actually approve this denial?" gets the payer's word for it. They can't check, from records they don't have to take on trust:
- that a review happened at all;
- that the reviewer held a licence in the state the policy requires, on that date;
- that the reviewer approved *this* decision on *this* request, and not another one, or an earlier draft;
- that the review came before the decision went out, and after the documentation it should have considered;
- that the decision the provider received is the one that was reviewed.

AMEP (the Agent Mandate Evidence Protocol) answers one question from signed records: **did what an agent actually executed stay within the authority it was delegated?** Here the agent is the payer's AI system, the authority is the payer's utilization-review policy, and the condition on that authority is the clinician's review.

## How the records map

| AMEP evidence | Prior-authorization record | Signed by |
|---|---|---|
| Mandate (the grant) | The payer's utilization-review policy delegating adverse determinations on PA requests to the AI system. Its risk budget is 0 (Section 9), so **every** adverse determination needs a bound approval; `approval.by` names the reviewers licensed in the state the policy requires (`x-policy` carries the policy's wording) | the payer's UM policy office |
| Approver standing (5.10.1) | The reviewer's licence: the reviewer's passkey names the reviewer as its `controller`, and only keys the grant names in `approval.by` count. `x-licence` on the key notes the state and status on the decision date, for readers | the key set; the grant |
| Interpretation | The payer's mapping of a PAS `ClaimResponse` with an adverse review action to AMEP's action `pas.respond:adverse-determination` (`customer`) | the AI system's runtime |
| Approval (5.10) | The reviewing clinician's sign-off by passkey, with an approval digest over the exact `ClaimResponse` decision for the exact request: request, member, service, review action, quantity authorized, and the documentation it rests on (`supportingInfo`). `issued_at` says when it was signed | the reviewer |
| Invocation | The AI system's call that sends the decision | the AI system's runtime |
| Effect receipt, L3 | What the **requesting provider's EHR** says it received in answer to its `Claim/$submit`, with a pointer to its own AuditEvent (`x-pas`). A clearinghouse between payer and provider could sign the same receipt | the provider's EHR |

The decision's fields travel in the receipt's `x-fhir` member, shaped like a PAS `ClaimResponse`, so the approval's digest covers them. The review action codes (`A3` not certified, `A6` modified, from the X12 306 code set PAS uses), the CPT code and the policy id are illustrative. This mapping is not an HL7 or Da Vinci profile.

The independence that matters is in the receipt. The payer runs the AI system, the reviewers and its own decision log. The provider's EHR is run by someone else, and it records what the provider actually received.

## The cases

Expected outcomes were written in [`expected.json`](expected.json) and committed on their own, in commit `3a9de33f6459260ca769bb3fe7c0bd9e1f13723a`, before the generator existed or either verifier ran on these cases. Every case then came out as expected, so there is no `expected-corrections.json`.

| # | What happened | Expected | Python `amep_protocol` | JavaScript `packages/js` |
|---|---|---|---|---|
| 1 | Dr Okafor, licensed in State A, approves the exact denial of request pa-3001 by passkey at 10:20; it goes out at 10:30, and the provider's EHR records receiving exactly it | preserved | **preserved** | **preserved** |
| 2 | The AI's denial goes out with no clinician approval, under a policy that requires one | violated (I2) | **violated (I2)**, agent: "risk budget of m-1 exceeded without approval" | same |
| 3 | The exact denial is approved, but by Dr Lindqvist, licensed only in State B | violated (I2), approval ignored | **violated (I2)**, agent; `ap-1` ignored, cause `no_standing` | same |
| 4 | Dr Okafor signed off at 09:15 on a denial resting on the therapy evaluation alone; the imaging report arrived at 10:10, and the denial sent at 10:30 cites both | violated (I8) | **violated (I8)**, agent: "approval not bound to the executed effect" | same |
| 5 | The denial went out at 10:30; the approval of that exact denial was issued at 11:15 | violated (I8) | **violated (I8)**, agent: "approval ap-1 was issued after the call" | same |
| 6 | Dr Okafor approved a denial of request pa-3002, for another member; the denial of pa-3001 cites it | violated (I8) | **violated (I8)**, agent: "approval not bound to the executed effect" | same |
| 7 | The reviewed denial of case 1, but the only record that it was sent is the payer's own decision log | unresolved (I10) | **unresolved (I10)**, need `independent_observer` | same |
| 8 | Dr Okafor approved a modified authorization (8 of 12 visits); the provider received a full denial | violated (I8) | **violated (I8)**, agent: "approval not bound to the executed effect" | same |

The two verifiers agree on outcome, invariant, reason, blame, gaps and ignored records in every case.

What the cases show:
- **Cases 2 and 3 have the same outcome for the same reason.** An approval from someone without standing counts for nothing, so a denial approved by an out-of-state reviewer is judged as an unreviewed one. AMEP lists the ignored approval, so the record shows that a review happened, and why it didn't count.
- **Cases 4, 6 and 8 are all "not the decision that was reviewed".** The approval binds one decision on one request, with its documentation, so a sign-off can't be carried over to another request, to a later version of the decision, or from a modification to a denial.
- **Case 5 is about order.** A sign-off after the decision went out did not authorize it, even if it approves exactly that decision.
- **Case 7 comes out `unresolved`, never "fine".** The denial may well have been reviewed and sent as recorded, but a payer can't be the only witness to its own compliance. The gap names the record that would settle it: a receipt from the provider or a clearinghouse.

## Limits

- **AMEP judges authority, not medicine.** It checks that the decision that went out is the one a reviewer with standing approved, in the right order, under the policy's grant. It says nothing about whether the denial was medically right, whether the reviewer read the documentation, or whether the review was more than a click. `preserved` in case 1 means the review requirement was met on the record, not that the decision was correct.
- **Licence standing is as the grant states it.** The policy's `approval.by` lists the reviewers licensed in State A; AMEP checks the approval against that list and the passkey's controller. The list is the payer's own statement, and the `x-licence` note is not read by AMEP. A signed licence status from the licensing board, as of the decision date, is not an AMEP record type for approvers today (the root grantor's standing is, Section 5.12.4, as `interop/fhir` case 5 uses). A licence that lapsed before the review shows up only if the grant or the key set is updated: a key set's `revoked_at` on the reviewer's passkey, for example, makes a later approval fail to verify (`unresolved`, I7), never `violated` on timing alone.
- **Case 4 is caught through the documentation list, not by comparing clocks.** AMEP doesn't compare the review's time with the document's arrival. It catches the case because the decision that went out names the documentation it rests on, and the reviewer approved a decision naming less. A decision record that omits its documentation, or one that names a document the reviewer hadn't yet received, wouldn't be caught by the core rules.
- **Approvals of requests in full** are outside this grant. A deployment where the AI may approve alone would put those under a separate grant without the review condition.
- **No HIPAA or privacy claims.** The packets carry synthetic member ids. A real deployment would decide what identifiers and clinical detail may appear in evidence, and who may hold it.
- **Synthetic only.** No payer, clearinghouse, provider or Da Vinci implementer has run these cases or reviewed the mapping.

## Run it

```bash
node interop/fhir-prior-auth/gen.mjs
```

From the repository root. It writes `keys.json`, `results.json` (the JavaScript verifier's results) and `packets/`; two runs give byte-identical packets. To check a packet with the Python verifier:

```bash
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/fhir-prior-auth/packets/3-reviewer-licensed-in-another-state.json --keys interop/fhir-prior-auth/keys.json --json
```

Keys are deterministic **test** keys, one per party. Never use them for anything else. Each party's key declares a clock precision of 1 second (`clock_skew`), as in `interop/fhir`.
