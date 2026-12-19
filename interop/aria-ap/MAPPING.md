# ARIA AP records and AMEP records: the mapping

| | |
|---|---|
| **Status** | Draft for review by Iván Moreno and Adolfo Grego (TrustLayer Foundation, ARIA). Nothing beyond this folder is built on it until they have reviewed it. |
| **ARIA sources** | `Trustlayer-Foundation/aria-protocol` at commit `7100cae328cad6162038ba38ca4d9da5e1295b36`, cited as `file:line`. The ARIA AP profile (`conformance/ap/profile.json`, "P" below), the receipt schema (`schema/aria-ap-receipt-1.json`, "R"), the AID 1.0 schema (`schema/aid-1.0.json`, "A"), and the vectors in `conformance/ap/vectors/`. |
| **Not read directly** | The normative text at aria.bar/spec (edition of 1 November 2026). Section numbers (§) below are quoted from the repository files that cite them, not from the text itself. |
| **AMEP** | Core specification `spec/amep-v0.2.md` (suite v0.3.x), cited by section. |

ARIA AP answers: who sent this request, and did the receiver admit it? AMEP answers: did what was executed stay within the authority a person delegated? The two meet at the request (AMEP's invocation) and the receipt (AMEP's call statement, and its effect receipt). Everything above the request, the assigner's task, has no ARIA record today.

## 1. Field by field

### The task: AMEP mandate (spec 5.3, 5.4)

| ARIA | Source | AMEP | Notes |
|---|---|---|---|
| **none** | | `mandate` (`principal`, `subject_agent`, `claims`, `proof`) | **No equivalent (gap G1).** ARIA AP signs the request, admits it and signs the receipt. Nobody signs what the agent was asked to do. See section 2. |
| `credentialSubject.principal.did` | A:243-245 | `mandate.principal`, and the `operator` of the agent's keys | The organisation responsible for the agent, not the person who assigned the task. At L0/L1 its name is self-declared (`verificationStatus`, A:258-265). |
| `credentialSubject.scope` | A:191-200 | the nearest thing to `claims.actions` | "The scopes the agent declared at enrollment: what it intends to do … a scope here grants nothing by itself" (A:200). An upper bound the agent declared, not a grant from an assigner. Grammar `namespace:resource:action` (P:147). |
| `credentialSubject.hitlRequired` | A:202-208 | `approval` (spec 5.10) | A missing or invalid approval refuses the attempt (P:148, `aria.approval_required`, `aria.approval_invalid`, P:124-125). AMEP's approval binds the exact executed body; the bundles here don't exercise it. |
| ATP intent declaration `constraints` | `schema/intent-declaration-v1.json`:55-63 | (none) | Deprecated (title, line 4), and "Self-declared operational constraints": signed by the agent, so not a grant. |
| validity of the task ("until Friday") | none | `claims.nbf`, `claims.exp` | The credential's `validFrom`/`validUntil` (A:66-75) bound the identity, not the task. |
| amount per payment, approved payees | none | `claims.limits` (7.6), `claims.resources` | ARIA has no amount or payee rule from the assigner; the receiver's own rules (`receiverReasons`, P:135) are the receiver's. |
| target service: `aria-audience`, "the receiver DID the request is for" | P:15 | `claims.audiences` (5.3), `executed.audience` | ARIA binds each request to one receiver. AMEP's `audiences` is the assigner's list of where the task may be exercised. |

### Delegation: AMEP delegation (spec 5.5)

| ARIA | Source | AMEP | Notes |
|---|---|---|---|
| `credentialSubject.delegationDepth`, `maxDelegationDepth` | A:210-220 | `claims.depth` (7.2) | Fields exist; ARIA AP 1.0 refuses delegated credentials: `aria.delegation_unsupported` (P:126; "delegation" under "Not covered yet", `conformance/ap/README.md`:142). Case 4 therefore lets B act under its own undelegated ARIA credential, with the narrowed authority in an AMEP delegation signed by A (open questions 7 to 9 in README.md). |
| **none** (the narrowed authority A hands on) | | `delegation` (`parent`, `delegate`, `claims`, `proof`) | Must satisfy `claims ⊑ parent.claims` (I1, spec 7.1); signed by the parent's holder, here A (spec 5.5, who may delegate). A widening is `violated` (I1), blamed on the delegator (`case4-b`). |
| `credentialSubject.id` of the receiving agent | A:131-134 | `delegation.delegate`, `invocation.actor` | B's DID. AMEP checks that the agent acting under the delegation is the one it names (spec 5.5, rule 2). |
| **none** (A withdraws its delegation) | | `revocation` targeting the delegation, signed by a party with standing (spec 5.12.5, 5.12.9) | B's actions before it stand; after it, `violated` (I6) (`case4-c`, `case4-d`). |

### The request: AMEP invocation (spec 5.8)

| ARIA | Source | AMEP | Notes |
|---|---|---|---|
| the RFC 9421 signature labelled `aria`, by the holder key | P:5-9 | `invocation.proof` (host role); optionally `actor_proof` (5.8.4) | In the bundles the agent's holder key is the AMEP `host` key (test key standing in for it). |
| `ARIA-Operation`, "the logical operation id (UUID), the same on every retry" | P:16; receipt `request.id`, R:22 | `invocation.operation` (5.8.1) | Same meaning: one operation, many attempts, at most one execution. |
| `request.sender.did` | R:23 | `invocation.actor` | |
| method, target and body (`transfers.create`, `POST /v1/transfers`) | `requests.json`:13 (`context.descriptors`); REQ-001 `request.body` (`requests.json`:380) | `invocation.declared` (`pay.transfer`, payee resource, `financial`) via an `interpretation` (5.7) | The host maps the descriptor to an AMEP action; the map is pinned as interpretation `aria-ap:transfers.create`. |
| `Content-Digest`, covered by the signature; `requestDigest`, the SHA-256 of the signature base | P:44; R:24 | `invocation.args_digest`, `call_statement.args_digest` (5.14) | Different construction, same purpose: binds the receipt to the exact bytes sent. ARIA refuses a body changed after signing (REQ-045, `requests.json`:2297). |
| `created` (signature parameter) | P:77 | `invocation.t` | The agent's clock. |
| `aria-credential` (exact credential URL and digest) | P:14 | key-set entry of the host key | AMEP takes keys from the verifier's key set (12.4), not from the packet. |

### The receipt: AMEP call statement and effect receipt (spec 5.9, 5.14)

| ARIA | Source | AMEP | Notes |
|---|---|---|---|
| `aria-ap-receipt/1` with `outcome.state` `completed`, `applies` `operation` | R:73; P:133 | `call_statement`, `disposition: completed` | The receiver's signed statement that the operation ran, bound to the attempt. It is a party other than the agent: AMEP I10 at assurance L3. |
| `outcome.state` `rejected`, `applies` `attempt` (e.g. `aria.credential_revoked`, RCP-02) | R:76; P:118 | `call_statement`, `disposition: not_executed`, `effect_count: 0`, for that attempt's invocation | "`rejected/attempt` never moves an operation" (`conformance/ap/README.md`:80): AMEP 5.8.1 rule 3 is the same rule. |
| `outcome.state` `rejected`, `applies` `operation` (e.g. `bank.insufficient_funds`, RCP-03) | R:75 | `call_statement`, `not_executed` | |
| `outcome.state` `accepted` (RCP-09) | R:74; P:132 | no statement: the operation is held (5.8.1 rule 2) | Outcome unknown, never read as done. |
| `outcome.result.digest` | R:65-70 | (none) | A digest of the response. It shows *that* the operation completed, not *what* executed (gap G2). |
| **none** | | `effect.executed` (`action`, `resource`, `effect`, `value`, `audience`, `t`) | **No equivalent (gap G2).** See section 2. |
| `receiver.did`, `receiver.credential`, `proof.keyid` | R:27, R:30-40 | `observed_by`, and the observer key | |
| `issuedAt`, "Asserted by the receiver; not an independent timestamp" | R:28 | `call_statement.t`, `executed.t` | The same caution as AMEP's clock rules (5.12.2): each key declares `clock_skew`. |
| `request.digest` binding to a kept attempt | R:24; `check.mjs` `verifyReceipt` | `invocation_digest` (5.9, 5.14 rule 2) | AMEP binds to the signed invocation, ARIA to the signature base. Both refuse a receipt bound to another call (RCP-07a-c, RCP-08b). |
| the whole receipt, kept | | `effect.backend_receipt` `{type, id, digest}` | `digest` is ARIA's spelling, over the exact bytes received. |
| invalid receipts (RCP-04 to 07, 08b/c, 10, 11b, 13 to 15) | `receipts.json` | not evidence: `unresolved` (I7) | `import_aria.py` applies ARIA's own check first and maps only valid receipts. |

### Status and revocation: AMEP status (spec 5.12)

| ARIA | Source | AMEP | Notes |
|---|---|---|---|
| `credentialStatus` (Bitstring Status List entry, `statusPurpose: revocation`, `statusListCredential`, `statusListIndex`) | A:76-113 | `mandate.revocation.status_ref`, with `by` naming the registry's key (5.12.5) | Only if the assigner chooses to tie the task to the agent's credential (case 3). Revoking an identity and ending a task are different acts. |
| a signed status list, "valid 24 hours and re-signed hourly" | `spec/README.md`:12 | `status` (`as_of`, `revoked_at`) signed by an `issuer` key | A list says "revoked as of this list", not when. AMEP's `revoked_at` needs an instant (open question Q3). |
| retained list findings: `retainedStatus active / revoked / not_retained`, with the list's period, "Reported, never folded into validity" | P:156 | a status at or after each effect (5.12 rule 3) | Historical receipts RCP-12a-n (`historical.json`). |
| "superseded and revoked … share one bit" | `README.md`:252 | (no AMEP distinction needed if the task names the credential instance) | A reissue would read as a revocation (open question Q4). |
| "A recorded receipt is not reinterpreted when its receiver later lapses" | P:38 | key validity is judged at the record's own time (12.4) | Same rule. RCP-11a/b: verify against the exact credential instance named. |

### Keys, operators and controllers: AMEP key set (spec 12.4, 12.5)

| ARIA | Source | AMEP | Notes |
|---|---|---|---|
| `credentialSubject.holderKey.id` | A:142 | key id (`kid`) | Bundles name AMEP test keys after these ids. |
| `credentialSubject.id` (agent or service DID) | A:131-134 | `controller` | Who may act (5.5 rule 2) and whose record is the payee's (8.2). |
| `credentialSubject.principal.did` | A:243 | `operator` | Independence (I10): the receiver's record counts only if its operator differs from the agent's. |
| `trustLevel` L0-L3 | A:181-189; `README.md`:212-215 | (no member) | Decides how far `operator` can be trusted: at L0/L1 the organisation is self-declared. |

## 2. What ARIA has no record for, and two optional additions

**G1. The signed task.** ARIA AP has no record of what the assigner asked the agent to do. AMEP's verdict on every effect starts from that record, so without it every bundle stops at `unresolved` (I7), need `root_mandate`.

*Proposal (optional, higher trust levels only).* The assigner signs a task, as an AMEP mandate or an equivalent ARIA object: the agent's DID, the allowed actions and resources (payees), the limits, the target services and the validity. It travels next to the ARIA request (never changing ARIA AP's admission) and is kept by whoever relies on it. Nothing in ARIA AP changes, and a receiver that ignores it is unaffected.

**G2. What executed.** An ARIA receipt proves *that* an operation completed (`outcome.result.digest`, R:65-70), not *what* executed: the action, the payee, the amount. The receipt is bound to the request, but a receiver can execute something other than what it was asked (bundle `case1-g`), and that difference is invisible today.

*Proposal (optional).* `outcome.executed`: the receiver's statement of what it executed, `{action, resource, value: {amount, unit}, t}`, inside the signed receipt; or `outcome.executed.digest`, a digest the verifier recomputes from a body the receiver supplies separately. `outcome` has `additionalProperties: false` (R:58) and the receipt is limited to 4096 bytes (P:106), so this needs a new receipt type (for example `aria-ap-receipt/2`) or an extension member that ARIA's committee decides on.

## 3. What AMEP concludes

| ARIA records | AMEP verdict | Bundles |
|---|---|---|
| Today: signed request and signed receipt | `unresolved` (I7), need `root_mandate`. Once a task exists, the receipt would still leave need `receipt` (no executed body). | `case1-a`, `case2-a`, `case3-a` |
| + signed task (G1) only | `unresolved` (I7), need `receipt`: the bank says it completed, not what it paid. | `case1-b` |
| + `outcome.executed` (G2) only | `unresolved` (I7), need `root_mandate`: what ran is known, but not what was allowed. | `case1-c` |
| + both | Decided: `preserved`, or `violated` naming the rule and the party. | `case1-d` to `i`, `case2-b` to `d`, `case3-b` to `f` |
| + both, with A's delegation to B | Decided on the chain: the task, then A's delegation. A missing delegation is `unresolved` (I7), need `root_mandate`, naming it. | `case4-a` to `e` |

With both additions the receiver's receipt settles both questions: did it run, and was it within what the person delegated.

## 4. Trust levels

AMEP evidence stays optional and never changes ARIA AP's admission. A suggested reading:
- **L0, L1:** no AMEP records expected. Operators are self-declared, so an AMEP independence finding would rest on them.
- **L2, L3:** the signed task and `outcome.executed` may be required by a relying party, for high-impact scopes only (for example `financial`). Operators are registry-confirmed or legal-verified, so independence (I10) rests on verified organisations.
- **L3, regulated (proposed profile, README.md):** the signed task is required; the receipt must come from the receiving institution, independent of the agent's organisation (I10); the request states its amount; the credential's revocation status must be checked (spec 5.12, rule 3). External anchoring is optional: an independent time-stamp of the receipt orders a payment against a revocation that falls within the clocks' skew (spec 5.12.8), and a log's registered or witnessed time can do the same (spec 5.12.11). Bundles `l3-a` to `l3-e`.

| ARIA (L3 profile) | AMEP | Bundle |
|---|---|---|
| signed task, tied to the credential's `credentialStatus` | `mandate` with `revocation.status_ref` | `l3-a` |
| the receiving institution's receipt with `outcome.executed` | `effect` and `call_statement` from an observer of another operator | `l3-a`; missing: `l3-b` (I10) |
| a status list checked after the action | `status` with `as_of` after the effect, by more than the clocks' bound | `l3-a`; missing: `l3-c` (I7) |
| an external anchor of the receipt (for example DEUSPROOF), optional | `timestamp` (role `timestamp`, an operator of neither party), or a log checkpoint | `l3-e`; without it: `l3-d` (I6, `ordering`) |

## 5. Findings on the AMEP side

- **The requested amount is now compared with the executed amount (closed in AMEP suite v0.3.31, prompted by this mapping).** This mapping found that AMEP's `declared` had no amount: if the agent asked for EUR 10 and the bank paid EUR 600, AMEP reported the per-payment limit broken and blamed the *agent*. AMEP now has an optional `declared.value`, compared with `executed.value`: when the request was within the task and the bank paid something else, the bank is blamed (`server`). Bundles `case1-h` (the request states EUR 500.00, the bank paid EUR 3,000.00: blamed on the bank) and `case1-i` (the same without the stated amount: blamed on the agent) show the difference. For ARIA, the request body already carries the amount, so a host that maps it into the signed request gets the right blame at no extra cost.
- **An attempt after revocation is `violated` (I6) even when ARIA refused it** (`case3-f`). That is AMEP's rule 1 of 5.12: the attempt itself was made after the authority ended. The verdict is on the agent's attempt, not on the bank; ARIA's refusal shows nothing was executed.
