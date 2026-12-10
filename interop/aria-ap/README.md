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
- **`bundles/`:** 19 AMEP packets for three cases, each with its expected verdict.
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

Case 4 (agent-to-agent delegation) is not built: ARIA AP 1.0 refuses delegated credentials. [`../w3c-agent-identity/delegation-continuity/`](../w3c-agent-identity/delegation-continuity/) has AMEP vectors with ARIA identities for when it is specified.

Both AMEP reference verifiers agree with every expected verdict, including blame and the missing record named.

## What is real and what is constructed

- **Real:** ARIA AP's own vectors REQ-001, REQ-002 (`requests.json`), RCP-01, RCP-02 and RCP-09 (`receipts.json`), copied verbatim into `aria-inputs.json` with file, line and commit. Their DIDs, operation id, request bodies, times and receipts are used as they are. Each bundle's `inputs` lists what is real and what is constructed.
- **Constructed:**
  - the signed tasks and every `outcome.executed`;
  - all of case 2;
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
node interop/aria-ap/run.mjs                                        # also compares blame and need
python3 -I interop/aria-ap/import_aria.py interop/aria-ap/aria-inputs.json
python3 -I interop/aria-ap/import_aria.py <aria-protocol>/conformance/ap/vectors/receipts.json
```

## Open questions for Iván and Adolfo

1. **The signed task (G1).** Should ARIA carry an assigner's signed task at L2/L3, or leave it to AMEP records travelling beside ARIA AP? Who signs it: the person, or their organisation's identity provider?
2. **What executed (G2).** Would ARIA consider `outcome.executed`, or a digest of it, in a later receipt type? `outcome` allows no extra members today, and receipts are capped at 4096 bytes.
3. **Revocation time.** A status list says a credential is revoked as of the list, not when. AMEP needs an instant to order a revocation against a payment. Could the Trust Ledger record it, signed?
4. **Revoked or superseded.** Revoked and superseded share one status bit. If a task is tied to the agent's credential, a routine reissue would end it. Should a task name the DID rather than the credential instance, or should the two states be told apart?
5. **Accepted, then completed.** In case 3 ARIA AP admits a request and the bank completes it later. ARIA judges the admission when it is made and when it is used (`conformance/ap/profile.json`:150). Is a completion after the agent's revocation something ARIA wants to prevent at the receiver, or only to record?
6. **Which cases next.** Are cases 1 to 3 the right ones, and in this form? Would you like case 4 built now, on ARIA's delegation draft?
