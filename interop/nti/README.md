# Neutral Trust Infrastructure receipts as AMEP evidence

**An interoperability mapping, not an endorsement**, in either direction. Each project records the mapping in its own repository.

**Input.** The four synthetic receipts Neutral Trust Infrastructure (NTI) published for this exchange: `abisheakp197/Neutral-Trust-Infrastructure` at `2917bb30fcc6b0d714377c356aca3fa62e7a5bf9`, `interop/amep/`.
- **Vendored unchanged** in `vendor/`: the receipts with their public keys, the manifest and `MANIFEST.sha256`, NTI's generator (`generate.py`) and receipt-format module (`nti_receipt.py`).
- **Test keys only:** the receipts are synthetic, as NTI's README states.
- **No NTI code is run.**

| Receipt | SHA-256 |
|---|---|
| `receipt-revoked.json` | `686aed4acfa07842bdabe57be8f6d228c4c35e54b10745ea0d08664fbf30297e` |
| `receipt-unknown.json` | `b0be5dbd9fe18d75c2dd4f680118541c44b8f2235020b85f5f3e9e9358830c89` |
| `receipt-never-attempted.json` | `7adbbf1d8deca4a57eac9e8df851b1fb05f23b314036fcb8429191ef1eedfc18` |
| `receipt-same-operator.json` | `2d3b08292cc628974b7ce66120c4afc79ad16089943a15447e89a6c68dca07e4` |

## Layer 1: NTI's own format, recomputed

For each receipt (`nti.receipt.pq/3`), `run.mjs` recomputes the following from NTI's format alone:
- **Key id:** the SHA-256 of the public key.
- **Merkle root:** recomputed over the four leaves.
- **Signature:** the ML-DSA-87 signature over the canonical body, verified with Node.js's own ML-DSA.
- **Leaves:** all four leaves, rebuilt from the generator's fixed inputs. This also shows which operator signed each receipt.
- **Tamper check:** a copy of `receipt-same-operator` with Allow changed to Deny is refused.

All four receipts verify, and the edited copy is refused.

## Layer 2: the same decision as AMEP evidence

An NTI receipt is a gate's signed decision on one attempted step, with what the gate established about the delegation chain. AMEP carries it as:
- **Authority:** the parent grant and the delegation to `agent:browser-01`.
- **The attempted step:** the agent's invocation of `submit_purchase_order`, with its argument digest.
- **The gate's decision:** recorded as a pre-execution decision.
- **Chain status:** a revocation status of the parent grant, but only where the gate established one.

Each AMEP record names the NTI receipt it carries in `x-nti`: correlation id, the receipt file's SHA-256 and its Merkle root. The AMEP keys are Ed25519 test keys from public labels.

**Assumptions, stated:**
- The relying party accepts the gate as the status source for the parent grant.
- The gate is inline, so the call's time is the receipt's `recorded_at`.
- Both clocks are declared exact. NTI records whether the grant was revoked when checked, not when the revocation took effect; see finding 3.

| Receipt | NTI | AMEP (both verifiers) | Reading |
|---|---|---|---|
| `receipt-revoked` | Deny: grant revoked | **violated** (I6) | agree |
| `receipt-unknown` | Deny: status attempted, nothing to consult | **unresolved** (I7, need `revocation_status`) | agree: neither side establishes authority |
| `receipt-never-attempted` | Deny: status not checked | **unresolved** (I7, need `revocation_status`) | agree, but AMEP doesn't separate this from the case above (finding 1) |
| `receipt-same-operator` | Allow: chain active; signed by the agent's own operator | **unresolved** (I7, need `receipt`) | different questions, both right (finding 2) |

JavaScript and Python verifiers agree on all four. Run: `node interop/nti/run.mjs`

## Findings

1. **"Unknown" and "never checked" are one gap in AMEP.** NTI signs the difference between a status lookup that found nothing to consult and one that was never attempted. AMEP reports both as a missing `revocation_status`. Some prior art makes the same distinction:
   - OCSP's `unknown` certStatus (RFC 6960, Section 2.2);
   - the sub-indications of ETSI EN 319 102-1's INDETERMINATE.

   A `cause` on the status gap, `not_available` or `not_attempted`, is a candidate for a later AMEP revision.
2. **A gate's Allow is about authority, not the executed action.** NTI's Allow says the chain was valid at the gate. AMEP's verdict is about whether the payment stayed within authority, and that needs a record of what was executed. The receipt has none, so AMEP returns `unresolved` (need `receipt`). Even with an effect record, the gate here is the agent's own operator (`org:example-lab`), so its record wouldn't count as independent (I10). NTI flags the same thing as "same operator". AMEP suite v0.3.23 (spec 5.12.5) also lets a relying party exclude such a party's status with `lifecycle.by`.
3. **No time of effect for a revocation.** NTI records that the grant was revoked when checked, not when the revocation took effect. AMEP needs the order of the revocation and the action. The mapping gets it only by treating the gate as inline and both clocks as exact. Without those assumptions, AMEP returns `unresolved` (I6, ordering). A `revoked_at` member in NTI's status, where the source knows it, would remove the assumption.
