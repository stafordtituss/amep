# Binding an AMEP withdrawal to a Sanction Gate receipt (proposed profile)

From Oleg Frolenko's proposal (`RECEIPT_REFERENCE_PROPOSAL.md` in sanction-gate at `27cc950`), taken as written. AMEP core doesn't interpret this member. A verifier that knows the profile reports the link separately from AMEP's own verdict.

A signed AMEP withdrawal (a revocation whose `target` is an approval id) MAY carry, inside its signed body:

```json
"x-sg-withdrawal-receipt": { "uri": "https://example.org/receipts/withdrawal-42.json", "sha256": "<64 lowercase hex>" }
```

The four precisions:
1. **The digest.** SHA-256 over RFC 8785 JCS of the entire parsed Sanction Gate receipt, proof included, as UTF-8 with no BOM or trailing newline. Never over the response bytes, a wrapper, an extracted field or a rendering. The URI locates one immutable receipt; the digest binds the object, and the URL proves nothing about provenance.
2. **The linkage is reported separately** from AMEP's native result: `verified`, `contradicted` or `unresolved`. A missing optional reference leaves the native verdict unchanged (`absent`).
3. **A matching digest is not enough.** The verifier resolves the superseded issuance receipt, and checks `sanction_id` and `proposal_hash` against it and against the independently established mapping for the approval named by `target`.
4. **The steward** is the approver named in `approval.by`, with standing (§5.10.1). See [MAPPING.md](MAPPING.md).

The steps, in order: verify the AMEP withdrawal; resolve and digest the receipt; verify the Sanction Gate signature under its own profile; check the identity binding; report the linkage. Where an application requires the linkage, an unresolved link blocks reliance on it.
