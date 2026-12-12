# Sanction Gate ↔ AMEP: the shared mapping (v1)

An informative, versioned interoperability profile. Each specification keeps its own conformance rules; this table defines neither.

One definition for both projects, so the A2A extension (`a2a-ext/v1`) and AMEP can link the same table. Agreed with Oleg Frolenko (Association Math.R) on [a2aproject/A2A#2585](https://github.com/a2aproject/A2A/issues/2585).

**Pinned to:** AMEP suite v0.3.32 (`bf2a135`), and Sanction Gate's A3 (`0976a9a`), A4 (`27cc950`) and A5 (`3e2333d`) evidence. A change to either side's records gives a new version of this table, not an edit.

| Sanction Gate | AMEP | What a verifier checks |
|---|---|---|
| The steward who sanctions | The approver named in the root mandate's `approval.by`, with standing to approve (§5.10.1) | The approval's key belongs to the named approver. The steward's authenticity on the Sanction Gate side is reported separately from AMEP standing |
| A sanction (issuance receipt: `sanction_id`, `proposal_hash`) | An approval bound to the exact effect it permits (§5.10, I8) | The effect executed is the one approved. The mapping from `sanction_id` to the AMEP approval id is established independently, never inferred from a digest |
| A withdrawal receipt (`outcome: open`, with `supersedes` naming the issuance; at the pinned reference its signed `basis` is `withdrawal-acknowledged`) | A revocation whose `target` is the approval id, signed by the approver's own key (§5.10.2). The delegation is unchanged | The withdrawal's standing and its order against the call. Optionally, the reference to the receipt ([RECEIPT_REFERENCE.md](RECEIPT_REFERENCE.md)) |
| A new sanction after a withdrawal | A new approval. The logical operation continues under it (§5.8.1) | A retry is judged as a continuation of the same operation |
| The Gate's per-attempt statement that nothing ran | A `not_executed` call statement, bound to the attempt by `invocation_digest` (§5.14) | It comes from a party other than the actor (I10) |
| An admitted receipt | Evidence of authorization, not of an effect. Only an observed, committed effect is projected, as an effect receipt (§5.9), and evaluated under §§5.9 and 5.14 | The effect matches what was declared and approved |
| The Gate's operator | The `operator` of the Gate's keys (§12.5) | Independence from the actor (I10) |
| The A2A Task state (`TASK_STATE_AUTH_REQUIRED`, with Sanction Gate metadata) | Task status only, not evidence. AMEP judges each attempt, not the Task. (`grant-withdrawn` is the A2A case's reason text, not a Sanction Gate term) | None |
| A receipt's timestamp | Evidence from its signer only | Order needs AMEP's clock bounds, time evidence or a log (§§5.12.2, 5.12.8, 5.12.7) |

**What the mapping does not claim.** TEST keys show the mechanics only, with no claim about anyone's identity. A matching digest does not, on its own, show that two records describe one decision (Oleg's precision 3).

**Credit.** Sanction Gate, Association Math.R, spec v0.3, DOI [10.5281/zenodo.22740215](https://doi.org/10.5281/zenodo.22740215).
