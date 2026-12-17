# Appendix A.8 of draft-thaha-scitt-agent-execution-evidence, read by AMEP

A joint test with **Shameer Thaha** and **Shaibi Shamsudeen**, authors of [draft-thaha-scitt-agent-execution-evidence](https://github.com/devinwarp/sijil-ietf). They accepted the offer to run the Appendix A.8 vector, the revocation of an Agent Credential, through AMEP's two reference verifiers and publish both readings side by side. The revocation vector itself was contributed to the draft by Tymofii Pidlisnyi.

**Inputs.** The vectors at commit [`8def88a`](https://github.com/devinwarp/sijil-ietf/tree/8def88a2b5a30193238dec7c86f574a74c99e684/vectors) of github.com/devinwarp/sijil-ietf. At that commit the references between statements use the statement digest: the SHA-256 of the Signed Statement as registered, with its unprotected header replaced by the empty map. The revocation's `subject_digest` is `c5244f19…709ceb`, which is the SHA-256 of `vectors/agent-credential.cose`. The reason code (1, key-compromise) and `iat` (1790086400, 2026-09-22T14:13:20Z) are as in -03. File hashes are in [`expected.json`](expected.json).

**Scope.** One vector, read by AMEP. This is AMEP's reading of the draft's records, mapped into an AMEP packet by an importer that makes choices the draft doesn't make. It is not a conformance claim for either side: not that AMEP implements the draft, and not that the draft's records are AMEP evidence.

## Expected results, written first

[`expected.json`](expected.json) was committed on its own, before the importer existed and before any verifier was run. It is not changed after the run: where a verifier disagrees with it, that is reported below as a finding.

**What the draft expects.** A Bundle that holds the A.8 Revocation Statement with a Receipt fails verification step 4 with `E_CREDENTIAL`, even though the revocation's `iat` is a day after the `ts` of every receipt in Appendix A (draft -03, A.8, and the case "Appendix A revocation of the credential" in `vectors/test_bundle.py` at `8def88a`). The draft's step 4 fails the whole Bundle on a revocation from the credential's Issuer, whatever the receipts' times. Section 14 of the draft lists this as open: after a key compromise, receipts made before it are rejected along with later ones.

**What AMEP expects.** AMEP orders a revocation against each action by time (spec 5.12, rule 1, invariant I6). The two calls the receipts record were made about 23.7 hours before the revocation's stated time, so the revocation doesn't reach them:

| Draft record | AMEP object | Time | AMEP expected |
|---|---|---|---|
| Receipt seq 1, inference | invocation `i-seq1` and its effect | 2026-09-21T14:30:00.120Z | **preserved** |
| Receipts seq 2 (confirm) and seq 3 (allow), `send_invoice`, with the serving party's admission receipt (A.6) as the effect | invocation `i-seq3` and effect `e-adm0` | 14:30:09Z, effect 14:30:09.050Z | **preserved** |
| Revocation Statement (A.8) | revocation `r-a8` of mandate `m-cred` | 2026-09-22T14:13:20Z | counts: verifies, signed by the credential's own issuer key |

So on this vector the two readings differ by design: the draft rejects every receipt, AMEP keeps the calls made before the revocation's stated time. Neither reading shows when the agent key was in fact compromised. AMEP's `preserved` here says the grant was not shown revoked when the calls were made. It does not say the agent key was uncompromised then.

## Mapping, as planned

The importer will build one AMEP 0.3 packet from the draft's records:
- **Agent Credential** (bundle statement, same statement digest as `agent-credential.cose`) → mandate `m-cred`. Issuer key: the draft's Issuer test key (seed `0x11…`, public key `d04ab232…8737`). `nbf` and `exp` from the credential's validity. Principal from `responsible_entity`, subject agent from `sub`. The credential carries no scope, so the claims are `*` on `*`, ceiling `financial`: only time and revocation can decide.
- **Revocation Statement** (A.8) → revocation `r-a8` of `m-cred`, `t` = `iat`, the reason and reason code as text. Signed by the same key.
- **Execution Receipts** in `complete-bundle.cbor` → invocations signed by the Issuer key, which in the draft is also the Evidence Service key. The receipts' `ts` in milliseconds become RFC 3339 times. `task_start` and `task_end` are not calls and are not mapped.
- **Admission receipt** (A.6, from `vectors.txt`) → the effect of the `send_invoice` call, signed by the serving party's test key (seed `0x44…`), at L3.

AMEP signs its own canonical JSON (spec 12.2), not COSE, so every AMEP object is re-signed. The draft's signatures are checked separately by `check.py`, against the same public keys.

## Results

Added in the next commit, with the importer and `check.py`.
