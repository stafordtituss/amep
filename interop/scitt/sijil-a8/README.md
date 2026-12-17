# Appendix A.8 of draft-thaha-scitt-agent-execution-evidence, read by AMEP

A joint test with **Shameer Thaha** and **Shaibi** (S. Shamsudeen in the draft), authors of [draft-thaha-scitt-agent-execution-evidence](https://github.com/devinwarp/sijil-ietf). They accepted the offer to run the Appendix A.8 vector, the revocation of an Agent Credential, through AMEP's two reference verifiers and publish both readings side by side. The revocation vector itself was contributed to the draft by Tymofii Pidlisnyi.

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

## Results

Both reference verifiers agree with `expected.json` on every compared member (outcome, invariant, blame, gaps, packet verdict, and the revocation counted, not ignored). From `check.py`, at AMEP `1ed4874` (suite v0.3.39, packages 0.3.9):

| Draft record | AMEP object | Draft's expected outcome | AMEP expected | Python | JS |
|---|---|---|---|---|---|
| Receipt seq 1, inference, 14:30:00.120Z | `i-seq1` | step 4 fails, `E_CREDENTIAL` | preserved | preserved | preserved |
| Receipts seq 2 and 3, `send_invoice`, 14:30:09Z, with the admission receipt at 14:30:09.050Z | `i-seq3` | step 4 fails, `E_CREDENTIAL` | preserved | preserved | preserved |
| Receipts seq 0 and 4, `task_start` and `task_end` | not mapped | step 4 fails, `E_CREDENTIAL` | — | — | — |
| The Bundle, or the packet | packet verdict | fails | preserved | preserved | preserved |

The reason on both results, from both verifiers, is `continuity preserved`, with no basis, no window and nothing ignored.

So the two readings differ exactly where the draft's Section 14 says the question is open. The draft fails every receipt once its Issuer revokes the credential. AMEP keeps the calls made before the revocation's stated time. A sanity probe, not part of this folder, moved `r-a8` to 14:30:05Z and re-signed it: `i-seq1` stayed preserved and `i-seq3` became violated (I6), so the revocation does reach the mandate the calls cite.

## Run it

```bash
python3 -I interop/scitt/sijil-a8/check.py PATH/TO/sijil-ietf
```

from the repository root, with `PATH/TO/sijil-ietf` a checkout of github.com/devinwarp/sijil-ietf at `8def88a`. It needs `cbor2` and `cryptography`, and Node.js for the JavaScript verifier. It regenerates `keys.json` and `packet.json` in a temporary folder and checks they're byte-identical to the committed ones, runs both reference verifiers, and exits 1 on any difference from `expected.json`. Only the draft's data files are read, never its scripts. The importer refuses input files whose SHA-256 differs from the pinned values.

The importer, `import_a8.py`, also checks on the draft's own bytes what the draft says of them: both COSE signatures verify under the A.1 Issuer key, the revocation comes from the credential's Issuer (same `kid`, `iss` and `sub`), its `subject_digest` is the credential's statement digest, the Bundle's credential is `agent-credential.cose`, and the admission receipt is the receiving side of the seq 3 call (same `call_digest` and `txn`, and `caller_ref` is seq 3's record hash).

## Mapping

One AMEP 0.3 packet, [`packet.json`](packet.json), with key set [`keys.json`](keys.json). Every object carries `x-sijil`, the draft's values it came from; verifiers ignore `x-` members (spec 5.2).

| Draft | AMEP | Choice |
|---|---|---|
| Agent Credential (`agent-credential.cose`) | mandate `m-cred` | `nbf` and `exp` from the credential's validity (7), principal from `responsible_entity` (10), `subject_agent` from `sub`, `issuer` from `iss`. The credential grants no scope, so the claims are `*` on `*`, ceiling `financial`: only time and revocation can decide. |
| Revocation Statement (A.8) | revocation `r-a8` of `m-cred` | `t` = `iat`. The reason and reason code are carried as text. |
| Issuer / Evidence Service key (A.1, seed `0x11…`) | key `sijil-harness`, roles `issuer`, `host`, `observer`, `controller` = the Issuer's `iss` | In the draft one key signs the credential, the revocation and the receipts, so one AMEP key does too. AMEP advises separate host and observer keys (spec 12.5). |
| Receipt seq 1 (inference, allow) | invocation `i-seq1` and effect `e-seq1` | Action `model.infer` (not a registered namespace, spec 19.1), resource `model:example-model-2026-06`, class `read`. The effect is the Evidence Service's own record, L1. |
| Receipts seq 2 (confirm) and seq 3 (allow) of `send_invoice` | invocation `i-seq3` | `t` from seq 3, when the call was allowed. Action `http.post` and resource `https://api.customer.example/invoices`, from the admission's target `POST /invoices` and seq 3's `egress_host`. Class `external_send`, so I10 applies. The confirm is kept in `x-sijil` only. |
| Admission receipt seq 0 (A.6) | effect `e-adm0`, signed by `sijil-serving` (seed `0x44…`), L3 | The receiving party's record of the call, so an observer independent of the actor. It is only in `vectors.txt`, in diagnostic notation, so the importer parses that. |
| Receipts seq 0 and 4 (`task_start`, `task_end`) | not mapped | Not calls. |

**What AMEP can't express here, or this mapping leaves out:**
- **When the key was compromised.** The revocation's reason is key compromise of the agent key. AMEP has no record that says a key was compromised from an unknown time before a revocation. AMEP's compromise record (spec 12.4) is about a key that signs AMEP evidence, and the agent key signs none here. So the reason code doesn't change what the revocation reaches.
- **The agent's per-call signature** (`agent_sig` in seq 2). AMEP's counterpart is `actor_proof` (spec 5.8.4), over AMEP's invocation. Making one would mean signing, with the agent's key, something the agent never signed, so it is left out.
- **The draft's COSE signatures.** AMEP signs its own canonical JSON (spec 12.2), so every AMEP object is re-signed with the draft's published test keys. The importer checks the draft's signatures on the draft's bytes.
- **SCITT registration.** The A.8 vector carries no SCITT Receipt, and the Bundle's statements carry Receipts in a format AMEP's log rules (spec 5.12.7, 5.12.11) don't read. So registration time isn't evidence in this packet.
- **The rest of the Bundle.** The Agent Registration, policy packs, configuration integrity, assurance, status list and epochs are not mapped. The draft's `E_REGISTRATION` and the other steps have no counterpart here.
- **Clocks.** The draft states no clock precision, and the key set names no operators, so AMEP compares the times as given (spec 5.12.2, last paragraph). A probe, not part of this folder, named an operator for each key with no declared skew: `i-seq3` then comes out unresolved (I2, `ordering`, basis `default`), because its effect is 1,009 s after the credential's `nbf` and that is within the reach of an undeclared skew (spec 5.12.3). The revocation's order, about 85,390 s away, is unaffected.

**A note on the draft text.** At `8def88a` the repository has no -04 text of the SCITT draft. The -03 text still says that `subject_digest` is the digest of the revoked statement's payload, and gives `4593…cef5`, and its step 4 checks for a revocation that names the credential's payload digest. The vectors at `8def88a` use the statement digest, as `make_vectors.py` says for -04. This test follows the vectors. The draft's expected outcome, step 4 and `E_CREDENTIAL`, is the same in the -03 text and in `test_bundle.py` at `8def88a`.

## Next

Two cases the authors would like covered in guidance later:
1. **The revocation's time as an interval** (spec 5.12.8). The issuer's stated `iat` is its own claim. A beacon the revocation commits to raises the earliest time it can have been made, and a time-stamp of it lowers the latest; an adapter can map an instrument such as a TS Receipt's signed time onto a time-stamp. Where the revocation's interval overlaps the call's, AMEP gives `unresolved` (I6, `ordering`) and the gap names both intervals and the instrument behind each bound. A Receipt of the A.8 revocation would let this vector carry such a bound.
2. **Tymofii Pidlisnyi's point**, which the draft's Section 14 records: registration before a revocation doesn't show that a receipt was signed before the key was compromised. AMEP's `preserved` above has the same limit. It shows the calls came before the revocation's stated time, not before the compromise.
