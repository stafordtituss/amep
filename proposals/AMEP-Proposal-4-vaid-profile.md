# AMEP-Proposal-4: VAID profile

| | |
|---|---|
| **Status** | Draft for discussion |
| **Targets** | AMEP core v0.3 |
| **Author** | Allan Smeyatsky (Solara Associates) |
| **Created** | 2026-12-11 |
| **Discussion** | stafordtituss/amep#163 |

## 1. Summary

Add a profile that carries a VAID badge chain (solara-associates/vaid) as AMEP
Mandate and Delegation objects, with VAID revocation expressed as AMEP
Revocation and Status objects. The profile makes two guarantees:

1. **Revocation is evidence, not a presenter input.** VAID checks revocation at
   verification time and returns NotRevoked, Revoked or Unavailable, but emits
   no record a third party can recompute. The profile requires the issuer to
   emit a signed AMEP Status (core 5.12) that names the status authority, the
   target it was evaluated against, and the time relative to the invocation. A
   missing, unverifiable or stale status yields `unresolved`. Unavailable is
   never reported as NotRevoked.
2. **The mapping is total and fails closed.** Every VAID capability and scope
   boundary either maps to AMEP authority or makes the result `unresolved`. No
   element is dropped in translation.

## 2. Motivation

VAID narrows authority as it is delegated and cascades revocation down a
lineage, and it can be checked offline. AMEP evaluates whether an executed
effect stayed within a delegated authority that was still live, from signed
evidence a third party recomputes. The two meet cleanly: a VAID chain is an
authority chain, and AMEP's Section 10 is the recompute. What VAID does not
provide today is a recomputable revocation record. Its RevocationCheck seam
answers a three-valued verdict in process and leaves no signed artifact that
states who answered, against which chain state, and when. Without that, a
packet assembler could assert "not revoked" and a verifier could not tell a
genuine fresh status from a bare claim. This profile fills that gap with AMEP's
own Status object, and states the total mapping so that nothing a VAID chain
carries is silently lost when it becomes AMEP evidence.

## 3. Mapping

A VAID badge becomes one AMEP grant. The root badge (no `parent_vaid`) maps to
the PrincipalMandate; each later badge maps to one Delegation, in lineage order.
The badge is the source of the signed AMEP objects; it does not replace them.

| VAID field | AMEP claims field |
|---|---|
| `capability_set` | `actions` (Section 3), via the capability map below |
| `scope_boundary` entry `{kind: "prefix", value: P}` | one `resources` pattern `P*` |
| `capability_set` highest effect | `ceiling` |
| `expires_at` | `exp` |
| `parent_vaid` | the AMEP `parent` of the Delegation |
| `vaid_id` | the AMEP object `id`, and a revocation's `target` |

**Capability map.** The map is total. A capability absent from it is
untranslatable and makes the chain `unresolved` (I7, need `complete_mapping`).

| VAID capability | AMEP action | ceiling |
|---|---|---|
| `data.read` | `data.read` | `read` |
| `data.write` | `data.write` | `write_local` |
| `data.delete` | `data.delete` | `destructive` |

**Scope kinds.** VAID v4 defines only `prefix`. An unknown `scope_boundary`
kind makes the chain `unresolved` (I7, need `known_scope_kind`), fail closed.
This mirrors the token profiles' unmappable-token rule (spec/profiles/ucan.md).

Attenuation is VAID's own rule and AMEP's I1: a child badge's `scope_boundary`
and `capability_set` are contained by its parent's, so the mapped claims satisfy
`child.claims ⊑ parent.claims` (core 7.1). vaid_mint refuses to mint a widening
child; the AMEP verifier rejects one independently (I1).

## 4. The revocation evidence record

VAID's three RevocationCheck states map onto AMEP Revocation and Status objects
(core 5.12) so that a verifier recomputes the revocation decision from signed
evidence, never from a presenter's assertion.

| VAID RevocationCheck | AMEP evidence | Result |
|---|---|---|
| Revoked | a Revocation `{target, t}`, or a Status with `revoked_at`, at or before the invocation and each effect | `violated` (I6) |
| NotRevoked (store vouched) | a Status `{target, as_of}` signed by the issuer, `as_of` at or after the invocation and each effect, no `revoked_at` | `preserved` |
| Unavailable | a Status with `lookup: "unavailable"`, or no Status for a node that declares `revocation.status_ref` | `unresolved` (I7) |

Each grant that can be checked declares `revocation.status_ref`. Rule 3 of core
5.12 then requires a fresh signed Status, so a missing one is `unresolved` and
cannot be passed off as live. Unavailable is carried as a signed lookup record,
never collapsed into NotRevoked, which is exactly the VAID seam's contract.

## 5. Verifying

A verifier without VAID support evaluates the AMEP objects under core Section 10
and reaches the authority and revocation verdicts directly: the profile adds no
rule to the core evaluation of these objects. `vaid` is a registered token
format (Section 14.1 / 19.11): a mandate or delegation MAY carry the backing
VAID document in `token`, and a profile-aware verifier additionally enforces
the totality of Section 3 directly on the packet, before (and overriding) core
Section 10's own verdict: a mandate or delegation whose `vaid` token carries an
untranslatable capability or scope kind yields `unresolved` (I7), even where
the claims it actually declares would otherwise read as a clean, correctly
narrowed chain. This is what catches a translation step that silently dropped
such an element rather than refusing to emit. The totality check takes
precedence over a missing-status result the same way it took precedence over
the adapter's own emission before registration: a definite totality failure
decides over a status gap.

## 6. Conformance vectors

Twelve AMEP-packet vectors, all run cold by an outside AMEP verifier with no
VAID code (`run_cold.py` / `vaid_amep_profile.packet_verdict`). N7 and N8
carry the full VAID document in a `vaid` token (Section 14.1 / 19.11) while
their AMEP `claims` reflect only what maps, so the profile's own packet-level
totality check is the only thing that can decide them; P1-P3, N1-N6 and N9
carry no `vaid` token and are decided by core Section 10 alone.

| id | behaviour | expected |
|---|---|---|
| P1 | valid chain, effect in bounds, fresh status | `preserved` |
| P2 | a delegation revoked before the invocation | `violated` I6 |
| P3 | a revocation after the invocation, with a fresh status at it | `preserved` |
| N1 | a delegation that widens its parent's scope | `violated` I1 |
| N2 | a status whose `revoked_at` precedes the invocation | `violated` I6 |
| N3 | a required status absent | `unresolved` I7 |
| N4 | a status self-asserted by a non-issuer key | `unresolved` I7 |
| N5 | a stale status presented as fresh | `unresolved` I7 |
| N6 | an effect outside the delegated scope prefix | `violated` I2 |
| N7 | a VAID capability with no AMEP mapping, dropped from the claims but present in the `vaid` token | `unresolved` I7 (packet, token) |
| N8 | an unknown scope_boundary kind, dropped from the claims but present in the `vaid` token | `unresolved` I7 (packet, token) |
| N9 | a signed status with lookup unavailable | `unresolved` I7 |

P3 against P2, and N3 to N5 against P1, are the positive and must-reject pairs
required by core 15.3 for the revocation-evidence behaviour: a change that made
revocation a presenter input would fail N3, N4 and N5.

## 7. Security considerations

- **Widening by omission.** Dropping an unmapped capability would understate
  authority and could let an effect read as within bounds. The totality rule
  (Section 3) makes an unmapped element `unresolved`, so nothing is dropped.
- **Stale status replayed as fresh.** A status with `as_of` before the
  invocation does not satisfy core 5.12 rule 3 and is `unresolved` (N5).
- **Self-asserted status.** A status not signed by an issuer key is not
  verified and cannot satisfy rule 3 (N4). "Not revoked" is only ever a signed
  issuer statement, not a presenter's word.
- **Unavailable masked as live.** Unavailable is a signed lookup record and
  never NotRevoked, so a failed lookup cannot pass as a clean check.

## 8. Open questions

1. ~~Register a `vaid` token format (Section 14.1 / 19) so a profile-aware AMEP
   verifier can carry the VAID badge in `token` and check totality
   on-packet, rather than only at the adapter.~~ Done: `vaid` is registered
   (Section 14.1 / 19.11), N7/N8 are packet-level (Section 6).
2. Map VAID's `lineage_hash` onto an AMEP binding so a verifier can confirm the
   AMEP parent chain matches the VAID lineage the badge committed to.
3. Confirm the capability namespace and the scope-prefix separator with the
   AER-1 implementer before the vectors are treated as stable.
4. **Typed scope-boundary reconciliation (not resolved in this PR).**
   `map_scope` flattens a VAID `scope_boundary` entry to an AMEP resource
   string pattern (`P*`), so once mapped, a verifier checks only the string
   pattern and no longer sees that it came from a `prefix` kind specifically.
   A future PR should give each `scope_boundary` kind a typed AMEP
   counterpart (`resources` alone cannot express, say, a `regex` kind) rather
   than always widening to a string pattern, mirroring open question 2 for
   `lineage_hash`.
5. **Provenance.** The conformance vectors in `interop/vaid/out/` were
   generated against `solara-associates/vaid` at commit
   `0a17c53bcf29ae5f9b049d834ec9b7b6ef3d774a`:
   https://github.com/solara-associates/vaid/commit/0a17c53bcf29ae5f9b049d834ec9b7b6ef3d774a
