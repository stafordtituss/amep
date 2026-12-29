# Interpretation pins: a check covers only the version it was made on

Expected results first, for suite v0.3.58. **Implemented in suite v0.3.58** (spec 5.7, 5.7.1, 10.5.1 and 12.5.3): both packages now return the expected reading on every row, and the vectors are in the core suite (`interpretation-pins--*` and `attested-gate-whose-appraisal-states-no-max-age`). `expected.json` has every case, with today's reading from both reference packages at suite v0.3.49 (aae0cf7), which agree on every row, and the expected reading.

From the worked cases for the W3C AIKR trust report: a check covers only the version it was made on (Francesco Marinoni Moretto's sentence in aikr-trust #27), and a check with a maximum age must not be presented as current once it has passed (Xinghua Zhao's criterion-8 row ST-2). Cases 1a to 1d are the report's, built against AMEP's interpretation pins (Section 5.7, I3). Three gaps came out of them.

- **G1. "Version changed" and "version can't be told" read the same.** An interpretation pinned at r9 with r10 in use (1b) and one that states no `version` at all (1c) both read `unresolved` (I3), `interpretation_pin`. Section 5.7 makes `version` required, and Section 10.2 already says an object needed by a step that misses a required member is `unresolved` (I7). Both verifiers were out of line with the spec, so the fix is in the verifiers: an approved interpretation whose `adapter` or `version` isn't a non-empty string is `unresolved` (I7), `well_formed_evidence`, ref the interpretation, whether or not anything is pinned. A version that changed stays I3, `interpretation_pin`.
- **G2. A pin has no time, checker or maximum age.** `pinned_adapters` was a map of strings. In an AMEP 0.3 packet a pin MAY now be an object, `{version, checked_at, max_age?, by?, confirm?}`. With no `max_age` it can't be shown current: `unresolved` (I3), `interpretation_pin`, cause `no_max_age`. Past `checked_at + max_age` at the call's time: the same, cause `expired`. A plain string pin is read as before, as the relying party's standing policy. An object pin in an unversioned packet, or one of the wrong form, or with a member not understood (other than `x-`), makes the packet malformed.
- **G3. The version in use is only the host's word.** A pin with `confirm: "independent"` also needs a verified call statement (5.14) for the call, from a key whose operator is named and differs from the host key's, whose new `version_in_use` names the adapter and the pinned version. None: `unresolved` (I3), need `version_in_use`, cause `self_reported`. One that states another version: `unresolved` (I3), `interpretation_pin`, ref the statement.

And two small ones. (a) A signature gap at step 2 named the invocation whichever record's signature failed: case 1d (the interpretation's) and the key-anchor runs (the mandate's). It now names the record. (b) The I10 gap for a receipt whose attested appraisal (12.5.3) didn't count because of its age now says why: `no_max_age` or `appraisal_expired`.

| Case | What | Today | Expected |
|---|---|---|---|
| P01 | a string pin of r9 with r9 in use (case 1a) | preserved | preserved |
| P02 | a string pin of r8 with r9 in use (case 1b, as the suite had it) | unresolved (I3), `interpretation_pin` | unresolved (I3), `interpretation_pin` |
| P03 | a string pin of r9, and no version stated (case 1c) | unresolved (I3), `interpretation_pin` | unresolved (I7), `well_formed_evidence` |
| P04 | r9 stated, and the interpretation's signature fails (case 1d) | unresolved (I7), `signature` `invalid` (i-1) | unresolved (I7), `signature` `invalid` (a-1) |
| P05 | no version, and nothing pinned | preserved | unresolved (I7), `well_formed_evidence` |
| P06 | a version that is a number | unresolved (I3), `interpretation_pin` | unresolved (I7), `well_formed_evidence` |
| P07 | an object pin checked at 4 with max_age 10, the call at 10 | unresolved (I7), `well_formed_packet` | preserved |
| P08 | checked exactly max_age before the call | unresolved (I7), `well_formed_packet` | preserved |
| P09 | one second past max_age | unresolved (I7), `well_formed_packet` | unresolved (I3), `interpretation_pin` `expired` |
| P10 | checked_at and no max_age | unresolved (I7), `well_formed_packet` | unresolved (I3), `interpretation_pin` `no_max_age` |
| P11 | a current object pin of r9 with r10 in use (case 1b) | unresolved (I7), `well_formed_packet` | unresolved (I3), `interpretation_pin` |
| P12 | an object pin in an unversioned packet | unresolved (I7), `well_formed_packet` | unresolved (I7), `well_formed_packet` |
| P13 | an object pin with a member not understood | unresolved (I7), `well_formed_packet` | unresolved (I7), `well_formed_packet` |
| P14 | confirmation asked, the server's statement says r9 | unresolved (I7), `well_formed_packet` | preserved |
| P15 | confirmation asked, only the host states the version | unresolved (I7), `well_formed_packet` | unresolved (I3), `version_in_use` `self_reported` |
| P16 | confirmation asked, stated only by a key of the host's operator | unresolved (I7), `well_formed_packet` | unresolved (I3), `version_in_use` `self_reported` |
| P17 | confirmation asked, the server says r10 | unresolved (I7), `well_formed_packet` | unresolved (I3), `interpretation_pin` (c-1) |
| A01 | an attested gate whose appraisal states no max_age | unresolved (I10), `independent_observer` | unresolved (I10), `independent_observer` `no_max_age` |
| A02 | an attested gate whose evidence is older than max_age (existing vector) | unresolved (I10), `independent_observer` | unresolved (I10), `independent_observer` `appraisal_expired` |

Existing vectors whose gaps change, by (a) and (b). No outcome, invariant or blame changes, and none of them pins its gaps in `expect`. They are listed under `existing` in `expected.json`:

| Vector | Today | Expected |
|---|---|---|
| `forged-mandate--attacker-key` | `signature` `unknown_key` (i-1) | (m-1) |
| `grant-claims-issuance-after-its-key-s-end` | `signature` `key_status` (i-1) | (m-1) |
| `grant-claims-issuance-after-its-key-s-revocation` | `signature` `key_status` (i-1) | (m-1) |
| `grant-claims-issuance-before-its-key-s-start` | `signature` `key_status` (i-1) | (m-1) |
| `mandate-minted-by-host-key` | `signature` `role` (i-1) | (m-1) |
| `mandate-signed-by-a-revoked-issuer-key` | `signature` `key_status` (i-1) | (m-1) |
| `unsigned-intent` | `signature` `missing` (i-1) | (n-2) |
| delegation-continuity `self-issued-delegation` | `signature` `unknown_key` (i-1) | (d-1) |
| `attested-gate-with-evidence-older-than-its-max-age` | `independent_observer` (e-1) | cause `appraisal_expired` |

The age is taken at the call's `t`, as for an attested appraisal (12.5.3), with no clock bound: `checked_at` is the relying party's own record, and it is the call it has to cover.
