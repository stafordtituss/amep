# Typed reviews: clearances of distinct kinds (T)

Expected results first, for suite v0.3.56. **Implemented in suite v0.3.56** (spec 5.4.1): both packages now return the expected reading for every case, and the vectors are in the core suite (`typed-reviews--*`). The Today column below is the reading from before, kept in `expected.json` as `today_before`. `expected.json` has every case, with today's reading from both reference packages at v0.3.54 (b26c9ef), which agree on all 11, and the expected reading.

## The gap

Parviz Shariff (ARF) brought a procurement case to the W3C public-agent-identity list, and Michael Barbosa (DEUSPROOF) helped shape it: a purchase needs clearances of distinct kinds, finance, legal and information security, each from its own role. Issuance policies (spec 5.4.1, v0.3.51) count N reviews by role `reviewer`, so three finance reviews would satisfy a rule meant to need one of each, and a reviewer who said no couldn't be recorded at all.

## The proposal

- **Typed requirements.** A policy rule may carry `requires`, a list of `{kind, count}`. Each is met only by a cited, counted review whose `review_kind` is that kind, signed by a key whose key-set entry lists that kind in `review_kinds`. The key set is the verifier's trusted input, so a reviewer can't give itself a kind by saying so. One reviewer clears one requirement slot, so a person entitled to two kinds can't clear both (T07).
- **Denials.** A review may carry `decision`: `approved` (the default) or `denied`. A cited review recorded as `denied` is a breach, `violated` (I1), issuer, even if the others approve (T05, T06). Any other decision is `unresolved` (I7), need `review`.
- **Readings.** A missing kind is `violated` (I1), issuer, and the reason names the kind. Rules without `requires` read as in v0.3.51.

The review's own `kind` member is already `"review"`, so the review's clearance type is `review_kind`.

## Cases

| Case | What | Today | Expected |
|---|---|---|---|
| T01 | finance, legal and information security, each from its own role (Parviz Shariff) | unresolved (I7), `issuance_policy`, `malformed` | preserved |
| T02 | the information security clearance is missing | unresolved (I7), `issuance_policy`, `malformed` | violated (I1), issuer |
| T03 | an information security review from a key not entitled to that kind | unresolved (I7), `issuance_policy`, `malformed` | violated (I1), issuer |
| T04 | two finance reviews and no legal one | unresolved (I7), `issuance_policy`, `malformed` | violated (I1), issuer |
| T05 | the legal review is recorded as denied (Michael Barbosa) | unresolved (I7), `issuance_policy`, `malformed` | violated (I1), issuer |
| T06 | all three approve, and a fourth cited review is denied | unresolved (I7), `issuance_policy`, `malformed` | violated (I1), issuer |
| T07 | one reviewer entitled to two kinds clears both | unresolved (I7), `issuance_policy`, `malformed` | violated (I1), issuer |
| T08 | one reviewer entitled to two kinds clears one of them | unresolved (I7), `issuance_policy`, `malformed` | preserved |
| T09 | a review states a decision other than approved or denied | unresolved (I7), `issuance_policy`, `malformed` | unresolved (I7), `review` |
| T10 | a requirement that counts nothing is malformed | unresolved (I7), `issuance_policy`, `malformed` | unresolved (I7), `issuance_policy`, `malformed` |
| T11 | a typed review under a rule that only counts reviews | preserved | preserved |
