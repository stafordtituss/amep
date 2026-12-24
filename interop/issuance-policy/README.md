# An organisation's own rule for setting a grant's limits (P)

Expected results first, for suite v0.3.51. **Implemented in suite v0.3.51** (spec 5.4.1): both packages now return the expected reading for all 21 cases, and the vectors are in the core suite (`issuance-policy--*`). The Today column below is the v0.3.49 reading, kept in `expected.json` as `today_before`. `expected.json` has every case, with today's reading from both reference packages at suite v0.3.49 (ebdb334), which agree on all 21, and the expected reading.

## The gap

Rachel Kimber (Full Circle Impact) put it this way: individual competence and procedural compliance do not establish organizational governance competence, and accountability lands on the individual. AMEP already checks two things about who set a grant's limits. Section 5.12.4 (v0.3.18) checks the principal's standing, and Section 5.4 (v0.3.46) checks that the key that signed the root mandate is controlled by its principal. Neither says whether the organisation followed its own declared process for setting a parameter, such as "a budget above 150 needs a second person's review, with a rationale". So a grant set by the right person, against the organisation's own rule, reads `preserved`, and no blame value can land on the issuer.

AMEP doesn't judge whether a number is wise. It checks only whether the organisation followed its own signed rule.

## The proposal

- **The policy is bound by the key set.** The key-set entry of the key that signs root mandates names `issuance_policy`, the digest of a signed `issuance_policy` record (new kind, role `policy`, signed by a key of the organisation, the mandate's principal). The issuer can't avoid it by not citing it. The packet carries it in `issuance_policies`.
- **Rules and maxima.** A rule applies when the grant has a budget above a threshold (or none), a limit in a unit above an amount, or an action or resource matching a listed pattern. It requires a number of reviews by distinct reviewers the policy names, and optionally a rationale. Maxima are hard ceilings: no review lifts them.
- **Reviews are signed, and cited by the issuer.** A `review` (new kind, role `reviewer`) signs the mandate's body (without `proof` and `reviewed_by`) and the policy's digest, with an optional `rationale_digest`. The mandate cites each review it relied on, by digest, in `reviewed_by`. The reviewer must be named by the policy, and must be neither the issuer (`issuer`) nor the controller of the signing key.
- **Readings, in an AMEP 0.3 packet.** A breach: `violated` (I1), blame `issuer` (new). The agent is never blamed for it. A bound policy that is missing, malformed or wrongly signed: `unresolved` (I7), need `issuance_policy`, with a cause. A cited review the packet doesn't carry, or that doesn't verify, where the rest fall short: `unresolved` (I7), need `review`. Satisfied, or no rule applies: `preserved`. No policy bound: unchanged.

Because the mandate itself lists the reviews it relied on, only the issuer's own signed record can decide a breach. A packet assembler that drops a review gets `unresolved`, not a false `violated` on the issuer.

Rachel's paired case is P01 to P03: the same action and the same execution records, and three different issuances. A limit set by someone without standing (P01) is the existing 5.4 violation, blamed on the delegator. The right person, where the policy requires a review and there is none (P02), is the new `violated`, blamed on the issuer. The same with a review and a rationale (P03) is `preserved`.

## Cases

| Case | What | Today | Expected |
|---|---|---|---|
| P01 | a limit set by a key of someone without standing for the organisation (Rachel Kimber, case 1) | violated (I1), delegator | violated (I1), delegator |
| P02 | the right key, a budget the policy says needs a review, and none (Rachel Kimber, case 2) | preserved | violated (I1), issuer |
| P03 | the right key, reviewed with a rationale (Rachel Kimber, case 3) | preserved | preserved |
| P04 | a budget below the policy's threshold, with no review | preserved | preserved |
| P05 | reviewed, but without the rationale the rule requires | preserved | violated (I1), issuer |
| P06 | a listed action that needs two reviews, with one | preserved | violated (I1), issuer |
| P07 | two reviews by one reviewer's two keys, where two reviewers are needed | preserved | violated (I1), issuer |
| P08 | two reviews by two reviewers, where two are needed | preserved | preserved |
| P09 | the only review is by the person who set the limit | preserved | violated (I1), issuer |
| P10 | the only review is by someone the policy doesn't name as a reviewer | preserved | violated (I1), issuer |
| P11 | a budget over the organisation's maximum, even reviewed | preserved | violated (I1), issuer |
| P12 | a grant that sets no budget, where the policy has a maximum | preserved | violated (I1), issuer |
| P13 | a per-call limit over the policy's threshold, with no review | preserved | violated (I1), issuer |
| P14 | the key set binds a policy the packet doesn't carry | preserved | unresolved (I7), `issuance_policy`, `not_shown` |
| P15 | the policy is signed by another organisation's key | preserved | unresolved (I7), `issuance_policy`, `signature` |
| P16 | a policy rule that requires nothing is malformed | preserved | unresolved (I7), `issuance_policy`, `malformed` |
| P17 | the mandate cites a review the packet doesn't carry | preserved | unresolved (I7), `review` |
| P18 | the cited review is of another mandate | preserved | violated (I1), issuer |
| P19 | a key that binds no policy, and no review | preserved | preserved |
| P20 | reviewed_by in an unversioned packet | preserved | unresolved (I7), `well_formed_evidence` |
| P21 | a bound policy in an unversioned packet, with no review | preserved | preserved |

## What it doesn't do

Deployed verifiers ignore key-set members they don't know, and the new packet members, so P doesn't fail closed in them, like S (v0.3.48). A verifier from before v0.3.51 reads P02 as `preserved`. And a rule that nobody signed is invisible to any after-the-fact verifier.
