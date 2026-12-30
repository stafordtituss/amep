# Narrowing a live grant without reissuing it (A, Appendix E.15)

Expected results first, for suite v0.3.53. **Implemented in suite v0.3.53** (spec 5.12.13): both packages now return the expected reading for every case, and the vectors are in the core suite (`attenuation--*`). The Today column below is the reading from before, kept in `expected.json` as `today_before`. `expected.json` has every case, with today's reading from both reference packages at v0.3.52 (916dd28), which agree on all 16, and the expected reading.

## The gap

Jon Odalen (Weaveframe) pushed on this: the issuer sets a window or a limit and signs it into the grant, so the packet shows what the issuer declared, not whether that still fit what the business allowed at the time. Say a controller cuts a limit by email and the grant isn't reissued. The signed limit stays valid, and a call inside it still comes back `preserved`.

Appendix E.15 already lists narrowing a live hop as open. Today the only way is to revoke the hop and issue a narrower one (5.12.10), and every hop below has to be reissued too.

## The proposal

- **A signed attenuation is a partial revocation.** It names a hop, a time and claims ⊑ the hop's, signed by a party with standing to revoke that hop (5.12.5). An action that falls outside its claims is judged exactly as if the hop had been revoked at that time, with every rule that orders a revocation: the two clocks, time evidence, the hop's window, named time bounds. An action inside its claims, or before it, is unaffected.
- **The hops below inherit it.** A cut of a hop narrows every hop below it through the chain's meet, without reissuing them. A hop below was issued ⊑ the old claims, and it still is; the call is just also checked against the cut.
- **What E.15 worried about.** ⊑ stays a relation between signed grants, fixed at issue; the attenuation is a separate record ordered like a revocation, so no rule that reads claims needs its own band. Spent amounts: an attenuation can't set a risk budget or a period limit, because what was already spent has no defined accounting under a cut. It can cut actions, resources, the ceiling, the validity, and per-effect and per-call limits.
- **A status can't hide a cut.** A status may list the digests of every attenuation of its target as of its `as_of`. A fresh status that lists one the packet doesn't carry is `unresolved` (I7), need `attenuation`.
- **What an after-the-fact verifier can't see.** A cut nobody signed, like Jon's email, is invisible to AMEP or any other verifier that reads the evidence afterwards (A01). That is the job of a live check of the authority in force at the moment of the call, which is what Weaveframe does in real time. The two are complementary: a live check can refuse the call, and a signed attenuation lets anyone show afterwards that it should have been refused.

## Cases

| Case | What | Today | Expected |
|---|---|---|---|
| A01 | a limit cut by email and never signed (Jon Odalen) | preserved | preserved |
| A02 | the cut signed as an attenuation before the call (Jon Odalen) | preserved | violated (I6), agent |
| A03 | the cut signed after the effect | preserved | preserved |
| A04 | the cut within the clocks' bound of the call | preserved | unresolved (I6), `ordering` |
| A05 | a cut the call stays within | preserved | preserved |
| A06 | the resources cut to exclude the call's | preserved | violated (I6), agent |
| A07 | an attenuation that would widen the limit | preserved | unresolved (I7), `well_formed_evidence` |
| A08 | a delegation below inherits the root's cut, without being reissued | preserved | violated (I6), agent |
| A09 | the grant names a status source, and the only status predates the call (Jon Odalen) | unresolved (I7), `revocation_status` | unresolved (I7), `revocation_status` |
| A10 | a fresh status lists an attenuation the packet doesn't carry | preserved | unresolved (I7), `attenuation` |
| A11 | a fresh status lists the attenuation, and the packet carries it | preserved | violated (I6), agent |
| A12 | by a key with no standing over the grant | preserved | preserved |
| A13 | an attenuation that does not verify, which the call falls outside | preserved | unresolved (I7), `revocation_signature` |
| A14 | an attenuation in an unversioned packet | preserved | preserved |
| A15 | an attenuation with a per-period limit | preserved | unresolved (I7), `well_formed_evidence` |
| A16 | the cut between the call and its effect | preserved | violated (I6), server |
