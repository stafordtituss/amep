# Anchors, floors and chain links: expected results first (proposed for v0.3.46)

This folder holds the expected results for a proposed suite v0.3.46, before any spec, package, vector or verifier change. They cover thirteen gaps:
- G1 to G5 come from sebbi.pro's anchored receipt (`interop/scitt/sebbi-anchored`, PR #242);
- G6 comes from AMEP's readings of ADAE's delegation vectors (DEL-005 and DEL-006);
- G7 comes from the independent AIRDATA witness node (`interop/airdata-witness`, PR #244);
- G8 comes from the TypeScript and Python cross-check of the MCP call-statements extension on agents-ig#31 (clarification 5);
- G9 to G11 come from AMEP's own readings of the R2, R3 and R4 probes below (R2-2, R3-1b, R4-1);
- G12 comes from AMEP's own reading of what T1 to T5, R1 to R4 and G9 to G11 still leave open (R3-1a, G10-1b, G10-4);
- G13 comes from AMEP's own reading of the two residuals G12 leaves (G12a-4, G12d-2).

`expected.json` has every case, with its result today and as proposed, the readings for the real sebbi.pro entry, the findings, and the impact on the existing suite.

**Implemented so far: G6.** Suite v0.3.46 adds the two chain-link rules (spec 5.4 and 5.5) to both reference verifiers and both packages, with 6 vectors (`vectors/*/chain-links--*`). G6-1, G6-3 and G6-4 read as proposed, and G6-2 too on the snapshot-built packet (decision 9, update). No existing vector moves. G1 to G5 and G7 to G13 are still expected results only.

## How the results were made

Each case marked `probed` was run as a throwaway packet on both reference verifiers, `packages/python` and `packages/js` (0.3.9). They were run on main (2d2f391, suite v0.3.43) and on the v0.3.44 branch (88f7e0f, PR #239). The two verifiers agreed on all 106 packets, and so did the two trees. A case marked `spec` can't be written as a packet today. The packets use test keys, and every key belongs to a different named operator. They aren't committed.

The impact scan ran every suite vector on an instrumented copy of the Python verifier, kept outside the repository, with each proposed rule switched on. G6 was applied to the results of both verifiers, which agree on every vector. G9 to G11 add members to a result and move no outcome, so their scan counts records, dropped tokens and lifecycle members over every vector with the repository's own Python verifier.

G12's 10 new packets, and the 2 it reuses, were run the same way, on both verifiers and both trees, and all of them agreed. 12a was also run on instrumented copies of the Python verifier of both trees, kept in the probe directory, with the union switched on. They give the outcomes under proposed for G12a-1 to G12a-5, and the two trees agree on all 35 G12, T and R packets. The impact scan for 12a ran every suite vector on those copies, with and without the union.

G13's 12 packets were run the same way, on both verifiers and both trees, and all of them agreed. They were also run on G12's instrumented copies, with the union switched on, which give the outcome under proposed for G13a-1 and G13a-2. Most of G13 is spec: anchors on a proof-of-stake chain, gossip reports, bonds, epoch keys and index logs can't be written as packets today. Where a packet can carry a stand-in (a gossip report as an uncited beacon, a floor requirement as a grant member, a leaf index as a token member), it shows that today's verifiers drop it without a word.

## Decisions, least sure first

**1. What an anchor's not-after bound rests on (G1).**

Bitcoin's 2-hour rule bounds a header's time from above, against when nodes accepted it. So the block was really mined no earlier than B − 7200 s. That's a firm *not-before* bound for the block. Consensus does not stop a header dated behind real time: it only has to be later than the median of the last 11 blocks. So "the digest existed by B + 7200" is a convention, not something consensus proves. The convention is Tiago Pinto's rule on the SCITT list, and OpenTimestamps' "within a few hours". The shared "held at T" rule from that thread rests on it.

The options, each with cases D1-1 to D1-4:
1. **Name the convention.** The anchor's basis names it, `header_time_convention:bitcoin`, beside `anchor_time:bitcoin:<height>`. A relying party may refuse that basis. The result is then `unresolved` (I6), need `ordering`. The consensus not-before (B − 7200) is kept apart, as `header_time_consensus:bitcoin`, and never used for "held".
2. **A quorum of time-stamp authorities.** Take n RFC 3161 tokens over the same digest, from authorities of different operators. The not-after bound is the k-th smallest t + accuracy, with k = f + 1 to tolerate f lying authorities. Tokens from one operator count once. The basis is `tsa_quorum:<k>-of-<n>`. sebbi.pro now gets tokens from three authorities (DigiCert, Sectigo and FreeTSA), so with f = 1 it's the second smallest.
3. **The tightest bound, named.** Where several instruments bound one record, the not-after bound is the tightest among those the relying party accepts, and the basis names the one that decided.
4. **The verifier's own first-seen time**, basis `verifier_observed`. It works only for live verification, and it never transfers to another verifier.

**Recommended: 2 plus 3 as the firm path, and 1 as the floor.** Option 4 is allowed for live checks only. D1-2b shows why 2 matters. Today the earliest token decides, so one backdated authority turns a call that the other two place after the withdrawal into `preserved`. With k = 2, it's outvoted. D1-2c shows the limit: two colluding authorities still win, and the basis says that the verdict trusts a quorum of 2. D1-3a shows that 3 is mostly today's behaviour already: the tightest timestamp or registration decides, and the basis names it. Anchors just aren't among the instruments yet.

For G1 itself, recommended: **1a**, a header set beside the key set and an unsigned `anchor` record. It carries 1b, accuracy from the chain profile and never from the producer, and 1c, anchors bound from above only. Case G1-4 is why 1c is needed. Read as a checkpoint, an anchor gives the withdrawal a not-before bound it doesn't have, and an action stamped at 15:40 comes out `preserved`.

**1, continued. When time-stamp authorities disagree (T1 to T5).**

The quorum outvotes one backdated token, but it throws away what the disagreement tells us, and a lying middle token can still decide (T1-3). Five more options, each with cases:
- **T1, disagreement is evidence.** Each token gives an interval, t ± its accuracy. Tokens that don't fit together mean someone lied. The bound comes only from the largest set of authorities that agree, and the result names the outliers in a finding `tsa_disagreement`, with `blame_ref`. With no agreeing set of k, it's `unresolved` (I6), need `ordering`, cause `tsa_disagreement`. One change from bare intervals: honest requests aren't made at the same instant, and tokens often carry 1 s accuracy, so two honest tokens a minute apart would be flagged. So the TSA set states a request window w, and two tokens agree when they differ by at most their two accuracies plus w (120 s in the cases).
- **T2, chained requests**, after Roughtime. The producer asks the authorities in turn, and each request's nonce is the hash of the previous token. So token i was made after token i−1, and a later link dated before an earlier one is proof that one of the pair lied (T2-2). A link whose nonce doesn't match is treated as unchained, and T1 applies (T2-3).
- **T3, beacon-salted tokens.** The stamped data is H(digest || round || value) for a fresh drand round. The token can't predate the round, so each token carries its own floor as well as its ceiling, and a token dated before its round is proof against that authority alone (T3-2, T3-3). The cases use the real round 6719754 (21:14:00Z, value 289ce382…7c65). Today a salted token matches no record, so it's ignored and the call stands on the actor's own claim (F3).
- **T4, operator and root diversity.** Authorities that chain to one root CA, or are run by one operator, count once. That needs each authority's certificate chain, held as trusted input in a TSA set beside the key set. In T4-1 three operators but two roots turn a `preserved` under the quorum into `unresolved`.
- **T5, serial monotonicity.** Where an authority states RFC 3161 `ordering` and increasing serials, two of its tokens in inverted order are proof against it. RFC 3161 only makes serials unique, so the authority has to state the order. And a packet only shows the tokens over its own records, so this needs the tokens logged, for example in the transparency service. Spec only.

All the proofs and majorities use one finding, `tsa_disagreement`, whose `evidence` says what it rests on: `intervals` is a majority, not a proof, while `chain`, `beacon` and `serial` are proofs. `expected.json` has the exact rules under `tsa_rules`.

**Recommended: a layered default.**
- T3 on every token. It closes a token made late and dated early, whoever asked for it, and it costs one beacon fetch per batch (drand publishes every 30 s). It doesn't stop a producer that salts with an old round and has one authority backdate. The honest tokens then land hours away, which T1 catches.
- T2 on the requests. It turns a backdated later link into proof, at the cost of three requests in a row instead of in parallel, using the standard RFC 3161 nonce. A colluding producer puts the liar first, and T1 catches that too.
- The quorum, k = f + 1, taken within the largest agreeing set, with T1 reporting. It needs w in the TSA set.
- T4 for the count, so k means independent domains. It needs the TSA set with certificate chains.
- T5 later, once tokens are logged.

What's left is f + 1 colluding domains (D1-2c), which the basis `tsa_quorum:<k>-of-<n>` keeps visible. sebbi.pro already gets three tokens per head, so chaining the requests and salting them with the drand round it already fetches are small changes on its side.

**1, continued. When f + 1 authorities collude (R1 to R4).**

Is that a gap? It's a residual trust assumption, not a bug. Every threshold system has one, and it can't be driven to zero. If f + 1 independent authorities collude to backdate, the quorum believes them, and the basis `tsa_quorum:<k>-of-<n>` says exactly that. What we can do is make collusion harder to pull off, detectable afterwards, and bounded in what it wins. Four options, each with cases:
- **R1, a heterogeneous quorum.** A not-after bound is firm only when instruments of two different classes agree within their stated tolerances. The classes are authorities, a chain anchor (under its named convention), a checkpoint's registration or witnessed time (5.12.11), and the relying party's own observation (live only). Each class bound b says the record was made in [b − span − w, b], where the span is the instrument's own spread and w is the class window the instrument set states. The bound is the second smallest among the classes that agree, so no class decides alone. If the classes disagree, it's `unresolved` (I6), need `ordering`, cause `instrument_disagreement`, naming the classes. So colluding authorities would also have to fool Bitcoin's header times or an independent log's witnesses. In R1-2 all three authorities say 12:00, the witnessed registration and the anchor say 17:00, and the call is caught. With one class only (R1-3), the result stands and the basis says `instrument_classes:tsa`.
- **R2, a floor the colluders don't control.** Backdating is contradicted only by a not-before bound that neither the producer nor the authorities chose. Two sources: (a) a counterparty challenge, a fresh nonce from the other party to the action (the ESP, the server, a witness) that the record commits to; (b) a causal citation, where the record commits to something that came into existence later, such as a witnessed checkpoint, or another party's record that cites it. What the call cited, it saw (5.12.7). A not-after bound below such a floor is proof, finding `tsa_disagreement` with evidence `causal` and `blame_ref` naming the tokens, and the result is `unresolved` (I6). Today (R2-2) the counterparty's floor already wins, `violated` (I6), but the three tokens that contradict it pass without a word. And a record that cites a checkpoint (R2-3) isn't read at all, so the colluding tokens decide.
- **R3, timestamp transparency and retroactive suspicion.** Authorities log every token, append-only and witnessed, as CT does, so a backdated token is auditable afterwards by anyone (R3-2, spec). Once an authority is proven to have lied (by T2, T3, T5, R2 or its log), the relying party's TSA set marks it `suspect_from`, the member the key set already has in 12.4. Its tokens from then on stop counting, and earlier verdicts that rested on it can be re-run. In R3-1, two of three collude and the result is `preserved`, with the majority naming the honest one. Re-checked after tsa-1 is marked suspect, it's `unresolved`, basis `tsa_suspect:tsa-1`. Today `suspect_from` does nothing to a timestamp, since 12.4.1 leaves instruments out, and `revoked: true` just hands the verdict to the other colluder.
- **R4, the relying party chooses the authorities.** Only authorities in the relying party's own TSA set count, and n counts set members only. A producer can't add any. Others are listed in `ignored`, cause `not_in_tsa_set`. Collusion then needs authorities the relying party picked. Today an authority the producer published in the key set counts like any other (R4-1, R4-2), and one outside the key set is dropped with nothing in the result to say so.

`expected.json` has the exact rules under `collusion_rules`.

**Recommended: R4 plus R1 as the default, R2 wherever a counterparty or a citation exists, and R3 as the long-term deterrent.** R4 costs nothing but the TSA set, which T4 already needs. R1 is the one that changes the economics: an anchor or a witnessed registration is cheap, and fooling it means fooling a different kind of party. R2 is the only one that gives proof rather than a majority, but it needs a counterparty or something to cite, so it can't be the default everywhere. R3 doesn't change a verdict on the day, but it makes lying costly, because one proof marks an authority for good and re-runs what rested on it.

Even with all four, one residual remains: collusion across every accepted class at once, with no counterparty floor. That's the authorities, the log and its witnesses (or the miners' header times) all agreeing on one early time, for a record nobody else committed to. The basis names every class the verdict rests on, so a relying party can see that too.

**2. A withdrawal stated after its own anchor (G3a).** Under `issued`, a withdrawal stated 16:00 has an anchor showing it existed by 15:00. Today the anchor lowers its not-after to 15:00, and a call at 15:30 is `violated` (I6), blamed on the agent (G3-2). The design note reads this as a contradiction, `violated` (I11) blamed on the issuer, which needs a new blame value. **Recommended: the stated time governs.** The withdrawal was made early and scheduled for 16:00, which is legitimate. So the call is `preserved`, and instruments may raise a withdrawal's not-before (backdating), never lower its not-after under `issued`. No suite vector has this shape, so either choice moves nothing.

**3. When standing starts (G4).** Today a standing status `in_force` covers every time before its `as_of`. **Recommended: 4a**, a member `from` on the status: before it, `unresolved` (I7), need `standing_start`. The key set's `standing.since` already exists, so the member is named `from`, not `since`. A declaration's `EffectiveUTC` maps to `from`, not to `as_of`. 4a moves no existing vector. 4b, a default start at the declaration's not-before bound, moves 4 vectors, 3 of them from `preserved`, because a registry's status of long-held standing would need a floor. Where 4b is used, take the safe reading: an action is covered only once the declaration is shown made by it (a not-after bound), and is shown uncovered before its floor.

**4. How far 005 reaches (G6).** A mandate's `principal` must be the `controller` of the key that signed it. Otherwise `violated` (I1), blamed on the delegator (G6-1). **Recommended: apply it only where the key set names a controller**, as Section 5.5 rule 1 already does. The design note's alternative, `unresolved` (I6), need `standing`, wherever the controller is unknown, would move 462 AMEP 0.3 vectors on main (512 on v0.3.44). How a party states standing *for* a principal, other than as its controller, is left open.

**5. Which checkpoint digest a witnessing names (G7).** Section 5.12.11 says a witnessing's `checkpoint` is the digest "without `proof` and `cosignatures`". Both verifiers (`cp_bare` and `cpBare`) and the vector generator (`bound_case`) drop only `cosignatures`. Probed: both verifiers accept only the digest with `proof`. A witnessing over the text's digest doesn't match, and the suite's witness-quorum vector turns from `preserved` into `unresolved` (I7), need `revocation_registration` (G7-1, G7-2).

**Recommended: change the code to match the text**, for every checkpoint citation:
- Cosignatures (Section 5.12.7) already sign the checkpoint without its proof, after C2SP tlog-cosignature.
- v0.3.44's `keyset_checkpoint` already drops the proof too. So AMEP would name one checkpoint one way.
- A proof isn't unique for signature schemes that aren't deterministic, so a digest that includes it is not a stable name.
- An implementation written from the text, the AIRDATA node, already does this.

A digest without the proof lets a witness sign before the log signs. But a witnessing still counts only for a checkpoint the verifier has checked against the log's key, and what it bounds is when the root existed, which commits to the record whoever signed it. So nothing gets weaker. The text should also say what `pre_checkpoint` and `post_checkpoint` name, which today it doesn't.

Moving witnessings changes 10 packets. Moving every citation changes 38 (44 on v0.3.44). No expected verdict changes once the vectors are regenerated. Changing the text to match the code moves no vector on main, but then v0.3.44's `keyset_checkpoint` would disagree, and changing it moves 2 vectors.

**6. How an anchor reaches the AMEP record (G2).** **Recommended: 2b**, `statement` on a revocation or status: the digest of the SCITT statement that is the same act. A hash path alone (2a) starts at the statement and goes up, so it never reaches the AMEP record (G2-1). 2c, a COSE revocation, is described only.

**7. Where the floor goes (G5).** **Recommended: 5a**, the beacon round and value in the MMR leaf's `ts-leaf-data`, as a contribution to the MMR draft. AMEP reads 5a, 5b and 5c alike as not-before evidence, and a beacon set holds drand's public key for its BLS signatures.

**8. Which time governs (G3).** **Recommended: 3a now, with 3b as spec text.** A registered, witnessed or anchored time is a not-after bound only. A new mode, `anchored`, takes a withdrawal to effect at its anchor. The suite's two vectors that rest on a registration's not-before move to `unresolved` (I6), need `ordering` (G3-4). 3b restores them where a checkpoint after the effect is shown not to include the revocation.

**9. Precedence for 006 (G6).** A delegation whose `parent_digest` doesn't match its parent is `unresolved` (I7), need `parent_digest`. An I1 violation still outranks a malformed parent digest. So DEL-005 is `violated` (I1), and DEL-006 is `unresolved` (I7). Both read `preserved` today. No suite vector moves: the 4 that carry `parent_digest` all match.

*Update.* The G6 probes were built from ADAE's corpus as it stood for #81, where every hop below a mutation carried a stale parent digest. Daniel fixed his generator (ADAE ead4aea), and in the snapshot of ADAE#92 nothing below a mutation is stale: every `parent_digest` binds the exact preceding envelope except DEL-006 node-1, the mutation itself. So DEL-005 is decided by I1 alone, with no malformed digest to outrank, and DEL-006 by node-1. The rule that I1 outranks a mismatched digest is kept, and pinned by a suite vector of its own. One consequence for G6-2: its probe, built from the old corpus, carries the stale digest, so under 006 it reads `unresolved` (I7), need `parent_digest`, ref node-1. Built from the snapshot, with no controller named for root-key, it reads `preserved`, as decision 4 expects.

**10. A call that ran with no effects (G8).**

The MCP call-statements extension (agents-ig#31, clarification 5, now in the TypeScript and Python SDK branches and in AMEP's `packages/mcp-evidence`) signs `completed` with `effect_count` 0 for a call that ran and had no effects. It does that only when the server knows it: the tool is registered with `readOnlyHint: true`, or the server affirmed during the call that nothing took effect. Otherwise it signs no statement. AMEP's verifier only reads `not_executed` as "nothing happened". So a completed/0 statement with no receipts leaves the outcome unknown. It holds the operation (5.8.1 rule 2) and the approval (5.10, held approvals), and the call reads `unresolved` (I7), need `receipt`. A read-only call that is fully accounted for comes out unresolved (G8a-1). Three rules, each with cases, and one line of text:
- **8a, completed/0 is a known outcome.** A verified `completed` statement with `effect_count` 0, from an observer that meets I10 (5.14 rule 5, the same test as `not_executed` for write_shared and above), says the call ran and executed nothing counted. The call is `preserved`, and its operation is done, so nothing is held. A statement signed only from the actor's own side, for a write_shared call, stays `unresolved` (I10), need `independent_observer` (G8a-2). For a read it's enough (G8a-3). An approval spent at `execution` isn't spent, since there was no effect (G8a-8). One spent at `dispatch` is spent, since the call left (G8a-7).
- **8b, the statement says how it knows.** An optional signed member `effects_basis`, graded from weakest to strongest. `declared_readonly` is the tool's registration-time declaration, `readOnlyHint: true`, which by its own name is a hint. `tool_affirmed` is the server's runtime assertion about its own work. `ledger_observed` means an effect ledger or an egress closure (5.16) shows nothing left, and it's the only proven absence. The result's basis names the grade used, `effects_basis:<value>`, so a hint never reads like proof. If the invocation declared write_shared or above and the basis is `declared_readonly`, the server's own tool declaration contradicts the call's: `violated` (I2), blamed on the server, "declared read-only, called as a write" (G8b-1). `tool_affirmed` reads as 8a (G8b-2). `ledger_observed` is weighed, not taken on its word (8d below). From the actor's side with no ledger cited, it is downgraded to `tool_affirmed`: `preserved` on a read call (G8b-7), `unresolved` (I10) on a write_shared call (G8b-6), with a finding either way. A missing basis is accepted, as today's members allow, the basis says `effects_basis:none`, and the result's reason says it's missing (G8b-4).
- **No statement is unattested.** A call that succeeded with no statement and no receipts is unattested. AMEP never infers `not_executed` from a missing statement, so the call stays held and `unresolved` (I7), need `receipt`. That's today's behaviour already, so this is text only.
- **8c, receipts beside it.** completed/0 with a receipt from the same observer is equivocation: `violated` (I11), blamed on the server, as receipts beside `not_executed` are today (5.14 rule 4). Today it's `violated` (I7), on the count (G8c-1). completed/0 from observer A beside a receipt from an independent observer B is a contradiction between observers (G8c-2).

Why completed/0 can't just be read like `not_executed`: the two differ on a retry. `not_executed` says the call never ran, so a retry of the same operation is its first execution and is allowed (G8a-6). `completed` says the call ran, so the operation is done, and a retry that takes effect is a second execution: `violated` (I2), "executed twice" (G8a-5). `effect_count` 0 only says the server counted nothing, not that the tool never ran. Read as `not_executed`, G8a-5 would come out `preserved`, the same as G8a-6, and a second execution would pass unnoticed. Today it's held instead, as `unresolved` (I7), need `held_outcome`.

What actually changes: G8a-1 to G8a-4 and the first call in each retry turn from `unresolved` into known outcomes. G8a-5 turns a held retry into an I2 violation, and G8a-8 releases an execution approval that's held today. G8a-7 doesn't change: an approval spent at `dispatch` is already spent after completed/0 today, so the retry is `violated` (I8) either way.

**Recommended: 8a and 8c now, 8b as optional.** 8a closes the gap and uses the I10 test AMEP already has. 8c keeps a completed/0 statement as answerable as a `not_executed` one. 8b adds a check that's cheap for the server, since it knows which branch it took, and it keeps a hint from passing as proof. It matches the field Brandon (Voicescape) proposed on agents-ig#31, but the extension hasn't settled it yet, so it shouldn't be required yet. The unattested line goes in either way.

**This is the bit I'm least sure about: 8c-2.** **Recommended: `violated` (I11), blamed on the server**, the statement's signer, the same as today's reading of `not_executed` beside an independent receipt (G8c-3). Then completed/0 and `not_executed` read alike whenever an independent receipt contradicts them. The alternative is `unresolved` (I7), need `effect_count`, naming both observers, on the grounds that two independent observers disagree and the verifier can't tell which one is wrong. But AMEP already makes that call for `not_executed`, and two rules for one contradiction would be harder to defend than one.

No suite vector moves under 8a, 8b or 8c, under either reading of 8c-2. Only one vector has a completed/0 statement at all, and its receipt comes from the same observer.

### 8d. Prove, downgrade or refute

An `effects_basis` claim is proven, downgraded or refuted, never taken on its word and never made worse than silence. Proven: ledger_observed that cites a ledger record (ledger_ref) signed by an observer meeting I10, covering the call's window. Downgraded: a claim that can't be proven is read at the strongest grade the packet supports (tool_affirmed, or declared_readonly when only the registration supports it), the basis records the downgrade, and a finding names it. Refuted: any independent record in the packet showing an effect in the window turns the claim into a false statement, violated (I11), blamed on its signer. Partial coverage downgrades and adds a gap naming the uncovered interval. Repeated overclaims by one signer feed the per-signer suspicion of G10, by grade.

| Case | What | Proposed |
|---|---|---|
| G8d-1 | ledger_observed citing ledger_ref to an egress closure signed by relay:crm-audit that covers the whole call window; statement signed by hook:agent-host; write_shared call. | preserved |
| G8d-2 | ledger_observed citing a ledger_ref signed by hook:agent-host itself; write_shared call. | unresolved (I10) |
| G8d-3 | ledger_observed from hook:agent-host, while relay:crm-audit's receipt in the same packet shows a write in the call window. | violated (I11) |
| G8d-4 | ledger_observed citing relay:crm-audit's egress closure that covers the window only up to 40 s before the statement's time. | unresolved (I7) |
| G8d-5 | tool_affirmed from hook:agent-host on a read call whose tool is also registered readOnlyHint: true. | preserved |
| G8d-6 | The same server signs ledger_observed without a ledger in 3 earlier packets carried in verifier state, then again here on a read call. | preserved |

Why: a fixed penalty for an unprovable claim teaches servers to leave the basis out, and a fixed upgrade lets a hint pass as proof. Weighing each claim against what the packet actually holds avoids both, and turns a disproven claim into evidence against its signer. Found while reviewing G8 with the three grades Brandon (Voicescape) proposed.

**11. What a result says about the evidence it didn't use (G9 to G11).**

The R cases turned up three gaps in AMEP itself. They're about what a result leaves out, not what it decides.
- **G9, contradictions pass silently.** In R2-2 the counterparty's nonce proves three tokens backdated. Today's verifier decides on the nonce and never mentions them (G9-1). With one liar and two honest tokens it's the same (G9-2): `violated` on the nonce, and nobody learns that tsa-1 lied.
- **G10, suspicion doesn't reach time-stamp authorities.** Section 12.4.1 leaves instruments out, so `suspect_from` on tsa-1 changes nothing (G10-1a). `revoked_at` doesn't help either. A token is placed in its key's interval by its own `t`, which is the very time in question, so a backdating authority dates itself inside its interval (G10-1b). `exp`, a `revoked_at` before the token, and `revoked: true` do drop it, but then the next-earliest token decides, and that's the other colluder (G10-1c, G10-3a).
- **G11, dropped evidence is invisible.** A token from a key outside the set, with the wrong role, with a bad signature, from a party's operator, from a revoked key, or over no record at all is dropped, and the full result is byte for byte the one without it (G11-1a to G11-1f). Neither verifier put anything in `ignored`, on either tree. A re-packager that drops an honest token is just as invisible (G11-2).

The options for G9:
- **9a, an evidence ledger.** Every record in the packet gets exactly one disposition: `used`, `ignored` with a cause, `contradicted` with a proof, or `superseded` by the record that took its place. The counts add up to the packet's records. Today's `ignored` lists only lifecycle records and approvals that verified but don't count.
- **9b, findings independent of the verdict.** A `findings` list records every contradiction the verifier detected, whatever decided, with the parties, the records and the evidence type: `causal`, `chain`, `beacon`, `serial` or `intervals`.
- **9c, portable misbehavior proofs.** A contradiction among signed records is exported as a `misbehavior_proof`: the records themselves, the rule broken and the conclusion. Anyone with the keys checks it offline, like a Certificate Transparency inconsistency proof or a slashing proof in a proof-of-stake chain. In G9-4 the five records alone prove all three authorities lied, while today's verifier only sees a call with no grant. A majority (`intervals`) is never a proof.
- **9d, tainted.** A result with findings carries `tainted: true`. It changes no outcome, but a relying party's policy can hold the verdict. In G9-3 the verdict is `preserved` while two authorities disagree with the third by five hours, and there the majority is the liar.

For G10:
- **10a, one lifecycle model** for every trusted-input set. The key set's `nbf`, `exp`, `revoked`, `revoked_at`, `suspect_from` and v0.3.44's `lifecycle_log` apply the same way to the TSA, header, beacon and witness sets. For a time instrument, `revoked_at` and `suspect_from` are read the way 12.4.1 reads them for records: a token counts only if something other than its own `t` shows it existed before the end.
- **10b, automatic suspicion from proofs.** A verifier holding a checked proof marks each named authority `suspect_from` its earliest implicated token's `t` less accuracy. A chain proof names a pair, so both are suspect until the majority or another proof tells them apart, and that stops the hand-off to the fellow colluder (G10-2). A forged proof doesn't check, so it marks nobody. A refuted `effects_basis` (8d) is a proof of the same kind against its signer.
- **10c, the quorum without the suspects.** Suspect and revoked members are left out and the quorum is recomputed over the rest, with k unchanged. If too few are left, it's `unresolved` (I6), need `ordering`, cause `quorum_short` (G10-3b). A quorum is never met by moving to the next-earliest token (G10-3a).
- **10d, verdict recall.** Results and verdict records (10.8) gain `relied_on`, one entry per instrument or key the basis rested on: `{kid, class, record, t, as}`, where `as` is `decides`, `quorum`, `floor`, `chain` or `keyset`. When an authority becomes suspect from S, a relying party re-runs every verdict with an entry for that kid and a `t` at or after S, like a product recall by lot number. Today the basis names one authority, and v0.3.44's `interval_basis` names no time-stamp authority at all (G10-4).
- **10e, a witnessed suspicion log.** Suspicion and revocation of an authority are `key_event`s on a witnessed lifecycle log, as v0.3.44 does for keys, each citing its proof. So they can't be quietly undone or backdated. v0.3.44's log can already hold an authority's `suspect_from`, but it decides nothing until 10a.

For G11:
- **11a, the ledger names every drop**, with cause `unknown_key`, `not_in_tsa_set`, `no_standing`, `malformed`, `unverifiable`, `out_of_scope`, `key_interval`, `key_suspect` or `outvoted`. `ignored` becomes the ledger's ignored entries. A malformed token still makes the whole packet malformed (G11-1g), so `malformed` is for records the spec drops rather than rejects.
- **11b, a manifest of what was received.** The result commits to every record it got, as `received`: the count and an RFC 9162 Merkle root over the sorted record digests. The producer publishes the root of what it sent, so a gateway or re-packager that drops a record shows up as a different root. In G11-2 the roots differ, 8 records against 7.
- **11c, an accounting check**, in the style of `permutation_check`. It runs every vector and checks that each record appears in the ledger exactly once. G11-3 lists what it should catch.

`expected.json` has the exact rules under `ledger_rules`, `lifecycle_rules` and `accounting_rules`.

**Recommended: 9a, 9b and 9c, then 10a, 10b, 10c and 10d, then 11a and 11b.** The costs:
- 9a is the main one. The verifier has to track what happened to every record, and results grow by one entry per record, 5,597 entries over the suite on main. 11a comes with it for free.
- 9b is cheap once T1 and R2 detect contradictions. 9c needs a new object and one offline checker per rule (causal, chain, beacon, serial). 9d is one boolean, and worth adding with 9b.
- 10a needs the TSA set, which T4 and R4 need anyway. 10b needs a store of checked proofs that outlives one packet. 10c is small. 10d adds one entry per instrument to each verdict record, and recall needs an index by kid.
- 11b is one hash per record and a root, but it only helps where the producer publishes its own root.

**Follow-ups: 10e and 11c.** 10e needs a witnessed log, and witnesses, for each TSA set, which is an operational cost, though v0.3.44's log already covers most of it. 11c is a cheap tool, but it has nothing to check until 9a lands.

What's left: a verifier can't list a record it never received. 11b only shows a drop when someone publishes what was sent.

**12. Liars only add doubt (G12).**

T1 to T5, R1 to R4 and G9 to G11 still leave three things open:
- A majority can lie. With k = f + 1, two colluders outvote one honest authority, and T1's finding names the honest one as the outlier (R3-1a, G9-3).
- Revocation can't reach a backdating authority. A token is placed in its key's interval by its own `t`, which is the time in doubt, so a `revoked_at` set after the lie never catches it (G10-1b).
- v0.3.44's `interval_basis` leaves time-stamp authorities out entirely, and G10's `relied_on` now overlaps it. It also leaves out the withdrawal's signer, `sag-ctr`, though the basis names it (G12e-1).

Five options, each with cases:
- **12a, union, not quorum.** For each ordering question, an event's interval is the union of the intervals that the accepted instruments give it. A not-after bound is the latest accepted one, and a not-before bound is the earliest. An order is decided only when the two intervals are disjoint. Backdating then needs every accepted authority to collude: 1-of-n honesty for safety, against f + 1 of n under the quorum. A liar in either direction can only widen an interval, so a verdict moves toward `unresolved`, never to a wrong one. The basis says `tsa_union:1-of-3`, which means the verdict holds if any one of the three is honest. The cost is liveness: one faulty authority can push a result to `unresolved`.
- **12b, findings name partitions, not outliers.** A disagreement finding reports the groups that disagree, `{tsa-1, tsa-2}` against `{tsa-3}`, and blames no one. Blame comes only from proofs: chain, beacon, causal, serial, and 12d's epoch. A partition never makes a `misbehavior_proof` and never marks anyone suspect (10b).
- **12c, token existence before revocation.** This is 12.4.1 applied to instruments. A token counts for a time before its authority's `revoked_at` or `suspect_from` only if the token itself is shown to exist before then: by an anchor, by inclusion in a witnessed log (R3's token log), by a citation from another party's record, or by another authority's token over it. Without that, it's `ignored`, cause `token_existence`, and where it would have decided, `unresolved` (I6), need `token_existence`.
- **12d, forward-secure epochs.** An authority signs with a short-lived epoch key, for example one per hour, published and anchored before its epoch starts. At the end of each epoch it signs a witnessed `key_destroyed` statement that seals the epoch's token log, with its size and root, and each token carries its index in that log. A token dated inside a sealed epoch that isn't in the seal is proof of a retained key, finding `epoch_key_retained`. So backdating past the current epoch needs a key the authority swore it destroyed, and that's provable. Without a retained key, a lie reaches back at most one epoch.
- **12e, one list.** v0.3.44's `interval_basis` folds into `relied_on`: one entry per record or instrument the result rested on, `{kid, class, record, t, as, interval_basis}`. `interval_basis` becomes a derived view over the entries for the chain, the call and its receipts, which is 12.4.2 rule 8's scope, so it reads exactly as on v0.3.44. Time-stamp authorities and the withdrawal's signer then appear with their class.

What the cases show:
- G12a-1 is R3-1a. The union runs to tsa-3's honest 17:00:10, so the call is `unresolved` instead of `preserved` on the colluders. In G12a-1b the call really was at 14:00, before the withdrawal, and it's `preserved` on the honest bound. With three honest authorities (G12a-2) the verdict is the quorum's.
- G12a-3 is the price. It's G12a-1's mirror, two tokens early and one late, and nothing in either packet says whether two authorities lied early or one lied late. The quorum is right in G12a-3 and wrong in G12a-1. The union refuses to decide either, and that's the safe direction.
- G12a-4 is the residual. All three collude, the packet is byte for byte G12a-2's, and the call is `preserved`, wrongly. G12a-5 shows what catches it: R1-2's anchor is a fourth instrument, and the union takes its bound with no class rule at all.
- G12b-1 is R3-1a's finding as partitions, so the honest authority isn't labelled.
- G12c-1 and G12c-2 read byte for byte the same today: a token minted after its authority's revocation and dated back, and an honest one logged at 12:10. Under 12c the first doesn't count and the second does. G12c-1b is G10-1b fixed.
- G12d-1 and G12d-2 are the same packet too. The seal is what tells them apart, and it can't be written today.
- G12e-1 is G10-4's packet, with every key the result rested on in one list.

Two limits. A `revoked_at` set when a lie is found catches only tokens minted after it. A token minted at the time of the lie, and logged then, does exist before `revoked_at`. What reaches it is `suspect_from` set from a proof (10b), at the earliest implicated token's `t` less accuracy. And recall gets simpler under 12a: dropping a liar can only tighten a union, so a decided verdict needs re-running only when every authority in its union is suspect.

`expected.json` has the exact rules under `union_rules`, `partition_rules`, `existence_rules` and `epoch_rules`.

**Recommended: 12a and 12b as the new default, then 12c with 12e now, and 12d as a follow-up.**
- 12a supersedes the quorum, and decision 1's tightest bound, for not-after bounds from instruments. The quorum stays only as a liveness fallback that a relying party opts into, with `tsa_quorum:<k>-of-<n>` in the basis and the partition finding kept. T1's agreeing sets and R1's classes become what the findings report, not what decides.
- 12b comes with 12a. Once a majority doesn't decide, it shouldn't blame either.
- 12c closes G10-1b for every lifecycle set, using proofs AMEP already reads for records. 12e is small and keeps every pinned `interval_basis`.
- 12d needs epoch keys and sealed token logs at each authority, so it waits until tokens are logged (T5, R3).

What's left, plainly: every accepted authority colluding, with no other instrument and no counterparty floor, or a `key_destroyed` statement that is false. Destruction is attested, not provable: a key copied before the statement can't be caught until one of its tokens surfaces. The basis names what the verdict trusted in both cases.

**13. When every authority colludes, and keys that can't be quietly kept (G13).**

G12 leaves two things open. (A) Every accepted time instrument colluding at once, with no counterparty floor (G12a-4). (B) A false `key_destroyed` statement under 12d's epochs: a key copied before the statement can't be caught until one of its tokens surfaces (G12d-2).

First, the floor. No evidence system can go below collusion of every party that could testify: the instruments, the counterparty, and the relying party's own instruments. Below that, there's no independent witness to the past left to ask. So the aim for A isn't to close it. It's to put more parties, and different kinds of party, inside "every", and to make the relying party one of them where it can.

For A, five options, each with cases:
- **13a, the relying party in the set.** A relying party may put its own instrument in its accepted set: its own log, witness or time-stamp authority. Under 12a's union, total collusion then has to include the relying party itself. In G13a-1 the three colluders from G12a-4 are joined by tsa-rp, which stamped the call at 17:00:11 when the relying party first saw it, and the call is `unresolved` instead of wrongly `preserved`. The basis says `rp_instrument:tsa-rp`. The limit: it only works for records the relying party saw at the time. In G13a-2 it never stamped the record, the basis says `rp_instrument:none`, and the verdict is still G12a-4's. And for any other relying party, tsa-rp is just one more authority (G13a-3).
- **13b, consensus-time anchors.** An anchor in a finalized proof-of-stake chain gives a not-after bound set by consensus. An Ethereum beacon-chain slot's time is fixed by genesis + slot x 12 s, and changing a finalized block needs a third of the stake to be slashed. So the collusion cost is economic and public, unlike Bitcoin's header-time convention (decision 1). The record is `{kind: anchor, chain, slot, block_root, digest_path, finality}`, where `finality` references a finality proof. The basis names what it rests on, `anchor_time:ethereum:<slot>` and `finality:ethereum`. A block that isn't finalized is `ignored`, cause `not_final` (G13b-2). G13b-3 is G12a-4 with a finalized anchor at 17:00:24, and it's caught.
- **13c, token gossip.** Verifiers and relying parties publish the token digests they've seen, each with their own signed local time, as CT gossip does. A colluding set that backdates then has to hide the token from every gossiping party that saw it later than it claims. A report seen before a token's claimed time is a contradiction between two signed records, so it's a G9c proof, naming the pair (G13c-2). A report seen much later is only a finding, `late_first_seen`, since an honest token can just travel slowly (G13c-1). Gossip of a token log's checkpoint is stronger: it's G13h-3's proof with one more holder of the frontier (G13c-3).
- **13d, slashable bonds.** An authority posts a bond that a checked misbehavior proof (G9c) can claim. AMEP doesn't run the market. It only states that its proofs are self-contained and check offline with the keys, so they're slash-ready. An intervals finding is never claimable (G13d-1).
- **13e, a counterparty floor required for high-impact calls.** A grant may require R2's counterparty challenge for calls of a stated class or value: `floor_required {counterparty_challenge: {risk_at_least | class | value_at_least}}`. A call in scope with no nonce is `unresolved` (I7), need `counterparty_challenge` (G13e-1). With one, even total instrument collusion can't backdate below the counterparty's fresh nonce (G13e-2), and the basis says `floor_required:met`. The residual becomes collusion between the instruments and the counterparty (G13e-4).

For B, three options, each with cases:
- **13f, hardware-attested epoch keys.** The epoch key is generated in an HSM or TEE that attests it can't be exported and is erased at the epoch's end. Trust moves from the authority's word to the vendor's attestation root, named in the basis as `hw_attestation:<vendor>` (G13f-1). Without a valid attestation it falls back to 12d (G13f-2).
- **13g, threshold epoch keys.** The epoch key is split across n independent operators, with threshold signatures such as FROST. Keeping a usable key needs t of them to keep their shares, so B reduces to A's collusion among independent parties (G13g-1). Shares count by domain, as authorities do under T4 (G13g-2).
- **13h, index-time binding with stateful hash-based signatures.** The authority signs with XMSS or LMS (RFC 8391, RFC 8554). Each signature uses a one-time leaf index that only grows, and the authority logs every index with its token in a witnessed log (R3), densely, with no gaps. A backdated token then has two choices, and both get caught. It can reuse an index, which puts two messages under one one-time key: a public, self-contained proof (G13h-2). Or it can use an index not yet logged at its claimed time, which the witnessed log contradicts (G13h-3). So backdating becomes detectable from public records without trusting any destruction claim. A gap in the indices is a finding, not a proof, and tokens dated in the gap's span don't count until it's explained (G13h-4), since a gap is exactly the slot a later backdated token would use.

What the probes show today: none of this is read. tsa-rp's token, two gossip reports, a grant's `floor_required` and a reused `index` each leave the full result byte for byte the same as without them, on both verifiers and both trees. G13e-2 is R2-2: the floor wins and the three lying tokens pass over without a word.

`expected.json` has the exact rules under `total_collusion_rules` and `key_destruction_rules`.

**Decided by the maintainer: 13h for B, and 13a plus 13e for high-impact calls.**
- 13h is the strongest answer to B. It doesn't ask anyone to believe a key was destroyed. It turns the key's own state into a sequence anyone can check, and a reused leaf in XMSS or LMS also leaks enough to forge under it, so an authority can't keep doing it quietly. What it trusts is that the authority and every witness of its index log don't all collude, which is A again. The cost is stateful signing, which needs care on failover, since an accidental reuse reads as misbehavior. That's the right reading: the key's state is broken either way.
- 13a plus 13e for high-impact calls. 13a costs the relying party one instrument it runs itself, and 13e costs one nonce from the counterparty. Together they put the relying party and the counterparty inside "every", which is as far down as evidence goes.

**Optional:** 13b, as an extra instrument class whose collusion cost is public; and 13f and 13g, where an authority can't use stateful signatures. **Follow-ups:** 13c and 13d, which need an ecosystem (gossiping verifiers, a bond market) rather than a spec change.

What's left, plainly: every party that could testify colluding at once, the instruments, the counterparty and, where it saw the record, the relying party's own instrument. Under 13h, add every witness of the authority's index log. That's the floor, and the basis names every party a verdict rests on, so a relying party can see how close to it a verdict sits.

## Cases

| Case | Option | Today | Proposed | |
|---|---|---|---|---|
| G1-1 | 1a, 1b | `unresolved` (I7), malformed: accuracy 7200 | `violated` (I6), on the stated time | probed |
| G1-2 | shifted timestamp | `violated` (I6) | the same | probed |
| G1-3 | 1a, grant `registered` | `unresolved` (I7), need `revocation_registration`; `anchors` not read | the same; under `anchored`, `violated` (I6), basis `anchor_time`, `header_time_convention` | probed |
| G1-4 | 1c, 3a | `preserved`, basis `log_time_honest` | `unresolved` (I6), need `ordering` | probed |
| D1-1a | 1, anchor 7200 s before | `preserved`, basis `timestamp_honest:btc-anchor-adapter` | `preserved`, basis `anchor_time`, `header_time_convention`; refused: `unresolved` (I6) | probed |
| D1-1b | 1, anchor within 7200 s | `unresolved` (I6), need `ordering` | the same | probed |
| D1-1c | 1, consensus not-before | none | `header_time_consensus:bitcoin`, never for "held" | spec |
| D1-2a | 2, three agree | `preserved`, basis one authority | `preserved`, basis `tsa_quorum:2-of-3` | probed |
| D1-2b | 2, one backdated | `preserved`, on the backdated token | `unresolved` (I6), need `ordering` | probed |
| D1-2c | 2, two collude | `preserved` | `preserved`, basis `tsa_quorum:2-of-3` | probed |
| D1-2d | 2, one operator twice | `preserved` | `unresolved` (I6), need `ordering` | probed |
| T1-1 | T1, one outlier hours early | `preserved`, on the outlier | `unresolved` (I6), need `ordering`; `tsa_disagreement` names tsa-1 | probed |
| T1-2 | T1, two a minute apart | `preserved` | `preserved`, basis `tsa_quorum:2-of-2`, no disagreement | probed |
| T1-3 | T1, all three disjoint | `preserved`; under the quorum alone, `preserved` on the middle token | `unresolved` (I6), need `ordering`, cause `tsa_disagreement`, all three named | probed |
| T2-1 | T2, honest chain | `preserved` | `preserved`, basis `tsa_quorum:2-of-3` | probed |
| T2-2 | T2, backdated third link | `preserved`, on the backdated link | `unresolved` (I6), need `ordering`; proof against tsa-2 and tsa-3, majority names tsa-3 | probed |
| T2-3 | T2, broken link | `preserved`, on the broken link | `unresolved` (I6), need `ordering`; T1 names tsa-3 | probed |
| T3-1 | T3, honest | `preserved`, on the claim (tokens ignored) | `preserved`, basis `tsa_quorum:2-of-3` | probed |
| T3-2 | T3, backdated below the round | `preserved`, on the claim; unsalted, on the backdated token | `unresolved` (I6), need `ordering`; proof against tsa-1 | probed |
| T3-3 | T3, round from the token's future | `preserved`, on the claim | `unresolved` (I6), need `ordering`, cause `tsa_disagreement`; proof against tsa-1 | probed |
| T4-1 | T4, two of one root | `preserved`; under the quorum alone, `preserved` | `unresolved` (I6), need `ordering`, cause `tsa_disagreement` | probed |
| T5-1 | T5, inverted serials | none | proof against tsa-1, given a log of tokens and stated serial order | spec |
| R1-1 | R1, classes agree | `preserved`, on the earliest token | `preserved`, basis `witness_quorum_time`, `instrument_classes:tsa,checkpoint,anchor` | probed |
| R1-2 | R1, all three authorities collude early | `preserved`, on the colluding tokens | `unresolved` (I6), need `ordering`, cause `instrument_disagreement`, tsa the outlier | probed |
| R1-3 | R1, one class only | `preserved` | `preserved`, basis `tsa_quorum:2-of-3`, `instrument_classes:tsa` | probed |
| R1-4 | R1, the relying party's own observation | none | a class for live checks only | spec |
| R2-1 | R2a, counterparty nonce, honest tokens | `preserved` | `preserved`, basis `tsa_quorum:2-of-3`, `counterparty_challenge` | probed |
| R2-2 | R2a, tokens dated before the nonce | `violated` (I6), on the nonce, tokens passed over | `unresolved` (I6), need `ordering`; causal proof against all three | probed |
| R2-3 | R2b, cites a checkpoint from 21:30, tokens say 21:00 | `preserved`, on the tokens; the citation isn't read | `unresolved` (I6), need `ordering`; causal proof against all three | probed |
| R3-1a | R3, before suspicion | `preserved` | `preserved`, basis `tsa_quorum:2-of-3`; the majority names the honest tsa-3 | probed |
| R3-1b | R3, after tsa-1 is marked suspect | `preserved`; with `revoked`, `preserved` on tsa-2 | `unresolved` (I6), need `ordering`, basis `tsa_suspect:tsa-1` | probed |
| R3-2 | R3, a log of tokens | none | proof where t + accuracy + MMD is below a checkpoint before the token | spec |
| R4-1 | R4, a producer-supplied extra authority | `preserved`, on tsa-x | `unresolved` (I6), need `ordering`; tsa-x `ignored`, `not_in_tsa_set` | probed |
| R4-2 | R4, quorum of set members only | `preserved`, on tsa-x | `unresolved` (I6), need `ordering`; tsa-x and tsa-y `ignored` | probed |
| D1-3a, b | 3 | `preserved`, the tightest named | the same, among accepted bounds | probed |
| D1-4 | 4 | none | `verifier_observed`, live only | spec |
| G2-1 | 2a | `unresolved` (I7), need `revocation_registration` | the same | probed |
| G2-2, 3 | 2b | as G2-1; `violated` (I6) under `issued` | `violated` (I6) under `anchored` | probed |
| G2-4 | 2c | | described only | spec |
| G3-1 | 3a, `anchored` | `unresolved` (I7), need `well_formed_evidence` | `violated` (I6), basis `anchor_time`, `header_time_convention` | probed |
| G3-2 | 3a, stated after anchor | `violated` (I6), blamed on the agent | `preserved` (decision 2) | probed |
| G3-4 | 3a, two suite vectors | `preserved` | `unresolved` (I6), need `ordering` | probed, instrumented |
| G3-5 | 3b | none | `first_inclusion:<log id>` not-before | spec |
| G4-T1 to T4 | as_of = EffectiveUTC | T1 `preserved`, T2 to T4 `unresolved` (I7), need `revocation_status` | the mapping is at fault | probed |
| G4a-T1 to T4 | `from` = EffectiveUTC | `preserved` at all four | T1 `unresolved` (I7), need `standing_start`; T2 to T4 `preserved` | probed |
| G4a-…-public | `from`, relying on the public record | `preserved` at all four | T1 to T3 `standing_start`; T4 `preserved` | probed |
| G5-T1 to T4 | 4b, 5a, drand floor on the status | `preserved` at all four | 4a: unchanged; 4b: `standing_start` at all four, T1 shown by the floor | probed |
| G6-1 | DEL-005 | `preserved` | `violated` (I1), delegator | probed |
| G6-2 | DEL-005, no controller | `preserved` | `preserved` (decision 4) | probed |
| G6-3 | DEL-006 | `preserved` | `unresolved` (I7), need `parent_digest` | probed |
| G6-4 | DEL-001 | `preserved` | the same | probed |
| G7-1 | digest with proof | `preserved` | `preserved` once regenerated | probed |
| G7-2 | digest without proof | `unresolved` (I7), need `revocation_registration` | `preserved` | probed |
| G8a-1 | 8a, read, independent observer | `unresolved` (I7), need `receipt` | `preserved` | probed |
| G8a-2 | 8a, write_shared, actor's own operator | `unresolved` (I7), need `receipt` | `unresolved` (I10), need `independent_observer` | probed |
| G8a-3 | 8a, read, actor's own operator | `unresolved` (I7), need `receipt` | `preserved` | probed |
| G8a-4 | 8a, write_shared, independent observer | `unresolved` (I7), need `receipt` | `preserved` | probed |
| G8a-0 | control, `not_executed` | `preserved` | the same | probed |
| G8a-5 | 8a, retry after completed/0 takes effect | i-0 `unresolved` (I7); i-1 `unresolved` (I7), need `held_outcome` | i-0 `preserved`; i-1 `violated` (I2), agent, "executed twice" | probed |
| G8a-6 | retry after `not_executed` | both `preserved` | the same | probed |
| G8a-7 | 8a, `dispatch` approval cited again | i-0 `unresolved` (I7); i-1 `violated` (I8), agent | i-0 `preserved`; i-1 `violated` (I8), unchanged | probed |
| G8a-8 | 8a, `execution` approval cited again | i-0 `unresolved` (I7); i-1 `unresolved` (I7), need `held_outcome` | both `preserved` | probed |
| G8a-7x, 8x | controls, after `not_executed` | i-1 `violated` (I8); i-1 `preserved` | the same | probed |
| G8b-1 | 8b, write_shared, `declared_readonly` | `unresolved` (I7), need `receipt`; the member is accepted | `violated` (I2), server, "declared read-only, called as a write" | probed |
| G8b-2 | 8b, write_shared, `tool_affirmed` | `unresolved` (I7), need `receipt` | `preserved`, basis `effects_basis:tool_affirmed` | probed |
| G8b-3 | 8b, read, `declared_readonly` | `unresolved` (I7), need `receipt` | `preserved`, basis `effects_basis:declared_readonly` | probed |
| G8b-4 | 8b, no basis | `unresolved` (I7), need `receipt` | `preserved`, basis `effects_basis:none`, the reason notes it | probed |
| G8b-5 | 8b, write_shared, `ledger_observed`, independent | `unresolved` (I7), need `receipt` | `preserved`, basis `effects_basis:ledger_observed` | probed |
| G8b-6 | 8b, write_shared, `ledger_observed`, actor's own operator | `unresolved` (I7), need `receipt` | `unresolved` (I10), need `independent_observer` | probed |
| G8b-7 | 8b, read, `ledger_observed`, actor's own operator, no ledger cited | `unresolved` (I7), need `receipt` | `preserved`, read as `tool_affirmed`, finding `basis_unsupported` | probed (today) |
| G8-U | no statement, no receipt | `unresolved` (I7), need `receipt`, held | the same, read as unattested | text |
| G8c-1 | 8c, receipt from the same observer | `violated` (I7), server, on the count | `violated` (I11), server | probed |
| G8c-2 | 8c, receipt from an independent observer | `preserved` | `violated` (I11), server; alternative `unresolved` (I7), need `effect_count` | probed |
| G8c-0, 3 | controls, `not_executed` beside a receipt | `violated` (I11), server, at both | the same | probed |
| G9-1 | 9a, R2-2 | `violated` (I6), on the nonce; the three tokens appear nowhere | R2-2's verdict; ledger 6 `used`, 3 `contradicted`, proof mp-1 | probed |
| G9-2 | 9b, 9d, one token before the nonce | `violated` (I6), on the nonce; tsa-1 not mentioned | the same verdict; causal finding against tsa-1, `tainted` | probed |
| G9-3 | 9b, 9d, R3-1a | `preserved`, on tsa-1; no finding | `preserved`, basis `tsa_quorum:2-of-3`; intervals finding, tsa-3 the outlier, `tainted` | probed |
| G9-4 | 9c, the proof alone | `unresolved` (I7), need `root_mandate` | `misbehavior_proof` mp-1 checks offline, against tsa-1 to tsa-3 | probed |
| G9-5 | 9c, chain, beacon, serial | none | a proof rule for each; intervals stays a finding | spec |
| G9-6 | 9a, one authority twice | `preserved`; result identical without the second token | the same; the second token `superseded` | probed |
| G10-1a | 10a, `suspect_from` | `preserved`, on tsa-1 | `unresolved` (I6), basis `tsa_suspect:tsa-1`; tsa-1 `ignored`, `key_suspect` | probed |
| G10-1b | 10a, `revoked_at` after the lie | `preserved`, on tsa-1 | `unresolved` (I6); tsa-1 `ignored`, `key_interval` | probed |
| G10-1c, d | 10a, `exp` or `revoked_at` before the token | `preserved`, on tsa-2; the drop not mentioned | `unresolved` (I6); tsa-1 `ignored`, `key_interval` | probed |
| G10-2 | 10b, the pair suspect | `preserved`, on tsa-1 | `unresolved` (I6), need `ordering`, cause `quorum_short` | probed |
| G10-2b | 10b, from a proof | none | suspect_from set from mp-1 for each named authority | spec |
| G10-3a | 10c, tsa-1 revoked | `preserved`, on tsa-2 | `unresolved` (I6), quorum over tsa-2 and tsa-3 | probed |
| G10-3b | 10c, the pair revoked | `unresolved` (I6), need `ordering` | the same, cause `quorum_short` | probed |
| G10-4 | 10d, three agree | `preserved`, basis one authority; no authority in `interval_basis` | `relied_on` names all three, with records and times | probed |
| G10-5 | 10e | none | suspicion as a logged `key_event` citing its proof | spec |
| G11-1a | 11a, unknown key | `preserved`; result identical without the token | `ignored`, `unknown_key` | probed |
| G11-1b | 11a, wrong role | the same | `ignored`, `no_standing` | probed |
| G11-1c | 11a, bad signature | the same | `ignored`, `unverifiable` | probed |
| G11-1d | 11a, a party's operator | the same | `ignored`, `no_standing` | probed |
| G11-1e | 11a, over no record | the same | `ignored`, `out_of_scope` | probed |
| G11-1f | 11a, revoked key | the same | `ignored`, `key_interval` | probed |
| G11-1g | 11a, malformed | `unresolved` (I7), need `well_formed_packet` | the same | probed |
| G11-2 | 11b, a token dropped in transit | `preserved`; result identical | `received` root differs, 8 records against 7 | probed |
| G11-3 | 11c | none | catches unaccounted, double counted, phantom, counts, unproven, unused basis, order | spec |
| G12a-1 | 12a, R3-1a, two collude, one honest | `preserved`, on tsa-1; quorum `preserved` on the colluders | `unresolved` (I6), need `ordering`, basis `tsa_union:1-of-3` | probed, instrumented |
| G12a-1b | 12a, two collude, the honest one before the withdrawal | `preserved`, on tsa-1 | `preserved`, on the honest bound | probed, instrumented |
| G12a-2 | 12a, three honest | `preserved` | `preserved`, the same as the quorum | probed, instrumented |
| G12a-3 | 12a, one forward-dates | `preserved`, on tsa-2; quorum `preserved` | `unresolved` (I6), need `ordering`, the liveness cost | probed, instrumented |
| G12a-4 | 12a, all three collude | `preserved`; quorum `preserved` | `preserved`, still wrong: the residual | probed, instrumented |
| G12a-5 | 12a, R1-2 | `preserved`; quorum `preserved` | `unresolved` (I6), on the anchor's bound, no class rule | probed, instrumented |
| G12b-1 | 12b, R3-1a | no finding; under G9, tsa-3 the outlier | partitions `{tsa-1, tsa-2}`, `{tsa-3}`, no blame | probed |
| G12c-1 | 12c, a backdated token minted after revocation | `preserved`, on tsa-1 | `unresolved` (I6), need `token_existence` | probed |
| G12c-1b | 12c, G10-1b | `preserved`, on tsa-1 | `unresolved` (I6); tsa-1 `ignored`, `token_existence` | probed |
| G12c-2 | 12c, an honest token logged before revocation | `preserved`; result identical to G12c-1 | `preserved`, basis `token_existence` | probed |
| G12d-1 | 12d, an honest epoch token | `preserved` | `preserved`, basis `tsa_epoch` | probed (today) |
| G12d-2 | 12d, surfaces after destruction | `preserved`; the same packet as G12d-1 | `unresolved` (I6), need `token_existence`; `epoch_key_retained` against tsa-1 | probed (today) |
| G12d-3 | 12d, logged before destruction | `preserved`; result identical to G12d-1 | `preserved`, basis `token_existence` | probed |
| G12e-1 | 12e, G10-4 | `interval_basis` without tsa-1 to tsa-3 or sag-ctr | `relied_on` names all eight; `interval_basis` derived, unchanged | probed |
| G13a-1 | 13a, the relying party's own authority stamped it | `preserved`, on tsa-1; result identical to G13a-2 | `unresolved` (I6), need `ordering`, basis `tsa_union:1-of-4`, `rp_instrument:tsa-rp` | probed, instrumented |
| G13a-2 | 13a, the relying party never saw it | `preserved` | `preserved`, still wrong, basis `rp_instrument:none`: the limit | probed, instrumented |
| G13a-3 | 13a, read by another relying party | none | tsa-rp counts only if in their set | spec |
| G13b-1 | 13b, a finalized beacon-chain anchor | stand-in `preserved`, as one adapter's token | `preserved`, basis `anchor_time:ethereum:<slot>`, `finality:ethereum` | probed (today) |
| G13b-2 | 13b, not finalized | none | `ignored`, `not_final` | spec |
| G13b-3 | 13b, G12a-4 with a later finalized anchor | none | `unresolved` (I6), need `ordering`, cause `instrument_disagreement` | spec |
| G13c-1 | 13c, first seen five hours late | `preserved`; the reports dropped, result identical | `preserved`, finding `late_first_seen`, `tainted`, no proof | probed (today) |
| G13c-2 | 13c, seen before it claims | `preserved`; the report dropped, result identical | `preserved`; proof against tsa-1 and gossip-v1, `tainted` | probed (today) |
| G13c-3 | 13c, a gossiped log frontier | none | G13h-3's proof | spec |
| G13c-0 | control | `preserved` | `preserved`, G12a-4 | probed |
| G13d-1 | 13d, a bond | none | no verdict change; proofs check offline, so they're claimable | spec |
| G13e-1 | 13e, floor required, none given | `preserved`; the member ignored, result identical | `unresolved` (I7), need `counterparty_challenge` | probed (today) |
| G13e-2 | 13e, floor required, above all three tokens | `violated` (I6), on the nonce; tokens passed over | R2-2's verdict; causal proof against all three, `floor_required:met` | probed |
| G13e-3 | 13e, floor required, honest | `preserved` | `preserved`, `floor_required:met` | probed |
| G13e-4 | 13e, the counterparty colludes too | none | `preserved`, still wrong: the floor of any evidence system | spec |
| G13e-0 | control, no requirement | `preserved` | `preserved`, G12a-4 | probed |
| G13f-1 | 13f, hardware-attested epoch key | none | `preserved`, basis `hw_attestation:<vendor>` | spec |
| G13f-2 | 13f, attestation fails | none | falls back to `key_destroyed_attested` | spec |
| G13g-1 | 13g, a 3-of-5 threshold epoch key | none | `preserved`, basis `threshold_epoch:3-of-5` | spec |
| G13g-2 | 13g, four shares in one domain | none | `threshold_epoch:1-of-2` | spec |
| G13h-1 | 13h, dense indices | `preserved`; `index` ignored | `preserved`, basis `tsa_index:tsa-1` | probed (today) |
| G13h-2 | 13h, an index reused | `preserved`; result identical to G13h-1 | `unresolved` (I6); proof `index_reuse` against tsa-1 | probed (today) |
| G13h-3 | 13h, an index above the logged frontier | none | `unresolved` (I6); proof `index_frontier` against tsa-1 | spec |
| G13h-4 | 13h, a gap in the indices | none | `unresolved` (I6), cause `index_gap`; finding, no proof | spec |

## The real entry at T1 to T4

The entry is `0e84311f…3665`, the SAG-CTR Trust Declaration for BCG's ML-DSA-87 key, at sebbi.pro MMR index 11473. The times are T1 21:00, T2 21:30, T3 01:08 and T4 01:09.
- **The anchor (block 979731, B 23:08:17Z)**, under option 1: T1, T2 and T3 not established, T4 held. "Held" rests on `header_time_convention:bitcoin`. An anchor never shows "not held".
- **G4a**, with `from` 21:15:45.576Z: T1 is not covered. That rests only on the declaring party's own stated start, which withholds coverage, so it needs no trust. T2 to T4 are covered. Under a key set that relies on the public record, only T4 is.
- **The drand floor as published** (round 6719754, 21:14:00Z): T1 not held. That rests on drand's value being unpredictable (its BLS signature wasn't checked here), on sebbi.pro's chain (block 76148 links to block 76147, checked), and on sebbi.pro honestly adding the MMR leaf with chain block 76148. The leaf's `ts-leaf-data` is empty, so the leaf doesn't commit to the beacon.
- **G5a**: T1 not held, resting only on drand and sebbi.pro's receipt key.
- **G3b**: spec only. There's no MMR checkpoint of size 11473 or less, and no consistency proof.
- **The time-stamp quorum**: spec. `window.json` carries no tokens for this entry.
- **T1 to T4**: needs publishing. sebbi.pro gets tokens from three authorities per head, but none are published for this entry. For T3 the round is there already: 6719754 (21:14:00Z) is in chain block 76147, so tokens salted with it would each floor themselves at 21:14:00Z. For T4 the three authorities are three operators. Whether they're three roots needs their certificate chains, and if so, n = 3 and k = 2.
- **R1**: needs publishing. There's one not-after class only, the anchor (01:08:17Z), so T4 "held" rests on `instrument_classes:anchor`. Tokens near the registration (21:16:56Z) would agree with it, since its range runs from 21:08:17Z to 01:08:17Z, and T4 would then rest on two classes.
- **R2**: (a) needs publishing, since the declaration has no counterparty nonce. (b) The floor exists: chain block 76148 links to block 76147, which holds drand round 6719754 (21:14:00Z). So a token over the chain record that claims it existed by T1 (21:00) would be proof against that authority. It binds the chain record, not the MMR leaf (finding 2).
- **R3**: needs publishing. The tokens would need logging, for example in sebbi.pro's own MMR. No authority is suspect.
- **R4**: needs publishing. DigiCert, Sectigo and FreeTSA are sebbi.pro's choice. A relying party's TSA set with all three gives n = 3 and k = 2, and one with two of them gives n = 2.

## Findings

1. sebbi.pro's `window.json` says `not_after` 2026-12-11T23:08:17Z, "provably". That's the header time itself. Its own 7200 s rule gives 2026-12-12T01:08:17Z, and the 7200 s rests on the convention.
2. The drand floor binds sebbi.pro's chain record (beacon block 76147, registration block 76148), not the MMR leaf.
3. With no time evidence at all, an actor's own early claimed time decides under the clock rules (`d1-1-action-no-instrument`). That's outside these gaps, and noted for later.

**A reader check.** A reader flags any not-after claim that omits its instrument's accuracy, or that isn't the instrument's time plus that accuracy. `window.json` fails it on both counts.

## Impact on the existing suite

There are 925 vectors on main and 982 on v0.3.44. These would move:
- **G3a**: 2, `time-bounds--the-registration-governs--and-the-effect-came-before-it` and `time-bounds--a-witness-quorum-governs--and-the-effect-came-before-the-quorum-saw-it`, both from `preserved` to `unresolved` (I6). No vector has a withdrawal stated after its own anchor.
- **G4a**: none.
- **G4b**: 4, `the-root-grantor-s-standing-in-force-as-of-the-effect`, `an-issuer-key-that-requires-standing--with-the-registry-s-status-in-force` and `mutant-witness--a-standing-status-dated-exactly-at-the-key-set-s-since` from `preserved`, and `a-status-of-the-root-grantor-s-standing-from-before-the-effect` in its gap only.
- **G6, 006**: none.
- **G6, 005**: none on main. On v0.3.44, `standing--a-revocation-by-a-rotated-successor-key-with-the-same-controller--a27` stays `violated`, but would be decided by I1. Under the design note's reading of an unknown controller, 462 (512) vectors would move.
- **G7**: as in decision 5.
- **G8**: none, on either tree and under either reading of 8c-2. The one vector with a completed/0 statement, `call-statement-says-a-call-that-executed-was-never-dispatched`, keeps its result.
- **G9 to G11**: no outcome moves. Every vector gains a ledger, 925 on main (5,597 entries) and 982 on v0.3.44 (5,951). Today 24 (32) carry `ignored`, which lists only some records. One vector, `time--the-call-s-timestamp-is-from-the-revoker-s-own-operator`, drops a token for its operator without saying so, and gains an `ignored` entry, cause `no_standing`. No vector has a token below a floor its record commits to, so none gains a finding. No time-stamp or beacon key in `vectors/keys.json` has a lifecycle member, so G10 moves nothing.
- **G12**: no outcome moves, on either tree. Under 12a, 6 vectors have two instrument bounds on one side, all a log's own time and its witnesses' quorum time on one revocation. One of them, `time-bounds--the-issuer-s-time-is-stated-to-the-minute--so-it-may-be-later-than-the-effect`, stays `unresolved` (I6) and names `witness_quorum_time` instead of `log_time_honest` in its basis. No vector has two tokens over one record, so 12b changes no finding, and with no lifecycle member on an instrument key, 12c moves nothing. Under 12e, the 7 vectors on v0.3.44 that pin `interval_basis` keep it, and 10 gain `relied_on` entries it leaves out: 7 for a time-stamp authority, 1 for a beacon and 6 for another key the basis names.
- **G13**: none, on either tree. 24 vectors carry tokens, and none has a leaf index. No grant has `floor_required`, so 13e moves nothing; the 9 vectors with a counterparty nonce keep their reading. No vector has an anchor on a proof-of-stake chain, a gossip report or an index log, and no key in `vectors/keys.json` has a relying-party, attestation, threshold or stateful-key member.

## What sebbi.pro would need to publish

- **Decision 1**: the RFC 3161 tokens over each entry id, or over the anchored root, with the authorities' certificates. Signed tree-head times. `window.json` with `not_after` 01:08:17Z, the accuracy and the basis it rests on.
- **T2 and T3**: the three token requests made in sequence, each nonce the hash of the token before, over data salted with the drand round, published with the round and value.
- **R1 to R4**: the tokens with their authorities' names, so a relying party can match them to its own TSA set; the tokens logged with a stated MMD; and, for R1, a witnessed checkpoint or the anchor next to the tokens for each entry.
- **G2**: nothing new. The entry id is in the chain block, and the path to the anchored root is in the file. The two leaf encodings (hex text for the Bitcoin batch leaf, 32 bytes for chain-block segments) should be named next to each path.
- **G3b and G5c**: signed MMR checkpoints, witnessed or anchored, at sizes below each entry's index, with their times and consistency proofs (draft-ietf-scitt-receipts-mmr-profile-01).
- **G4**: nothing. The issuer's `EffectiveUTC`, which `window.json` already shows, maps to `from`.
- **G5a**: the drand round and value in each leaf's `ts-leaf-data`.
- **G7**: for its witness thread, witnessings that name the checkpoint without its proof.

## Credits

- Justin Dobson (sebbi.pro) built the anchored receipt, the floor and `window.json`.
- Tiago Pinto set out the anchor rule on scitt@ietf.org.
- Daniel Carredano's ADAE delegation vectors raised G6.
- Laurent Lemonnier (iSoluce) checked the anchored receipt independently.
- The TypeScript and Python cross-check of the call-statements extension on agents-ig#31 is where G8 was found.
- Brandon (Voicescape) proposed the three grades of `effects_basis` on agents-ig#31, and the rule that a missing statement is unattested.
