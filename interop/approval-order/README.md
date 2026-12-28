# Approval order: shown by someone other than the approver (O), and an effect before its approval (K)

Expected results first, for suite v0.3.49. **Implemented in suite v0.3.49** (spec 5.10 and 5.10.5): both packages now return the expected reading for O01 to O19 and K01 to K05, and the vectors are in the core suite (`approval-order--*`, and the four `approval-time--`/`approval-window--` effect cases). `expected.json` keeps the v0.3.48 reading as `today_before`; the Today columns below are that reading, except for O13b, O13c and O13r, added later, whose Today is both packages' reading at 8608f15. K06 is a recommendation only. `expected.json` has every case, with today's reading from both reference packages at suite v0.3.48 (0920ab2), which agree on all 24 implemented rows, and the expected reading.

## O: the approver's own `issued_at` is the only evidence of order

From Kai Karlstrom's and Muntaser Syed's rows on the W3C public-agent-identity list (thread "Sealed approvals before an agent acts"), with Michael Barbosa's DEUSPROOF seal model. Section 5.10 places an approval before the call by its signed `issued_at`. That time is the approver's own claim. So an approval signed after the call and dated before it reads `preserved`. Kai's row fixes the approval and its seal and moves the call after `issued_at` but before the seal: AMEP `preserved` with exact clocks declared, DEUSPROOF's `check.py` FAIL (O05 here).

The fix is opt-in. A grant asks for it with a claim member, `approval_order: "witnessed"`, strictest over the chain. Since it is a claim member, every verifier built before it fails closed on it today (Section 16: `unresolved` (I7), need `verifier_support`), so nothing deployed reads a grant that asks for witnessed order as `preserved`.

- **O1.** Under `approval_order: "witnessed"`, in an AMEP 0.3 packet, an approval the call relies on counts only if a party other than the approver and the actor shows it existed before the call. Two ways, in this order:
  - the server's verified call statement or receipt carries `approval_digest`, the complete signed approval's digest. The server saw that exact approval with the call, so it existed when the call reached the server. This needs no clock at all, and it's the stronger of the two, as Michael Barbosa put it on the list;
  - or a timestamp (5.12.8) of the **complete signed** approval's digest, from a key of neither party's operator, whose `t + accuracy` is before the call's earliest time. That is the earliest of the invocation's `t` and the `t` of every verified receipt and call statement for the call, each less its key's clock skew, so a host can't make the approval look earlier by dating the call late.
  
  Otherwise `unresolved` (I7), need `proof_of_existence`, cause `approval_order`. A seal over the unsigned body (O07, Muntaser's control) shows only that the body existed, not the signature, so it doesn't count. Where the server records the digest, a late seal changes nothing (O17).
- **O2.** A server record whose `approval_digest` names a different approval: `unresolved` (I7), need `approval`, as for the host's `approval_digest`. Not `violated`: another digest can be another approval or the same approval signed again, and the packet doesn't show which. It applies whether or not the grant asks for witnessed order (O12), but `approval_digest` on receipts and statements is new, so no earlier packet has it.
- **O3.** `approval_order` in an unversioned packet, or with a value other than `"witnessed"`: `unresolved` (I7), need `well_formed_evidence`.
- **O4.** A timestamp may omit `accuracy` (5.12.8). Then the accuracy the key set declares for that time-stamping key applies; with neither, the timestamp bounds nothing. Under O1 that gives `unresolved` (I7), need `proof_of_existence`, cause `accuracy_unknown` (O18), and a key that declares an accuracy is enough (O19). This is Michael Barbosa's note on the list: DEUSPROOF's `check.py` compares the two times with no margin, and the token states no accuracy. Today a timestamp without `accuracy` is malformed, so both read `well_formed_packet`.

- **O6.** The cause says which way the evidence fell short. `accuracy_unknown` first (O4). Then `sealed_late`: an independent seal of the complete signed approval, with a bound, but none before the call's earliest time (O03, O04, O09). That only shows nothing proves the approval came first, not that it came late. Then `wrong_object`: an independent seal in time, but of the approval's unsigned body (O07). Otherwise `approval_order` (O06, O08). Kai Karlstrom, Michael Barbosa and Xinghua Zhao all asked for this, since O04 and O07 gave the same need, cause and reason. The outcome and need don't change.

Muntaser's key-retired pair (O13, O14) reads the same with or without O: an approver key retired after the call needs proof the approval existed before the end (12.4.1), and only a seal of the complete approval gives it.

O14's gap has no `cause`, and O04's and O07's have one (now `sealed_late` and `wrong_object`, O6), because they're two rules. O14 fails 12.4.1: its key's interval ends, and nothing shows the signed approval existed before the end. 12.4.1 is checked first, so its gap, which carries no cause, is the one reported. O04 and O07 are under a key whose interval never ends, so only 5.10.5 decides them. So a `proof_of_existence` gap on an approval with no cause is the key's lifecycle, and one with `approval_order`, `accuracy_unknown`, `sealed_late` or `wrong_object` is the order rule. Xinghua Zhao pointed out the difference, reading the ten cases with Muntaser's four fields.

**Retired or compromised (O13b, O13c, O13r).** Xinghua's second point: O13 reads `preserved` because retirement is benign, and a key revoked because it was compromised must not. AMEP already tells the two apart, in the key set (12.4, 12.4.1). A key with only `revoked_at` was retired. A key with `suspect_from` was compromised from then, however late the compromise was found and `revoked_at` set. Its interval ends at `suspect_from`, so a seal counts only if it shows the approval existed before the compromise could have begun. A seal after that shows the signed approval existed, not that its approver made it. O13b (compromise from the approval's issuance, revoked after the call) reads `unresolved` (I7), need `proof_of_existence`. It isn't `violated`, since AMEP never reports `violated` on a key's timing alone, and nothing shows the approval was forged either. O13c (compromise only after the call) stays `preserved`, so a compromise doesn't void every honest approval its key signed before. O13r (a key revoked at the approval's issuance) is refused outright, cause `key_status`, and no seal brings it back. All three read this way at 8608f15, in both packages, so their outcomes need no verifier change.

**The reading names the key's end it relied on (O5).** Xinghua's point stands even where the outcome is right: O13 printed `basis: null`, so two receivers could both print `preserved` on it, one assuming the retirement was benign and one having checked. In an AMEP 0.3 packet, a result whose evaluation relied on an approval whose key's interval ends now carries `key_end: {key, reason, at}`. `at` is the end (the earliest of `exp`, `revoked_at` and `suspect_from`), and `reason` says which field gave it: `suspect_from` is `compromised`, `revoked_at` is `retired`, `exp` is `expired`. It's absent where the key has no end, and it changes no outcome, invariant, blame or gap. Expected: O13 `retired` at 20, O13b `compromised` at 5, O13c `compromised` at 15, O13r `retired` at 5. Whether a later compromise statement should change an earlier reading (held at the call against known now) and who may state a key's end are left to #242 and #239.

| Case | What | Today | Expected |
|---|---|---|---|
| O01 | sealed by an independent TSA well before the call | unresolved (I7), `verifier_support` | preserved |
| O02 | the seal's upper bound one second before the call | unresolved (I7), `verifier_support` | preserved |
| O03 | the seal's upper bound at the instant of the call | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `sealed_late` |
| O04 | the call between `issued_at` and the seal (Kai) | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `sealed_late` |
| O05 | the same, where the grant doesn't ask for it | preserved | preserved |
| O06 | no seal, no server record | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `approval_order` |
| O07 | a seal over the unsigned body only (Muntaser) | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `wrong_object` |
| O08 | a seal from a TSA of the approver's operator | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `approval_order` |
| O09 | the seal before the host's time, after the server's | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `sealed_late` |
| O10 | the server's statement records the approval's digest | unresolved (I7), `verifier_support` | preserved |
| O11 | the server's statement records another approval's digest | unresolved (I7), `verifier_support` | unresolved (I7), `approval` |
| O12 | the same, where the grant doesn't ask for the order | preserved | unresolved (I7), `approval` |
| O13 | approver key retired after the call, complete approval sealed | unresolved (I7), `verifier_support` | preserved |
| O14 | approver key retired after the call, only the body sealed | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence` |
| O13b | approver key compromised from the approval's issuance, complete approval sealed (Xinghua Zhao) | unresolved (I7), `proof_of_existence` | unresolved (I7), `proof_of_existence` |
| O13c | approver key compromised only after the call, complete approval sealed (Xinghua Zhao) | preserved | preserved |
| O13r | approver key revoked at the approval's issuance, complete approval sealed (Xinghua Zhao) | unresolved (I7), `approval` | unresolved (I7), `approval` |
| O15 | `approval_order` in an unversioned packet | preserved | unresolved (I7), `well_formed_evidence` |
| O16 | an `approval_order` other than `witnessed` | unresolved (I7), `verifier_support` | unresolved (I7), `well_formed_evidence` |
| O17 | the server records the approval's digest, and the only seal is after the call | unresolved (I7), `verifier_support` | preserved |
| O18 | a seal that states no accuracy, from a key that declares none (Michael) | unresolved (I7), `well_formed_packet` | unresolved (I7), `proof_of_existence`, `accuracy_unknown` |
| O19 | a seal that states no accuracy, from a key that declares one | unresolved (I7), `well_formed_packet` | preserved |

## K: an effect timed before its approval (#264)

stafordtituss/amep#264, Kai Karlstrom. Section 5.10 compares an approval's `issued_at`, and since v0.3.42 its `nbf`, only with the call's time. An independent receipt of an effect at 5, under an approval issued at 9 (or valid from 9), with the call at 10, reads `preserved`; a mandate's `nbf` of 9 gives `violated` (I2). The fix compares both with each effect too, on the approver's and the receipt's keys, with the clock bound of 5.12.2, as `expiry` already is: clearly before is `violated` (I8), blamed on the agent, and within the bound `unresolved` (I8), need `ordering`. K01 and K02 are Kai's cases as he wrote them. K03's and K04's expected readings pinned `need` on its own; they now use the `gaps` form the other rows use, with the same reading (Xinghua Zhao).

| Case | What | Today | Expected |
|---|---|---|---|
| K01 | issued after the effect it covers | preserved | violated (I8), agent |
| K02 | the effect before `nbf` | preserved | violated (I8), agent |
| K03 | an effect within the bound before `issued_at` | preserved | unresolved (I8), `ordering` |
| K04 | an effect within the bound before `nbf` | preserved | unresolved (I8), `ordering` |
| K05 | an effect beyond the bound after `issued_at` | preserved | preserved |
| K06 | an effect timed before its own call, no approval | preserved | recommended: unresolved (I11), `ordering`; **not implemented** |

K06 is Kai's second point. Beyond the bound between the host's key and the receipt's, one of two signed clocks is wrong and the evidence can't say which: the host may have dated the call late, or the server executed before it was asked. So I'd read it `unresolved`, not `violated` and not `preserved`, with the call's link to its effect (I11) the thing not established. It isn't implemented here, because three existing core vectors time an effect before its call, and that needs its own decision first.
