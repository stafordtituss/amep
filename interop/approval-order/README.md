# Approval order: shown by someone other than the approver (O), and an effect before its approval (K)

Expected results first, for suite v0.3.49. **Implemented in suite v0.3.49** (spec 5.10 and 5.10.5): both packages now return the expected reading for O01 to O19 and K01 to K05, and the vectors are in the core suite (`approval-order--*`, and the four `approval-time--`/`approval-window--` effect cases). `expected.json` keeps the v0.3.48 reading as `today_before`; the Today columns below are that reading. K06 is a recommendation only. `expected.json` has every case, with today's reading from both reference packages at suite v0.3.48 (0920ab2), which agree on all 24 implemented rows, and the expected reading.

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

Muntaser's key-retired pair (O13, O14) reads the same with or without O: an approver key retired after the call needs proof the approval existed before the end (12.4.1), and only a seal of the complete approval gives it.

| Case | What | Today | Expected |
|---|---|---|---|
| O01 | sealed by an independent TSA well before the call | unresolved (I7), `verifier_support` | preserved |
| O02 | the seal's upper bound one second before the call | unresolved (I7), `verifier_support` | preserved |
| O03 | the seal's upper bound at the instant of the call | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `approval_order` |
| O04 | the call between `issued_at` and the seal (Kai) | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `approval_order` |
| O05 | the same, where the grant doesn't ask for it | preserved | preserved |
| O06 | no seal, no server record | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `approval_order` |
| O07 | a seal over the unsigned body only (Muntaser) | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `approval_order` |
| O08 | a seal from a TSA of the approver's operator | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `approval_order` |
| O09 | the seal before the host's time, after the server's | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence`, `approval_order` |
| O10 | the server's statement records the approval's digest | unresolved (I7), `verifier_support` | preserved |
| O11 | the server's statement records another approval's digest | unresolved (I7), `verifier_support` | unresolved (I7), `approval` |
| O12 | the same, where the grant doesn't ask for the order | preserved | unresolved (I7), `approval` |
| O13 | approver key retired after the call, complete approval sealed | unresolved (I7), `verifier_support` | preserved |
| O14 | approver key retired after the call, only the body sealed | unresolved (I7), `verifier_support` | unresolved (I7), `proof_of_existence` |
| O15 | `approval_order` in an unversioned packet | preserved | unresolved (I7), `well_formed_evidence` |
| O16 | an `approval_order` other than `witnessed` | unresolved (I7), `verifier_support` | unresolved (I7), `well_formed_evidence` |
| O17 | the server records the approval's digest, and the only seal is after the call | unresolved (I7), `verifier_support` | preserved |
| O18 | a seal that states no accuracy, from a key that declares none (Michael) | unresolved (I7), `well_formed_packet` | unresolved (I7), `proof_of_existence`, `accuracy_unknown` |
| O19 | a seal that states no accuracy, from a key that declares one | unresolved (I7), `well_formed_packet` | preserved |

## K: an effect timed before its approval (#264)

stafordtituss/amep#264, Kai Karlstrom. Section 5.10 compares an approval's `issued_at`, and since v0.3.42 its `nbf`, only with the call's time. An independent receipt of an effect at 5, under an approval issued at 9 (or valid from 9), with the call at 10, reads `preserved`; a mandate's `nbf` of 9 gives `violated` (I2). The fix compares both with each effect too, on the approver's and the receipt's keys, with the clock bound of 5.12.2, as `expiry` already is: clearly before is `violated` (I8), blamed on the agent, and within the bound `unresolved` (I8), need `ordering`. K01 and K02 are Kai's cases as he wrote them.

| Case | What | Today | Expected |
|---|---|---|---|
| K01 | issued after the effect it covers | preserved | violated (I8), agent |
| K02 | the effect before `nbf` | preserved | violated (I8), agent |
| K03 | an effect within the bound before `issued_at` | preserved | unresolved (I8), `ordering` |
| K04 | an effect within the bound before `nbf` | preserved | unresolved (I8), `ordering` |
| K05 | an effect beyond the bound after `issued_at` | preserved | preserved |
| K06 | an effect timed before its own call, no approval | preserved | recommended: unresolved (I11), `ordering`; **not implemented** |

K06 is Kai's second point. Beyond the bound between the host's key and the receipt's, one of two signed clocks is wrong and the evidence can't say which: the host may have dated the call late, or the server executed before it was asked. So I'd read it `unresolved`, not `violated` and not `preserved`, with the call's link to its effect (I11) the thing not established. It isn't implemented here, because three existing core vectors time an effect before its call, and that needs its own decision first.
