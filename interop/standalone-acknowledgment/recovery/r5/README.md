# r5: a retry under a new operation id (PROPOSED)

**Status: proposed.** Expected results first ([`expected.json`](expected.json)), committed before any packet, then packets that both reference verifiers check against them (see Packets below). D002-1 to D002-4 one level up ([`..`](..)) have expected results only. Nothing here changes the spec or the verifiers.

DigiTrans asked for this row in [Draft 002](https://github.com/DigiTrans-App/agent-handoff-practices/discussions/3), after finding that a guard keyed only on the operation id lets a retry with a fresh id queue the file twice. The operation rules of 5.8.1 have the same blind spot: a new operation id is a new operation. What links the retry to the first attempt is the single-use approval both cite (5.10, I8). DigiTrans is comparing three situations on its side, and the cases here follow them. Everything below is AMEP's reading, not DigiTrans's results.

## The setup

R17 queues file `sf-0042` at revision V2, carries operation `OP17`, and cites `ap-0042`, a single-use approval the buyer's principal signed for exactly that effect. The client times out, and a replacement client retries as R17-retry with operation `OP99` and the same request. J8 and J9 are the queue's signed records (receipt and call statement) for R17 and R17-retry.

r5 leaves the acknowledgment requirement out. The acknowledgment record is proposed and not in the reference verifiers yet, so this keeps r5 runnable today, and only the approval and operation rules decide.

## Cases

| Case | Situation | R17 | R17-retry |
|---|---|---|---|
| `r5a-first-took-effect--one-packet` | 1. first took effect, same approval | `preserved` | `violated` (I8), blame `agent` |
| `s5a-first-took-effect--two-packets` | 1, in two ordered packets, state carried | `preserved` | `violated` (I8), blame `agent` |
| `r5b-first-outcome-unknown--spent-at-execution` | 2. outcome unknown | `unresolved` (I7), need `receipt` | `unresolved` (I7), need `held_outcome` |
| `s5b-first-outcome-unknown--two-packets` | 2, in two ordered packets, state carried | `unresolved` (I7), need `receipt` | `unresolved` (I7), need `held_outcome` |
| `r5b-first-outcome-unknown--spent-at-dispatch` | 2, approval spent at dispatch | `unresolved` (I7), need `receipt` | `violated` (I8), blame `agent` |
| `r5b-nothing-ran--queue-says-not-executed--spent-at-execution` | 2, nothing ran, and the queue says so | `preserved` | `preserved` |
| `r5b-nothing-ran--queue-says-not-executed--spent-at-dispatch` | 2, nothing ran, approval spent at dispatch | `preserved` | `violated` (I8), blame `agent` |
| `r5c-separate-action--its-own-approval` | 3. a separate action with its own approval | `preserved` | `preserved` (as `enqueue-0043`) |
| `r5d-second-packet-alone` | the retry's packet alone, no state | (not in the packet) | `preserved` |

Every R17-retry here took effect (J9), so each row is the evidence result. Whether an execution guard would have stopped the second queue entry is a separate question, and DigiTrans reports it separately.

## One packet, two packets, and what stays unknown

- **One packet, or two packets read in order by a verifier that keeps state, give the same result.** The approval's use (or its hold) is part of the state carried forward (10.2.1), so s5a matches r5a and s5b matches r5b.
- **The second packet alone comes out `preserved` (r5d).** A stateless verifier can't see a use in a packet it never read. That's a real limit, not a pass. The fix is a verifier that keeps state, or a packet that carries the first attempt's record.
- **Without the first receipt, the first outcome stays unknown in every row.** What changes is only what the approval's terms let AMEP conclude about the retry. Spent at execution, the approval is held for R17, so the retry is held too (`held_outcome`), and nothing is charged. Spent at dispatch, R17 used it by leaving, so the retry is a second use (I8), even though R17's own outcome is still `unresolved`.
- **"Not executed" isn't "never sent".** With the queue's signed `not_executed`, an approval spent at execution was never spent, so the retry is its one use. An approval spent at dispatch was still used, because R17 reached the queue. Only `dispatched: false` would leave it unspent.

## Reissue is out of scope

r5c is two approvals for two calls with identical effects. It's the same evidence whether the principal meant a second action or reissued the approval for a retry, so AMEP gives `preserved` to both, and it can't do better from these records. Telling the two apart is an application control on the approver's side, for example reserving a business action id across reissue, as DigiTrans's SQLite run does. AMEP doesn't decide it, and these cases don't claim to.

## Packets

`generate.py` builds `keys.json` and the packets (deterministic test keys, never for anything else). `check.py` confirms that two generator runs reproduce every file byte for byte and that the Python and JavaScript reference verifiers both give the results in `expected.json`, which was committed before the packets. Each sequence runs in order through one verifier that carries its state. Run it from the repo root:

```
python3 -I interop/standalone-acknowledgment/recovery/r5/check.py
```

One thing worth knowing if you build your own packets: the approval key has to belong to the principal, not the operator of the agent's host. An approval signed by a key of the host's operator has no standing (5.10.1). The verifier lists it in the result's `ignored` member, cause `no_standing`, and judges the call as if it cited no approval. Here the mandate needs no approval for an enqueue, so a reused approval then comes out `preserved`, with the reason only in `ignored`. The first build of these packets did exactly that, and the first version of `check.py` didn't compare `ignored`, so it missed it. `check.py` now fails on any `ignored` entry a case doesn't expect.

Behind that is a real gap: a grant can't say that every call of an action needs its own approval, so a retry that cites no approval at all also comes out `preserved`. That is proposed separately, with expected results first (see the open questions).

## Open questions

- **With k12's late acknowledgment.** If R17 also had k12's acknowledgment gap, would its unresolved result still record the approval's use, so r5a stays I8? r5 leaves the acknowledgment out so this doesn't decide it. It should be checked once the acknowledgment record is implemented.
- **A signed link across reissue.** Should an approval be able to name the one it replaces (a `supersedes` member), so a verifier can tell a reissue from a second action? Nothing in the spec does this today.
