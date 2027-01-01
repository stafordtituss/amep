# Shared budgets across agents: Christian Munoz's four cases

Christian Munoz (Keel) proposed these four implementation-neutral cases on CoSAI WS4's guide thread, [cosai-oasis/ws4-secure-design-agentic-systems#400](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/400) (30 Dec 2026), after a back-and-forth with Sam Timothy, who argued that the allocation ledger kept by whoever owns the limit is the record that settles them, and that unused allocation comes back only when the parent records the return. Staford gave AMEP's reading of each one in the same thread. This folder turns those readings into signed packets, with the expected results committed before any of them was generated.

The setup: a parent agent holds a $100 daily budget from its organisation (mandate `m-1`). It hands agents A and B a slice each (delegations `d-A`, `d-B`). Every payment goes through the parent's gate, which signs the call, and the bank signs a receipt of what it paid. The gate also keeps the allocation ledger as signed state records (spec 10.7.1): the running total of each budget window. A verifier starts from the ledger, and where the packet carries the ledger's next record, recomputes it.

## The cases

| Case | What happens | Expected | Both verifiers |
|---|---|---|---|
| 1. Valid spending | A gets $60, spends $50. B gets $40, spends $30. | both `preserved`; the pool has $80 counted, $20 left | same |
| 2a. Over-allocated by the parent | The parent allocates $60 to each, $120 against its $100. Each spends $60. | A `preserved`; B `violated` (I2), blame `delegator`: the parent's own allocations already went past $100 | same, with `blame_ref` d-A, d-B (since suite v0.3.64; before it, blame `agent`. See findings.) |
| 2b. Past its own allocation | Allocations $60 and $40. B spends $60. | A `preserved`; B `violated` (I2), blame `agent` | same |
| 3. Missing history | The grant and both payments ($40, $30), but B's allocation and the ledger are missing. | A `unresolved` (I7), need `consistent_state`; B `unresolved` (I7), need `root_mandate` (its allocation `d-B`) | same |
| 4. Delayed reporting, two packets | A gets $60 and pays $20 at 09:30. At 09:58 the gate sends A's next call (up to the $40 A has left) and gets no answer before A drops off. The gate revokes A at 10:00. At 10:02 B, which draws on whatever is left of the pool, spends $65. | packet 1 (at the revocation): A's $20 `preserved`, the 09:58 call `unresolved` (I7), need `receipt`. Packet 2: B's $65 `unresolved` (I7), need `held_outcome`: $20 + $65 + the $40 still held for A's open call is over $100 | same |
| 4b. Reconciled | As 4, and at 10:05 the bank's receipt shows A's call paid $15 at 09:59. | all three `preserved`; A's window $35, the pool $100 | same |
| 4c. Too close to call | As 4b, but the $15 was paid at 09:59:57, inside the two clocks' 4-second bound of the 10:00 revocation | A's $15 `unresolved` (I6), need `ordering`; the rest `preserved` | same |

Case 4 is the one AMEP learned from finos/ai-governance-framework#421: a call with an unknown outcome stays counted against the period limit until its outcome is known ([this vector](../../vectors/must-reject/earlier-call-with-an-unknown-outcome-holds-the-period-limit.json)). That's Christian's split between "what can be reallocated now" and "what can be proven spent": the first stays conservative until the second is settled. In 4b A's window ends at $35, so **$25 of A's $60 can go back to the pool**, and B's $65 is exactly its $40 plus those $25. Releasing the whole $40 at 10:00 would have made the $15 available twice. Revocation isn't a refund.

## Findings

Both are closed in suite v0.3.64 (spec 7.6 rules 7 and 8). Their expected results, for five core vectors and a two-packet sequence, were committed before the code, in [`expected-overbooking.json`](expected-overbooking.json).

1. **Over-allocation wasn't a finding in AMEP, and its overspend was the agent's (case 2a).** A delegation is checked against its parent alone (I1, spec 5.5 and 7.6), never against its siblings, so two $60 slices of a $100 budget are each fine, and the overspend was blamed on the agent whose payment pushed the pool over. Now overbooking stays allowed, the way an airline sells more seats than it has, since not every slice gets spent. But when the pool does go over, and the slices the parent had out at that call (signed by the same key, or by a key the key set gives the same `controller`, as a rotated key would be; in force, not revoked before it) sum past its limit, the overspend is the delegator's, with `blame_ref` those slices. A shared `operator` isn't enough, since it says who runs a key, not whose promise the slice is. Where the slices summed within the limit, or the agent also went past its own slice, it stays the agent's. And where the pool went over but the slices that took it there can't be attributed to one delegator (another delegator's key, a key with no named controller, or a slice with no cap of its own), the overspend is still `violated` (I2), with no blame and `blame_ref` every slice out at the call (spec 7.6 rule 7, v0.3.65).
2. **A payment that read `violated` wasn't added to the carried totals.** In 2a the ledger had the pool at $60, and in 2b B's window at $0, though $120 went out in both, so a later packet would have seen $40 left in the pool. Now every amount a receipt establishes counts, whatever the call's verdict: spent money is spent. 2a and 2b carry $120 now, and packet 2 of case 4 carries B's $65 too (the pool at $85, with A's $40 still held). The `_totals` member of each row in `gen.py`'s output shows it.

## What AMEP can't express here

- **A returned allocation.** No AMEP record says "B returned $10" (case 1). The parent's limit counts spending directly, so an allocation is a cap and never a reservation, and what's left in the pool is derived from what was spent ($100 − $80). The ledger record after case 1 shows the $80.
- **Spending the parent never saw.** A hold exists only for a call the gate signed whose outcome is unknown. If A could spend without its call passing a gate that signs it, nothing in the packet says A's allocation has unreported spending, and AMEP can't hold it. Case 4 is built so the gate signed the 09:58 call; that's an assumption about the deployment, stated here rather than shown.
- **A usage reading after the revocation.** There's no member for "A's allocation, read after 10:00, used $35". What settles case 4 is the outcome of each call the gate signed under `d-A`: its receipt, or a `not_executed` statement. When the report arrived (10:05) isn't in any record either; a receipt carries the time of the payment. The delay is shown by which packet the receipt is in.
- **"At least $70 was spent" (case 3).** AMEP doesn't report a lower bound; it reports `unresolved` and names the records it needs.

## Reproduce

```
python3 -I interop/cosai-400-shared-budget/gen.py           # writes the packets and checks both verifiers
python3 -I interop/cosai-400-shared-budget/gen.py --check   # rebuilds in memory and compares with the files
```

It prints one row per packet; all 8 match since suite v0.3.64 (before it, 2a's blame didn't). The Python and JavaScript reference verifiers agree on all 8, totals included.

**Committed before the generator.** `expected.json` was committed on its own (72d1769e) before `gen.py` existed. Its SHA-256 is `64aa72a9f3cfca406743f8d02c3f2591b218a8dde488d704ffcc817c3f48b8b9`.

## Limits

- Synthetic payments and TEST keys (`keys.json`, derived deterministically; never use them for anything else).
- These are Christian's proposed worked examples, not records from Keel or any production system.
- The two reference verifiers share an author, so their agreement shows consistency, not independent review. Independent runs are welcome.

Thanks to Christian Munoz for the cases and to Sam Timothy for the ledger and return points that shaped them.
