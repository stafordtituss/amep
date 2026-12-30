# Shared budgets across agents: Christian Munoz's four cases

Christian Munoz (Keel) proposed these four implementation-neutral cases on CoSAI WS4's guide thread, [cosai-oasis/ws4-secure-design-agentic-systems#400](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/400) (30 Dec 2026), after a back-and-forth with Sam Timothy, who argued that the allocation ledger kept by whoever owns the limit is the record that settles them, and that unused allocation comes back only when the parent records the return. Staford gave AMEP's reading of each one in the same thread. This folder turns those readings into signed packets, with the expected results committed before any of them was generated.

The setup: a parent agent holds a $100 daily budget from its organisation (mandate `m-1`). It hands agents A and B a slice each (delegations `d-A`, `d-B`). Every payment goes through the parent's gate, which signs the call, and the bank signs a receipt of what it paid. The gate also keeps the allocation ledger as signed state records (spec 10.7.1): the running total of each budget window. A verifier starts from the ledger, and where the packet carries the ledger's next record, recomputes it.

## The cases

| Case | What happens | Expected | Both verifiers |
|---|---|---|---|
| 1. Valid spending | A gets $60, spends $50. B gets $40, spends $30. | both `preserved`; the pool has $80 counted, $20 left | same |
| 2a. Over-allocated by the parent | The parent allocates $60 to each, $120 against its $100. Each spends $60. | A `preserved`; B `violated` (I2), blame `delegator`: the parent's own allocations already went past $100 | B `violated` (I2), blame **`agent`**. See findings. |
| 2b. Past its own allocation | Allocations $60 and $40. B spends $60. | A `preserved`; B `violated` (I2), blame `agent` | same |
| 3. Missing history | The grant and both payments ($40, $30), but B's allocation and the ledger are missing. | A `unresolved` (I7), need `consistent_state`; B `unresolved` (I7), need `root_mandate` (its allocation `d-B`) | same |
| 4. Delayed reporting, two packets | A gets $60 and pays $20 at 09:30. At 09:58 the gate sends A's next call (up to the $40 A has left) and gets no answer before A drops off. The gate revokes A at 10:00. At 10:02 B, which draws on whatever is left of the pool, spends $65. | packet 1 (at the revocation): A's $20 `preserved`, the 09:58 call `unresolved` (I7), need `receipt`. Packet 2: B's $65 `unresolved` (I7), need `held_outcome`: $20 + $65 + the $40 still held for A's open call is over $100 | same |
| 4b. Reconciled | As 4, and at 10:05 the bank's receipt shows A's call paid $15 at 09:59. | all three `preserved`; A's window $35, the pool $100 | same |
| 4c. Too close to call | As 4b, but the $15 was paid at 09:59:57, inside the two clocks' 4-second bound of the 10:00 revocation | A's $15 `unresolved` (I6), need `ordering`; the rest `preserved` | same |

Case 4 is the one AMEP learned from finos/ai-governance-framework#421: a call with an unknown outcome stays counted against the period limit until its outcome is known ([this vector](../../vectors/must-reject/earlier-call-with-an-unknown-outcome-holds-the-period-limit.json)). That's Christian's split between "what can be reallocated now" and "what can be proven spent": the first stays conservative until the second is settled. In 4b A's window ends at $35, so **$25 of A's $60 can go back to the pool**, and B's $65 is exactly its $40 plus those $25. Releasing the whole $40 at 10:00 would have made the $15 available twice. Revocation isn't a refund.

## Findings

1. **Over-allocation isn't a finding in AMEP (case 2a).** A delegation is checked against its parent alone (I1, spec 5.5 and 7.6), never against its siblings, so two $60 slices of a $100 budget are each fine. The overspend is caught, but where the pool's limit decides it, the blame goes to the agent whose payment pushed the total over (`agent`, as spec 10.5.1 assigns limits exceeded). The expected reading is that the parent's own signed allocations were the first record to depart. The expectation stays as written; closing this would need a rule that charges an overspend to the delegator when the delegations it signed already sum past its own limit.
2. **A payment that is `violated` isn't added to the carried totals.** In 2a the ledger the verifier returns has the pool at $60, and in 2b B's window at $0, though $120 went out in both. A later packet starting from that state would see $40 left in the pool. Whether money that moved outside authority should still count against the window is a question for the spec. The `_totals` member of each row in `gen.py`'s output shows it.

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

It prints one row per packet and exits 1 while finding 1 stands (7 of 8 rows match; 2a's blame doesn't). The Python and JavaScript reference verifiers agree on all 8, totals included.

**Committed before the generator.** `expected.json` was committed on its own (72d1769e) before `gen.py` existed. Its SHA-256 is `64aa72a9f3cfca406743f8d02c3f2591b218a8dde488d704ffcc817c3f48b8b9`.

## Limits

- Synthetic payments and TEST keys (`keys.json`, derived deterministically; never use them for anything else).
- These are Christian's proposed worked examples, not records from Keel or any production system.
- The two reference verifiers share an author, so their agreement shows consistency, not independent review. Independent runs are welcome.

Thanks to Christian Munoz for the cases and to Sam Timothy for the ledger and return points that shaped them.
