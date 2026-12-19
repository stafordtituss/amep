# MI-21: a signed "nothing yet" is not a final answer (expected results first)

From Scott Lee (HALTSEAL) on finos/ai-governance-framework#460. A provider accepts a payment batch at 10:00. At 10:01 a lookup by payment reference returns an accurate, signed answer: "no transaction has been created as of 10:01". At 10:02 another agent considers a replacement through a different payment channel. At 10:03 the queued payment posts.

The point is that a signed status snapshot isn't a final answer. Only a statement that the original submission *can no longer* create a transaction ends the first attempt. #460 took Scott's two edits in `2728597`. These cases pin what AMEP returns for each reading, before any packet is built.

**Mapping.**
- The 10:00 submission is an invocation. The posting at 10:03 is its effect receipt, from the provider as an independent observer.
- The 10:01 snapshot is the provider's signed account of a call with no outcome yet. Its AMEP form is a call statement `outcome_unknown` (Section 5.14, v0.3.21), **not** `not_executed`, because `not_executed` says nothing was or will be executed.
- A final answer ("the batch was cancelled and can no longer post") is `not_executed`.
- The replacement at 10:02 is a second invocation of the same operation (Section 5.8.1). The grant has a per-period limit of 1000.00, and each payment is 800.00. The first call's `reserve` is 800.00.

| Case | What happens | Expected | Why |
|---|---|---|---|
| s1 | Replacement at 10:02, with only the 10:01 snapshot in the record | **unresolved** (I7), gap `held_outcome` | The first attempt still holds its operation and 800.00 of the limit. The snapshot doesn't release the hold, because it isn't final |
| s2 | As s1, and the queued payment posts at 10:03 | **violated** for the replacement | The operation was executed twice (Section 5.8.1). Together with the period total (1600.00 over 1000.00, I2), the evidence now shows the double payment the hold warned about |
| s3 | The provider signs a final `not_executed` at 10:01 (batch cancelled, can't post) and the replacement runs at 10:02 | **preserved** | The hold is released. The replacement is the only payment |
| s4 | The provider signs `not_executed` at 10:01, but the payment posts at 10:03 anyway | **violated** (I7), blamed on the provider | A signed "not executed" contradicted by the provider's own receipt is an inconsistent record. The party that signed a final answer it couldn't give is responsible, not the agent that relied on it |
| s5 | As s1, but the replacement cites a fresh approval for the possible duplicate | **preserved** for the replacement's authority, with the hold still reported | An approval that passed I8 takes its effect over the limit (Section 7.6), and a human accepted the risk of paying twice. With `max_total` (pending, `interop/approval-gaps-from-hap`), the approver could cap that at 1000.00 |

**Open for #460.** Should §7 say that a provider's "nothing yet" answer is recorded as "outcome unknown", and never as "not executed"? That is the AMEP reading above. Packets and a runner follow once the expected results are agreed.
