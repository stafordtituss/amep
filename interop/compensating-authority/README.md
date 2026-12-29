# Compensating authority: one primitive, three domains

Compensating authority is the bounded right to reverse your own earlier effects after your forward authority ends, whether the grant was revoked, suspended or expired (spec 5.12.16). It came from Venkata Ramanaiah Chintha's use case for agents that change live networks, and Xinghua Zhao's run of the rule (W3C public-agent-identity, December 2026). Nothing in it is specific to networks, so the same shapes cover the three domains below:

- a grant's `restore` claim says which actions may reverse, on which resources, for how long (`window`, at most a day, with optional `targets` deadlines);
- a reversal names what it puts back (`reverses: <effect id>`), on the invocation and on its receipt;
- effects may record `target_state: {before, after}` digests, so a reversal that doesn't put the target back how it was is caught the same way for a config, a balance or a file;
- a `plan` record lists the members and their dependency edges, so partial restores and the reverse order are computed from the declared graph;
- the deadline is the earliest of the change's own `restore_window`, the plan's, the target's and the grant's, and the result's basis names the one that decided.

Each example is a suite vector, so all four reference runners check it:

| Domain | Vector | What happens | Expected |
|---|---|---|---|
| Network configuration | `compensating-authority--network--both-ends-of-a-link-rolled-back-after-the-change-agent-s-grant-was-revoked` | Two interfaces changed at 10 and 11, the grant revoked at 15, the dependent end rolled back at 18 and the other at 20, each back to its before-state | preserved, basis `restore:<effect>` and `restore_deadline:grant` |
| Payment | `compensating-authority--payment--a-refund-of-a-payment-after-the-mandate-was-revoked` | A payment at 10, the mandate revoked at 15, a refund (`payments.refund`, reversing the payment's effect) at 20, the balance back to its digest from before | preserved |
| File write | `compensating-authority--file--a-file-write-undone-after-the-grant-was-revoked` | A write at 10, the grant revoked at 15, the write undone at 20, the file's digest back to what it was | preserved |

The refusals (compromise, a later change by someone else, an effect already put back, the wrong order, past the deadline, the wrong resulting state) and the expected results for every case are in `interop/restore-after-revocation/expected.json`.

For AP2, a refund or void after an open mandate is revoked fits this shape directly: the refund reverses the payment's effect, under a `restore` that lists `payments.refund`. The AP2 importer doesn't emit it yet, because AP2 has no refund object to map.
