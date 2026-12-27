# approval_args: argument binding that fails closed in older verifiers (X)

Expected results first, for suite v0.3.54. **Implemented in suite v0.3.54** (spec 5.10.6): both packages now return the expected reading for every case, and the vectors are in the core suite (`approval-args-bound--*`). The Today column below is the reading from before, kept in `expected.json` as `today_before`. `expected.json` has every case, with today's reading from both reference packages at v0.3.53 (81669cb), which agree on all 8, and the expected reading.

## The gap

Spec 5.10.4 (v0.3.48) lets an approval bind the call's arguments with `args_digest`, from SendGuard's edited-body case (S02: an approval of the $99 body, and the $129 body sent). But Sokos Lee pointed out on #238 that a verifier built before v0.3.48 doesn't know `args_digest`, ignores it, and reads S02 as `preserved`. A `crit` list doesn't fix that, because old verifiers ignore `crit` too.

## The proposal

Use what deployed verifiers already refuse. Section 16 makes an unknown claim member fail closed in an AMEP 0.3 packet (`unresolved` (I7), need `verifier_support`), which v0.3.49 relied on for `approval_order`. So a grant that needs argument binding says so in its claims:

- **`approval_args: "bound"`**, strictest over the chain, AMEP 0.3 only. Every verifier before this change reads every call under such a grant as `unresolved`, `verifier_support` (the Today column), never `preserved`.
- Under it, an approval without `args_digest` doesn't cover the call: `unresolved` (I7), need `args_digest`, `ref` the approval, `cause` `approval_unbound`. Not `violated`: the approval doesn't say the arguments were different, only that it binds none, and the grant asked for one that does.
- Everything 5.10.4 already says holds under it, S02 included (`violated` (I8), agent).
- In an unversioned packet, or with another value: `unresolved` (I7), need `well_formed_evidence`. (Unknown claim members are ignored in unversioned packets, which is why X06 reads `preserved` today.)
- A relying party can also check which verifier build a verdict record names (`interop/verdict-record`), so a `preserved` from a build that predates 5.10.4 can be told apart.

A grant without the member reads exactly as today (X08, and the S rows of `interop/dispatch-conditions`).

## Cases

| Case | What | Today | Expected |
|---|---|---|---|
| X01 | the approval, the call and the server carry one args_digest | unresolved (I7), `verifier_support` | preserved |
| X02 | the approval carries no args_digest (Sokos Lee) | unresolved (I7), `verifier_support` | unresolved (I7), `args_digest`, `approval_unbound` |
| X03 | an approval without args_digest, and edited arguments sent | unresolved (I7), `verifier_support` | unresolved (I7), `args_digest`, `approval_unbound` |
| X04 | edited arguments sent under the approval of the unedited ones (S02, Sokos Lee) | unresolved (I7), `verifier_support` | violated (I8), agent |
| X05 | the approval binds the arguments, and the call carries no args_digest | unresolved (I7), `verifier_support` | unresolved (I7), `args_digest` |
| X06 | approval_args in an unversioned packet | preserved | unresolved (I7), `well_formed_evidence` |
| X07 | an approval_args other than bound | unresolved (I7), `verifier_support` | unresolved (I7), `well_formed_evidence` |
| X08 | a grant that doesn't ask for it, and an approval without args_digest | preserved | preserved |
