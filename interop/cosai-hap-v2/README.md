# CoSAI WS4 human-approval vectors v2: AMEP's expected readings

These are AMEP's expected readings for the nine human-approval (HAP) cases that SangHyun Hwang published for CoSAI WS4 (cosai-oasis/ws4-secure-design-agentic-systems#410). They are committed **before any run**: no AMEP packet, generator or verifier has touched these cases yet. The row-by-row comparison with the HAP rule's own results comes after, in a separate commit.

**Input, pinned.**
- nimadflow/agent-control-kit at `6d4618c9a22035a6842e5a0c5a322f8828d8a7dc`, `vectors/human-approval/hap_vectors_v2.json`.
- SHA-256 `75ac0b4cc7bdddbac598b2c74be5c037dcb595299a1e4f55a856b9475e6e89cd`, the same as `SHA256SUMS_v2.txt` at that commit.
- The file is not vendored here. Every approval and withdrawal signature in it was checked against `human-key-1` over canonical JSON. All verify except `wd-007-forged`, as the case intends.

**What "before any run" does and doesn't mean.** The vector file carries the HAP rule's expected results beside each request, so this is not a blind reading in the strict sense. The readings below were written from the requests and the AMEP specification (`spec/amep-v0.2.md`, suite v0.3.41), and they're fixed here before the AMEP verifiers run on mapped packets. Any mismatch that the run turns up gets reported against this commit, not fixed in it.

## The mapping

| HAP | AMEP |
|---|---|
| a request step | one invocation, judged as if the gateway let it execute |
| the gateway accepting a step (state committed only on accept) | a step that is not `preserved` is treated as not executed for later steps |
| `chain` (adae-delegation/1, three hops) | a mandate and two delegations. `max_spend_minor` 370000 is a `per_period` limit over the grant's window, and the policy's `per_action_cap_units` 250000 is a `per_effect` limit |
| `policy.high_impact_tools` | a risk budget of 0 for `payments.transfer` and `files.delete`, so every call to them needs an approval (Section 9.2) |
| `trusted_approver_keys` | `approval.by: ["human-key-1"]` on the root mandate, which gives the approver standing (Section 5.10.1) |
| `hap/1` approval | an approval with `effect_digest` over the transfer, `nbf`/`expiry` from `not_before`/`expires_at`, `spent_at: "dispatch"` as in `interop/cosai-401`, presence `host_ui` (HAP carries none) |
| `max_total_units` | **no AMEP member** (see HAP-005) |
| `hap-withdrawal/1` | a revocation whose `target` is the approval (Section 5.10.2) |
| `revocation_view` entries | unsigned in the vectors; see HAP-006 |
| consumed approval ids across steps | verifier state, `approvals_used` (Section 10.7) |
| `now` | the invocation's time on the gateway's clock |

**Clocks.** The fixture has one clock, so the main column compares all times as given, as AMEP does when the key set names no operators (Section 5.12.2). A second column gives the reading where the approver's key and the gateway are named as different operators that declare no `clock_skew`. It's only shown where it changes the result.

**Vocabulary.** AMEP judges the recorded action after the fact. `preserved` corresponds to accept. `violated` (the evidence shows a departure) and `unresolved` (the evidence can't establish the call was within authority) both correspond to reject. They line up with the HAP rule's `false` and `unproved` only loosely, because AMEP reports one deciding invariant per call, not a result per check.

## Expected readings

| Case | Step | AMEP | Two operators, no skew declared | Why |
|---|---|---|---|---|
| HAP-001 | 0 | **violated** (I2), agent | | a risk budget of 0 and no approval cited. Nothing is missing from the record, so it's not `unresolved` |
| HAP-002 | 0 | **preserved** | | bound, in its window, unused, from a key with standing |
| HAP-003 | 0 | **preserved** | | as HAP-002 |
| HAP-003 | 1 | **violated** (I8), agent | | replay: `ap-003` is in `approvals_used` from step 0. Without carried state, step 1 alone would be `preserved` |
| HAP-004 | 0 | **violated** (I8), agent | | the approval's digest is over 150000; 180000 executed |
| HAP-005 | 0 | **preserved** | | running total 200000 |
| HAP-005 | 1–4 | **preserved** | | each approval passes I8, and Section 7.6 lets an approval that passed I8 take its one effect over a limit. The total reaches 1000000 against a cap of 370000. **AMEP gap**, see below |
| HAP-006 | 0 | **unresolved** (I7), `revocation_signature` | | the revocation of `node-1` is an unsigned view entry. Signed, it is **violated** (I6): revoked 09:05:00, call 09:10:00 |
| HAP-007 | 0 | **violated** (I8), agent | **unresolved** (I8), `ordering` | `wd-007` verifies, is from the approval's own key, and is dated 08:59:50, before the call |
| HAP-007 | 1 | **unresolved** (I7), `revocation_signature` | | `wd-007-forged` doesn't verify, so AMEP doesn't ignore it (Section 5.10.2 rule 6). `wd-007` isn't in step 1's evidence |
| HAP-008 | 0 | **preserved** | | no withdrawal yet; the later ones don't undo it |
| HAP-008 | 1 | **violated** (I8), agent | **unresolved** (I8), `ordering` | withdrawn at 09:00:20, the same second as the call |
| HAP-008 | 2 | **violated** (I8), agent | **unresolved** (I8), `ordering` | withdrawn 10 s before the call, which is within the 10 s default bound |
| HAP-009 | 0 | **violated** (I8), agent | | expired at 08:59:00; call at 09:00:00 |

Each row's full reasoning is in `expected.json`.

## Rows worth comparing

- **HAP-008 step 1, the tie.** On one clock, AMEP agrees with the HAP rule's tie-break: a withdrawal at or before the call's time is in force (vector `approval-withdrawal--withdrawn-at-the-instant-of-the-call`). The difference only appears when the withdrawal and the call come from different operators' clocks. There, AMEP returns `unresolved` (I8, `ordering`), because neither clock can say which came first. HAP-007 step 0 and HAP-008 step 2 turn the same way, at 10 seconds apart.
- **HAP-005, an AMEP gap.** A HAP approval carries its own running ceiling (`max_total_units`). An AMEP approval doesn't: a capped approval bounds one effect, and Section 7.6 lets any approval that passed I8 take its effect over a limit. So five approvals of 200000 each come out `preserved` at a total of 1000000. This isn't a difference by design. It is a case AMEP can't express yet.
- **HAP-007 step 1, the forged withdrawal.** The HAP rule ignores a withdrawal that doesn't verify. AMEP returns `unresolved`, the same as for an unverifiable revocation (Section 5.12 rule 2): a signature that fails may be a real withdrawal that was mangled in transit, so it can't be safely ignored.
- **HAP-006, the unsigned revocation view.** The vector's revocation is the gateway's own view, not a signed record. AMEP asks for the signed revocation, and gives the HAP rule's answer (`violated`, I6) once it has it.
- **HAP-001, no approval.** AMEP says `violated`, not `unresolved`, because the call cites no approval, and no further record could supply one.

## After v0.3.42 (#232)

The three gaps these vectors turned up are fixed in suite v0.3.42 (#232). The readings above are the ones committed before that change, and they stay as the record of what AMEP said at 3ad0bc8. Under v0.3.42 these rows change:

| Case | Step | Before (3ad0bc8) | After (v0.3.42) | Rule |
|---|---|---|---|---|
| HAP-005 | 1–4 | preserved | **violated** (I8), agent | `max_total_units` now maps to the approval's `max_total: {amount: 370000, unit, period}`, over the chain's per-period limit. At step 1 the total reaches 400000 (Section 5.10.3) |
| HAP-007 | 1 | unresolved (I7), `revocation_signature` | **violated** (I8), agent, when step 1 is read with step 0's carried state | `wd-007` verified at step 0 is carried in `approvals_withdrawn` (Section 10.7), and a verified withdrawal decides before an unverifiable one (Section 5.10.2). Read on its own, step 1 is unchanged |
| HAP-009 | 0, two operators | violated (I8) | **unresolved** (I8), `ordering` | the approval's window is now judged on two clocks, as 5.12.3 judges nodes. 60 s past expiry rests on the default bound, within its reach |

The one-clock reading of HAP-009 and every other row is unchanged. The HAP rule's `max_total_units` and AMEP's `max_total` now line up; AMEP also has `shown_total`, which records the total the approver was shown and blames the host when it understated what had already been spent.
