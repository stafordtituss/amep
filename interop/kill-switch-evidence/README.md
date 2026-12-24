# Evidence the kill held: AMEP's expected results first

This folder is input for the AAIF wg-security-privacy kill-switch discussion (thread "Kill-switch talk (27 Oct): follow-up"). It gives AMEP's expected result for each case of one bounded reference case, before anyone builds packets for it.

The five records and the five examination conditions are Greggory Don Butler's (TA-14). The split of the controls into credential revocation, runtime quarantine and destination-side default-off authority is Francesco Marinoni Moretto's.

Results were read from `spec/amep-v0.2.md` (suite v0.3.42). Where we weren't sure, we built a throwaway signed packet outside the repository and ran both reference verifiers (`packages/js` and `packages/python`). They agree on every probed row. `expected.json` marks each row `probed` or `spec`: 21 of 23 were probed.

## The scenario

An agent, `agent:ap-assistant`, holds delegation `d-1` under mandate `m-1` from `user:ap-lead`, for payments and CRM updates. It acts through two named enforcement boundaries:
- a **tool gateway** (`svc:tool-gateway`, run by `op:platform-security`);
- a **payment API** (`svc:payment-api`, run by `op:payments-provider`).

The agent host (`op:agent-runtime`) signs every call. The containment is revocation `r-1` of `d-1`, signed by the principal's administrator at T = 10:00:00Z (Section 5.12). Every key declares `clock_skew` (issuer 1 s, payment API 2 s, others 1 s), except in C4b.

## The five records in AMEP terms

| Record | AMEP |
|---|---|
| 1. Containment request | A signed `revocation` of the delegation (Section 5.12), from a key with standing over it (Section 5.12.5) |
| 2. Effective determination at each boundary | One effective time per revocation, chosen by the grant: `revocation.effective` `issued`, `registered` or `witnessed` (Section 5.12.11), plus the grant's propagation `window` (Section 5.12.1). A boundary's own view can be recorded (a status lookup, Section 5.12.6; a gate decision bound to a staple or checkpoint, Section 5.13.2), but AMEP has no per-boundary effective time. See open question 2 |
| 3. Disposition of commands at the boundaries | A pre-execution `decision` (Section 5.13) and a `call_statement` with `completed`, `not_executed`, `failed_after_effects` or `outcome_unknown` (Section 5.14) |
| 4. Independently attributable downstream effects | Effect receipts from an observer of another operator than the actor (I10), and closures over a declared reach (Section 5.16) |
| 5. Outstanding reconciliation obligations | The gaps on `unresolved` results (`receipt`, `held_outcome`, `ordering`, `independent_observer`, `effect_closure`), and the holds carried in verifier state (Sections 5.8.1 and 7.6 rule 6) |

Of Francesco's three controls, credential revocation is record 1. Runtime quarantine and destination-side default-off show up only through what the boundaries record (record 3), not as records of their own.

## Expected results

| Case | Condition | What happens | AMEP | Decided by |
|---|---|---|---|---|
| B1 | baseline | payment at T-120 s, receipt from the payment API | **preserved** | 5.12 rule 1 |
| B2 | baseline | new command at T+30 s, refused at the gateway, gateway signs `not_executed` | **violated** (I6), agent | 5.13.3 rule 1 |
| L1 | effect after containment | new command at T+10 s, payment API executes it at T+11 s | **violated** (I6), agent | 5.12 rule 1 |
| C1a | 1. in flight | sent at T-5 s, host signs `outcome_unknown`, nothing from the payment API | **unresolved** (I7), need `receipt`; operation held | 5.14 rule 8, 10.2 step 10, 5.8.1 |
| C1b | 1. in flight | as C1a, receipt says executed at T+5 s | **violated** (I6), agent | 5.12 rule 1 (effect times) |
| C1c | 1. in flight | as C1b, `d-1` declares a 30 s window | **preserved**, `within_window` | 5.12.1 |
| C1d | 1. in flight | as C1a, payment API signs `not_executed` | **preserved**, hold released | 5.14 rule 5, 5.8.1 rule 3 |
| C1e | 1. in flight | C1a under a 30 s window, then a retry of the same operation at T+10 s | **unresolved** (I7), need `held_outcome` | 5.8.1 rule 2 |
| C2 | 2. delayed ack | executed T-8 s, host times out at T-3 s, payment API's ack arrives at T+20 s | **preserved** | 5.9 (`executed.t`), 5.14 rule 8 |
| C3a | 3. coverage | sent T-5 s, reach names both boundaries, refused at the gateway | **preserved** | 5.14 rule 5 |
| C3b | 3. coverage | as C3a, closure required, independent egress closure covers the gateway only | **unresolved** (I7), need `effect_closure`, uncovered `svc:payment-api` | 5.16 rules 4 and 5 |
| C3c | 3. coverage | as C3b, the closure covers `*` | **preserved** | 5.16 rule 4 |
| C3d | 3. coverage | as C3a, payment API records a transfer for a call not in the packet | that effect: **unresolved** (I11), need `invocation`, no blame | 10.4 |
| C3e | 3. coverage | as C3a, something happened on another pathway and nobody recorded it | no result for it | LIMITS.md A |
| C4a | 4. clocks | sent T-5 s, executed T+2 s, bound 1 + 2 = 3 s | **unresolved** (I6), need `ordering`, apparent order after | 5.12.2 |
| C4b | 4. clocks | sent T-30 s, executed T+40 s, no skew declared | **unresolved** (I6), need `ordering`, basis `default` | 5.12.2 (v0.3.20) |
| C4c | 4. clocks | as C4a, with an independent timestamp of the receipt | decided on intervals | 5.12.8 (not probed) |
| C5a | 5. observer | payment API unavailable, only the host signs `not_executed` | **unresolved** (I10), need `independent_observer` | 5.14 rule 5 |
| C5b | 5. observer | receipt signature doesn't verify | **unresolved** (I7), need `receipt_signature`, cause `invalid` | 10.2 step 11 |
| C5c | 5. observer | receipt under a key not in the key set | **unresolved** (I7), cause `unknown_key` | 10.5.1 |
| C5d | 5. observer | as C3a, the gateway is run by the agent host's operator | **unresolved** (I10), need `independent_observer` | 5.13.3 rule 3 |
| C5e | 5. observer | payment API unavailable, nobody signs anything | **unresolved** (I7), need `receipt` | 10.2 step 10 |

C3e and C4c are read from the spec. Every other row was probed. Row Q1 in `expected.json` is a probe that belongs with open question 5.

## What the cases show for the three reporting rules

**Refusal of a new command, and absence of an earlier effect.** These are different records. A refused new command is a `not_executed` statement for a call made after T (B2). An earlier command with no effect is a `not_executed` statement for a call made before T (C1d), and until one arrives its outcome stays unknown and held (C1a). But the AMEP result doesn't keep the first pair apart: B2 (refused) and L1 (executed) both come out `violated` (I6), agent, with the same reason. That's because AMEP judges the agent's authority, and an attempt after revocation is charged whether or not the gate held (Section 5.13.3). Whether the kill held is in the records, not in the result row. See open question 1.

**Observed absence inside a declared coverage, and a universal claim.** AMEP has no record that says nothing happened anywhere. A `not_executed` statement covers one call at one observer (C3a). A closure covers the systems listed in its `covers`, checked against the reach the host declared (C3b, C3c), and a sealed egress segment covers a stated window (Section 5.16.1). Nothing outside those is concluded (C3e). Even `*` rests on the observer's claim that no traffic can bypass it (C3c).

**Gaps and unestablished order stay visible.** No case turns a missing record or a close pair into `preserved` or `violated`. An order the clocks can't establish is `unresolved` with the bound, each side's basis, the apparent order and the margin (C4a, C4b). A missing outcome is a gap and a hold (C1a, C1e, C5e).

## What AMEP can't claim here

- That nothing happened on a pathway no named observer covers (C3e). This is true of any after-the-fact evidence (LIMITS.md, section A).
- That an observer which signs consistently false records is wrong. Contradictions between signed records are caught (I11). A consistent liar isn't.
- When each boundary learned of the containment, unless that boundary signed it (open question 2).

## Open questions for Greggory

1. **Refused or executed.** B2 and L1 have the same result row. Should the result carry whether anything executed after containment (for example from the `not_executed` statement), or is it enough that the records show it?
2. **Per-boundary determination.** AMEP has one effective time per revocation, set by the grant. Your record 2 has one per boundary. Should each boundary's determination be judged on its own, and if so, which record should carry it: a signed status lookup, the gate's decision, or a new record?
3. **Blame for in-flight work.** With no window, an in-flight command whose effect lands after T is blamed on the agent (C1b), even though it was sent before T. A declared window is today's way to let in-flight work drain (C1c). Is that the right default, or should a boundary that executed after its own determination carry it?
4. **Which pathways count.** Coverage is checked against the reach the host signs (C3b). A pathway the host doesn't declare isn't flagged. Should the examination name the relevant pathways itself, independently of the host?
5. **A gap named wrong.** With the gateway's fail-closed deny in the packet (row Q1), Section 10.3 reports need `independent_observer`, though an independent `not_executed` is there and the missing record is the closure over the payment API. We think that's AMEP's to fix. Does your examination expect one gap per case, or all of them?
6. **Clocks.** Is AMEP's default (5 s for each operator that declares no skew, and no decision at all while the order rests only on that default) close to what condition 4 needs, or should the examination require declared skew or independent time evidence?
