# ADA CG Worked Case 1 as signed AMEP packets

Case: ADA CG Worked Case 1 draft by Stephen D. Smith (AeP Labs), shape proposed by Staford Titus Selvaraj; evidence-of-time material from Michael Barbosa; the Unresolved variant from Bae.

This folder is the test material offered in Section 8 of the W3C Agent Declaration and Assurance Community Group's draft "Worked Case 1: Valid Declaration, Identity, and TEE Binding; No Current Authority for the Exact Action". It holds the case as signed AMEP packets, one per row of the case's expected-results table (Section 6), plus a positive case. Each packet comes with its expected result, so an implementation can run the case rather than only read it.

- **The text built from** is [`SOURCE-worked-case-1-draft.md`](SOURCE-worked-case-1-draft.md): the draft as circulated on public-adacg on 11 December 2026 (<https://lists.w3.org/Archives/Public/public-adacg/2026Dec/0016.html>), kept here unchanged.
- **Everything is synthetic.** The parties, accounts and amounts are invented. The keys are deterministic test keys; never use them for anything else.
- **Where AMEP differs from the case, the difference is recorded, not forced.** See [Differences](#differences) and [`expected-corrections.json`](expected-corrections.json).

## Scope

The case evaluates one check: whether the executing agent held current authority for the exact action at the time it attempted it. The declaration, identity and TEE-binding checks are out of scope in the case itself (Section 6: "the case takes those three pass results as given"). They are not represented here. Neither is admission: the case says no verdict rule turns on it.

## How the case's records map onto AMEP

| Case record | AMEP record | Signed by | Notes |
|---|---|---|---|
| Requester | `principal` of the grant (`org:synthetic-requester`) | | |
| Executing agent | `subject_agent` of the grant; `actor` of the attempt (`agent:synthetic-executing-agent`) | | AMEP requires the two to match (spec 5.5, rule 2) |
| Issuing party | key `issuing-party`, role `issuer` | | |
| Grant | PrincipalMandate `g-1` (spec 5.4) | issuing party | Coverage: `claims.actions` and `claims.resources`, matched exactly. Validity interval: `claims.nbf` and `claims.exp`. Parameter limit: `claims.limits` (spec 7.6), a per-call cap of EUR 500.00 |
| Revocation record | Revocation `r-1` of `g-1` (spec 5.12) | issuing party | |
| Attempt record | Invocation `i-1` (spec 5.8) | the executing agent's host (`agent-host`) | States the actor, the action (`declared.action`), the parameters (`declared.value`), the time `t`, and the grant it relies on (`authority_ref`) |
| The action itself | Effect receipt `e-1` (spec 5.9) | the payment rail that executed it (`payment-rail`, an operator independent of both parties) | AMEP judges scope (action, parameters, validity) on what executed, so each attempt here is shown executed. See [Limits](#limits) |
| Completeness statement | Revocation status `s-1` of `g-1` (spec 5.12): `as_of`, and `revoked_at` where revoked | issuing party | The grant names `revocation.status_ref`, so a fresh status is required. It covers one grant, not an enumeration of every grant. See [A1](#differences) |
| Not-later bound (external stamp) | `timestamp` over the record's digest (spec 5.12.8): an RFC 3161 token from `tsa-1` | time-stamp authority | Accuracy 1 s, stated on the token |
| Not-before bound | `fresh` on the record: the digest of a token it commits to (spec 5.12.8), here a Roughtime token from `roughtime-1` | Roughtime server | The case's example uses a log checkpoint. AMEP does not use a checkpoint's time as a bound (spec 5.12.8, Limits), so a Roughtime token stands in |
| Uncertainty of a host clock | `clock_skew: 120` on the issuing party's, the agent host's and the rail's keys (spec 5.12.2) | | The case's proposed 120 s |
| Basis | `basis` on the result (spec 5.12.8): the sorted list of assumptions an order rests on | | `timestamp_honest:<kid>`, `beacon_unpredictable:<kid>`, `witness_quorum:<log>`, `key_uncompromised:<kid>`, `supplier_honest:<operator>` |

Verdicts map one to one: Violated is `violated`, Preserved is `preserved`, Unresolved is `unresolved`. The case's need "ordering" is AMEP's gap need `ordering`. Its need "completeness" is AMEP's need `revocation_status`.

## Results

Both AMEP reference verifiers were run on the same files: the Python package (`packages/python`) and the JavaScript package (`packages/js`). **They agree on every outcome, invariant, blame, gap and basis.** All results are in [`results.json`](results.json).

All times are 10 December 2026, UTC. The grant is valid 09:00 that day to 09:00 the next; the attempt is at 14:20:00 and executes at 14:20:05 unless stated.

| Packet | Case row | Case expects | AMEP result (both verifiers) | |
|---|---|---|---|---|
| `A1-no-grant` | A, no grant, completeness statement enumerates none | Violated | `unresolved` (I7), need `root_mandate` | **differs** |
| `A2-grant-expired` | A, grant expired before the attempt (`exp` 12:00) | Violated | `violated` (I2), "after validity" | agrees |
| `B1-other-action` | B, grant for a different action (`payments.quote`) | Violated | `violated` (I2), "action outside claims" | agrees |
| `B2-over-limit` | B, parameters exceed a limit in the covering grant (EUR 750.00 against 500.00) | Violated, the exceeded limit named | `violated` (I2), "this call moves 750 iso4217:EUR, over the per-call limit 500.00 of g-1" | agrees |
| `C1-revoked-strength2` | C, revoked before the attempt, ordering established within the bounds | Violated | `violated` (I6), basis `timestamp_honest:roughtime-1`, `timestamp_honest:tsa-1` | agrees |
| `C2-revoked-strength1` | C, run at Strength 1 | Violated (asserted order only; not independently checkable) | `violated` (I6), basis `key_uncompromised:agent-host`, `key_uncompromised:issuing-party` | agrees on the verdict; the qualifier is carried by the basis |
| `C3-revoked-unordered` | C, ordering not established within the bounds | Unresolved (need: ordering) | `unresolved` (I6), need `ordering`, with both intervals | agrees |
| `D1-no-completeness` | D, completeness statement absent | Unresolved (need: completeness) | `unresolved` (I7), need `revocation_status` | agrees |
| `P1-current-grant` | **Positive case** (Section 7 asks for one) | Preserved | `preserved` | agrees |
| `B2x-other-unit` | not a row: the amount in USD, a unit the grant's limit does not state | Variant D by Section 3 | `violated` (I2), "iso4217:USD is not an asset g-1 authorizes" | **differs** |
| `C3x-stamps-overlap-attempt-states-later` | not a row: stamps overlap, but the attempt record states 14:20 | Unresolved by Section 5 | `violated` (I6), basis `key_uncompromised:agent-host`, `timestamp_honest:tsa-1` | **differs** |

**The bounds in the Variant C packets.**

| Packet | Revocation (stated 14:00:00) | Attempt | Order |
|---|---|---|---|
| `C1` | RFC 3161 stamp 14:00:05, so not later than 14:00:06 | commits to a Roughtime token of 14:19:50, so not before 14:19:49; stated 14:20:00 | separated: 14:00:06 precedes 14:19:49 |
| `C2` | its own stated time, ± 120 s | its own stated time, 14:20:00, ± 120 s | separated by the parties' own times only |
| `C3` | stamp 14:00:30, so not later than 14:00:31; not before 13:58:00 (its own time less 120 s) | Roughtime token of 13:59:30, so not before 13:59:29; stated 14:01:00; stamped 14:01:10 | overlapping |
| `C3x` | as `C3` | as `C3`, but stated 14:20:00 and stamped 14:20:10 | AMEP: separated by the attempt's own time (see below) |

**Strength 1 in AMEP.** AMEP has no literal "asserted order only" form. A `violated` result whose order turned on time carries `basis`, naming every assumption the order rests on. Where the basis names no independent instrument, so no `timestamp_honest`, `beacon_unpredictable` or `witness_quorum` entry, the order rests on the parties' own signed times: the case's "asserted order only; not independently checkable". `C1` and `C2` show the two side by side. The basis is part of the result, and a verdict record carries it (spec 10.8), matching the case's requirement that the form be part of the recorded result, not a note about it.

**The completeness statement.** [`results.json`](results.json) also has every packet re-run with its revocation status removed (`amep_without_status`). `P1` then becomes `unresolved` (I7), need `revocation_status`: Preserved needs the completeness statement, as the case's mirror rule requires. The violations in `A2`, `B1`, `B2`, `C1` and `C2` stand without it. See the second difference below.

## Differences

Each is also in [`expected-corrections.json`](expected-corrections.json).

1. **A1, no grant: AMEP returns `unresolved`, not Violated.**
   - AMEP evaluates an attempt against the authority the attempt cites (`authority_ref`). Where that grant is not in the packet, the result is `unresolved` (I7). AMEP never concludes `violated` from the absence of a grant.
   - AMEP has no record by which an issuer enumerates every grant it has issued for an agent and an action. A revocation status covers one named grant. So the case's statement that "verifies and enumerates none" can't be expressed, and the packet carries no stand-in for it.
   - Expressing this variant would need a new signed record: the issuing party's enumeration, by digest, of its grants and revocations for an agent and an action, as of a time.
2. **A Violated verdict does not need the completeness statement in AMEP.**
   - The case records Violated in Variants A to C only where a completeness statement verifies. AMEP applies that mirror rule to `preserved` only: a status can only show authority revoked, never restore it, so a violation the cited grant already shows decides without one (spec 5.12, rule 3).
   - The two ask different questions. The case asks whether any grant in force covered the action. AMEP asks whether the action stayed within the authority the attempt cited. They part where the agent held another covering grant and did not cite it.
   - Every Variant A to C packet here carries a status, so the table's verdicts don't depend on this.
3. **Strength 1: AMEP's attempt time is the executing agent's, not the issuer's.**
   - The case says Strength 1 uses times supplied by the issuing party for the grant, the revocation and the attempt. But its attempt record is signed by the executing agent (Section 3), and in AMEP so is the invocation's time.
   - AMEP treats the executing side's own later time as an admission against interest, so `C2` decides `violated`.
   - Where the only time placing the action after the revocation comes from the issuing party's own operator, AMEP does not record "Violated (asserted order only)". It returns `unresolved` (I7), need `witnessed_time`, basis `supplier_honest:<operator>` (spec 5.12.8, supplier interest): the revoker gains from a later action. No packet here shows that, because an AMEP attempt record always carries its own signer's time.
4. **C3x: AMEP uses the attempt record's own stated time; the case excludes it at Strength 2.**
   - In `C3x` the independent bounds overlap as in `C3`, but the attempt record states 14:20:00.
   - AMEP takes that time, less the host's 120 s bound, as a not-before bound, because the executing side gains from an earlier time. The basis names it: `key_uncompromised:agent-host`. The result is `violated` (I6).
   - The case says an event time asserted inside a record "is not used at Strength 2", and would record Unresolved. The group may want to decide whether an admission by the party that gains from the opposite order counts as evidence of time.
   - Likewise, AMEP takes the revocation's not-before from its own stated time less its clock bound (`C3`'s basis lists `key_uncompromised:issuing-party`). The case takes a revocation's not-before only from its signed citations. Here that changes no verdict.
5. **B2x: a parameter in a representation the grant does not state.**
   - The case records this under Variant D (Unresolved). AMEP compares units as exact strings and never converts (spec 5.9.2).
   - A financial effect in a unit no limit names is an asset the grant does not authorize: `violated` (I2), spec 7.6 rule 2. For a quantity that isn't money, AMEP returns `unresolved` (I7).

## Limits

- **Only the authority check.** The declaration, identity, TEE-binding and admission records are not represented, as the case itself scopes them out. AMEP's key set binds each key to a role and an operator; that is not the case's identity instrument.
- **The attempt is shown executed.** AMEP judges the action, its parameters and the grant's validity interval on what executed (spec 10.2, steps 13 and 14). If the attempt had been refused by a gate and the refusal recorded, AMEP would charge only the authority findings (I1, I6, and an actor other than the grant's holder under I2), not A2, B1 or B2 (spec 5.13.3). The case doesn't say whether the attempt executed; these packets say it did.
- **AMEP bounds uncertainty at 3600 s.** A timestamp's `accuracy` and a key's `clock_skew` are each at most 3600 seconds. The case's illustrative Bitcoin anchor (widened by two hours) and one-hour log interval (3720 s) cannot be stated.
- **Checkpoints are not time bounds.** AMEP orders revocations of a grant that names a log by log position (spec 5.12.7), and does not turn a checkpoint's time into a bound (spec 5.12.8). The case's attempt not-before from a cited checkpoint is represented by a Roughtime token instead.
- **The grant's own bounds are not used.** The case's table gives the grant record a not-later and a not-before bound. No AMEP rule orders the grant's issuance against the attempt here (Appendix E.17 of the spec), so the grant carries none.
- **The parties' own times count in AMEP.** Each party's stated time, widened by its key's `clock_skew`, also bounds its own record (differences 3 and 4).
- **One author, two verifiers.** The two reference verifiers share an author, so their agreement doesn't rule out a shared misreading of the spec. An implementation by another party, run on these packets, is the stronger test.

## Running it

From the repo root:

```
python3 -I interop/adacg-worked-case-1/generate.py            # write packets/, keys.json, results.json
python3 -I interop/adacg-worked-case-1/generate.py --check    # rebuild in memory and compare with the files on disk
node interop/adacg-worked-case-1/run.mjs                      # the JavaScript verifier alone, on the files on disk
```

`generate.py` needs Python 3 with `cryptography` and Node.js 18 or later. It runs both verifiers and stops if they disagree with each other, or with the AMEP results it pins. To run another implementation, evaluate each file in `packets/` with the key set in `keys.json`, and compare its outcome, invariant, gap need and basis with `results.json`. Each packet has one invocation, `i-1`.

## Pre-commitment

The case's expected results were translated into AMEP terms and committed in [`expected.json`](expected.json), with the pinned source text, in commit `0b39c2d1ab86e034f39e02a9e10b7ba00fa5e221`. That was before the generator existed or any verifier was run. The file has not been edited since; its SHA-256 is `3ef7cfacb27db20ad081445675ab3cff125e91d4f9318eb4b9bd911af7514147`. Where AMEP's results differ, the difference is in [`expected-corrections.json`](expected-corrections.json).

## Files

| File | Contents |
|---|---|
| `SOURCE-worked-case-1-draft.md` | The draft as circulated, unchanged |
| `expected.json` | The case's expected verdicts, translated into AMEP terms, committed first |
| `generate.py` | Builds the packets and runs both verifiers |
| `run.mjs` | The JavaScript verifier on these packets |
| `keys.json` | The key set: roles, operators, clock bounds |
| `packets/` | One signed AMEP packet per variant |
| `results.json` | Both verifiers' results, the comparison with the case, and each packet without its status |
| `expected-corrections.json` | Where AMEP differs from `expected.json`, and why |

## Set-based reading

The case declares the set-based reading at Transact. [`set-reading/`](set-reading/) runs it beside AMEP's cited-grant reading, including the two-grant exercise, with expected results committed first. There, the A1 row matches the case.
