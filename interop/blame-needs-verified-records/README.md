# No blame on a record that doesn't verify: the first findings of the evidence invariants

giskard09 (Rama) found that the I11 check of spec 5.14 rule 4 blamed the server on a receipt before checking that it verified (cosai-oasis/ws4-secure-design-agentic-systems#410, fixed in stafordtituss/amep#294). #294 also added a suite-wide check for that class of fault. On every blamed result of the three suites, it alters the signature of each record about the call, or binds the record to another call, in both reference verifiers. It fails where the blame survives the change but goes when the record is removed.

Its first run found 26 such cases in three other rules, and 3 more in attenuations once suite v0.3.53 merged in. This folder holds them, with Golamreza Phnoni (LastSignal)'s case. He found it on his own, mapping his RA-03 traces: an egress call shaped by untrusted content whose only receipt is unsigned read `violated` (I4) on the agent.

**Order.** `expected.json` was committed first, before any change to a core. Each row records the reading on #294 and the expected one. Then came the fix, the packets, `run.py` and `results.json`. No expected reading was changed to match a result.

## The rows

Each packet is a core vector with one change. `sig` alters one hex digit of a record's signature. `bind` binds the record to another call and signs it again. The key set is `vectors/keys.json`.

| Rule | Rows | On #294 | Now |
|---|---|---|---|
| Gates and decisions (5.13, 5.13.2): the receipt doesn't verify | 6 | `violated` (I11), host | `unresolved` (I7), need `receipt_signature` e-1 (must-staple: need `status_staple` m-1, which a pending status puts first) |
| Gates and decisions: the call doesn't verify | 6 | `violated` (I11), host | `unresolved` (I7), need `signature` i-1 |
| Untrusted content (10.1 rule 9, 5.9.4): the receipt doesn't verify | 5 | `violated` (I4), agent | `unresolved` (I4), need `principal_confirmation` |
| Quarantine (5.13): the call that lists the content doesn't verify | 3 | `violated` (I4), host | `unresolved` (I7), need `signature` i-2 |
| Attenuations (5.12.13): the receipt is bound to another call | 3 | `violated` (I6), agent | `unresolved` (I7), need `receipt_binding` e-1 |
| Golamreza Phnoni's egress call with only an unsigned receipt | 1 | `violated` (I4), agent | `unresolved` (I4), need `principal_confirmation` |
| A decision bound to another call (5.13.2) | 6 | `violated` (I11), host | the same, kept |

All 30 match `expected.json` in both packages. Nothing moves from `violated` to `preserved`, and no existing core vector changes. The 24 rows that move are also core vectors (suite v0.3.61).

**Order, for the late rows.** The 4 rows after the first 26 have their expected readings in a later commit. That commit comes after the merge that brought in suite v0.3.53, and before the attenuation fix. Golamreza's row is the exception: its core vector, with its expected reading, was written in the fix commit, from the shape he reported, and it was confirmed `violated` on #294's core.

**Why the six bind rows keep their reading.** The decision verifies and is the host's own record. Bound to a different call body under the same `id`, it is the evidence of the swap that spec 5.13.2 catches: the gate approved one call and another ran. Read as no decision, `a-bound-decision--and-a-different-call-executed` would move to `preserved`. They're listed as exempt, with this reason, in `tools/evidence_invariants.py`.

**The cause, once.** Each rule decided "the call executed" from any receipt naming it, or from the digest of a call whose own signature failed. A changed signature changes the digest, so one decision's binding stopped matching and the rule read the call as swapped. Both cores now read an execution only through one test: a receipt that verifies and isn't bound to another call, of a call that verifies.

## The other properties, and what they found

`tools/evidence_invariants.py` holds every later rule to the properties in `docs/properties.md`. Their first runs found 51 cases that are listed as open in the tool rather than fixed, since each needs a reading decided first:
- 42 where a record that doesn't verify still decides something;
- 9 where removing another party's record shifts the blame.

Each is described in `docs/properties.md`.

## Run it

```
python3 -I interop/blame-needs-verified-records/run.py
python3 -I tools/evidence_invariants.py --verbose
```
