# Importing Provenza completeness reports

The profile is in [PROFILE.md](PROFILE.md). It lets a verified Provenza completeness report close one AMEP gap (a call shown not executed, when the gateway is the only path to the tools) and expose one departure (an action the gateway recorded that the AMEP record omits).

```
python3 -I gen.py      # rebuilds cases.json, keys.json and the one altered report
node import.mjs        # runs every case and compares with the expected results
```

The report is Provenza's own published sample, `sdk/testdata/authority/completeness.json` at Provenza `9745863` (Apache-2.0), byte for byte, verified under its TEST audit key. It covers agent 1 over a 12-second period, with three `files.read` actions (1, 2 and 7).

**Committed before the code.** `expected.json` was committed on its own (dc9a148) before the generator, the cases or the runner existed. Its SHA-256 is `e28d7e04ba86907f5395e3889b053bc64bac8c7cd973568751993c5293a0e89b`.

**What the first run found.** 7 of 11 cases matched exactly. All 11 final verdicts matched. The other 4 (c03, c04, c05, c09) were wrong in one field: they expected an empty `unreported` list, although their packets hold one call and the agent recorded three other actions. `c11` expects the opposite for the same situation, so the pre-committed set contradicted itself. The corrections are in `expected-corrections.json`, with the reason, and `expected.json` is left as committed. The runner prints both counts.

| Case | Import | Final result |
|---|---|---|
| c01 consistent | three calls recorded | unchanged, `unresolved` (no receipts) |
| c02 unreported action | action 7 unreported, completeness claimed | adds `violated` (I11), blame `host` |
| c03 not executed, sole path | `files.write` unrecorded | `preserved`, basis the report and the sole path |
| c04 not executed, no sole path | unrecorded | unchanged, `unresolved` |
| c05 false digest for a recorded tool | `ambiguous` | unchanged, `unresolved` |
| c06 an action dropped from a seal | report not verified | unchanged |
| c07 the wrong audit key | report not verified | unchanged |
| c08 gateway run by the actor's operator | not independent | unchanged |
| c09 call outside the period | not covered | unchanged |
| c10 host key mapped to another agent | agent not mapped | unchanged |
| c11 unreported, no completeness claim | action 7 listed | unchanged |
| c12 call after the report was issued (added after Laziz Kironov's run) | not covered | unchanged, `unresolved` |

**Live runs.** Laziz Kironov, Provenza's maintainer, ran the profile on reports from a live deployment (provenza#249). His cases and their expected results, each committed before the change or run they test, are in [`live/`](live/): 17 decision cases and 3 of ours on his first report, and his approved repeat R01-R07 on a second one, which is here beside them. To run R01-R07:

```
python3 -I live/gen_approved.py live/completeness-agent-293-approved.json approved.json
node live/check.mjs approved.json live/completeness-agent-293-approved.json
```

**Limits.** The runner is JavaScript only, because it reuses `../pvp-verify.mjs`. The 12 cases above use Provenza's sample report and TEST keys; the live runs are the real test.
