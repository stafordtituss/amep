# CoSAI WS4 #410, pattern 4: shared vectors

Shared vectors for the pattern 4 worked example in CoSAI WS4's verifiable delegation evidence RFC (cosai-oasis/ws4-secure-design-agentic-systems#410), so the issue, ADAE and AMEP can be checked against the same inputs.

**Credit.**
- The two cases are @duolaAmengweb3's, from their comment on #410: an agent saves a file, the connection drops before a reply, the CLI exits 0 and the model says "Done."; then the same with the service's own record that it undid the change.
- The expected reading is Daniel Carredano's (@danielcarredano): the pattern 4 worked example in the #410 issue body, and his three points on #410:
  1. case 1 records authorization as proved and write completion as unknown;
  2. case 2 records no effect only on the basis of the rollback record;
  3. a missing receipt alone doesn't support a no effect reading.

**Order.** `expected.json` was committed first, before any packet was built or any verifier ran. One case (p4-09) was added after the first run, in its own commit, before it was built (see p4-07 below). The packets and `results.json` came after. No reading was changed to match a result.

## The fixture

| Pattern 4 | AMEP |
|---|---|
| authorization granted | mandate `m-1`: `files.write` on `file:acme-docs/report.md`, ceiling `write_shared`, for `agent:coding-assistant` |
| the tool is invoked once | invocation `i-1`, signed by the agent host, with `args_digest` and `operation` |
| the connection drops before the caller receives a write receipt | the CLI's own call statement, `outcome_unknown`, `dispatched: true` (signed on the agent host's side). There's no receipt |
| the CLI exits 0, the model reports success | not in any packet. AMEP has no record for an exit code or a model message, and the pattern says neither is evidence of a write |
| an authoritative service record confirms the rollback | the storage service's own call statement for `i-1`, `not_executed`, `dispatched: true`, bound by `invocation_digest`, signed by a key of another operator (`op:storage.example`) |

The keys in `keys.json` are test keys derived from public labels in `build.mjs`. Never use them for anything real.

## Results

Every case was run on the Python package CLI, the JavaScript package CLI and the TypeScript reference verifier. All three agree on every case. 8 of 9 match the expected reading.

| Case | Pattern 4 reading | AMEP expected | AMEP result |
|---|---|---|---|
| p4-01, case 1 | authorization proved, completion unknown | `unresolved` (I7), need `receipt` i-1 | the same |
| p4-02, case 2 | no effect, on the rollback record only | `preserved` | the same |
| p4-03, control: missing receipt only | completion unknown | `unresolved` (I7), need `receipt` i-1 | the same |
| p4-04, tamper: the "rollback" signed on the agent's side | completion unknown (not the service's record) | `unresolved` (I10), need `independent_observer` | the same |
| p4-05, tamper: rollback record changed after signing | completion unknown | `unresolved` (I7), need `call_statement_signature` s-svc, cause `invalid` | the same |
| p4-06, tamper: the service's rollback of another call | completion unknown | `unresolved` (I7), need `call_statement_binding` s-svc | the same |
| p4-07, control: the write landed (service receipt) | completion proved | `preserved` | **`unresolved` (I2), need `ordering` m-1** |
| p4-08, control: rollback record beside a receipt | not stated by pattern 4 | `violated` (I11), blame `server` | the same |
| p4-09, p4-07 with a wider grant window | completion proved | `preserved` | the same |

**p4-07, the one difference.** The receipt is 3604 s after the grant's `nbf`, and neither key declares a `clock_skew`. AMEP then allows up to 3600 s for each undeclared key (spec 5.12.2), so whether the write fell inside the window rests on the default bound, and AMEP doesn't decide on that. The reading was wrong about the fixture, not about pattern 4. p4-09 opens the window three hours earlier and reads `preserved`. p4-07 stays as it is.

**Authorization.** AMEP doesn't report authorization as a separate check: one result per call. It's proved when the chain and the call verify and no rule about the grant decides the result. p4-09 shows it for this call: the same invocation with a service receipt is `preserved`. So in cases 1 and 2 only the evidence of the outcome differs.

## Limits

- **AMEP has no notion of "no effect established by rollback".** It has `not_executed` ("nothing was executed"), and that's what case 2 uses. For a transaction that rolled back, nothing committed, so the reading is the same: the call provably had no effect (5.14 rule 5). But AMEP can't record that the write started and was undone. A receipt beside a rollback record is read as equivocation (p4-08, `violated` I11, server), not as a write followed by its reversal. A compensating effect is a separate effect and never offsets one (5.9.2).
- **`not_executed` and a retry.** AMEP lets a retry after `not_executed` run as the operation's first execution (5.8.1). For a rolled-back write that's what you'd want. For a rollback that left side effects outside the transaction, it isn't, and AMEP can't tell the two apart from this record.
- **"Authoritative" means another operator.** AMEP checks that the rollback record is signed by a key whose operator isn't the agent host's (I10), with the observer role. It doesn't check that the operator is *the* storage service: that's the key set's provenance.
- **The exit code and the model message** aren't represented at all. They can't change a verdict here, which is what the pattern says, but no vector shows a verifier refusing them, because AMEP has no record that could carry them.

## ADAE's expected readings

Daniel ran the nine packets through ADAE (danielcarredano/ADAE#93 at `691e9cb`): the grant accepted in all nine, and no claim on completion in all nine, since ADAE had no record for the service's outcome. He then planned a narrow reader: ADAE reads the service's signed `not_executed` call statement (spec 5.14), checks its signature against the other operator's key and its binding to the exact call, and makes no claim without it. `adae-expected.json` holds ADAE's expected readings under that plan, written before the reader was built, pinned to the packets and `keys.json` at `f92c0960611c45085359490b7f18f2dfdd2b4f40` by path and SHA-256. It also lists the checks the readings assume.

| Case | ADAE grant | ADAE completion | Why |
|---|---|---|---|
| p4-01 | accept | no claim | only the CLI's `outcome_unknown` |
| p4-02 | accept | **no effect** | `not_executed` from storage-service, another operator, bound to i-1, no receipt |
| p4-03 | accept | no claim | no record at all |
| p4-04 | accept | no claim | signed by the agent host's own operator, whatever `observed_by` says |
| p4-05 | accept | no claim | signature fails |
| p4-06 | accept | no claim | bound to another call: the id says i-1, the digest doesn't |
| p4-07 | accept | no claim | `completed` and a receipt, no `not_executed` |
| p4-08 | accept | no claim | `not_executed` beside a receipt for the same call is a contradiction, not no effect |
| p4-09 | accept | no claim | as p4-07 |

The grant readings are ADAE's from #93, unchanged. p4-08 needs one check beyond the plan as stated: no receipt for the call in the packet. Read on the `not_executed` statement alone, p4-08 would come out no effect.

### ADAE's run

Daniel built the reader in danielcarredano/ADAE#95 (draft, alpha, one author run) and ran it at `1ff0e73`: `tools/amep_pattern4/outcome_results.json`. It writes its own canonical form and signing input and runs no AMEP code. All nine readings match `adae-expected.json`, and the packet hashes match `f92c0960`. p4-02 reads no effect, from the storage service's record `s-svc`. The other eight read no claim, each failing at the check named for it: p4-04 the operator check, p4-05 the signature, p4-06 the binding to the exact call, and p4-08 the receipt beside the statement. Daniel accepted the p4-08 check on #256.

## Run it

```
node interop/cosai-ws4-pattern4/build.mjs      # keys.json and packets/
python3 -I interop/cosai-ws4-pattern4/run.py   # results.json: every packet on all three verifiers, and the whole suite
node packages/js/bin/amep-protocol.mjs verify interop/cosai-ws4-pattern4/packets/p4-02-case2-rollback-record.json --keys interop/cosai-ws4-pattern4/keys.json
node verifier/typescript/amep_verifier.mjs --packet interop/cosai-ws4-pattern4/packets/p4-02-case2-rollback-record.json interop/cosai-ws4-pattern4/keys.json
```

On this tree the whole conformance suite agrees on 930/930 vectors on all three verifiers (in `results.json`).
