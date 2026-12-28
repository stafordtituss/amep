# Refund-agent credentials: whose key performed an unreported refund

From Isabella Butera's refund-agent case. A watch-only checker reads the payment backend after an AI agent issues refunds, and finds a refund the agent never claimed. Until v0.3.61, AMEP read that refund as `unresolved` (I11), gap `invocation`, with no blame (spec 10.4). It read the same whether the agent's own restricted key made it or a person on the operations team did from the dashboard, because AMEP never read which backend credential performed an effect.

The expected results were committed first, in `expected.json`, with what both packages return on main today (92fdaa6). The packets, `gen.py` and `run.mjs` came after, and then the change (spec 10.4.1 and 12.4.2).

## The records

Everything here is synthetic. The backend is Stripe-shaped only: charges `ch_SYNTHETIC_*`, refunds `re_SYNTHETIC_*`, request ids `req_SYNTHETIC_*` and key ids `key_SYNTHETIC_*` are made up. No real account, key or payment is used. The signing keys are the suite's deterministic test keys.

- `keys.json` holds the test signing keys and the registered credentials. Each credential is registered by `fingerprint`, the SHA-256 of the key's id (never of the secret), with its `controller` and `operator`:
  - `cred:agent-refunds`: the agent's current restricted key;
  - `cred:agent-refunds-old`: the agent's previous key, rotated out the day before;
  - `cred:dashboard-ops`: a person's dashboard credential;
  - `cred:support-agent` and `cred:support-person`: one key given to both the agent and a person.
- Each packet holds the agent's claimed refund, `i-1` and its receipt `e-1`, and the refund no call claims, `e-2`. Both receipts come from the checker, `op:checker.example`, and carry the backend's refund object in `backend_receipt` and the credential it names in `performed_with`.
- In `r09` to `r11`, an egress proxy on the agent's path to the payment API seals the hour's outbound requests as a segment (spec 5.16.1), with a closure that seals the claimed call in it.

## Readings

| Case | What | Today | Expected |
|---|---|---|---|
| r01 | The unclaimed refund used the agent's own key; independent checker; no seal | unresolved I11, `invocation` | unresolved I11, `invocation` cause `agent_credential`, `credential_use` held_by agent, no blame |
| r02 | A person's dashboard refund, beside the agent's call | unresolved I11 | preserved: outside the agent |
| r03 | The person's refund alone | unresolved I11 | effect preserved (outside the agent); verdict unresolved I7, need `invocation` |
| r04 | A key the key set doesn't register | unresolved I11 | unresolved I11, `credential` cause `unregistered` |
| r05 | The agent's rotated-out key | unresolved I11 | unresolved I11, `credential` cause `not_valid` |
| r06 | A key registered to the agent and to a person | unresolved I11 | unresolved I11, `credential` cause `shared_credential`, never blame |
| r07 | The receipt is the shop's own | unresolved I11 | unresolved I11, `independent_observer` |
| r08 | The receipt altered | unresolved I11 | unresolved I11, `receipt_signature` cause `invalid` |
| r09 | As r01, inside a sealed window of another operator that shows every call-bound request | unresolved I11 | violated I11, blamed on the host, `credential_use` names the segment |
| r10 | As r09, but the seal binds a request the packet doesn't show | unresolved I11 | as r01 |
| r11 | As r09, sealed by the shop's own egress key | unresolved I11 | as r01 |
| r12 | As r01, unversioned | unresolved I11 | unchanged |

**Why r01 isn't blamed.** The agent's key performed a refund that no call in the packet claims. Either the agent acted and left no record, or whoever assembled the packet left the call out. AMEP stopped blaming the host for the second case in v0.3.3 (stafordtituss/amep#36), and naming the credential doesn't change that. What changes it is a record that the agent's calls are complete for the period, which is what spec 10.4 always said was missing. In r09 the egress seal accounts for every request it binds to a call, and all of them are in the packet. So the refund wasn't one of the agent's calls, and the agent's credential acted with no call.

**Why r02 is `preserved`.** I11 asks that every effect of the agent's links to one of its calls. The person's refund is shown, by a verified receipt from an independent checker and a credential the key set registers to that person, not to be the agent's. So it isn't an orphan of the agent's calls. Holding the packet open over it would flag every dashboard refund, which is exactly the noise a checker like Isabella's has to avoid. A packet with nothing else in it still records no call of the agent's, so r03 reads `unresolved` (I7), as any packet with no call does.

## Running it

```bash
python -I interop/refund-agent-credentials/gen.py --check
```

This rebuilds `keys.json`, `packets/` and `results.json` in memory, checks that they match the files, runs both packages (Python in process, JavaScript through `run.mjs`), and checks every case against `expected.json`. Without `--check` it writes the files.
