# x402 payments as AMEP evidence

**What x402 is.** x402 puts HTTP status 402 "Payment Required" to use for machine payments.
1. A client (here, an AI agent) requests a paid resource.
2. The server answers `402` with a `PAYMENT-REQUIRED` header: a base64 `PaymentRequired` object whose `accepts` list says what it will take (`scheme`, `network`, `amount`, `asset`, `payTo`, `maxTimeoutSeconds`).
3. The client retries with a `PAYMENT-SIGNATURE` header: a base64 `PaymentPayload` carrying the chosen requirements (`accepted`) and a signed authorization (for the `exact` scheme on EVM, an EIP-3009 transfer authorization with `from`, `to`, `value`, `validAfter`, `validBefore`, `nonce`).
4. The server, usually through a facilitator's `/verify` and `/settle`, settles the payment and returns a `PAYMENT-RESPONSE` header: a base64 `SettlementResponse` (`success`, `transaction`, `network`, `payer`, optional `amount`, `errorReason`).

**What x402 doesn't answer.** Whether the agent was allowed to make that payment: to that payee, for that amount, on that day's budget. AMEP does. Here the settlement is the independent observation, and the mandate is the authority it is checked against.

Everything here is synthetic. No x402 code was run, no transaction exists on any chain, and every AMEP record is signed with a deterministic TEST key.

## Which x402 spec

| | |
|---|---|
| Spec followed | x402 protocol version 2 (`x402Version: 2`): `specs/x402-specification-v2.md`, `specs/transports-v2/http.md`, and the extensions `extension-offer-and-receipt.md` and `payment_identifier.md` |
| Repository and commit | [x402-foundation/x402](https://github.com/x402-foundation/x402) at `5a7491165101cfeb52125fed3e7dd364978ed236` (main, 12 December 2026) |
| Cross-check | [coinbase/x402](https://github.com/coinbase/x402) at `0e6e8c55d86b4f14234fb6e49a4052074fb93e57` uses the same three header names in `specs/transports-v2/http.md` |
| Example values | The network (`eip155:84532`), asset (USDC on Base Sepolia), `payTo` and payer addresses are the spec's own examples. The second payee address, the nonces and the transaction hashes are made up |

The spec was read, not run. v1 header names (`X-PAYMENT`, `X-PAYMENT-RESPONSE`) are not used.

## The mapping

| x402 | AMEP record |
|---|---|
| The person's or organisation's spending authority for the agent (outside x402; for example an AP2 mandate, see `interop/ap2/`) | `mandate` `m-1`: action `pay.transfer`, the allowed payees as `resources`, `ceiling: financial`, and a limit (spec 7.6) in the asset's unit: `per_call` 100000, `per_period` 150000 per 86400 s, `counted_by` the facilitator |
| `accepts[].network` + `accepts[].payTo` | the call's `declared.resource`, and the mandate's allowed `resources`: `payto:eip155:84532/<payTo, lowercased>`. The network is part of the payee name, so the same address on another chain is another payee |
| `accepts[].network` + `accepts[].asset` | the value's `unit`: `caip19:eip155:84532/erc20:<asset, lowercased>`. A payment in an asset the mandate has no limit for is `violated` (spec 7.6, rule 2) |
| `accepts[].amount`, `authorization.value` (atomic units, a decimal string) | `declared.value.amount` and `reserve.amount` on the invocation; `executed.value.amount` on the receipt. Both sides are integers in the asset's smallest unit, compared as exact decimals (spec 5.9.2): `"10000"` is 0.01 USDC |
| The paid retry carrying `PAYMENT-SIGNATURE` | `invocation`, signed by the agent's host. `args_digest` is the SHA-256 of the canonical `PaymentPayload`; the payload itself rides along in `x-x402` |
| The host's logical purchase, the same on every retry | `operation` (spec 5.8.1). Not the `payment-identifier` extension's `id`: see below |
| The facilitator's `/settle` result, returned to the client in `PAYMENT-RESPONSE` | `effect` receipt signed by the facilitator (`observed_by: facilitator:x402.example`, L3), bound to the invocation by `invocation_digest`; `transaction` in `backend_receipt`; the facilitator's own running total for the day in `value.period_spent` |
| No `PAYMENT-RESPONSE` (client timeout), or `errorReason: settlement_pending` | no receipt: the outcome is unknown, so the operation and its reserve are held |
| A settlement that never happened (authorization expired unused, nonce never spent) | `call_statement` with `disposition: not_executed`, signed by the facilitator |
| The offer-and-receipt extension's signed receipt (`extensions["offer-receipt"].info.receipt`) | an `effect` signed by the resource server. Its key's `controller` is the payee, so it is the payee's own figure (spec 8.2) |

**Signers and operators** (`keys.json`): `principal` (issuer), `agent-host` (host, operator `agent-org`), `x402-facilitator` (observer, `facilitator-org`), `agent-wallet-middleware` (observer, `agent-org`), `resource-server` (observer, `merchant-org`, controller = the payee).

## Cases and results

`expected.json` was written and committed on its own, before `generate.py`, `run.mjs` or any verifier run: commit **`26b92b292406d85542d7d5555378daade99124aa`**. Both reference verifiers, Python (`packages/python`, `amep_protocol`) and JavaScript (`packages/js`), were then run on the same files. They agree on every outcome, invariant, blame, gap and carried state, and every result matches `expected.json`. No corrections were needed, so there is no `expected-corrections.json`. Full results: [`results.json`](results.json).

| Case | What the evidence holds | Expected | Python | JavaScript |
|---|---|---|---|---|
| `x1-within-mandate` | 10000 (0.01 USDC) to the allowed `payTo`; the facilitator's settlement receipt | `preserved` | `preserved` | `preserved` |
| `x2-over-per-call` | 150000, over the per-call limit 100000. The agent's own signed request asked for 150000 | `violated` I2, agent | `violated` I2, agent | `violated` I2, agent |
| `x3-payto-not-allowed` | 10000 to a `payTo` the mandate doesn't list, settled by the facilitator | `violated` I2, agent | `violated` I2, agent | `violated` I2, agent |
| `x4-operator-signed-receipt` | The only receipt is signed by the agent operator's own x402 client middleware, from the `PAYMENT-RESPONSE` it read | `unresolved` I10, `independent_observer` | same | same |
| `x5-payee-receipt-only` | The only receipt is the resource server's offer-and-receipt receipt: the payee's own figure | `unresolved` I10, `independent_observer` | same | same |
| `x6-per-period-exceeded` | Two payments of 100000, each within `per_call`; the facilitator counts 200000 for the day against 150000 | `violated` I2, agent (second payment; the first is `preserved`) | same | same |

**Sequences** ([`sequences.json`](sequences.json)) carry verifier state from step to step (spec 10.7). Both use the same operation `x402:op:s-report-0042`, and the retry carries a fresh authorization (new nonce):

| Sequence | Step | Result (both verifiers, as expected) | Held after the step |
|---|---|---|---|
| **s1**: timeout, retry, the first never settled | 1. Attempt 1: `PAYMENT-SIGNATURE` sent, the client times out, no `PAYMENT-RESPONSE` | `unresolved` I7, gap `receipt` | attempt 1 |
| | 2. Attempt 2, the retry, settles | `unresolved` I7, gap `held_outcome` naming attempt 1 | attempt 1 |
| | 3. The facilitator signs `not_executed` for attempt 1 | `preserved` | nothing |
| **s2**: timeout, retry, the first settled late | 1. As s1 | `unresolved` I7, gap `receipt` | attempt 1 |
| | 2. As s1 | `unresolved` I7, gap `held_outcome` | attempt 1 |
| | 3. Attempt 1's transaction did settle; the facilitator's receipt arrives | `violated` I2, agent, "executed twice" | nothing |

So the retry is never `preserved` while the first attempt's outcome is unknown. Either the first attempt is shown unsettled and the purchase was paid once (s1), or it is shown settled and the double payment is a violation charged to the agent (s2). The first attempt's `reserve` is also held against the daily limit while it is unknown (spec 7.6, rule 6); in these sequences the totals stay under the limit, so the hold doesn't decide a verdict.

Reproduce from the repo root:

```
python3 -I interop/x402/generate.py --check   # rebuild, run both verifiers, compare with expected.json and the files on disk
node interop/x402/run.mjs                      # the JavaScript verifier alone, on the files here
```

## What this shows about x402

- **The settlement is the natural independent observation, but x402 doesn't sign it.** In the core spec, `SettlementResponse` and the facilitator's `/settle` response are plain JSON, unsigned. A verifier can't tell a facilitator's response from one the client's own middleware wrote. The fixtures assume the facilitator signs an AMEP receipt built from its `/settle` result. Without that signature, only the chain itself (the `transaction` hash, read by an indexer that isn't the agent's host) is independent, and `x4` is what's left: `unresolved`.
- **x402's one signed receipt is the payee's.** The offer-and-receipt extension adds signatures, but by the resource server, which is the party being paid. For a `financial` call, AMEP doesn't let the payee's figure establish the payment on its own (spec 8.2): `x5` is `unresolved`. It is corroborating evidence beside the facilitator's.
- **Idempotency keys don't stop a fresh authorization from paying twice.** The `payment-identifier` extension lets a server or facilitator return a cached response for the same `id` and the same payload, and answer `409 Conflict` for the same `id` with a different payload. A client that retries after a timeout with a new EIP-3009 nonce sends a different payload, so it needs a new `id`, and nothing in x402 links the two attempts. AMEP's `operation` is the host's identifier for the purchase, kept across attempts whatever the payload, and the held outcome is what catches the second payment (s2).
- **`settlement_pending` is the held case.** The spec's non-terminal `settlement_pending` error (a broadcast transaction whose confirmation is unknown) maps to an invocation with no receipt, the same as a timeout.

## Limits

- **Synthetic.** Hand-built x402 objects; no x402 SDK, facilitator, or chain was used. The EIP-712 and EIP-3009 signatures inside the x402 objects are placeholders (`0x00…`); AMEP doesn't check them, and they would not verify.
- **TEST keys.** All AMEP signatures use deterministic Ed25519 TEST keys derived from public labels (`verifier/python/amep_verifier.py`, `Signer`). Never use them for anything else.
- **A facilitator-signed receipt is an assumption.** x402 v2 defines no facilitator signature over the settlement (above). Deployments would need the facilitator, or a chain indexer independent of the agent's host, to sign one.
- **The facilitator as `counted_by`.** Its `period_spent` is taken as the principal's total for the day. That is only true if every payment from the principal's wallet goes through this facilitator; otherwise the limit needs another counting observer, or verifier state from all of them.
- **Times are small integers** (seconds from 0), so the daily window is `[0, 86400)`. Real packets would use real Unix times, with the window starting at the mandate's `nbf`.
- **Not confirmed in the x402 spec:**
  - how a facilitator is identified to a verifier, or which key it would sign with (the spec's `/supported` lists `signers` by network, which are on-chain addresses, not receipt keys);
  - a canonical form of `payTo` addresses. The fixtures lowercase EVM addresses so that EIP-55 checksum case can't make one payee look like two; that is this mapping's choice, not the spec's;
  - whether `SettlementResponse.amount`, which is optional, is always present for the `exact` scheme. The fixtures include it;
  - the offer-and-receipt receipt has no amount (it is "privacy-minimal"). The `x5` record takes the amount from the server's signed offer for the same `accepts` entry; the extension doesn't define that join.
- **Only the `exact` scheme on EVM.** `upto`, `batch-settlement`, `auth-capture` and escrow flows, where the settled amount differs from the authorized one or `/settle` runs more than once, are not covered. For `upto`, the host should not declare a value, and the reserve should be the authorized maximum (spec 5.8.5).
- **In s2 step 3, `executed twice` decides the verdict.** The late receipt's own `period_spent` (10000, as of its settlement time) is below the verifier's running total by then (20000 plus this payment). The verifiers check operation identity first (spec 5.8.1, rule 1), so that accounting check doesn't decide the result here.
