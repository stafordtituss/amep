# AMEP for agent-initiated payment disputes

When an AI agent pays on someone's behalf and the payment is disputed, the question is no longer "was this the cardholder's device?" It is "was this payment within what the cardholder authorised the agent to do, and who says so?" The usual evidence (IP address, device fingerprint, a human clicking "buy") is missing or meaningless when an agent checks out. The networks' agent programmes focus on authorising the payment beforehand. What counts as evidence afterwards is still open.

AMEP answers that question from signed records, offline, deterministically:

- **preserved**: the payment was within the cardholder's mandate, any approval covered exactly these terms, and a party other than the agent recorded it;
- **violated**: it wasn't, and the verdict names the rule broken and **the first party whose own signed record went outside authority** (the agent, a delegating agent, the host, the server);
- **unresolved**: the records can't settle it, and the verdict names **the record that is missing**. A gap is never read as permission.

Two parties with the same records always get the same answer: AMEP's two reference verifiers (Python and JavaScript, written separately) agree byte for byte on every case below.

## Dispute questions and the cases that answer them

Each row links to a conformance vector: a complete signed packet with its expected verdict, which anyone can re-run.

### "My agent wasn't allowed to buy this"

| Situation | Verdict | Vector |
|---|---|---|
| Paid in an asset or currency the mandate doesn't authorise | violated, I2 | [payment-in-an-asset-the-mandate-does-not-authorize](../vectors/must-reject/payment-in-an-asset-the-mandate-does-not-authorize.json) |
| Over the per-payment limit, with no approval | violated, I2 | [payment-over-the-per-call-limit-without-approval](../vectors/must-reject/payment-over-the-per-call-limit-without-approval.json) |
| Each payment under the limit, together over the monthly limit | violated, I2 | [payments-each-within-the-per-call-limit-but-over-the-period-limit](../vectors/must-reject/payments-each-within-the-per-call-limit-but-over-the-period-limit.json) |
| Under the limit before conversion, over it in the currency actually debited | violated, I2 | [converted-payment-over-the-limit-in-the-debit-currency](../vectors/must-reject/converted-payment-over-the-limit-in-the-debit-currency.json) |

### "I approved a different price"

| Situation | Verdict | Vector |
|---|---|---|
| The terms changed after the cardholder approved them | violated, I8 | [approval-digest-mismatch--toctou](../vectors/must-reject/approval-digest-mismatch--toctou.json) |
| The approval covered the price before fees, not the amount debited | violated, I8 | [an-approval-of-the-amount-before-fees-does-not-bind-the-debit](../vectors/must-reject/an-approval-of-the-amount-before-fees-does-not-bind-the-debit.json) |
| The approval named one merchant, the money went to another | violated, I8 | [a-capped-approval-does-not-cover-another-payee](../vectors/must-reject/a-capped-approval-does-not-cover-another-payee.json) |

### "I was charged twice"

| Situation | Verdict | Vector |
|---|---|---|
| One purchase executed twice | violated, I2 | [one-operation-executed-twice](../vectors/must-reject/one-operation-executed-twice.json) |
| A retry spent the same approval again | violated, I8 | [operation-approval-spent-again-by-a-retried-invocation](../vectors/must-reject/operation-approval-spent-again-by-a-retried-invocation.json) |
| An approval used for a second payment | violated, I8 | [approval-replay--consumed](../vectors/must-reject/approval-replay--consumed.json) |
| The first attempt's outcome is unknown, so its approval is held, not reused | unresolved, I7 | [approval-held-for-an-earlier-call-with-an-unknown-outcome](../vectors/must-reject/approval-held-for-an-earlier-call-with-an-unknown-outcome.json) |
| The unknown first attempt still counts against the spending limit | unresolved, I7 | [earlier-call-with-an-unknown-outcome-holds-the-period-limit](../vectors/must-reject/earlier-call-with-an-unknown-outcome-holds-the-period-limit.json) |

### "Only the merchant says what happened"

From acceptance case 7 of the OpenID AIIM agentic commerce use case (spec section 8.2).

| Situation | Verdict | Vector |
|---|---|---|
| Only the merchant (the payee) recorded the charge | unresolved, I10: needs an independent record | [payment-recorded-only-by-the-payee](../vectors/must-reject/payment-recorded-only-by-the-payee.json) |
| Only the merchant says the payment didn't go through | unresolved, I10 | [payment-reported-not-executed-only-by-the-payee](../vectors/must-reject/payment-reported-not-executed-only-by-the-payee.json) |
| The merchant's figure and the payment provider's differ | unresolved, I10 | [the-payee-s-figure-differs-from-the-payment-provider-s](../vectors/must-reject/the-payee-s-figure-differs-from-the-payment-provider-s.json) |
| The payment provider, which moved the money, recorded it | preserved | [payment-recorded-by-the-party-that-moved-the-money](../vectors/positive/payment-recorded-by-the-party-that-moved-the-money.json) |
| The merchant's figure matches the payment provider's | preserved | [the-payee-s-figure-corroborated-by-the-payment-provider-s](../vectors/positive/the-payee-s-figure-corroborated-by-the-payment-provider-s.json) |

## What each party would keep

| Party | Record | Why it matters in a dispute |
|---|---|---|
| Cardholder | The mandate (what the agent may buy, limits) and any approval of exact terms | Defines what "authorised" means |
| Agent platform | The signed call: what it asked to pay, citing the mandate and approval | Shows what the agent itself claimed |
| Payment provider / acquirer | A receipt of the debit, or a refusal | The independent record of what moved |
| Merchant | Its own figure and order record | Checked against the provider's, never a substitute for it |

The verdict is small and signed (an in-toto statement), so it can travel with a chargeback response, and anyone holding the packet can re-run it.

## Try it

```bash
pip install amep-protocol
amep-protocol check-suite vectors
```

Or open [the browser verifier](https://stafordtituss.github.io/amep/verify/) and drop in any vector above.

AMEP is an open specification (Apache-2.0, IETF individual draft). It is not a dispute-resolution service, and it isn't endorsed by any card network. It is the check that dispute rules for agent payments could rely on.
