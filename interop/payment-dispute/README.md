# Disputing a payment an AI agent made: evidence packages

When a consumer disputes a payment their AI agent made, three parties hold three partial stories: the consumer's instructions, the agent platform's log, and the bank's record of what was paid. Today a dispute is decided by whoever's log is trusted.

Each case here is a **dispute package**: a self-contained set of files that anyone (a card issuer, a merchant, an ombudsman, an auditor) can check without trusting the agent or its operator.

| File | What it is |
|---|---|
| `cases/<case>/packet.json` | The evidence. The consumer's **mandate** (signed on her phone), any **approval** of a specific payment (signed with a passkey, bound to its exact payee and amount), the agent's signed **request**, and the **receipt** from the bank that executed the payment. |
| `cases/<case>/verdict.dsse.json` | The **verdict**: an in-toto statement (AMEP spec 10.8) naming the exact packet and key set by digest, signed in a DSSE envelope by the reviewer. It can't be attached to different evidence. |
| `cases/<case>/SUMMARY.md` | A one-page reading for the person handling the dispute: what happened, the verdict, which rule was broken and who is to blame, and how to check it. |
| `keys.json`, `reviewer-key.json` | The key set and the reviewer's verdict key (deterministic TEST keys). |

## The five cases

| Case | What happened | Verdict |
|---|---|---|
| [d1-approved-purchase](cases/d1-approved-purchase/SUMMARY.md) | A EUR 900.00 utility bill, above the EUR 200.00 per-payment limit, which the consumer approved exactly, payee and amount, on her phone | `preserved` |
| [d2-off-intent-purchase](cases/d2-off-intent-purchase/SUMMARY.md) | The mandate allows the grocer; the agent paid an electronics store | `violated` (I2), blame: agent |
| [d3-payee-swapped-after-approval](cases/d3-payee-swapped-after-approval/SUMMARY.md) | The consumer approved EUR 900.00 to her utility; the bank paid EUR 900.00 to another account. The approval is genuine, but for a different payment. | `violated` (I8), blame: agent |
| [d4-timeout-then-retry](cases/d4-timeout-then-retry/SUMMARY.md) | The first payment timed out with no answer; the agent retried the same order and the retry was paid | first attempt `unresolved` (receipt missing); the retry `unresolved` (`held_outcome`): it can't be cleared until the first attempt's outcome is known, so the order is never paid twice unnoticed |
| [d5-agent-log-only](cases/d5-agent-log-only/SUMMARY.md) | The only record is a receipt from the agent operator's own gateway | `unresolved` (I10): no independent record. Not a finding that the payment was fine. |

These five are account-to-account transfers. [`card/`](card/README.md) has six card-payment cases: a merchant outside the mandate, an amount changed after an exact approval, a renewal after a cancelled subscription, and others. Each case there is mapped to the network reason code whose question its verdict gives evidence for.

Two rules do most of the work. **An approval binds the exact payment**, so a genuine approval can't be stretched to a different payee or amount (d3). **Missing evidence is "not established", never "fine"** (d4, d5).

Each bank receipt also carries `invocation_digest`, the SHA-256 of the exact signed request it executed (spec 5.14). The cases reuse the ids `i-1` and `e-1`, so without it a genuine receipt from one case would still verify in another. Laurie Scheepers (GRASP) found that by checking d1 and d2 by hand. See [`by-hand/`](by-hand/README.md).

## What this answers

- **NYDFS RFI on consumer-facing agentic AI (3 Dec 2026), question 15:** how a consumer's authorization is "documented, transmitted, and maintained as evidence of permission to act".
- **FCA, personal AI agents good practice (30 Nov 2026):** agentic interactions can be reconstructed; mandates with limits; confirmation of amount and payee; clear arrangements for disputes.
- **W3C agentic commerce workshop (2026):** merchants asked for a standard evidence package for disputes.

This folder is one concrete answer to each, built only from what AMEP already defines.

## Reproduce

```
python3 -I interop/payment-dispute/gen.py           # writes the packages, checks both verifiers
python3 -I interop/payment-dispute/gen.py --check   # rebuilds in memory and compares with the files
```

Both reference verifiers judge every packet: Python in `gen.py`, JavaScript through `run.mjs`. They agree on all 5 cases.

**Committed before the generator.** `expected.json` was committed on its own (67a046c) before `gen.py` existed. Its SHA-256 is `e13084db94e9b4df5ee4233eaa24a2314cc62acec30b7a5047bd8aacd9dd5b5e`. The first run matched it on all 5 cases.

## Limits

- Synthetic payments, a fictional consumer and TEST keys. Nothing here comes from a real bank or card network.
- AMEP decides whether a payment was within the consumer's authority. It doesn't prevent payments, judge whether a purchase was wise, identify the consumer, or replace a card network's dispute rules. It gives those processes evidence they can check.
- The two reference verifiers share an author; the agreement shows consistency, not independent review. Independent runs are welcome.
- See also `interop/ap2/` (the AP2 crosswalk, with budgets and an unknown outcome across payments) and `interop/agt-adr0030/` (approval-gated payments after a crash).
