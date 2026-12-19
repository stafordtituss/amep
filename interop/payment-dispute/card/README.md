# Disputing a card payment an AI agent made: evidence packages

The cases one folder up (`../cases`, d1–d5) are account-to-account transfers. This folder covers the same problem for **card** payments: an AI agent buys something with the cardholder's card credential, and the cardholder later disputes the charge.

When that happens, the issuer and the merchant each have part of the story. The cardholder has their instructions to the agent, the agent platform has its log, and the issuer has its authorization record. Card dispute rules were written for a person using a card, or a fraudster using it. They weren't written for a third case, where software acted on the cardholder's behalf and may or may not have stayed within what it was told. Industry commentary says the evidence package for that case doesn't exist yet.

Each case here is one such package. It's a set of signed files that anyone can check without trusting the agent or its platform.

| File | What it is |
|---|---|
| `cases/<case>/packet.json` | The evidence. It holds the cardholder's signed **mandate**, any **approval** of one exact purchase, any **revocation** (a cancelled subscription), the agent platform's signed **request**, and the card issuer's signed **authorization record** of what was charged. |
| `cases/<case>/verdict.dsse.json` | The **verdict**. It's an in-toto statement (AMEP spec 10.8) that names the exact packet and key set by digest, signed in a DSSE envelope by the reviewer. |
| `cases/<case>/SUMMARY.md` | A one-page reading for whoever handles the dispute. It says what happened, the question the case answers, and the verdict, with the rule, the blame and any missing evidence. |
| `keys.json`, `reviewer-key.json` | The key set and the reviewer's verdict key. These are deterministic TEST keys. |

## The six cases

Each case answers one question that a dispute raises. The last column names the network reason code that asks that question. The Visa codes and their wording were confirmed in Visa's published rules. The Mastercard numbers come only from secondary sources (see below). This mapping is about **the evidence a verdict gives for that claim. It is not a dispute outcome.** Whether a chargeback succeeds depends on the network's rules, time limits, the merchant's representment and the issuer's judgment. AMEP decides none of that.

| Case | What happened | Verdict | Question, and the reason code that asks it |
|---|---|---|---|
| [c1-within-mandate](cases/c1-within-mandate/SUMMARY.md) | EUR 64.20 at the grocer the mandate names, within its EUR 150.00 per-purchase limit | `preserved` | Did the cardholder authorize this? (Visa 10.4, Mastercard 4837) |
| [c2-merchant-outside-mandate](cases/c2-merchant-outside-mandate/SUMMARY.md) | The mandate names the grocer. The agent charged EUR 89.00 at an electronics store. | `violated` (I2), blame: agent | Did the cardholder authorize this? (Visa 10.4, Mastercard 4837) |
| [c3-amount-raised-after-approval](cases/c3-amount-raised-after-approval/SUMMARY.md) | The cardholder approved exactly EUR 80.00 at the grocer. EUR 120.00 was charged there. | `violated` (I8), blame: agent | Is the amount charged the amount agreed? (Visa 12.5, Mastercard 4834) |
| [c4-recurring-after-revocation](cases/c4-recurring-after-revocation/SUMMARY.md) | A monthly EUR 15.99 subscription. It was renewed on day 0, cancelled by the cardholder on day 10, and renewed again by the agent on day 30. | day 0 `preserved`; day 30 `violated` (I6), blame: agent | Was it charged after the cardholder cancelled? (Visa 13.2, Mastercard 4841) |
| [c5-cancelled-at-the-same-moment](cases/c5-cancelled-at-the-same-moment/SUMMARY.md) | The same subscription, but the cancellation and the renewal are within the parties' clock tolerance of each other | day 0 `preserved`; day 30 `unresolved` (I6, missing: `ordering`) | Was it charged after the cardholder cancelled? (Visa 13.2, Mastercard 4841) |
| [c6-agent-platform-log-only](cases/c6-agent-platform-log-only/SUMMARY.md) | The c1 purchase, but the only record of the charge is the agent platform's own payment log | `unresolved` (I10, missing: `independent_observer`) | Did the cardholder authorize this? (Visa 10.4, Mastercard 4837) |

Some of what this means, case by case:

- **c1 and c2.** A fraud or no-authorization code asks whether the cardholder authorized the transaction. An agent payment doesn't fit the usual answers, because the cardholder didn't make it and a fraudster didn't either. These cases give the narrower answer the evidence supports: whether the cardholder's own signed mandate covered this merchant and amount. Whether a payment outside the mandate is "unauthorized" in the network's sense is a question for the network's rules (see below), not for AMEP.
- **c3.** The approval is genuine, but it's bound to a different amount, so it doesn't cover the charge. The verdict blames the agent because the agent platform's own signed request cites that approval. If the merchant had changed the amount after the agent's request, the records would show that instead.
- **c4 and c5.** These show the two answers a cancellation can get. If the cancellation clearly came first, the renewal is `violated`. If the order can't be told within the clocks' declared tolerance (2 seconds per party here), the result is `unresolved`, and AMEP names `ordering` as the missing evidence. It doesn't guess.
- **c6.** A record from the agent's own side can't establish that the agent stayed within its authority. The issuer's record would. `unresolved` here isn't a finding that the payment was fine, and it isn't a finding that it wasn't.

**What these cases don't cover.** Visa 13.3 and Mastercard 4853 ("not as described", defective goods and similar cardholder disputes) ask about the goods or services. AMEP sees the mandate, the approval and the payment, not what was delivered. So there's no case for them. A verdict could still help one: a `preserved` verdict with an exact approval shows that the merchant and amount were the ones the cardholder approved. The question about the goods stays with the merchant and the issuer.

## What the card networks' rules say, and what was confirmed

These sources were checked on 15 December 2026. **Confirmed** means it was read on a page or PDF the network or protocol owner publishes. **Not confirmed** means it comes only from secondary sources, or the primary source couldn't be reached. Page numbers refer to the Visa PDF.

**Visa Core Rules and Visa Product and Service Rules, edition of 24 October 2026** ([public PDF](https://usa.visa.com/dam/VCOM/download/about-visa/visa-rules-public.pdf))

- Confirmed: section 4.1.23, "Agentic Platform Requirements", runs from p.263 to p.269. It names two roles, an Agentic Payment Enabler and an Agentic Payment Provider. Enablers must enroll in the Visa Intelligent Commerce program and register with Visa (4.1.23.1). A provider may act only on criteria the cardholder defined (4.1.23.4), and may not combine several agentic transactions into one (4.1.23.2).
- Confirmed: under 4.1.23.10 (p.268), the cardholder is responsible for the actions of an Agentic Payment Provider, as though the cardholder had initiated the transaction.
- Confirmed: under 4.1.23.8 (p.267–268), the order confirmation must stay available for at least 120 days from the processing date.
- Confirmed: section 4.1.23 has no dispute procedure of its own for agentic transactions. Not confirmed: whether the dispute chapter (11) mentions agentic transactions anywhere. It couldn't be searched as text.
- Confirmed, the dispute conditions:
  - 10.4, Other Fraud – Card-Absent Environment (11.8.5, p.705): the cardholder denies authorizing or taking part in the transaction.
  - 12.5, Incorrect Amount (11.10.4, p.739–740): the amount is incorrect.
  - 13.2, Cancelled Recurring Transaction (11.11.3, p.762): the cardholder withdrew permission to charge the credential.
  - 13.3, Not as Described or Defective Merchandise/Services (11.11.4, p.767): the goods didn't match their description, or were defective.

**What 4.1.23.10 means for these cases.** If the agent platform is a registered Agentic Payment Provider, Visa's rules treat its transactions as though the cardholder initiated them. So a payment outside the mandate (c2) may not support a 10.4 fraud claim at all. In that event the verdict is still useful, but between the cardholder and the agent platform, not in a chargeback. The c1/c2 mapping above names the question 10.4 asks. It does not say that such a claim would be accepted.

**Mastercard**

- Not confirmed for the current edition: the reason-code numbers and names. They are 4837 (No Cardholder Authorization), 4841 (Cancelled Recurring or Digital Goods Transactions), 4853 (Cardholder Dispute) and 4834 (Point-of-Interaction Error). They appear on vendor sites (Chargeflow, Chargebacks911), but the current Chargeback Guide is on Mastercard Connect, which needs a login, and the public copies couldn't be reached.
- Confirmed, categories only: Mastercard's public *Chargebacks Made Simple* guide lists the categories behind these codes, without their numbers ([PDF](https://www.mastercard.com/content/dam/mccom/shared/business/support/rules-pdfs/chargebacks-made-simple-guide.pdf), p.7). They are no cardholder authorization (fraud); transaction amount differs (point-of-interaction error); and a cardholder's dispute of a recurring transaction and not as described (cardholder disputes).
- Confirmed for an old edition only: the public Chargeback Guide of 13 December 2018 groups "Transaction Amount Differs" (4831) under 4834. Whether that still holds wasn't confirmed.
- Confirmed: Mastercard's agentic commerce guide for developers says standard chargeback rights and dispute processes apply to agentic transactions ([guide](https://developer.mastercard.com/merchant-cloud/documentation/tutorials-and-guides/agentic-commerce-guide/21/)). Agents use Agentic Tokens and register keys, and their requests are signed with Web Bot Auth (RFC 9421). Not confirmed: the Agent Pay page itself, which returned 404.

**How agent identity and the cardholder's instruction are carried today**

- AP2. Confirmed in v0.1 ([spec](https://raw.githubusercontent.com/google-agentic-commerce/AP2/v0.1.0/docs/specification.md)): there are Intent, Cart and Payment mandates, and the user signs the Cart Mandate. The Payment Mandate is shared with the network and the issuer, and signals AI-agent presence and whether the human is present.
- AP2. Confirmed in the current spec, v0.2 ([ap2-protocol.org](https://ap2-protocol.org/ap2/specification/)): there are only two mandates, Checkout and Payment, carried as SD-JWTs. The Payment Mandate is verified by the credential provider, the network and the merchant's processor, and no explicit presence field was found. **v0.1 and v0.2 differ, so any mapping has to name its version.**
- AP2. Confirmed: on 28 April 2026 Google announced it is donating AP2 to the FIDO Alliance ([post](https://blog.google/products-and-platforms/platforms/google-pay/agent-payments-protocol-fido-alliance/)).
- Visa Trusted Agent Protocol. Confirmed ([spec](https://developer.visa.com/docs/trusted-agent-protocol/trusted-agent-protocol-specifications)): agents sign HTTP messages under RFC 9421, and their keys are looked up by `keyid`. The spec has no dispute or liability statement.
- Visa Intelligent Commerce. Confirmed ([concepts](https://developer.visa.com/docs/visa-intelligent-commerce/concepts)):
  - the agent's signature travels in the JSON body and is checked against Visa's agent registry;
  - the cardholder confirms with assurance data such as a Visa payment passkey;
  - purchase instructions are kept as evidence of the authorized transaction for disputes.
- Mastercard Verifiable Intent. Confirmed ([repository](https://github.com/agent-intent/verifiable-intent)): a v0.1 draft of layered SD-JWTs, signed by the credential provider, the user's device and the agent. The repository calls dispute liability ambiguous and leaves dispute resolution out of scope.

So the networks and protocols already carry a signed agent identity, and in some cases a signed cardholder instruction. None of the sources above defines a verdict on whether a charge stayed within that instruction. That is the part these packages supply. The signed mandate and approval here play the role an AP2 mandate, Verifiable Intent credential or Visa purchase instruction would play in a real flow. No mapping to their actual formats is done here.

**What vendor commentary says**

- Chargeflow cites Visa 4.1.23.10 for the cardholder's responsibility, and the 120-day rule. Both were confirmed above against Visa's PDF. Of the four vendors, Chargeflow is the only one that makes the cardholder-responsibility claim.
- Checkout.com, Worldpay and Chargebacks911 say that liability for agent transactions is unsettled or not yet defined. That is their reading, and no network rule confirms or refutes it. What the primary sources do show: Visa's 4.1.23 puts responsibility on the cardholder and has no agent-specific dispute procedure; Mastercard's guide says standard chargeback rights apply; and Mastercard's own Verifiable Intent draft calls dispute liability ambiguous.

## Reproduce

```
node interop/payment-dispute/card/gen.mjs           # writes the packages, checks both verifiers
node interop/payment-dispute/card/gen.mjs --check   # rebuilds in memory and compares with the files
```

The packets, verdicts and summaries are built with the JavaScript SDK (`packages/js`). The generator then runs the Python reference verifier's CLI on every packet:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify <packet> --keys interop/payment-dispute/card/keys.json --json
```

It checks that the two verifiers agree on outcome, invariant, reason, blame and gaps for every payment, and that both match `expected.json`. They do, on all 6 cases. The verdict statement the Python verifier builds for each packet is also byte-identical to the one the JavaScript verifier signed. Two runs of the generator give byte-identical files.

**Committed before the generator.** `expected.json` was committed on its own (d272451), before any generator code was written or run. Its SHA-256 is `68e1edd397b7500cf2d2d6106b922c43068a1dc6118186c1bef5b907ab3d0640`. The expected values were worked out from the spec and the verifier source. The first run matched them on all 6 cases.

## Limits

- Everything here is synthetic: a fictional cardholder, merchants and issuer, and TEST keys. Nothing comes from a real card, issuer, network or network message. The `x-card` members (`credential`, `agent`, `authorization`, `mandate_kind`) are illustrative labels for the reader, not any network's field names. AMEP doesn't read them.
- The independent record here is the issuer's authorization record. In a real dispute, the acquirer's or the network's record could play the same part. A record signed by a key the merchant controls wouldn't count as independent for a payment to that merchant (spec 8, I10).
- AMEP decides whether a payment was within the cardholder's authority, on the evidence. It doesn't decide disputes, allocate liability, judge the goods, or replace any network's dispute rules or time limits. It gives those processes evidence they can check.
- The two reference verifiers share an author, so their agreement shows consistency, not independent review. Independent runs are welcome.
