# AP2 payments, evaluated afterwards by AMEP

[AP2](https://ap2-protocol.org/) (Agent Payments Protocol) gives an agent payment two signed mandates:
- the user's **open** mandate, with constraints such as allowed payees, an amount range and a budget;
- the agent's **closed** mandate for one payment.

Processors return signed receipts.

**AP2 checks before the payment.** The credential provider, network and processor evaluate the closed mandate against the open mandate's constraints. AP2's dispute procedure re-verifies the artifacts and their hash links, but leaves dispute resolution itself out of scope. Nothing in AP2 decides, **afterwards**, whether what was processed stayed within the mandate.

**That's the question AMEP answers.** The `ap2` profile (`packages/conformance/src/profiles/ap2.mjs`) first checks the artifacts by AP2's rules: ES256 signatures, SD-JWT disclosures, and the closed mandate's `sd_hash` binding to the open one. It then builds AMEP evidence:

| AP2 | AMEP |
|---|---|
| Open payment mandate: allowed payees, `amount_range` max, `budget` | Mandate: `payments.send` to those payees, ceiling `financial`, `per_call` and per-period limits in `iso4217:<currency>` |
| Closed payment mandate (agent-signed) | Invocation, with the payment amount as its `reserve` |
| Payment receipt `Success`, bound by `reference` | Executed effect, observed by the processor, with the amount it states, or the closed mandate's when it states none (see "The settled amount" below) |
| Settlement observation, signed by a party that re-read the settlement (not in AP2) | A second executed effect, observed by that party, with the amount and recipient it read |
| Payment receipt `Error` | A `not_executed` call statement by the processor |
| No receipt, or one bound to another mandate | Nothing: the payment stays `unresolved`, and its reserve is held |

Payments are evaluated as they settle, one packet per payment, with verifier state carried between them. So an earlier payment counts toward the budget, and an unknown one is held.

## Results

**For a crosswalk:** [verdicts.json](verdicts.json) is AMEP's column, regenerated and checked by `node interop/ap2/verdicts.mjs [--check]`.
- **It gives, for every bundle:**
  - each payment's outcome, deciding invariant, blame and named gaps;
  - which AP2 artifact checks failed.
- **It's pinned** to the SHA-256 of the exact fixture files it was computed from.
- **To compare implementations,** join on the bundle name.
- **Joined with an independent column:** Brennan Zambo ran an AER-1 column over the same pinned fixtures and published the join, one row per payment: [aer1-kit `interop/ap2-crosswalk-joined-table-2026-11-23.md`](https://github.com/zambodotdev/aer1-kit/blob/main/interop/ap2-crosswalk-joined-table-2026-11-23.md) (AP2 #402). Of 22 payment rows, 10 agree and 12 diverge: 10 because the columns answer different questions (the record against the decision), and 2 where the same facts draw a different refusal. Every AMEP row in the join matches `verdicts.json`.
- **A third column, APAF-1:** nmatt1 (paymnts) ran an independent verifier column over the same pinned fixtures, so the join reads three ways: [`interop/ap2/apaf1-column.json`](https://github.com/nmatt1/paymnts-trail-head-conformance/blob/e4564ad/interop/ap2/apaf1-column.json) ([AP2 #402](https://github.com/google-agentic-commerce/AP2/issues/402#issuecomment-7131341440)). Every AMEP row matches, including the `held_outcome` gap on s9 txn-2 and the signature gap on s8. Their re-run over the second SDK family with checkouts (33 rows, [at `7b7388e`](https://github.com/nmatt1/paymnts-trail-head-conformance/blob/7b7388e/interop/ap2/apaf1-column.json)) agrees on both checkout-binding cases. Brennan's join table is at [`a923247`](https://github.com/zambodotdev/aer1-kit/blob/a923247/interop/ap2-crosswalk-joined-table-2026-11-23.md).

The table is in [COMPARISON.md](COMPARISON.md), regenerated and checked by `node interop/ap2/compare.mjs [--check]`. The three scenarios where AMEP adds most:
- **`s6-budget`:** two payments, each within `amount_range`, that together exceed the budget. AMEP finds the second payment `violated` (I2), using past spend it derives from the processors' signed receipts.
  - AP2's SDK evaluates a budget cumulatively only when the verifier supplies past spend itself (`MandateContext.total_amount`). Without that, it reports "Missing mandate context required to evaluate budget".
  - The comparison's AP2 column checks each payment alone, without that context.
- **`s9-unknown-then-second`:** the first payment's receipt never arrives. AMEP holds its amount, so the second payment, which would exceed the budget if the first went through, is `unresolved` with gap `held_outcome`, instead of `preserved`.
- **`s5-lost-receipt`, `s7`:** without a receipt bound to the closed mandate, the payment is `unresolved`, never "fine".

Where AP2's own checks would refuse a payment (`s2` over range, `s3` wrong payee), AMEP independently finds the processed payment `violated`, with blame on the agent. That's the after-the-fact check a dispute needs when a payment slipped through. AP2's credential provider rejects these closed mandates beforehand, so the scenarios assume it didn't.

## Where AMEP goes further than AP2

Each row is a result on the bundles here, most of them produced by AP2's own SDK:

| Question a dispute asks | AP2 (spec and SDK at `e1ea56d`) | AMEP | Evidence |
|---|---|---|---|
| Did the processed payment stay within the mandate? | Checked **before** payment; the dispute procedure re-verifies artifacts and leaves resolution out of scope | Decided **afterwards**, per payment, by a party that signed none of it: `preserved`, `violated` with blame, or `unresolved` naming the missing record | every scenario |
| Was the budget respected across payments? | The verifier must supply past spend itself (`MandateContext.total_amount`); without it, "Missing mandate context" | Recomputed from the processors' signed receipts, so anyone holding the evidence can recompute it | `s6`, `sdk-budget` |
| What about a payment whose outcome is unknown? | Not addressed | Its amount is held: a later payment that would breach the budget if the first went through is `unresolved`, never `preserved` | `s9` |
| One consent redeemed twice (AP2 #346)? | The SDK's verifier accepts the identical chain again; both receipts carry the same reference | Each closed mandate becomes an AMEP intent limited to its own payee and amount per call, so a second execution under it is `violated` (I2) even when the total fits every limit | `s10`, `s11`, `sdk-redeemed-twice` |
| Is the receipt bound to this payment? | Two rules (#405); the SDK's binds by digest, the spec's describes a hash nobody computes | Accepts either and reports which matched; a missing or misbound receipt leaves the payment `unresolved` | `s5`, `s7` |
| Was the mandate altered after signing? | Rejected by verification | `unresolved`, with the signature gap's cause (`missing`) | `s8` |
| Can a second party check the conclusion? | No verdict format | Signed, re-derivable verdict records (spec 10.8), byte-identical across two implementations | `verdicts.json` |

**What AP2 does that AMEP relies on rather than replaces:** checking signatures, disclosures and constraints before payment, and issuing receipts. AMEP adds the decision afterwards; it doesn't stand between the agent and the processor.

**Blame for a double redemption** names the agent's call, the authority it exceeded. AP2's records don't show whether the second presentation came from the agent or from someone replaying it.

## Limits, stated plainly

- **Checked against AP2's own SDK.** `make_sdk_bundles.py` produces eight bundles with AP2's Python SDK (github.com/google-agentic-commerce/AP2, `code/sdk/python`, commit `e1ea56d`), stored in `packages/conformance/test/fixtures/ap2/sdk-bundles.json`.
  - **What they cover:**
    - within the mandate, over the range, the wrong payee, declined, a lost receipt, and over the budget;
    - one bundle using the `issuer_jwt_hash` binding;
    - one closed mandate presented and processed twice (`sdk-redeemed-twice`, AP2 #346).
  - **Results:** every SDK artifact passes AP2's checks as the profile implements them, and receipts bind by the SDK's reference rule. AMEP's verdict on each is as expected, and a test pins both.
  - **To regenerate:** install the SDK's dependencies in a virtual environment, then run `PYTHONPATH=<AP2>/code/sdk/python python make_sdk_bundles.py out.json`. ECDSA signatures are randomized, so the bytes differ each time; the verdicts don't.
  - **This first family omits `payment.reference`,** which AP2's schema requires on every open payment mandate (`open_payment_mandate.json`, `contains`). Found by nmatt1's APAF-1 column ([AP2 #402](https://github.com/google-agentic-commerce/AP2/issues/402)). The family stays as it is, because others have pinned its hash; the second family below is schema-valid.
- **A second SDK family, with checkouts** (`make_sdk_bundles_v2.py`, `packages/conformance/test/fixtures/ap2/sdk-bundles-v2.json`, verdicts in `verdicts-checkout.json`). It follows the flow of AP2's own shopping-agent and merchant samples:
  - every open payment mandate carries `payment.reference`, whose `conditional_transaction_id` is the hash of the user's open checkout mandate (`compute_sd_hash`);
  - each payment's `transaction_id` is the `checkout_hash` of the merchant's signed checkout JWT;
  - the agent's closed checkout mandate, presented under the open checkout mandate, carries that JWT and its hash.

  **The profile now checks this link.** It verifies each checkout chain (the user's signature on the open checkout, the agent's on the closed one, the hop binding, the hash of the checkout JWT, and the merchant's signature when the verifier trusts a merchant key). It then gives each payment the open checkout it was actually made under, and the AMEP resource carries it (`payee:<id>/checkout:<hash>`). The eight scenarios above give the same verdicts. Two more:
  - `sdk-ref-other-checkout`: the payment is for a checkout made under another open checkout mandate, the reuse AP2's security considerations warn about. AMEP: `violated` (I2). AP2's SDK reports "PaymentReference mismatch" when given the presented checkout's hash.
  - `sdk-ref-checkout-absent`: no checkout chain is presented, so the reference can't be checked. The importer doesn't sign the payment, and AMEP answers `unresolved`; `ap2_checks_failed` names the missing chain.
  - **To regenerate:** as above, with `make_sdk_bundles_v2.py`.
  - **The eleven synthetic scenarios** in COMPARISON.md use the same serialization, plus three cases the SDK can't produce: a receipt for another mandate, an altered mandate, and an unknown first payment.
- **AP2's specification and SDK disagree** on the receipt `reference`:
  - the specification says it is "calculated in the same manner as the `sd_hash`", meaning over the closed SD-JWT with its disclosures;
  - the SDK hashes the closed mandate's issuer JWT alone, so a receipt stays bound however the mandate was presented.

  The profile accepts either and reports which rule matched. The fixtures follow the SDK.
- **Units differ between constraints.** `amount_range` is in integer minor units (20000 means 200.00), but `budget.max` is a major-unit number (the SDK's `Budget.max: float`, so 300.0 means 300.00). The profile reads each as AP2 defines it.
- **Payment receipts carry no amount.** Where a receipt states none, the executed value is the closed mandate's amount, on the processor's signed word that it processed that mandate, and the payment's `amount_basis` says `closed_mandate`: the amount was not checked. That is every executed payment in `verdicts.json` and `verdicts-checkout.json`. A processor that charged a different amount shows up only if its receipt, or someone who re-read the settlement, says so (below).
- **Not mapped:** `amount_range` minimum, `agent_recurrence`, `allowed_payment_instruments`, `allowed_pisps` and `execution_date`. Each is reported as a gap when present. `payment.reference` is mapped when the bundle presents the checkout chains, and reported as a gap when it doesn't. The checkout's own constraints (line items, allowed merchants) are not evaluated: AMEP checks that the payment is for the checkout the user named, not what that checkout contained.
- **The budget's starting total** of zero rests on the importer's assertion that the bundle holds every payment under the open mandate. Without that, AMEP returns `unresolved` (spec 7.6, rule 5).

## The settled amount (AP2 #424)

holistis found ([AP2 #424](https://github.com/google-agentic-commerce/AP2/issues/424)) that AP2's receipts carry no amount, and that a verifier which ignores one a receipt does carry passes a wrong amount. This profile did both: it took the executed amount from the closed mandate, and nothing in its output said the amount was never checked. It now reads the shape that thread converged on, and says what each amount rests on.

**What a receipt may state.** Neither claim is in AP2's schema; the profile reads them where present:
- `settled_amount`: `{ amount, currency | asset, network?, source, figure?, gross?, fee?, net? }`. The amount is an integer string in minor units (ISO 4217 `currency`) or atomic units (CAIP-19 `asset`, which names its chain; `network`, if given, must match it). `source` is required: `processor_asserted` or `chain_observed`. The figure compared is the gross, what the payer paid, fees included (spec 5.9.2). A receipt can state the net instead, as `figure: "net"` with its `fee`; where gross, fee and net are all stated, net must be gross − fee. Shape from VoiceScapee, holistis and babyblueviper1 on #424.
- `settlement_ref`: `{ network, id }`, the settlement the receipt cites, which a third party can re-read (a transaction on a public chain). Card rails have none.

**A settlement observation** is a separate record, signed by a key the verifier trusts as a settlement reader (`trust.settlementJwk`), not the processor's: `{ iss, iat, network, tx_hash, asset, payer, logs }`. The profile reads the amount from the transaction's ERC-20 `Transfer` logs itself: the transfers of the asset from the payer, which must all go to one recipient. It becomes a second AMEP effect, from an observer other than the processor.

**How it's judged.** Where a receipt states an amount or cites a settlement, the closed mandate's amount is declared as the call's value (spec 5.8.5). An executed figure that departs from it, the processor's or the settlement reader's, is then `violated` (I2), blamed on the server: the agent asked for what it was allowed to, and the executing side's own record shows something else. A recipient on chain that isn't the payee the closed mandate names is a different resource, so also a departure. Each payment's `amount_basis`:

| `amount_basis` | The executed amount rests on |
|---|---|
| `settlement` | a settlement re-read by a party other than the processor |
| `receipt` | the processor's own stated figure |
| `closed_mandate` | nothing but the closed mandate: no receipt stated an amount, so it was **not checked** |
| `none` | nothing: not established, so the payment is `unresolved` (I7), need `value` |
| `null` | nothing executed (declined, or no receipt) |

**An amount the profile can't read is unknown, not absent.** A bare number, a decimal, an unknown currency, no `source`, or a split that doesn't add up gives the processor's effect no value, so the payment is `unresolved` (I7), need `value`. `amount_gap` says `interpretable_amount`.

**The strict reading** (`amepOf(an, { strictAmount: true })`, the profile's `executedAmount` option) is opt-in: an amount nothing but the closed mandate states is not established. A receipt with no amount is then `unresolved` (I7), need `value`, `amount_gap` `executed_amount`; one whose cited settlement can't be read, `amount_gap` `settlement`. The default keeps the closed mandate's amount, so no published reading moves, and `amount_basis` shows it wasn't checked.

**The column** is [verdicts-amount.json](verdicts-amount.json): each bundle's result, by default and strict, with its `amount_basis` and three pairwise readings (receipt vs mandate, receipt vs settlement, settlement vs mandate: `match`, `mismatch`, `not_established`, `uninterpretable`). It also gives the `amount_basis` of every payment in `verdicts.json` and `verdicts-checkout.json`. Those two keep every byte, because holistis, nmatt1 and Brennan Zambo pinned them. The expected results were committed first, in `packages/conformance/test/conformance.test.mjs`. The table is the second one in COMPARISON.md.

**The cases** (`packages/conformance/test/fixtures/ap2/amount-bundles.json`):
- **babyblueviper1's five** ([settlement-amount/vectors.json](https://github.com/babyblueviper1/invinoveritas/blob/3eca2f0bf836766407ebd78dad8b063b1c1c9137/examples/payment-receipt/settlement-amount/vectors.json), read as data; his checker was not run). The settlement is a real 1.00 USDC payment on Base, with its logs from his file. The mandate and receipt amounts are his test inputs, not signed AP2 objects; here they are wrapped in AP2 mandates and receipts signed with test keys, and the settlement observation is signed by a test key standing for a chain reader. His pairwise columns and AMEP's agree on every row. One verdict needs a word: in `receipt_states_no_amount` the receipt states nothing, but the settlement shows 1.00 moved to the payee the mandate names, so AMEP reads `preserved` with `amount_basis` `settlement`.
- **VoiceScapee's split**: gross, fee and net stated, or the net stated as net with its fee, is not a short payment (`preserved`); a split that doesn't add up is `unresolved`.
- **holistis's and zambodotdev's rows**: a stated 99999.00 against a 199.00 mandate is `violated` (I2), blame server (it read `preserved` before); a receipt with no amount stays `preserved` by default with basis `closed_mandate`, and is `unresolved` under the strict reading; holistis's bare `amount: 199` is `unresolved`, not ignored. A receipt in EUR against a USD mandate is `violated`: AMEP never converts between units.
- **`s12-over-range-declined`**: a closed mandate over `amount_range`, declined by the processor. AMEP reads `preserved`: under spec 5.13.3 rule 2, scope findings (the amount over the range) aren't charged on a refused attempt, while authority findings would be, and the processor, independent of the agent, signed that nothing executed. BotVow fails such an attempt in `check-mandate` (Santiago1971 on [AP2 #402](https://github.com/google-agentic-commerce/AP2/issues/402)), so this is a divergence by design, now a row both columns can join.

**Limits of this reading:**
- A CAIP-19 asset in `payment_amount.currency` and `amount_range.currency` is the profile's assumption for a stablecoin payment, not AP2 text. A budget in an asset is not mapped.
- The payee on chain is checked only where the mandate names it as a CAIP-10 account on the settlement's network.
- A settlement that pays several recipients (an on-chain fee split) is not readable to this profile: the payment rests on the receipt's figure, or is `unresolved` under the strict reading.
- The settlement reader is trusted for which transaction and which payer it read; the profile decodes the logs, it doesn't fetch them.

## Findings for AP2

Each was observed in AP2's own code at `e1ea56d`:
1. **The receipt `reference` rule** (reported as [AP2 #405](https://github.com/google-agentic-commerce/AP2/issues/405)). The specification says the `sd_hash` manner (over the closed SD-JWT with its disclosures). The SDK hashes only the closed issuer JWT (`MandateClient.get_closed_mandate_jwt`). Across the 22 receipts in the fixtures, 21 match the SDK rule, none the specification's, and one (`s7`) neither. The closed hop commits the payment's claims by digest, so the SDK's rule binds this payment; the specification text is what needs to change.
2. **Budget arithmetic** (already reported in AP2 #339, #368 and #377). `BudgetEvaluator` computes `int(self.constraint.max * 100)`. With floating point, a budget of 1.15 becomes 114 cents and 0.29 becomes 28: one cent less than intended. It also assumes two decimal places for every currency (wrong for JPY's zero, or BHD's three).
3. **A budget depends on caller-supplied past spend** (raised in [AP2 #402](https://github.com/google-agentic-commerce/AP2/issues/402)) (`MandateContext.total_amount`). Nothing in a bundle lets a third party recompute it afterwards. AMEP's answer is to derive it from signed receipts, and to hold unknown outcomes.
4. **Open mandates may omit `exp`.** The SDK model makes it optional, so an open payment mandate can be valid indefinitely. The profile reports this as a problem rather than assuming a window.
