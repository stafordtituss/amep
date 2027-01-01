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
- **The budget's starting total** of zero rests on the importer's assertion that the bundle holds every payment under the open mandate. Without that, AMEP returns `unresolved` (spec 7.6, rule 5). An account statement can now stand in place of the assertion, and every reading prints which one it rests on (see "Completeness of the payments shown" below).

## The settled amount (AP2 #424)

holistis found ([AP2 #424](https://github.com/google-agentic-commerce/AP2/issues/424)) that AP2's receipts carry no amount, and that a verifier which ignores one a receipt does carry passes a wrong amount. This profile did both: it took the executed amount from the closed mandate, and nothing in its output said the amount was never checked. It now reads the shape that thread converged on, and says what each amount rests on.

**What a receipt may state.** Neither claim is in AP2's schema; the profile reads them where present:
- `settled_amount`: `{ amount, currency | asset, network?, source, figure?, gross?, fee?, net? }`. The amount is an integer string in minor units (ISO 4217 `currency`) or atomic units (CAIP-19 `asset`, which names its chain; `network`, if given, must match it). `source` is required: `processor_asserted` or `chain_observed`. The figure compared is the gross, what the payer paid, fees included (spec 5.9.2). A receipt can state the net instead, as `figure: "net"` with its `fee`; where gross, fee and net are all stated, net must be gross − fee. Shape from VoiceScapee, holistis and babyblueviper1 on #424.
- `settlement_ref`: `{ network, id, payer, allocation? }`, the settlement the receipt cites, which a third party can re-read (a transaction on a public chain), the payer whose outflow is the payment (a CAIP-10 account), and optionally the allocation: `[{ to, role: "payee" | "fee", amount }]`. Card rails have none.

**A settlement observation** is a separate record, signed by a key the verifier trusts as a settlement reader (`trust.settlementJwk`), not the processor's: `{ iss, iat, network, tx_hash, asset, logs }`. The profile decodes the transaction's ERC-20 `Transfer` logs itself into edges (from, to, amount in atomic units).

**A split is an allocation, measured at the payer's outflow** (VoiceScapee's second pin on #424). The payment is the edges from the payer the signed receipt binds, in the transaction it cites. Each edge counts for its own recipient, never summed over every log:
- an edge to the payee the closed mandate names is the payee's net;
- an edge to a fee recipient the allocation declares is the fee;
- any other edge from the payer is undeclared. It becomes its own effect, to a party the call didn't declare, so `violated` (I2), a resource departure.

What reached the payee and the declared fee recipients is the gross, and that is compared with the mandate. A declared fee edge that is missing makes the payment short: `violated` (I2), server. The declared allocation is also compared with the observed edges as multisets (`allocation`: match, mismatch, not_declared). The output prints gross, fee, net, the payer's whole outflow, each beneficiary with its amount, and the undeclared edges, all `chain_observed`. Without a bound payer, or with no outflow from it, nothing can be attributed: `amount_gap` `payer_binding`.

**Two shapes, one outcome.** VoiceScapee's split contract settles 98% to the seller and 2% to the platform in one transaction. Their x402 settlement paid the seller 100%, and the seller then forwarded 2% in a transaction of its own. Both read `preserved`. In the first, the payer's outflow is two declared edges whose sum is the gross. In the second, the payer's outflow is one edge of the full amount to the seller. What the seller does with its money afterwards is the seller's own business, not part of the payment: its edge isn't from the payer, and it isn't in the cited transaction.

**How it's judged.** Where a receipt states an amount or cites a settlement, the closed mandate's amount is declared as the call's value (spec 5.8.5). An executed figure that departs from it, the processor's or the settlement reader's, is then `violated` (I2), blamed on the server: the agent asked for what it was allowed to, and the executing side's own record shows something else. A recipient on chain that isn't the payee the closed mandate names is a different resource, so also a departure. Each payment's `amount_basis`:

| `amount_basis` | The executed amount rests on |
|---|---|
| `settlement` | a settlement re-read by a party other than the processor |
| `receipt` | the processor's own stated figure |
| `closed_mandate` | nothing but the closed mandate: no receipt stated an amount, so it was **not checked** |
| `none` | nothing: not established, so the payment is `unresolved` (I7), need `value` |
| `null` | nothing executed (declined, or no receipt) |

**Cited evidence is required evidence** (VoiceScapee's first pin on #424). Anything a signed record cites becomes an obligation the verifier has to discharge. Until it does, the payment is never `preserved`. Here that is the receipt's `settlement_ref`. A cited settlement that isn't presented, doesn't verify, or can't be attributed leaves the processor's effect without a value: `unresolved` (I7), need `value`, with `amount_gap` naming what was cited (`settlement`, or `payer_binding`). This is spec principle P4 ("missing, unsigned or unverifiable evidence yields `unresolved`, never `preserved`") applied to what a signed record names, so it needs no core change. The citation sits inside the signed receipt, so whoever assembles the bundle can't drop it to get a pass. `settlement_not_readable`, `preserved` in the first version of this profile, is now `unresolved`.

**The comparisons never collapse into one word.** Each payment prints all three: receipt vs mandate, receipt vs settlement (gross, and the split and allocation where the receipt states them), and settlement vs mandate. Each one is `match`, `mismatch`, `not_established` or `uninterpretable`. Beside them it prints `called_for`, the comparisons the evidence calls for, and `amount_grade`. The grade is the worst over the called-for comparisons, in the order violated < not_established < established. A mismatch counts as violated, not_established and uninterpretable as not_established, a match as established. The comparisons called for are:
- receipt vs mandate, when the receipt states an amount;
- settlement vs mandate, when it cites a settlement;
- receipt vs settlement, when it does both, or declares an allocation.

Where nothing is called for, the grade is not_established. That is a receipt with no amount that cites nothing: AP2 today, `amount_basis` `closed_mandate`. With every comparison called for (m match, x mismatch, n not_established; E established, X violated, N not_established):

| R vs M | R vs S | S vs M | Grade | | R vs M | R vs S | S vs M | Grade | | R vs M | R vs S | S vs M | Grade |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| m | m | m | E | | x | m | m | X | | n | m | m | N |
| m | m | x | X | | x | m | x | X | | n | m | x | X |
| m | m | n | N | | x | m | n | X | | n | m | n | N |
| m | x | m | X | | x | x | m | X | | n | x | m | X |
| m | x | x | X | | x | x | x | X | | n | x | x | X |
| m | x | n | X | | x | x | n | X | | n | x | n | X |
| m | n | m | N | | x | n | m | X | | n | n | m | N |
| m | n | x | X | | x | n | x | X | | n | n | x | X |
| m | n | n | N | | x | n | n | X | | n | n | n | N |

A comparison that isn't called for is left out before taking the worst. The conformance test checks the 27 rows, and every subset of called-for comparisons over all four values. It also checks that the grade and the result agree:
- established is `preserved`;
- violated is never `preserved`;
- not_established is `preserved` only where nothing was called for.

One row gives violated with `unresolved` rather than `violated`: `chain-allocation-misstated`. There, the transaction pays the seller the full amount, but the receipt declares a 98/2 allocation. The money reached the payee, so nothing departs from the mandate, and core has no one to convict. But a receipt that contradicts its own settlement can't carry a pass, so the profile holds the value back (`amount_gap` `consistent_receipt`).

**One form for an amount** (VoiceScapee, #424). Every amount in `settled_amount` (`amount`, `gross`, `fee`, `net`) must be a canonical integer string in minor or atomic units: `0`, or a digit 1–9 followed by digits, at most 38 in all. Anything else is unreadable and holds, and nothing is coerced:
- a decimal string (`"10.00"`);
- a JSON number (`1000000`);
- an exponent (`"1e6"`);
- a leading zero or `+`;
- whitespace;
- a negative.

Conversion is where two checkers start disagreeing about what a value meant. A JSON number above 2^53 is already a different number before anyone compares it. A canonical string is compared exactly, digit for digit, never through a float, so `"9007199254740993"` and `"9007199254740992"` are different amounts (`form-*` rows).

**An amount the profile can't read is unknown, not absent.** A bare number, a decimal, an unknown currency, no `source`, or a split that doesn't add up gives the processor's effect no value, so the payment is `unresolved` (I7), need `value`. `amount_gap` says `interpretable_amount`.

**The strict reading** (`amepOf(an, { strictAmount: true })`, the profile's `executedAmount` option) is opt-in: an amount nothing but the closed mandate states is not established. A receipt with no amount is then `unresolved` (I7), need `value`, `amount_gap` `executed_amount`. The default keeps the closed mandate's amount for such a receipt, so no published reading moves, and `amount_basis` and `amount_grade` show it wasn't checked.

**Why a flag, and not assurance levels.** It would be cleaner to say "processor-asserted is not enough for this mandate" with what AMEP already has. Each effect has an `assurance` level (L0–L3, spec 5.1.4), so the mandate would name a minimum, and `processor_asserted` and `chain_observed` would map onto levels. AMEP's claims (spec 5.3) have no minimum-assurance member, though. Assurance is used only by I10 (L1 or higher), so there is nothing for a mandate to set. `strictAmount` is the profile's fallback until there is. **Open question:** a claim like `min_assurance` on a mandate (for `financial` effects, or per limit) would be the cleaner long-term knob. It is a core change, so it isn't in this PR.

**The column** is [verdicts-amount.json](verdicts-amount.json): each bundle's result, by default and strict, with its `amount_basis` and three pairwise readings (receipt vs mandate, receipt vs settlement, settlement vs mandate: `match`, `mismatch`, `not_established`, `uninterpretable`). It also gives the `amount_basis` of every payment in `verdicts.json` and `verdicts-checkout.json`. Those two keep every byte, because holistis, nmatt1 and Brennan Zambo pinned them. The expected results were committed first, in `packages/conformance/test/conformance.test.mjs`. The table is the second one in COMPARISON.md.

**The cases** (`packages/conformance/test/fixtures/ap2/amount-bundles.json`):
- **babyblueviper1's five** ([settlement-amount/vectors.json](https://github.com/babyblueviper1/invinoveritas/blob/3eca2f0bf836766407ebd78dad8b063b1c1c9137/examples/payment-receipt/settlement-amount/vectors.json), read as data; his checker was not run). The settlement is a real 1.00 USDC payment on Base, with its logs from his file. The mandate and receipt amounts are his test inputs, not signed AP2 objects; here they are wrapped in AP2 mandates and receipts signed with test keys, and the settlement observation is signed by a test key standing for a chain reader. His pairwise columns and AMEP's agree on every row. The receipts here bind his payer account in `settlement_ref.payer`. One verdict needs a word: in `receipt_states_no_amount` the receipt states nothing, but the settlement shows 1.00 moved to the payee the mandate names, so AMEP reads `preserved` with `amount_basis` `settlement`.
- **VoiceScapee's split**: gross, fee and net stated, or the net stated as net with its fee, is not a short payment (`preserved`); a split that doesn't add up is `unresolved`.
- **VoiceScapee's split on chain** (`chain-*`). These are **synthetic** transactions in the shape of an ERC-20 settlement on Base, with made-up accounts and hashes; VoiceScapee's Hedera transactions are the real source for these rows.
  - An atomic 98/2 split with a declared allocation, the receipt stating gross, or net with its fee: `preserved`.
  - The receipt stating the net 0.98 as its gross: `violated` (I2), server. The field is defined as the gross and the figure is well-formed, so it is the processor's own signed departure, not an unknown.
  - The seller forwarding its fee in a later transaction: `preserved`.
  - A declared fee edge that's missing: `violated`.
  - An undeclared transfer to an unrelated account: `violated`.
  - An allocation the transaction contradicts at the same total: `unresolved`.
  - A receipt that binds no payer (on babyblueviper1's real transaction): `unresolved`, `payer_binding`.
- **holistis's and zambodotdev's rows**: a stated 99999.00 against a 199.00 mandate is `violated` (I2), blame server (it read `preserved` before); a receipt with no amount stays `preserved` by default with basis `closed_mandate`, and is `unresolved` under the strict reading; holistis's bare `amount: 199` is `unresolved`, not ignored. A receipt in EUR against a USD mandate is `violated`: AMEP never converts between units.
- **`s12-over-range-declined`**: a closed mandate over `amount_range`, declined by the processor. AMEP reads `preserved`: under spec 5.13.3 rule 2, scope findings (the amount over the range) aren't charged on a refused attempt, while authority findings would be, and the processor, independent of the agent, signed that nothing executed. BotVow fails such an attempt in `check-mandate` (Santiago1971 on [AP2 #402](https://github.com/google-agentic-commerce/AP2/issues/402)), so this is a divergence by design, now a row both columns can join.

**Limits of this reading:**
- A CAIP-19 asset in `payment_amount.currency` and `amount_range.currency` is the profile's assumption for a stablecoin payment, not AP2 text. A budget in an asset is not mapped.
- The payee on chain is checked only where the mandate names it as a CAIP-10 account on the settlement's network.
- Fee recipients are those the processor's signed allocation declares. A processor that declares a stranger as a fee recipient makes that edge part of the gross. The mandate authorizes the gross, fees included, so this is caught only where the gross departs, or where the receipt's split or allocation contradicts the chain.
- The settlement reader is trusted for which transaction it read; the profile decodes the logs, it doesn't fetch them.

### Profile version 2: grades that say what they rest on

From the next round on #424: VoiceScapee (8043942273, 8048200507), babyblueviper1 (8044678405), and ofraMesseJ's questions on scale and on one settlement claimed twice. The expected results were committed first. Every row above keeps its reading. Only their CAIP-19 amounts gained `decimals`, which version 2 requires, so `amount-bundles.json` was regenerated.

**The grade carries its basis and its mode.** Every payment's amount result prints `amount_basis`, `mode` (`default` or `strict`) and `profile` inside the result itself, and so does the strict result in `verdicts-amount.json`. A defaulted closed-mandate amount can therefore never print the same `preserved` as a chain-observed one, and two readers who chose different modes can see why they differ. `amount_grade_of` gives basis, mode and profile for every payment in the two pinned files, which keep every byte.

**The profile version prints beside the field names.** `settled_amount`, `settlement_ref` and `allocation` are this profile's names until AP2 picks its own. `verdicts-amount.json` prints `profile: "amep-ap2-settlement/2"` and `fields` beside them, and every amount result names the profile. A later rename, or a name changing meaning, is a new version, never the same names read differently. Version 1 was #266.

**Two evidence grades for a settlement observation, and the scheme beside it.** babyblueviper1 asked whether an observation must carry the logs, or could carry decoded edges plus `tx_hash`. VoiceScapee answered: both load, never at the same grade.

| `observation.grade` | What the observation is | Default | Strict |
|---|---|---|---|
| `logs_carried` | the transaction's logs; the profile decodes them itself | counts | counts |
| `edges_decoder_trusted` | decoded edges and `tx_hash`, from a signer that isn't the processor; the verifier trusts its decoding | counts | `unresolved`, need `settlement_reread` |
| `edges_reread` | the same, and the verifying side recorded its own re-read of the transaction with the same edges; the result names who re-read and when | counts | counts |
| `edges_contradicted` | the verifying side's re-read found other edges | `unresolved` | `unresolved` |
| `processor_signed` | signed by the processor's key: a settlement needs a signer that isn't the processor | `unresolved` | `unresolved` |
| `scheme_unknown` | a signature scheme nobody defined | `unresolved` | `unresolved` |
| `scheme_unsupported` | a registered scheme whose verifier failed its entry exam | `unresolved` | `unresolved` |
| `unverified` | the signature doesn't verify, the signer isn't a key the verifier trusts, or (Nostr) the event id isn't the hash of the event | `unresolved` | `unresolved` |

- **Re-reads** are the verifier's own records (`verifier_rereads` in a bundle: `{ network, tx_hash, by, at, edges }`), not evidence from the parties.
- **The signature scheme** prints, versioned, beside every observation: `jws-ES256/1` is checked; `nostr-bip340/1` is checked in-house once it passes BIP-340's official vectors (see below); a registered scheme that fails its exam is `scheme_unsupported`; anything else is unknown. An unknown or unchecked scheme is never passed, and never read as unreadable-but-fine.
- **BIP-340 is checked in-house.** See [Signature schemes](#signature-schemes-a-registry-with-an-entry-exam) below: babyblueviper1's real exhibit3 is now a row of its own and reads `edges_decoder_trusted`.

**Scale (ofraMesseJ).** An integer means nothing without its exponent: `1000000` is 1.00 USDC at 6 decimals and 0.000000000001 ETH at 18. Two verifiers that assume different exponents agree on the digits and disagree on the money. So in version 2:
- an ISO 4217 currency takes its exponent from the profile's pinned table (`iso4217-exponents/amep-ap2-settlement-2`); a `decimals` stated beside it must agree;
- a CAIP-19 asset has no such registry, so every amount in one (mandate `payment_amount`, `amount_range`, receipt `settled_amount`) MUST carry `decimals`;
- missing, or disagreeing between the mandate and the receipt, the amount is unreadable: `unresolved` (I7), `amount_gap` `interpretable_amount`. A mandate without them doesn't map at all (`root_mandate`).

Comparison stays in atomic units, so the exponent is never used to convert. It is checked so that both parties provably meant the same amount. A changed exponent in the table is a new profile version.

**One settlement claimed twice (ofraMesseJ).** This is the mirror of one payment charged twice: one transaction cited by several payments. A batch can pay several payments in one transaction, so sharing a transaction isn't wrong in itself. What matters is whether the transaction covers every claim on it.
- **Order.** Claims on one transaction, to one payee, are served in the order of the processor's signed receipt times, never the order a bundle lists them in (spec 10.2.1).
- **A claim the settlement no longer covers** gets what's left as its settlement value. Core reads the departure as `violated` (I2), server (spec 5.8.5): the processor signed a settlement it had already used.
- **Unordered claims.** Where the transaction doesn't cover every claim and two claims carry the same receipt time, which one it paid isn't established: all of them are `unresolved`, `amount_gap` `settlement_reused`.
- **A batch that covers every claim** reads `preserved` for each.
- **The output.** Each payment prints `settlement_share` (claimants, order, total, share).
- **Consistency.** This matches the queued rule that maps AP2's `transaction_id` to AMEP's `operation`: one consent can't take effect twice, and one settlement can't pay twice.

| Row | Default | Strict | Notes |
|---|---|---|---|
| `obs-edges-decoder-trusted` | `preserved`, settlement | `unresolved`, `settlement_reread` | grade `edges_decoder_trusted` |
| `obs-edges-reread` | `preserved` | `preserved` | grade `edges_reread`, names who and when |
| `obs-edges-reread-contradicts` | `unresolved`, settlement | same | grade `edges_contradicted` |
| `obs-signed-by-processor` | `unresolved`, settlement | same | grade `processor_signed` |
| `obs-scheme-unknown` | `unresolved`, settlement | same | `x-example-sig/1` |
| `obs-exhibit3-bip340` (synthetic) | `unresolved`, settlement | same | `nostr-bip340/1`, `unverified`: its made-up id isn't the hash of the event |
| `obs-exhibit3-real` | `preserved`, settlement | `unresolved`, `settlement_reread` | babyblueviper1's real exhibit3, BIP-340 checked in-house: `edges_decoder_trusted` |
| `obs-exhibit3-altered` | `unresolved`, settlement | same | the same event with its amount changed to 0.90 and its id recomputed: `unverified` |
| `scale-asset-no-decimals` | `unresolved`, interpretable_amount | same | |
| `scale-asset-decimals-disagree` | `unresolved`, interpretable_amount | same | 18 against 6 |
| `scale-iso-decimals-agree` | `preserved` | `preserved` | USD, 2 |
| `scale-iso-decimals-disagree` | `unresolved`, interpretable_amount | same | USD, 3 |
| `scale-mandate-asset-no-decimals` | `unresolved` (I7), root_mandate | same | |
| `reuse-one-settlement-two-payments` | `preserved`, then `violated` (I2), server | same | 1.00 moved once, two claims |
| `reuse-batched` (synthetic) | `preserved`, `preserved` | same | 2.00 moved, two claims of 1.00 |
| `reuse-unordered` | `unresolved`, `unresolved` | same | same receipt time, `settlement_reused` |

### Signature schemes: a registry with an entry exam

BIP-340 is now verified in-house, with no new dependency, and every scheme other than the JWS one goes through a registry ([`packages/conformance/src/schemes/`](../../packages/conformance/src/schemes/)). Each scheme has a versioned name (`nostr-bip340/1`, later `ml-dsa-65/1`), a verify function over public inputs, and an entry exam: the scheme's own official test vectors. It counts only once its verifier passes every one of them. If any vector fails, or the vector file isn't the one its SHA-256 pins, the scheme reads `scheme_unsupported`.

- **BIP-340, in-house.** Verification only, in plain JavaScript ([`bip340.mjs`](../../packages/conformance/src/schemes/bip340.mjs): Node's SHA-256 and BigInt) and, written separately, in plain Python ([`tools/schemes/bip340.py`](../../tools/schemes/bip340.py): the standard library). Both follow the BIP's Verify step for step: tagged hashes, `lift_x` with the even-y rule, `r < p`, `s < n`, the challenge `e`, and `R = s·G − e·P` with an even y and `x(R) = r`. It isn't constant-time, and doesn't need to be: verification takes only public inputs. A Nostr event's id is the SHA-256 of its NIP-01 serialization, and the signature is checked over the id.
- **The exam.** BIP-340's official vectors, `bip-0340/test-vectors.csv` from bitcoin/bips at `79c931e`, SHA-256 `34c9d1d9…1c2d`, BSD-2-Clause ([SOURCE.md](../../packages/conformance/src/schemes/vectors/bip340/SOURCE.md)). Both languages pass 19 of 19 (9 valid, 10 invalid).
- **The cross-check.** `python3 -I tools/scheme_check.py`, on every CI run, runs the exam in both languages, and then 607 mutated cases on which they must agree: bit flips in the signature, message and key; `r = p` and above; `s = n` and above; keys off the curve and at or above `p`; wrong lengths; and wrong-parity and negated-`s` signatures made by a test-only signer from the vectors' own secret keys. 467 of them have a known answer, which both must also give.
- **What a result prints.** A registry-checked observation carries `checked_by`: who checked it (`amep` or `plug-in`), the verifier's name and version, the vector file's source and SHA-256, and how many vectors it passed. A JWS observation prints as before. The verifier trusts a key per scheme (`trust.settlementKeys`): for `nostr-bip340/1`, babyblueviper1's key `6786e18a…fbb7`, which the exhibit's receipt names.
- **exhibit3.** The payment receipt event in [exhibit3_settled_receipt.json](exhibit3/) (babyblueviper1/invinoveritas `ea7bb17`, Apache-2.0, copied verbatim) verifies. Its content is read as decoded edges (payer to `observed_payee`, `observed_amount`, transaction `settlement_id`), so it loads as `edges_decoder_trusted`: `preserved` by default, and `unresolved`, `settlement_reread` under the strict reading, like the JWS decoded-edges row. Two choices here are this profile's, not babyblueviper1's text. First, the content mapping. Second, the effect's time: the event was signed at 1795885998, when the service checked the chain. The transfer itself can't be later than its signed EIP-3009 deadline, `authorization_valid_before` 1791481607, so that upper bound is the effect's time, and the row's test mandate and receipt sit on the payment's real timeline. Placed at the check time, 51 days after the payment, the effect would fall outside any mandate that was valid when the payment was made.
- **jws-ES256/1** stays outside the registry for now: node:crypto (OpenSSL) checks it, as before. **Open:** Wycheproof's P-256 vectors would be its exam.

**Plug-ins: bring a verifier, pass the same exam.** A caller that needs a scheme AMEP doesn't ship registers its own verifier, with no change to AMEP and no new dependency:

```js
import { createRegistry, vectorsFromFile } from "amep-conformance/src/schemes/registry.mjs";
const schemes = createRegistry();                 // AMEP's own schemes; no plug-ins
const exam = schemes.register({
  name: "ml-dsa-65/1", verifier: { name: "my-ml-dsa", version: "1.0.0" },
  verify: ({ publicKey, message, signature }) => myVerify(publicKey, message, signature),
  vectors: vectorsFromFile("acvp/ML-DSA-sigVer-FIPS204.json", { source: "<URL>", sha256: "<pinned>", parse: myParse }),
});
analyseBundle(bundle, trust, { schemes });        // exam.status: "certified", or the scheme reads scheme_unsupported
```

The exam runs on registration. Nothing loads from the network, and no plug-in is active unless the caller registers it. A plug-in can't take the name of a scheme AMEP ships on the same registry. The tests show both ways out ([schemes.test.mjs](../../packages/conformance/test/schemes.test.mjs)): a deliberately broken toy that accepts every signature fails BIP-340's 10 invalid vectors and reads `scheme_unsupported`; AMEP's own BIP-340, registered through the same API, passes 19 of 19 and checks exhibit3, printed as `by: "plug-in"`. Python has the same API (`tools/schemes/registry.py`, `register_scheme`). This is how ML-DSA-65 would arrive (John Romo's coming issue): bring a verifier, pass the NIST ACVP / FIPS 204 vectors. exhibit3 already carries an ML-DSA-65 companion signature over its event id, unchecked until then.

## The receipt reference form (AP2 #405)

AP2 #406 settled on one definition of the receipt `reference`: base64url(SHA-256) of the closed mandate's issuer-signed JWT. The earlier text, the sd_hash manner over the closed presentation, is recognized only in old evidence. VoiceScapee then pinned the next step, and taheri-h added the downgrade angle and the label: the receipt says which form its reference is in, so no verifier has to guess. "Matches no form I know" and "doesn't match the form it declares" are different findings.

**The tag** is `reference_form`, inside the signed receipt payload: `closed_jwt` (current) or `closed_presentation` (the earlier form). Neither the tag nor its values are in AP2's schema yet. Each payment's `reference_form` label (column: [verdicts-reference.json](verdicts-reference.json)):

| Row | Receipt | AMEP | Label |
|---|---|---|---|
| `ref-current-tagged` | tagged `closed_jwt`, matches | `preserved` | `current` |
| `ref-legacy-tagged` | tagged `closed_presentation`, matches | `preserved` | `legacy_tagged` |
| `ref-untagged` | no tag, matches a known form (try both) | `preserved` | `legacy_untagged` |
| `ref-unknown-tag` | tagged `sha3-256:closed_jwt`, a form nobody defined | `unresolved` (I7), receipt | `unknown_form`, naming the tag |
| `ref-tag-unsigned` | the tag sits in an unprotected JWS header | `unresolved` (I7), receipt | `unsigned_tag` |
| `ref-untagged-unmatched` | no tag, matches neither form | `unresolved` (I7), receipt | orphan, `untagged_unmatched` |
| `ref-declared-mismatch` | tagged `closed_jwt`, value is this closed mandate's in the `closed_presentation` form | `unresolved` (I7), receipt; AP2 receipt check fails. Proposed: `violated` (I7), server | `mismatch` |
| `ref-anchored-and-bound` | names this closed mandate's `transaction_id`, and the reference binds it | `preserved` | `legacy_untagged` |
| `ref-anchored-other-mandate` | names this closed mandate's `transaction_id`, but the reference binds no closed mandate presented | `unresolved` (I7), receipt | `anchored_elsewhere` |
| `ref-anchored-id-mismatch` | the reference binds this closed mandate, but the receipt names another `transaction_id` | `unresolved` (I7), receipt; AP2 receipt check fails. Proposed: `violated` (I7), server | `id_mismatch` |

- **Three labels for a pass.** `current`, `legacy_tagged` and `legacy_untagged` are distinct, so the try-both reading never looks like a tagged pass. taheri-h's `legacy_untagged` rather than plain `legacy`, because a tagged form can become legacy later too.
- **A tag outside the signed payload counts as no tag on new evidence: unknown.** A tag beside the signature can be swapped to whichever form the value happens to match, which is the downgrade surface taheri-h named.
- **Untagged and matching neither form is unresolved, never violated.** A tampered value and a form nobody has named yet look the same. That is how `s7` has always read.
**What a receipt binds decides the reading.** A receipt has two kinds of member that can name a payment: its `reference`, a digest, and, where the processor includes it, the closed mandate's `transaction_id`. Neither `transaction_id` on a receipt nor `reference_form` is in AP2's schema. None of the receipts in the pinned fixtures carries either, so no pinned row moves. Three cases follow.

**1. The digest names another closed mandate, or none presented.** This covers `ref-untagged-unmatched` and `ref-anchored-other-mandate`, and is `unresolved` (I7), need `receipt`, as `s7` always was.
- A `transaction_id` is the checkout's hash, and every closed mandate made for that checkout shares it: a retry after a decline, or a changed amount. So a receipt that names the transaction but whose digest binds another closed mandate is most likely a genuine receipt for another authorization. Whether this payment executed is not established.
- This is spec 5.14 rule 2 ("not evidence for that invocation"). It is also how AMEP reads `p4-06` in `interop/cosai-ws4-pattern4`, a statement whose id names a call its digest doesn't, which Daniel Carredano's ADAE reader agrees with. Reading it `violated` would convict a payment nothing shows went wrong, and would contradict that reading.

**2. The digest names this payment, and another signed member of the same receipt contradicts it.** This covers `ref-declared-mismatch` and `ref-anchored-id-mismatch`.
- In `ref-declared-mismatch` the value is this closed mandate's reference under the other known form. In `ref-anchored-id-mismatch` the reference binds this closed mandate, but the receipt names another `transaction_id`.
- The signature rules out alteration, and the digest rules out another mandate. That leaves the processor's own signed record, about this payment, contradicting itself. Spec 10.2.1 (two invocations at one `seq`) and 10.7.1 (a fork or rollback of a state stream) read that shape as `violated` (I7), blamed on the signer.
- Here it would be blamed on the server: the payment may well have been made correctly, but the record it rests on is wrong, and the processor signed it.
- Today the profile can't say so without a core rule. It records a failed AP2 receipt check (`receipt_checks_failed`) and doesn't use the receipt, so AMEP reads `unresolved` (I7). That reading is conservative and never a pass. The proposal below would make it `violated`.

**3. The form is unknown or unsigned** (`ref-unknown-tag`, `ref-tag-unsigned`). This is `unresolved`, as above.

**Proposed core rule: a receipt that contradicts itself.** This is not in this PR, and it needs a core change.
- **Spec 5.9 and 5.14.** An invocation MAY carry `call_refs`: identifiers the executing party may use for the call, each `<rule>:<value>`. An effect receipt or call statement MAY carry `call_refs` too: the identifiers its observer signed for the call.
- **The rule.** In an AMEP 0.3 packet, a verified record that is bound to the invocation by `invocation_digest`, and that carries a `call_ref` not in the invocation's list, is its observer's own signed contradiction: `violated` (I7), blamed on the server. Without `invocation_digest`, a `call_ref` alone binds nothing (rule 2 as now).
- **Where.** In `packages/js/src/core.mjs`, beside `bound` in the receipt check (about line 1915, and the receipt filter about line 1968). In `packages/python/src/amep_protocol/core.py`, in `bound_receipts` (about line 2081) and the executed check (about line 2135). It also needs suite vectors, schema and CDDL.
- **The AP2 mapping.** The importer would list `closed_jwt:<…>`, `closed_presentation:<…>` and `transaction_id:<…>` on the invocation. On the processor's effect it would list the receipt's own `<declared form>:<reference>` and `transaction_id:<…>`.
- **Effect on existing readings.** `p4-06` stays `unresolved`: its statement isn't bound by digest. The pinned AP2 rows are unchanged, because none carries these members.
- **Every receipt in `verdicts.json` and `verdicts-checkout.json` is untagged** and reads `legacy_untagged`, or null where no receipt binds the payment. Those two files keep every byte, and `reference_form_of` in the new file gives the labels. The expected results were committed first, in `packages/conformance/test/conformance.test.mjs`.

## Completeness of the payments shown (AP2 #424)

Roberto Locatelli found the case every row above misses ([AP2 #424](https://github.com/google-agentic-commerce/AP2/issues/424), 28 December): **the account paid, and nobody showed that payment.** Every payment a bundle shows can agree with its own settlement while the total under the mandate is still not the real one. Receipts can't show this, even in principle. The account can, when the open mandate names the one account it may be paid from: list every movement out of it while the mandate lasted, and ask that each one be among the payments shown. His tool, agent-payment-chain (Apache-2.0, v0.26.1), does this with two lists of the account's movements. Roberto reports that every version before 0.26.1 has a security defect by which a forged payment could come out as verified ([GHSA-27fc-4g58-pv42](https://github.com/robertolocatelli81-dev/agent-payment-chain/security/advisories/GHSA-27fc-4g58-pv42)), so cite 0.26.1 or later; AMEP's reading here never ran his tool, at any version. VoiceScapee's reply on the thread set the grades below. On 30 December holistis (Abdellah Ouadoudi) pointed out that a transaction hash alone doesn't identify a movement, and suirindo (Tomohiro Iida) gave the A+A / A+B / B+B example the identity rows below are built on, and asked (AP2 #402) that two sources repeating one upstream record count as one. All of them are credited for the shape; this profile's reading of it is ours.

**The record.** An account statement is a compact JWS (ES256) signed by an observer the verifier trusts for statements (`trust.statementObservers: [{ jwk, operator }]`), presented in the bundle as `account_statements`:
- payload `{ iss, iat, node?, origin?, account (CAIP-10), asset (CAIP-19), window: { from, to }, movements: [{ tx, index?, nonce?, to (CAIP-10), amount (integer string, atomic units), t }] }`;
- `movements` is the account's whole list of outgoing movements in the asset over the window. That is the claim the observer signs;
- the signer must be neither the processor nor the agent (the open mandate's `cnf` key). A statement either one signed discharges nothing.

**The sources asked** (Roberto Locatelli, #297, 1 January). A bundle holds the statements someone chose to present, so a source that was asked and disagreed could just be left out, and nothing would show it. So the reader may sign the list of every source it asked, presented as `statements_asked`:
- a compact JWS (ES256), signed the way a statement is (an observer the verifier trusts for statements, neither the processor nor the agent), payload `{ iss, iat, account (CAIP-10), asked: [{ operator, node? }] }`;
- a source is named by operator, the way sources are counted, and by node where the reader asked one node of several. A verified statement answers it when its operator matches, and its node too where the entry names one;
- every source named must have given a verified statement. If one didn't, the reading is `unresolved`, need `silent_source`, naming it as `<operator>/<node>`. It is never `preserved`, because a statement left out can't be told from one never given. A statement that was presented and doesn't verify counts as no answer;
- a source that answers and wasn't asked is fine. Its statement is recorded with `asked: false`, and the reading prints `asked_by` and each entry's `answered`;
- a list that doesn't verify, or that names another account than the mandate's, is never ignored: need `statements_asked`;
- without the member, every bundle reads exactly as before.

This is agent-payment-chain's rule, where the reader names every node asked and a silent one gives `a_node_asked_gives_no_statement`, never `mandate_respected`.

**A movement is (chain, tx, index)** (holistis). One transaction can hold two equal transfers, so the hash alone doesn't name one. `index` is the transfer's index within its transaction: the log index of an EVM token transfer, or the output index on a UTXO chain, a non-negative integer. The chain is the statement account's CAIP-2 prefix, so one hash on two chains is never one movement. A movement in a transaction of several is named `<chain>:<tx>#<index>`.
- a statement that lists one (tx, index) twice is `malformed`, and one that lists two movements of a transaction without telling them apart by index is refused as `movements_ambiguous`. Neither discharges anything. A transaction with one movement of the account may leave `index` out, so every statement before this reads as it did;
- a receipt's `settlement_ref` may carry `index` too. A payment then matches a movement by transaction, and by index where both give one. Its settlement is read at that transfer alone, from an observation whose logs carry their `logIndex`. An observation that doesn't number its transfers can't say which one it is (need `settlement`);
- a payment whose receipt gives no index, citing a transaction a statement lists several movements of, isn't established as any one of them, and none of those movements counts as shown: `settlement_nonce` where those movements are equal (same payee and amount), `settlement_index` where they differ. It is never guessed.

**Which payment each equal transfer paid** (holistis, 31 December). (chain, tx, index) makes two equal transfers two movements, but doesn't say which payment each one paid. With EIP-3009 (USDC's `transferWithAuthorization`) the token logs `AuthorizationUsed(authorizer, nonce)` and then that authorization's `Transfer`, so a reader that knows the nonce can name the right one. A statement's movement and a receipt's `settlement_ref` may carry `nonce`, the authorization nonce (32-byte hex). A payment that names a nonce matches only the movement carrying it, and its settlement is read at the Transfer logged under it. One nonce listed twice in a statement is `malformed`, since an authorization is used once. Two movements of one transaction told apart by nonce alone are not ambiguous. His test ([holistis/agent-receipt-verify, `test/settlement-amount.mjs`](https://github.com/holistis/agent-receipt-verify/blob/main/test/settlement-amount.mjs)) is the prior art. It was read, not run. His caveat stands here too: the nonce only helps if it was tied to the order before the authorization was signed. Otherwise it names a transfer, not what the transfer was for.

The one account the mandate may be paid from is read from `payment.allowed_payment_instruments` when it lists exactly one instrument whose `id` is a CAIP-10 account. That is the profile's reading, not AP2 text.

**What the budget reading rests on** is printed with every bundle as `completeness_basis`:

| `completeness_basis` | The budget's starting total rests on |
|---|---|
| `asserted` | the importer's assertion that the bundle holds every payment (no statement presented; every bundle before this) |
| `statement` | one source |
| `statements` | two or more independent sources that agree |
| `none` | statements were presented and none verifies: need `account_statement`, never the assertion instead |
| `null` | no budget, nothing to complete |

**Sources are counted by operator** (VoiceScapee) **and by origin** (suirindo, AP2 #402). Two agreeing lists under two node names from one signer are one source, and so are two keys of one operator. A statement may carry a signed `origin`: the upstream source its observer read the chain from (a node, an indexer, an RPC provider). Two operators that read one origin repeat one record, so they are one source too. Statements that share an operator or an origin fall into one source. A statement with no origin counts as its own, as before, and the reading flags `origin_unstated`. The reading prints each statement's operator, key, node, origin, account, asset and window, `readers` (distinct operators) and `independent_origins` apart, `independent_sources`, and a `sources_note` when there are more statements than sources. An origin is the observer's word about where it read, like the rest of the statement.

**A statement is a coverage claim, so it is graded as one.** With statements, the budget reading is established only when all of these hold. Otherwise it names what is missing:
- every outgoing movement in the window is among the payments shown. If not: `payments_not_shown`, naming the movement;
- every payment shown is in every statement (`payment_not_in_statement`), with the same amount (`statement_amount`);
- every payment shown cites a settlement on the account. A card or bank settlement can't be read from it: `card_or_bank_rail`;
- the mandate names one account it may be paid from (`shared_account`), and the statement is of that account (`statement_account`);
- the statement is in the budget's asset (`statement_asset`: another token is not seen);
- the window covers the mandate's life (`statement_window`: a settlement after the list ends is not seen);
- independent statements list the same movements (`statements_disagree`);
- where the bundle names the sources asked, each of them gave a verified statement (`silent_source`, naming the source), and the list itself verifies and is of the mandate's account (`statements_asked`).

Any of these leaves the window's starting total unknown. Core then answers `unresolved` (I7) for every payment under the budget, and the result names the completeness need first, before core's own `period_total`. It is never `preserved` on completeness, and never `violated` by it: a movement nobody showed may have been a payment under this mandate, or one under another mandate from a shared account. The evidence can't tell which, so it doesn't accuse anyone. This is conservative. Every payment in the window is held, including payments made before the unshown movement, since the statement's times and the processor's are different clocks.

**The strict reading** (`amepOf(an, { strictCompleteness: true })`) takes neither the importer's assertion (need `account_statement`) nor a single source (need `second_statement`). The default keeps the assertion, so no published reading moves. `verdicts.json`, `verdicts-checkout.json`, `verdicts-amount.json` and `verdicts-reference.json` keep every byte, and `completeness_basis_of` in the new file gives their basis: `asserted` wherever there is a budget.

**A budget unit nothing states is printed, never resolved** (VoiceScapee; AP2 #340). AP2's SDK defines `budget.max` for an ISO 4217 currency as a major-unit float, and the profile reads it so (`budget_unit: { unit: "major", basis: "ap2_sdk Budget.max" }`). For a CAIP-19 asset nothing defines it. With a `unit` member (`major` or `minor`) the profile reads it as stated. Without one, it reads the budget both ways, as whole tokens and as hundredths, and prints `budget_unit: { unit: "unstated", readings: { minor, major }, readings_agree }`. Where the readings give the same rows, as in Roberto's three, that is the result. A payment they read differently is `unresolved`, need `budget_unit`.

**The cases** (`packages/conformance/test/fixtures/ap2/completeness-bundles.json`, column [verdicts-completeness.json](verdicts-completeness.json), table in COMPARISON.md). All of them are **synthetic**: the token, the accounts, the transactions and the statements are made up, in the shape of Roberto's set on Base Sepolia, signed with test keys. His files carry no AP2 receipt (in this thread's terms they are settlements without a receipt); these wrap each payment in an AP2 closed mandate and a receipt citing its settlement. His tool was not run.
- **His three rows.** All three shown (0.09 + 0.08 + 0.03) with two independent statements: `preserved` ×3, basis `statements`. The second left out, or the third: each payment shown is `unresolved`, need `payments_not_shown` naming the left-out transaction. The same files, each passing on its own.
- **The sources.** A single statement, one signer under two node names, and one operator with two keys: `preserved` with basis `statement` by default, and `unresolved` (`second_statement`) under the strict reading. No statement: basis `asserted`, and `unresolved` (`account_statement`) under the strict reading.
- **The limits.** A shown payment no statement lists, a short window, a statement in another token, a mandate that names no one account, a card rail, two statements that disagree, a statement amount that differs, and a statement signed by the processor or the agent: each `unresolved` with its named need.
- **Roberto's limit, as a row** (`cs-both-omit-same`). Two independent statements that leave out the same payment are believed: `preserved`. That is the coverage claim, printed beside the verdict as its basis.
- **The unit.** 0.09 + 0.08 + 0.08 against max 20 with no unit is over it as hundredths and within it as whole tokens: the third payment is `unresolved`, need `budget_unit`.
- **Movement identity** (holistis, suirindo; payments of 0.07). A+B, two real payments settled in one transaction as transfers 0 and 1, both shown: `preserved` ×2 (`ix-a-and-b-one-tx`; where one call makes both transfers, `spend` in agent-payment-chain 0.26.1 and 0.27.0 answers `payment_inside_another_call`, as Roberto corrected on AP2 #424. An earlier version of this README quoted what he'd said on 30 December, which he has since corrected). Only A shown, its transaction having moved 0.07 twice: `payments_not_shown`, naming `#1`. A+A, one payment shown twice against the history A, B: still `violated` (the transfer moved once, so the second Success receipt claims a share of nothing, blamed on the server), and B named as not shown. B+B, A shown against two other payments of 0.07: both named as not shown, and A as not in the statement. A statement listing transfer 0 twice (`malformed`) or two movements of one transaction without index (`movements_ambiguous`) discharges nothing: need `account_statement`. Receipts without an index against indexed statements, whose two transfers are equal: `settlement_nonce`.
- **Nonces** (holistis; two equal transfers of 700 from one payer to one payee in one transaction). Both payments name their nonce: `preserved` ×2, each matched to its own transfer. Neither names a nonce or an index: `settlement_nonce`, and both transfers are named as not shown. A nonce neither transfer carries: the payment is not in the statement, both transfers are not shown, and its own settlement can't be read at that nonce (need `value`).
- **The sources asked** (Roberto, #297). Both sources named, both answer: `statements`, `preserved`. One named source gives no statement: `silent_source` naming `observer-b.example/node2`. His case (`sa-silent-hides-disagreement`): the second payment left out of the bundle and of observer-a's statement, while observer-b, asked, lists it and isn't presented. With the list, `silent_source`. Without it (`sa-silent-unnamed`), one statement is believed: `preserved`, basis `statement`, which is the gap this closes. A source that answers unasked: `preserved`, recorded `asked: false`. One reader asking two of its own nodes and signing both lists: one operator, so basis `statement`, and `second_statement` under the strict reading. A list the agent signed, or one naming another account: `statements_asked`.
- **Independence by origin.** Two operators reading one origin: basis `statement`, `readers` 2, `independent_origins` 1, so `second_statement` under the strict reading. Two operators, two origins: `statements`. One origin stated and one not: `statements`, flagged `origin_unstated`, as every earlier row is.

**Limits of this reading.** These are Roberto's limits, and they stay true here:
- it works only while the account serves one mandate. Any other payment out of it is `payments_not_shown`, never a violation;
- a reader that leaves a source off its list of sources asked isn't caught: the list is its signed word, like a statement is the observer's;
- two observers can omit the same payment, and their lists are then believed. Counting operators and origins makes "two" mean two, not that either is complete. An origin is only as good as the observer's word: two observers that read one origin and don't say so still count as two;
- a payment in another token, or one that settles after the window ends, isn't seen. A card or bank settlement can't be read this way;
- the observer is trusted for what the chain holds. The profile checks the list against the payments, not against the chain.

**Where this reads differently from agent-payment-chain** (Roberto's three, on #297: documented, nothing to change; also printed under the table in COMPARISON.md):
- where the budget's unit decides, AMEP leaves an asset budget `unresolved` (`budget_unit`) and reads a currency's in major units. agent-payment-chain reads only ISO 4217 budgets and stops at `budget_unit_ambiguous`;
- agent-payment-chain accepts two nodes asked by one reader. Where that reader signed both lists, AMEP counts one operator, so basis `statement` (`sa-one-reader-two-nodes`, `cs-one-signer-two-nodes`);
- a list that ends before the mandate does is `statement_window` here. agent-payment-chain can answer `mandate_respected` with `final: false`.

**The same shape on Hedera** (VoiceScapee). A mirror node's account listing over the mandate's window is the same record: account `0.0.<n>`, asset, window, movements. One mirror answer is one source, however complete it looks. This profile's settlement reader decodes ERC-20 transfers only, so there are no Hedera rows yet. The statement reader itself is network-neutral.

## Findings for AP2

Each was observed in AP2's own code at `e1ea56d`:
1. **The receipt `reference` rule** (reported as [AP2 #405](https://github.com/google-agentic-commerce/AP2/issues/405)). The specification says the `sd_hash` manner (over the closed SD-JWT with its disclosures). The SDK hashes only the closed issuer JWT (`MandateClient.get_closed_mandate_jwt`). Across the 22 receipts in the fixtures, 21 match the SDK rule, none the specification's, and one (`s7`) neither. The closed hop commits the payment's claims by digest, so the SDK's rule binds this payment; the specification text is what needs to change.
2. **Budget arithmetic** (already reported in AP2 #339, #368 and #377). `BudgetEvaluator` computes `int(self.constraint.max * 100)`. With floating point, a budget of 1.15 becomes 114 cents and 0.29 becomes 28: one cent less than intended. It also assumes two decimal places for every currency (wrong for JPY's zero, or BHD's three).
3. **A budget depends on caller-supplied past spend** (raised in [AP2 #402](https://github.com/google-agentic-commerce/AP2/issues/402)) (`MandateContext.total_amount`). Nothing in a bundle lets a third party recompute it afterwards. AMEP's answer is to derive it from signed receipts, and to hold unknown outcomes.
4. **Open mandates may omit `exp`.** The SDK model makes it optional, so an open payment mandate can be valid indefinitely. The profile reports this as a problem rather than assuming a window.
