// Writes AMEP's column for a crosswalk, one entry per bundle (vector name): each payment's outcome, deciding invariant,
// blame and named gaps, with the SHA-256 of the exact fixture files it was computed from. Deterministic, so another
// implementation can join on vector name and diff.
//   interop/ap2/verdicts.json           the first families (sdk, synthetic): pinned by others, kept byte-stable
//   interop/ap2/verdicts-checkout.json  the SDK family with checkouts and payment.reference (make_sdk_bundles_v2.py)
//   interop/ap2/verdicts-amount.json    the settled amount (AP2 #424): each payment's result as above and under the strict
//                                       amount reading, with its amount basis; and the amount basis of every payment in
//                                       the two files above, which keep their bytes
//   interop/ap2/verdicts-reference.json the receipt reference form (AP2 #405): each payment's result and reference label,
//                                       and the label of every payment in the first two files
//   interop/ap2/verdicts-lifecycle.json reverted settlements, payments after exp, and bundles with no mandate
//                                       (agent-payment-chain#3): each payment's result, amount and settlement status
//
// Run from the repo root:  node interop/ap2/verdicts.mjs            (rewrite both)
//                          node interop/ap2/verdicts.mjs --check    (exit 1 if either is out of date)
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ISO4217_TABLE, SETTLEMENT_FIELDS, SETTLEMENT_PROFILE, analyseBundle } from "../../packages/conformance/src/profiles/ap2.mjs";
import { amepOf, amountFixtures, lifecycleFixtures, referenceFixtures, referenceOf, settlementOf } from "./compare.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "..", "..", "packages", "conformance", "test", "fixtures", "ap2");
const OUTPUTS = {
  "verdicts.json": { sdk: "sdk-bundles.json", synthetic: "bundles.json" },
  "verdicts-checkout.json": { "sdk-checkout": "sdk-bundles-v2.json" },
  "verdicts-amount.json": { amount: "amount-bundles.json" },
  "verdicts-reference.json": { reference: "reference-bundles.json" },
  "verdicts-lifecycle.json": { lifecycle: "lifecycle-bundles.json" },
};
amountFixtures();  // writes amount-bundles.json if it is missing
referenceFixtures();  // and reference-bundles.json
lifecycleFixtures();  // and lifecycle-bundles.json

let stale = false;
const bases = {}, forms = {}, grades = {};
for (const [outName, families] of Object.entries(OUTPUTS)) {
  const OUT = join(HERE, outName);
  const withAmount = outName === "verdicts-amount.json", withReference = outName === "verdicts-reference.json", withLifecycle = outName === "verdicts-lifecycle.json";
  const out = { format: "amep-ap2-verdicts-1", verifier: "AMEP ap2 profile (packages/conformance/src/profiles/ap2.mjs) with @stafordtituss/amep from this repository",
    note: "One entry per bundle. 'ap2_checks_failed' lists AP2 artifact checks that failed; 'payments' gives AMEP's result per payment, in order, evaluated in the order of their signed times with verifier state carried (spec 10.7), payments signed at the same second together (v0.3.54). Gaps name the missing record.",
    ...(withAmount ? { amount_note: "Each payment's 'amount' says what its executed amount rests on (amount_basis): settlement (re-read by a party other than the processor), receipt (the processor's own stated figure), closed_mandate (no receipt stated one: the amount was not checked), none (not established), or null (nothing executed). The three readings compare the receipt's stated amount, the observed settlement and the closed mandate pairwise: match, mismatch, not_established, or uninterpretable. 'called_for' lists the comparisons the evidence calls for, and 'amount_grade' is the worst over them (violated < not_established < established; interop/ap2/README.md gives the table). 'observed' gives a settlement per beneficiary at the payer's outflow. 'strict' is the result under the profile's strictAmount option, where an amount only the closed mandate states is not established. 'amount_basis_of' gives the basis of every payment in verdicts.json and verdicts-checkout.json, whose bytes are kept as others pinned them. Profile version 2: every 'amount', the strict one included, prints its 'mode' (default or strict) and 'profile' beside its basis, so a defaulted amount never prints like a checked one; 'observation' gives a settlement observation's evidence grade (logs_carried, edges_decoder_trusted, edges_reread naming who re-read and when, edges_contradicted, processor_signed, scheme_unknown, scheme_unsupported) and its signature scheme; 'settlement_share' gives a payment's share of a settlement other payments also cite. 'amount_grade_of' gives basis, mode and profile for every payment in verdicts.json and verdicts-checkout.json.",
      profile: SETTLEMENT_PROFILE, fields: SETTLEMENT_FIELDS, iso4217_table: ISO4217_TABLE } : {}),
    ...(withReference ? { reference_note: "Each payment's 'reference_form' says which form its receipt's reference is in (AP2 #405), from a reference_form tag inside the signed receipt payload: current (closed_jwt), legacy_tagged (closed_presentation), legacy_untagged (no tag: the try-both reading for evidence written before the tag), unknown_form (a tag the profile doesn't know, named), unsigned_tag (a tag outside the signed payload), mismatch (a declared form the value doesn't match: a failed AP2 receipt check, listed in 'receipt_checks_failed'), or null (no receipt bound to the payment). Receipts bound to no payment are listed in 'orphan_receipts' as untagged_unmatched or tagged_unmatched. 'reference_form_of' gives the label of every payment in verdicts.json and verdicts-checkout.json, whose bytes are kept as others pinned them." } : {}),
    ...(withLifecycle ? { lifecycle_note: "From mapping AMEP to agent-payment-chain 0.27.0 (robertolocatelli81-dev/agent-payment-chain#3): a reverted settlement transaction, a payment after the open mandate's exp, and a bundle with no mandate. Each payment's 'settlement_status' says what the settlement its receipt cites shows: status confirmed, reverted, unstated (an observation with no status, read as before), unknown (presented but not readable, with 'why'), not_presented (cited, no observation) or not_cited; 'untied_reverted' lists reverted settlements no receipt cites; 'not_executed_by' lists who signed that nothing executed, the processor (an Error receipt) and the settlement reader (a reverted settlement), and 'confirmed_by_other_party' whether a party other than the processor did. For an Error receipt over a confirmed settlement, 'contradicted_by' names who signed that the money moved (the settlement reader, whose effect contradicts the processor's not_executed: violated I11, server), or 'settlement_need' what the movement lacks (payer_binding, payee_inflow), with 'why'. 'amount' is as in verdicts-amount.json. The verdict carries its gaps, since a bundle with nothing but a receipt has no payment to list." } : {}),
    families: {} };
  for (const [fam, file] of Object.entries(families)) {
    const bytes = readFileSync(join(FIX, file));
    const fx = JSON.parse(bytes);
    const vectors = {};
    bases[outName] ??= {};
    bases[outName][fam] = {};
    for (const [name, b] of Object.entries(fx.bundles)) {
      const an = analyseBundle(b, fx.trust);
      const failed = [an.open, ...an.payments.map(p => p.closed)].flatMap(x => x.checks.filter(c => !c[1]).map(c => c[0]));
      const a = amepOf(an);
      const s = withAmount ? amepOf(an, { strictAmount: true }) : null;
      const lifecycle = withLifecycle ? settlementOf(an, a) : null;
      const row = r => ({ outcome: r.outcome, invariant: r.invariant, blame: r.blame, gaps: r.gaps });
      vectors[name] = { ap2_checks_failed: failed, mapping_problems: a.problems,
        payments: a.results.map((r, i) => ({ payment: i + 1, transaction_id: an.payments[i]?.closed.claims?.transaction_id ?? null,
          ...row(r), ...(withAmount ? { amount: a.amounts[i], strict: { ...row(s.results[i]), amount: s.amounts[i] } } : {}),
          ...(withReference ? { reference_form: referenceOf(an.payments[i]) } : {}),
          ...(withLifecycle ? { amount: a.amounts[i], settlement_status: lifecycle[i] } : {}) })),
        ...(withReference ? { receipt_checks_failed: an.payments.flatMap(p => p.receipts.flatMap(x => x.checks.filter(c => !c[1]).map(c => c[0]))),
          orphan_receipts: an.orphanReceipts.map(x => x.referenceLabel) } : {}),
        verdict: { outcome: a.verdict.outcome, invariant: a.verdict.invariant, ...(withLifecycle ? { gaps: a.verdict.gaps } : {}) } };
      bases[outName][fam][name] = a.amounts.map(x => x.amount_basis);
      (grades[outName] ??= {})[fam] ??= {};
      grades[outName][fam][name] = a.amounts.map(x => ({ amount_basis: x.amount_basis, mode: x.mode, profile: x.profile }));
      (forms[outName] ??= {})[fam] ??= {};
      forms[outName][fam][name] = an.payments.map(p => referenceOf(p).label);
    }
    out.families[fam] = { fixture: `packages/conformance/test/fixtures/ap2/${file}`, fixture_sha256: createHash("sha256").update(bytes).digest("hex"), vectors };
  }
  if (withAmount) out.amount_basis_of = { "verdicts.json": bases["verdicts.json"], "verdicts-checkout.json": bases["verdicts-checkout.json"] };
  if (withAmount) out.amount_grade_of = { "verdicts.json": grades["verdicts.json"], "verdicts-checkout.json": grades["verdicts-checkout.json"] };
  if (withReference) out.reference_form_of = { "verdicts.json": forms["verdicts.json"], "verdicts-checkout.json": forms["verdicts-checkout.json"] };
  const text = JSON.stringify(out, null, 1) + "\n";
  if (process.argv.includes("--check")) {
    if (!existsSync(OUT) || readFileSync(OUT, "utf8") !== text) { console.error(`interop/ap2/${outName} is out of date`); stale = true; }
    else console.log(`interop/ap2/${outName} is up to date`);
  } else { writeFileSync(OUT, text); console.log(`wrote ${OUT}`); }
}
if (stale) process.exit(1);
