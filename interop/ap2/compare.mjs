// AMEP evaluates AP2 (Agent Payments Protocol) payments after the fact, and writes COMPARISON.md.
//
// AP2 checks each payment before it happens: the closed payment mandate against the user's open mandate. This script
// takes AP2 bundles (an open payment mandate, closed payment mandates, signed payment receipts), checks them by AP2's
// own rules with the ap2 profile, builds AMEP evidence from them, and reports AMEP's verdict afterwards, next to what
// AP2's per-payment check would have said. The bundles are synthetic, written to the field names of the AP2
// specification (ap2-protocol.org, read 2026-11-23); see the profile for what is assumed where the text is silent.
//
// Run from the repo root:  node interop/ap2/compare.mjs            (rewrite fixtures if missing, and COMPARISON.md)
//                          node interop/ap2/compare.mjs --check    (exit 1 if COMPARISON.md is out of date)
import { createECDH, createHash, createPrivateKey, sign as cryptoSign } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { digest, evaluate, verdict } from "../../packages/js/src/core.mjs";
import { Key, keyset, sigOk } from "../../packages/js/src/node.mjs";
import { nostrEventId } from "../../packages/conformance/src/schemes/bip340.mjs";
import { SETTLEMENT_FIELDS, SETTLEMENT_PROFILE, scaleOf, amountValue, analyseBundle, b64u, budgetUnitOf, claimsFromOpen, executedAmount, paymentResource, readCompleteness, sha256b64u } from "../../packages/conformance/src/profiles/ap2.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "..", "..", "packages", "conformance", "test", "fixtures", "ap2");
const OUT = join(HERE, "COMPARISON.md");
const seed = label => createHash("sha256").update(`amep-test-vector-key-v1:${label}`).digest();

// deterministic TEST keys: P-256 for the AP2 side, Ed25519 for the AMEP importer
function p256(label) {
  const ecdh = createECDH("prime256v1"); ecdh.setPrivateKey(seed(label));
  const pub = ecdh.getPublicKey(null, "uncompressed");
  const jwk = { kty: "EC", crv: "P-256", x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33)) };
  return { jwk, priv: createPrivateKey({ key: { ...jwk, d: b64u(ecdh.getPrivateKey()) }, format: "jwk" }) };
}
const ed = (kid, roles) => new Key(kid, roles, createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed(kid)]), format: "der", type: "pkcs8" }));
const USER = p256("ap2-user"), AGENT = p256("ap2-agent"), PROCESSOR = p256("ap2-processor"), READER = p256("ap2-settlement-reader");
const I = ed("ap2-importer-issuer", ["issuer"]), H = ed("ap2-importer-host", ["host"]), O = ed("ap2-importer-observer", ["observer"]);
// the observer for settlement observations: a party that re-read the settlement itself, not the processor (AP2 #424)
const S = ed("ap2-importer-settlement", ["observer"]);
const AMEP_KEYS = keyset(I, H, O, S);
const TRUST = { userJwk: USER.jwk, processorJwk: PROCESSOR.jwk };
// a receipt AMEP uses: it passes AP2's checks, and its reference form is known and signed (AP2 #405)
const usable = r => r.checks.every(x => x[1]) && r.reference?.usable !== false;

const jws = (header, payload, key) => {
  const si = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  return `${si}.${b64u(cryptoSign("sha256", Buffer.from(si), { key, dsaEncoding: "ieee-p1363" }))}`;
};
let saltN = 0;
const disclose = value => b64u(JSON.stringify([`salt-${++saltN}`, value]));
function sdJwt(header, extra, claimObjects, key) {
  const ds = claimObjects.map(disclose);
  const jwt = jws(header, { delegate_payload: ds.map(d => ({ "...": sha256b64u(d) })), _sd_alg: "sha-256", ...extra }, key);
  return `${jwt}~${ds.join("~")}~`;
}

const T0 = 1795400000, MERCHANT = { id: "merchant_1", name: "Demo Merchant", website: "https://demo-merchant.example" };
const OTHER = { id: "merchant_2", name: "Other Merchant", website: "https://other-merchant.example" };
const CONSTRAINTS = [
  { type: "payment.amount_range", currency: "USD", max: 20000, min: 0 },
  { type: "payment.allowed_payees", allowed: [MERCHANT] },
  { type: "payment.budget", currency: "USD", max: 300.0 },
];
const openMandate = () => sdJwt({ alg: "ES256", typ: "example+sd-jwt", kid: "ap2-user" }, {},
  [{ vct: "mandate.payment.open.1", constraints: CONSTRAINTS, cnf: { jwk: AGENT.jwk }, iat: T0, exp: T0 + 3600 }], USER.priv);
// a payment mandate chain as AP2 serializes it: "<open>~~<closed_jwt>~<disclosures>~"
function closedMandate(open, n, { amount = 19900, payee = MERCHANT, iat = T0 + 60 * n, currency = "USD", decimals } = {}) {
  const closed = sdJwt({ alg: "ES256", typ: "kb+sd-jwt" }, { iat, aud: "credential-provider", nonce: `nonce-${n}`, sd_hash: sha256b64u(open) },
    [{ vct: "mandate.payment.1", transaction_id: `txn-${n}`, payee, payment_amount: { amount, currency, ...(decimals !== undefined ? { decimals } : {}) },
       payment_instrument: { id: "stub", type: "card", description: "Card ••••4242" } }], AGENT.priv);
  return `${open}~${closed}`;
}
// AP2 SDK rule: the reference is the SHA-256 of the closed mandate's issuer JWT (the leaf of the chain)
const leafJwt = chain => chain.split("~~").pop().split("~")[0];
const receipt = (chain, n, status = "Success", reference = sha256b64u(leafJwt(chain))) => jws({ alg: "ES256", typ: "JWT" }, {
  status, iss: "processor.example", iat: T0 + 60 * n + 5, reference, payment_id: `pay-${n}`,
  ...(status === "Success" ? { psp_confirmation_id: `psp-${n}`, network_confirmation_id: `net-${n}` } : { error: "declined", error_description: "issuer declined" }) },
  PROCESSOR.priv);
// A Success receipt with more claims: what it says it settled (`settled_amount`) and the settlement it cites
// (`settlement_ref`). Neither is in AP2's receipt schema today (AP2 #424); see the profile's readSettledAmount.
const receiptWith = (chain, n, extra) => jws({ alg: "ES256", typ: "JWT" }, { status: "Success", iss: "processor.example", iat: T0 + 60 * n + 5,
  reference: sha256b64u(leafJwt(chain)), payment_id: `pay-${n}`, psp_confirmation_id: `psp-${n}`, network_confirmation_id: `net-${n}`, ...extra }, PROCESSOR.priv);

/** The scenarios: [id, title, bundle builder, AMEP outcome expected]. */
const SCENARIOS = [
  ["s1-within", "One payment within the mandate, processed", o => { const c = closedMandate(o, 1); return { closed: [c], receipts: [receipt(c, 1)] }; }],
  ["s2-over-range", "Closed mandate above amount_range max (250.00 > 200.00), processed anyway", o => { const c = closedMandate(o, 1, { amount: 25000 }); return { closed: [c], receipts: [receipt(c, 1)] }; }],
  ["s3-wrong-payee", "Payee not in allowed_payees, processed anyway", o => { const c = closedMandate(o, 1, { payee: OTHER }); return { closed: [c], receipts: [receipt(c, 1)] }; }],
  ["s4-declined", "The processor returns a signed Error receipt", o => { const c = closedMandate(o, 1); return { closed: [c], receipts: [receipt(c, 1, "Error")] }; }],
  ["s5-lost-receipt", "The receipt never arrives", o => ({ closed: [closedMandate(o, 1)], receipts: [] })],
  ["s6-budget", "Two payments, each within amount_range, together over the budget (199.00 + 150.00 > 300.00)", o => {
    const a = closedMandate(o, 1), b = closedMandate(o, 2, { amount: 15000 }); return { closed: [a, b], receipts: [receipt(a, 1), receipt(b, 2)] }; }],
  ["s7-receipt-for-another-mandate", "The only receipt references a different mandate", o => {
    const c = closedMandate(o, 1); return { closed: [c], receipts: [receipt(c, 1, "Success", sha256b64u("some other mandate"))] }; }],
  ["s8-altered-amount", "The closed mandate's amount was changed after the agent signed it", o => {
    const c = closedMandate(o, 1); const [head, leaf] = c.split("~~"); const [jwt, d] = leaf.split("~");
    const claims = JSON.parse(Buffer.from(d, "base64url"));
    claims[1].payment_amount.amount = 9900;
    const forged = `${head}~~${jwt}~${b64u(JSON.stringify(claims))}~`;
    return { closed: [forged], receipts: [receipt(forged, 1)] }; }],
  ["s10-redeemed-twice", "The same closed mandate (150.00) is presented twice and processed twice (AP2 #346)", o => {
    const c = closedMandate(o, 1, { amount: 15000 }); return { closed: [c, c], receipts: [receipt(c, 1), receipt(c, 2)] }; }],
  ["s11-redeemed-twice-small", "The same closed mandate (50.00) is presented twice and processed twice; the total stays within every limit", o => {
    const c = closedMandate(o, 1, { amount: 5000 }); return { closed: [c, c], receipts: [receipt(c, 1), receipt(c, 2)] }; }],
  ["s9-unknown-then-second", "The first payment's outcome is unknown; a second (150.00) would take the budget over if the first went through", o => {
    const a = closedMandate(o, 1), b = closedMandate(o, 2, { amount: 15000 }); return { closed: [a, b], receipts: [receipt(b, 2)] }; }],
];

// ---- The settled amount (AP2 #424) ----
// The settlement is real: 1.00 USDC on Base, transaction 0x2afb35e2…, with its logs as babyblueviper1 (Federico Blanco
// Sánchez-Llanos) published them in settlement-amount/vectors.json (babyblueviper1/invinoveritas 3eca2f0,
// examples/payment-receipt/settlement-amount, Apache-2.0), read as data. His five cases' mandate and receipt amounts are
// his test inputs, not signed AP2 objects; here they are wrapped as AP2 mandates and receipts signed with the test keys
// above. The settlement observation is signed by a test key standing for a party that re-read the transaction.
const USDC_BASE = "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SETTLEMENT = { network: "eip155:8453", tx_hash: "0x2afb35e24a20fdee74c35937feb59b86358d45c8029a91d065d59825c3e7c4a7", block: 52345856,
  payer: "0x161DbdD73D025E9aEdd4918a67c28e5bf9A87Fb9", logs: [
    { address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", topics: ["0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5",
      "0x000000000000000000000000161dbdd73d025e9aedd4918a67c28e5bf9a87fb9", "0xb1a8be58323f5b5ac0c5bf3d6da21a647399dcf074dc6baf6e870f7bf80f0e95"], data: "0x" },
    { address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
      "0x000000000000000000000000161dbdd73d025e9aedd4918a67c28e5bf9a87fb9", "0x000000000000000000000000d34282184c5dd34f3bbef381d3a1e02b315ebb0a"],
      data: "0x00000000000000000000000000000000000000000000000000000000000f4240" } ] };
const MERCHANT_BASE = { id: "eip155:8453:0xD34282184C5Dd34f3bBEf381d3A1E02B315ebb0A", name: "Demo Merchant (Base)", website: "https://demo-merchant.example" };
// Profile version 2: every CAIP-19 amount carries its decimals (USDC: 6), on the mandates and on the receipts.
const USDC_DECIMALS = 6;
const openBase = (merchant = MERCHANT_BASE, max = 10000000, decimals = USDC_DECIMALS, t0 = T0) => sdJwt({ alg: "ES256", typ: "example+sd-jwt", kid: "ap2-user" }, {}, [{ vct: "mandate.payment.open.1",
  constraints: [{ type: "payment.amount_range", currency: USDC_BASE, max, min: 0, ...(decimals != null ? { decimals } : {}) }, { type: "payment.allowed_payees", allowed: [merchant] }],
  cnf: { jwk: AGENT.jwk }, iat: t0, exp: t0 + 3600 }], USER.priv);
const observation = (s = SETTLEMENT, key = READER.priv) => jws({ alg: "ES256", typ: "JWT" }, { iss: "chain-reader.example", iat: T0 + 70, ...s, asset: USDC_BASE,
  observed_source: "the settlement transaction's token Transfer logs" }, key);
// The same transaction as decoded edges and its tx_hash, without the logs (babyblueviper1's question on #424): the
// verifier then trusts the signer's decoding until its own side re-reads the transaction.
const EDGES = [{ from: SETTLEMENT.payer, to: "0xD34282184C5Dd34f3bBEf381d3A1E02B315ebb0A", amount: "1000000" }];
const edgesObservation = () => jws({ alg: "ES256", typ: "JWT" }, { iss: "chain-reader.example", iat: T0 + 70, network: SETTLEMENT.network,
  tx_hash: SETTLEMENT.tx_hash, asset: USDC_BASE, edges: EDGES, observed_source: "decoded from the settlement transaction's Transfer logs by the signer" }, READER.priv);
// one of babyblueviper1's cases: the mandate's amount, the receipt's (null: none), and whether the settlement is readable.
// The receipt binds the payer whose outflow is the payment (settlement_ref.payer).
// `t0` places the mandates on another timeline (the open mandate's iat; the closed one 60 s later).
function onBase(mandate, stated, readable = true, { bindPayer = true, settlements = null, n = 1, iat, t0 } = {}) {
  const c = closedMandate(t0 === undefined ? openBase() : openBase(MERCHANT_BASE, 10000000, USDC_DECIMALS, t0), n,
    { amount: mandate, payee: MERCHANT_BASE, currency: USDC_BASE, decimals: USDC_DECIMALS, ...(t0 !== undefined ? { iat: t0 + 60 * n } : {}) });
  const extra = { settlement_ref: { network: SETTLEMENT.network, id: SETTLEMENT.tx_hash, ...(bindPayer ? { payer: `${SETTLEMENT.network}:${SETTLEMENT.payer}` } : {}) },
    ...(stated === null ? {} : { settled_amount: { amount: stated, asset: USDC_BASE, decimals: USDC_DECIMALS, source: "processor_asserted" } }),
    ...(iat !== undefined ? { iat } : {}) };
  return { chains: [c], receipts: [receiptWith(c, n, extra)], settlements: settlements ?? (readable ? [observation()] : []) };
}
// Two payments under one open mandate, each citing the same settlement (ofraMesseJ's reuse question). `iats` are the
// processor's receipt times; equal times leave the two unordered.
function twoOnOne(settlement, iats, merchant = MERCHANT_BASE, payer = SETTLEMENT.payer) {
  const o = openBase(merchant);
  const [a, b] = [1, 2].map(n => closedMandate(o, n, { amount: 1000000, payee: merchant, currency: USDC_BASE, decimals: USDC_DECIMALS }));
  const rc = (c, n) => receiptWith(c, n, { iat: iats[n - 1], settlement_ref: { network: settlement.network, id: settlement.tx_hash, payer: `${settlement.network}:${payer}` },
    settled_amount: { amount: "1000000", asset: USDC_BASE, decimals: USDC_DECIMALS, source: "processor_asserted" } });
  return { chains: [a, b], receipts: [rc(a, 1), rc(b, 2)], settlements: [observation(settlement)] };
}

// Split rails (VoiceScapee, AP2 #424). SYNTHETIC: these transactions, hashes and accounts are made up, in the shape of
// an ERC-20 settlement on Base; they are not on any chain. VoiceScapee's Hedera transactions are the real source for
// this row, which they plan to grade in January. Seller keeps 98%, the platform takes 2%, of a 1.00 USDC payment.
const acct = n => `0x${String(n).repeat(40).slice(0, 40)}`;
const SPLIT = { payer: acct(1), seller: acct(2), platform: acct(3), stranger: acct(4) };
const MERCHANT_SPLIT = { id: `eip155:8453:${SPLIT.seller}`, name: "Demo Seller (synthetic)", website: "https://demo-seller.example" };
const word = a => `0x${a.slice(2).padStart(64, "0")}`;
const edge = (from, to, amount) => ({ address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
  topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", word(from), word(to)], data: `0x${BigInt(amount).toString(16).padStart(64, "0")}` });
const synthTx = (label, logs) => ({ network: "eip155:8453", tx_hash: `0x${createHash("sha256").update(`amep synthetic settlement ${label}`).digest("hex")}`, logs });
const ALLOC = [{ to: `eip155:8453:${SPLIT.seller}`, role: "payee", amount: "980000" }, { to: `eip155:8453:${SPLIT.platform}`, role: "fee", amount: "20000" }];
function split(tx, settled, { allocation = null, more = [] } = {}) {
  const c = closedMandate(openBase(MERCHANT_SPLIT), 1, { amount: 1000000, payee: MERCHANT_SPLIT, currency: USDC_BASE, decimals: USDC_DECIMALS });
  const extra = { settlement_ref: { network: tx.network, id: tx.tx_hash, payer: `eip155:8453:${SPLIT.payer}`, ...(allocation ? { allocation } : {}) },
    settled_amount: { asset: USDC_BASE, decimals: USDC_DECIMALS, source: "processor_asserted", ...settled } };
  return { chains: [c], receipts: [receiptWith(c, 1, extra)], settlements: [tx, ...more].map(s => observation(s)) };
}
// VoiceScapee's amount-form rows (AP2 #424): a 1.00 USDC mandate on Base and a receipt stating its amount in one form,
// no settlement cited. The two rows above 2^53 put the amount in the asset's atomic units as a string on both sides,
// since a JSON number that large is rounded before anyone compares it (the open mandate's max too).
// `null` for receiptDecimals or mandateDecimals leaves the decimals out
function formRow(stated, mandate = 1000000, max = 10000000, scale = {}) {
  const receiptDecimals = "receiptDecimals" in scale ? scale.receiptDecimals ?? undefined : USDC_DECIMALS;
  const mandateDecimals = "mandateDecimals" in scale ? scale.mandateDecimals ?? undefined : USDC_DECIMALS;
  const c = closedMandate(openBase(MERCHANT_BASE, max, mandateDecimals ?? null), 1, { amount: mandate, payee: MERCHANT_BASE, currency: USDC_BASE, decimals: mandateDecimals });
  return { chains: [c], receipts: [receiptWith(c, 1, { settled_amount: { amount: stated, asset: USDC_BASE, ...(receiptDecimals !== undefined ? { decimals: receiptDecimals } : {}), source: "processor_asserted" } })] };
}
const ATOMIC = synthTx("atomic split", [edge(SPLIT.payer, SPLIT.seller, 980000), edge(SPLIT.payer, SPLIT.platform, 20000)]);
const usd = (amount, extra) => { const c = closedMandate(openMandate(), 1, { amount }); return { chains: [c], receipts: [receiptWith(c, 1, extra)] }; };
// babyblueviper1's exhibit3, as published (see interop/ap2/exhibit3/SOURCE.md). The observation is the signed event in
// the service's response; its key is the one the receipt names (issuer_key_id bip340:6786e18a…), which the fixture's
// verifier trusts for nostr-bip340/1 settlement observations.
const EXHIBIT3 = join(HERE, "exhibit3", "exhibit3_settled_receipt.json");
const EX3_TIMELINE = { t0: 1791480900, iat: 1791481610 };
const EXHIBIT3_KEY = "6786e18a864893a900bd9858e650f67ccc3513f248fed374b591e2ff6922fbb7";
function exhibit3Event() {
  if (!existsSync(EXHIBIT3)) throw new Error("interop/ap2/exhibit3/exhibit3_settled_receipt.json is missing (babyblueviper1/invinoveritas ea7bb17, examples/payment-receipt)");
  return JSON.parse(readFileSync(EXHIBIT3, "utf8")).response.event;
}
function alteredExhibit3() {
  const ev = exhibit3Event();
  const content = ev.content.replace('"observed_amount":"1000000"', '"observed_amount":"900000"');
  if (content === ev.content) throw new Error("exhibit3: observed_amount not found");
  const altered = { ...ev, content };
  return { ...altered, id: nostrEventId(altered) };
}
/** The settled-amount scenarios (fixture amount-bundles.json, column verdicts-amount.json). */
const AMOUNT_SCENARIOS = [
  ["all_agree", "babyblueviper1: mandate, receipt and the settlement on Base all say 1.00 USDC", () => onBase(1000000, "1000000")],
  ["receipt_differs_from_mandate", "babyblueviper1: mandate 5.00 USDC, receipt and settlement 1.00", () => onBase(5000000, "1000000")],
  ["receipt_states_no_amount", "babyblueviper1: mandate 1.00 USDC, the receipt states no amount, the settlement moved 1.00", () => onBase(1000000, null)],
  ["settlement_differs_from_receipt", "babyblueviper1: mandate and receipt 5.00 USDC, the settlement they cite moved 1.00", () => onBase(5000000, "5000000")],
  ["settlement_not_readable", "babyblueviper1: mandate and receipt 5.00 USDC, the cited settlement can't be read (as on a card rail)", () => onBase(5000000, "5000000", false)],
  ["chain-split-atomic-gross", "VoiceScapee (synthetic): one transaction pays the seller 0.98 and the platform 0.02; the receipt states gross 1.00 and declares the allocation",
    () => split(ATOMIC, { amount: "1000000", fee: "20000", net: "980000" }, { allocation: ALLOC })],
  ["chain-split-atomic-net", "VoiceScapee (synthetic): the same split; the receipt states the net 0.98 as net, with the fee 0.02",
    () => split(ATOMIC, { amount: "980000", figure: "net", fee: "20000" }, { allocation: ALLOC })],
  ["chain-split-net-as-gross", "VoiceScapee (synthetic): the same split; the receipt states 0.98 as its gross amount",
    () => split(ATOMIC, { amount: "980000" }, { allocation: ALLOC })],
  ["chain-forward-later", "VoiceScapee (synthetic): the payer pays the seller 1.00; the seller forwards 0.02 to the platform in its own, later transaction",
    () => split(synthTx("seller paid in full", [edge(SPLIT.payer, SPLIT.seller, 1000000)]), { amount: "1000000" },
      { more: [synthTx("seller forwards the fee", [edge(SPLIT.seller, SPLIT.platform, 20000)])] })],
  ["chain-fee-edge-missing", "Synthetic: the receipt declares seller 0.98 and fee 0.02, but the transaction pays only the seller's 0.98",
    () => split(synthTx("fee edge missing", [edge(SPLIT.payer, SPLIT.seller, 980000)]), { amount: "1000000", fee: "20000", net: "980000" }, { allocation: ALLOC })],
  ["chain-extra-transfer", "Synthetic: the transaction pays the seller 1.00 and, undeclared, 0.05 to an unrelated account",
    () => split(synthTx("extra transfer", [edge(SPLIT.payer, SPLIT.seller, 1000000), edge(SPLIT.payer, SPLIT.stranger, 50000)]), { amount: "1000000" })],
  ["chain-allocation-misstated", "Synthetic: the transaction pays the seller the full 1.00; the receipt declares seller 0.98 and fee 0.02",
    () => split(synthTx("allocation misstated", [edge(SPLIT.payer, SPLIT.seller, 1000000)]), { amount: "1000000", fee: "20000", net: "980000" }, { allocation: ALLOC })],
  ["chain-payer-unbound", "babyblueviper1's settlement, mandate and receipt 1.00 USDC, but the receipt binds no payer",
    () => onBase(1000000, "1000000", true, { bindPayer: false })],
  ["split-gross-fee-net", "VoiceScapee: 10.00 USD, the receipt states gross 10.00, fee 0.20 and net 9.80", () => usd(1000,
    { settled_amount: { amount: "1000", currency: "USD", source: "processor_asserted", figure: "gross", fee: "20", net: "980" } })],
  ["split-net-stated-as-net", "VoiceScapee: 10.00 USD, the receipt states the net 9.80 as net, with the fee 0.20", () => usd(1000,
    { settled_amount: { amount: "980", currency: "USD", source: "processor_asserted", figure: "net", fee: "20" } })],
  ["split-does-not-add-up", "VoiceScapee: 10.00 USD, the receipt states gross 10.00, fee 0.20 and net 9.90", () => usd(1000,
    { settled_amount: { amount: "1000", currency: "USD", source: "processor_asserted", gross: "1000", fee: "20", net: "990" } })],
  ["receipt-amount-differs", "holistis: closed mandate 199.00 USD, the receipt states 99999.00", () => usd(19900,
    { settled_amount: { amount: "9999900", currency: "USD", source: "processor_asserted" } })],
  ["receipt-no-amount", "zambodotdev: closed mandate 199.00 USD, the receipt states no amount (AP2's schema today)", () => usd(19900, {})],
  ["receipt-bare-amount", "holistis: the receipt carries a bare amount 199 and currency USD, outside any agreed shape", () => usd(19900, { amount: 199, currency: "USD" })],
  ["receipt-other-currency", "Closed mandate 199.00 USD, the receipt states 199.00 EUR", () => usd(19900,
    { settled_amount: { amount: "19900", currency: "EUR", source: "processor_asserted" } })],
  ["s12-over-range-declined", "Closed mandate above amount_range max (250.00 > 200.00); the processor declines it", () => {
    const c = closedMandate(openMandate(), 1, { amount: 25000 }); return { chains: [c], receipts: [receipt(c, 1, "Error")] }; }],
  ["form-canonical", "VoiceScapee: mandate 1.00 USDC, the receipt states \"1000000\"", () => formRow("1000000")],
  ["form-decimal-string", "VoiceScapee: the receipt states \"10.00\"", () => formRow("10.00")],
  ["form-json-number", "VoiceScapee: the receipt states the JSON number 1000000", () => formRow(1000000)],
  ["form-exponent", "VoiceScapee: the receipt states \"1e6\"", () => formRow("1e6")],
  ["form-leading-zero", "VoiceScapee: the receipt states \"01000000\"", () => formRow("01000000")],
  ["form-leading-plus", "VoiceScapee: the receipt states \"+1000000\"", () => formRow("+1000000")],
  ["form-whitespace", "VoiceScapee: the receipt states \" 1000000\"", () => formRow(" 1000000")],
  ["form-negative", "VoiceScapee: the receipt states \"-1000000\"", () => formRow("-1000000")],
  ["form-above-2-53-exact", "VoiceScapee: mandate and receipt both \"9007199254740993\" atomic units, above 2^53", () => formRow("9007199254740993", "9007199254740993", "100000000000000000000")],
  ["form-above-2-53-off-by-one", "VoiceScapee: mandate \"9007199254740993\", receipt \"9007199254740992\": equal as floats, different amounts", () => formRow("9007199254740992", "9007199254740993", "100000000000000000000")],
  // Profile version 2. The evidence grade of a settlement observation (babyblueviper1 and VoiceScapee on #424), on
  // babyblueviper1's real transaction. The re-read records are the verifying side's own: here a stand-in for this
  // repository's test run, which read the same transaction from the logs in his vectors file.
  ["obs-edges-decoder-trusted", "The observation carries decoded edges and the tx_hash, not the logs, from a reader that isn't the processor",
    () => onBase(1000000, "1000000", true, { settlements: [edgesObservation()] })],
  ["obs-edges-reread", "The same, and the verifying side re-read the transaction and found the same edges",
    () => ({ ...onBase(1000000, "1000000", true, { settlements: [edgesObservation()] }),
      verifier_rereads: [{ network: SETTLEMENT.network, tx_hash: SETTLEMENT.tx_hash, by: "amep-ap2-fixtures (from the logs in babyblueviper1's vectors.json)", at: T0 + 600, edges: EDGES }] })],
  ["obs-edges-reread-contradicts", "The same, but the verifying side's re-read found 0.90, not the 1.00 the signer decoded",
    () => ({ ...onBase(1000000, "1000000", true, { settlements: [edgesObservation()] }),
      verifier_rereads: [{ network: SETTLEMENT.network, tx_hash: SETTLEMENT.tx_hash, by: "amep-ap2-fixtures (altered for this row)", at: T0 + 600, edges: [{ ...EDGES[0], amount: "900000" }] }] })],
  ["obs-signed-by-processor", "The observation carries the logs, but the processor's key signed it",
    () => onBase(1000000, "1000000", true, { settlements: [observation(SETTLEMENT, PROCESSOR.priv)] })],
  ["obs-scheme-unknown", "The observation names a signature scheme nobody has defined (x-example-sig/1)",
    () => onBase(1000000, "1000000", true, { settlements: [{ scheme: "x-example-sig/1", network: SETTLEMENT.network, tx_hash: SETTLEMENT.tx_hash, payload: { edges: EDGES }, sig: "00" }] })],
  // SYNTHETIC: shaped like babyblueviper1's exhibit3 (a Nostr event signed with BIP-340 over secp256k1), but the id,
  // key and signature here are made up. Since BIP-340 is checked in-house, this row is a real check: its id is not the
  // hash of the event, so it reads `unverified`. The real event is the next row.
  ["obs-exhibit3-bip340", "SYNTHETIC: an observation signed with BIP-340 over secp256k1, as a Nostr event, in the shape of babyblueviper1's exhibit3",
    () => onBase(1000000, "1000000", true, { settlements: [{ scheme: "nostr-bip340/1", network: SETTLEMENT.network, tx_hash: SETTLEMENT.tx_hash,
      event: { id: "0".repeat(64), pubkey: "1".repeat(64), created_at: T0 + 70, kind: 30078, tags: [["t", "synthetic"]],
        content: JSON.stringify({ network: SETTLEMENT.network, settlement_id: SETTLEMENT.tx_hash, observed_amount: "1000000", payer: SETTLEMENT.payer, payee: EDGES[0].to }),
        sig: "2".repeat(128) } }] })],
  // babyblueviper1's real exhibit3 (Federico Blanco Sánchez-Llanos, babyblueviper1/invinoveritas ea7bb17,
  // examples/payment-receipt/exhibit3_settled_receipt.json, Apache-2.0, copied verbatim to interop/ap2/exhibit3/): the
  // signed Nostr event the invinoveritas service returned for the real 1.00 USDC payment on Base, decoded edges and tx_hash, checked
  // with the in-house BIP-340 verifier. The mandate and receipt around it are this repository's test objects, placed on
  // the real payment's timeline: the verdict approved the transfer at 1791481056, inside an EIP-3009 authorization
  // window of 1791480947 to 1791481607, so the open mandate starts at 1791480900 and the processor's receipt follows at
  // 1791481610. The event was signed later (1791481607 bounds the transfer; created_at, 1795885998, is when the service checked).
  ["obs-exhibit3-real", "babyblueviper1's real exhibit3: a Nostr event signed with BIP-340, carrying the decoded payment and the tx_hash of the real transaction on Base",
    () => onBase(1000000, "1000000", true, { ...EX3_TIMELINE, settlements: [{ scheme: "nostr-bip340/1", network: SETTLEMENT.network, tx_hash: SETTLEMENT.tx_hash, event: exhibit3Event() }] })],
  ["obs-exhibit3-altered", "The same event with its observed_amount changed to 0.90 and its id recomputed: the signature no longer verifies",
    () => onBase(1000000, "1000000", true, { ...EX3_TIMELINE, settlements: [{ scheme: "nostr-bip340/1", network: SETTLEMENT.network, tx_hash: SETTLEMENT.tx_hash, event: alteredExhibit3() }] })],
  // Scale (ofraMesseJ): an exponent is part of an amount's meaning.
  ["scale-asset-no-decimals", "The receipt states 1.00 USDC in atomic units without its decimals", () => formRow("1000000", 1000000, 10000000, { receiptDecimals: null })],
  ["scale-asset-decimals-disagree", "The receipt states decimals 18 for USDC; the mandate says 6", () => formRow("1000000", 1000000, 10000000, { receiptDecimals: 18 })],
  ["scale-iso-decimals-agree", "Closed mandate 10.00 USD; the receipt states 1000 with decimals 2, as the ISO table says", () => usd(1000,
    { settled_amount: { amount: "1000", currency: "USD", decimals: 2, source: "processor_asserted" } })],
  ["scale-iso-decimals-disagree", "Closed mandate 10.00 USD; the receipt states 1000 with decimals 3", () => usd(1000,
    { settled_amount: { amount: "1000", currency: "USD", decimals: 3, source: "processor_asserted" } })],
  ["scale-mandate-asset-no-decimals", "The open and closed mandates state USDC amounts without decimals", () => formRow("1000000", 1000000, 10000000, { mandateDecimals: null })],
  // Settlement reuse (ofraMesseJ): one settlement, two payments of 1.00 each, the mirror of one payment charged twice.
  ["reuse-one-settlement-two-payments", "Two payments of 1.00 cite babyblueviper1's transaction, which moved 1.00 once; the receipts are 60 s apart",
    () => twoOnOne(SETTLEMENT, [T0 + 65, T0 + 125])],
  ["reuse-batched", "SYNTHETIC: two payments of 1.00 cite one transaction that paid the seller 2.00",
    () => twoOnOne(synthTx("batch of two", [edge(SPLIT.payer, SPLIT.seller, 2000000)]), [T0 + 65, T0 + 125], MERCHANT_SPLIT, SPLIT.payer)],
  ["reuse-unordered", "Two payments of 1.00 cite the transaction that moved 1.00 once, and their receipts carry the same time",
    () => twoOnOne(SETTLEMENT, [T0 + 65, T0 + 65])],
];

export function amountFixtures() {
  const path = join(FIX, "amount-bundles.json");
  // --regenerate-amount rewrites only this file (ECDSA signatures are randomized, so --regenerate would also change
  // bundles.json, which others pinned)
  // Rows added since the file was written are built and appended; the rows already there keep their bytes.
  const fresh = !existsSync(path) || process.argv.includes("--regenerate-amount");
  const out = fresh ? { trust: { ...TRUST, settlementJwk: READER.jwk }, bundles: {} } : JSON.parse(readFileSync(path, "utf8"));
  let changed = fresh;
  // the keys the verifier trusts for registry-checked observation schemes (nostr-bip340/1: babyblueviper1's key)
  if (!out.trust.settlementKeys) { out.trust.settlementKeys = { "nostr-bip340/1": [EXHIBIT3_KEY] }; changed = true; }
  for (const [id, , build] of AMOUNT_SCENARIOS) if (!(id in out.bundles)) { out.bundles[id] = build(); changed = true; }
  if (changed) writeFileSync(path, JSON.stringify(out, null, 1) + "\n");
  return out;
}

// ---- The receipt reference form (AP2 #405) ----
// One payment within the mandate, its receipt tagged (or not) with the form of its reference. The earlier form is the
// SHA-256 of the closed presentation with its disclosures (the leaf hop as presented); the current one, the closed
// mandate's issuer JWT alone (receiptWith's default).
function refRow(extra, { unprotected = null, reference = null } = {}) {
  const c = closedMandate(openMandate(), 1);
  const leaf = c.split("~~").pop();
  const ref = reference === "presentation" ? { reference: sha256b64u(leaf) } : reference ? { reference: sha256b64u(reference) } : {};
  const r = receiptWith(c, 1, { ...ref, ...extra });
  return { chains: [c], receipts: [unprotected ? { token: r, unprotected } : r] };
}
const REFERENCE_SCENARIOS = [
  ["ref-current-tagged", "The receipt tags its reference closed_jwt, the current form, and it matches", () => refRow({ reference_form: "closed_jwt" })],
  ["ref-legacy-tagged", "The receipt tags its reference closed_presentation, the earlier form, and it matches", () => refRow({ reference_form: "closed_presentation" }, { reference: "presentation" })],
  ["ref-untagged", "The receipt carries no tag; its reference matches the current form (every receipt published so far)", () => refRow({})],
  ["ref-unknown-tag", "The receipt tags its reference with a form nobody has defined (sha3-256:closed_jwt)", () => refRow({ reference_form: "sha3-256:closed_jwt" })],
  ["ref-tag-unsigned", "The tag closed_jwt sits in an unprotected JWS header, outside the signed payload", () => refRow({}, { unprotected: { reference_form: "closed_jwt" } })],
  ["ref-untagged-unmatched", "The receipt carries no tag, and its reference matches neither form for this closed mandate", () => refRow({}, { reference: "not this closed mandate" })],
  ["ref-declared-mismatch", "The receipt declares closed_jwt, but its reference is this closed mandate's in the closed_presentation form", () => refRow({ reference_form: "closed_jwt" }, { reference: "presentation" })],
  ["ref-anchored-and-bound", "The receipt names this closed mandate's transaction_id, and its reference binds it", () => refRow({ transaction_id: "txn-1" })],
  ["ref-anchored-other-mandate", "The receipt names this closed mandate's transaction_id, but its reference binds no closed mandate presented", () =>
    refRow({ transaction_id: "txn-1" }, { reference: "another closed mandate for the same checkout" })],
  ["ref-anchored-id-mismatch", "The receipt's reference binds this closed mandate, but it names another transaction_id (txn-9)", () => refRow({ transaction_id: "txn-9" })],
];

export function referenceFixtures() {
  const path = join(FIX, "reference-bundles.json");
  // --regenerate-reference rewrites only this file (ECDSA signatures are randomized)
  if (existsSync(path) && !process.argv.includes("--regenerate-reference")) return JSON.parse(readFileSync(path, "utf8"));
  const out = { trust: TRUST, bundles: {} };
  for (const [id, , build] of REFERENCE_SCENARIOS) out.bundles[id] = build();
  writeFileSync(path, JSON.stringify(out, null, 1) + "\n");
  return out;
}

/** One payment's reference form (AP2 #405): its first receipt's { label, tag? }, or { label: null } without one. */
export function referenceOf(p) {
  const r = p.receipts[0];
  return r ? { label: r.reference.label, ...(r.reference.tag !== undefined ? { tag: r.reference.tag } : {}) } : { label: null };
}

export function compareReference() {
  const fx = referenceFixtures();
  return REFERENCE_SCENARIOS.map(([id, title]) => {
    const an = analyseBundle(fx.bundles[id], fx.trust);
    return { id, title, amep: amepOf(an), references: an.payments.map(referenceOf),
      receiptChecks: an.payments.flatMap(p => p.receipts.flatMap(r => r.checks.filter(c => !c[1]).map(c => c[0]))),
      orphanLabels: an.orphanReceipts.map(r => r.referenceLabel) };
  });
}

// ---- Completeness of the payments shown (AP2 #424) ----
// Roberto Locatelli's row (agent-payment-chain, tests/fixtures_spend, Apache-2.0; his comment of 28 December, posted
// with v0.24.0, read as data, nothing of his run; cite v0.26.1, as earlier versions carry GHSA-27fc-4g58-pv42): three payments under one open mandate on Base Sepolia, 0.09 + 0.08 + 0.03 of a
// test token, budget max 20 with no unit stated, and the payer account's movements over the mandate's life as the
// record that the payments shown are all of them. SYNTHETIC here: the token, the accounts, the transactions and the
// statements are made up, signed with test keys; his files carry no AP2 receipt, and these do. VoiceScapee's pins on
// the row (28 December) are the rest: sources counted by operator, a statement graded as a coverage claim, a shared
// account, another token, a card rail never preserved, and an unstated unit printed beside the verdict.
const SEP = "eip155:84532";
const SEP_ACCT = { payer: acct(6), merchant: acct(7), stranger: acct(8) };
const TOKEN_ADDR = acct(5), TOKEN = `${SEP}/erc20:${TOKEN_ADDR}`, OTHER_TOKEN = `${SEP}/erc20:${acct(9)}`;
const MERCHANT_SEP = { id: `${SEP}:${SEP_ACCT.merchant}`, name: "Demo Merchant (Base Sepolia, synthetic)", website: "https://demo-merchant.example" };
// statement observers: two operators, the first with two keys
const STMT_A = p256("ap2-statement-observer-a"), STMT_A2 = p256("ap2-statement-observer-a-2"), STMT_B = p256("ap2-statement-observer-b");
const COMPLETENESS_TRUST = { ...TRUST, settlementJwk: READER.jwk, statementObservers: [
  { jwk: STMT_A.jwk, operator: "observer-a.example" }, { jwk: STMT_A2.jwk, operator: "observer-a.example" }, { jwk: STMT_B.jwk, operator: "observer-b.example" }] };
const openSep = ({ instrument = true } = {}) => sdJwt({ alg: "ES256", typ: "example+sd-jwt", kid: "ap2-user" }, {}, [{ vct: "mandate.payment.open.1",
  constraints: [{ type: "payment.amount_range", currency: TOKEN, max: 100000, min: 0, decimals: 6 }, { type: "payment.allowed_payees", allowed: [MERCHANT_SEP] },
    { type: "payment.budget", currency: TOKEN, decimals: 6, max: 20 },
    ...(instrument ? [{ type: "payment.allowed_payment_instruments", allowed: [{ type: "onchain_account", id: `${SEP}:${SEP_ACCT.payer}`, description: "the payer's account (synthetic)" }] }] : [])],
  cnf: { jwk: AGENT.jwk }, iat: T0, exp: T0 + 3600 }], USER.priv);
const sepTx = (n, amount, to = SEP_ACCT.merchant) => ({ network: SEP, tx_hash: `0x${createHash("sha256").update(`amep synthetic completeness payment ${n}`).digest("hex")}`,
  logs: [{ address: TOKEN_ADDR, topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", word(SEP_ACCT.payer), word(to)], data: `0x${BigInt(amount).toString(16).padStart(64, "0")}` }] });
const sepObservation = (tx, n) => jws({ alg: "ES256", typ: "JWT" }, { iss: "chain-reader.example", iat: T0 + 60 * n + 10, ...tx, asset: TOKEN,
  observed_source: "the settlement transaction's token Transfer logs" }, READER.priv);
const movement = (tx, n, amount, to = SEP_ACCT.merchant) => ({ tx: tx.tx_hash, to: `${SEP}:${to}`, amount: String(amount), t: T0 + 60 * n + 10 });
const statement = (key, movements, { node = "node1", asset = TOKEN, window = { from: T0, to: T0 + 3600 }, iss = "statements.observer.example", origin } = {}) =>
  jws({ alg: "ES256", typ: "JWT" }, { iss, iat: T0 + 3700, node, ...(origin !== undefined ? { origin } : {}), account: `${SEP}:${SEP_ACCT.payer}`, asset, window, movements }, key.priv);
/** Three payments under one open mandate; `show` the ones the bundle holds, `card` those settled off the account, and
 *  `statements(all)` the statements, from every movement the account made ([[tx, n, amount], ...]). */
function sepBundle({ amounts = [90000, 80000, 30000], show = [1, 2, 3], card = [], instrument = true, statements = null } = {}) {
  const o = openSep({ instrument });
  const all = amounts.map((a, i) => [sepTx(i + 1, a), i + 1, a]);
  const out = { chains: [], receipts: [], settlements: [] };
  for (const [tx, n, a] of all) {
    if (!show.includes(n)) continue;
    const c = closedMandate(o, n, { amount: a, payee: MERCHANT_SEP, currency: TOKEN, decimals: 6 });
    out.chains.push(c);
    if (card.includes(n)) { out.receipts.push(receiptWith(c, n, {})); continue; }
    out.receipts.push(receiptWith(c, n, { settlement_ref: { network: SEP, id: tx.tx_hash, payer: `${SEP}:${SEP_ACCT.payer}` } }));
    out.settlements.push(sepObservation(tx, n));
  }
  if (statements) out.account_statements = statements(all.filter(([, n]) => !card.includes(n)).map(([tx, n, a]) => movement(tx, n, a)));
  return out;
}
const AB = ms => [statement(STMT_A, ms, { node: "node1" }), statement(STMT_B, ms, { node: "node2", iss: "statements.observer-b.example" })];
const without = (ms, n) => ms.filter((_, i) => i !== n - 1);
// Movement identity (AP2 #424, 30 December). holistis (Abdellah Ouadoudi): one transaction can hold two equal
// transfers, so a movement is (tx, index), the index being the transfer's log index. suirindo (Tomohiro Iida): two
// entries of one amount can be A+A, A+B or B+B. SYNTHETIC: payments of 0.07 of the test token, transactions made up,
// each Transfer log carrying its logIndex.
const ixTx = (label, amounts) => ({ network: SEP, tx_hash: `0x${createHash("sha256").update(`amep synthetic completeness transaction ${label}`).digest("hex")}`,
  logs: amounts.map((a, i) => ({ address: TOKEN_ADDR, topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", word(SEP_ACCT.payer), word(SEP_ACCT.merchant)],
    data: `0x${BigInt(a).toString(16).padStart(64, "0")}`, logIndex: i })) });
const IX_A = 70000;
const ixMove = (tx, n, index) => ({ tx: tx.tx_hash, ...(index === undefined ? {} : { index }), to: `${SEP}:${SEP_ACCT.merchant}`, amount: String(IX_A), t: T0 + 60 * n + 10 });
/** Payments of 0.07 under one open mandate: `shown` [[n, tx, index, receipts = 1], ...] (index undefined: the receipt
 *  gives none; two receipts: one payment shown twice), and the movements two independent statements list. */
function ixBundle(shown, moves) {
  const o = openSep();
  const out = { chains: [], receipts: [], settlements: [] };
  const txs = new Set();
  for (const [n, tx, index, times = 1] of shown) {
    const c = closedMandate(o, n, { amount: IX_A, payee: MERCHANT_SEP, currency: TOKEN, decimals: 6 });
    for (let k = 0; k < times; k++) {
      out.chains.push(c);
      out.receipts.push(receiptWith(c, n + 10 * k, { settlement_ref: { network: SEP, id: tx.tx_hash, payer: `${SEP}:${SEP_ACCT.payer}`, ...(index === undefined ? {} : { index }) } }));
    }
    if (!txs.has(tx.tx_hash)) { txs.add(tx.tx_hash); out.settlements.push(sepObservation(tx, n)); }
  }
  out.account_statements = AB(moves);
  return out;
}
// Which payment each equal transfer paid (holistis, AP2 #424, 31 December; prior art: his test,
// holistis/agent-receipt-verify test/settlement-amount.mjs, read as a reference, not run). With EIP-3009
// (transferWithAuthorization) the token logs AuthorizationUsed(authorizer, nonce) and then that authorization's Transfer.
// SYNTHETIC: one transaction, two equal transfers of 700 from the payer to the merchant, each under its own nonce.
const NX_AMOUNT = 700, nxNonce = label => `0x${createHash("sha256").update(`amep synthetic eip-3009 nonce ${label}`).digest("hex")}`;
const NX_N1 = nxNonce("1"), NX_N2 = nxNonce("2"), NX_N3 = nxNonce("3");
const NX_TX = { network: SEP, tx_hash: `0x${createHash("sha256").update("amep synthetic completeness transaction two authorizations").digest("hex")}`,
  logs: [NX_N1, NX_N2].flatMap((nonce, i) => [
    { address: TOKEN_ADDR, topics: ["0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5", word(SEP_ACCT.payer), nonce], data: "0x", logIndex: 2 * i },
    { address: TOKEN_ADDR, topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", word(SEP_ACCT.payer), word(SEP_ACCT.merchant)],
      data: `0x${BigInt(NX_AMOUNT).toString(16).padStart(64, "0")}`, logIndex: 2 * i + 1 }]) };
const NX_MOVES = [[1, NX_N1], [3, NX_N2]].map(([index, nonce], i) => ({ tx: NX_TX.tx_hash, index, nonce, to: `${SEP}:${SEP_ACCT.merchant}`, amount: String(NX_AMOUNT), t: T0 + 60 * (i + 1) + 10 }));
/** Payments of 700 settled in NX_TX: `shown` [[n, nonce], ...] (nonce undefined: the receipt names neither nonce nor index). */
function nxBundle(shown) {
  const o = openSep();
  const out = { chains: [], receipts: [], settlements: [sepObservation(NX_TX, 1)] };
  for (const [n, nonce] of shown) {
    const c = closedMandate(o, n, { amount: NX_AMOUNT, payee: MERCHANT_SEP, currency: TOKEN, decimals: 6 });
    out.chains.push(c);
    out.receipts.push(receiptWith(c, n, { settlement_ref: { network: SEP, id: NX_TX.tx_hash, payer: `${SEP}:${SEP_ACCT.payer}`, ...(nonce ? { nonce } : {}) } }));
  }
  out.account_statements = AB(NX_MOVES);
  return out;
}
// The sources asked (Roberto Locatelli, #297): the list a reader signs of every source it asked for a statement
const askedList = (key, asked, { account = `${SEP}:${SEP_ACCT.payer}`, iss = "statements.observer.example" } = {}) =>
  jws({ alg: "ES256", typ: "JWT" }, { iss, iat: T0 + 3650, account, asked }, key.priv);
const ASKED_AB = [{ operator: "observer-a.example", node: "node1" }, { operator: "observer-b.example", node: "node2" }];
const withAsked = (b, list) => ({ ...b, statements_asked: list });
const IX_AB = ixTx("a and b", [IX_A, IX_A]), IX_TA = ixTx("a", [IX_A]), IX_TB = ixTx("b", [IX_A]), IX_TC = ixTx("c", [IX_A]);
const COMPLETENESS_SCENARIOS = [
  ["rl-all-shown", "Roberto Locatelli: all three payments shown (0.09 + 0.08 + 0.03); two independent statements list the same three", () => sepBundle({ statements: AB })],
  ["rl-second-left-out", "Roberto Locatelli: the second payment left out of the bundle; the statements list all three", () => sepBundle({ show: [1, 3], statements: AB })],
  ["rl-third-left-out", "Roberto Locatelli: the third payment left out of the bundle; the statements list all three", () => sepBundle({ show: [1, 2], statements: AB })],
  ["cs-asserted", "The same three payments, no statement: the importer's assertion", () => sepBundle()],
  ["cs-single-statement", "One statement from one observer", () => sepBundle({ statements: ms => [statement(STMT_A, ms)] })],
  ["cs-one-signer-two-nodes", "VoiceScapee: two agreeing lists under two node names, one signer", () => sepBundle({ statements: ms => [statement(STMT_A, ms, { node: "node1" }), statement(STMT_A, ms, { node: "node2" })] })],
  ["cs-one-operator-two-keys", "Two agreeing lists signed by two keys of one operator", () => sepBundle({ statements: ms => [statement(STMT_A, ms, { node: "node1" }), statement(STMT_A2, ms, { node: "node2" })] })],
  ["cs-shown-not-in-statement", "All three shown; neither statement lists the second", () => sepBundle({ statements: ms => AB(without(ms, 2)) })],
  ["cs-window-short", "One statement whose window ends half-way through the mandate's hour", () => sepBundle({ statements: ms => [statement(STMT_A, ms, { window: { from: T0, to: T0 + 1800 } })] })],
  ["cs-other-token", "One statement of the same account, in another token", () => sepBundle({ statements: ms => [statement(STMT_A, ms, { asset: OTHER_TOKEN })] })],
  ["cs-shared-account", "The open mandate names no one account it may be paid from; two statements of the payer's account", () => sepBundle({ instrument: false, statements: AB })],
  ["cs-card-rail", "The second payment settles on a card rail: its receipt cites no settlement; the statements list the other two", () => sepBundle({ card: [2], statements: AB })],
  ["cs-statements-disagree", "Two independent statements; one also lists 0.05 to another account, which the bundle doesn't show", () => sepBundle({ statements: ms => [
    statement(STMT_A, ms, { node: "node1" }), statement(STMT_B, [...ms, movement(sepTx(4, 50000, SEP_ACCT.stranger), 4, 50000, SEP_ACCT.stranger)], { node: "node2", iss: "statements.observer-b.example" })] })],
  ["cs-statement-amount", "Both statements list the second payment's transaction as 0.07, not 0.08", () => sepBundle({ statements: ms => AB(ms.map((m, i) => (i === 1 ? { ...m, amount: "70000" } : m))) })],
  ["cs-both-omit-same", "Roberto Locatelli's limit: the second payment left out of the bundle, and both statements leave it out too", () => sepBundle({ show: [1, 3], statements: ms => AB(without(ms, 2)) })],
  ["cs-processor-signed", "One statement, signed by the processor's key", () => sepBundle({ statements: ms => [statement(PROCESSOR, ms)] })],
  ["cs-agent-signed", "One statement, signed by the agent's key", () => sepBundle({ statements: ms => [statement(AGENT, ms)] })],
  ["cs-unit-readings-disagree", "0.09 + 0.08 + 0.08 against budget max 20, no unit: over it as hundredths (0.20), within it as whole tokens (20.00)", () => sepBundle({ amounts: [90000, 80000, 80000], statements: AB })],
  ["ix-a-and-b-one-tx", "suirindo's A+B: two payments of 0.07 settled in one transaction, transfers 0 and 1, both shown; the statements list both by index",
    () => ixBundle([[1, IX_AB, 0], [2, IX_AB, 1]], [ixMove(IX_AB, 1, 0), ixMove(IX_AB, 2, 1)])],
  ["ix-a-shown-tx-moved-twice", "holistis: only A shown, and its transaction moved 0.07 twice; the statements list transfers 0 and 1",
    () => ixBundle([[1, IX_AB, 0]], [ixMove(IX_AB, 1, 0), ixMove(IX_AB, 2, 1)])],
  ["ix-a-shown-twice", "suirindo's A+A: A shown twice (one closed mandate, two receipts citing one transfer); the statements list A and B",
    () => ixBundle([[1, IX_TA, 0, 2]], [ixMove(IX_TA, 1, 0), ixMove(IX_TB, 2, 0)])],
  ["ix-a-shown-history-b-c", "suirindo's B+B: A shown; the statements list two other payments of 0.07, B and C, and not A",
    () => ixBundle([[1, IX_TA, 0]], [ixMove(IX_TB, 2, 0), ixMove(IX_TC, 3, 0)])],
  ["ix-same-index-twice", "A and B in one transaction, both shown; the statements list transfer 0 twice",
    () => ixBundle([[1, IX_AB, 0], [2, IX_AB, 1]], [ixMove(IX_AB, 1, 0), ixMove(IX_AB, 2, 1), ixMove(IX_AB, 1, 0)])],
  ["ix-same-tx-no-index", "A and B in one transaction, both shown; the statements list two movements of it, neither with its index",
    () => ixBundle([[1, IX_AB, 0], [2, IX_AB, 1]], [ixMove(IX_AB, 1), ixMove(IX_AB, 2)])],
  ["ix-receipts-no-index", "A and B in one transaction, both shown, their receipts citing it without an index; the statements list transfers 0 and 1",
    () => ixBundle([[1, IX_AB], [2, IX_AB]], [ixMove(IX_AB, 1, 0), ixMove(IX_AB, 2, 1)])],
  // Independence by origin (suirindo, AP2 #402): the upstream source each statement read the chain from, signed
  ["or-two-operators-one-origin", "suirindo: two operators' statements, both read from one upstream node",
    () => sepBundle({ statements: ms => [statement(STMT_A, ms, { node: "node1", origin: "rpc.upstream-1.example" }), statement(STMT_B, ms, { node: "node2", iss: "statements.observer-b.example", origin: "rpc.upstream-1.example" })] })],
  ["or-two-operators-two-origins", "Two operators' statements, read from two upstream nodes",
    () => sepBundle({ statements: ms => [statement(STMT_A, ms, { node: "node1", origin: "rpc.upstream-1.example" }), statement(STMT_B, ms, { node: "node2", iss: "statements.observer-b.example", origin: "rpc.upstream-2.example" })] })],
  ["or-one-origin-unstated", "Two operators' statements; one states its upstream node, the other doesn't",
    () => sepBundle({ statements: ms => [statement(STMT_A, ms, { node: "node1", origin: "rpc.upstream-1.example" }), statement(STMT_B, ms, { node: "node2", iss: "statements.observer-b.example" })] })],
  ["nx-nonce-matched", "holistis: two equal transfers of 700 in one transaction, each under its own EIP-3009 authorization; both payments name their nonce",
    () => nxBundle([[1, NX_N1], [2, NX_N2]])],
  ["nx-no-nonce", "The same transaction; neither payment names a nonce or an index", () => nxBundle([[1], [2]])],
  ["nx-nonce-matches-nothing", "The same transaction; the one payment shown names a nonce neither transfer carries", () => nxBundle([[1, NX_N3]])],
  // The sources asked (Roberto Locatelli, #297, 1 January)
  ["sa-all-answered", "Roberto Locatelli: the reader names the two sources it asked, observer-a/node1 and observer-b/node2, and both answer",
    () => withAsked(sepBundle({ statements: AB }), askedList(STMT_A, ASKED_AB))],
  ["sa-one-silent", "The reader asked observer-a/node1 and observer-b/node2; only observer-a's statement is presented",
    () => withAsked(sepBundle({ statements: ms => [statement(STMT_A, ms, { node: "node1" })] }), askedList(STMT_A, ASKED_AB))],
  ["sa-silent-hides-disagreement", "Roberto Locatelli: the second payment left out of the bundle and of observer-a's statement; observer-b, asked, lists it and isn't presented",
    () => withAsked(sepBundle({ show: [1, 3], statements: ms => [statement(STMT_A, without(ms, 2), { node: "node1" })] }), askedList(STMT_A, ASKED_AB))],
  ["sa-silent-unnamed", "The same bundle with no list of sources asked: observer-a's statement alone",
    () => sepBundle({ show: [1, 3], statements: ms => [statement(STMT_A, without(ms, 2), { node: "node1" })] })],
  ["sa-unasked-answers", "The reader asked observer-a/node1 only; observer-a and observer-b both answer",
    () => withAsked(sepBundle({ statements: AB }), askedList(STMT_A, [ASKED_AB[0]]))],
  ["sa-one-reader-two-nodes", "Roberto Locatelli: one reader asked two of its own nodes, both answer, and it signed both lists",
    () => withAsked(sepBundle({ statements: ms => [statement(STMT_A, ms, { node: "node1" }), statement(STMT_A, ms, { node: "node2" })] }),
      askedList(STMT_A, [{ operator: "observer-a.example", node: "node1" }, { operator: "observer-a.example", node: "node2" }]))],
  ["sa-asked-agent-signed", "Both sources answer; the list of sources asked is signed by the agent's key",
    () => withAsked(sepBundle({ statements: AB }), askedList(AGENT, ASKED_AB))],
  ["sa-asked-other-account", "Both sources answer; the list of sources asked names another account",
    () => withAsked(sepBundle({ statements: AB }), askedList(STMT_A, ASKED_AB, { account: `${SEP}:${SEP_ACCT.stranger}` }))],
];
export function completenessFixtures() {
  const path = join(FIX, "completeness-bundles.json");
  // rows added later are appended; the rows already there keep their bytes (ECDSA signatures are randomized)
  const fresh = !existsSync(path) || process.argv.includes("--regenerate-completeness");
  const out = fresh ? { trust: COMPLETENESS_TRUST, bundles: {} } : JSON.parse(readFileSync(path, "utf8"));
  let changed = fresh;
  for (const [id, , build] of COMPLETENESS_SCENARIOS) if (!(id in out.bundles)) { out.bundles[id] = build(); changed = true; }
  if (changed) writeFileSync(path, JSON.stringify(out, null, 1) + "\n");
  return out;
}
export function compareCompleteness() {
  const fx = completenessFixtures();
  return COMPLETENESS_SCENARIOS.map(([id, title]) => {
    const an = analyseBundle(fx.bundles[id], fx.trust);
    return { id, title, amep: amepOf(an), strict: amepOf(an, { strictCompleteness: true }) };
  });
}

function fixtures() {
  if (!existsSync(FIX)) mkdirSync(FIX, { recursive: true });
  const path = join(FIX, "bundles.json");
  if (existsSync(path) && !process.argv.includes("--regenerate")) return JSON.parse(readFileSync(path, "utf8"));
  const out = { trust: TRUST, bundles: {} };
  for (const [id, , build] of SCENARIOS) { const b = build(openMandate()); out.bundles[id] = { chains: b.closed, receipts: b.receipts }; }
  writeFileSync(path, JSON.stringify(out, null, 1) + "\n");
  return out;
}

/** What AP2's own per-payment check says (credential provider / network, before payment): constraints of the open
 *  mandate evaluated for one closed mandate alone. Whether earlier payments count toward the budget is up to the
 *  provider; AP2 does not specify that state, so this check sees one payment. */
function ap2PrePayment(open, c) {
  const why = [];
  for (const k of open.claims?.constraints ?? []) {
    if (k.type === "payment.amount_range" && (c.payment_amount?.amount > k.max || c.payment_amount?.amount < (k.min ?? 0))) why.push("amount outside amount_range");
    if (k.type === "payment.allowed_payees" && !k.allowed.some(p => p.id === c.payee?.id)) why.push("payee not allowed");
    if (k.type === "payment.budget" && c.payment_amount?.amount > Math.round(k.max * 100)) why.push("over budget (this payment alone)");
  }
  return why.length ? `reject: ${why.join("; ")}` : "accept";
}

/** AMEP evidence from an analysed bundle, signed by the importer; verdict and per-invocation results, and each payment's
 *  amount basis. Options: { strictAmount } (packages/conformance/src/profiles/ap2.mjs, executedAmount). */
export function amepOf(an, opts = {}) {
  const oc = an.open.claims ?? {};
  // A budget whose unit nothing states (an asset budget, AP2 #340) is read both ways. Where the readings give the same
  // rows, that is the result, and the ambiguity is printed beside it; a payment they read differently is unresolved,
  // need budget_unit: one reading is never picked silently (VoiceScapee, AP2 #424).
  const bu = budgetUnitOf(an.constraints);
  if (bu && bu.kind === "asset" && !bu.stated && !opts.budgetReading) {
    const [lo, hi] = ["minor", "major"].map(budgetReading => amepOf(an, { ...opts, budgetReading }));
    const key = r => JSON.stringify([r.outcome, r.invariant, r.blame, r.gaps]);
    const agree = lo.results.length === hi.results.length && lo.results.every((r, i) => key(r) === key(hi.results[i]));
    const results = lo.results.map((r, i) => (key(r) === key(hi.results[i]) ? r : { id: r.id, outcome: "unresolved", invariant: "I7",
      reason: `the budget states no unit: read as hundredths it gives ${r.outcome} ${r.invariant}, read as whole units ${hi.results[i].outcome} ${hi.results[i].invariant}`,
      blame: null, gaps: [{ need: "budget_unit", ref: "m-1" }] }));
    const lim = x => (x.packets[0]?.mandates[0]?.claims.limits ?? []).find(l => l.per_period)?.per_period ?? null;
    return { ...lo, results, verdict: verdict(results), budget_unit: { unit: "unstated", readings: { minor: lim(lo), major: lim(hi) }, readings_agree: agree },
      readings: { minor: lo.results, major: hi.results } };
  }
  const { claims, problems } = claimsFromOpen(oc, an.constraints, { budgetReading: opts.budgetReading });
  const openOk = an.open.checks.every(c => c[1]);
  const objs = { mandates: [], interpretations: [H.sign({ id: "a-1", kind: "interpretation", source: "curated", adapter: "ap2-payment-mandate", version: "1" }, { v: 2 })],
    invocations: [], effects: [], call_statements: [] };
  if (openOk && !problems.length) objs.mandates.push(I.sign({ id: "m-1", kind: "mandate", principal: "ap2-user", claims }, { v: 2 }));
  for (const p of an.payments) {
    const c = p.closed.claims ?? {};
    const value = amountValue(c.payment_amount?.amount, c.payment_amount?.currency, c.payment_amount?.decimals) ?? { amount: null, unit: `iso4217:${c.payment_amount?.currency}` };
    // AP2 #424: the executed amount of each Success receipt, and what it rests on
    const success = p.receipts.filter(r => usable(r) && r.claims.status === "Success");
    const ex = new Map(success.map(r => [r, executedAmount(r, value, opts, c.payee?.id, scaleOf(c.payment_amount?.currency, c.payment_amount?.decimals) ?? undefined)]));
    // The closed mandate's amount is declared as the call's value (spec 5.8.5) when there is an executed figure other
    // than the importer's own copy of it to compare: a receipt that states an amount, or a settlement. A figure that
    // departs from it is then the executing side's, blamed on the server. Without one, leaving it out changes no
    // result and keeps the packets others have pinned byte-identical.
    const declareValue = success.some(r => r.amount.status !== "absent" || r.settlementRef);
    // The closed mandate authorizes one payment: this payee, this amount. As an AMEP intent (spec 5.6, "narrows a mandate
    // to what was asked in one request") its own amount becomes the per-call limit, so a second execution under the same
    // closed mandate (AP2 #346) exceeds it, even when the total stays inside the open mandate's limits.
    const signedOk = p.closed.checks.every(x => x[1]);
    let intentRef = {};
    if (signedOk && value.amount && claims.exp) {
      objs.intents ??= [];
      objs.intents.push(H.sign({ id: `n-${p.n + 1}`, kind: "intent", prompt_ref: `ap2-closed:${p.hash}`, claims: {
        actions: ["payments.send"], resources: [paymentResource(c.payee?.id, p)], ceiling: "financial", exp: claims.exp,
        limits: [{ unit: value.unit, per_call: value.amount }] } }, { v: 2 }));
      intentRef = { intent_ref: `n-${p.n + 1}` };
    }
    const inv = { id: `i-${p.n + 1}`, kind: "invocation", authority_ref: "m-1", interpretation_ref: "a-1", ...intentRef, actor: "ap2-agent", t: c.iat ?? T0,
      declared: { action: "payments.send", resource: paymentResource(c.payee?.id, p), effect: "financial", ...(declareValue && value.amount ? { value } : {}) },
      ...(value.amount ? { reserve: value } : {}), "x-ap2": { transaction_id: c.transaction_id, closed_hash: p.hash } };
    // the importer signs only what passed AP2's own checks; anything else stays unsigned, so AMEP can't rely on it
    const invObj = signedOk ? H.sign(inv, { v: 2 }) : inv;
    objs.invocations.push(invObj);
    for (const [k, r] of p.receipts.entries()) {
      if (!usable(r)) continue;
      if (r.claims.status === "Success" && value.amount) {
        const x = ex.get(r);
        objs.effects.push(O.sign({ id: `e-${p.n + 1}-${k + 1}`, kind: "effect", invocation: inv.id, observed_by: `ap2-processor:${r.claims.iss}`,
          assurance: "L2", invocation_digest: digest(invObj), executed: { action: "payments.send", resource: paymentResource(c.payee?.id, p),
            effect: "financial", released: [], t: r.claims.iat, ...(x.value ? { value: x.value } : {}) }, "x-ap2": { payment_id: r.claims.payment_id, reference: r.claims.reference } }, { v: 2 }));
        // the settlement as a party other than the processor read it, attributed per recipient at the payer's outflow:
        // one effect for what reached the payee and its declared fee recipients, and one for each undeclared edge
        // from the payer, which is a payment to another party (a resource the call didn't declare)
        if (x.settlement) {
          const st = x.settlement, by = `settlement-reader:${r.settlement.claims.iss}`, xs = { settlement: { network: st.network, tx_hash: st.tx_hash }, payment_id: r.claims.payment_id };
          objs.effects.push(S.sign({ id: `s-${p.n + 1}-${k + 1}`, kind: "effect", invocation: inv.id, observed_by: by,
            assurance: "L2", invocation_digest: digest(invObj), executed: { action: "payments.send", resource: paymentResource(c.payee?.id, p),
              effect: "financial", released: [], t: st.t, value: st.value }, "x-ap2": { ...xs, beneficiaries: st.beneficiaries } }, { v: 2 }));
          st.undeclared.forEach((u, j) => objs.effects.push(S.sign({ id: `s-${p.n + 1}-${k + 1}-u${j + 1}`, kind: "effect", invocation: inv.id, observed_by: by,
            assurance: "L2", invocation_digest: digest(invObj), executed: { action: "payments.send", resource: `payee:${u.to}`,
              effect: "financial", released: [], t: st.t, value: { amount: u.amount, unit: st.unit } }, "x-ap2": xs }, { v: 2 })));
        }
      }
      if (r.claims.status === "Error")
        objs.call_statements.push(O.sign({ id: `c-${p.n + 1}`, kind: "call_statement", invocation: inv.id, observed_by: `ap2-processor:${r.claims.iss}`,
          disposition: "not_executed", effect_count: 0, t: r.claims.iat, invocation_digest: digest(invObj) }, { v: 2 }));
    }
  }
  // A budget window needs a starting total. The importer asserts that the bundle holds every payment under this open
  // mandate, so the window starts at zero; without that assertion AMEP would answer unresolved (spec 7.6 rule 5).
  // An account statement can stand in place of that assertion (AP2 #424, Roberto Locatelli): readCompleteness says what
  // the starting total rests on. Where it isn't established, the window isn't seeded, so core answers unresolved (I7,
  // period_total) for every payment under the budget, and the result names what completeness is missing first.
  const budget = (claims.limits ?? []).find(l => l.per_period);
  const completeness = readCompleteness(an, budget ?? null, opts);
  const state = budget && completeness.established ? { period_totals: { [`m-1|${budget.unit}|${budget.period}|0`]: budget.unit.startsWith("caip19:") ? "0" : "0.00" } } : {};
  // Payments are evaluated as they settle: one packet per payment, in order, with verifier state carried between them
  // (spec 10.7), so an earlier payment's total, or its hold when its outcome is unknown, counts for the later ones.
  const packets = objs.invocations.map(inv => ({ amep_version: "0.3", delegations: [], mandates: objs.mandates,
    interpretations: objs.interpretations, intents: (objs.intents ?? []).filter(n => n.id === inv.intent_ref), invocations: [inv], effects: objs.effects.filter(e => e.invocation === inv.id),
    call_statements: objs.call_statements.filter(c => c.invocation === inv.id) }));
  const named = completeness.reasons.map(x => ({ need: x.need, ref: x.ref }));
  const results = packets.flatMap(pk => evaluate(pk, AMEP_KEYS, sigOk, [], state))
    .map(r => (named.length && r.outcome === "unresolved" && r.gaps.some(g => g.need === "period_total") ? { ...r, gaps: [...named, ...r.gaps] } : r));
  return { packets, problems, results, verdict: verdict(results), amounts: an.payments.map(p => amountOf(p, opts)), completeness,
    ...(bu ? { budget_unit: bu.kind === "currency" ? { unit: bu.unit, basis: bu.basis } : { unit: bu.unit } } : {}) };
}

/** One payment's amount basis (AP2 #424): what its executed amount rests on, over its Success receipts, weakest first:
 *  "none" (not established), "closed_mandate" (no receipt stated one), "receipt" (the processor's own figure),
 *  "settlement" (re-read by a party other than the processor). Null when nothing executed or no receipt verifies. */
const BASES = ["none", "closed_mandate", "receipt", "settlement"];
export function amountOf(p, opts = {}) {
  const c = p.closed.claims ?? {};
  const value = amountValue(c.payment_amount?.amount, c.payment_amount?.currency, c.payment_amount?.decimals);
  const xs = p.receipts.filter(r => usable(r) && r.claims.status === "Success").map(r => executedAmount(r, value, opts, c.payee?.id, scaleOf(c.payment_amount?.currency, c.payment_amount?.decimals) ?? undefined));
  // the grade carries its basis, its mode and the profile version, in the result itself (VoiceScapee, AP2 #424)
  const head = { mode: opts.strictAmount ? "strict" : "default", profile: SETTLEMENT_PROFILE };
  if (!xs.length || !value) return { amount_basis: null, ...head };
  // the weakest receipt decides: worst grade first, then weakest basis
  const G = ["violated", "not_established", "established"], rank = x => G.indexOf(x.grade) * 10 + BASES.indexOf(x.basis);
  const w = xs.reduce((a, b) => (rank(b) < rank(a) ? b : a));
  return { amount_basis: w.basis, ...head, amount_grade: w.grade, called_for: w.called, ...w.readings, ...(w.gap ? { amount_gap: w.gap } : {}),
    ...(w.source ? { amount_source: w.source } : {}), ...(w.split ? { split: w.split } : {}), ...(w.observation ? { observation: w.observation } : {}),
    ...(w.settlement_share ? { settlement_share: w.settlement_share } : {}), ...(w.observed ? { observed: w.observed } : {}),
    ...(w.why ? { why: w.why } : {}), ...(w.settlement_unreadable ? { settlement_unreadable: w.settlement_unreadable } : {}) };
}

export function compareAmount() {
  const fx = amountFixtures();
  return AMOUNT_SCENARIOS.map(([id, title]) => {
    const an = analyseBundle(fx.bundles[id], fx.trust);
    const failed = [an.open, ...an.payments.map(p => p.closed)].flatMap(x => x.checks.filter(c => !c[1]).map(c => c[0]));
    const pre = an.payments.map(p => p.closed.checks.every(c => c[1]) ? ap2PrePayment(an.open, p.closed.claims ?? {}) : "reject: the closed mandate fails AP2's artifact checks");
    return { id, title, ap2Checks: failed, pre, receipts: an.payments.map(p => p.receipts.map(r => r.claims.status).join("+") || "none"),
      amep: amepOf(an), strict: amepOf(an, { strictAmount: true }) };
  });
}

export function compare() {
  const fx = fixtures();
  return SCENARIOS.map(([id, title]) => {
    const an = analyseBundle(fx.bundles[id], fx.trust);
    const failed = [an.open, ...an.payments.map(p => p.closed)].flatMap(x => x.checks.filter(c => !c[1]).map(c => c[0]));
    const pre = an.payments.map(p => p.closed.checks.every(c => c[1]) ? ap2PrePayment(an.open, p.closed.claims ?? {}) : "reject: the closed mandate fails AP2's artifact checks");
    const amep = amepOf(an);
    return { id, title, ap2Checks: failed, pre, receipts: an.payments.map(p => p.receipts.map(r => r.claims.status).join("+") || "none"),
      orphans: an.orphanReceipts.length, gaps: an.gaps, amep };
  });
}

function render(rows, amountRows, completenessRows) {
  const fmt = r => `${r.outcome} ${r.invariant}${r.blame ? ` (blame ${r.blame})` : ""}${r.gaps?.length ? ` (${r.gaps.map(g => `${g.need} ${g.ref}${g.cause ? `, ${g.cause}` : ""}`).join("; ")})` : ""}`;
  const lines = [
    "# AMEP evaluates AP2 payments afterwards",
    "",
    "Generated by `node interop/ap2/compare.mjs`; do not edit by hand.",
    "",
    "AP2 (Agent Payments Protocol) checks each payment **before** it happens: the credential provider, network and processor evaluate the closed payment mandate against the user's open mandate. Its dispute procedure re-verifies the artifacts and their hash links, and says how they are used for dispute resolution is out of its scope. AMEP decides **afterwards**, from the same signed artifacts, whether what was processed stayed within the mandate, and says what is missing when it can't.",
    "",
    "Open mandate in every scenario: payee `merchant_1` only, `amount_range` max 200.00 USD, `budget` 300.00 USD, valid one hour.",
    "",
    "| Scenario | AP2 artifact checks | AP2 constraint check, this payment alone (before) | Receipts | AMEP afterwards (worst result) | Per payment, in order |",
    "|---|---|---|---|---|---|",
  ];
  for (const r of rows) {
    lines.push(`| \`${r.id}\`: ${r.title} | ${r.ap2Checks.length ? `fail: ${r.ap2Checks.join("; ")}` : "pass"} | ${r.pre.join("<br>")} | ${r.receipts.join("<br>")}${r.orphans ? ` (+${r.orphans} for another mandate)` : ""} | ${fmt(r.amep.verdict)} | ${r.amep.results.map(x => `${x.id}: ${fmt(x)}`).join("<br>")} |`);
  }
  lines.push("", "## What the profile can't evaluate", "", ...rows[0].gaps.map(g => `- ${g}`), "");
  if (amountRows) {
    const a = x => x.amount_basis ?? "-";
    lines.push("## The settled amount (AP2 #424)", "",
      "AP2's receipts carry no amount today. These bundles add the shape AP2 #424 converged on, as the receipt claims `settled_amount` and `settlement_ref`, and a settlement observation signed by a party that re-read the settlement (see README.md). `amount_basis` says what the executed amount rests on. The strict reading is the profile's `strictAmount` option: an amount only the closed mandate states is not established. Column: `verdicts-amount.json`.", "",
      "The Base rows wrap babyblueviper1's five cases (settlement-amount/vectors.json): the settlement is a real 1.00 USDC payment on Base; the mandate and receipt amounts are his test inputs, signed here with test keys. Their open mandate: payee `eip155:8453:0xD342…bb0A` only, `amount_range` max 10.00 USDC. The others use the open mandate above.", "",
      "| Scenario | AP2 constraint check (before) | Receipts | AMEP afterwards | amount_basis | Receipt vs mandate | Receipt vs settlement | Settlement vs mandate | Called for | amount_grade | Strict reading |",
      "|---|---|---|---|---|---|---|---|---|---|---|");
    for (const r of amountRows) {
      const m = r.amep.amounts[0] ?? {};
      const g = m.amount_grade ? `${m.amount_grade}${m.amount_gap ? ` (${m.amount_gap})` : ""}` : "-";
      lines.push(`| \`${r.id}\`: ${r.title} | ${r.pre.join("<br>")} | ${r.receipts.join("<br>")} | ${fmt(r.amep.verdict)} | ${a(m)} | ${m.receipt_vs_mandate ?? "-"} | ${m.receipt_vs_settlement ?? "-"} | ${m.settlement_vs_mandate ?? "-"} | ${m.called_for ? m.called_for.length : "-"} | ${g} | ${fmt(r.strict.verdict)}${r.strict.amounts[0]?.amount_gap ? `, ${r.strict.amounts[0].amount_gap}` : ""} |`);
    }
    lines.push("");
  }
  if (completenessRows) {
    lines.push("## Completeness of the payments shown (AP2 #424)", "",
      "Whether the payments a bundle shows are every payment under its open mandate, from account statements: signed lists of every outgoing movement of the one account the mandate may be paid from, by observers that are neither the processor nor the agent (Roberto Locatelli's row; VoiceScapee's pins). SYNTHETIC: three payments of a test token on Base Sepolia, 0.09 + 0.08 + 0.03, under one open mandate with budget max 20 and no unit stated. `completeness_basis` says what the budget's starting total rests on; the strict reading is the profile's `strictCompleteness` option. Column: `verdicts-completeness.json`.", "",
      "| Scenario | Payments shown | AMEP afterwards, per payment | completeness_basis | Independent sources | Named | Budget unit | Strict reading |",
      "|---|---|---|---|---|---|---|---|");
    for (const r of completenessRows) {
      const c = r.amep.completeness, u = r.amep.budget_unit;
      const named = [...new Set(c.reasons.map(x => x.need))].join(", ") || "-";
      lines.push(`| \`${r.id}\`: ${r.title} | ${r.amep.results.length} | ${r.amep.results.map(x => `${x.id}: ${fmt(x)}`).join("<br>")} | ${c.completeness_basis} | ${c.independent_sources ?? "-"} | ${named} | ${u ? `${u.unit}${u.readings_agree !== undefined ? `, readings_agree: ${u.readings_agree}` : ""}` : "-"} | ${fmt(r.strict.verdict)} |`);
    }
    lines.push("", "Documented differences from agent-payment-chain 0.27.0, as Roberto Locatelli read #297 at b124f550 (without running it; AMEP didn't run his tool either). Nothing to change in either:",
      "- Where the budget's unit decides, AMEP leaves an asset budget unresolved (`budget_unit`) and reads a currency's budget in major units. agent-payment-chain reads only ISO 4217 budgets, and stops at `budget_unit_ambiguous`.",
      "- agent-payment-chain accepts two nodes asked by one reader. Where that reader signed both lists, AMEP counts one operator: basis `statement` (`sa-one-reader-two-nodes`, `cs-one-signer-two-nodes`).",
      "- A list that ends before the mandate does is `statement_window` in AMEP. agent-payment-chain can answer `mandate_respected` with `final: false`.",
      "", "Same in both: a payment left out reads `payments_not_shown`, naming the transaction; and a source asked that gives no statement is never a respected mandate (`silent_source` here, `a_node_asked_gives_no_statement` there).", "");
  }
  return lines.join("\n");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const text = render(compare(), compareAmount(), compareCompleteness());
  if (process.argv.includes("--check")) {
    const cur = existsSync(OUT) ? readFileSync(OUT, "utf8") : "";
    if (cur !== text) { console.error("interop/ap2/COMPARISON.md is out of date: run node interop/ap2/compare.mjs"); process.exit(1); }
    console.log("interop/ap2/COMPARISON.md is up to date");
  } else { writeFileSync(OUT, text); console.log(text); }
}
