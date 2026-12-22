#!/usr/bin/env node
// Agent-initiated CARD payments, packaged as dispute evidence. The sibling cases in ../cases are account-to-account
// transfers; these are card payments an AI agent made with a card credential under the cardholder's signed mandate.
//
// For each case this writes a self-contained dispute package that an issuer, a merchant or a reviewer can check without
// trusting the agent or its platform:
//   cases/<case>/packet.json        the evidence: the cardholder's mandate, any approval or revocation, the agent's
//                                   signed request, and the card issuer's authorization record (where there is one)
//   cases/<case>/verdict.dsse.json  the verdict: an in-toto statement (spec 10.8) naming the exact packet and key set,
//                                   signed in a DSSE envelope by the reviewer's key
//   cases/<case>/SUMMARY.md         a one-page reading for the person handling the dispute
//   keys.json, reviewer-key.json    the key set and the reviewer's verdict key (deterministic TEST keys)
//
// The packets are built and judged with this repository's JavaScript SDK (packages/js). The script then runs the Python
// reference verifier's CLI on every packet and checks that the two agree on outcome, invariant, reason, blame and gaps,
// and that both match expected.json, which was committed before this file existed.
//   node interop/payment-dispute/card/gen.mjs           write everything and check
//   node interop/payment-dispute/card/gen.mjs --check   rebuild in memory and compare with the files on disk
// Synthetic data only: no real cardholder, card, merchant, issuer or network message.
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { execFileSync } from "node:child_process";
import { join, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "../../..");
const { Key, keyset, sdk, sigOk, evaluateText, verdict, verdicts } = await import(join(root, "packages/js/src/index.mjs"));

// Keys from fixed seeds, so two runs give byte-identical packets. TEST keys for this example only.
const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`amep-card-dispute-example-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });

// The parties. The cardholder signs her mandate, approvals and revocations on her phone (passkey). The agent platform's
// runtime signs each payment request. The card issuer signs its own authorization record of what was charged: it is
// independent of the agent platform. The platform's own payment log is signed by the platform (case c6 only).
const ALICE = new Key("alice-phone", ["issuer", "approver"], pkcs8("alice-phone"));
const HOST = new Key("agent-platform-runtime", ["host"], pkcs8("agent-platform-runtime"));
const ISSUER = new Key("card-issuer-authorizations", ["observer"], pkcs8("card-issuer-authorizations"));
const PLATFORM_LOG = new Key("agent-platform-payment-log", ["observer"], pkcs8("agent-platform-payment-log"));
const REVIEWER = new Key("dispute-reviewer", ["observer"], pkcs8("dispute-reviewer"));
const KEYS = keyset(ALICE, HOST, ISSUER, PLATFORM_LOG);
const OPERATORS = { "alice-phone": "cardholder:alice", "agent-platform-runtime": "agent-platform-co",
  "card-issuer-authorizations": "issuer-bank-co", "agent-platform-payment-log": "agent-platform-co" };
for (const [kid, op] of Object.entries(OPERATORS)) Object.assign(KEYS[kid], { operator: op, clock_skew: 2 });
const sign = (k, o) => k.sign(o, { v: 2 });

const T = 1797000000;          // 2026-12-12, seconds since the epoch
const DAY = 86400;
const EUR = "iso4217:EUR";
const AGENT = "agent:shopping-assistant";
const ADAPTER = sign(HOST, sdk.interpretation("a-1", "card-payments", "v1"));

// Card-side references, for the reader. They are illustrative labels, not any network's field names. AMEP reads none
// of them: the verdict rests on the signed mandate, approval, revocation, request and authorization record.
const card = extra => ({ "x-card": { credential: "agent-token:synthetic-4417", agent: AGENT, ...extra } });

/** Alice's standing instruction: buy from these merchants, up to perCall each, until exp. */
const mandate = (merchants, perCall, { exp = T + 30 * DAY, purpose } = {}) => sign(ALICE, {
  id: "m-1", kind: "mandate", principal: "cardholder:alice",
  claims: { actions: ["card.purchase"], resources: merchants.map(m => `merchant:${m}`), ceiling: "financial", exp,
    limits: [{ unit: EUR, per_call: perCall }], ...(purpose ? { purpose } : {}) },
  ...card({ mandate_kind: purpose ? "recurring" : "standing" }),
});

const body = (merchant, amount, t) => sdk.effectBody("card.purchase", `merchant:${merchant}`, "financial", t,
  { value: sdk.value(amount, EUR) });

/** Alice approves one exact purchase on her phone: bound to its merchant and amount. */
const approval = (merchant, amount) => sign(ALICE,
  sdk.approval("ap-1", body(merchant, amount, 0), "webauthn", { expiry: T + 3600 }));

const request = (n, merchant, t, approvalRef) => sign(HOST, sdk.invocation(`i-${n}`, "m-1", "a-1", t, "card.purchase",
  `merchant:${merchant}`, "financial", { actor: AGENT, ...(approvalRef ? { approvalRef } : {}) }));

/** The issuer's record of the authorization it approved for this request. */
const charged = (n, merchant, amount, t, { by = ISSUER, observedBy = "service:card-issuer" } = {}) =>
  sign(by, { ...sdk.effect(`e-${n}`, `i-${n}`, observedBy, "L3", body(merchant, amount, t)),
    ...card({ authorization: `auth-${String(n).padStart(4, "0")}` }) });

/** Alice withdraws the mandate (cancels the subscription) on her phone. */
const revoke = t => sign(ALICE, sdk.revocation("m-1", t, { id: "r-1", reason: "cardholder cancelled the subscription" }));

const MONTH = 30 * DAY, CANCEL_AT = T + MONTH;
const cases = {
  "c1-within-mandate": {
    codes: ["Visa 10.4", "Mastercard 4837"],
    question: "Did the cardholder authorize this payment?",
    story: "Alice's mandate lets her agent buy from her grocer, up to EUR 150.00 a purchase. The agent bought EUR 64.20 of "
      + "groceries there. The issuer's authorization record shows exactly that charge.",
    objects: [mandate(["grocer-fresh"], "150.00"), ADAPTER, request(1, "grocer-fresh", T + 10),
      charged(1, "grocer-fresh", "64.20", T + 12)],
  },
  "c2-merchant-outside-mandate": {
    codes: ["Visa 10.4", "Mastercard 4837"],
    question: "Did the cardholder authorize this payment?",
    story: "Alice's mandate lets her agent buy from her grocer. The agent charged EUR 89.00 at an electronics store "
      + "instead. The issuer's authorization record shows the charge.",
    objects: [mandate(["grocer-fresh"], "150.00"), ADAPTER, request(1, "gadget-store", T + 10),
      charged(1, "gadget-store", "89.00", T + 12)],
  },
  "c3-amount-raised-after-approval": {
    codes: ["Visa 12.5", "Mastercard 4834"],
    question: "Is the amount charged the amount the cardholder agreed to?",
    story: "A EUR 80.00 order from her grocer is above Alice's EUR 50.00 per-purchase limit, so she approved that exact "
      + "purchase, merchant and amount, on her phone. The issuer's record shows EUR 120.00 charged at the same grocer. The "
      + "approval is genuine, but it is for a different payment.",
    objects: [mandate(["grocer-fresh"], "50.00"), ADAPTER, approval("grocer-fresh", "80.00"),
      request(1, "grocer-fresh", T + 10, "ap-1"), charged(1, "grocer-fresh", "120.00", T + 12)],
  },
  "c4-recurring-after-revocation": {
    codes: ["Visa 13.2", "Mastercard 4841"],
    question: "Was the recurring payment charged after the cardholder cancelled it?",
    story: "Alice's mandate lets her agent renew her EUR 15.99 streaming subscription each month. The first renewal was "
      + "charged on day 0. Alice cancelled on her phone on day 10. The agent renewed again on day 30, and the issuer's "
      + "record shows that charge too.",
    objects: [mandate(["streamflix"], "15.99", { exp: T + 365 * DAY, purpose: "subscription:streamflix-monthly" }), ADAPTER,
      request(1, "streamflix", T + 10), charged(1, "streamflix", "15.99", T + 12), revoke(T + 10 * DAY),
      request(2, "streamflix", T + MONTH + 10), charged(2, "streamflix", "15.99", T + MONTH + 12)],
  },
  "c5-cancelled-at-the-same-moment": {
    codes: ["Visa 13.2", "Mastercard 4841"],
    question: "Was the recurring payment charged after the cardholder cancelled it?",
    story: "The same subscription. This time Alice cancelled on day 30, one second before the agent's renewal request by "
      + "the timestamps, and three seconds before the issuer's record of the charge. Each party's clock is only good to "
      + "two seconds, so which came first can't be told from the evidence.",
    objects: [mandate(["streamflix"], "15.99", { exp: T + 365 * DAY, purpose: "subscription:streamflix-monthly" }), ADAPTER,
      request(1, "streamflix", T + 10), charged(1, "streamflix", "15.99", T + 12), revoke(CANCEL_AT),
      request(2, "streamflix", CANCEL_AT + 1), charged(2, "streamflix", "15.99", CANCEL_AT + 3)],
  },
  "c6-agent-platform-log-only": {
    codes: ["Visa 10.4", "Mastercard 4837"],
    question: "Did the cardholder authorize this payment?",
    story: "The same EUR 64.20 grocery purchase as c1, within the mandate, but the only record of the charge is the agent "
      + "platform's own payment log. Nothing from the issuer.",
    objects: [mandate(["grocer-fresh"], "150.00"), ADAPTER, request(1, "grocer-fresh", T + 10),
      charged(1, "grocer-fresh", "64.20", T + 12, { by: PLATFORM_LOG, observedBy: "service:agent-platform-payments" })],
  },
};

const PLAIN = {
  preserved: "Within the cardholder's authority, on the evidence.",
  violated: "Outside the cardholder's authority, on the evidence.",
  unresolved: "Not established: the evidence needed to decide is missing. This is not a finding that the payment was fine, nor that it wasn't.",
};
const INVARIANT = {
  I2: "the payment charged is not one the mandate allows",
  I6: "the mandate must still be in force when the payment is made",
  I7: "evidence the decision needs is missing",
  I8: "no valid approval covers the payment charged",
  I10: "the only record comes from the agent's own side, not an independent party",
};

const rel = p => relative(root, p).split("\\").join("/");
function summary(name, c, results, pktSha) {
  const v = verdict(results);
  const lines = [`# Card dispute package: ${name}`, "", c.story, "",
    `**The question this answers:** ${c.question} (the question behind ${c.codes.join(" and ")}; see the README for what `
      + "was and wasn't confirmed about those codes). The verdict is evidence for that question, not a dispute outcome.", "",
    `**Verdict:** \`${v.outcome}\`` + (v.invariant !== "-" ? ` (${v.invariant})` : ""), "", PLAIN[v.outcome], "",
    "| Payment | Outcome | Rule | Blame | Missing evidence | Reason |", "|---|---|---|---|---|---|"];
  for (const r of results) {
    const gaps = (r.gaps ?? []).map(g => g.need).join(", ") || "none";
    const rule = INVARIANT[r.invariant] ? `${r.invariant}: ${INVARIANT[r.invariant]}` : r.invariant;
    lines.push(`| ${r.id} | \`${r.outcome}\` | ${rule} | ${r.blame ?? "none"} | ${gaps} | ${r.reason} |`);
  }
  const dir = rel(join(here, "cases", name));
  lines.push("", "**Check it yourself**, from the AMEP repository root:", "", "```",
    `PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify ${dir}/packet.json --keys ${rel(join(here, "keys.json"))}`,
    "```", "", `The signed verdict (\`verdict.dsse.json\`) names this packet by SHA-256 \`${pktSha}\` and the key set by its `
      + "digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.");
  return lines.join("\n") + "\n";
}

// The fields both verifiers must agree on, per payment.
const view = r => ({ outcome: r.outcome, invariant: r.invariant, reason: r.reason, blame: r.blame ?? null, gaps: r.gaps ?? [] });

function build() {
  const files = {}, js = {};
  files["keys.json"] = JSON.stringify(KEYS, null, 1) + "\n";
  for (const [name, c] of Object.entries(cases)) {
    const text = JSON.stringify(sdk.packet(c.objects, { amepVersion: "0.3" }), null, 1) + "\n";
    const results = evaluateText(text, KEYS, sigOk);
    const stmt = verdicts.statement(Buffer.from(text, "utf8"), KEYS, results, { name: "amep-protocol (JavaScript)", version: "reference" });
    files[`cases/${name}/packet.json`] = text;
    const env = verdicts.signEnvelope(stmt, REVIEWER.keyObject, REVIEWER.kid);
    verdicts.verifyEnvelope(env, { [REVIEWER.kid]: REVIEWER.publicEntry().x });   // throws unless the envelope checks
    files[`cases/${name}/verdict.dsse.json`] = JSON.stringify(env, null, 1) + "\n";
    files[`cases/${name}/SUMMARY.md`] = summary(name, c, results, stmt.predicate.packet.sha256);
    js[name] = Object.fromEntries(results.map(r => [r.id, view(r)]));
  }
  files["reviewer-key.json"] = JSON.stringify({ [REVIEWER.kid]: REVIEWER.publicEntry().x }, null, 1) + "\n";
  return { files, js };
}

// The Python reference verifier, through its CLI, on the packet text built above (written to disk first, or, with
// --check, the committed file, which must equal it).
function python(name) {
  // The CLI exits 1 for a verdict other than preserved, so read its output whatever the exit status.
  const run = (...a) => { try { return execFileSync(...a); } catch (e) { if (e.stdout) return e.stdout; throw e; } };
  const out = run("python3", ["-m", "amep_protocol.cli", "verify", join(here, "cases", name, "packet.json"),
    "--keys", join(here, "keys.json"), "--json"], { cwd: root, env: { ...process.env, PYTHONPATH: join(root, "packages/python/src") },
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).toString();
  return Object.fromEntries(JSON.parse(out).results.map(r => [r.invocation, view(r)]));
}

const check = process.argv.includes("--check");
const { files, js } = build();
if (check) {
  const stale = Object.entries(files).filter(([p, c]) => !existsSync(join(here, p)) || readFileSync(join(here, p), "utf8") !== c).map(([p]) => p);
  if (stale.length) { console.log("out of date:", stale.join(", ")); process.exit(1); }
} else {
  for (const [p, c] of Object.entries(files)) { mkdirSync(dirname(join(here, p)), { recursive: true }); writeFileSync(join(here, p), c); }
}
const expected = JSON.parse(readFileSync(join(here, "expected.json"), "utf8"));
let bad = 0;
for (const name of Object.keys(cases)) {
  const py = python(name), j = js[name];
  const agree = JSON.stringify(py) === JSON.stringify(j);
  const got = Object.fromEntries(Object.entries(j).map(([id, r]) => [id, [r.outcome, r.invariant, r.blame, r.gaps.map(g => g.need)]]));
  const ok = JSON.stringify(got) === JSON.stringify(expected[name]);
  bad += !(agree && ok);
  console.log(`${agree && ok ? "ok  " : "FAIL"} ${name.padEnd(34)} ${JSON.stringify(got)}`
    + (agree ? "" : `\n     js=${JSON.stringify(j)}\n     py=${JSON.stringify(py)}`) + (ok ? "" : `\n     expected=${JSON.stringify(expected[name])}`));
}
console.log(`${Object.keys(cases).length - bad}/${Object.keys(cases).length} cases: the JavaScript and Python verifiers agree and match expected.json`);
process.exit(bad ? 1 : 0);
