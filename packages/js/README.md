# @stafordtituss/amep (JavaScript)

Verify and produce **AMEP™** (Agentic Mandate Evidence Protocol) evidence: signed records proving that what an AI agent actually did stayed within the authority a person delegated.

Specification and conformance suite: https://github.com/stafordtituss/amep

```
npm install @stafordtituss/amep
```

Node.js 20 or later. No dependencies.

## Verify a packet

```
npx -p @stafordtituss/amep amep-protocol verify packet.json --keys keys.json
```

The exit code is 0 for `preserved`, 1 for `violated` and 2 for `unresolved`. `--json` prints machine-readable results; `--state` and `--state-out` carry approval use and risk budgets across a stream of packets.

```js
import { verifyPacket } from "@stafordtituss/amep";

const { verdict, results } = verifyPacket(packet, keys);
console.log(verdict.outcome, verdict.invariant);
```

## Judge a call before it runs

A gateway that decides before a call runs (the AuthZEN binding, `spec/bindings/authzen.md` section 1.1) has the effect body it expects, and no receipt for it. Evaluate the call against that predicted effect instead of signing a stand-in receipt:

```js
import { predictPacket, sdk } from "@stafordtituss/amep";

// packet: the call's evidence (grant, interpretation, invocation, statuses), with no receipt for the call
const predicted = sdk.effectBody("pay.transfer", "acct:vendor-9", "financial", "2027-01-04T10:02:00Z");
const r = predictPacket(packet, "i-pay", predicted, keys, { decider: "gw" });   // decider: optional, the invocation's key by default
// r.predicted === true, r.phase === "predicted", r.skipped lists what was skipped; r.outcome, r.invariant, r.gaps as usual
```

`evaluatePredicted(packet, invocationId, predicted, keys, sigOk, { decider, extraProtected, state })` in `@stafordtituss/amep/core` is the same without `node:crypto`. From the command line: `amep-protocol predict packet.json --invocation i-pay --effect body.json --keys keys.json [--decider KID] [--json]`, with the exit codes of `verify`.

- **What it skips.** Steps 10 to 12 of spec 10.2 (a receipt is present, signed, and from an observer independent of the actor), a required effect closure (step 14b), and the status freshness rule at the effect's own time (spec 5.12 rule 3, which still applies at the invocation's time). `skipped` names them: `receipt_present`, `receipt_signature`, `observer_independence`, `effect_closure`, `status_after_effect`. Everything else applies to the predicted body as to a receipt.
- **One clock.** The predicted body's `t` is the decision's time on the decider's clock. A status or revocation signed by a key of the decider's operator is compared with it at a bound of 0. One from another operator is compared at the declared skews (or the 5-second default, spec 5.12.2), and a call that close to it is `unresolved` (I6 `ordering`, or I7 `revocation_status` with the ordering members): fetch a fresher status, or have both operators declare `clock_skew`.
- **Never evidence.** The result is a statement about a call that has not run. `verifyPacket` and `evaluate` refuse a packet carrying `predicted_effect` or a receipt marked `predicted` (`unresolved`, I7, need `well_formed_packet`), and `predictPacket` refuses a call that already has a receipt, a call statement or a closure. It reads `state` and never writes it.

## Produce evidence

```js
import { Key, keyset, sdk } from "@stafordtituss/amep";

const issuer = Key.generate("issuer-1", ["issuer", "approver"]);
const host = Key.generate("host-1", ["host"]);
const observer = Key.generate("observer-1", ["observer"]);

const m = issuer.sign(sdk.mandate("m-1", "user:alice",
  sdk.claims(["fs.*"], ["repo:app/*"], "write_local", 1767229200, { denyResources: ["repo:app/secrets/*"] })));
const a = host.sign(sdk.interpretation("a-1", "host_shell", "r9"));
const i = host.sign(sdk.invocation("i-1", "m-1", "a-1", 1767225610, "fs.write", "repo:app/src/auth.ts", "write_local"));
const e = observer.sign(sdk.effect("e-1", "i-1", "hook:host", "L1",
  sdk.effectBody("fs.write", "repo:app/src/auth.ts", "write_local", 1767225611)));

const packet = sdk.packet([m, a, i, e]);
const keys = keyset(issuer, host, observer);
```

A key refuses to sign object kinds its roles don't allow.

## In the browser

`import { evaluate, verdict } from "@stafordtituss/amep/core"` has no Node.js imports. Pass your own signature check (for example WebCrypto Ed25519, verified ahead of time) as the third argument to `evaluate`.

License: Apache 2.0. "AMEP" is a trademark of Staford Titus Selvaraj.
