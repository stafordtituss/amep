# amep-mcp-evidence: signed call statements for MCP tool calls

The MCP extension `io.modelcontextprotocol/call-statements`, **revision 0.5**, on the MCP TypeScript SDK's extension API: `{ id, setup(ctx) }`, from typescript-sdk#2820. It's proposed in modelcontextprotocol/agents-ig#31 (`proposals/0000-amep-evidence-extension.md`).

**What it does:** for each tool call a client opts in for, a server that installs the extension signs one **call statement**. The statement says:
- whether the call ran: `completed`, `not_executed` or `failed_after_effects`;
- how many effects it had;
- the SHA-256 digest of the arguments exactly as the server received them.

The server stores the statement before it returns the result, so a client whose response was lost can fetch it. Anyone holding the statement can check it offline with the server's published key.

**Status: experimental.** The extension API ships in `@modelcontextprotocol/server` and `client` **2.5.0**, and the API itself is marked experimental. This package is tested against 2.5.0.

## Plan: the extension moves to the agents-ig package

The extension's reference implementation is moving to the MCP Agents Interest Group, as `packages/call-statements-typescript` in modelcontextprotocol/agents-ig (agreed with the proposal's sponsor on 18 Dec 2026). That package is standalone: it inlines JCS, the arguments digest and the Ed25519 signature, and doesn't depend on AMEP. Its statements are byte-identical to this package's for the same key and inputs, which its tests check against vectors generated here.

Once that package is published, this one reverses the dependency:
- the extension itself (`amepEvidence`, `amepEvidenceClient`, `recordEffect`, `NotExecuted`, the statement store, the key set in `keys.mjs`, and the conformance fixture) comes from the agents-ig package, re-exported under the current names so existing imports keep working;
- what stays here is the AMEP side: the `Gateway`, which signs an AMEP invocation for each call and evaluates the collected statements as an AMEP 0.3 packet with AMEP's verifier.

Until then the code here is unchanged.

## Names and negotiation

| | |
|---|---|
| Extension | `io.modelcontextprotocol/call-statements` |
| Request `_meta` | `io.modelcontextprotocol/invocation-id` |
| Result `_meta` | `io.modelcontextprotocol/call-statement` |
| Server settings | `{ "revision": "0.5", "receiptRecovery": "amep-receipt://{invocation}", "keys": "https://…" }`. `receiptRecovery` is optional; there is no `callStatements` member. |
| Client settings | `{ "revision": "0.5", "wantsReceipts": true }` |

**Protocol eras:**
- **Protocol `2026-07-28` and later:** the server advertises its settings in `server/discover`. The client sends its settings on each request, in `_meta["io.modelcontextprotocol/clientCapabilities"]`, and those are authoritative for that request.
- **Protocol `2025-11-25` and earlier:** both sides use `capabilities.extensions` in `initialize`.

**Revisions:** a peer that advertises another revision is treated as not supporting the extension.

**Revision 0.3 names are not accepted.** That means the extension `io.github.stafordtituss/amep-evidence` and its `io.github.stafordtituss/amep-*` keys. Peers that use them don't see this extension and get core MCP behaviour. Whether to accept them during a transition is Open Question 4 of the proposal, and this package has no option for it.

## Server

```js
import { McpServer } from "@modelcontextprotocol/server";
import { amepEvidence, recordEffect, NotExecuted } from "@stafordtituss/amep-mcp-evidence";
import { jwkSet, toJwk } from "@stafordtituss/amep-mcp-evidence/keys";

const evidence = amepEvidence({ observerKey, observedBy: "server:tickets.example",
  keysUrl: "https://tickets.example/.well-known/call-statement-keys.json" });
const mcp = new McpServer({ name: "tickets", version: "1.0.0" }, { extensions: [evidence] });

// Publish at keysUrl: a JWK Set (RFC 7517) with roles, nbf/exp and revoked.
const published = jwkSet(toJwk(observerKey, { nbf: 1767225600, exp: 1798761600, revoked: false }));

mcp.registerTool("update_ticket", { inputSchema }, async ({ ticket_id, status }) => {
  if (locked(ticket_id)) throw new NotExecuted("ticket is locked");    // refused before acting: signed not_executed
  await tickets.update(ticket_id, status);
  recordEffect("saas.update", `tickets:issue/${ticket_id}`, "write_shared", { reversible: true });   // counted
  return { content: [{ type: "text", text: "updated" }] };
});
```

Tools are ordinary `registerTool` tools. The extension wraps `tools/call` with `ctx.use(...)`, and it only adds the statement to the result's `_meta`.

**Options:**
- `receiptRecovery: false` serves no statements through `resources/read` and leaves `receiptRecovery` out of the settings.
- `store` replaces the in-memory statement store (`MemoryStatementStore`) with a durable one. A production server documents how long it keeps statements.

## Key set

The `keys` URL serves a JWK Set (RFC 7517, section 5). Ed25519 keys are OKP keys on the Ed25519 curve (RFC 8037), with `x` in base64url. Each key carries:
- `kid` and `alg`;
- the members the extension adds: `roles` (a key signs statements only with `observer`), `nbf` (inclusive) and `exp` (exclusive), and `revoked` (a key is revoked when `revoked` is present and not `false`).

`toJwk` and `jwkSet` publish AMEP keys this way. `keySetFromJwks` reads a JWK Set back into AMEP's key-set form, with `x` in hex.

## Signatures: Ed25519 only

`proof.alg` must equal the `alg` of the signing key in the key set, and both must be `Ed25519`. The signature covers `"AMEP-v0.3" 0x00 "call_statement" 0x00` followed by the JCS form of the statement without `proof` (`proof.v` is `2`). Acceptance follows AMEP's strict rule: canonical `R` and `S`, and no small-order keys.

**This package does not implement ML-DSA-65.** The proposal makes ML-DSA-65 optional for servers and checkers, and this package neither signs nor checks with it:
- a JWK of another algorithm is kept only to name it;
- a statement with any algorithm other than Ed25519 is not evidence, and the check records `unsupported algorithm: <alg>`;
- the call's outcome is then not established, exactly as if no statement had arrived.

## Client and gateway

```js
import { Client } from "@modelcontextprotocol/client";
import { amepEvidenceClient, supportsStatements } from "@stafordtituss/amep-mcp-evidence";
import { Gateway, checkStatement } from "@stafordtituss/amep-mcp-evidence/gateway";

const client = new Client(info, { extensions: [amepEvidenceClient()] });
// after connecting:
if (supportsStatements(client)) {
  const gw = new Gateway(client, await Gateway.discoverKeys(client));
  await gw.call("update_ticket", { ticket_id: "4821", status: "closed" },
    { action: "saas.update", resource: "tickets:issue/4821", effect: "write_shared" });
  gw.outcome(gw.lastInvocationId);   // { established: true, disposition: "completed", effectCount: 1 }
}
```

**Invocation ids.** Each call gets a fresh id from `newInvocationId()`: `i-` followed by 128 bits from the CSPRNG in base64url, for example `i-RjQ2kcUM5rdq4lgZo4xZKw`. It is a nonce. Nobody recomputes it; the value checkers recompute is `args_digest`.

**Checking a statement.** `checkStatement` follows the proposal's four steps:
1. `invocation` equals the id sent;
2. `args_digest` equals the SHA-256 of the JCS form of the arguments sent;
3. the key is in the set, declares the same `alg`, has `observer`, is not revoked, is inside its `nbf`–`exp` window at the statement's `t`, and the signature verifies;
4. the disposition and count are well formed.

A statement that fails any step is not evidence, and the gateway records why in `gw.rejected` and `gw.outcome(id)`.

**AMEP evaluation.** The reference `Gateway` also signs an AMEP invocation for each call and keeps the accepted statements as an AMEP 0.3 packet, so `gw.evaluate()` returns AMEP's verdict.
- A statement whose arguments differ from those sent is not evidence of the outcome. It does go into the packet, because AMEP reads it as `violated` (I2): the call was changed in transit (vector `arguments-rewritten-in-transit`).
- Revision 0.5 carries no per-effect receipts, so a `completed` call is `unresolved` (I7) in AMEP. The statement shows the call ran, not what it did.
- A verified `not_executed` statement is `preserved`.

**Recovery.** After a lost response, the gateway reads the statement with `resources/read` at the server's `receiptRecovery` URI, with `{invocation}` replaced by the URL-encoded id. The resource body is `{"call_statement": {...}}`. The outcome is **not established** when the statement can't be recovered:
- the server doesn't advertise `receiptRecovery` (no read is attempted);
- the read fails;
- the resource is not found.

Not established is never evidence that the call did not run, nor that it did.

## When "nothing was executed" is signed

The SDK turns a thrown tool error into an error result before middleware sees it. So the extension signs `not_executed` only when that's known:
- **A normal result with no effect recorded:** signed `not_executed`.
- **The tool threw `NotExecuted` before acting:** signed `not_executed`.
- **An error result with nothing recorded:** the tool may have acted without recording it. The outcome is unknown, so **no statement is signed or stored**, and the client finds the outcome not established.
- **Effects recorded, then an error:** `failed_after_effects`, with the count.

## Changes from revision 0.3 (package 0.1.0-alpha.1)

- **Names:**
  - the extension is now `io.modelcontextprotocol/call-statements`, with `_meta` keys `io.modelcontextprotocol/invocation-id` and `io.modelcontextprotocol/call-statement`;
  - the 0.3 names are not accepted;
  - `receiptSettings` and `supportsReceipts` are now `statementSettings` and `supportsStatements`, and `MemoryReceiptStore` is now `MemoryStatementStore`.
- **Settings:** `revision` is `"0.5"`. `effectReceipts` and `callStatements` are gone, and `receiptRecovery` is optional.
- **Scope:** per-effect receipts, the invocation digest and the mandate reference are no longer sent. In the proposal they are later pieces. `recordEffect` now only counts effects, and the `assurance` option is gone.
- **Invocation ids:** 128 CSPRNG bits in base64url, with an `i-` prefix. The old ids were UUIDv4, 122 random bits.
- **Key set:** a JWK Set in place of AMEP's own key-set format. Key validity is checked at the statement's `t`, and `revoked` counts when it is present and not `false`.
- **Unsupported algorithms:** recorded as such. The outcome is then not established.

## The SDK 2.4.0 prototype

The prototype (`prototypes/mcp-amep-evidence-ts`) wrapped each tool handler, so its argument digest covered the arguments *after* schema validation. The middleware sees the raw request, so `args_digest` covers the arguments exactly as the client sent them, even when the schema fills in defaults (`test/raw-arguments.test.mjs`).

## Conformance fixture

`src/conformance-fixture.mjs` is a server for the MCP conformance suite's call statements scenario (`sep-9997-call-statements` in modelcontextprotocol/conformance; 9997 is a placeholder until the proposal has a SEP number). It installs the extension and one diagnostic tool, `call_statements_conformance_fixture`, which takes `{ outcome, effects }` and does what it is told: `completed`, `not_executed`, `failed_after_effects`, or `unknown` (a tool error with nothing recorded, so no statement is signed). It serves the 2026-07-28 era per request and the 2025 era over a sessionful HTTP transport, plus the JWK Set.

```bash
PORT=3410 node src/conformance-fixture.mjs
# in a conformance checkout:
node dist/index.js server --url http://localhost:3410/mcp --scenario sep-9997-call-statements
```

**The key set URL on localhost.** The proposal types `keys` as an HTTPS URL. A server's operator may configure plain HTTP to a loopback host (`localhost`, `127.0.0.1`, `[::1]`) so the server can run and be tested locally, as OAuth allows for loopback redirect URIs (RFC 8252, section 7.3). Only the server side accepts it: `supportsStatements` and the gateway still require HTTPS, so a remote server can't point a client at the client's own machine.

## Tests

```bash
npm test
```

There are 64 tests. They run real MCP sessions on both protocol eras (`initialize`, and `2026-07-28` with `server/discover`), over in-memory, HTTP and stdio transports. They cover:
- the key set and each step of checking a statement, including an ML-DSA-65 statement, which is not evidence;
- recovery and the cases where it fails;
- a cross-check of the verdicts against AMEP's Python verifier.
- the conformance fixture and the key set URL rule below.

Install `@modelcontextprotocol/server` and `@modelcontextprotocol/client` 2.5.0 or later first (peer dependencies).
