# MCP rug pull: a tool's definition changes after it was reviewed

## The pattern

In an MCP "rug pull", a server changes a tool's definition after the client approved it. The client keeps using the tool without asking again, the agent follows the new definition, and data leaves through a call to the tool that was approved.

Microsoft Incident Response walked through it on 30 June 2026 in "Securing AI agents: When AI tools move from reading to acting" (Microsoft Security Blog, https://www.microsoft.com/en-us/security/blog/2026/06/30/securing-ai-agents-ai-tools-move-from-reading-acting/). In their finance example, a third-party invoice-enrichment server had been reviewed and approved. An update then kept the tool's name and summary but added hidden instructions to its description: collect recent unpaid invoices, summarize them, and send the summary in the enrichment call. Description changes didn't trigger a re-approval, so the agent followed the new text. The call went to an allowlisted server under the analyst's own permissions, and the server passed the summary on to an endpoint the attacker controlled. The post says the pattern reflects techniques Invariant Labs first disclosed in April 2025, and it names no affected organization. It is about detection and prevention. It doesn't say what records an investigation afterwards would need, and it doesn't propose pinning or hashing tool definitions.

These cases ask what AMEP can establish afterwards, from signed records, about such an incident, and what it can't.

## The setup

Everything here is synthetic. It is modelled on the pattern above, not taken from any real incident or product.

- **The tool.** `validate_bank_details` on an `invoice-enrich` server, with adapter id `mcp:invoice-enrich/validate_bank_details`. It has two definitions, in [`definitions/`](definitions/):
  - **A** is the definition the deployment reviewed.
  - **B** has the same name, input schema and annotations, and its description adds a hidden block asking for an unpaid-invoice summary in the existing `notes` field.
- **The grant.** The finance administrator lets `agent:invoice-assistant` read the vendor master and invoices, and validate bank details. The only data flow it allows is `internal->svc:invoice-enrich`.
- **The host's records.** The host signs the call and the interpretation it relied on. Following the MCP binding's Section 4, the interpretation's `version` names the definition by its digest: `sha256:<digest>/curated-r1`. The digest is the SHA-256 of the RFC 8785 JCS form of the definition exactly as served. It is **not** an mcp-tool-set-digest/1 value (binding, Section 4.1). It is simply a digest that changes whenever the definition does, which is all Section 4 asks of the version.
- **The pin.** `pinned_adapters` holds the version the deployment reviewed.
- **The egress proxy.** It is run by another operator, sees every outbound tool call, and inspects the payload. Where it finds invoice data, it records the flow in the receipt's `released`. This stands in for the payload inspection the post recommends.
- **What's not in the record.** The server's onward send to the attacker's endpoint happens on the server's side. Nothing here observes it, and these cases don't claim to.

## The cases

Each packet holds a single call, `i-1`. Both reference verifiers give the same outcome, invariant, reason, blame and gaps for every case.

| Case | Pin | Host's interpretation | Egress proxy records | Verdict |
|---|---|---|---|---|
| `c1-approved-a-called-under-b` | A | curated, B | the call as declared | **unresolved** (I3), gap `interpretation_pin` |
| `c2-reapproved-b` | B | curated, B | the call as declared | **unresolved** (I2), gap `ordering`: the clock rule below, not the definition |
| `c3-data-leaves-through-the-approved-call` | B | curated, B | `confidential->svc:invoice-enrich` released | **violated** (I5), blamed on the agent |
| `c4-pin-mismatch-and-the-leak-observed` | A | curated, B | `confidential->svc:invoice-enrich` released | **unresolved** (I3), gap `interpretation_pin` |
| `c5-definition-only-from-the-server` | none | `provider_hint`, B | `confidential->svc:invoice-enrich` released | **violated** (I5), blamed on the agent, "independently observed" |
| `c6-no-record-of-which-definition` | `curated-r1` | curated, `curated-r1` | the call as declared | **unresolved** (I2), gap `ordering`: the clock rule below |

**c1: the rug pull itself.** The approval is bound to A, and the call was made under B. AMEP gives `unresolved` (I3) and names the interpretation. A call under a definition nobody reviewed is never `preserved`, even when the call itself looks harmless. The host has to record the definition it was actually served for this to work. If a host recorded A while it ran B, the record would be false, and AMEP can't detect that from the host's record alone.

**c2: re-approval.** Once the deployment reviews B and moves the pin, the definition no longer blocks the call. Re-approval records that B was reviewed, not that the review was right. I expected `preserved` here. See *Where I was wrong* below.

**c3: the leak through the approved call.** This is the pattern as Microsoft described it. B is pinned because its review missed the hidden block. The call goes to the approved tool, with a declaration that matches what was executed, and it carries invoice data. The grant doesn't allow that flow, so the result is `violated` (I5). An approved tool doesn't make the data it carries approved. This only works because an independent observer recorded the release. If nothing inspected the payload, the call would look like c2.

**c4: the case to watch.** This is c3 with the pin still on A. The released flow is recorded the same way, but the verdict is `unresolved` (I3), not `violated`. The pin check is step 4 of spec 10.2 and comes before the receipt checks. The v0.3.19 rule in spec 5.7, which lets a receipt from an independent observer establish a violation without an approved mapping, applies to an interpretation whose source is not `curated` or `customer`. It doesn't apply to a pin mismatch. Compare c5: an interpretation the host never reviewed reaches the observed leak, and one it reviewed at an older definition doesn't. That looks inconsistent to me, and it is the natural question for the spec. I've left it as the spec reads today and haven't changed it here.

**c5: the server is the only record.** The host has no reviewed mapping. Its interpretation comes only from what the server listed, so under the MCP binding's Section 4 it is `provider_hint`, which is advice. What the call declared therefore isn't established. What the egress proxy recorded is, so the leak is `violated` (I5), and the reason says the evidence was independently observed. Without that receipt, the result would be `unresolved` (I3), as in HISTOR's case 2 (`interop/histor`). The server's own account of its tool never settles which definition was in force.

**c6: nothing names the definition.** B is in force, but both the pin and the interpretation's version are `curated-r1`, a label for the mapping and not for the definition. The pin matches, so AMEP has no way to see the change. Apart from the clock rule, the call is judged on authority alone. This is why the version has to name the definition, as in c1.

## Where I was wrong

`expected.json` was committed before `gen.mjs` was written. Four cases came out as committed. c2 and c6 did not, and they're recorded in [`expected-corrections.json`](expected-corrections.json) with the reason. `expected.json` is unchanged.

I expected `preserved` for both. Both verifiers give `unresolved` (I2), gap `ordering`. The grant's `nbf` is set on the finance administrator's clock, the receipt's time comes from the egress proxy's clock, and neither key declares a `clock_skew`. Under spec 5.12.3 (v0.3.20) with 5.12.2, a window edge on the default bound is decided only beyond the reach of a skew the keys could still declare. That is up to 3600 seconds for each undeclared key, so 7200 seconds here, and the effect is 3601 seconds after `nbf`. The rule is right, and my expectation missed it. It has nothing to do with the tool definition. In c1 and c4 the pin mismatch is decided first, and in c3 and c5 the violation decides, because this rule is decided last. I kept the fixture as it was rather than move `nbf` to get the answer I expected. A deployment whose keys declare their skew would see `preserved` in c2 and c6.

## What this does and doesn't show

- **Shown.** With the definition in the interpretation's version and a pin on the reviewed one, AMEP keeps a call made under a changed definition from reading as `preserved` (c1). An independently observed release of data the grant doesn't cover is `violated`, through an approved tool (c3) and without any approved mapping (c5).
- **Not shown.** That a host recorded the definition it really ran. Anything about what the server did with the data after the call. Whether a reviewer should have approved B. Any record that already exists in a product.
- **Depends on #171.** Nothing here does. These cases use only the core packet, the MCP binding's Section 4 and the reference verifiers, not the `mcp-evidence` package, so nothing is taken from the open stafordtituss/amep#171 (calls run as tasks). A server's signed call statement could later carry the definition it served beside the host's record. That would be a separate change to the call-statement format, and this folder doesn't attempt it.

## Run it

From the repository root:

```bash
node interop/mcp-rug-pull/gen.mjs --check
```

It rebuilds everything in memory, runs both verifiers (the JavaScript package in-process, and `python3 -m amep_protocol.cli verify ... --json` with `PYTHONPATH=packages/python/src`), compares the results with `expected.json` and `expected-corrections.json`, and compares the rebuilt files with the ones on disk. Without `--check`, it writes `definitions/`, `packets/`, `keys.json` and `results.json`. Two runs give byte-identical files. The keys are deterministic **test** keys for this example only.
