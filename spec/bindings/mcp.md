# AMEP Binding: Model Context Protocol (MCP)

| | |
|---|---|
| **Document** | `amep-binding-mcp` |
| **Version** | 0.2.0-draft.5 |
| **Status** | Public Draft. Companion to `spec/amep-v0.2.md` (the "core"). |

This binding lets MCP clients, gateways and servers exchange AMEP references, so that a tool call made through MCP can be linked to its mandate, and so that a server can return an effect receipt at assurance L3 (the receiving system confirms what it did).

The key words MUST, SHOULD and MAY are used as in BCP 14 (RFC 2119, RFC 8174).

## 1. Capability negotiation

This binding is an MCP extension with the identifier **`io.github.stafordtituss/amep-evidence`**, negotiated through MCP's `extensions` capability. It is proposed to MCP as an Extensions Track SEP (`proposals/mcp-sep-amep-evidence.md`).

A server advertises it under `capabilities.extensions` in its `server/discover` result (or its `initialize` result for protocol versions up to `2025-11-25`):

```json
"extensions": { "io.github.stafordtituss/amep-evidence": { "revision": "0.2", "effectReceipts": true, "keys": "https://tools.example/.well-known/amep-keys.json" } }
```

A client advertises it under `extensions` in `_meta["io.modelcontextprotocol/clientCapabilities"]` on each request (or in its `initialize` request for earlier protocol versions):

```json
"io.github.stafordtituss/amep-evidence": { "revision": "0.2", "wantsReceipts": true }
```

| Member | Meaning |
|---|---|
| `revision` | The AMEP revision implemented; `"0.2"` for this document. |
| `effectReceipts` | (server) The server returns effect receipts in tool results (Section 3). |
| `keys` | (server) Where the server's AMEP key set is published (core 12.4). |
| `wantsReceipts` | (client) The client wants receipts for this request. A server MUST NOT return receipts otherwise. |

If either peer does not advertise the extension, both behave as in the core protocol.

## 2. Request metadata

A client or gateway calling `tools/call` SHOULD add to the request's `_meta`:

| Key | Value |
|---|---|
| `io.github.stafordtituss/amep-invocation-id` | the AMEP Invocation `id` for this call |
| `io.github.stafordtituss/amep-mandate-ref` | the `authority_ref` the call is made under |
| `traceparent` | W3C Trace Context of the call (core 4.3) |

A server MUST NOT treat these references as authorization. They are for correlation only. Authorization comes from the transport's own credentials.

## 3. Effect receipts (L3)

A server that advertised `effectReceipts`, and received a request with `wantsReceipts: true`, SHOULD return an ExecutedEffectReceipt (core 5.9) in the tool result's `_meta`, under `io.github.stafordtituss/amep-effect-receipt`:

- `invocation` is the `io.github.stafordtituss/amep-invocation-id` from the request;
- `assurance` is `L3`, and `observed_by` names the server;
- `executed` describes what the server actually did, not what was requested;
- it is signed by a key with role `observer` that the server publishes.

A server that did nothing (for example, after a validation error) SHOULD return no receipt.

## 4. Adapter interpretation from tool listings

A client or gateway MAY derive an AdapterInterpretation (core 5.7) for an MCP tool from `tools/list`. Tool annotations are claims the server makes about itself. An interpretation derived from them alone MUST therefore use `source: "provider_hint"`, which does not satisfy I3. Suggested starting points:

| Annotation | Suggested effect class |
|---|---|
| `readOnlyHint: true` | `read` |
| `destructiveHint: true` | `destructive` |
| `openWorldHint: true`, for a write | `external_send` |
| otherwise | `write_shared` |

To reach `curated` or `customer`, a deployment reviews the mapping and pins it. The adapter id is `mcp:<server>/<tool>`, where `<server>` is the server's package name when it is known (for example the npm or PyPI name it was installed from), otherwise `serverInfo.name` from `initialize`, and the name the user gave the server in the client's configuration only as a last resort, since that name differs from host to host and would make `pinned_adapters` mean different things on two hosts. The version identifies the exact definition that was reviewed, including its annotations: a version that changes whenever either per-tool digest of Section 4.1 changes meets this, for example the two digests joined as `<contract>:<extras>`, with `-` for a tool that has no extras. If the definition changes after review, the version changes, the pin no longer matches, and evaluation returns `unresolved` (I3) until someone reviews the new definition, unless an observer independent of the agent records an effect the grant doesn't cover: that is `violated` however the call was mapped (core Section 5.7, v0.3.37). A rug pull, a definition changed after it was reviewed, is then caught by what an egress proxy or the receiving system recorded, not by the host's record of which definition it ran.

### 4.1 The definition an interpretation relied on

An AdapterInterpretation for an MCP tool SHOULD say which definition of the tool it relied on, by the tool's two per-tool digests from [mcp-tool-set-digest/1](https://github.com/alexar76/mcp-tool-set-digest), section 9:

- the **contract** digest, over the tool's name, description, input schema and output schema: what the model read and what a call has to satisfy;
- the **extras** digest, over every other member of the tool, annotations such as `readOnlyHint` included.

They are carried in the interpretation's extension member `x-mcp-tool-set-digest`:

| Member | Req. | Meaning |
|---|---|---|
| `profile` | **yes** | `"mcp-tool-set-digest/1#9"` |
| `tool` | **yes** | The tool's name, as listed. |
| `contract` | **yes** | The contract digest, as a section 9 per-tool value: `{"hex": "<64 lowercase hexadecimal characters>"}`, or `{"error": "<TSD code>"}` when the part cannot be digested. |
| `extras` | **yes** | The extras digest, in the same form, or `null` when the tool carries no member outside its contract. |
| `server` | no | The server's name, chosen as for the adapter id above. |
| `package_version` | no | The version of the package that was installed, when known; otherwise `serverInfo.version`, which is what the server says about itself and can differ from the installed package. Left out when neither is known. The digests, not the version, identify the definition. |

The values are exactly those of the `perTool` rows in mcp-tool-set-digest/1's vectors, so a record can be checked against the vectors without translation.

Rules:

1. Where the host's decision relied on an annotation, for example when it skipped a confirmation because the tool said `readOnlyHint: true`, the interpretation MUST carry the member. A contract digest alone would leave a changed hint invisible, since a hint moves only the extras digest.
2. The digests are computed from the definition as the server sent it, before any defaults are filled in (mcp-tool-set-digest/1, section 3, item 6; its vector `input-schema-client-default` covers the common mistake of digesting a client's copy with a default `inputSchema` added). A part that cannot be digested carries its `{error}` code, as in the specification's vectors, never a partial or substitute value.
3. The member never changes the outcome of evaluation (core Section 16). A Verifier that implements this binding MAY compare the digests with an independent record of what the server served at the time, such as a witness-cosigned label in HISTOR. The label that speaks for a call is the latest label for that server observed at or before the invocation's `t`, and only a label from HISTOR's profile MTL/1.3 or later says anything about the extras digest. A label observed after `t` says what was served then, not at `t`, and between two observations the log says nothing: where the nearest label before `t` and the first after it differ, the Verifier reports the gap rather than choosing one. A mismatch, a gap, or a label that cannot say which hint the tool carried is reported beside the verdict, and the verdict stays as core evaluation gives it.
4. The member carries names and digests only, never the tool's text.
5. **`source` for a firewall or gateway.** A component that maps a call from the user's own policy (for example rules over tool names) records `customer`. One that only guesses from the tool's name and arguments records `none`. Only a mapping taken from the tool's annotations is `provider_hint`. Where a policy decided the mapping, `version` SHOULD be the policy's own version and `integrity_hash` the SHA-256 of the policy file as loaded, which is also the policy identifier and version a policy decision record needs.
6. **Time.** An interpretation has no time of its own: the time the definition was relied on is the invocation's `t`. A component that also keeps its own log line keeps its timestamp there.

**From a WARDEN call record.** WARDEN (`warden wrap --call-record FILE`) writes, for every call it lets through, a `warden-call-record/1` with the same per-tool values, of the definition as served, and `amepToolDigest(record)` gives the member directly:

| `warden-call-record/1` | AdapterInterpretation |
|---|---|
| `tool`, and `serverInfo.name` where the package name is not known | `adapter`: `mcp:<server>/<tool>`; members `server`, `tool` |
| `serverInfo.version`, where the installed package's version is not known | member `package_version` |
| `digests.contract`, `digests.extras` | members `contract`, `extras`, unchanged |
| `digests.profile` | member `profile` |
| `at` | when the host relied on the definition; the invocation's `t` |
| `server` (the local name), `session` | stay with the call record |

**Worked example.** `interop/histor`: a tool whose `readOnlyHint` switched from false to true while it still writes, with the member in each interpretation and HISTOR's labels from before and after MTL/1.3.

*Section 4.1 was written with Alex (alexar76), maintainer of HISTOR and WARDEN, December 2026.*

## 5. Gateways

An MCP gateway between client and server is the natural PEP and L2 observer:

- before forwarding `tools/call`, it builds the Invocation and obtains a ContinuityDecision (for example through the AuthZEN binding);
- after the result, it emits an ExecutedEffectReceipt at L2, and passes on any L3 receipt from the server unchanged;
- it MUST fail closed: if it cannot decide, it returns a tool error rather than passing the call through.

## 6. Security considerations

- Tool descriptions and results are untrusted content. A gateway SHOULD emit a ContentFinding (core 5.11) for any tool result that enters the model's context, and set `influenced_by` on later invocations accordingly.
- `_meta` members from a peer are data, never instructions.
