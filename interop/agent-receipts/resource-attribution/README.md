# Who named the resource: Agent Receipts import regression cases

Three inputs from **Mikhail Sergeev**, published at [WEXP-dev/wexp-interop@008fcb8](https://github.com/WEXP-dev/wexp-interop/tree/008fcb830f276595243e8b68009ec37a6905dfc4/docs/reviews/amep-resource-attribution-001), copied here unchanged into `inputs/`. They are three alternative single-receipt Agent Receipts histories, sharing one receipt id and signed with the public obsigna fixture key. Their signed sources differ only in the target they name: none, `host:commands`, or `host:batch`.

**The question.** When a recipient holds only the importer's AMEP effect, can it tell a resource the issuer named from one the importer's tool map supplied? Before this change it couldn't. The example tool map fixes `system.command.execute` as `host:commands`, so all three imported as `host:commands`, including the receipt that names `host:batch`. And nothing in the effect showed which.

**What changed in the importer** (`packages/conformance/src/import.mjs`):
- **A fixed map entry can't override a resource the record names.** If the record names its own resource and the map's fixed resource differs, the record is not imported, and the reason is stated. The adapter's rule was already "never invent a value"; this applies it to the resource.
- **The effect says how its resource was built.** `resource_from` is `record` when the importer substituted at least one record field into a template, and `resource_fields` names those fields. It is `map` when the map supplied the value whole. This records the **mapping method**, not whether the issuer named that resource as its target. `{issuer.id}` gives `record`, but the issuer's signed target is still `host:batch`. Only `{target.resource}` ties the value to the target.
- **A malformed template is not imported.** A resource may contain only literal text and `{field}` placeholders. A value such as `host:commands{` used to count as a template, so it got `record` and skipped the fixed-map check. It is now refused (Mikhail's review of bc6ff6c).
- **The effect is bound to the exact source:** `source_sha256` is SHA-256 of the RFC 8785 form of the complete signed receipt object, proof included. That is not Agent Receipts' `receiptHash`, which leaves the proof out, so the two are not interchangeable. It identifies the canonical object, not the original serialized bytes. The published inputs keep the canonical signed objects, but their original standalone formatting was not retained. As Mikhail noted, the final representation of a source reference is still open.

Both members are in the importer's `x-agent-receipts` member. Other profiles' effects are unchanged.

```
node interop/agent-receipts/resource-attribution/run.mjs
```

| Input | Result |
|---|---|
| `no-target` | imported as `host:commands`, `resource_from: map` |
| `host-commands` | imported as `host:commands`, `resource_from: map` (the map agrees with the record) |
| `host-batch` | **not imported**: the record names `host:batch`, the map fixes `host:commands` |

A second set, `expected-templates.json`, changes one map entry per case: three malformed templates; `{target.resource}` over all three inputs, where the input without a target does not import; and `{issuer.id}` over `host-batch`. It was committed on its own (d996f15) before the fix was run. All 7 match. The same command runs both sets.

**Pre-commitment.** `expected.json` was committed on its own (689e437) before the runner or the importer change was run. All 3 match. The two `source_sha256` values equal the SHA-256 values Mikhail's publication states for the complete canonical signed objects, which is an independent check of the digest.

**What the importer's signature does and does not show.** It authenticates the importer's assertion. It does not check the source for anyone. In Mikhail's downstream checks, the importer signature and `source_sha256` survived a JSON round trip. Changing the digest without re-signing broke the signature. But a false digest re-signed with the importer key still evaluated as preserved in native AMEP, because AMEP does not resolve `source_sha256` today. So a recipient, or the profile it runs under, still has to:
1. get the receipt;
2. compare its full canonical digest;
3. verify the issuer's signature;
4. check the mapping and the policy that applies.

**Limits.** The inputs are synthetic and use a public test key. These cases test the importer's attribution only. They make no claim about real execution, independent observation or a WEXP integration, as Mikhail's own publication also states.
