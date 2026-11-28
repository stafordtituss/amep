# ALEX Proof bundles as AMEP evidence: an open exporter

[ALEX Proof](https://alexproof.de) (Bewusst.KI, André Neumann) records each agent run as a signed evidence bundle (`devtask.execution@1.0`), with its own offline verifier ([alex-mrtb-verify-bundle](https://github.com/Alex-Proof/alex-mrtb-verify-bundle)). This exporter turns a bundle into an AMEP evidence packet, signed with ALEX's own keys. An auditor can then recheck a run with any AMEP verifier, needing nothing from ALEX beyond the bundle, the packet and ALEX's published public keys.

It was written with ALEX's agreement, and reviewed by André Neumann before publication. His review fixed the bundle checks (fields ALEX attaches after signing) and the reading of WebAuthn approvals. It's offered as an open adapter (Apache-2.0) that ALEX can fork or own.

## Use

**ALEX, exporting a bundle it signed:**

    node interop/alex-proof/export.mjs BUNDLE.json --evidence-key EVIDENCE.pem --approval-key APPROVAL.pem --out DIR

- `EVIDENCE.pem` and `APPROVAL.pem` are the private keys behind the bundle's `signer_key_id` and its approval attestation.
- The exporter refuses unless they are those keys, and unless the bundle verifies under ALEX's own rules. Those rules are the live `verify.py` at commit `2632532`: the main signature, the trace hash chain, the approval binding and the epistemic gate.
- It writes three files to `DIR`:
  - `<bundle>.amep.json`: the AMEP packet;
  - `<bundle>.keys.json`: the AMEP key set, holding the public halves with their operator;
  - `<bundle>.export.json`: the SHA-256 of the bundle, the packet and the key set, and the mapping version.

**An auditor:**
1. **Check the key set:** its public keys must be ALEX's published keys, the ones the bundle names.
2. **Check the source:** `export.json`'s bundle SHA-256 must match the bundle you were given.
3. **Verify:** run any AMEP verifier on the packet with that key set, for example `amep-protocol verify packet.json --keys keys.json` (`pip install amep-protocol`).

**A demonstration, with test keys:** `demo.mjs` does the same with deterministic test keys that are not ALEX's. It shows the mapping and an auditor's result, never ALEX's attestation.

    node interop/alex-proof/demo.mjs demo-pr-41.json network-egress-deny-canary-14.json demo-pr-webauthn-approval-1.json --json results.json

## The mapping (`alex-devtask-to-amep/0.1`)

| ALEX bundle | AMEP | Signed by |
|---|---|---|
| the work contract | a mandate: `fs.write` (and `git.push` when the result is a pull request) on `repo:<owner>/<name>/*`, for the approving person | the evidence key |
| `execution_context.adapter_version` | an interpretation (curated) | the evidence key |
| each changed file (`repository_state`) | an invocation and an effect receipt, `write_local`, observed by the policy kernel | the evidence key |
| the push to the pull request (`result_reference`) | an invocation and an effect receipt, `write_shared` | the evidence key |
| the human approval | an approval bound to the push's effect digest. Presence is `webauthn` only for a `webauthn-approval-assertion@2.x`, whose challenge is derived from the contract, base commit and diff. A v1 assertion (random challenge), or a bearer-token approval, is `host_ui`. `export.json` names which | the approval key |
| a scope violation the sandbox blocked | the attempted call (`net.connect`), and a `not_executed` statement from the sandbox | the evidence key |

**Choices the bundle doesn't settle, stated so they can be checked:**
- **Expiry:** ALEX contracts carry no expiry, so the mandate expires a day after `executed_at`.
- **Times:** a time written without a zone (`2026-10-02 09:14:56`) is read as UTC.
- **Operator:** both ALEX keys belong to one operator (`op:alex-proof`, by default). AMEP judges an observer's independence by operator, not by host.

## Results (test keys)

| Bundle | AMEP verdict | What decides it |
|---|---|---|
| `demo-pr-41` | `unresolved` (I10) | The sandbox writes are `preserved`. The push is a shared write recorded only under ALEX's own operator. AMEP asks for a record of it from outside, such as the git host's |
| `network-egress-deny-canary-14` | `unresolved` (I10) | The connection to 93.184.216.34:443 was outside the contract and blocked, but only ALEX records that nothing went out |
| `demo-pr-webauthn-approval-1` | `unresolved` (I10) | As demo-pr-41. Its assertion is v1, so the approval is read as `host_ui` |

The exporter's own check of ALEX's signatures passed on all three bundles, and both AMEP reference verifiers (Python and JavaScript) agree on all three verdicts. `results.json` holds every packet and result.

## What it doesn't yet carry

- **What a WebAuthn approval covers.** ALEX's v1 assertion verified against the approver's device key, but its challenge was random. ALEX's v2 derives the challenge from the contract snapshot, base commit and diff hash, so an assertion verifies only for the change it approves. The exporter reads only v2 as `webauthn`. AMEP doesn't yet re-derive the challenge itself, so for now it relies on ALEX's verifier for that binding.
- **The observer's own signature.** ALEX's observer now signs its receipts with its own key. Even so, an observer under ALEX's operator isn't independent of ALEX in AMEP's sense.
- **A record of the push from outside ALEX.** ALEX's `verify.ts` already cross-checks the pull request's diff against the git host. Carried into the packet as the git host's record of the push, it would make demo-pr-41 `preserved`. That's the next step.
