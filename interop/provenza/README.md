# Provenza

- **[GAP-REPORT.md](GAP-REPORT.md):** Provenza's Proof of Authority read as AMEP evidence, link by link. Written at v0.5.0 and revised after the maintainer's review in kironovlaziz-del/provenza#249. Its status at v0.6.0 is below.
- **[pvp-verify.mjs](pvp-verify.mjs):** a second verifier for Proof of Authority, receipts and completeness reports, written from Provenza's documents.

## A second verifier, from the documents

Provenza v0.6.0 publishes 34 test vectors (`sdk/testdata/authority-vectors.json`) and invites outside verifiers to run them (`tools/audit_vectors.py --exec`).

`pvp-verify.mjs` is written from these documents:
- `docs/pvp/spec.md`, sections 1 to 3;
- `docs/proof-of-authority.md`;
- `docs/audit-proofs.md`;
- `docs/pvp/edge.md`, sections 2 and 3.

It shares no code with `tools/provenza_audit.py`, whose source wasn't read. Its output was compared for one case (`release-re-signed-without-pin`), to confirm the gap both tools report. It's JavaScript, in one file, and uses only `node:crypto` (Node.js 24 or newer for ML-DSA-65).

    python3 tools/audit_vectors.py sdk/testdata/authority-vectors.json --exec "node path/to/pvp-verify.mjs"
    node interop/provenza/run-vectors.mjs path/to/sdk/testdata/authority-vectors.json --json results.json

**Result, at v0.6.0** (vectors file SHA-256 `c772696c…`):
- **34 of 34 cases reach Provenza's verdict.** That covers the 8 that must verify (2 of them with gaps reported) and the 26 that must not.
- **All 26 failures give Provenza's own reason,** which `run-vectors.mjs` checks case by case (`results.json`).

`audit_vectors.py` compares only the exit status for an outside verifier, so the reasons were checked separately.

**What it checks:**
- **The audit log:** the record's canonical text and hash, its position, and its RFC 9162 inclusion in a checkpoint. The checkpoint's statement must be canonical, state exactly what it signs, and carry both its Ed25519 and ML-DSA-65 signatures. Its key fingerprint is computed from the keys.
- **The receipt:** checks 1 to 8 of spec section 3.4, plus the egress proxy's signed receipt.
- **The release history:** every release back to #1, both documents hashed, and quorum signatures by passkeys (WebAuthn: challenge, user presence and verification, signature). Users and passkeys are counted separately. A fingerprint is computed from the key, never read from the file.
- **Rights, the tool pin and delegation:** rights and the agent's key against the signed manifest; the tool-definition pin against the signed Tool Registry; and each delegation hop's signature, chain, expiry and tools.
- **The task:** the person's signed task, by session key and certificate; its agent, tools and time; and what ended it.
- **The approval:** the approver's passkey against the signed manifest.
- **Completeness:** the seal chain, each seal's Merkle root over the actions given, and their order and count.

## What writing it showed

Each point below is somewhere the documents weren't enough on their own, and the format had to be read from the sample files. None was a disagreement with Provenza's tool.

1. **There's no schema for the files a verifier reads.** `docs/pvp/schemas/` covers the protocol messages, but not the Proof of Authority file, a release with its signatures, or the completeness report. Their members had to be read from the samples:
   - `releases[].signatures[].assertion`;
   - `mandate.certificate` and `session_public_key`;
   - `delegation.root_agent_id`;
   - `seals[].members`.
2. **What a passkey fingerprint is taken over.** The docs say it is "computed from its key". In the samples it's SHA-256 over the key's SubjectPublicKeyInfo DER. An agent's key fingerprint, by contrast, is over the raw key (spec section 2).
3. **The seal's leaf.** Spec section 3.4 says the Merkle root is "over `SHA-256(canonical evidence)`". The samples show the RFC 9162 leaf hash of that digest, `SHA-256(0x00 ‖ SHA-256(canonical evidence))`, the same construction as the audit log. It's inferable, but worth saying in one line.
4. **Release history past #1 is untested.** Every case carries one release. So none of these is exercised by any vector:
   - which manifest governs release #2 onward (`governed_by`, or the release before);
   - what `bundle.previous` holds;
   - the rule that a passkey added in a release counts only from the next one.

   A case with two releases, the second signed by a passkey that only it adds, would test all three.
5. **Which relying party.** An outside verifier can't check a passkey assertion's relying party, because neither the file nor the options name it. The samples' `origin` is `http://localhost:3000`. A release's manifest could name the relying party ID, so the assertion's `rpIdHash` can be checked against it.
6. **New signed cases.** The vector keys are random and discarded, so an outside verifier can only add cases that break a signature or a hash. A case that is validly signed but wrong in meaning can't be added. Examples:
   - a task that doesn't include the tool;
   - an action after the task ended;
   - an expired delegation hop;
   - a definition digest that differs from an enforced pin.

   Fixed test keys derived from published seeds, as AMEP's conformance suite uses, would let others contribute those.

## Status of the gap report at v0.6.0

| Gap report item | v0.6.0 |
|---|---|
| 4.1 Name the canonical form next to `input_sha256` | **Done:** both forms are named in spec section 2, with where they differ from RFC 8785 |
| 4.4 Ship sample files with test keys | **Done:** `sdk/testdata/authority/` and 34 vectors |
| Tool definition digest in the evidence | **Done:** `tool_definition` (`digest`, `pinned`, `form`, `alg`, `by`), section 3.4 |
| 4.2 The target resource in the proxy's receipt; a signed refusal by the executor | Open |
| 2. No resource scope or effect class in a task or release | Open; an AMEP import still needs a deployment tool map |
