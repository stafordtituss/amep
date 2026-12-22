# Provenza

- **[GAP-REPORT.md](GAP-REPORT.md):** Provenza's Proof of Authority read as AMEP evidence, link by link. Written at v0.5.0 and revised after the maintainer's review in kironovlaziz-del/provenza#249. Its status at v0.6.0 is below.
- **[import/](import/):** the `provenza-completeness/1` import profile: a verified completeness report shows a call not executed (when the gateway is the only path to the tools), or an action the AMEP record omits.
- **[pvp-verify.mjs](pvp-verify.mjs):** a second verifier for Proof of Authority, receipts and completeness reports, written from Provenza's documents.

## A second verifier, from the documents

Provenza publishes test vectors (`sdk/testdata/authority-vectors.json`: 34 at v0.6.0, 40 on main since the review below) and invites outside verifiers to run them (`tools/audit_vectors.py --exec`).

`pvp-verify.mjs` is written from these documents:
- `docs/pvp/spec.md`, sections 1 to 3;
- `docs/proof-of-authority.md`;
- `docs/audit-proofs.md`;
- `docs/pvp/edge.md`, sections 2 and 3.

It shares no code with `tools/provenza_audit.py`, whose source wasn't read. Its output was compared for one case (`release-re-signed-without-pin`), to confirm the gap both tools report. The update for the 40 vectors was written from the revised `docs/pvp/spec.md` section 2, `docs/proof-of-authority.md` and `docs/pvp/schemas/files/`. It's JavaScript, in one file, and uses only `node:crypto` (Node.js 24 or newer for ML-DSA-65).

    python3 tools/audit_vectors.py sdk/testdata/authority-vectors.json --exec "node path/to/pvp-verify.mjs"
    node interop/provenza/run-vectors.mjs path/to/sdk/testdata/authority-vectors.json --json results.json

**Result, at Provenza v0.7.0** (40 vectors, file SHA-256 `e1a2a4c3…`, the same file as on main at `14fa8ca`):
- **40 of 40 cases reach Provenza's verdict,** by both `run-vectors.mjs` and Provenza's own `audit_vectors.py --exec`. Of these, 9 must verify and 31 must not.
- **All 31 failures give Provenza's own reason,** which `run-vectors.mjs` checks case by case (`results.json`).
- **At v0.6.0** (34 vectors, `c772696c…`) the first version reached 34 of 34, with all 26 reasons. The six new cases test what the review below asked for: a two-release history, and the relying party. The first version got 37 of 40 on them before it was updated to the rules now in Provenza's spec.

The vectors at v0.6.0 have no `rp_id` in their manifests, so the current version reports a gap on them, and 3 cases that must fully verify (`--require-full`) don't. That's what Provenza's spec now says for manifests signed before `rp_id`.

`audit_vectors.py` compares only the exit status for an outside verifier, so the reasons were checked separately.

**What it checks:**
- **The audit log:** the record's canonical text and hash, its position, and its RFC 9162 inclusion in a checkpoint. The checkpoint's statement must be canonical, state exactly what it signs, and carry both its Ed25519 and ML-DSA-65 signatures. Its key fingerprint is computed from the keys.
- **The receipt:** checks 1 to 8 of spec section 3.4, plus the egress proxy's signed receipt.
- **The release history:** every release back to #1, each governed by the one before it (`governed_by`: number, bundle and manifest), both documents hashed, and quorum signatures by passkeys (WebAuthn: challenge, user presence and verification, signature). Users and passkeys are counted separately. A fingerprint is computed from the key, never read from the file.
- **The relying party:** each passkey assertion's `rpIdHash` against the `rp_id` in the manifest that governs it. A manifest without one is a gap.
- **Rights, the tool pin and delegation:** rights and the agent's key against the signed manifest; the tool-definition pin against the signed Tool Registry; and each delegation hop's signature, chain, expiry and tools.
- **The task:** the person's signed task, by session key and certificate; its agent, tools and time; and what ended it.
- **The approval:** the approver's passkey against the signed manifest.
- **Completeness:** the seal chain, each seal's Merkle root over the actions given, and their order and count.

## What writing it showed

Each point below is somewhere the documents weren't enough on their own, and the format had to be read from the sample files. None was a disagreement with Provenza's tool. **The maintainer took all six into Provenza v0.7.0, and its release notes credit the review (kironovlaziz-del/provenza#249):** file schemas in `docs/pvp/schemas/files/`; both fingerprints and the seal's leaf and node hashes defined in spec section 2; a two-release sample and cases; `rp_id` in the signed manifest; and every vector key derived from a published seed, listed in the vectors' `test_keys`.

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
