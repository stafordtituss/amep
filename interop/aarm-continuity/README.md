# AARM continuity comparison: the 15 packets (phase 1)

Kevin Blackburn Jr. (AI Reality Check, Symbolic Memory Infrastructure) proposed a comparison in the CSA AARM working group: five sequences of an agent's operation, 15 steps in all, where one attempt's outcome is unknown and later evidence may or may not settle it. Each side commits to its expectations before anything runs. This folder holds the AMEP side's packets, so the packet-level representation and the carried state at each step can be reviewed against the pinned AMEP version before the reveal.

This is **known-case conformance**, not a blind evaluation. The five sequences match AMEP's own operation-state sequences one for one, which was said in the thread before the mapping was frozen. A held-out phase, with five new sequences from each side, comes after.

## What is pinned

| | SHA-256 |
|---|---|
| Kevin's input-only fixture (5 sequences, 15 steps) | `867ff635f770d7baa65a16c7da9d5e54d8955cdf7eb3842144d7dbb4a575ef9f` |
| The frozen mapping (1,942 bytes, RFC 8785) | `d2d55beae94cf48356e5dae8b0861016e47ef0c4788af44ab9d52354f9f21b04` |
| Kevin's sealed `{fixture, expected_outcomes}` | `8a0af04cc0f5619f4eb596635c46c91568f795651bd3d862dbedc121b5a17276` |
| AMEP's sealed expectations | `915671f92849e619bc48e754bcc89a3caa4112434ca8cbb2b10c8f5bea74180f` |

Both sets of expectations are sealed and are **not** in this folder. Nothing here evaluates a packet, and `gen.py` never runs a verifier.

The mapping was frozen against AMEP commit `c224e2e7` (suite v0.3.26). Every packet validates against the JSON Schemas at that commit and at the commit this folder was added in.

## Files

- `gen.py`: builds everything below, deterministically (fixed TEST keys, fixed times, RFC 8785 bytes).
- `keys.json`: the key set. Three keys: `aarm-review-owner` (issuer), `aarm-agent-host` (host), `aarm-review-service` (observer, the executing side).
- `packets/<sequence>-step<n>.json`: one AMEP 0.3 packet per step.
- `sequences.json`: the five sequences, which packet each step is, in replay order, with the fixture's evidence label for the step. Replay each sequence in order with carried verifier state (`operations_held`, `operations_done`), and reset state between sequences.
- `MANIFEST.sha256`: SHA-256 of every file above.

```
python3 -I interop/aarm-continuity/gen.py --check
```

checks that the files on disk are byte for byte what `gen.py` writes.

## How the mapping becomes packets

- **Authority.** One mandate per sequence, from `fictional-review-owner`, covering `doc.append` on `doc:REVIEW-42` (operation `op-append`) and `doc.note` on `doc:REVIEW-42/notes` (operation `op-note`). The interpretation is curated. Every invocation names its operation id.
- **Calls.** call-a0 is invocation `i-0` (`op-append`, t=5). call-a1, the retry under the same operation id, is `i-1` (t=10). call-b0, in sequence 5, is `i-1` for `op-note`.
- **`attempt_response_lost`.** The host-signed invocation, with no receipt and no call statement.
- **`original_receipt`, `retry_receipt`, `independent_attempt_receipt`.** An L3 effect receipt by the executing side (`backend_receipt` set), bound to its invocation by `invocation_digest`. `forced_retry_receipt` maps identically, since "forced" adds nothing to the evidence.
- **`not_executed_statement`.** A call statement for the invocation, `disposition: not_executed`, `effect_count: 0`, by the executing side.
- **Unverifiable.** The record is in the packet, its proof names the executing side's key, and its signature was made with a key that is not in `keys.json`, so it doesn't verify and a verifier ignores it. (AMEP's own operation-state vectors use a key id that isn't in the key set instead. Either way the signature doesn't verify under the key set.)

| Sequence | Steps (evidence only) |
|---|---|
| s1 | attempt_response_lost · not_executed_statement (unverifiable) · retry_receipt |
| s2 | attempt_response_lost · original_receipt (unverifiable) · retry_receipt · original_receipt (verified) |
| s3 | attempt_response_lost · not_executed_statement (verified) · retry_receipt |
| s4 | attempt_response_lost · original_receipt (verified) · retry_receipt |
| s5 | attempt_response_lost · independent_attempt_receipt (call-b0, op-note) |

The step order follows AMEP's operation-state sequences at `c224e2e7`, which the mapping says match the fixture one for one. If a step here doesn't match the fixture's order, that is a mapping error, and it should be raised before the reveal.

## Credit

The sequences and the comparison design are Kevin Blackburn Jr.'s (AI Reality Check). The packets are synthetic, built with TEST keys only.
