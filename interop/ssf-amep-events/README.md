# SSF profile for AMEP events: strawman, draft 0

**Status:** a strawman for discussion in the OpenID Shared Signals WG, 29 December 2026. It is not a WG document, and every name and field below is open for the group to change. Govindaraj Palanisamy suggested a dedicated profile for AMEP events instead of carrying them in WISE. Today's WISE mapping stays in [`interop/ssf-wise`](../ssf-wise/) as the bridge for Receivers that think in workloads.

## Why its own profile

An AMEP verdict says whether one action stayed within the authority delegated for it: which grant, which rule, who is responsible. WISE events describe what happened to a workload, and the WISE editor has said that authority delegated from a person is out of scope for WISE ([openid/sharedsignals#344](https://github.com/openid/sharedsignals/issues/344)). So the grant-side meaning needs events of its own. None of this touches SSF 1.1 or CAEP.

## Wording

- A **grant** is any link in a delegation chain.
- The **principal mandate** is the root grant, the one the person or organisation signs at the top.

This profile uses "grant" and "authority" throughout, and "principal mandate" only where it means that root.

## Events

| Event type | Sent when | Members |
|---|---|---|
| `action-outside-authority` | AMEP's result for an action is `violated` | `rule` (AMEP invariant, e.g. `I6`), `rule_text`, `responsible` (`agent`, `host`, `issuer`, …), `action_time`, `evidence_ref`, and optionally `grant` (the digest of the grant chain the action was judged under) |
| `authority-check-unresolved` | AMEP's result is `unresolved`, **on streams that opt in only** (for example an auditor's) | `rule`, `need` (the evidence that is missing, e.g. `receipt`, `ordering`), `action_time`, `evidence_ref` |
| none | `preserved`; and `unresolved` on a default stream | |

Default streams stay silent on `unresolved` because most Receivers act on events, and "can't tell yet" should not trigger anything. An auditor does want to see where evidence is missing, so it can ask for it.

## Subjects

- `sub_id` is the agent, as a URI (for example `wimse://` or `spiffe://`), per SSF 1.0 §3.1.2.
- The person or organisation the agent acts for is a separate Subject Member, `principal` (SSF 1.0 §3.1.3), not part of `sub_id`. A Complex Subject holds one Subject Principal (§3.3.1), and the agent and the person are two principals. This follows where [openid/sharedsignals#372](https://github.com/openid/sharedsignals/issues/372) landed.

## Evidence

Every event carries `evidence_ref` ([openid/ssf-wise-profile#62](https://github.com/openid/ssf-wise-profile/issues/62), Tom Sato's shape): `type`, `uri`, `digest`. It points at the AMEP verdict record for the action, which names the evidence packet and the key set by SHA-256. A Receiver fetches it, checks the digest, and can re-run the check offline instead of trusting the Transmitter. The event never carries the evidence itself.

## Example

[`example-action-outside-authority.json`](example-action-outside-authority.json) shows the conformance case `middle-hop--a-call-under-the-revoked-hop-s-grandchild--after-the-revocation`: a call made after a grant above the agent was revoked. AMEP reads `violated` (I6), responsible `agent`. Its `evidence_ref` is the same as the published verdict record cited in [`interop/ssf-wise`](../ssf-wise/) (`records.jsonl` at `d1cfc55`), so it can be checked today. The payload is unsigned, and the principal and audience identifiers are examples. A real Transmitter signs it as a SET (SSF 1.0 §4.1).

## Open questions for the WG

1. The event names, and whether one event with an `outcome` member reads better than two.
2. Whether `rule` should carry AMEP's invariant ids, or a small registry of rule kinds that other evidence formats could use too.
3. How this sits beside Mandate Lifecycle Events, which signal a grant's lifecycle as it happens, while these report afterwards whether actions stayed inside it.
4. Whether `responsible` belongs in a shared event at all, or only in the evidence.
