# A packet template for GRASP

A short template for an AMEP 0.3 packet about one action of your own agent, written for GRASP (CodeTonight-SA/grasp#48). The key layout is already done: three keys with their roles, and the observer key split out from the agent's runtime. What's left is your agent's record.

| File | What it is |
|---|---|
| `packet.template.json` | The packet skeleton: a mandate, an interpretation, the agent's invocation, the effect receipt, and an optional approval. Every value you supply reads `FILL ...`, every signature `SIGN <kid>`, and every digest `COMPUTE ...`. |
| `keys.template.json` | The key set (spec 12.4, 12.5): `principal-key` (issuer, approver), `agent-runtime` (host, operator `org:codetonight-sa`) and `observer-key` (observer, under another operator). Only the public keys and two operators are left to fill. |
| `expected.json` | The self-check's expected result, committed before anything else here. |
| `fill.py` | The self-check: fills the template with the repository's TEST keys and runs both reference verifiers. |
| `example.filled.json`, `example.keys.json` | What `fill.py` writes: the filled, signed example and its key set. |

The example is fictional: an agent opens a pull request on a repository, and the forge it lands on signs the receipt. Use it as a worked reference, not as a starting point for real values.

## Why the receipt must come from a key other than your agent's

I10 (observer independence) asks that an effect of class `write_shared` or above was observed by a party other than the actor. Its receipt mustn't be signed by the key that signed the invocation, and where the key set names operators, the observer's key and the host's key must have different operators (spec 12.5, "Operators"). A receipt that only your agent's runtime signed shows what your agent says happened, so the verdict is `unresolved` (I10), not `preserved`. That's why the template puts the observer key under its own operator: pick an action whose result is recorded by the system it lands on, and have that system's key sign the receipt.

You can see the difference with the example. Set `observer-key`'s operator in `example.keys.json` to `org:codetonight-sa`, and both verifiers return `unresolved` (I10), "high-impact effect observed only by a key of the host's own operator".

## Fill it in, in this order

1. **Commit your expected result first.** Before you sign or run anything, write down what you expect the verdict to be (outcome, deciding invariant and, for `unresolved`, the gap), and commit it on its own, as `expected.json` here was. A result written after the run can't show the run was blind.
2. **Keys.** Each party makes its own Ed25519 key, with whatever key management it already uses, or with `amep-protocol keygen --kid KID --roles ROLES --out PREFIX`. Put each public key in `x` (64 lowercase hex digits), and set the two `FILL ... operator` values. The observer's operator must not be `org:codetonight-sa`. The key binding is out of band: a verifier gets each party's public key from that party (for example its `/.well-known/amep-keys.json`, spec 12.4), not from the packet, which names keys only by `kid`. Keep the `roles` as they are. Spec 12.5 refuses an object whose key doesn't hold a role allowed for its kind.
3. **The mandate.** Who authorized the agent (`principal`), which `actions` and `resources` it may touch, the highest effect class allowed (`ceiling`), and when the mandate expires (`exp`, integer seconds since the epoch).
4. **The interpretation.** The adapter, the code that maps your agent's tool call to AMEP's action and resource, and its version.
5. **The invocation.** Your agent's identifier (`actor`), the time of the call (`t`), and the declared action, resource and effect class. For I10 to apply, the class must be `write_shared` or above (spec 5.1.3).
6. **The receipt.** Who observed it (`observed_by`), the assurance level (`L1` to `L3`), and what was actually executed and when. Leave `invocation_digest` until the invocation is signed (step 8).
7. **The approval (optional).** If a person approved this exact action, fill in `presence` and `expiry`. If not, delete the `approvals` array and the invocation's `approval_ref`.
8. **Sign and compute, in this order:**
   1. the mandate with `principal-key`, then the interpretation and the invocation with `agent-runtime`;
   2. `invocation_digest`: the SHA-256 of the canonical form of the **signed** invocation, proof included (spec 5.14). It ties the receipt to this exact call, so it can't be presented for another packet's `i-1`;
   3. the receipt with `observer-key`;
   4. `effect_digest`, if you kept the approval: the SHA-256 of the canonical form of the receipt's `executed` body without `t` (spec 5.10). Then sign the approval with `principal-key`.

## Signing

Sign with the SDK and **version-2 proofs**. An AMEP 0.3 packet needs a version-2 proof on every object (spec 12.2). `amep-protocol sign` on the command line currently makes version-1 proofs, which a 0.3 packet refuses, so use the SDK directly:

```python
# from the AMEP repository root, with packages/python/src on sys.path
from amep_protocol import sdk
from amep_protocol.core import approval_digest, digest

key = sdk.Key.from_pem(open("observer.key.pem", "rb").read(), "observer-key", ["observer"])
signed = key.sign(obj, v=2)        # obj without its "proof"
digest(signed_invocation)          # invocation_digest
approval_digest(executed)          # effect_digest
```

In JavaScript, `Key.fromPem(pem, kid, roles).sign(obj, { v: 2 })` from `packages/js/src/node.mjs` does the same. `fill.py` is a complete example of the order above, with TEST keys.

## Check it

From the repository root, with both reference verifiers:

```
python3 -I packages/python/src/amep_protocol/cli.py verify packet.json --keys keys.json
node packages/js/bin/amep-protocol.mjs verify packet.json --keys keys.json
```

Each prints one line per invocation and the verdict, and exits 0 for `preserved`, 1 for `violated` and 2 for `unresolved`. `node verifier/typescript/amep_verifier.mjs --packet packet.json keys.json` gives the same lines.

And by hand, with no AMEP code, following [`spec/verify-by-hand.md`](../../spec/verify-by-hand.md):

```
OPENSSL=/opt/homebrew/bin/openssl tools/verify_by_hand.sh packet.json '.invocations[0]' keys.json
```

once for each signed object (`.mandates[0]`, `.interpretations[0]`, `.invocations[0]`, `.effects[0]`, `.approvals[0]`). On main, the script's `invocation_digest` step only finds the invocation when the packet sits under `.packet`, so check the receipt as `jq '{packet: .}' packet.json > wrapped.json` and `'.packet.effects[0]'`. This is fixed on the `fix-verify-by-hand` branch.

Signatures checked by hand show the evidence is genuine. The verdict also needs the claim algebra and invariants (spec 7 to 10), so the hand check goes beside the verifiers, not in place of them.

## The self-check

```
python3 -I interop/grasp-template/fill.py           # writes the example and checks both verifiers
python3 -I interop/grasp-template/fill.py --check   # rebuilds in memory and compares with the files
```

`expected.json` was committed before `fill.py` and the example existed. The first run matched it: `i-1` is `preserved` on both the Python and the JavaScript command-line tool. Every signed object in the example also verifies by hand.

## Limits

- The example uses fictional parties and the repository's deterministic TEST keys, derived from public labels. They protect nothing; never sign a real packet with them.
- The two reference verifiers share an author, so their agreement shows consistency, not independent review. GRASP's own checker is the independent one.
