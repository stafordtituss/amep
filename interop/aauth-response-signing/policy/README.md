# Section 7 policy decisions for 10a/10b, in two engines

The chain fixtures have expected results and two checkers, but the section 7 authorization in 10a/10b is free-form
`policy` input. This folder makes it a fixture artifact: an input document per case, a policy per case in OPA
(Rego v1) and Cedar, and the decision each engine must return.

```
python3 -I check_policy.py                 # needs `opa` on PATH and `pip install cedarpy`
python3 -I check_policy.py --skip-missing  # run whichever engines are installed
```

**Committed before the run.** `expected.json` and `inputs/` were committed before any policy or code (commit
`5975379`; `expected.json` SHA-256 `0018efba13609c2cd23f27f215c9f8c9048c2d6d2d1379279d51074c34e18ecb`). The first run
matched all 8 checks.

| Case | Policy | Input (same in both) | OPA (Rego v1) | Cedar | Outcome (`../expected.json`) |
|---|---|---|---|---|---|
| 10a | `gw-1` may redact `/card` | `gw-1`, `redact`, `/card` | `Permit`, rule `r1` | `Allow`, rule `r1` | permit |
| 10b | `gw-1` may redact `/total` | `gw-1`, `redact`, `/card` | `NotApplicable`, no rule | `Deny`, no determining policy | refuse, `redaction_not_authorized` |

For each case, `check_policy.py`:

1. Derives the input from the fixture and requires it to equal `inputs/<case>.json`. The subject is the keyid of the
   signer named in the `redaction` entry (label `gw`, keyid `gw-1` in `signature-input`), the action is that signer's
   declared class (`mod=redact` in `aauth-received-digest`), and the field is the `redaction` entry's field.
2. Requires the outcome in `expected.json` to agree with the folder's `../expected.json`.
3. Evaluates `<case>/aauth_<case>.rego` with `opa eval` and `<case>/aauth_<case>.cedar` with cedarpy, and compares the
   decision and the rules that decided it.

As a negative control, changing 10a's policy to `/total` makes both engine checks fail, and nothing else.

**"Not authorized" apart from "prohibited".** 10b is refused because no authorization covers the redaction, not
because a rule forbids it. Both engines keep that visible. OPA returns `NotApplicable`, not `Deny`. Cedar returns
`Deny` with no determining policy, while an explicit `forbid` would be named as the determining policy. That is the
split proposed under "Outcome words": `refusal: not_applicable` in `expected.json` records which kind 10b is. No
fixture has an explicit prohibition yet.

**Limits.** The field comes from the `redaction` entry, which is case input, as in 10a/10b themselves. So these
policies decide whether a declared redaction was authorized, not whether the declaration is true. 10c–10e and the
field-digest cases derive or prove the changed fields. The same policies would take those fields unchanged: only the
input's `resource.field` changes.

## How the policies were made

Each policy is generated, not edited by hand. `<case>/policy.txt` holds one English sentence, and
[Raivana](https://github.com/michaelcgood/raivana) (Apache-2.0, offline rules engine, no network) compiles it to Rego
and Cedar with the vocabulary in `aauth-dictionary.yaml`. Disclosure: I co-author Raivana. The checker does not need
it, since the committed `.rego` and `.cedar` files are what the engines run.

```
raivana translate -f 10a/policy.txt --engine rules --dictionary aauth-dictionary.yaml --policy-id aauth_10a -o out-10a
raivana translate -f 10b/policy.txt --engine rules --dictionary aauth-dictionary.yaml --policy-id aauth_10b -o out-10b
```

Only the `.rego` and `.cedar` outputs are kept. The vocabulary maps "the first gateway" to `id = gw-1`, because the
current tokenizer reads a literal `gw-1` in a sentence as a role, which would authorize every intermediary. Both
generated policies pass `opa check --strict`, `opa fmt` and `regal lint`. Raivana's differential check
(`raivana verify -n 300`) agrees on 300 of 300 random requests for each case, in both Cedar and Rego.
