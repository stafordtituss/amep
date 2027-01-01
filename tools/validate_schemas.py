"""Validates every conformance vector (and keys.json) against schemas/v0.2/*.json.

Uses a small built-in validator for the JSON Schema 2020-12 keywords the AMEP schemas use, so it runs with no
dependencies. If the `jsonschema` package is installed it is used as well, as an independent second check.
Run from the repo root: python3 -I tools/validate_schemas.py
"""
import json
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SDIR = os.path.join(ROOT, "schemas", "v0.2")
SCHEMAS = {f: json.load(open(os.path.join(SDIR, f), encoding="utf-8")) for f in os.listdir(SDIR) if f.endswith(".json")}
# Vectors that are deliberately not schema-valid (they test the verifier's handling of malformed input).
EXPECTED_INVALID = {"must-reject/restore--a-window-over-the-one-day-ceiling--malformed.json",
                    # v0.3.61 (spec 5.14.3): call_refs that is not a list
                    "must-reject/call-refs--call-refs-that-is-not-a-list--malformed.json",
                    "must-reject/malformed-timestamp.json",
                    # v0.3.59 (spec 5.12.16): a restore with no actions
                    "must-reject/restore--a-restore-member-with-no-actions--malformed.json",
                    # v0.3.57 (spec 5.12.14): an approval whose epoch is negative (a mutation guard)
                    "must-reject/epochs--an-approval-whose-epoch-is-negative--malformed---and-a-status-in-epoch-0-since-before-the-call.json",
                    # v0.3.51 (spec 5.12.14): a status state outside the vocabulary
                    "must-reject/suspension--a-status-whose-state-is-not-active--suspended-or-revoked--malformed.json",
                    # v0.3.48 (spec 5.10.4): an approval args_digest that is not a digest
                    "must-reject/approval-arguments--an-approval-args-digest-that-is-not-a-digest.json",
                    # v0.3.49 (spec 5.10.5): an approval_order other than witnessed
                    "must-reject/approval-order--an-approval-order-other-than-witnessed.json",
                    # v0.3.40: the fuzz witnesses (tools/diff_fuzz.py): one malformed record, packet member or claim set each
                    "must-reject/fuzz-witness--an-invocation-whose-declared-effect-is-missing.json",
                    "must-reject/fuzz-witness--a-receipt-whose-executed-effect-class-is-outside-the-vocabulary.json",
                    "must-reject/fuzz-witness--a-receipt-with-no-executed-effect-class--under-an-approval-listing-one-body-twice.json",
                    "must-reject/fuzz-witness--a-receipt-whose-executed-effect-class-is-outside-the-vocabulary--on-an-approval-used-in-an-earlier-packet.json",
                    "must-reject/fuzz-witness--a-receipt-whose-executed-body-is-a-string.json",
                    "must-reject/fuzz-witness--a-delegation-with-no-ceiling--under-a-revocation-whose-order-is-not-established.json",
                    "must-reject/fuzz-witness--a-delegation-whose-claims-are-a-string.json",
                    "must-reject/fuzz-witness--a-packet-whose-effects-member-is-a-number.json",
                    "must-reject/fuzz-witness--a-packet-whose-effects-member-is-a-string.json",
                    "must-reject/fuzz-witness--a-packet-whose-checkpoints-member-is-a-string.json",
                    "must-reject/fuzz-witness--a-packet-whose-invocation-is-a-string--not-an-object.json",
                    "must-reject/fuzz-witness--a-pre-execution-deny-that-names-no-invocation.json",
                    "must-reject/fuzz-witness--an-interpretation-whose-id-is-a-list.json",
                    "must-reject/fuzz-witness--an-invocation-with-no-id.json",
                    "must-reject/fuzz-witness--a-carried-state-record-whose-spent-is-null--at-the-height-of-the-held-head.json",
                    "must-reject/fuzz-witness--a-deny-on-a-fail-closed-host--for-an-invocation-whose-declared-is-a-number.json",
                    "must-reject/fuzz-witness--a-receipt-whose-released-data-flows-are-an-object.json",
                    "must-reject/fuzz-witness--an-independent-receipt-with-no-executed-action--on-a-call-mapped-from-a-provider-hint.json",
                    "must-reject/fuzz-witness--an-invocation-whose-id-is-a-list.json",
                    "positive/fuzz-witness--a-fail-closed-deny-whose-enforcement-is-a-string--the-call-reported-not-executed-by-an-independent-observer.json",
                    "must-reject/fuzz-witness--a-call-statement-whose-observer-is-an-object--on-a-rewrite-chain.json",
                    "must-reject/fuzz-witness--a-receipt-whose-invocation-is-an-object.json",
                    "must-reject/fuzz-witness--grants-on-the-delegation-and-audiences-on-the-mandate--in-an-unversioned-packet.json",
                    # Junseong Park's differential fuzz run (ossf/ai-ml-security#61): a record list, a target, a time, a
                    # grant's revocation or principal, or an id, of the wrong form
                    "must-reject/fuzz-witness--attenuations-whose-first-record-is-a-string.json",
                    "must-reject/fuzz-witness--issuance-policies-given-as-a-number.json",
                    "must-reject/fuzz-witness--reviews-given-as-a-number.json",
                    "must-reject/fuzz-witness--a-revocation-whose-target-is-an-object.json",
                    "must-reject/fuzz-witness--a-revocation-whose-target-is-the-empty-string.json",
                    "must-reject/fuzz-witness--a-revocation-on-the-chain-whose-time-is-not-a-time.json",
                    "must-reject/fuzz-witness--a-status-whose-target-is-an-object.json",
                    "must-reject/fuzz-witness--an-attenuation-whose-target-is-an-object.json",
                    "must-reject/fuzz-witness--a-mandate-whose-revocation-member-is-a-string.json",
                    "must-reject/fuzz-witness--a-mandate-whose-revocation-member-is-a-string--under-a-revocation-of-it.json",
                    "must-reject/fuzz-witness--a-mandate-whose-principal-is-a-list.json",
                    "must-reject/fuzz-witness--a-call-with-no-id--and-a-receipt-that-names-no-call.json",
                    "must-reject/fuzz-witness--a-malformed-status-whose-id-is-not-a-string.json",
                    "must-reject/fuzz-witness--a-revocation-whose-id-is-an-object--short-of-its-checkpoint-s-witness-quorum.json",
                    "must-reject/fuzz-witness--untrusted-content-in-lineage--from-a-receipt-whose-id-is-a-number.json",
                    # v0.3.38: a depth that is not an unsigned integer (spec 7.2)
                    "must-reject/delegation-with-a-negative-depth.json",
                    "must-reject/delegation-with-a-negative-depth--delegated-again-past-the-depth-0-stop.json",
                    "must-reject/mandate-with-a-negative-depth.json", "must-reject/delegation-with-a-fractional-depth.json",
                    "must-reject/delegation-with-a-depth-given-as-a-string.json",
                    "must-reject/delegation-with-a-depth-given-as-a-boolean.json",
                    # spec 5.3: a budget, ceiling, actions or purpose of the wrong form
                    "must-reject/delegation-with-a-budget-given-as-a-string.json", "must-reject/delegation-with-a-fractional-budget.json",
                    "must-reject/delegation-with-an-unknown-ceiling.json", "must-reject/delegation-with-actions-given-as-a-string.json",
                    "must-reject/delegation-with-a-purpose-given-as-a-number.json",
                    # v0.3.34: a result digest that is not a digest, an empty scheme list, a fractional retention period
                    "must-reject/results-received--a-result-digest-that-is-not-a-digest.json",
                    "must-reject/payee-binding--a-grant-whose-binding-requirement-is-malformed.json",
                    "must-reject/retention--a-grant-whose-retention-period-is-not-a-whole-number-of-seconds.json",
                    "must-reject/retention--a-retention-commitment-that-names-no-custodian.json",
                    # v0.3.33: an undefined effective time, a fractional precision, a witnessing time that is not a time,
                    # an unknown status source, and a grant requiring an unknown source
                    "must-reject/time-bounds--a-grant-names-an-effective-time-that-is-not-defined.json",
                    "must-reject/time-bounds--a-precision-that-is-not-a-whole-number-of-seconds--malformed.json",
                    "must-reject/time-bounds--a-witnessing-whose-time-is-not-a-time--malformed.json",
                    "must-reject/status-source--a-status-with-an-unknown-source.json",
                    "must-reject/status-source--a-grant-requiring-an-unknown-source.json",
                    # mutant witnesses (paper/eval/mutant-witnesses.json): one malformed member each
                    "must-reject/mutant-witness--a-call-statement-whose-dispatched-member-is-not-a-boolean.json",
                    "must-reject/mutant-witness--a-declared-purpose-that-is-an-empty-string.json",
                    "must-reject/mutant-witness--a-grant-that-requires-a-status-source-outside-the-vocabulary.json",
                    "must-reject/mutant-witness--a-mandate-s-audiences-given-as-one-string--not-an-array.json",
                    "must-reject/mutant-witness--a-receipt-whose-requested-name-is-an-empty-string.json",
                    "must-reject/mutant-witness--a-revocation-status-with-an-unknown-lookup-value--for-a-grant-that-requires-no-status.json",
                    "must-reject/mutant-witness--a-standing-status-from-a-source-outside-the-vocabulary.json",
                    "must-reject/mutant-witness--a-standing-status-that-is-neither-in-force-nor-ended.json",
                    "must-reject/mutant-witness--an-operation-that-is-an-empty-string.json",
                    # v0.3.42: an approval's max_total without a period, and shown_total without max_total or issued_at (spec 5.10.3)
                    "must-reject/approval-max-total--with-no-period.json",
                    "must-reject/approval-shown-total--without-issued-at--a13.json",
                    "must-reject/approval-shown-total--without-max-total.json",
                    # v0.3.41: an empty audiences list (spec 5.3: non-empty, as the schema's minItems 1)
                    "must-reject/mandate-with-an-empty-audiences-list.json",
                    "must-reject/delegation-with-an-empty-audiences-list.json",
                    # v0.3.12: a source that isn't an object naming a kid or an operator
                    "must-reject/a-receipt-whose-source-is-malformed.json",
                    # v0.3: malformed amounts and limits, and an unknown claim member, are schema-invalid by design
                    "must-reject/amount-in-exponent-form.json", "must-reject/amount-with-a-leading-zero.json",
                    "must-reject/amount-written-as-a-json-number.json", "must-reject/reserve-with-a-numeric-amount.json",
                    "must-reject/amount-with-40-integer-digits.json",
                    # a bare period_spent figure names no window (spec 5.9.2); verifiers accept it but never count it
                    "must-reject/observer-figure-that-names-no-window-does-not-count.json", "must-reject/negative-amount.json",
                    "must-reject/malformed-limit--period-without-per-period.json",
                    "must-reject/amep-0-3-claim-member-the-verifier-does-not-understand.json",
                    "positive/unversioned-packet-keeps-v0-2-handling-of-unknown-claim-members.json",
                    "must-reject/amep-0-3-limit-member-the-verifier-does-not-understand.json",
                    "must-reject/value-given-as-a-string-instead-of-an-object.json",
                    "must-reject/call-statement-with-an-unknown-disposition.json",
                    "must-reject/approval-with-an-unknown-spent-at.json",
                    "must-reject/revocation-status-with-an-unknown-lookup-value.json",
                    "must-reject/call-statement-with-a-negative-effect-count.json",
                    "must-reject/receipt-that-names-no-observer.json",
                    "must-reject/declared-scope-with-an-empty-list.json",
                    # v0.3: an operation approval must carry exactly one non-empty effect_digests list
                    "must-reject/operation-approval-that-also-has-effect-digest.json",
                    "must-reject/operation-approval-with-an-empty-list.json",
                    "must-reject/approval-with-neither-effect-digest-nor-effect-digests.json",
                    # v0.3: a max_value (a capped approval) goes only beside effect_digest
                    "must-reject/a-maximum-beside-effect-digests-is-malformed.json",
                    # v0.3: grants is exclusive with actions/resources and never empty; an unversioned packet that
                    # carries both keeps v0.2 handling in the verifier, but is not valid against the v0.3 schema
                    "must-reject/grants-beside-actions-and-resources.json", "must-reject/grants--an-empty-list.json",
                    "must-reject/unversioned-packet-with-grants.json",
                    # v0.3.25: a malformed timestamp or beacon (spec 5.12.8)
                    "must-reject/time--a-timestamp-with-a-negative-accuracy--malformed.json",
                    "must-reject/time--a-beacon-round-that-is-not-a-non-negative-integer--malformed.json",
                    # v0.3.26: a closure's vantage is egress or receiver (spec 5.16)
                    "must-reject/effect-closure--with-an-unknown-vantage.json",
                    # v0.3.28: a grant's class floor names a class that doesn't exist (spec 5.1.3.1)
                    "must-reject/effect-class--a-malformed-floor-on-a-grant.json",
                    # v0.3.28: an approval's revocation member with an unknown member (spec 5.10.2), and an empty content
                    # hash on a receipt (spec 5.9.4)
                    "must-reject/approval-withdrawal--an-approval-s-revocation-member-that-is-malformed.json",
                    "must-reject/integrity--a-content-hash-that-is-not-a-non-empty-string.json",
                    # v0.3.31: a declared value is exactly {amount, unit}, the amount a decimal string (spec 5.8.5)
                    "must-reject/requested-vs-executed--a-declared-value-written-as-a-json-number.json",
                    "must-reject/requested-vs-executed--a-declared-value-with-a-member-other-than-amount-and-unit.json",
                    # v0.3.32: a forwarding record or a grant's rewrite member that is malformed (spec 5.14.1)
                    "must-reject/rewrite-chain--a-forwarding-record-whose-hop-is-not-a-positive-integer.json",
                    "must-reject/rewrite-chain--a-forwarding-record-with-a-rewrite-class-outside-the-vocabulary.json",
                    "must-reject/rewrite-chain--a-grant-whose-rewrite-member-names-a-class-outside-the-vocabulary.json"}

def _no_dups(pairs):
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("duplicate member name")
    return dict(pairs)


TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def is_type(v, t):
    if t == "integer":   # JSON Schema 2020-12 (validation, 6.1.1): any number with a zero fractional part, so 1.0 too
        return (isinstance(v, int) or (isinstance(v, float) and v.is_integer())) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, TYPES[t])


def resolve(ref, doc):
    file, _, frag = ref.partition("#")
    target = SCHEMAS[file] if file else doc
    for part in [p for p in frag.split("/") if p]:
        target = target[part]
    return target, (SCHEMAS[file] if file else doc)


def validate(v, s, doc, path="$"):
    errs = []
    if "$ref" in s:
        sub, sub_doc = resolve(s["$ref"], doc)
        errs += validate(v, sub, sub_doc, path)
    if "type" in s and not is_type(v, s["type"]):
        return errs + [f"{path}: expected {s['type']}"]
    if "const" in s and v != s["const"]:
        errs.append(f"{path}: expected {s['const']!r}")
    if "enum" in s and v not in s["enum"]:
        errs.append(f"{path}: {v!r} not in {s['enum']}")
    if "anyOf" in s and not any(not validate(v, alt, doc, path) for alt in s["anyOf"]):
        errs.append(f"{path}: matches none of anyOf")
    if "oneOf" in s and sum(1 for alt in s["oneOf"] if not validate(v, alt, doc, path)) != 1:
        errs.append(f"{path}: does not match exactly one of oneOf")
    if isinstance(v, str):
        if "pattern" in s and not re.search(s["pattern"], v):
            errs.append(f"{path}: {v!r} does not match {s['pattern']}")
        if len(v) < s.get("minLength", 0):
            errs.append(f"{path}: too short")
        if "maxLength" in s and len(v) > s["maxLength"]:
            errs.append(f"{path}: too long")
    # Every bound keyword the schemas use is checked here: one left out lets a vector over it pass this validator
    # while jsonschema refuses it, as `maximum` did until v0.3.59 (restore's one-day window ceiling).
    if is_type(v, "number"):
        if "minimum" in s and v < s["minimum"]:
            errs.append(f"{path}: below minimum")
        if "maximum" in s and v > s["maximum"]:
            errs.append(f"{path}: above maximum")
        if "exclusiveMinimum" in s and v <= s["exclusiveMinimum"]:
            errs.append(f"{path}: not above exclusiveMinimum")
        if "exclusiveMaximum" in s and v >= s["exclusiveMaximum"]:
            errs.append(f"{path}: not below exclusiveMaximum")
    if isinstance(v, list):
        if len(v) < s.get("minItems", 0):
            errs.append(f"{path}: too few items")
        if "maxItems" in s and len(v) > s["maxItems"]:
            errs.append(f"{path}: too many items")
        if "items" in s:
            for i, x in enumerate(v):
                errs += validate(x, s["items"], doc, f"{path}[{i}]")
    if isinstance(v, dict):
        for r in s.get("required", []):
            if r not in v:
                errs.append(f"{path}: missing {r}")
        for k, deps in s.get("dependentRequired", {}).items():
            if k in v:
                errs += [f"{path}: {k} requires {d}" for d in deps if d not in v]
        if len(v) < s.get("minProperties", 0):
            errs.append(f"{path}: too few members")
        props, pats = s.get("properties", {}), s.get("patternProperties", {})
        for k, x in v.items():
            if k in props:
                errs += validate(x, props[k], doc, f"{path}.{k}")
                continue
            matched = [p for p in pats if re.search(p, k)]
            for p in matched:
                errs += validate(x, pats[p], doc, f"{path}.{k}")
            if not matched and "additionalProperties" in s:
                ap = s["additionalProperties"]
                if ap is False:
                    errs.append(f"{path}: unexpected member {k!r}")
                elif isinstance(ap, dict):
                    errs += validate(x, ap, doc, f"{path}.{k}")
    return errs


def library_validators():
    """The independent `jsonschema` library (Draft 2020-12), if installed: returns (packet_validator, keyset_validator)."""
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
    except ImportError:
        return None
    registry = Registry().with_resources([(s["$id"], Resource.from_contents(s)) for s in SCHEMAS.values()])
    return (Draft202012Validator(SCHEMAS["packet.json"], registry=registry),
            Draft202012Validator(SCHEMAS["keyset.json"], registry=registry))


def main():
    bad = 0
    lib = library_validators()
    keys = json.load(open(os.path.join(ROOT, "vectors", "keys.json"), encoding="utf-8"))
    for e in validate(keys, SCHEMAS["keyset.json"], SCHEMAS["keyset.json"]):
        print("keys.json:", e); bad += 1
    if lib:
        for e in lib[1].iter_errors(keys):
            print("keys.json (jsonschema):", e.message); bad += 1
    n = 0
    for sub in ("positive", "must-reject"):
        for f in sorted(os.listdir(os.path.join(ROOT, "vectors", sub))):
            if not f.endswith(".json"):
                continue
            n += 1
            name = f"{sub}/{f}"
            doc = json.load(open(os.path.join(ROOT, "vectors", sub, f), encoding="utf-8"))
            if "packet_text" in doc:   # text vectors test the parser; validate those whose text parses
                try:
                    packet = json.loads(doc["packet_text"], object_pairs_hook=_no_dups)
                except ValueError:
                    continue
            else:
                packet = doc["packet"]
            errs = validate(packet, SCHEMAS["packet.json"], SCHEMAS["packet.json"])
            lib_errs = [e.message for e in lib[0].iter_errors(packet)] if lib else None
            if lib is not None and bool(errs) != bool(lib_errs):   # the two validators must agree on every vector
                bad += 1
                print(f"{name}: validators disagree (built-in: {errs[:2]}, jsonschema: {lib_errs[:2]})")
                continue
            if name in EXPECTED_INVALID:
                if not errs:
                    print(f"{name}: expected schema errors, found none"); bad += 1
            elif errs:
                bad += 1
                print(name, *errs[:5], sep="\n  ")
    which = "built-in validator and jsonschema (agreeing)" if lib else "built-in validator only (`jsonschema` not installed)"
    print(f"schema check: {n - bad}/{n} vectors as expected ({len(EXPECTED_INVALID)} deliberately invalid), keys.json checked; {which}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
