"""Builds schemas/v0.2/*.json (JSON Schema 2020-12) from one definition, matching spec/amep-v0.2.md section 5.
Run from the repo root: python3 -I tools/build_schemas.py schemas/v0.2   (then: python3 -I tools/validate_schemas.py)"""
import json
import os
import sys

out = sys.argv[1]
BASE = "https://amep.example/schemas/v0.2/"
EXT = {"^x-": {}, "\\.": {}}  # extension members: x- prefix or reverse-DNS (spec 16)
C = "common.json#/$defs/"


def obj(title, desc, required, props, kind=None):
    if kind:
        props = {"kind": {"const": kind}, **props}
        required = ["kind", *required]
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": BASE + title + ".json", "title": title,
            "description": desc, "type": "object", "required": required, "properties": props,
            "patternProperties": EXT, "additionalProperties": False}


ref = lambda n: {"$ref": C + n}
schemas = {}
schemas["common"] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "$id": BASE + "common.json", "title": "common",
    "description": "Shared AMEP v0.2 types (spec 5.1, 5.3, 5.9).",
    "$defs": {
        "ref": {"type": "string", "minLength": 1},
        "time": {"description": "Seconds since the Unix epoch, or an RFC 3339 date-time with offset (spec 5.1.1).",
                 "anyOf": [{"type": "number"},
                           {"type": "string", "pattern": "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,3})?(Z|[+-]\\d{2}:\\d{2})$"}]},
        "effect_class": {"enum": ["read", "write_local", "write_shared", "external_send", "destructive", "financial"]},
        "assurance": {"enum": ["L0", "L1", "L2", "L3"]},
        "data_flow": {"type": "string", "pattern": "^[a-z_]+->[a-z_]+$"},
        "proof": {"type": "object", "required": ["alg", "kid", "sig"], "additionalProperties": False,
                  "properties": {"alg": {"enum": ["Ed25519", "ES256"]}, "kid": {"type": "string", "minLength": 1},
                                 "sig": {"type": "string", "minLength": 1}, "timestamp_token": {"type": "string"},
                                 "v": {"description": "Proof version (spec 12.2). Absent or 1: signs canon(object); 2: the domain-separated input. AMEP 0.3 packets require 2.",
                                       "enum": [1, 2]}}},
        "amount": {"description": "Exact decimal string (spec 5.9.2): no sign, exponent or leading zeros; at most 18 decimals.",
                   "type": "string", "pattern": "^(0|[1-9][0-9]{0,38})(\\.[0-9]{1,18})?$"},
        "unit": {"description": "Unit of a quantity: iso4217:EUR, caip19:<CAIP-19 id>, count:records, bytes:... (spec 5.9.2).",
                 "type": "string", "pattern": "^[a-z][a-z0-9-]{0,31}:[!-~]{1,128}$"},
        "source": {"type": "object", "minProperties": 1, "additionalProperties": False,
                   "description": "spec 12.5.1 (v0.3.12): the collector the record was made from, by key id, operator or both",
                   "properties": {"kid": {"type": "string", "minLength": 1}, "operator": {"type": "string", "minLength": 1}}},
        "value": {"type": "object", "required": ["amount", "unit"], "additionalProperties": False, "patternProperties": EXT,
                  "properties": {"amount": {"$ref": "#/$defs/amount"}, "unit": {"$ref": "#/$defs/unit"},
                                 "period_spent": {"description": "The observer's own totals, keyed by period length in seconds, each for the window starting at `from` (spec 5.9.2).",
                                                  "type": "object", "additionalProperties": False,
                                                  "patternProperties": {"^[1-9][0-9]{0,15}$": {
                                                      "type": "object", "required": ["from", "total"], "additionalProperties": False,
                                                      "properties": {"from": {"$ref": "#/$defs/time"}, "total": {"$ref": "#/$defs/amount"}}}}}}},
        "limit": {"type": "object", "required": ["unit"], "additionalProperties": False, "patternProperties": EXT,
                  "dependentRequired": {"per_period": ["period"], "period": ["per_period"]},
                  "properties": {"unit": {"$ref": "#/$defs/unit"}, "per_effect": {"$ref": "#/$defs/amount"}, "per_call": {"$ref": "#/$defs/amount"},
                                 "counted_by": {"description": "The observer whose period totals cover all of this node's spending in the unit (spec 7.6).", "type": "string", "minLength": 1},
                                 "per_period": {"$ref": "#/$defs/amount"}, "period": {"type": "integer", "minimum": 1},
                                 "actions": {"type": "array", "items": {"type": "string"}}}},
        "claims": {"type": "object", "required": ["ceiling", "exp"], "additionalProperties": False,
                   "patternProperties": EXT,
                   # authority is either one product (actions x resources) or, in v0.3, a union of grants (spec 5.3)
                   "oneOf": [{"required": ["actions", "resources"]}, {"required": ["grants"]}],
                   "properties": {"actions": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                                  "resources": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                                  "grants": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False,
                                             "required": ["actions", "resources"],
                                             "properties": {"actions": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                                                            "resources": {"type": "array", "items": {"type": "string"}, "minItems": 1}}}},
                                  "data": {"type": "array", "items": {"$ref": "#/$defs/data_flow"}},
                                  "ceiling": {"$ref": "#/$defs/effect_class"},
                                  "exp": {"$ref": "#/$defs/time"}, "nbf": {"$ref": "#/$defs/time"},
                                  "purpose": {"type": "string"},
                                  "deny_actions": {"type": "array", "items": {"type": "string"}},
                                  "deny_resources": {"type": "array", "items": {"type": "string"}},
                                  "depth": {"type": "integer", "minimum": 0}, "budget": {"type": "integer", "minimum": 0},
                                  "limits": {"type": "array", "minItems": 1, "items": {"$ref": "#/$defs/limit"}},
                                  "audiences": {"description": "Services the authority may be exercised at; absent means any (spec 5.3, v0.3.2).",
                                                "type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                                  "approval_order": {"description": "witnessed: an approval counts only where a party other than the approver shows it existed before the call (spec 5.10.5, v0.3.49).", "const": "witnessed"},
                                  "epoch_bound": {"description": "Approvals under this grant must say the epoch they were given in (spec 5.12.14, v0.3.57).", "type": "boolean"},
                                  "restore": {"description": "After a revocation, authority to undo what this grant did before it, and only that (spec 5.12.16, v0.3.59).",
                                              "type": "object", "required": ["actions", "window"], "additionalProperties": False,
                                              "properties": {"actions": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                                                             "resources": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                                                             "window": {"type": "number", "exclusiveMinimum": 0, "maximum": 86400},
                                                             "targets": {"type": "array", "minItems": 1, "items": {
                                                                 "type": "object", "required": ["resources", "window"], "additionalProperties": False,
                                                                 "properties": {"resources": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                                                                                "window": {"type": "number", "exclusiveMinimum": 0, "maximum": 86400}}}}}}}},
        "declared": {"type": "object", "required": ["action", "resource", "effect"], "additionalProperties": False,
                     "properties": {"action": {"type": "string"}, "resource": {"type": "string"}, "effect": {"$ref": "#/$defs/effect_class"},
                                    "scope": {"description": "For a call whose effects are not known in advance: the actions and resources its effects may have (spec 5.8, v0.3.3).",
                                              "type": "object", "required": ["actions", "resources"], "additionalProperties": False,
                                              "properties": {"actions": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                                                             "resources": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}}},
                                    "purpose": {"description": "The purpose the call acts for, checked against the claims' purpose (spec 5.8.3, v0.3.6).",
                                                "type": "string", "minLength": 1},
                                    "reach": {"description": "The systems the call may touch, as audience patterns; part of the declaration (spec 5.16, v0.3.26). "
                                                             "v0.3.62: an entry may be {audience, paths}, the write paths the call can write through into that system.",
                                              "type": "array", "minItems": 1, "items": ref("system")},
                                    "value": {"description": "The value the call asks its effect to move, compared with the executed value (spec 5.8.5, v0.3.31).",
                                              "type": "object", "required": ["amount", "unit"], "additionalProperties": False,
                                              "properties": {"amount": {"$ref": "#/$defs/amount"}, "unit": {"$ref": "#/$defs/unit"}}}}},
        "executed_body": {"type": "object", "required": ["action", "resource", "effect", "t"], "additionalProperties": False,
                          "patternProperties": EXT,
                          "properties": {"action": {"type": "string"}, "resource": {"type": "string"},
                                         "effect": {"$ref": "#/$defs/effect_class"},
                                         "released": {"type": "array", "items": {"$ref": "#/$defs/data_flow"}},
                                         "reversible": {"type": "boolean"}, "t": {"$ref": "#/$defs/time"},
                                         "accessed": {"type": "array", "items": {"type": "string", "pattern": "^[a-z_]+$"}},
                                         "recipient": {"type": "string", "pattern": "^[a-z_]+$"},
                                         "value": {"$ref": "#/$defs/value"},
                                         "audience": {"description": "The service the effect was sent to (spec 5.3, v0.3.2).",
                                                      "type": "string", "minLength": 1},
                                         "purpose": {"description": "The purpose the effect was carried out for, where the receipt knows it (spec 5.8.3, v0.3.6).",
                                                     "type": "string", "minLength": 1},
                                         "integrity": {"description": "Whether the content the effect returned to the caller is trusted, as the observer labels it (spec 5.9.4, v0.3.28).",
                                                       "enum": ["trusted", "untrusted"]},
                                         "content_hash": {"description": "Digest of the content the effect returned, to match a finding (spec 5.9.4, v0.3.28).", "type": "string", "minLength": 1},
                                         "requested": {"description": "The resource the call named, where the observer resolved it to the one in resource, for example through a link (spec 5.9.3, v0.3.17).",
                                                       "type": "string", "minLength": 1}}},
        "token": {"description": "Source token of a mandate or delegation (spec/profiles/). value only for expired or holder-bound tokens.",
                  "type": "object", "required": ["format", "digest"], "additionalProperties": False,
                  "properties": {"format": {"enum": ["biscuit", "macaroon", "ucan", "vaid"]}, "block": {"type": "integer", "minimum": 0},
                                 "digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"}, "value": {"type": "string"}}},
        "enforcement": {"type": "object", "required": ["pep", "fail_mode"], "additionalProperties": False,
                        "properties": {"pep": {"type": "string"}, "fail_mode": {"enum": ["closed", "open", "unknown"]},
                                       "host_supports": {"type": "array", "items": {"enum": ["ask", "deny", "rewrite_input", "replace_output"]}},
                                       "encoded_as": {"type": "string"},
                                       "applied": {"enum": ["confirmed", "not_observed", "contradicted"]}}},
    },
}
# The revocation member of a grant: a mandate or a delegation (spec 5.12, 5.12.1, 5.12.5 to 5.12.7).
GRANT_REVOCATION = {"type": "object", "additionalProperties": False, "minProperties": 1,
                    "properties": {"status_ref": {"type": "string"},
                                   "window": {"description": "Propagation window in seconds (spec 5.12.1).", "type": "number", "minimum": 0},
                                   "log": {"description": "The revocation log whose order decides when a revocation of this grant takes effect (spec 5.12.7, v0.3.24).", "type": "string"},
                                   "max_lag": {"description": "How many entries the call's checkpoint may trail the effect's (spec 5.12.7, v0.3.24).", "type": "integer", "minimum": 0},
                                   "staple": {"description": "The gate must staple a valid signed status of this grant (spec 5.12.6, v0.3.24).", "type": "boolean"},
                                   "effective": {"description": "When a revocation of this grant takes effect: its stated time, its registration in a log, or a witness quorum having seen it (spec 5.12.11, v0.3.33).", "enum": ["issued", "registered", "witnessed"]},
                                   "trust_post_view": {"description": "Accept a checkpoint an effect receipt cites as its signer's latest view, named in the basis (spec 5.12.7, v0.3.33).", "type": "boolean"},
                                   "status_source": {"description": "The weakest source a status may come from to clear an action (spec 5.12.12, v0.3.33).", "enum": ["cache", "statement", "log"]},
                                   "by": {"description": "Keys or groups with standing to revoke or to vouch for this grant (spec 5.12.5, v0.3.23).", "oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]}}}
# spec 5.14.1 (v0.3.32): who may rewrite a call's arguments in transit, per rewrite class
GRANT_REWRITE = {"description": "Hops that may rewrite the arguments of calls under this grant, by key (by) or operator, per rewrite class (spec 5.14.1, v0.3.32).",
                 "type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False, "required": ["rules"],
                 "anyOf": [{"required": ["by"]}, {"required": ["operator"]}],
                 "properties": {"rules": {"type": "array", "minItems": 1, "uniqueItems": True, "items": {"enum": ["redact", "narrow"]}},
                                "by": {"oneOf": [{"type": "string", "minLength": 1}, {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}]},
                                "operator": {"oneOf": [{"type": "string", "minLength": 1}, {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}]}}}}
schemas["mandate"] = obj("mandate", "PrincipalMandate (spec 5.4). Signed by a key with role issuer.", ["id", "principal", "claims"], {
    "id": ref("ref"), "principal": {"type": "string"}, "issuer": {"type": "string"}, "subject_agent": {"type": "string"},
    "claims": ref("claims"),
    "revocation": GRANT_REVOCATION,
    "payee_binding": {"description": "A payment's payee must be bound to an identity by an independent source, in one of these schemes if given (spec 8.3, v0.3.34).", "type": "object", "additionalProperties": False, "properties": {"schemes": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}}},
    "retention": {"description": "Each effect's evidence must be committed to for this long, in seconds (spec 10.9, v0.3.34).", "type": "object", "additionalProperties": False, "required": ["for"], "properties": {"for": {"type": "integer", "minimum": 1, "maximum": 3155760000}}},
    "standing": {"description": "Where the principal's standing to grant can be checked (spec 5.12.4, v0.3.18).", "type": "object",
                 "additionalProperties": False, "required": ["status_ref"], "properties": {"status_ref": {"type": "string"}, "by": {"description": "Keys or groups with standing to revoke or to vouch for this grant (spec 5.12.5, v0.3.23).", "oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]}}},
    "issued_at": {"description": "The issuer's claimed time of signing (spec 12.4, v0.3.22): places the grant in its key's validity interval.", "$ref": C + "time"},
    "reviewed_by": {"description": "The reviews its issuer relied on, by digest, under the organisation's issuance policy (spec 5.4.1, v0.3.51). AMEP 0.3 only.", "type": "array", "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"}},
    "gate": {"description": "This grant is exercised only through a gate (spec 5.13.2, v0.3.24).", "type": "object", "additionalProperties": False,
             "required": ["required"], "properties": {"required": {"type": "boolean"}, "policy_digest": {"type": "string"}}},
    "closure": {"description": "Calls under this grant need an effect closure to be preserved (spec 5.16, v0.3.26).", "type": "object",
                "additionalProperties": False, "required": ["required"], "properties": {"required": {"type": "boolean"},
                "window": {"description": "The closure must also be sealed in a segment of its observer's egress log (spec 5.16.1, v0.3.27).", "type": "boolean"}}},
    "state": {"description": "The carried state of calls under this grant is the named stream's signed state (spec 10.7.1, v0.3.26).", "type": "object",
              "additionalProperties": False, "required": ["stream"], "properties": {"stream": {"type": "string", "minLength": 1},
              "log": {"description": "The log the stream's records are kept in, each at the index equal to its height (spec 10.7.2, v0.3.27).", "type": "string", "minLength": 1}}},
    "floors": {"description": "The lowest effect class each action can have, beside the registry's (spec 5.1.3.1, v0.3.28).", "type": "array", "minItems": 1,
               "items": {"type": "object", "additionalProperties": False, "required": ["actions", "effect"],
                         "properties": {"actions": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}, "effect": {"$ref": C + "effect_class"}}}},
    "approval": {"description": "Keys with standing to approve, and to withdraw an approval of, calls under this grant (spec 5.10.1, v0.3.28).", "type": "object",
                 "additionalProperties": False, "required": ["by"], "properties": {"by": {"oneOf": [{"type": "string", "minLength": 1}, {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}]}}},
    "influence": {"description": "Calls under this grant must name all the untrusted content they were given (spec 5.9.4, v0.3.28).", "type": "object",
                  "additionalProperties": False, "required": ["required"], "properties": {"required": {"type": "boolean"}}},
    "rewrite": GRANT_REWRITE,
    "token": ref("token"), "proof": ref("proof")}, "mandate")
schemas["delegation"] = obj("delegation", "Delegation (spec 5.5). Signed by a key with role issuer or host.", ["id", "parent", "claims"], {
    "id": ref("ref"), "parent": ref("ref"), "delegate": {"type": "string"}, "claims": ref("claims"),
    "revocation": GRANT_REVOCATION,
    "payee_binding": {"description": "A payment's payee must be bound to an identity by an independent source, in one of these schemes if given (spec 8.3, v0.3.34).", "type": "object", "additionalProperties": False, "properties": {"schemes": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}}},
    "retention": {"description": "Each effect's evidence must be committed to for this long, in seconds (spec 10.9, v0.3.34).", "type": "object", "additionalProperties": False, "required": ["for"], "properties": {"for": {"type": "integer", "minimum": 1, "maximum": 3155760000}}},
    "issued_at": {"description": "The issuer's claimed time of signing (spec 12.4, v0.3.22).", "$ref": C + "time"},
    "gate": {"description": "This grant is exercised only through a gate (spec 5.13.2, v0.3.24).", "type": "object", "additionalProperties": False,
             "required": ["required"], "properties": {"required": {"type": "boolean"}, "policy_digest": {"type": "string"}}},
    "parent_digest": {"description": "Digest of the exact parent grant (spec 12.4.1, v0.3.22): a citation that it existed.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "closure": {"description": "Calls under this grant need an effect closure to be preserved (spec 5.16, v0.3.26).", "type": "object",
                "additionalProperties": False, "required": ["required"], "properties": {"required": {"type": "boolean"},
                "window": {"description": "The closure must also be sealed in a segment of its observer's egress log (spec 5.16.1, v0.3.27).", "type": "boolean"}}},
    "state": {"description": "The carried state of calls under this grant is the named stream's signed state (spec 10.7.1, v0.3.26).", "type": "object",
              "additionalProperties": False, "required": ["stream"], "properties": {"stream": {"type": "string", "minLength": 1},
              "log": {"description": "The log the stream's records are kept in, each at the index equal to its height (spec 10.7.2, v0.3.27).", "type": "string", "minLength": 1}}},
    "floors": {"description": "The lowest effect class each action can have, beside the registry's (spec 5.1.3.1, v0.3.28).", "type": "array", "minItems": 1,
               "items": {"type": "object", "additionalProperties": False, "required": ["actions", "effect"],
                         "properties": {"actions": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}, "effect": {"$ref": C + "effect_class"}}}},
    "approval": {"description": "Keys with standing to approve, and to withdraw an approval of, calls under this grant (spec 5.10.1, v0.3.28).", "type": "object",
                 "additionalProperties": False, "required": ["by"], "properties": {"by": {"oneOf": [{"type": "string", "minLength": 1}, {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}]}}},
    "influence": {"description": "Calls under this grant must name all the untrusted content they were given (spec 5.9.4, v0.3.28).", "type": "object",
                  "additionalProperties": False, "required": ["required"], "properties": {"required": {"type": "boolean"}}},
    "rewrite": GRANT_REWRITE,
    "token": ref("token"), "proof": ref("proof")}, "delegation")
schemas["intent"] = obj("intent", "IntentCertificate (spec 5.6).", ["id", "claims"], {
    "id": ref("ref"), "prompt_ref": ref("ref"), "claims": ref("claims"),
    "derivation": {"enum": ["template", "judge", "confirmed"]}, "proof": ref("proof")}, "intent")
schemas["interpretation"] = obj("interpretation", "AdapterInterpretation (spec 5.7). Signed by role host.", ["id", "source", "adapter", "version"], {
    "id": ref("ref"), "source": {"enum": ["curated", "customer", "provider_hint", "judge", "none"]},
    "adapter": {"type": "string"}, "version": {"type": "string"}, "integrity_hash": {"type": "string"}, "proof": ref("proof")}, "interpretation")
schemas["invocation"] = obj("invocation", "Invocation (spec 5.8). Signed by role host.", ["id", "authority_ref", "interpretation_ref", "t", "declared"], {
    "id": ref("ref"), "authority_ref": ref("ref"), "interpretation_ref": ref("ref"), "intent_ref": ref("ref"), "approval_ref": ref("ref"),
    "reverses": {"description": "The effect this call, or this receipt, puts back after a revocation, as its grant's restore allows (spec 5.12.16, v0.3.59).", "$ref": C + "ref"},
    "call_refs": {"description": "Identifiers the executing party may use for the call (on an invocation), or that its observer signed for it (on a receipt or a call statement), each <rule>:<value> (spec 5.14.3, v0.3.61).", "type": "array", "minItems": 1, "uniqueItems": True, "items": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}:[\\s\\S]+$"}},
    "t": ref("time"), "actor": {"type": "string"}, "declared": ref("declared"), "mediated": ref("executed_body"),
    "influenced_by": {"type": "array", "items": ref("ref")}, "principal_confirmed": {"type": "boolean"},
    "derived_from": {"type": "array", "items": ref("ref")},
    "results_received": {"description": "For each earlier invocation whose result the agent acted on, the digest of that result as the host received it (spec 5.14.2, v0.3.34).", "type": "object", "minProperties": 1, "additionalProperties": {"type": "string", "pattern": "^[0-9a-f]{64}$"}},
    "budget_spent": {"type": "integer", "minimum": 0},
    "args_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "args_unbound": {"description": "The arguments hold a number outside the I-JSON range, so no args_digest is given (spec 5.10.4, v0.3.48).", "const": True},
    "seq": {"description": "The host's position for this call in its session, correlation.session_ref (spec 10.2.1, v0.3.28).", "type": "integer", "minimum": 0},
    "approval_digest": {"description": "Digest of the exact approval the call relies on (spec 5.10, v0.3.28): the host's commitment, and a citation that it existed.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "pre_checkpoint": {"description": "Digest of the revocation-log checkpoint seen before executing (spec 5.12.7, v0.3.24).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "fresh": {"description": "Digest of a beacon round or timestamp this record commits to: it was made no earlier than that time (spec 5.12.8, v0.3.25).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "authority_digest": {"description": "Digest of the exact grant the call relies on (spec 12.4.1, v0.3.22): a citation that it existed.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "actor_proof": {"description": "The acting agent's own signature over the invocation (spec 5.8.4, v0.3.13).", "$ref": C + "proof"},
    "operation": {"description": "The logical operation this call attempts, the same on every attempt (spec 5.8.1, v0.3.2).",
                  "type": "string", "minLength": 1, "maxLength": 256},
    "reserve": {"description": "The most this call can move in the unit (spec 5.8, 7.6 rule 6; v0.3).", "type": "object",
                "required": ["amount", "unit"], "additionalProperties": False,
                "properties": {"amount": ref("amount"), "unit": ref("unit")}},
    "correlation": {"type": "object", "additionalProperties": False, "properties": {k: {"type": "string"} for k in ("session_ref", "prompt_ref", "tool_use_ref", "traceparent")}},
    "proof": ref("proof")}, "invocation")
schemas["effect"] = obj("effect", "ExecutedEffectReceipt (spec 5.9). Signed by role observer.", ["id", "invocation", "observed_by", "assurance", "executed"], {
    "id": ref("ref"), "invocation": ref("ref"), "observed_by": {"type": "string"}, "assurance": ref("assurance"),
    "reverses": {"description": "The effect this call, or this receipt, puts back after a revocation, as its grant's restore allows (spec 5.12.16, v0.3.59).", "$ref": C + "ref"},
    "target_state": {"description": "Digests of the target's state before and after this effect, so a reversal can be checked against the state it puts back (spec 5.12.16, v0.3.59).",
                     "type": "object", "additionalProperties": False, "properties": {"before": {"type": "string", "minLength": 1}, "after": {"type": "string", "minLength": 1}}},
    "restore_window": {"description": "Seconds after this effect within which it may be reversed under the grant's restore (spec 5.12.16, v0.3.59).",
                       "type": "number", "exclusiveMinimum": 0, "maximum": 86400},
    "call_refs": {"description": "Identifiers the executing party may use for the call (on an invocation), or that its observer signed for it (on a receipt or a call statement), each <rule>:<value> (spec 5.14.3, v0.3.61).", "type": "array", "minItems": 1, "uniqueItems": True, "items": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}:[\\s\\S]+$"}},
    "executed": ref("executed_body"), "backend_receipt": {},
    "retention": {"description": "The commitment to keep this record's evidence until a time, by a custodian (spec 10.9, v0.3.34).", "type": "object", "additionalProperties": False, "required": ["until", "by"], "properties": {"until": ref("time"), "by": {"type": "string", "minLength": 1}}}, "invocation_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"}, "approval_digest": {"description": "The digest of the approval the server saw with the call (spec 5.10.5, v0.3.49).", "type": "string", "pattern": "^[0-9a-f]{64}$"}, "source": ref("source"),
    "decision_ref": {"description": "The gate decision under which the resource executed the call (spec 5.13.2, v0.3.24).", "type": "string"},
    "post_checkpoint": {"description": "Digest of a revocation-log checkpoint seen after the effect (spec 5.12.7, v0.3.24).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "pre_checkpoint": {"description": "Digest of a revocation-log checkpoint the observer saw before the effect (spec 5.12.8, v0.3.25).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "fresh": {"description": "Digest of a beacon round or timestamp this record commits to: it was made no earlier than that time (spec 5.12.8, v0.3.25).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "proof": ref("proof")}, "effect")
schemas["call_statement"] = obj("call_statement", "CallStatement (spec 5.14). Signed by role observer: the observer's account of one tool call.",
    ["invocation", "observed_by", "disposition", "effect_count", "t"], {
    "id": ref("ref"), "invocation": ref("ref"), "observed_by": {"type": "string"},
    "call_refs": {"description": "Identifiers the executing party may use for the call (on an invocation), or that its observer signed for it (on a receipt or a call statement), each <rule>:<value> (spec 5.14.3, v0.3.61).", "type": "array", "minItems": 1, "uniqueItems": True, "items": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}:[\\s\\S]+$"}},
    "disposition": {"enum": ["completed", "not_executed", "failed_after_effects", "outcome_unknown"]},
    "effect_count": {"type": "integer", "minimum": 0}, "t": ref("time"),
    "dispatched": {"description": "Whether the call left the party that dispatches it (spec 5.14, v0.3.21). false only with not_executed.", "type": "boolean"},
    "invocation_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"}, "args_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "approval_digest": {"description": "The digest of the approval the server saw with the call (spec 5.10.5, v0.3.49).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "args_unbound": {"description": "The arguments as received hold a number outside the I-JSON range, so no args_digest is given (spec 5.10.4, v0.3.48).", "const": True},
    "result_digest": {"description": "Digest of the result the server returned (spec 5.14.2, v0.3.34).", "type": "string", "pattern": "^[0-9a-f]{64}$"}, "task": {"description": "The identifier of the task the call ran as, when it ran as one (spec 5.14, v0.3.34).", "type": "string", "minLength": 1}, "source": ref("source"), "proof": ref("proof")}, "call_statement")
schemas["forwarding"] = obj("forwarding", "ForwardingRecord (spec 5.14.1, v0.3.32). Signed by role forwarder: one hop's account of the arguments of one call as it received them and as it passed them on.",
    ["id", "invocation", "hop", "forwarded_by", "to", "args_in", "args_out", "rewrite", "t"], {
    "id": ref("ref"), "invocation": ref("ref"),
    "invocation_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "hop": {"description": "This hop's position on the path from the host (1) to the executing party.", "type": "integer", "minimum": 1},
    "forwarded_by": {"description": "Identifier of this hop.", "type": "string", "minLength": 1},
    "to": {"description": "The party this hop forwarded the call to: the next hop's forwarded_by, or the executing party's observed_by.", "type": "string", "minLength": 1},
    "args_in": {"description": "SHA-256 of the canonical form of the arguments as this hop received them.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "args_out": {"description": "SHA-256 of the canonical form of the arguments as this hop forwarded them.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "rewrite": {"description": "The rewrite this hop applied: none, or a class a grant can permit.", "enum": ["none", "redact", "narrow"]},
    "t": ref("time"), "proof": ref("proof")}, "forwarding")
schemas["approval"] = obj("approval", "ApprovalBinding (spec 5.10). Signed by role approver. The digest excludes t. Exactly one of effect_digest and effect_digests (an operation approval, v0.3). A max_value (a capped approval, v0.3) goes only beside effect_digest, which then excludes value.amount too.", ["id", "presence"], {
    "id": ref("ref"), "effect_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "effect_digests": {"type": "array", "minItems": 1, "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"}},
    "max_value": {"description": "The most the approved effect may move, in the unit of its value (spec 5.10, capped approvals; v0.3).",
                  "type": "object", "required": ["amount", "unit"], "additionalProperties": False,
                  "properties": {"amount": ref("amount"), "unit": ref("unit")}},
    "presence": {"enum": ["webauthn", "chat_user", "host_ui", "none"]}, "approver": {"type": "string"},
    "resource_version": {"type": "string"}, "nbf": ref("time"), "expiry": ref("time"), "consumed": {"type": "boolean"},
    "spent_at": {"description": "When the single-use approval is spent (spec 5.10, v0.3.21): on execution (the default) or on dispatch.", "enum": ["execution", "dispatch"]},
    "issued_at": {"description": "The approver's claimed time of signing (spec 5.10, v0.3.28): places the approval in its key's interval.", "$ref": C + "time"},
    "args_digest": {"description": "The arguments the approval covers (spec 5.10.4, v0.3.48): it covers a call only if the invocation carries the same args_digest.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "epoch": {"description": "The epoch of its grant the approval was given in (spec 5.12.14, v0.3.57): it doesn't cover a call after the grant moved to a later one.", "type": "integer", "minimum": 0},
    "revocation": {"description": "Who may withdraw this approval, and the revocation log its withdrawals are ordered by (spec 5.10.2, v0.3.28).", "type": "object",
                   "additionalProperties": False, "minProperties": 1, "properties": {"log": {"type": "string", "minLength": 1}, "max_lag": {"type": "integer", "minimum": 0},
                   "trust_post_view": {"type": "boolean"},
                   "by": {"oneOf": [{"type": "string", "minLength": 1}, {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}}]}}},
    "max_total": {"description": "The approval covers its effect only while the period total of a per_period limit, this effect included, stays at or under amount (spec 5.10.3, v0.3.42). of: the node on the call's chain whose limit counts it; the root mandate by default.",
                  "type": "object", "required": ["amount", "unit", "period"], "additionalProperties": False,
                  "properties": {"amount": ref("amount"), "unit": ref("unit"), "period": {"type": "integer", "minimum": 1}, "of": ref("ref")}},
    "shown_total": {"description": "The period total the host showed the approver, of the limit max_total names (spec 5.10.3, v0.3.42). Only beside max_total, in its unit, and beside issued_at.",
                    "type": "object", "required": ["amount", "unit"], "additionalProperties": False,
                    "properties": {"amount": ref("amount"), "unit": ref("unit")}},
    "findings": {"description": "For a principal's confirmation: the ids of the findings, or of the receipts of untrusted content (v0.3.28), the principal was shown (spec 5.11, v0.3.3).",
                 "type": "array", "minItems": 1, "items": ref("ref")},
    "proof": ref("proof")}, "approval")
schemas["approval"]["oneOf"] = [{"required": ["effect_digest"]}, {"required": ["effect_digests"]}]
schemas["approval"]["dependentRequired"] = {"max_value": ["effect_digest"], "shown_total": ["max_total", "issued_at"]}
schemas["finding"] = obj("finding", "ContentFinding (spec 5.11). Counts as trusted only when signed (role host or observer).",
    ["id", "source_locator", "content_hash", "integrity_label"], {
    "id": ref("ref"), "source_locator": {"type": "string"}, "content_hash": {"type": "string"},
    "span": {"type": "object", "required": ["start", "end"], "properties": {"start": {"type": "integer", "minimum": 0}, "end": {"type": "integer", "minimum": 0}, "excerpt": {"type": "string"}}, "additionalProperties": False},
    "hidden_mechanism": {"enum": ["none", "html_comment", "zero_width", "unicode_tags", "white_text", "alt_text", "metadata", "other"]},
    "integrity_label": {"enum": ["trusted", "untrusted"]},
    "requested": {"type": "object", "properties": {"action": {"type": "string"}, "object": {"type": "string"}, "recipient": {"type": "string"}}, "additionalProperties": False},
    "proof": ref("proof")}, "finding")
schemas["revocation"] = obj("revocation", "Revocation (spec 5.12). Signed by role issuer; unsigned revocations on a chain make it unresolved. Its target may be an approval (a withdrawal, spec 5.10.2, v0.3.28), which the approver's own key may sign.", ["target", "t"], {
    "id": ref("ref"), "target": ref("ref"), "t": ref("time"), "reason": {"type": "string"},
    "restore": {"description": "false withholds the authority to undo that the grant's restore gives (spec 5.12.16, v0.3.59).", "type": "boolean"},
    "precision": {"description": "Its stated time is truncated to this many seconds, so it may be up to that much later (spec 5.12.11, v0.3.33).", "type": "integer", "minimum": 1, "maximum": 86400},
    "fresh": {"description": "Digest of a beacon round or timestamp this record commits to: it was made no earlier than that time (spec 5.12.8, v0.3.25).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "signer": {"description": "The group that signs this record as a body, with proofs (spec 12.5.2, v0.3.23).", "type": "string"},
    "proofs": {"description": "A proof set: one version-2 proof per member of the signer group (spec 12.5.2, v0.3.23).", "type": "array", "minItems": 1, "items": ref("proof")}, "proof": ref("proof")}, "revocation")
schemas["status"] = obj("status", "Revocation status assertion (spec 5.12). Signed by role issuer.", ["target", "as_of"], {
    "id": ref("ref"), "target": ref("ref"), "as_of": ref("time"), "revoked_at": ref("time"),
    "standing": {"description": "The root grantor's standing (spec 5.12.4, v0.3.18).", "enum": ["in_force", "ended"]},
    "ended_at": ref("time"), "exp": {"description": "Until when the status may be relied on, as a staple (spec 5.12.6, v0.3.24).", "$ref": C + "time"},
    "lookup": {"description": "answered, or a signed account of a lookup that gave no answer or was never made (spec 5.12.6, v0.3.24).", "enum": ["answered", "unavailable", "not_attempted"]},
    "retry_after": {"description": "When an unavailable lookup can be retried (spec 5.12.6, v0.3.24).", "$ref": C + "time"},
    "attenuations": {"description": "The digests of every attenuation of the target as of as_of (spec 5.12.13, v0.3.53).", "type": "array", "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"}},
    "source": {"description": "Where the answer came from: a live cache, a signed statement, or a transparency log (spec 5.12.12, v0.3.33).", "enum": ["cache", "statement", "log"]},
    "state": {"description": "The grant's state (spec 5.12.14, v0.3.57): active, suspended (from since, until a later active status) or revoked.", "enum": ["active", "suspended", "revoked"]},
    "epoch": {"description": "The grant's epoch (spec 5.12.14, v0.3.57): never decreasing in one signer's statuses for one grant.", "type": "integer", "minimum": 0},
    "since": {"description": "When the state or the epoch began (spec 5.12.14, v0.3.57); required on a suspension.", "$ref": C + "time"},
    "reason": {"description": "Why the grant was suspended; compromise withholds its restore (spec 5.12.16, v0.3.59).", "type": "string"},
    "restore": {"description": "false withholds the authority to undo that the grant's restore gives (spec 5.12.16, v0.3.59).", "type": "boolean"},
    "signer": {"description": "The group that signs this record as a body, with proofs (spec 12.5.2, v0.3.23).", "type": "string"},
    "proofs": {"description": "A proof set: one version-2 proof per member of the signer group (spec 12.5.2, v0.3.23).", "type": "array", "minItems": 1, "items": ref("proof")}, "proof": ref("proof")}, "status")
schemas["decision"] = obj("decision", "ContinuityDecision (spec 5.13). Signed by role host.", ["invocation", "outcome", "phase"], {
    "id": ref("ref"), "invocation": ref("ref"), "outcome": {"enum": ["preserved", "violated", "unresolved"]},
    "invariant": {"enum": ["-", "I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9", "I10", "I11"]},
    "mode": {"enum": ["observe", "allow", "mediate", "step_up", "hold", "deny", "quarantine"]},
    "phase": {"enum": ["pre_execution", "post_execution", "simulation"]},
    "quarantined": {"type": "array", "items": ref("ref")}, "reason": {"type": "string"},
    "safe_alternatives": {"type": "array", "items": ref("executed_body")}, "evidence_refs": {"type": "array", "items": ref("ref")},
    "enforcement": ref("enforcement"),
    "invocation_digest": {"description": "Digest of the exact call decided on (spec 5.13.2, v0.3.24).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "chain_digest": {"description": "Digest of the list of the grant chain's digests (spec 5.13.2, v0.3.24).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "pre_checkpoint": {"description": "Digest of the revocation-log checkpoint the gate saw (spec 5.12.7, v0.3.24).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "staple": {"description": "Digest of the signed status the gate relied on (spec 5.12.6, v0.3.24).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "policy_digest": {"description": "The policy the gate decided under (spec 5.13.2, v0.3.24).", "type": "string"},
    "proof": ref("proof")}, "decision")
schemas["checkpoint"] = obj("checkpoint", "A revocation log's signed tree head (spec 5.12.7, v0.3.24). Signed by role log; cosigned by witnesses.", ["log", "size", "root", "t"], {
    "log": {"type": "string"}, "size": {"type": "integer", "minimum": 0}, "root": {"type": "string", "pattern": "^[0-9a-f]{64}$"}, "t": ref("time"),
    "cosignatures": {"type": "array", "items": ref("proof")}, "proof": ref("proof")}, "checkpoint")
schemas["inclusion"] = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": BASE + "inclusion.json", "title": "inclusion",
    "description": "Proof that a revocation is included in a revocation log (spec 5.12.7, v0.3.24; RFC 9162 Section 2.1.3). Unsigned: checked against a checkpoint's root.",
    "type": "object", "required": ["log", "digest", "index", "size", "path"], "additionalProperties": False,
    "properties": {"log": {"type": "string"}, "digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"}, "index": {"type": "integer", "minimum": 0},
                   "size": {"type": "integer", "minimum": 1}, "path": {"type": "array", "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}}}
schemas["timestamp"] = obj("timestamp", "A signed statement that a record existed by a time (spec 5.12.8, v0.3.25), mapped by an adapter from an RFC 3161 token or a Roughtime response. Signed by role timestamp.",
    ["digest", "t"], {
    "digest": {"description": "Digest of the record it stamps.", "type": "string", "pattern": "^[0-9a-f]{64}$"}, "t": ref("time"),
    "accuracy": {"description": "Seconds either side of t (RFC 3161 accuracy, Roughtime radius). Optional since v0.3.49: left out, the key-set entry's accuracy applies, and with neither the timestamp bounds nothing (spec 5.12.8).", "type": "number", "minimum": 0, "maximum": 3600},
    "proof": ref("proof")}, "timestamp")
schemas["witnessing"] = obj("witnessing", "A witness's signed statement that it had seen a checkpoint by a time (spec 5.12.11, v0.3.33). Signed by role witness.",
    ["checkpoint", "t"], {"checkpoint": {"description": "Digest of the checkpoint, without its proof and cosignatures.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "t": ref("time"), "proof": ref("proof")}, "witnessing")
UNIT_AMOUNT = {"type": "object", "additionalProperties": False, "required": ["unit", "amount"], "properties": {"unit": {"type": "string"}, "amount": {"type": "string"}}}
schemas["issuance_policy"] = obj("issuance_policy", "An organisation's own signed rule for setting the parameters of the grants it issues (spec 5.4.1, v0.3.51). Bound by digest in the key-set entry of the key that signs its root mandates. Signed by role policy.",
    ["id", "controller"], {"id": ref("ref"), "controller": {"description": "The organisation: the root mandate's principal, and the controller of the signing key.", "type": "string", "minLength": 1},
    "reviewers": {"description": "Who may review a grant under this policy.", "type": "array", "items": {"type": "string", "minLength": 1}},
    "rules": {"description": "A rule applies when the grant meets any of its conditions, and requires reviews by distinct named reviewers, a rationale, or both.", "type": "array", "items": {"type": "object", "additionalProperties": False,
        "properties": {"budget_above": {"type": "integer", "minimum": 0}, "limit_above": UNIT_AMOUNT,
                       "actions": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                       "resources": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                       "reviews": {"type": "integer", "minimum": 1}, "rationale": {"const": True}}}},
    "maxima": {"description": "Hard ceilings no review lifts.", "type": "object", "additionalProperties": False,
               "properties": {"budget": {"type": "integer", "minimum": 0}, "limits": {"type": "array", "items": UNIT_AMOUNT}}},
    "proof": ref("proof")}, "issuance_policy")
schemas["plan"] = obj("plan", "A plan of one grant's effects for compensating authority: which belong together and which depend on which (spec 5.12.16, v0.3.59). Signed by role issuer or host.",
    ["id", "authority_ref", "members"], {"id": ref("ref"), "authority_ref": ref("ref"),
    "members": {"type": "array", "minItems": 1, "uniqueItems": True, "items": ref("ref")},
    "edges": {"description": "[a, b]: b depends on a, so b is reversed first.", "type": "array", "items": {"type": "array", "minItems": 2, "maxItems": 2, "items": ref("ref")}},
    "window": {"type": "number", "exclusiveMinimum": 0, "maximum": 86400}, "proof": ref("proof")}, "plan")
schemas["review"] = obj("review", "A reviewer's signed review of a mandate's parameters under an issuance policy (spec 5.4.1, v0.3.51). Signed by role reviewer.",
    ["id", "mandate_digest", "policy"], {"id": ref("ref"),
    "mandate_digest": {"description": "Digest of the mandate without proof and reviewed_by.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "policy": {"description": "Digest of the issuance policy.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "rationale_digest": {"description": "Digest of the reviewer's written rationale.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "t": ref("time"), "proof": ref("proof")}, "review")
schemas["attenuation"] = obj("attenuation", "A signed partial revocation of a hop: its claims are met with narrower ones for actions after t (spec 5.12.13, v0.3.53). Signed by role issuer, with standing to revoke the target.",
    ["id", "target", "t", "claims"], {"id": ref("ref"), "target": ref("ref"), "t": ref("time"), "claims": ref("claims"), "reason": {"type": "string"},
    "proof": ref("proof")}, "attenuation")
schemas["binding"] = obj("binding", "An identity source's signed statement binding a party, as a call names it, to an identity in a scheme (spec 8.3, v0.3.34). Signed by role binder.",
    ["subject", "identity"], {"subject": {"type": "string", "minLength": 1},
    "identity": {"type": "object", "additionalProperties": False, "required": ["scheme", "value"], "properties": {"scheme": {"type": "string", "minLength": 1}, "value": {"type": "string", "minLength": 1}}},
    "nbf": ref("time"), "exp": ref("time"), "proof": ref("proof")}, "binding")
schemas["beacon"] = obj("beacon", "A public randomness beacon round (spec 5.12.8, v0.3.25), mapped by an adapter from drand or a NIST Interoperable Randomness Beacon pulse. Signed by role beacon.",
    ["source", "round", "value", "t"], {
    "source": {"type": "string", "minLength": 1}, "round": {"type": "integer", "minimum": 0},
    "value": {"type": "string", "pattern": "^[0-9a-f]{64,128}$"}, "t": ref("time"), "proof": ref("proof")}, "beacon")
schemas["common"]["$defs"]["system"] = {
    "description": "A system a call may touch or a closure covers (spec 5.16): an audience pattern, the whole system; or, v0.3.62, "
                   "{audience, paths}, the system through the write paths named only.",
    "anyOf": [{"type": "string", "minLength": 1},
              {"type": "object", "required": ["audience", "paths"], "additionalProperties": False,
               "properties": {"audience": {"type": "string", "minLength": 1},
                              "paths": {"type": "array", "minItems": 1, "uniqueItems": True, "items": {"type": "string", "minLength": 1}}}}]}
schemas["closure"] = obj("closure", "EffectClosure (spec 5.16, v0.3.26). Signed by role observer: an account, independent of the actor and of the executor, of every outbound effect one call caused through the systems it covers.",
    ["id", "invocation", "observed_by", "vantage", "covers", "invocation_digest", "effects", "t"], {
    "id": ref("ref"), "invocation": ref("ref"), "observed_by": {"type": "string", "minLength": 1},
    "vantage": {"description": "egress: on the executor's outbound path; receiver: the receiving system; state (v0.3.62): a read of the target "
                               "store at read_at, which shows what was there when read and never closes a call's reach.", "enum": ["egress", "receiver", "state"]},
    "covers": {"description": "The systems whose traffic this vantage sees: audience patterns, or (v0.3.62) {audience, paths} for the write paths "
                              "into a system it sees. A state read names no paths (the verifiers check that).", "type": "array", "minItems": 1, "items": ref("system")},
    "read_at": {"description": "The instant a state read read the store (spec 5.16, v0.3.62); present exactly when vantage is state (the verifiers check that).",
                **ref("time")},
    "invocation_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "effects": {"description": "Every outbound effect attributed to the call: an executed-effect body with its audience, or, withheld, its identity digest.",
                "type": "array", "items": {"oneOf": [
                    {"$ref": C + "executed_body", "required": ["action", "resource", "effect", "t", "audience"]},
                    {"type": "object", "required": ["digest"], "additionalProperties": False, "properties": {"digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}}]}},
    "segment": {"description": "The segment of the observer's egress log the closure is sealed in (spec 5.16.1, v0.3.27).", "type": "string", "minLength": 1},
    "sealed": {"description": "One inclusion proof per listed effect, in order, into the segment (spec 5.16.1, v0.3.27; RFC 9162 Section 2.1.3).",
               "type": "array", "items": {"type": "object", "required": ["index", "path"], "additionalProperties": False,
                                          "properties": {"index": {"type": "integer", "minimum": 0},
                                                         "path": {"type": "array", "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}}}},
    "t": ref("time"), "proof": ref("proof")}, "closure")
schemas["closure"]["dependentRequired"] = {"segment": ["sealed"], "sealed": ["segment"]}
schemas["segment"] = obj("segment", "A sealed segment of an observer's egress log (spec 5.16.1, v0.3.27). Signed by role observer: every outbound request in a window, each bound to a call or to none.",
    ["id", "observed_by", "vantage", "covers", "seq", "from", "to", "count", "unbound", "root", "t"], {
    "id": ref("ref"), "observed_by": {"type": "string", "minLength": 1}, "vantage": {"enum": ["egress", "receiver"]},
    "covers": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
    "seq": {"description": "Position in the observer's chain of segments.", "type": "integer", "minimum": 0},
    "prev": {"description": "Digest of the previous segment; absent only at seq 0.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "from": ref("time"), "to": ref("time"),
    "count": {"description": "Outbound requests in the window.", "type": "integer", "minimum": 0},
    "unbound": {"description": "How many of them are bound to no call.", "type": "integer", "minimum": 0},
    "root": {"description": "RFC 9162 root over the entries {call, effect}, in order.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "t": ref("time"), "proof": ref("proof")}, "segment")
schemas["state"] = obj("state", "StateRecord (spec 10.7.1, v0.3.26). Signed by role host: the carried state of a stream after a packet, chained to its predecessor.",
    ["id", "stream", "seq", "state", "t"], {
    "id": ref("ref"), "stream": {"type": "string", "minLength": 1}, "seq": {"type": "integer", "minimum": 0},
    "prev": {"description": "Digest of the predecessor record; absent only at seq 0.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "packet": {"description": "Digest of the packet, without its states member, that advanced the predecessor to this record.", "type": "string", "pattern": "^[0-9a-f]{64}$"},
    "state": {"description": "The carried state of spec 10.7.", "type": "object", "additionalProperties": False,
              "properties": {m: {"type": "object"} for m in ("spent", "approvals_used", "period_totals", "held", "approvals_held", "operations_held", "operations_done",
                                                              "approvals_withdrawn")}},
    "t": ref("time"), "proof": ref("proof")}, "state")
schemas["state"]["dependentRequired"] = {"packet": ["prev"]}
arr = lambda n: {"type": "array", "items": {"$ref": n + ".json"}}
schemas["packet"] = obj("packet", "A packet of AMEP objects submitted for evaluation (spec 5.2).", [], {
    "amep_version": {"type": "string"}, "mandates": arr("mandate"), "delegations": arr("delegation"), "intents": arr("intent"),
    "interpretations": arr("interpretation"), "invocations": arr("invocation"), "effects": arr("effect"),
    "approvals": arr("approval"), "revocations": arr("revocation"), "statuses": arr("status"), "findings": arr("finding"),
    "decisions": arr("decision"), "call_statements": arr("call_statement"), "forwardings": arr("forwarding"), "checkpoints": arr("checkpoint"), "inclusions": arr("inclusion"),
    "timestamps": arr("timestamp"), "beacons": arr("beacon"), "witnessings": arr("witnessing"), "bindings": arr("binding"),
    "closures": arr("closure"), "states": arr("state"), "segments": arr("segment"), "issuance_policies": arr("issuance_policy"), "reviews": arr("review"), "plans": arr("plan"), "attenuations": arr("attenuation"), "pinned_adapters": {"type": "object", "additionalProperties": {"type": "string"}}})
schemas["keyset"] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "$id": BASE + "keyset.json", "title": "keyset",
    "description": "Key set served at /.well-known/amep-keys.json (spec 12.4, 12.5).", "type": "object",
    "additionalProperties": {"type": "object", "additionalProperties": False,
        "oneOf": [{"required": ["kid", "alg", "x", "roles"], "not": {"required": ["group"]}},
                  {"required": ["kid", "roles", "group"], "not": {"anyOf": [{"required": ["alg"]}, {"required": ["x"]}]}}],
        "properties": {"kid": {"type": "string"}, "alg": {"enum": ["Ed25519", "ES256"]}, "x": {"type": "string"},
                       "operator": {"type": "string", "minLength": 1, "description": "Identifier of the organisation that controls this key (spec 12.5). Keys with the same operator are one party for observer independence (I10)."},
                       "clock_skew": {"type": "number", "minimum": 0, "description": "The most, in seconds, by which the times this key's signer reports may differ from true time (spec 5.12.2, v0.3.4). Verifiers refuse a value above 3600 as malformed."},
                       "controller": {"type": "string", "minLength": 1, "description": "Identifier of the party that holds this key, such as an agent or a person (spec 12.5, v0.3.13). Used to check who may delegate (spec 5.5) and whose signature an actor_proof is (spec 5.8.4)."},
                       "roles": {"type": "array", "minItems": 1, "items": {"enum": ["issuer", "host", "observer", "approver", "agent", "log", "witness", "timestamp", "beacon", "forwarder", "binder", "policy", "reviewer"]}},
                       "issuance_policy": {"description": "Digest of the issuance_policy that governs the root mandates this key signs (spec 5.4.1, v0.3.51).", "type": "string", "pattern": "^[0-9a-f]{64}$"},
                       "accuracy": {"type": "number", "minimum": 0, "maximum": 3600, "description": "For a key with role beacon: seconds either side of a round's t (spec 5.12.8, v0.3.25). For a key with role timestamp: the accuracy of a timestamp that states none (v0.3.49)."},
                       "nbf": {"$ref": C + "time"}, "exp": {"$ref": C + "time"}, "revoked": {"type": "boolean"},
                       "revoked_at": {"description": "The instant from which this key signs nothing (spec 12.4, v0.3.22).", "$ref": C + "time"},
                       "suspect_from": {"description": "The earliest time a compromise of this key may have begun: its records count only with proof they existed before it (spec 12.4.1, v0.3.28).", "$ref": C + "time"},
                       "retirement": {"description": "Grants, and (v0.3.28) other records, this key signed before its interval ended, by digest (spec 12.4.1, v0.3.22).", "type": "object",
                                      "additionalProperties": False, "minProperties": 1,
                                      "properties": {"grants": {"type": "array", "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"}},
                                                     "records": {"type": "array", "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}}},
                       "log": {"description": "For a key with role log: the log it signs checkpoints for, its witnesses and their quorum (spec 5.12.7, v0.3.24).", "type": "object",
                               "additionalProperties": False, "required": ["id"], "properties": {"id": {"type": "string"}, "witnesses": {"type": "array", "items": {"type": "string"}},
                                                                                                    "quorum": {"type": "integer", "minimum": 0}}},
                       "attested": {"description": "The relying party's record of an attestation result for this key (spec 12.5.3, v0.3.24; RFC 9334).", "type": "object",
                                    "additionalProperties": False, "required": ["measurement", "policy_digest", "tcb", "tcb_min", "evidence_t", "max_age"],
                                    "properties": {"measurement": {"type": "string", "pattern": "^[0-9a-f]{64,128}$"}, "policy_digest": {"type": "string"},
                                                   "tcb": {"type": "integer"}, "tcb_min": {"type": "integer"}, "evidence_t": {"$ref": C + "time"},
                                                   "max_age": {"type": "number", "minimum": 0}, "verifier": {"type": "string"}}},
                       "group": {"description": "A group of keys that acts as a body: a record it signs counts only with proofs from at least threshold distinct members (spec 12.5.2, v0.3.23).", "type": "object",
                                 "additionalProperties": False, "required": ["members", "threshold"],
                                 "properties": {"members": {"type": "array", "minItems": 1, "items": {"type": "string"}}, "threshold": {"type": "integer", "minimum": 1}}},
                       "lifecycle": {"description": "The relying party's choice of who may revoke or vouch for grants this key signs (spec 5.12.5, v0.3.23).", "type": "object",
                                     "additionalProperties": False, "minProperties": 1, "properties": {"by": {"description": "Keys or groups with standing to revoke or to vouch for this grant (spec 5.12.5, v0.3.23).", "oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]},
                                                    "status_max_age": {"description": "The relying party's bound on the age of the status an action under grants this key signs rests on, per action; the smallest matching max_age applies (spec 5.12.15, v0.3.58).",
                                                                       "type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False, "required": ["max_age"],
                                                                       "properties": {"actions": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                                                                                      "effect": {"type": "string", "enum": ["read", "write_local", "write_shared", "external_send", "destructive", "financial"]},
                                                                                      "max_age": {"type": "number", "minimum": 0, "description": "Seconds, a whole number from 0 to 3155760000; the verifier refuses any other (spec 5.12.15)."}}}}}},
                       "standing": {"description": "Grants this key signs count only with a standing status from by, dated at or after since (spec 5.12.4, v0.3.23).", "type": "object",
                                    "additionalProperties": False, "required": ["required"],
                                    "properties": {"required": {"type": "boolean"}, "by": {"description": "Keys or groups with standing to revoke or to vouch for this grant (spec 5.12.5, v0.3.23).", "oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]}, "since": {"$ref": C + "time"}}}}}}
os.makedirs(out, exist_ok=True)
for name, s in schemas.items():
    with open(os.path.join(out, name + ".json"), "w", encoding="utf-8") as f:
        json.dump(s, f, indent=1)
print(f"wrote {len(schemas)} schemas")
