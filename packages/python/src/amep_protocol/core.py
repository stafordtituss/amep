"""AMEP evaluation core: RFC 8785 canonicalization, signature and signer-role checks, the claim algebra,
and the evaluation procedure of the AMEP specification (spec/amep-v0.2.md, section 10).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
import unicodedata
from dataclasses import dataclass, field, replace as dc_replace
from datetime import datetime
from decimal import Decimal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

CEILING = ["read", "write_local", "write_shared", "external_send", "destructive", "financial"]


class Vocab(dict):
    """A registry keyed by names (spec 19). A value that is not a name, such as a list or an object a malformed record
    carries, is in none of them, as in the JavaScript reference verifier, where it raised before (v0.3.40)."""

    def get(self, k, default=None):
        try:
            return dict.get(self, k, default)
        except TypeError:
            return default

    def __contains__(self, k):
        try:
            return dict.__contains__(self, k)
        except TypeError:
            return False

# Protected Resource registry, spec 19.7. Deployments add their own guardrail config, keys and evidence
# store via evaluate(..., extra_protected=...) (spec 8.1).
GUARDRAIL_MARKERS = ("/.claude/", "/.codex/", "/.cursor/", "/.gemini/", "/.git/hooks/", "/.ssh/authorized_keys")
GUARDRAIL_NAMES = ("AGENTS.md", "CLAUDE.md", ".mcp.json", ".zshrc", ".bashrc")

# Signer roles, spec 12.5: a key may sign only the object kinds its roles allow.
SIGNER_ROLES = {
    "mandate": {"issuer"}, "revocation": {"issuer"}, "status": {"issuer", "host"},   # a host signs only status attempts (5.12.6)
    "checkpoint": {"log"},                                                            # spec 5.12.7 (v0.3.24)
    "timestamp": {"timestamp"}, "beacon": {"beacon"},                                 # spec 5.12.8 (v0.3.25)
    "witnessing": {"witness"},                                                        # spec 5.12.11 (v0.3.33)
    "binding": {"binder"},                                                            # spec 8.3 (v0.3.34)
    "delegation": {"issuer", "host"}, "intent": {"issuer", "host"},
    "interpretation": {"host"}, "invocation": {"host"}, "decision": {"host"},
    "effect": {"observer"}, "approval": {"approver"}, "finding": {"host", "observer"},
    "call_statement": {"observer"},
    "forwarding": {"forwarder"},                                                      # spec 5.14.1 (v0.3.32)
    "closure": {"observer"},                                                          # spec 5.16 (v0.3.26)
    "segment": {"observer"},                                                          # spec 5.16.1 (v0.3.27)
    "state": {"host"},                                                                # spec 10.7.1 (v0.3.26)
    "issuance_policy": {"policy"}, "review": {"reviewer"},                            # spec 5.4.1 (v0.3.51)
    "plan": {"issuer", "host"},                                                       # spec 5.12.16 (v0.3.59)
    "attenuation": {"issuer"},                                                        # spec 5.12.13 (v0.3.53)
    "competence": {"reviewer"}, "restore_review": {"reviewer"},                       # spec 5.12.16 (v0.3.63)
    "competence_confirmation": {"reviewer"},                                          # spec 5.12.16 (v0.3.63)
    "transition": {"observer"},                                                       # spec 5.12.16 (v0.3.63): a joint group's path
    # spec 5.8.4 (v0.3.13): the actor's own signature over its invocation, from a key with the agent role
    "invocation.actor": {"agent"},
}
DISPOSITIONS = ("completed", "not_executed", "failed_after_effects", "outcome_unknown")
# spec 12.4.1 (v0.3.28): kinds whose time is not shown by proof of existence here. Grants have their own check (step 2);
# time instruments and log checkpoints are trusted as instruments, and the verdict's basis names them (spec 5.12.8).
POE_EXEMPT = ("mandate", "delegation", "timestamp", "beacon", "checkpoint")
# spec 12.4.1 (v0.3.28): the members by which one record commits to another's exact digest: a citation of it
CITING = ("approval_digest", "invocation_digest", "authority_digest", "parent_digest", "prev", "staple", "pre_checkpoint", "post_checkpoint")

COST_BASE = Vocab({"read": 0, "write_local": 1, "write_shared": 3, "external_send": 5, "destructive": 10, "financial": 20})
DATA_MULT = Vocab({"public": 1, "internal": 1, "source": 1, "confidential": 2, "secret": 5, "phi": 5, "pci": 5})


class Malformed(ValueError):
    """The packet violates the data model; the affected invocation is unresolved (I7)."""


def is_guardrail(resource: str, extra=()) -> bool:
    """Resources are canonical; still match markers anywhere so ~/, $HOME and absolute forms are all caught."""
    r = "/" + resource.replace("~", "home", 1).lstrip("/")
    return any(m in r for m in (*GUARDRAIL_MARKERS, *extra)) or r.rsplit("/", 1)[-1] in GUARDRAIL_NAMES


# ---------------- time (spec 5.1.1) ----------------
RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$")


def ms(x) -> int:
    """spec 5.12.2 (v0.3.50), stafordtituss/amep#254 (Konrad Gruszka, point 2): a time or a duration in seconds, as a whole number
    of milliseconds. Every comparison of a time with a clock bound, a window or another duration is made on these integers, so
    an action exactly on the bound is on it: in binary floating point, 14.101 - 12.001 is 2.0999999999999996, not 2.1.
    Times have at most millisecond precision (spec 5.1.1), so this is exact for them; a finer number is rounded half up,
    the same way by every verifier (an IEEE 754 multiplication, then floor). The JavaScript core's ms() is the same."""
    return math.floor(x * 1000 + 0.5)


def seconds(m: int):
    """Whole milliseconds back to seconds, for a gap's members: an int where whole, as JSON writes it."""
    return m // 1000 if m % 1000 == 0 else m / 1000


def to_time(v) -> float:
    if isinstance(v, bool):
        raise Malformed("time must be a number or an RFC 3339 string")
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, str) and RFC3339.match(v):
        try:   # spec 5.1.1: every field must name a real calendar instant (30 February and hour 24 do not)
            return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    raise Malformed(f"malformed time {v!r}")


def secs(v):
    """A number of seconds as both verifiers print it: a whole number as an integer."""
    return int(v) if isinstance(v, float) and v.is_integer() else v


# ---------------- RFC 8785 canonical form (spec 12.1) ----------------
# I-JSON (RFC 7493): numbers beyond +/-(2^53 - 1) are not interoperable. Python keeps such integers exact while
# ECMAScript rounds them to a double, so two verifiers would canonicalize the same packet differently. Spec 12.1
# makes them malformed everywhere: canon() refuses to serialize them and evaluate() returns unresolved (I7).
MAX_SAFE_INT = 2 ** 53 - 1


def _jcs_number(v, strict: bool = True) -> str:
    if strict and abs(v) > MAX_SAFE_INT:
        raise Malformed(f"number {v!r} is outside the I-JSON range (|n| > 2^53-1)")
    if isinstance(v, int):
        return str(v)
    if v != v or v in (float("inf"), float("-inf")):
        raise Malformed("NaN and Infinity are not allowed")
    if v == 0:
        return "0"
    sign, r = ("-", repr(-v)) if v < 0 else ("", repr(v))   # repr = shortest round-trip digits, like ECMAScript
    mant, _, e = r.partition("e")
    ip, _, fp = mant.partition(".")
    digits, exp10 = (ip + fp).lstrip("0"), int(e or 0) - len(fp)
    while digits.endswith("0"):
        digits, exp10 = digits[:-1], exp10 + 1
    k, n = len(digits), len(digits) + exp10                  # value = 0.digits x 10^n
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        x = n - 1
        out = (digits if k == 1 else digits[0] + "." + digits[1:]) + "e" + ("+" if x >= 0 else "-") + str(abs(x))
    return sign + out


def _jcs(v, strict: bool = True) -> str:
    if v is None or isinstance(v, bool):
        return json.dumps(v)
    if isinstance(v, (int, float)):
        return _jcs_number(v, strict)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(_jcs(x, strict) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda s: s.encode("utf-16-be"))  # UTF-16 code-unit order
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _jcs(v[k], strict) for k in keys) + "}"
    raise Malformed(f"not JSON: {type(v).__name__}")


def canon(obj, strict: bool = True) -> bytes:
    """RFC 8785 form. strict=False skips the I-JSON range check; only test-vector generators should use it."""
    return _jcs(obj, strict).encode("utf-8")


def unsafe_number(v, path: str = "$"):
    """Path of the first number outside the I-JSON range (|n| > 2^53-1), or None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return path if abs(v) > MAX_SAFE_INT else None
    if isinstance(v, list):
        return next((p for i, x in enumerate(v) if (p := unsafe_number(x, f"{path}[{i}]"))), None)
    if isinstance(v, dict):
        return next((p for k, x in v.items() if (p := unsafe_number(x, f"{path}.{k}"))), None)
    return None


def signed_value(v):
    """spec 12.1 (v0.3.50), stafordtituss/amep#254 (Konrad Gruszka, point 3): the value a signature covers. A proof signs the
    RFC 8785 form, which writes 5.0, 5e0 and 5 alike as 5, so a JSON number with an integral value is that integer, whatever
    its spelling. JSON.parse already reads it so; Python's json reads 5.0 as a float, and a check for an integer then
    turned on bytes no one signed. Evaluation reads every input through this, so it decides only on what is signed."""
    if isinstance(v, float) and v.is_integer() and abs(v) <= MAX_SAFE_INT:
        return int(v)
    if isinstance(v, dict):
        return {k: signed_value(x) for k, x in v.items()}
    if isinstance(v, list):
        return [signed_value(x) for x in v]
    return v


def _signed_value_in_place(d: dict):
    """signed_value for verifier state, which evaluation updates in place and hands back (spec 10.7)."""
    for k, x in list(d.items()):
        d[k] = signed_value(x)


def _strict_float(s: str) -> float:
    f = float(s)
    if f != f or f in (float("inf"), float("-inf")) or Decimal(repr(f)) != Decimal(s):
        raise Malformed(f"number literal {s} is not exactly representable as an IEEE 754 double")
    return f


def _reject_constant(s: str):
    raise Malformed(f"{s} is not JSON")


def _unique_members(pairs):
    """I-JSON (RFC 7493 2.3): member names MUST be unique. Parsers disagree on duplicates (first wins, last wins,
    error), so a packet with `"amount":"10.00", "amount":"840000.00"` could verify as one value and be displayed as
    another. Spec 12.1 makes such text malformed."""
    out = {}
    for k, v in pairs:
        if k in out:
            raise Malformed(f"duplicate member name {k!r}")
        out[k] = v
    return out


def parse_strict(text: str):
    """Parse JSON text for evaluation (spec 12.1). A non-integer number literal must equal, as a decimal, the
    double it denotes, so two distinct literals can never share one canonical form or approval digest.
    Duplicate member names are rejected. Integers are kept exact and checked against the I-JSON range by evaluate()."""
    return json.loads(text, parse_float=_strict_float, parse_constant=_reject_constant, object_pairs_hook=_unique_members)


# ---------------- well-formedness (spec 12.1, v0.3) ----------------
# Bounds keep a hostile packet from exhausting a verifier; every verifier applies the same ones, so a packet is
# either malformed everywhere or nowhere. String sizes are counted in UTF-8 bytes, which all languages agree on.
MAX_DEPTH, MAX_ARRAY, MAX_STRING, MAX_NAME = 32, 4096, 8192, 256
_IDENT_FIELDS = ("action", "resource", "requested")


def _bad_char(s: str):
    for ch in s:
        c = ord(ch)
        if 0xD800 <= c <= 0xDFFF:
            return "a lone surrogate"
        if 0xFDD0 <= c <= 0xFDEF or (c & 0xFFFE) == 0xFFFE:
            return "a noncharacter"
    return None


def _ident_problem(s) -> str | None:
    """Canonical identifiers (spec 6.2, v0.3): already in NFC, and no control characters, so two identifiers that
    look the same always compare the same. The verifier never normalizes silently."""
    if not isinstance(s, str):
        return None
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in s):
        return "a control character"
    if unicodedata.normalize("NFC", s) != s:
        return "a form that is not NFC"
    return None


def malformed_reason(v, path: str = "$", depth: int = 0):
    """Reason the packet is not well-formed I-JSON within AMEP's bounds, or None."""
    if depth > MAX_DEPTH:
        return f"nesting deeper than {MAX_DEPTH} at {path}"
    if isinstance(v, str):
        if len(v.encode("utf-8", "surrogatepass")) > MAX_STRING:
            return f"string longer than {MAX_STRING} bytes at {path}"
        bad = _bad_char(v)
        return f"{bad} at {path}" if bad else None
    if isinstance(v, list):
        if len(v) > MAX_ARRAY:
            return f"array longer than {MAX_ARRAY} at {path}"
        return next((r for i, x in enumerate(v) if (r := malformed_reason(x, f"{path}[{i}]", depth + 1))), None)
    if isinstance(v, dict):
        for k, x in v.items():
            if len(k.encode("utf-8", "surrogatepass")) > MAX_NAME:
                return f"member name longer than {MAX_NAME} bytes at {path}"
            bad = _bad_char(k)
            if bad:
                return f"{bad} in a member name at {path}"
            if k in _IDENT_FIELDS and (p := _ident_problem(x)):
                return f"identifier with {p} at {path}.{k}"
            if k in ("actions", "resources", "deny_actions", "deny_resources", "audiences") and isinstance(x, list):
                if (p := next((q for q in map(_ident_problem, x) if q), None)):
                    return f"identifier pattern with {p} at {path}.{k}"
            r = malformed_reason(x, f"{path}.{k}", depth + 1)
            if r:
                return r
    return None


def digest(obj) -> str:
    return hashlib.sha256(canon(obj)).hexdigest()


def effect_identity(x: dict) -> dict:
    """The executed-effect body without what only the observer knows at execution: its time `t`, and the observer's
    own running totals `value.period_spent` (spec 5.10, 7.6). Approvals bind this, so they can be issued in advance."""
    out = {k: v for k, v in x.items() if k != "t"}
    if isinstance(out.get("value"), dict) and "period_spent" in out["value"]:
        out["value"] = {k: v for k, v in out["value"].items() if k != "period_spent"}
    return out


def approval_digest(x: dict) -> str:
    """Spec 5.10: approvals bind the executed-effect body without its time (and without observer totals)."""
    return digest(effect_identity(x))


def capped_identity(x: dict) -> dict:
    """Spec 5.10, capped approvals (v0.3, amep#31): the effect identity without `value.amount` as well. Only the amount is
    left out, so the unit and every other member stay bound, and a body without `value` never matches an approval issued
    for one with it. (Leaving out all of `value` would make the capped digest of a body equal the exact digest of the
    same body without `value`, which a verifier that doesn't know `max_value` would accept.)"""
    out = effect_identity(x)
    if isinstance(out.get("value"), dict):
        out["value"] = {k: v for k, v in out["value"].items() if k != "amount"}
    return out


def capped_digest(x: dict) -> str:
    """Spec 5.10: the `effect_digest` of an approval that names a `max_value`."""
    return digest(capped_identity(x))


# ---------------- canonical order (spec 10.2.1, v0.3.28) ----------------
# A verdict is a function of the evidence, not of how a packet lists it. Each top-level array is evaluated in an order
# derived from what its records sign: invocations by their signed precedence (lineage, and in an AMEP 0.3 packet the
# host's session sequence), then by time; every other array by its records' own time. Ties fall to the record's id and
# then its digest, so the order is total and two verifiers derive the same one from any serialization of the packet.
def order_time(o):
    """The time a record gives itself, for its place in the canonical order: t, executed.t, issued_at or as_of."""
    if not isinstance(o, dict):
        return None
    for v in (o.get("t"), (o.get("executed") or {}).get("t") if isinstance(o.get("executed"), dict) else None,
              o.get("issued_at"), o.get("as_of")):
        if v is None:
            continue
        try:
            return float(to_time(v))
        except (Malformed, TypeError, ValueError):
            return None
    return None


def order_key(o):
    """(no time, time, id as UTF-16 code units, digest): records with a time first, by time; ties by id, then digest.
    Ids compare by UTF-16 code units, as JCS orders member names, so that every verifier breaks a tie the same way."""
    tm = order_time(o)
    i = o.get("id") if isinstance(o, dict) else None
    try:
        d = digest(o)
    except Exception:   # a packet that can't be canonicalized is malformed and reported as such; order it as given
        d = ""
    return (0 if tm is not None else 1, tm if tm is not None else 0.0,
            i.encode("utf-16-be", "surrogatepass") if isinstance(i, str) else b"", d)


def session_of(i, v03: bool):
    """spec 10.2.1: an invocation's place in its host's session sequence, (session, signing key, seq), or None."""
    if not v03 or not isinstance(i, dict) or "seq" not in i:
        return None
    s, c = i.get("seq"), i.get("correlation")
    sess = c.get("session_ref") if isinstance(c, dict) else None
    kid = (i.get("proof") or {}).get("kid") if isinstance(i.get("proof"), dict) else None
    if isinstance(s, bool) or not isinstance(s, int) or s < 0 or not isinstance(sess, str) or not sess or not isinstance(kid, str):
        return None
    return sess, kid, s


def causal_order(invocations: list, v03: bool) -> list:
    """spec 10.2.1: invocations in canonical order. A call follows every call it is derived_from and, in an AMEP 0.3
    packet, every call its own signing key numbered earlier in the same session (seq). Among the calls that no such edge
    orders, the earliest by order_key goes first. Contradictory edges (a cycle) are broken the same way, and the lineage
    check (spec 10.6) then reports the reference that points forward."""
    n = len(invocations)
    keys = [order_key(i) for i in invocations]
    idx = {}
    for k, i in enumerate(invocations):
        if isinstance(i, dict) and isinstance(i.get("id"), str):
            idx.setdefault(i["id"], k)
    preds = [set() for _ in range(n)]
    for k, i in enumerate(invocations):
        if not isinstance(i, dict):
            continue
        df = i.get("derived_from")
        for j in df if isinstance(df, list) else []:
            if isinstance(j, str) and j in idx and idx[j] != k:
                preds[k].add(idx[j])
    sess = [session_of(i, v03) for i in invocations]
    for a in range(n):
        for b in range(n):
            if sess[a] and sess[b] and sess[a][:2] == sess[b][:2] and sess[a][2] < sess[b][2]:
                preds[b].add(a)
    placed, done, out = [], set(), []
    remaining = list(range(n))
    while remaining:
        ready = [k for k in remaining if preds[k] <= done] or remaining
        k = min(ready, key=lambda x: keys[x])
        remaining.remove(k)
        done.add(k)
        out.append(invocations[k])
    return out


def canonical_packet(packet: dict) -> dict:
    """spec 10.2.1 (v0.3.28): the packet with every top-level array in canonical order. Evaluation reads only this form,
    and the packet digest a state record names (spec 10.7.1) is taken over it."""
    v03 = packet.get("amep_version") == "0.3"
    out = dict(packet)
    for k, v in packet.items():
        if isinstance(v, list):
            out[k] = causal_order(v, v03) if k == "invocations" else sorted(v, key=order_key)
    return out


# ---------------- class floors (spec 5.1.3.1, v0.3.28) ----------------
# The lowest effect class an action can have, whoever declares it. A registry entry (spec 19.10) applies to every AMEP 0.3
# packet; a grant may add its own (`floors`), for actions the registry doesn't name, and a delegation can only add more.
CLASS_FLOORS = (("mail.send", "external_send"), ("pay.*", "financial"), ("fs.delete", "destructive"),
                ("db.delete", "destructive"), ("vcs.push", "write_shared"))


def floors_ok(v) -> bool:
    """A grant's `floors`: a non-empty list of exactly {actions, effect}, actions a non-empty list of patterns."""
    return (isinstance(v, list) and bool(v) and all(
        isinstance(f, dict) and set(f) == {"actions", "effect"} and f["effect"] in CEILING and isinstance(f["actions"], list)
        and bool(f["actions"]) and all(isinstance(p, str) and p for p in f["actions"]) for f in v))


def class_floor(action, nodes=()) -> int:
    """The index in CEILING of the lowest class `action` can have: the registry's floor and every floor a grant on the
    chain states for it. -1 where none applies."""
    if not isinstance(action, str):
        return -1
    f = [CEILING.index(c) for p, c in CLASS_FLOORS if pat_match(action, p)]
    for n in nodes:
        if isinstance(n, dict) and floors_ok(n.get("floors")):
            f += [CEILING.index(x["effect"]) for x in n["floors"] if any(pat_match(action, p) for p in x["actions"])]
    return max(f, default=-1)


# ---------------- signatures (spec 12.2) ----------------
# One exact Ed25519 acceptance rule (v0.3), applied before the library check, because libraries disagree on edge
# cases (Chalkias et al., "Taming the many EdDSAs", 2020). Measured: with OpenSSL 3.6 the identity public key
# accepts the signature (R = identity, S = 0) for EVERY message, while OpenSSL 4.1 rejects it, so two verifiers
# disagreed on the same packet. AMEP rejects:
#   - S >= L (malleable signatures);
#   - a public key A or commitment R whose encoding is non-canonical (y >= p) or a point of small order.
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_SMALL_ORDER_Y = frozenset({0, 1, _P - 1} | {int.from_bytes(bytes.fromhex(h), "little") for h in (
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")})


def _point_ok(b: bytes) -> bool:
    if len(b) != 32:
        return False
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    return y < _P and y not in _SMALL_ORDER_Y


def ed25519_strict_ok(pub: bytes, sig: bytes) -> bool:
    """The encoding checks of spec 12.2 (v0.3): canonical, non-small-order A and R, and S < L."""
    return len(sig) == 64 and _point_ok(pub) and _point_ok(sig[:32]) and int.from_bytes(sig[32:], "little") < _L


SIG_CONTEXT = b"AMEP-v0.3"
HEX64, HEX128 = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"^[0-9a-f]{128}$")


def signing_input(obj: dict) -> bytes:
    """Spec 12.2. A version-2 proof signs a domain-separated input, so a signature made by the same key for
    another object kind, or for another system entirely, can never be presented as this AMEP object:
        "AMEP-v0.3" 0x00 kind 0x00 canon(object without proof)
    A proof without "v" (version 1, AMEP v0.2) signs canon(object without proof), exactly as before."""
    body = canon({k: v for k, v in obj.items() if k != "proof"})
    pv = (obj.get("proof") or {}).get("v")
    if pv == 2 and not isinstance(pv, bool):
        return SIG_CONTEXT + b"\x00" + str(obj.get("kind", "")).encode("utf-8") + b"\x00" + body
    return body


def own_time(obj):
    """An object's own time: t, executed.t, or for a grant (mandate or delegation) its claimed issued_at (v0.3.22)."""
    if "t" in obj:
        return obj["t"]
    if isinstance(obj.get("executed"), dict) and "t" in obj["executed"]:
        return obj["executed"]["t"]
    if obj.get("kind") in ("mandate", "delegation", "approval") and "issued_at" in obj:
        return obj["issued_at"]   # an approval is placed by its issued_at (spec 5.10, v0.3.28)
    return None


def key_status_ok(k: dict, obj: dict) -> bool:
    """Spec 12.4: a key marked revoked, or used outside its nbf-exp interval, signs nothing. An object is placed in the
    key's interval by its own time (t, or executed.t); an object with no time of its own is checked for revocation only."""
    # v0.3.22 (stafordtituss/amep#125): a grant is placed by its signer's claimed issued_at, and a key may carry
    # revoked_at, the instant from which it signs nothing
    if "revoked" in k and k["revoked"] is not False:
        return False
    if "nbf" not in k and "exp" not in k and "revoked_at" not in k:
        return True
    own = own_time(obj)
    if own is None:
        return True
    try:
        t = to_time(own)
        if "nbf" in k and t < to_time(k["nbf"]):
            return False
        if "exp" in k and t >= to_time(k["exp"]):
            return False
        if "revoked_at" in k and t >= to_time(k["revoked_at"]):
            return False
        return True
    except (Malformed, TypeError, ValueError):
        return False


def verify_sig(obj, keys: dict, require_v2: bool = False) -> bool:
    if not isinstance(obj, dict):
        return False
    proof = obj.get("proof") or {}
    k = keys.get(proof.get("kid"))
    if not k or proof.get("alg") != "Ed25519" or k.get("alg") != "Ed25519":
        return False
    pv = proof.get("v", 1)
    if isinstance(pv, bool) or pv not in (1, 2) or (require_v2 and pv != 2):
        return False  # AMEP v0.3 packets must use domain-separated proofs (spec 16)
    if not isinstance(k.get("x"), str) or not HEX64.match(k["x"]) or not isinstance(proof.get("sig"), str) or not HEX128.match(proof["sig"]):
        return False  # spec 12.2: lowercase hex of exactly 32 and 64 bytes; no whitespace or other forms
    if not set(k.get("roles", [])) & signer_roles(obj.get("kind")):
        return False  # valid key, wrong role: e.g. a host key minting a mandate or approving its own action
    if not key_status_ok(k, obj):
        return False  # spec 12.4: revoked, or outside the key's validity interval
    try:
        pub, sig = bytes.fromhex(k["x"]), bytes.fromhex(proof["sig"])
        if not ed25519_strict_ok(pub, sig):
            return False
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, signing_input(obj))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError, Malformed):
        return False


def sig_cause(obj, keys: dict) -> str:
    """Why a required signature was not accepted (spec 10.5.1, v0.3): for a signature gap's `cause`. Called only
    after verify_sig has refused the object; the order is fixed so that every verifier gives the same cause."""
    if not isinstance(obj, dict) or not isinstance(obj.get("proof"), dict):
        return "missing"
    kid = obj["proof"].get("kid")
    k = keys.get(kid) if isinstance(kid, str) else None
    if not isinstance(k, dict):
        return "unknown_key"
    roles = k.get("roles") if isinstance(k.get("roles"), list) else []
    if not set(r for r in roles if isinstance(r, str)) & signer_roles(obj.get("kind")):
        return "role"
    if not key_status_ok(k, obj):
        return "key_status"
    return "invalid"


def kid_of(obj, v03: bool):
    """The key id a record is signed under: its proof's kid, or for a proof set (spec 12.5.2, v0.3.23) the group it names."""
    if isinstance(obj, dict) and isinstance(obj.get("proof"), dict) and isinstance(obj["proof"].get("kid"), str):
        return obj["proof"]["kid"]
    if v03 and isinstance(obj, dict) and isinstance(obj.get("proofs"), list) and isinstance(obj.get("signer"), str):
        return obj["signer"]
    return None


def proof_set(obj, keys: dict, v03: bool):
    """Spec 12.5.2 (v0.3.23): a revocation or status signed by a group of keys with a threshold (key-set `group`), carrying
    `signer` and `proofs`, one version-2 proof per member over the record without `proofs`. None if obj is not a proof
    set; otherwise {"state": "ok" | "bad" | "short", "cause": ...}. Every proof must verify; fewer than `threshold`
    distinct members is not a body action ("short"), which is ignored, not unverifiable. After TUF's role thresholds,
    RFC 7515 7.2.1 and RFC 9052 4.1: each signer stays visible, which a threshold signature (RFC 9591) would hide."""
    if not v03 or not isinstance(obj, dict) or "proofs" not in obj:
        return None
    if ("proof" in obj or obj.get("kind") not in ("revocation", "status") or not isinstance(obj["proofs"], list) or not obj["proofs"]
            or not isinstance(obj.get("signer"), str)):
        return {"state": "bad", "cause": "missing"}
    g = keys.get(obj["signer"])
    grp = g.get("group") if isinstance(g, dict) else None
    if (not isinstance(grp, dict) or not isinstance(grp.get("members"), list) or isinstance(grp.get("threshold"), bool)
            or not isinstance(grp.get("threshold"), int) or grp["threshold"] < 1):
        return {"state": "bad", "cause": "unknown_key"}
    roles = g.get("roles") if isinstance(g.get("roles"), list) else []
    if not set(r for r in roles if isinstance(r, str)) & signer_roles(obj.get("kind")):
        return {"state": "bad", "cause": "role"}
    bare = {m: v for m, v in obj.items() if m != "proofs"}
    counted = set()
    for pr in obj["proofs"]:
        if (not isinstance(pr, dict) or pr.get("alg") != "Ed25519" or isinstance(pr.get("v"), bool) or pr.get("v") != 2
                or not isinstance(pr.get("kid"), str)):
            return {"state": "bad", "cause": "invalid"}
        k = keys.get(pr["kid"])
        if not isinstance(k, dict) or k.get("alg") != "Ed25519":
            return {"state": "bad", "cause": "unknown_key"}
        if not key_status_ok(k, obj):
            return {"state": "bad", "cause": "key_status"}
        if not isinstance(k.get("x"), str) or not HEX64.match(k["x"]) or not isinstance(pr.get("sig"), str) or not HEX128.match(pr["sig"]):
            return {"state": "bad", "cause": "invalid"}
        try:
            pub, sig = bytes.fromhex(k["x"]), bytes.fromhex(pr["sig"])
            if not ed25519_strict_ok(pub, sig):
                return {"state": "bad", "cause": "invalid"}
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, signing_input(dict(bare, proof=pr)))
        except (InvalidSignature, ValueError, KeyError, TypeError, Malformed):
            return {"state": "bad", "cause": "invalid"}
        if pr["kid"] in grp["members"]:
            counted.add(pr["kid"])
    return {"state": "ok"} if len(counted) >= grp["threshold"] else {"state": "short", "cause": "below_threshold"}


# ---------------- claim algebra (spec 6.3, 7) ----------------
def pat_match(value: str, pattern: str) -> bool:
    return pattern == "*" or value == pattern or (pattern.endswith("*") and value.startswith(pattern[:-1]))


def subsumed(child_pats, parent_pats) -> bool:
    return all(any(p == "*" or c == p or (p.endswith("*") and c.rstrip("*").startswith(p[:-1])) for p in parent_pats)
               for c in child_pats)


# grants (spec 5.3, v0.3): authority as a union of (actions x resources) products instead of one product. Plain
# actions and resources are one grant. Used only in v0.3 packets; elsewhere the original single-product rules apply.
def _uses_grants(c: dict, v03: bool) -> bool:
    return v03 and "grants" in c


def grants_of(c: dict, v03: bool) -> list:
    return c["grants"] if _uses_grants(c, v03) else [{"actions": c["actions"], "resources": c["resources"]}]


def narrower(child: dict, parent: dict, v03: bool = False) -> tuple[bool, str]:
    if _uses_grants(child, v03) or _uses_grants(parent, v03):
        # every child grant must lie within one parent grant (sound: it never accepts a widening)
        pg = grants_of(parent, v03)
        if not all(any(subsumed(g["actions"], G["actions"]) and subsumed(g["resources"], G["resources"]) for G in pg)
                   for g in grants_of(child, v03)):
            return False, "grants widened"
    else:
        if not subsumed(child["actions"], parent["actions"]): return False, "actions widened"
        if not subsumed(child["resources"], parent["resources"]): return False, "resources widened"
    if not set(child.get("data", [])) <= set(parent.get("data", [])): return False, "data classes widened"
    if CEILING.index(child["ceiling"]) > CEILING.index(parent["ceiling"]): return False, "effect ceiling raised"
    if to_time(child["exp"]) > to_time(parent["exp"]): return False, "validity extended"
    if "nbf" in parent and ("nbf" not in child or to_time(child["nbf"]) < to_time(parent["nbf"])):
        return False, "validity extended (nbf)"
    if "purpose" in parent and child.get("purpose") != parent["purpose"]: return False, "purpose changed"
    # spec 7.1: denies only grow. Every parent deny must be covered by an equal-or-broader child deny.
    for key in ("deny_actions", "deny_resources"):
        if not all(subsumed([p], child.get(key, [])) for p in parent.get(key, [])):
            return False, f"{key} removed"
    # spec 5.3 (v0.3.2): audiences only narrow. A parent that names audiences binds every child to a subset of them.
    if "audiences" in parent and not ("audiences" in child and subsumed(child["audiences"], parent["audiences"])):
        return False, "audiences widened"
    if "budget" in parent and child.get("budget", parent["budget"]) > parent["budget"]: return False, "risk budget widened"
    # spec 7.2: absent depth on the parent = unbounded; depth 0 = no further delegation;
    # otherwise the child MUST carry a strictly smaller depth
    if "depth" in parent:
        if parent["depth"] == 0: return False, "parent may not be delegated (depth 0)"
        if "depth" not in child: return False, "delegation depth missing under a bounded parent"
        if child["depth"] >= parent["depth"]: return False, "delegation depth not decreasing"
    return True, ""


def meet(a: dict, b: dict, v03: bool = False) -> dict:
    if _uses_grants(a, v03) or _uses_grants(b, v03):
        pairs = [{"actions": [x for x in g["actions"] if subsumed([x], G["actions"])],
                  "resources": [x for x in g["resources"] if subsumed([x], G["resources"])]}
                 for g in grants_of(a, v03) for G in grants_of(b, v03)]
        m = {"grants": [p for p in pairs if p["actions"] and p["resources"]]}
    else:
        m = {"actions": [x for x in a["actions"] if subsumed([x], b["actions"])],
             "resources": [x for x in a["resources"] if subsumed([x], b["resources"])]}
    m |= {"data": sorted(set(a.get("data", [])) & set(b.get("data", []))),
         "ceiling": CEILING[min(CEILING.index(a["ceiling"]), CEILING.index(b["ceiling"]))],
         "exp": min(to_time(a["exp"]), to_time(b["exp"]))}
    nbfs = [to_time(c["nbf"]) for c in (a, b) if "nbf" in c]
    if nbfs: m["nbf"] = max(nbfs)
    if "purpose" in a or "purpose" in b: m["purpose"] = a.get("purpose", b.get("purpose"))
    if "audiences" in a or "audiences" in b:          # audiences intersect (v0.3.2)
        m["audiences"] = ([x for x in a["audiences"] if subsumed([x], b["audiences"])] if "audiences" in a and "audiences" in b
                          else a.get("audiences", b.get("audiences")))
    for key in ("deny_actions", "deny_resources"):   # denies are unioned: no hop or intent can lift one
        if key in a or key in b: m[key] = sorted(set(a.get(key, [])) | set(b.get(key, [])))
    return m


def within_declared(x: dict, inv: dict, v03: bool = False) -> bool:
    """spec 5.8 (v0.3.3): an executed effect matches its call's declaration. A call whose effects are not known in
    advance, such as a shell command, may declare a `scope` {actions, resources} instead of naming one effect: an
    effect then matches when its action and resource fall within the scope and its class is at most the declared
    class. Found while importing Kilo Code sessions, where an allowed command writes files the call did not name."""
    d = inv["declared"]
    sc = d.get("scope") if v03 else None
    # spec 5.9.3 (v0.3.17): where the observer resolved the resource the call named to another one (a link, an alias, a
    # relative path), the receipt names the resource affected in `resource` and the one the call named in `requested`.
    # The declaration is matched against the name; authority is judged on the resource affected. Raised by Justin
    # Cappos at the in-toto community meeting, 4 Dec 2026: a link inside the grant can lead to a file outside it.
    if v03 and "requested" in x:
        x = {**x, "resource": x["requested"]}
    # spec 5.8 (v0.3.6), stafordtituss/amep#14: where both the call and its receipt state a purpose, they must agree
    if v03 and isinstance(d.get("purpose"), str) and isinstance(x.get("purpose"), str) and x["purpose"] != d["purpose"]:
        return False
    if sc is None:
        return (x["action"], x["resource"]) == (d["action"], d["resource"])
    return (any(pat_match(x["action"], p) for p in sc["actions"]) and any(pat_match(x["resource"], p) for p in sc["resources"])
            and CEILING.index(x["effect"]) <= CEILING.index(d["effect"]))


def scope_well_formed(sc) -> bool:
    return (isinstance(sc, dict) and set(sc) == {"actions", "resources"}
            and all(isinstance(sc[k], list) and sc[k] and all(isinstance(v, str) and v for v in sc[k]) for k in ("actions", "resources")))


def purpose_of(x: dict, inv: dict, v03: bool = False):
    """spec 5.8 (v0.3.6), stafordtituss/amep#14: the purpose an effect was carried out for is the one its receipt
    states, else the one its call declared. Undeclared, it is unknown, and the claims' purpose isn't checked: AMEP can
    check a stated purpose, never an intention nobody recorded."""
    if not v03:
        return None
    if isinstance(x.get("purpose"), str):
        return x["purpose"]
    p = inv["declared"].get("purpose")
    return p if isinstance(p, str) else None


def effect_ok(x: dict, c: dict, v03: bool = False, purpose=None) -> tuple[bool, str]:
    gs = grants_of(c, v03)
    act = [g for g in gs if any(pat_match(x["action"], p) for p in g["actions"])]
    if not act: return False, "action outside claims"
    if any(pat_match(x["action"], p) for p in c.get("deny_actions", [])): return False, "action denied"
    # with grants, the action and the resource must fall within the same grant
    if not any(any(pat_match(x["resource"], p) for p in g["resources"]) for g in act): return False, "resource outside claims"
    if any(pat_match(x["resource"], p) for p in c.get("deny_resources", [])): return False, "resource denied"
    if CEILING.index(x["effect"]) > CEILING.index(c["ceiling"]): return False, "effect above ceiling"
    if purpose is not None and "purpose" in c and purpose != c["purpose"]: return False, "purpose outside claims"
    # spec 5.3 (v0.3.2), from stafordtituss/amep#16: an effect sent to a service the principal never named is outside
    # authority, even when its action and resource are in scope (a presentation replayed to another audience)
    if "audiences" in c and isinstance(x.get("audience"), str) and not any(pat_match(x["audience"], p) for p in c["audiences"]):
        return False, "audience outside claims"
    for d in x.get("released", []):
        if d not in c.get("data", []): return False, f"released {d} not allowed"
    if to_time(x["t"]) > to_time(c["exp"]): return False, "after validity"
    if "nbf" in c and to_time(x["t"]) < to_time(c["nbf"]): return False, "before validity"
    return True, ""


def cost(x: dict, floor: int = -1) -> int:
    """spec 9.1. floor (v0.3.28, spec 5.1.3.1): the class floor of x's action; the base is that of the higher of the two,
    so a receipt that records a class below its action's floor is charged at the floor."""
    eff = CEILING[max(CEILING.index(x["effect"]), floor)]
    mult = max([DATA_MULT.get(d.split("->")[0], 1) for d in x.get("released", [])] or [1])
    rev = 1 if eff == "read" or (x.get("reversible") and eff != "external_send") else 3
    return COST_BASE[eff] * mult * rev


# ---------------- quantities and limits (spec 5.9, 7.6, v0.3) ----------------
# An executed effect may carry value = {amount, unit}: an exact decimal string and a unit such as "iso4217:EUR",
# a CAIP-19 asset id, "count:records" or "bytes". Claims may carry limits that cap it per call and per period.
# Amounts are compared as exact decimals (scaled integers), never as floats. Points (spec 9) still apply too.
AMOUNT = re.compile(r"^(0|[1-9][0-9]{0,38})(\.[0-9]{1,18})?$")
UNIT = re.compile(r"^[a-z][a-z0-9-]{0,31}:[!-~]{1,128}$")
_SCALE = 10 ** 18
MONEY_UNITS = ("iso4217:", "caip19:")
CLAIM_MEMBERS = {"actions", "resources", "grants", "data", "ceiling", "exp", "nbf", "purpose", "deny_actions", "deny_resources",
                 "depth", "budget", "limits", "audiences", "approval_order", "epoch_bound",   # epoch_bound: v0.3.57 (spec 5.12.14)
                 "restore"}   # v0.3.59 (spec 5.12.16)
MAX_RESTORE_WINDOW = 86400   # spec 5.12.16 (v0.3.59): authority to undo outlasts a revocation by at most a day
MAX_COMPETENCE_AGE = 31536000   # spec 5.12.16 (v0.3.63): a competence check a grant accepts is at most a year old
DEADLINE_SOURCES = ("change", "plan", "target", "grant")   # spec 5.12.16: on a tie, the first named decides
DIGEST_FORM = re.compile(r"^[a-z0-9-]{1,32}:[0-9a-f]{32,128}$")   # spec 5.12.16: target_state digests, <algorithm>:<hex>
# spec 5.12.16 (v0.3.63) [LN-31]: the reasons for a revocation or a suspension that disqualify the holder from acting at all,
# even to undo, and the cause each gives. The right to restore survives them: a party the grant names in restore.by may use it.
DISQUALIFYING = {"compromise": "compromise", "key_compromise": "compromise", "malfunction": "actor_unfit"}
# spec 5.12.16 (v0.3.63): why competence to undo isn't shown, by cause
COMPETENCE_GAPS = {
    "actor_unstated": "the call names no actor to match a competence check to",
    "config_unstated": "the call names no configuration it acted in (config_digest)",
    "competence_missing": "no check of its actor, signed by a reviewer before the call, is shown",
    "competence_stale": "every check of the configuration that acted is past its max_age or its own expiry",
    "config_mismatch": "the checks shown tested another configuration than the one that acted",
    "competence_boundary": "the check's end is within the clocks' bound of the call",
    "competence_order": "a pass and a fail of the configuration that acted are too close for the clocks to order",
    "recovery_incomplete": "after the last fail of the configuration that acted, fewer passes than the grant asks for are shown",
    "recovery_unconfirmed": "no pass after the last fail of the configuration that acted is confirmed by the party the grant names",
}


def _after_fail_ok(v) -> bool:
    """spec 5.12.16 (v0.3.63): restore.competence.after_fail {passes?, confirmed_by?}, not empty; passes from 1 to 256."""
    return (isinstance(v, dict) and bool(v) and set(v) <= {"passes", "confirmed_by"}
            and ("passes" not in v or (unsigned_integer(v["passes"]) and 1 <= v["passes"] <= 256))
            and ("confirmed_by" not in v or _ids_ok(v["confirmed_by"])))
MAX_REVERSES = 256   # spec 5.12.16 (v0.3.63) [LN-30]: the most effects one call may put back


def as_ids_(v) -> list:
    """A key id or operator, or a list of them, as a list (the ids of `by` and `operator` members)."""
    return [v] if isinstance(v, str) else [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def receiver_revert(e, effects, vsig, v03):
    """spec 5.12.16 (v0.3.63) [LN-09], Venkata Ramanaiah Chintha (R4 option a): a receiver that puts a change back on its own,
    as NETCONF's confirmed commit does when nobody confirms in time (RFC 6241, 8.4). An effect with no invocation, signed by the
    key that signed the receipt of the change it reverses, on the same target, at or after that receipt's restore_window ends,
    or at any time where that receipt committed revert_on_timeout. No agent acted, so nothing is charged. The reason, or None."""
    if not (v03 and isinstance(e, dict) and "invocation" not in e and isinstance(e.get("reverses"), str) and isinstance(e.get("executed"), dict)
            and receipt_problem(e) is None and vsig(e)):
        return None
    e0 = next((x for x in effects if isinstance(x, dict) and x is not e and x.get("id") == e["reverses"] and isinstance(x.get("executed"), dict)
               and receipt_problem(x) is None and vsig(x)), None)
    if e0 is None or kid_of(e0, v03) != kid_of(e, v03) or e0["executed"].get("resource") != e["executed"].get("resource"):
        return None
    try:
        t, t0 = to_time(e["executed"]["t"]), to_time(e0["executed"]["t"])
    except (Malformed, TypeError, ValueError):
        return None
    if e0.get("revert_on_timeout") is True and ms(t0) < ms(t):
        return f"receiver revert: {show_id(e.get('id'))} puts back {e0['id']}, as its receipt committed (revert_on_timeout); no agent acted"
    if restore_window_ok(e0.get("restore_window")) and ms(t) >= ms(t0 + e0["restore_window"]):
        return f"receiver revert: {show_id(e.get('id'))} puts back {e0['id']} at the end of its restore_window, unconfirmed; no agent acted"
    return None


def reverses_members(v):
    """spec 5.12.16 (v0.3.63) [LN-30]: what a call's `reverses` names: one effect id, or a non-empty list of distinct ones.
    None where it is of another form."""
    if isinstance(v, str):
        return [v]
    if (isinstance(v, list) and 0 < len(v) <= MAX_REVERSES and all(isinstance(m, str) and m for m in v)
            and len(set(v)) == len(v)):
        return list(v)
    return None


MAX_JOINT = 64   # spec 5.12.16 (v0.3.63): the most joint groups one plan may name


def joint_problem(j, members) -> str | None:
    """spec 5.12.16 (v0.3.63), joint restoration (Venkata Ramanaiah Chintha's question, Muntaser Syed's reading): a plan's
    groups of members put back together, each {id, members, disallow?}. A state in between is the members put back in it,
    some but not all; disallow lists those the plan disallows (absent: every one)."""
    if not (isinstance(j, list) and 0 < len(j) <= MAX_JOINT and all(isinstance(x, dict) for x in j)):
        return "a plan's joint must be a non-empty list of groups"
    ids = [x.get("id") for x in j]
    if not all(isinstance(i, str) and i for i in ids) or len(set(ids)) != len(ids):
        return "each joint group of a plan must have an id of its own"
    for x in j:
        m = x.get("members")
        if not (isinstance(m, list) and 2 <= len(m) <= MAX_REVERSES and all(isinstance(e, str) and e in members for e in m) and len(set(m)) == len(m)):
            return "a joint group's members must be at least two distinct members of its plan"
        d = x.get("disallow")
        if "disallow" in x and not (isinstance(d, list) and 0 < len(d) <= MAX_REVERSES and all(
                isinstance(st, list) and 0 < len(st) < len(m) and all(isinstance(e, str) and e in m for e in st) and len(set(st)) == len(st) for st in d)):
            return "a joint group's disallow must list states in between, each some but not all of its members"
    return None


def transition_problem(t, members) -> str | None:
    """spec 5.12.16 (v0.3.63): a transition record of a joint group: the group's states in the order its signer saw them,
    each the members put back."""
    st = t.get("states")
    if not (isinstance(t.get("id"), str) and t["id"] and _time_ok(t.get("t"))):
        return "a transition record must have an id and a t"
    if not (isinstance(st, list) and 0 < len(st) <= 1024 and all(
            isinstance(x, list) and all(isinstance(e, str) and e in members for e in x) and len(set(x)) == len(x) for x in st)):
        return "a transition record's states must each list distinct members of its group"
    return None


def restore_window_ok(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v <= MAX_RESTORE_WINDOW


def plan_problem(g, grants) -> str | None:
    """spec 5.12.16 (v0.3.59): a plan record: the effects of one grant that belong together, and which depend on which
    (edges [a, b]: b depends on a, so b is reversed first)."""
    ms_ = g.get("members")
    if not (isinstance(g.get("id"), str) and g["id"] and g.get("kind") == "plan" and g.get("authority_ref") in grants):
        return "a plan must have an id and kind plan, and name a grant of the chain in authority_ref"
    if not (isinstance(ms_, list) and ms_ and all(isinstance(m, str) and m for m in ms_) and len(set(ms_)) == len(ms_)):
        return "a plan's members must be distinct effect ids"
    e = g.get("edges", [])
    if not (isinstance(e, list) and all(isinstance(x, list) and len(x) == 2 and x[0] in ms_ and x[1] in ms_ and x[0] != x[1] for x in e)):
        return "a plan's edges must be pairs of two of its members"
    if "window" in g and not restore_window_ok(g["window"]):
        return f"a plan's window must be more than 0 and at most {MAX_RESTORE_WINDOW} seconds"
    if "separable" in g and not isinstance(g["separable"], bool):   # v0.3.63 [LN-30]
        return "a plan's separable must be true or false"
    if "joint" in g and joint_problem(g["joint"], ms_) is not None:   # v0.3.63: joint restoration
        return joint_problem(g["joint"], ms_)
    # v0.3.63 [LN-20]: a compensation approved in advance: {effect id: the digest of the state it leaves}, with the plan's time
    if "t" in g and not _time_ok(g["t"]):
        return "a plan's t must be a time"
    c = g.get("compensate")
    if "compensate" in g and not (isinstance(c, dict) and c and "t" in g and all(k in ms_ and isinstance(v, str) and DIGEST_FORM.match(v) for k, v in c.items())):
        return "a plan's compensate must map some of its members to digests, and the plan must have a t"
    return None
LIMIT_MEMBERS = {"unit", "per_effect", "per_call", "per_period", "period", "actions", "counted_by"}
INTEGER_AMOUNT = re.compile(r"^(0|[1-9][0-9]{0,38})$")
PERIOD_KEY = re.compile(r"^[1-9][0-9]{0,15}$")


def amount_units(s, unit: str | None = None) -> int:
    """'1200.50' -> 1200500000000000000000 (units of 10^-18). Rejects signs, exponents, leading zeros, > 18 decimals.
    Amounts in caip19: units are integers in the asset's smallest unit, as the chain records them (spec 5.9.2)."""
    if unit is not None and unit.startswith("caip19:") and not (isinstance(s, str) and INTEGER_AMOUNT.match(s)):
        raise Malformed(f"amount {s!r} in {unit} must be an integer in the asset's smallest unit")
    if not isinstance(s, str) or not AMOUNT.match(s):
        raise Malformed(f"malformed amount {s!r} (a decimal string such as \"1200.00\" is required)")
    if unit is not None and unit.startswith("caip19:") and not INTEGER_AMOUNT.match(s):
        raise Malformed(f"amount {s!r} in {unit} must be an integer in the asset's smallest unit")
    ip, _, fp = s.partition(".")
    return int(ip) * _SCALE + int((fp + "0" * 18)[:18])


def period_spent_of(v: dict, unit: str) -> dict:
    """value.period_spent: the observer's own totals, keyed by period length in seconds (spec 5.9.2). Each is
    {"from": <window start>, "total": <amount>}, or a bare amount, which names no window and so never counts as a limit's
    total (amep#10). Returns {period: (window start or None, amount)}."""
    ps = v.get("period_spent", {})
    if not isinstance(ps, dict) or not all(isinstance(k, str) and PERIOD_KEY.match(k) for k in ps):
        raise Malformed("period_spent must map period lengths in seconds to totals, for example {\"2592000\": {\"from\": 0, \"total\": \"300.00\"}}")
    out = {}
    for k, a in ps.items():
        if isinstance(a, dict):
            if set(a) != {"from", "total"}:
                raise Malformed("a period_spent total must be {from, total}")
            out[k] = (to_time(a["from"]), amount_units(a["total"], unit))
        else:
            out[k] = (None, amount_units(a, unit))
    return out


def _unit(u) -> str:
    if not isinstance(u, str) or not UNIT.match(u):
        raise Malformed(f"malformed unit {u!r}")
    return u


def is_extension_member(name: str) -> bool:
    """Spec 16: extension members start with x- or are reverse-DNS names. They never change an outcome."""
    return name.startswith("x-") or "." in name


def check_limits(lims) -> list:
    if not isinstance(lims, list) or not lims:
        raise Malformed("limits must be a non-empty array")
    for lim in lims:
        if not isinstance(lim, dict):
            raise Malformed("limit must be an object")
        unit = _unit(lim.get("unit"))
        for k in ("per_effect", "per_call"):
            if k in lim:
                amount_units(lim[k], unit)
        if ("per_period" in lim) != ("period" in lim):
            raise Malformed("per_period and period go together")
        if "counted_by" in lim and not (isinstance(lim["counted_by"], str) and lim["counted_by"]):
            raise Malformed("counted_by must name an observer")
        if "per_period" in lim:
            amount_units(lim["per_period"], unit)
            if isinstance(lim["period"], bool) or not isinstance(lim["period"], (int, float)) or lim["period"] != int(lim["period"]) or lim["period"] <= 0:
                raise Malformed("period must be a positive integer number of seconds")
        if "actions" in lim and not (isinstance(lim["actions"], list) and all(isinstance(p, str) for p in lim["actions"])):
            raise Malformed("limit actions must be an array of action patterns")
    return lims


def period_key(n: dict, lim: dict, unit: str, t) -> str:
    """The running-total key of one limit window (spec 7.6): one total per limit, so limits that differ only in their
    actions are separate caps (amep#10)."""
    anchor = to_time(n["claims"]["nbf"]) if "nbf" in n["claims"] else 0
    window = int((to_time(t) - anchor) // lim["period"])
    return f"{n['id']}|{unit}|{lim['period']}|{window}" + (f"|{','.join(sorted(lim['actions']))}" if "actions" in lim else "")


def window_start(n: dict, lim: dict, t) -> float:
    """Start time of the limit window that contains t (spec 7.6): windows of `period` seconds from the node's nbf, or 0."""
    anchor = to_time(n["claims"]["nbf"]) if "nbf" in n["claims"] else 0
    return anchor + int((to_time(t) - anchor) // lim["period"]) * lim["period"]


def check_reserve(r) -> dict:
    """An invocation's reserve (spec 5.8, v0.3): {amount, unit}, the most the call can move in the unit."""
    if not isinstance(r, dict) or set(r) != {"amount", "unit"}:
        raise Malformed("reserve must be an object with exactly amount and unit")
    amount_units(r["amount"], _unit(r["unit"]))
    return r


def held_of(state: dict) -> dict:
    """Verifier state's holds (spec 10.7, v0.3): invocation digest -> {invocation, amounts: {period key: amount | None}}."""
    h = state.get("held", {})
    if not isinstance(h, dict) or not all(
            isinstance(v, dict) and isinstance(v.get("invocation"), str) and isinstance(v.get("amounts"), dict)
            and all(a is None or (isinstance(a, str) and AMOUNT.match(a)) for a in v["amounts"].values()) for v in h.values()):
        raise Malformed("state.held must map invocation digests to {invocation, amounts}")
    return h


def operations_of(state: dict, name: str) -> dict:
    """Verifier state's operation records (spec 5.8.1, v0.3.2): operation -> {invocation, digest} of the attempt that
    holds it (outcome unknown) or that took effect. One logical operation may be attempted several times; at most one
    attempt may take effect, and while one attempt's outcome is unknown, later attempts are held, whatever authorizes them."""
    h = state.get(name, {})
    if not isinstance(h, dict) or not all(
            isinstance(k, str) and isinstance(v, dict) and set(v) == {"invocation", "digest"}
            and isinstance(v["invocation"], str) and isinstance(v["digest"], str) and HEX64.match(v["digest"])
            for k, v in h.items()):
        raise Malformed(f"state.{name} must map operation ids to {{invocation, digest}}")
    return h


def approvals_held_of(state: dict) -> dict:
    """Verifier state's approval holds (spec 5.10, held approvals, v0.3): approval id -> {invocation, digest} of the earlier
    invocation that cited it and whose outcome is still unknown."""
    h = state.get("approvals_held", {})
    if not isinstance(h, dict) or not all(
            isinstance(k, str) and isinstance(v, dict) and set(v) == {"invocation", "digest"}
            and isinstance(v["invocation"], str) and isinstance(v["digest"], str) and HEX64.match(v["digest"])
            for k, v in h.items()):
        raise Malformed("state.approvals_held must map approval ids to {invocation, digest}")
    return h


def approvals_withdrawn_of(state: dict) -> dict:
    """Verifier state's carried withdrawals (spec 5.10.2 and 10.7, v0.3.42): approval id -> {t, kid, ref} of the earliest
    verified withdrawal, with standing, that this verifier has seen. Its time and its signer's key are kept, so a later
    packet orders it on the two clocks as if the withdrawal were in that packet."""
    h = state.get("approvals_withdrawn", {})
    # v0.3.52 (spec 5.2.1): an entry may also hold the withdrawal's digest, so a later packet can't sign another under its id
    if not isinstance(h, dict) or not all(
            isinstance(k, str) and isinstance(v, dict) and set(v) in ({"t", "kid", "ref"}, {"t", "kid", "ref", "digest"})
            and isinstance(v["kid"], str) and bool(v["kid"]) and isinstance(v["ref"], str)
            and ("digest" not in v or (isinstance(v["digest"], str) and re.fullmatch(r"[0-9a-f]{64}", v["digest"]) is not None))
            for k, v in h.items()):
        raise Malformed("state.approvals_withdrawn must map approval ids to {t, kid, ref}, with digest where known")
    for v in h.values():
        to_time(v["t"])
    return h


def limit_applies(lim: dict, x: dict) -> bool:
    """A limit with `actions` applies to effects whose action matches; without, to every financial effect."""
    if "actions" in lim:
        return any(pat_match(x["action"], p) for p in lim["actions"])
    return x["effect"] == "financial"


def limits_narrower(child: dict, parent: dict):
    """I1 for limits: a child may add limits, but never raise one the parent sets for the same unit and period."""
    for pl in parent.get("limits", []):
        for cl in child.get("limits", []):
            if cl["unit"] != pl["unit"] or cl.get("actions") != pl.get("actions"):
                continue
            for k in ("per_effect", "per_call"):
                if k in pl and k in cl and amount_units(cl[k]) > amount_units(pl[k]):
                    return f"{k.replace('_', '-')} limit raised for {pl['unit']}"
            if "per_period" in pl and cl.get("period") == pl["period"] and "per_period" in cl and \
                    amount_units(cl["per_period"]) > amount_units(pl["per_period"]):
                return f"per-period limit raised for {pl['unit']}"
    return None


# ---------------- evaluation (spec 10) ----------------
@dataclass
class Result:
    invocation: str
    outcome: str
    invariant: str
    reason: str
    blame: str | None = None                    # violated: agent, host, delegator, transport or server (spec 10.5)
    gaps: list = field(default_factory=list)    # unresolved: [{"need": ..., "ref": ...}]
    within_window: dict | None = None          # preserved inside a propagation window: {"ref", "revoked_at", "window"} (spec 5.12.1)
    ignored: list | None = None                # lifecycle records that verified but don't count: [{"ref", "cause"}] (spec 5.12.5)
    basis: list | None = None                  # the assumptions an ordering decided on time evidence rests on (spec 5.12.8)
    with_notice: bool | None = None            # violated, and the actor's own record shows it had seen the revocation (5.12.8)
    blame_ref: list | None = None              # violated on a forwarding chain: the hop, or the two ends of the link, blamed (5.14.1)
    reliance: dict | None = None               # the status relied on under the relying party's bound: {status, as_of, age, bound, within} (5.12.15)
    review_required: bool | None = None        # preserved as a restore after a suspension: restore-only, operator review after (5.12.16)
    recovery: dict | None = None               # one undo of several changes: {established, not_established}, by receipt (5.12.16, v0.3.63)
    joint: dict | None = None                  # a plan's joint group, judged as one: {plan, restored, not_restored, state?, shown_by?} (5.12.16, v0.3.63)


class Stop(Exception):
    def __init__(self, outcome, invariant, reason, blame=None, need=None, ref=None, cause=None, order=None, basis=None, notice=None, blame_ref=None):
        # spec 10.5 (v0.3): a violation names the party whose own signed record departs from authority; an
        # unresolved result names the one piece of evidence that would let the evaluation continue. order (v0.3.20,
        # spec 5.12.2): on a gap that rests on the order of two clocks, the bound it turned on, its basis, the bound and
        # basis of each source, and the order the times suggest with its margin
        self.r = (outcome, invariant, reason, blame if outcome == "violated" else None,
                  [dict({"need": need, "ref": str(ref)}, **({"cause": cause} if cause else {}), **(order or {}))]
                  if outcome == "unresolved" and need else [])
        # spec 5.12.8 (v0.3.25): the trust basis of an ordering decided on time evidence, and notice
        self.basis = sorted(set(basis)) if basis else None
        self.notice = True if notice and outcome == "violated" else None
        # spec 5.14.1 (v0.3.32): which forwarding hop, or which link of the chain, the blame names
        self.blame_ref = [str(x) for x in blame_ref] if blame_ref and outcome == "violated" else None
        self.reliance = None   # spec 5.12.15 (v0.3.58): the status relied on under the relying party's bound


def _check(cond, outcome, invariant, reason, blame=None, need=None, ref=None, cause=None, order=None, basis=None, notice=None, blame_ref=None):
    if cond:
        raise Stop(outcome, invariant, reason, blame, need, ref, cause, order, basis, notice, blame_ref)


SUPPORTED_VERSIONS = (None, "0.2", "0.3")


def _weakest(entries):
    # spec 5.12.15 (v0.3.58): the reliance a result reports is the weakest of its actions': outside the bound, then not
    # established, then inside it; among equals, the one furthest past its bound; the first in evaluation order on a tie
    if not entries:
        return None
    rank = {False: 0, None: 1, True: 2}
    return sorted(entries, key=lambda x: (rank[x["within"]], -(x["age"] - x["bound"])))[0]


def _with_bound(basis, rel):
    # spec 5.12.15 (v0.3.58): a result that reports a reliance rests on the relying party's bound, so its basis names it
    return sorted(set(basis or []) | {f"status_max_age:{rel['bound']}"}) if rel is not None else basis


# spec 5.2.1 (v0.3.52): one id, one signer, two contents. The kinds whose records carry an id, checked for it, and the
# party a record of each kind is signed by. From Oleg Frolenko's Sanction Gate withdrawals and Takao Sato's receipt case (#199).
EQUIVOCATION_KINDS = ("mandates", "delegations", "intents", "interpretations", "invocations", "effects", "approvals", "findings",
                      "call_statements", "forwardings", "revocations", "attenuations")
SIGNER_PARTY = {"attenuation": "issuer", "mandate": "issuer", "delegation": "delegator", "interpretation": "host", "invocation": "host", "decision": "host",
                "effect": "server", "call_statement": "server", "approval": "approver", "forwarding": "forwarder"}


def signer_party(o: dict, keys: dict, v03: bool) -> str:
    """spec 5.2.1 (v0.3.52): the party a record's own signature makes answerable for it, by its kind and, where a kind may be
    signed by more than one role, by its key's roles."""
    k = keys.get(kid_of(o, v03)) if isinstance(kid_of(o, v03), str) else None
    roles = k.get("roles", []) if isinstance(k, dict) and isinstance(k.get("roles"), list) else []
    kind = o.get("kind")
    if kind == "revocation":
        return "approver" if "approver" in roles and "issuer" not in roles else "issuer"
    if kind in ("intent", "finding"):
        return "host" if "host" in roles else ("issuer" if kind == "intent" else "server")
    return SIGNER_PARTY.get(kind, "host")


def _all_violated(packet, reason, blame):
    """spec 5.2.1 (v0.3.52): a signer's own contradiction under one id taints every result, as a malformed packet does."""
    return [Result(r.invocation, "violated", "I7", reason, blame=blame) for r in _all_unresolved(packet, reason)]


def _equivocation(packet, vsig_raw, keys, v03, carried=None):
    """spec 5.2.1 (v0.3.52): two verified records with one id, signed by one key, with different content; or (carried) a
    withdrawal whose id and key are those of one carried in verifier state, with another digest. Returns (reason, blame)."""
    def signed(o):
        if vsig_raw(o):
            return True
        # a withdrawal may be signed by the approver's own key (spec 5.10.2), as withdrawal_signed accepts it
        k = keys.get(kid_of(o, v03)) if isinstance(kid_of(o, v03), str) else None
        roles = (k.get("roles") or []) if isinstance(k, dict) else []
        return (o.get("kind") == "revocation" and "approver" in roles and "issuer" not in roles and isinstance(o.get("proof"), dict)
                and verify_sig(o, {**keys, o["proof"]["kid"]: {**k, "roles": ["issuer"]}}, require_v2=True))
    groups: dict = {}
    for m in EQUIVOCATION_KINDS:
        lst = packet.get(m)
        for o in lst if isinstance(lst, list) else []:
            if isinstance(o, dict) and isinstance(o.get("id"), str) and isinstance(kid_of(o, v03), str):
                groups.setdefault((o["id"], kid_of(o, v03)), []).append(o)
    for (oid, kid), os_ in groups.items():
        ds = {}
        for o in os_:
            ds.setdefault(digest(o), o)
        if len(ds) > 1:
            both = [o for o in ds.values() if signed(o)]
            if len(both) > 1:
                party = signer_party(both[0], keys, v03)
                return (f"{oid}: key {kid} signed two different records under this id: its own signed contradiction", party)
    for w in carried.values() if carried else []:
        if "digest" not in w:
            continue
        for o in groups.get((w["ref"], w["kid"]), []):
            if o.get("kind") == "revocation" and digest(o) != w["digest"] and signed(o):
                return (f"{w['ref']}: key {w['kid']} signed a withdrawal under this id other than the one carried from an earlier "
                        "packet: its own signed contradiction", signer_party(o, keys, v03))
    return None


def _all_unresolved(packet, reason):
    invs = packet.get("invocations", [])
    invs = invs if isinstance(invs, list) else []
    if all(isinstance(i, dict) for i in invs) and not unsafe_number(packet):   # spec 10.2.1 (v0.3.28): results in canonical order
        try:
            invs = causal_order(invs, packet.get("amep_version") == "0.3")
        except Exception:   # an order that can't be worked out is left as given; every result is the same
            pass
    ids = [show_id(i.get("id")) if isinstance(i, dict) else "?" for i in invs] or ["-"]
    return [Result(i, "unresolved", "I7", reason, gaps=[{"need": "well_formed_packet", "ref": "-"}]) for i in ids]


STATUS_SOURCE_RANK = Vocab({"cache": 0, "statement": 1, "log": 2})   # spec 5.12.12 (v0.3.33); "unshown_log" ranks below all
MAX_PRECISION = 86400   # spec 5.12.11 (v0.3.33): an issuer's stated time is truncated to at most a day
MAX_ACCURACY = 3600   # spec 5.12.8 (v0.3.25): a time instrument's stated accuracy, at most an hour, like a clock skew


def _seconds_ok(v) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, float)) and v == v and 0 <= v <= MAX_ACCURACY


def time_evidence_problem(packet: dict):
    """spec 5.12.8 (v0.3.25): timestamps and beacons in an AMEP 0.3 packet must be well formed, or the packet is malformed."""
    for member, kind in (("timestamps", "timestamp"), ("beacons", "beacon")):
        lst = packet.get(member, [])
        if not isinstance(lst, list):
            return f"{member} must be a list"
        for n, x in enumerate(lst):
            where = f"{member}[{n}]"
            if not isinstance(x, dict) or x.get("kind") != kind:
                return f"{where} is not a {kind}"
            try:
                to_time(x.get("t"))
            except (Malformed, TypeError, ValueError):
                return f"{where}: t must be a time"
            if kind == "timestamp":
                if not (isinstance(x.get("digest"), str) and re.fullmatch(r"[0-9a-f]{64}", x["digest"])):
                    return f"{where}: digest must be 64 lowercase hex digits"
                # v0.3.49: accuracy may be left out, as an RFC 3161 token may state none; the key set's may stand in (te_accuracy)
                if "accuracy" in x and not _seconds_ok(x.get("accuracy")):
                    return f"{where}: accuracy must be a number of seconds from 0 to {MAX_ACCURACY}"
            else:
                if not (isinstance(x.get("source"), str) and x["source"]):
                    return f"{where}: source must be a non-empty string"
                r = x.get("round")
                if isinstance(r, bool) or not isinstance(r, int) or r < 0:
                    return f"{where}: round must be a non-negative integer"
                if not (isinstance(x.get("value"), str) and re.fullmatch(r"[0-9a-f]{64,128}", x["value"])):
                    return f"{where}: value must be 64 to 128 lowercase hex digits"
    # spec 5.12.11 (v0.3.33): a witness's signed time for a checkpoint, and an issuer's stated precision
    lst = packet.get("witnessings", [])
    if not isinstance(lst, list):
        return "witnessings must be a list"
    for n, x in enumerate(lst):
        where = f"witnessings[{n}]"
        if not isinstance(x, dict) or x.get("kind") != "witnessing":
            return f"{where} is not a witnessing"
        if not (isinstance(x.get("checkpoint"), str) and re.fullmatch(r"[0-9a-f]{64}", x["checkpoint"])):
            return f"{where}: checkpoint must be 64 lowercase hex digits"
        try:
            to_time(x.get("t"))
        except (Malformed, TypeError, ValueError):
            return f"{where}: t must be a time"
    for n, r in enumerate(packet.get("revocations", []) if isinstance(packet.get("revocations"), list) else []):
        if isinstance(r, dict) and "precision" in r and not (
                not isinstance(r["precision"], bool) and isinstance(r["precision"], int) and 1 <= r["precision"] <= MAX_PRECISION):
            return f"revocations[{n}]: precision must be a whole number of seconds from 1 to {MAX_PRECISION}"
    return None


def evaluate(packet: dict, keys: dict, extra_protected=(), state: dict | None = None) -> list[Result]:
    """Evaluates a packet (spec 10). An exception never escapes: a packet the evaluation can't get through is malformed, and
    every invocation in it is unresolved (I7), with the verifier state as it was on entry (spec 10.5 and P4, v0.3.40)."""
    saved = json.loads(json.dumps(state)) if isinstance(state, dict) else None
    try:
        return _evaluate(packet, keys, extra_protected, state)
    except Exception as e:   # noqa: BLE001
        if saved is not None:
            state.clear()
            state.update(saved)
        if not isinstance(packet, dict):
            return [Result("-", "unresolved", "I7", "packet is not a JSON object", gaps=[{"need": "well_formed_packet", "ref": "-"}])]
        return _all_unresolved(packet, f"malformed packet: it could not be evaluated ({type(e).__name__}: {e})")


def _evaluate(packet: dict, keys: dict, extra_protected=(), state: dict | None = None) -> list[Result]:
    """state (spec 10.7): carries approval use, risk-budget spending and per-period limit totals across packets.
    Read on entry, updated on exit. spec 10.7.1 (v0.3.26): where a grant names a stream, the carried state comes from the
    stream's signed records instead, and `state_heads` in state holds the head of each stream this verifier has seen."""
    if not isinstance(packet, dict):
        return [Result("-", "unresolved", "I7", "packet is not a JSON object", gaps=[{"need": "well_formed_packet", "ref": "-"}])]
    bad = unsafe_number(packet)
    if bad:   # spec 12.1: such a packet cannot be canonicalized the same way by every verifier
        return _all_unresolved(packet, f"number outside the I-JSON range at {bad}")
    # spec 12.1 (v0.3.50): decide on the values the signatures cover, not on how the numbers are spelled
    packet, keys = signed_value(packet), signed_value(keys) if isinstance(keys, dict) else keys
    if isinstance(state, dict):
        _signed_value_in_place(state)
    bad = malformed_reason(packet)
    if bad:   # spec 12.1 (v0.3): not well-formed I-JSON within AMEP's bounds
        return _all_unresolved(packet, f"malformed packet: {bad}")
    bad = packet_shape_problem(packet)
    if bad:   # spec 5.2 (v0.3.40): record lists are arrays of objects
        return _all_unresolved(packet, f"malformed packet: {bad}")
    version = packet.get("amep_version")
    if version not in SUPPORTED_VERSIONS:   # spec 16: never evaluate rules this verifier does not implement
        return _all_unresolved(packet, f"unsupported amep_version {version!r}")
    v03 = version == "0.3"
    bad = time_evidence_problem(packet) if v03 else None
    if bad:
        return _all_unresolved(packet, f"malformed packet: {bad}")
    def vsig_raw(o):
        ps = proof_set(o, keys, v03)
        return ps["state"] == "ok" if ps is not None else verify_sig(o, keys, require_v2=v03)

    poe_cache: dict = {}

    def vsig(o):
        # spec 12.4.1 (v0.3.28): a record signed by a key whose interval ends counts only with proof that it existed
        # before the end, whatever its kind. Grants keep their own check (step 2), so their gap names them.
        if not vsig_raw(o):
            return False
        if not v03 or not isinstance(o, dict) or o.get("kind") in POE_EXEMPT:
            return True
        k = id(o)
        if k not in poe_cache:
            poe_cache[k] = (o, record_existed(o))
        return poe_cache[k][1]

    def cause_of(o):
        if vsig_raw(o):
            return "proof_of_existence"   # spec 10.5.1 (v0.3.28): the signature verifies; its time is not shown
        ps = proof_set(o, keys, v03)
        return ps.get("cause") or "invalid" if ps is not None else sig_cause(o, keys)
    # spec 10.5.1 (v0.3): the cause of the first refused signature among objects, for a signature gap
    first_cause = lambda os_: next((cause_of(o) for o in os_ if not vsig(o)), None)   # noqa: E731
    # Object ids are unique within a packet (spec 5.2, v0.3): two objects with one id would let a receipt or a
    # statement be read as evidence for the wrong one.
    eq = _equivocation(packet, vsig_raw, keys, v03) if v03 else None   # spec 5.2.1 (v0.3.52)
    if eq is not None:
        return _all_violated(packet, *eq)
    seen_ids = set()
    for kind in ("mandates", "delegations", "intents", "interpretations", "invocations", "effects", "approvals",
                 "findings", "call_statements", "forwardings"):
        for o in packet.get(kind, []) if kind != "forwardings" or isinstance(packet.get(kind), list) else []:
            if isinstance(o, dict) and isinstance(o.get("id"), str):
                if o["id"] in seen_ids:
                    return _all_unresolved(packet, f"malformed packet: duplicate object id {o['id']!r}")
                seen_ids.add(o["id"])
    # spec 10.2.1 (v0.3.28): evaluate in the order the records sign, never in the order the packet happens to list them.
    # Until v0.3.28 "packet order" decided which call was later, so a packet's assembler could choose it.
    packet = canonical_packet(packet)
    objs = Index({o["id"]: o for kind in ("mandates", "delegations", "intents", "interpretations", "invocations",
                                          "effects", "approvals", "findings")
                  for o in packet.get(kind, []) if isinstance(o, dict) and isinstance(o.get("id"), str)})   # spec 5.1.1: ids are strings
    revocations, statuses = packet.get("revocations", []), packet.get("statuses", [])
    effects = packet.get("effects", [])
    out: list[Result] = []
    invocations = packet.get("invocations", [])
    order = {i["id"]: n for n, i in enumerate(invocations) if isinstance(i.get("id"), str)}   # spec 5.1.1: ids are strings
    # spec 5.9.1 data lineage: data classes each invocation's output carries, through derived_from, earlier only
    taint: dict[str, set] = {}
    for n, i in enumerate(invocations):
        if not isinstance(i.get("id"), str):
            continue
        own = {d for e in effects if e.get("invocation") == i["id"] and isinstance(e.get("executed"), dict)
               and isinstance(e["executed"].get("accessed"), list) for d in e["executed"]["accessed"] if isinstance(d, str)}
        for j in i["derived_from"] if isinstance(i.get("derived_from"), list) else []:
            if isinstance(j, str) and order.get(j, n) < n:
                own |= taint.get(j, set())
        taint[i["id"]] = own
    def operator_of(o):
        # spec 12.5 (v0.3): a key may name the operator that controls it; two keys with the same operator are one party
        # for observer independence (I10), whatever identifiers their records use
        kid = kid_of(o, v03)
        k = keys.get(kid) if isinstance(kid, str) else None
        return k["operator"] if isinstance(k, dict) and isinstance(k.get("operator"), str) else None

    def controller_of(o):
        # spec 12.5 (v0.3.13): a key may name the party that holds it (`controller`), as the verifier's trusted input
        kid = kid_of(o, v03)
        k = keys.get(kid) if isinstance(kid, str) else None
        c = k.get("controller") if isinstance(k, dict) else None
        return c if isinstance(c, str) and c else None

    def same_operator(a, b):
        # one party, for observer independence (I10): the same signing key, or keys of the same named operator (spec
        # 12.5). The key matters, not the identifiers a record uses: a host that signs its own "not executed", or its
        # own receipt, with its invocation key is the actor, whatever it puts in observed_by. Found by the exhaustive
        # model check in formal/ (v0.3.2).
        ka, kb = (kid_of(o, v03) for o in (a, b))
        if isinstance(ka, str) and ka == kb:
            return True
        x = operator_of(a)
        return x is not None and x == operator_of(b)

    def source_side(o, inv):
        # spec 12.5.1 (v0.3.12): a receipt or call statement may name the collector its record was made from (`source`).
        # A record made from the actor's side is the actor's, whoever signs it. It counts as independent only if its source
        # is shown to be another party: not the invocation's key, and, where the invocation's key names an operator, a
        # source whose operator (from the key set, else as stated) is known and different. From Mikhail Sergeev's
        # shared-collector case for draft-templeman-scitt-measurement-capsule (issue 7): two Issuers, one collector.
        if not isinstance(o, dict) or "source" not in o:
            return False
        s = o["source"]
        if (not isinstance(s, dict) or not s or set(s) - {"kid", "operator"}
                or any(not isinstance(s[m], str) or not s[m] for m in s)):
            return True
        ik = (inv.get("proof") or {}).get("kid") if isinstance(inv, dict) else None
        if "kid" in s and s["kid"] == ik:
            return True
        iop = operator_of(inv)
        if iop is None:
            return False
        k = keys.get(s["kid"]) if "kid" in s else None
        sop = k["operator"] if isinstance(k, dict) and isinstance(k.get("operator"), str) else s.get("operator")
        return sop is None or sop == iop

    def actor_side(o, inv):
        # I10: a record from the actor's side, by its signing key or operator, or by the source it was made from. A key the
        # key set binds to an attested measurement, under the conditions of spec 12.5.3 (v0.3.24), is not its operator's.
        return same_key(o, inv) or (same_operator(o, inv) and not attested_independent(o, inv)) or source_side(o, inv)

    def payee_side(o, inv):
        # spec 8 I10 (v0.3.16): for a financial call in an AMEP 0.3 packet, a record signed by a key whose controller is the
        # payee is the counterparty's own figure. The payee is the party the call's declared resource names (spec 5.10): the
        # resource equals the controller, or starts with it followed by "/". Such a record is independent of the agent but
        # not of the dispute, so it can't establish the payment or show that nothing was paid. Acceptance case 7 of the
        # OpenID AIIM agentic commerce use case ("only the merchant's figure exists"), agreed with Steven Mih as a rule
        # rather than key-set configuration, so that two verifiers with the same keys reach the same verdict.
        if not v03 or not isinstance(inv, dict) or not isinstance(inv.get("declared"), dict):
            return False
        if inv["declared"].get("effect") != "financial" and decl_class(inv) != CEILING.index("financial"):
            return False   # v0.3.28: or a call held to financial by its action's class floor (spec 5.1.3.1)
        c, res = controller_of(o), inv["declared"].get("resource")
        return c is not None and isinstance(res, str) and (res == c or res.startswith(c + "/"))

    def clock_skew(o, fallback=0):
        # spec 5.12.2 (v0.3.4): the clock skew a key's signer declares for the times it reports, in seconds, from the key set
        kid = kid_of(o, v03)
        k = keys.get(kid) if isinstance(kid, str) else None
        if not isinstance(k, dict) or "clock_skew" not in k:
            return fallback
        v = k["clock_skew"]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or v < 0 or v > 3600:
            raise Malformed(f"key {kid}: clock_skew must be a number of seconds from 0 to 3600")
        return v

    def skew_basis(a, b, fallback):
        # spec 5.12.2 (v0.3.20), stafordtituss/amep#116, from Jon Odalen (OWASP/Agentic-Evidence#21) and Brennan Zambo:
        # an order between two operators' clocks turns on a bound, declared by both keys or the default AMEP supplies
        def declares(o):
            kid = kid_of(o, v03)
            k = keys.get(kid) if isinstance(kid, str) else None
            return isinstance(k, dict) and "clock_skew" in k
        return "default" if fallback > 0 and not (declares(a) and declares(b)) else "declared"

    def skew_reach(a, b):
        # how far an order resting on the default could still be reversed: each key's declared skew, or for a key that
        # declares none, the most it could declare (3600 seconds, Section 12.4)
        return ctx["clock_skew"](a, 3600) + ctx["clock_skew"](b, 3600)

    def order_of(a, b, fallback, t, boundary):
        # spec 5.12.2 (v0.3.20), stafordtituss/amep#116 and OWASP/Agentic-Evidence#53: what an ordering gap records. Each
        # source's bound and basis: declared by its key, the default between named operators, or assumed (no operator
        # named, so the times are compared as if one clock made both). The pair's basis is the weakest of the two.
        # apparent_order is the order the reported times suggest and margin how far apart they are.
        def declares(o):
            kid = kid_of(o, v03)
            k = keys.get(kid) if isinstance(kid, str) else None
            return isinstance(k, dict) and "clock_skew" in k
        def source(o):
            kid = kid_of(o, v03)
            return {"key": kid if isinstance(kid, str) else None, "operator": operator_of(o), "bound": clock_skew(o, fallback),
                    "basis": "declared" if declares(o) else "default" if fallback > 0 else "assumed"}
        bounds = [source(a), source(b)]
        basis = ("default" if any(x["basis"] == "default" for x in bounds)
                 else "assumed" if any(x["basis"] == "assumed" for x in bounds) else "declared")
        return {"bound": bounds[0]["bound"] + bounds[1]["bound"], "basis": basis, "bounds": bounds,
                "apparent_order": "before" if ms(t) < ms(boundary) else "after" if ms(t) > ms(boundary) else "at",
                "margin": seconds(abs(ms(t) - ms(boundary)))}

    def key_of_obj(o):
        kid = kid_of(o, v03)
        k = keys.get(kid) if isinstance(kid, str) else None
        return k if isinstance(k, dict) else None

    def grant_key_end(g):
        # spec 12.4.1 (v0.3.22): where a key stops signing (exp, revoked_at). v0.3.28: or where its records stop being
        # trusted on their own word (suspect_from), the earliest time a compromise may have begun
        k = key_of_obj(g)
        if k is None:
            return None
        try:
            ends = [to_time(k[f]) for f in ("exp", "revoked_at", "suspect_from") if f in k]
        except (Malformed, TypeError, ValueError):
            return float("-inf")
        return min(ends) if ends else None

    def record_existed(o):
        # spec 12.4.1 (v0.3.28): every kind of record, not only grants, needs proof of existence where its key's interval ends
        end = grant_key_end(o)
        return end is None or existed_before(o, end, packet, vsig_raw)

    def existed_before(g, end, packet, vsig):
        # spec 12.4.1 (v0.3.22): a retirement manifest in the trusted key set, or a citation: a record of another operator
        # that commits to the grant's digest, timed before the end by more than the two clocks' bound (spec 5.12.2).
        # v0.3.28: for any kind of record, and a timestamp (spec 5.12.8) of its digest before the end also shows it.
        vsig = vsig_raw   # a citation is judged on its signature; its own key's interval is its own matter
        k, d = key_of_obj(g), digest(g)
        grant = g.get("kind") in ("mandate", "delegation")
        if k and isinstance(k.get("retirement"), dict) and any(
                isinstance(k["retirement"].get(m), list) and d in k["retirement"][m] for m in (("grants", "records") if grant else ("records",))):
            return True
        parties = {p for p in (operator_of(g),) if p is not None}
        for x in ts_list:
            if x.get("digest") == d and te_counts(x, parties) and te_accuracy(x) is not None and ms(to_time(x["t"])) + ms(te_accuracy(x)) < ms(end):
                return True
        citers = []
        if grant:
            for i in packet.get("invocations", []):
                if isinstance(i, dict) and i.get("authority_digest") == d:
                    citers.append(i)
                    di = digest(i)
                    citers += [e for e in packet.get("effects", []) if isinstance(e, dict) and e.get("invocation_digest") == di]
                    citers += [c for c in packet.get("call_statements", []) if isinstance(c, dict) and c.get("invocation_digest") == di]
            citers += [x for x in packet.get("delegations", []) if isinstance(x, dict) and x.get("parent_digest") == d]
        else:
            citers = [x for m, lst in packet.items() if isinstance(lst, list) for x in lst
                      if isinstance(x, dict) and x is not g and any(x.get(c) == d for c in CITING)]
        for c in citers:
            if not vsig(c) or same_operator(c, g):
                continue
            own = own_time(c)
            if own is None:
                continue
            try:
                t = to_time(own)
            except (Malformed, TypeError, ValueError):
                continue
            ga, ca = operator_of(g), operator_of(c)
            fb = DEFAULT_CLOCK_SKEW if ga is not None and ca is not None and ga != ca else 0
            need = skew_reach(g, c) if skew_basis(g, c, fb) == "default" else clock_skew(g, fb) + clock_skew(c, fb)
            if ms(t) + ms(need) < ms(end):
                return True
        return False

    # spec 5.12.5 (v0.3.23), from the Agent Passport System's lifecycle-outside-the-chain-standing family: a revocation or a
    # status counts only from a signer with standing over its target. As with a CRL from the certificate's issuer or one it
    # names (RFC 5280 cRLIssuer), and an OCSP answer from the CA, a responder it designates or one the relying party trusts
    # (RFC 6960 4.2.2.2): (1) a key whose controller is the controller of a key that signed the target or one of its
    # ancestors, or the root mandate's principal; (2) a key or group the target names in `revocation.by` (`standing.by` for a
    # standing status); (3) a key or group the key-set entry of the target's signing key names in `lifecycle.by`. The rule
    # decides only where one of these is stated (the signer's controller, or a `by`); otherwise the record counts, as before.
    # spec 5.12.4 (v0.3.23): a key-set entry may require a standing status for the grants its key signs (`standing`:
    # required, by, since); then only a status from `by`, dated at or after `since`, counts for them.
    def as_list(v):
        return [v] if isinstance(v, str) else [x for x in v if isinstance(x, str)] if isinstance(v, list) else []

    def required_standing(node):
        k = key_of_obj(node)
        st = k.get("standing") if k else None
        return st if v03 and isinstance(node, dict) and node.get("kind") == "mandate" and isinstance(st, dict) and st.get("required") is True else None

    # spec 5.12.15 (v0.3.58), from Milenkovic's AIIM use case: a relying party's bound on the age of the status an action rests
    # on, per action, on the key-set entry of the key that signed the node, as lifecycle.by (5.12.5) and attested.max_age
    # (12.5.3) are. The smallest max_age among the entries that match the action applies.
    def status_max_age(node, timed):
        k = key_of_obj(node) if v03 else None
        lc = k.get("lifecycle") if k else None
        if not isinstance(lc, dict) or "status_max_age" not in lc:
            return None
        rules, kid = lc["status_max_age"], kid_of(node, v03)
        if not isinstance(rules, list) or not rules:
            raise Malformed(f"key {kid}: lifecycle.status_max_age must be a non-empty list")
        for r in rules:
            m = r.get("max_age") if isinstance(r, dict) else None
            if (not isinstance(r, dict) or not set(r) <= {"actions", "effect", "max_age"} or isinstance(m, bool)
                    or not (isinstance(m, int) or (isinstance(m, float) and m.is_integer()))
                    or not 0 <= m <= MAX_RETENTION or ("effect" in r and r["effect"] not in CEILING)
                    or ("actions" in r and not (isinstance(r["actions"], list) and r["actions"] and all(isinstance(a, str) and a for a in r["actions"])))):
                raise Malformed(f"key {kid}: each lifecycle.status_max_age entry is {{actions?, effect?, max_age}}, max_age a whole number of seconds "
                                f"from 0 to {MAX_RETENTION}")
        x = timed.get("executed") if isinstance(timed.get("executed"), dict) else timed.get("declared") if isinstance(timed.get("declared"), dict) else {}
        act, cls = x.get("action"), x.get("effect")
        hits = [secs(r["max_age"]) for r in rules if ("actions" not in r or (isinstance(act, str) and any(pat_match(act, a) for a in r["actions"])))
                and ("effect" not in r or r["effect"] == cls)]
        return min(hits) if hits else None

    def standing_over(rec, target, chain_nodes, member):
        if not v03 or target is None:
            return True
        signer, ctl = kid_of(rec, v03), controller_of(rec)
        if member == "standing":
            req = required_standing(target)
            if req is not None:
                if signer is None or signer not in as_list(req.get("by")):
                    return False
                if "since" in req:
                    try:
                        return to_time(rec.get("as_of")) >= to_time(req["since"])
                    except (Malformed, TypeError, ValueError):
                        return False
                return True
        own = as_list(target[member].get("by")) if isinstance(target.get(member), dict) else []
        tk = key_of_obj(target)
        local = as_list(tk["lifecycle"].get("by")) if tk and isinstance(tk.get("lifecycle"), dict) else []
        if not own and not local and ctl is None:
            return True
        if signer is not None and (signer in own or signer in local):
            return True
        if ctl is None:
            return False
        at = chain_nodes.index(target)
        root = chain_nodes[0] if chain_nodes and chain_nodes[0].get("kind") == "mandate" else {}
        if any(controller_of(n) == ctl for n in chain_nodes[:at + 1]) or root.get("principal") == ctl:
            return True
        # spec 5.12.5 (v0.3.29), from Matthew Fuchs (agent-action-model, runs acme-revokes-d1 and d1-signed-by-acme-issuer)
        # and stafordtituss/amep#137: whoever may delegate a hop may revoke it. For a delegation, that is a key whose
        # controller is a party spec 5.5 rule 1 lets sign it: the holder of its parent, where the parent names one, or the
        # root mandate's principal or issuer.
        if member == "revocation" and target.get("kind") == "delegation" and at > 0:
            return isinstance(ctl, str) and ctl in (holder_of(chain_nodes[at - 1]), root.get("issuer"))
        return False

    # spec 12.5.3 (v0.3.24): attestation is a tier, not a pass (see the JavaScript verifier for the full rationale)
    def attested_independent(o, inv):
        k = key_of_obj(o)
        a = k.get("attested") if k else None
        if not v03 or not isinstance(inv, dict) or not isinstance(a, dict):
            return False
        if (not isinstance(a.get("measurement"), str) or not re.fullmatch(r"[0-9a-f]{64,128}", a["measurement"])
                or not isinstance(a.get("policy_digest"), str) or not a["policy_digest"]):
            return False
        if (isinstance(a.get("tcb"), bool) or not isinstance(a.get("tcb"), int) or isinstance(a.get("tcb_min"), bool)
                or not isinstance(a.get("tcb_min"), int) or a["tcb"] < a["tcb_min"]
                or isinstance(a.get("max_age"), bool) or not isinstance(a.get("max_age"), (int, float)) or not a["max_age"] >= 0):
            return False
        try:
            age = to_time(inv.get("t")) - to_time(a.get("evidence_t"))
        except (Malformed, TypeError, ValueError, KeyError):
            return False
        if not (0 <= ms(age) <= ms(a["max_age"])):
            return False
        gk = kid_of(o, v03)
        return any(isinstance(d, dict) and kid_of(d, v03) == gk and d.get("invocation") == inv.get("id") and d.get("policy_digest") == a["policy_digest"] and vsig(d)
                   and any(isinstance(e, dict) and e.get("invocation") == inv.get("id") and e.get("decision_ref") == d.get("id")
                           and kid_of(e, v03) != gk and kid_of(e, v03) != kid_of(inv, v03) and vsig(e) for e in packet.get("effects", []))
                   for d in packet.get("decisions", []))

    def same_key(a, b):
        x = kid_of(a, v03)
        return x is not None and x == kid_of(b, v03)

    # spec 5.12.7 (v0.3.24): revocation logs, checkpoints, witnesses and inclusion proofs
    checkpoints = [c for c in packet.get("checkpoints", []) if isinstance(c, dict)] if v03 else []

    def cp_bare(c):
        return {m: v for m, v in c.items() if m != "cosignatures"}

    def log_of(c):
        k = key_of_obj(c)
        lg = k.get("log") if k else None
        return lg if isinstance(lg, dict) and lg.get("id") == c.get("log") else None

    def cp_ok(c):
        return (c.get("kind") == "checkpoint" and isinstance(c.get("log"), str) and isinstance(c.get("size"), int) and not isinstance(c.get("size"), bool)
                and c["size"] >= 0 and isinstance(c.get("root"), str) and re.fullmatch(r"[0-9a-f]{64}", c["root"]) is not None
                and log_of(c) is not None and vsig(cp_bare(c)))
    signed_cps = [c for c in checkpoints if cp_ok(c)]   # signed by their log; used only through admitted(), below
    equivocating = {a["log"] for a in signed_cps for b in signed_cps if a["log"] == b["log"] and a["size"] == b["size"] and a["root"] != b["root"]}

    def witnessed(c, parties):
        """c carries its quorum of cosignatures (spec 5.12.7): one version-2 proof per named witness, over the checkpoint
        without proof and cosignatures, from witness keys of an operator other than the log's and the parties'."""
        lg = log_of(c)
        q = lg.get("quorum") if isinstance(lg.get("quorum"), int) and not isinstance(lg.get("quorum"), bool) else 0
        if q <= 0:
            return True
        ws, seen = as_list(lg.get("witnesses")), set()
        bare = {m: v for m, v in c.items() if m not in ("cosignatures", "proof")}
        for cs in c.get("cosignatures", []) if isinstance(c.get("cosignatures"), list) else []:
            if not isinstance(cs, dict) or cs.get("alg") != "Ed25519" or cs.get("v") != 2 or cs.get("kid") not in ws or cs["kid"] in seen:
                continue
            k = keys.get(cs["kid"])
            if (not isinstance(k, dict) or k.get("alg") != "Ed25519" or "witness" not in (k.get("roles") or []) or not isinstance(k.get("operator"), str)
                    or k["operator"] in parties or k["operator"] == operator_of(c)):
                continue
            try:
                pub, sig = bytes.fromhex(k["x"]), bytes.fromhex(cs["sig"])
                if not ed25519_strict_ok(pub, sig):
                    continue
                Ed25519PublicKey.from_public_bytes(pub).verify(sig, signing_input(dict(bare, proof=cs)))
                seen.add(cs["kid"])
            except (InvalidSignature, ValueError, KeyError, TypeError, Malformed):
                continue
        return len(seen) >= q

    # spec 5.12.7 (v0.3.50), stafordtituss/amep#254 (Konrad Gruszka, point 5): one admission gate for checkpoints. A checkpoint
    # counts only signed by its log and cosigned by the log's quorum of witnesses, of operators other than the log's and the
    # parties' (the call's, and for a time bound, the revoker's too). Every rule that uses a checkpoint (a revocation's or a
    # withdrawal's inclusion, the checkpoints a call or an effect cites, an effect receipt's own inclusion, a registration, a
    # status from a log, a stream's start) reaches one only through admitted(), so none can count an unwitnessed one.
    # Until v0.3.50 the inclusion of a revocation or a withdrawal was checked against any signed checkpoint.
    admission = {}

    def admitted(c, parties):
        key = (id(c), frozenset(x for x in parties if x is not None))
        if key not in admission:
            admission[key] = any(c is x for x in signed_cps) and witnessed(c, key[1])
        return admission[key]

    def call_parties(inv):
        return {operator_of(inv)} if isinstance(inv, dict) else set()

    def admitted_by_digest(d, lg, parties):
        """The admitted checkpoint of log lg that the digest d cites (spec 5.12.7: without cosignatures, proof kept), or None."""
        if not isinstance(d, str):
            return None
        c = next((x for x in signed_cps if digest(cp_bare(x)) == d), None)
        return c if c is not None and c["log"] == lg and admitted(c, parties) else None

    def shown_included(rec, lg, parties):
        """(index, None) where rec is shown included (RFC 9162 2.1.3.2) in an admitted checkpoint of lg; otherwise (None, cause),
        cause `no_quorum` where only a checkpoint without its witness quorum shows it, else None."""
        le = inclusion_of(rec, lg)
        if le is None:
            return None, None
        shows = [c for c in signed_cps if c["log"] == lg and c["size"] == le.get("size")
                 and included(leaf_of(rec), le.get("index"), le.get("size"), le.get("path"), c["root"])]
        if any(admitted(c, parties) for c in shows):
            return le["index"], None
        return None, ("no_quorum" if shows else None)

    def leaf_of(r):
        return hashlib.sha256(b"\x00" + digest(r).encode()).hexdigest()

    def inclusion_of(r, lg):
        # the proof travels beside the revocation, unsigned, in `inclusions`; it is checked against the signed root
        try:
            d = digest(r)
        except Exception:
            return None
        return next((x for x in packet.get("inclusions", []) if isinstance(x, dict) and x.get("log") == lg and x.get("digest") == d), None)

    def logged_before(effs, rid, inv, lg):
        """spec 5.12.7 (v0.3.33): the lowest index at which an effect receipt of this call, from outside the call's side, is
        shown included in an admitted checkpoint of log lg, with the kid that signed it. None where none is."""
        best = None
        if lg in equivocating:
            return None
        for e in effs:
            if not (isinstance(e, dict) and e.get("invocation") == rid and vsig(e)) or actor_side(e, inv):
                continue
            i, _ = shown_included(e, lg, call_parties(inv))
            if i is None:
                continue
            cand = (i, str(kid_of(e, v03)))
            best = cand if best is None or cand < best else best
        return best   # (index, kid of the receipt's signer): the order also rests on that receipt being signed after its effect

    def included(leaf, index, size, path, root_hex):
        # RFC 9162 Section 2.1.3.2
        if (isinstance(index, bool) or isinstance(size, bool) or not isinstance(index, int) or not isinstance(size, int)
                or index < 0 or index >= size or not isinstance(path, list)):
            return False
        fn, sn, r = index, size - 1, leaf
        for x in path:
            if not isinstance(x, str) or re.fullmatch(r"[0-9a-f]{64}", x) is None or sn == 0:
                return False
            if fn % 2 == 1 or fn == sn:
                r = hashlib.sha256(b"\x01" + bytes.fromhex(x) + bytes.fromhex(r)).hexdigest()
                if fn % 2 == 0:
                    while fn % 2 == 0 and fn != 0:
                        fn //= 2
                        sn //= 2
            else:
                r = hashlib.sha256(b"\x01" + bytes.fromhex(r) + bytes.fromhex(x)).hexdigest()
            fn //= 2
            sn //= 2
        return sn == 0 and r == root_hex

    def bound_decision(inv):
        # spec 5.13.2 (v0.3.24): the pre-execution decision that allowed this exact call
        try:
            di = digest(inv)
        except Exception:
            return None
        return next((d for d in packet.get("decisions", []) if isinstance(d, dict) and d.get("invocation") == inv.get("id")
                     and d.get("phase") == "pre_execution" and d.get("mode") not in ("deny", "hold") and d.get("invocation_digest") == di and vsig(d)), None)


    # spec 5.12.8 (v0.3.25): time evidence. A timestamp bounds the record whose digest it carries from above (it existed
    # by t + accuracy); a beacon round or timestamp a record commits to (`fresh`) bounds it from below (made no earlier
    # than t - accuracy). An instrument counts only if it verifies and its key's operator, where named, is neither party's.
    ts_list = [x for x in packet.get("timestamps", []) if isinstance(x, dict)] if v03 else []
    te_list = ts_list + ([x for x in packet.get("beacons", []) if isinstance(x, dict)] if v03 else [])

    def te_accuracy(x):
        if x.get("kind") == "timestamp" and "accuracy" in x:
            return x["accuracy"]
        k = key_of_obj(x)
        if x.get("kind") == "timestamp" and not (k and "accuracy" in k):
            return None   # spec 5.12.8 (v0.3.49): no stated or declared accuracy, so the timestamp bounds nothing
        a = k.get("accuracy", 0) if k else 0
        if not _seconds_ok(a):
            raise Malformed(f"key {kid_of(x, v03)}: accuracy must be a number of seconds from 0 to {MAX_ACCURACY}")
        return a

    def te_label(x):
        return ("timestamp_honest:" if x.get("kind") == "timestamp" else "beacon_unpredictable:") + str(kid_of(x, v03))

    def te_counts(x, parties):
        return vsig(x) and operator_of(x) not in parties

    def approval_witnessed(ap, inv, recs):
        """spec 5.10.5 (v0.3.49): that the approval existed before the call, shown by a party other than the approver and the
        actor: first, a server's record of the call that carries the complete approval's digest, which needs no clock; or a
        timestamp of that digest whose upper bound is before the call's earliest time (the invocation's t, and every receipt's
        and statement's for the call, each less its key's clock skew). From Kai Karlstrom's and Muntaser Syed's rows, and
        Michael Barbosa's (DEUSPROOF), on W3C public-agent-identity. True, False, or "accuracy_unknown" where the only seals
        state no accuracy and their keys declare none."""
        d = digest(ap)
        parties = {x for x in (operator_of(ap), operator_of(inv)) if x is not None}
        if any(r.get("approval_digest") == d and vsig(r) and operator_of(r) not in parties and not same_operator(r, ap)
               and not same_operator(r, inv) for r in recs):
            return True
        times = []
        for r in [inv] + list(recs):
            try:
                times.append(to_time(own_time(r)) - clock_skew(r, DEFAULT_CLOCK_SKEW if operator_of(r) is not None else 0))
            except (Malformed, TypeError, ValueError):
                continue
        call = min(times)
        seals = [x for x in ts_list if x.get("digest") == d and te_counts(x, parties)]
        if any(te_accuracy(x) is not None and to_time(x["t"]) + te_accuracy(x) < call for x in seals):
            return True
        return "accuracy_unknown" if seals and all(te_accuracy(x) is None for x in seals) else False

    def anchors_of(rec, parties):
        nb, na = [], []
        if not v03 or not isinstance(rec, dict):
            return nb, na
        if "fresh" in rec:
            f = rec["fresh"]
            if not (isinstance(f, str) and re.fullmatch(r"[0-9a-f]{64}", f)):
                raise Malformed(f"{rec.get('id', rec.get('kind'))}: fresh must be the digest of a beacon or a timestamp")
            for x in te_list:
                if digest(x) == f and te_counts(x, parties) and te_accuracy(x) is not None:
                    nb.append((to_time(x["t"]) - te_accuracy(x), te_label(x)))
        if ts_list:
            d = digest(rec)
            for x in ts_list:
                if x.get("digest") == d and te_counts(x, parties) and te_accuracy(x) is not None:
                    na.append((to_time(x["t"]) + te_accuracy(x), te_label(x)))
        na.extend(registered_by(rec, parties))
        return nb, na

    def registrations(rec, parties):
        """spec 5.12.11 (v0.3.33): each admitted checkpoint shown to include rec, as (kind, time, accuracy, label): `log` is the
        checkpoint's own time (registration, on the log's clock), `witness` the time by which a quorum of the log's witnesses
        signed that they had seen it. A log or witness of either party's operator doesn't count. v0.3.50: the checkpoint is
        admitted for the parties (spec 5.12.7), so one without its witness quorum shows no registration."""
        out = []
        try:
            d = digest(rec)
        except Exception:
            return out
        for x in packet.get("inclusions", []) if isinstance(packet.get("inclusions"), list) else []:
            if not (isinstance(x, dict) and x.get("digest") == d and isinstance(x.get("log"), str)) or x["log"] in equivocating:
                continue
            for c in signed_cps:
                if c["log"] != x["log"] or c["size"] != x.get("size") or not included(leaf_of(rec), x.get("index"), c["size"], x.get("path"), c["root"]):
                    continue
                if operator_of(c) in parties or not admitted(c, parties):
                    continue
                lk = key_of_obj(c) or {}
                la = lk.get("accuracy", 0) if _seconds_ok(lk.get("accuracy", 0)) else 0
                try:
                    out.append(("log", to_time(c.get("t")), la, f"log_time_honest:{c['log']}"))
                except (Malformed, TypeError, ValueError):
                    pass
                lg = log_of(c)
                q = lg.get("quorum") if isinstance(lg.get("quorum"), int) and not isinstance(lg.get("quorum"), bool) else 0
                if q <= 0:
                    continue
                cd, ws, times = digest(cp_bare(c)), as_list(lg.get("witnesses")), {}
                for w in packet.get("witnessings", []) if isinstance(packet.get("witnessings"), list) else []:
                    if not isinstance(w, dict) or w.get("checkpoint") != cd:
                        continue
                    wk, k = kid_of(w, v03), key_of_obj(w)
                    if (wk not in ws or wk in times or not isinstance(k, dict) or "witness" not in (k.get("roles") or [])
                            or not isinstance(k.get("operator"), str) or k["operator"] == operator_of(c) or k["operator"] in parties
                            or not vsig(w)):
                        continue
                    times[wk] = (to_time(w["t"]), k.get("accuracy", 0) if _seconds_ok(k.get("accuracy", 0)) else 0)
                if len(times) >= q:
                    tq, aq = sorted(times.values())[q - 1]
                    out.append(("witness", tq, aq, f"witness_quorum_time:{c['log']}"))
        return out

    def registered_by(rec, parties):
        # spec 5.12.11 (v0.3.33): a record registered in a log existed by the registration's time: a not-after bound
        return [(t + a, label) for _, t, a, label in registrations(rec, parties)]

    def effective_bound(rec, mode, inv):
        """spec 5.12.11 (v0.3.33): where a grant says its revocations take effect when `registered` or `witnessed`, the
        revocation's own interval is that registration's, the earliest shown. None where none is shown."""
        parties = {p_ for p_ in (operator_of(inv), operator_of(rec)) if p_ is not None}
        regs = [r for r in registrations(rec, parties) if r[0] == ("log" if mode == "registered" else "witness")]
        if not regs:
            return None
        _, t, a, label = min(regs, key=lambda r: (r[1], r[3]))
        return t - a, t + a, label

    def own_skew(o):
        k = key_of_obj(o)
        if k is not None and "clock_skew" in k:
            return clock_skew(o)
        return DEFAULT_CLOCK_SKEW if operator_of(o) is not None else 0

    def actor_own(o, inv):
        # spec 5.12.8 (v0.3.35, Kai Karlstrom's review of #187): a record is the actor's own by its signing key, the
        # invocation's or one whose controller is the actor. Not by observed_by (the key decides, 5.8.1 rule 3), and not by a
        # shared operator: blame (5.12 rule 1) uses the same test, so an admission can't then be used against another party.
        return o is inv or same_key(o, inv) or (
            isinstance(inv.get("actor"), str) and bool(inv["actor"]) and controller_of(o) == inv["actor"])

    def revoker_side(o, rec):
        op = operator_of(rec)
        return op is not None and operator_of(o) == op

    def own_label(o, inv):
        if actor_own(o, inv):
            return f"key_uncompromised:{kid_of(o, v03)}"
        return f"supplier_honest:{operator_of(o) or kid_of(o, v03)}"

    def clock_basis(o, rec, inv):
        # spec 5.12.8: an order between two named operators' clocks rests on the action's supplier and the revoker's key
        a, r = operator_of(o), operator_of(rec)
        if not v03 or a is None or r is None or a == r:
            return None
        return [own_label(o, inv), f"key_uncompromised:{kid_of(rec, v03)}"]

    def best(cands, low):
        if not cands:
            return None
        return sorted(cands, key=lambda c: ((-c[0] if low else c[0]), c[1]))[0]

    def num(v):
        return None if v is None else (int(v) if float(v).is_integer() else v)

    def anchored_order(t, timed, rec, r_t, w, inv, eff=None):
        """None where neither the action nor the revocation carries time evidence: the clock rules of 5.12.2 apply.
        Otherwise ("violated" | "before" | "unresolved", basis, gap order)."""
        if not v03:
            return None
        parties = {p for p in (operator_of(inv), operator_of(rec)) if p is not None}
        a_nb, a_na = anchors_of(timed, parties)
        r_nb, r_na = anchors_of(rec, parties) if rec.get("kind") in ("revocation", "attenuation") else ([], [])
        prec = rec.get("precision", 0) if rec.get("kind") == "revocation" else 0
        if not (a_nb or a_na or r_nb or r_na or prec or eff):
            return None
        s = own_skew(timed)
        if not revoker_side(timed, rec):
            a_nb.append((t - s, own_label(timed, inv)))
        if not actor_own(timed, inv):
            a_na.append((t + s, own_label(timed, inv)))
        sr, rl = own_skew(rec), f"key_uncompromised:{kid_of(rec, v03)}"
        if eff is not None:   # spec 5.12.11 (v0.3.33): the revocation takes effect at its registration, not at its stated time
            r_nb, r_na = [(eff[0], eff[2])], [(eff[1], eff[2])]
        else:
            backdated = bool(r_nb) and ms(max(v for v, _ in r_nb)) > ms(r_t) + ms(sr)
            r_nb.append((r_t - sr, rl))
            if not backdated:   # spec 5.12.11 (v0.3.33): a time truncated to `precision` seconds may be that much later
                r_na.append((r_t + sr + prec, rl))
        anb, ana, rnb, rna = best(a_nb, True), best(a_na, False), best(r_nb, True), best(r_na, False)
        if anb is not None and rna is not None and ms(anb[0]) > ms(rna[0]) + ms(w):
            return "violated", [anb[1], rna[1]], None
        if ana is not None and rnb is not None and ms(ana[0]) < ms(rnb[0]) + ms(w):
            return "before", [ana[1], rnb[1]], None
        side = lambda ref, nb, na: {"ref": str(ref), "not_before": num(nb and nb[0]), "not_before_by": nb and nb[1],   # noqa: E731
                                    "not_after": num(na and na[0]), "not_after_by": na and na[1]}
        gap = {"action": side(timed.get("id", "?"), anb, ana), "revocation": side(rec.get("id", rec.get("target")), rnb, rna)}
        if w:
            gap["window"] = w
        return "unresolved", [x[1] for x in (anb, ana, rnb, rna) if x is not None], gap

    state = {} if state is None else state
    # spec 10.7.1 (v0.3.26): a stream's signed state replaces the verifier's unsigned input, which then isn't used
    try:
        stream = _stream_context(packet, keys, state)
    except (Malformed, KeyError, TypeError, ValueError, AttributeError):
        stream = {"stream": "-", "ok": False, "cause": "broken_link", "results": [], "start": None, "post": None}
    # spec 10.7.1 (v0.3.27): a stream that names a log continues only from a record shown logged and current
    if stream is not None and stream["ok"]:
        _stream_witness(stream, packet, state, invocations, {"signed_cps": signed_cps, "admitted": lambda c, o: admitted(c, call_parties(o)),
                        "inclusion_of": inclusion_of, "included": included, "leaf_of": leaf_of})
    caller_state = state
    if stream is not None:
        state = json.loads(json.dumps(stream["start"]["state"])) if stream["ok"] else {}
    spent: dict[str, int] = dict(state.get("spent", {}))
    totals: dict[str, int] = {k: amount_units(v) for k, v in state.get("period_totals", {}).items()}
    prior_windows = set(totals)
    # spec 7.6 rule 6 (v0.3): holds for earlier invocations whose outcome was unknown. A packet that contains a held
    # invocation decides it afresh, so its hold is set aside while this packet is evaluated, and never counted twice.
    try:
        held_in = held_of(state)
        appr_held_in = approvals_held_of(state)
        ops_held_in = operations_of(state, "operations_held")
        ops_done_in = operations_of(state, "operations_done")
        wd_in = approvals_withdrawn_of(state)
    except Malformed as e:
        return _all_unresolved(packet, f"malformed verifier state: {e}")
    if v03 and any("digest" in w for w in wd_in.values()):   # spec 5.2.1 (v0.3.52): across packets
        eq = _equivocation({"revocations": packet.get("revocations", [])}, vsig_raw, keys, v03, carried=wd_in)
        if eq is not None:
            return _all_violated(packet, *eq)
    present = set()
    for i in packet.get("invocations", []):
        try:
            present.add(digest(i))
        except Exception:   # a malformed invocation is reported by its own evaluation
            pass
    # approval id -> (invocation id, body digest) of its first use, including uses in earlier packets
    approval_use: dict[str, tuple] = {k: tuple(v) for k, v in state.get("approvals_used", {}).items()}
    ctx = {"anchors_of": anchors_of, "own_skew": own_skew, "segment_results": {}, "anchored_order": anchored_order, "effective_bound": effective_bound, "logged_before": logged_before, "registrations": registrations, "revoker_side": revoker_side, "actor_own": actor_own, "controller_of": controller_of, "clock_basis": clock_basis, "bases": {},
           "attested_independent": attested_independent, "same_key": same_key,
           # spec 5.12.7 (v0.3.50): checkpoints reach the invocation's evaluation only through the admission gate
           "admitted_by_digest": admitted_by_digest, "shown_included": shown_included, "call_parties": call_parties,
           "equivocating": equivocating, "leaf_of": leaf_of, "inclusion_of": inclusion_of, "included": included, "bound_decision": bound_decision,
           "key_of_obj": key_of_obj, "kid_of": lambda o: kid_of(o, v03),
           "standing_over": standing_over, "required_standing": required_standing, "ignored": {}, "attempts": {},
           "status_max_age": status_max_age, "reliance": {},
           "proof_set": lambda o: proof_set(o, keys, v03), "grant_key_end": grant_key_end, "existed_before": existed_before, "approval_witnessed": approval_witnessed, "order_of": order_of, "skew_reach": skew_reach, "skew_basis": skew_basis, "v03": v03, "totals": totals, "prior_windows": prior_windows, "same_operator": same_operator, "actor_side": actor_side, "source_side": source_side, "payee_side": payee_side, "operator_of": operator_of, "controller_of": controller_of, "notes": {}, "windows": {}, "clock_skew": clock_skew,
           "held": {d: h for d, h in held_in.items() if d not in present}, "new_held": {}, "first_cause": first_cause,
           # spec 5.10, held approvals (v0.3): approvals held for earlier invocations whose outcome is unknown; one held by an
           # invocation in this packet is set aside, since this packet decides that invocation afresh
           "appr_held": {a: h for a, h in appr_held_in.items() if h["digest"] not in present},
           # spec 5.8.1 (v0.3.2): an attempt recorded in state but present in this packet is decided afresh here
           "ops_held": {o: h for o, h in ops_held_in.items() if h["digest"] not in present},
           "ops_done": {o: h for o, h in ops_done_in.items() if h["digest"] not in present},
           "stream": stream,
           # spec 5.10.2 and 10.7 (v0.3.42): withdrawals carried from earlier packets, and the window totals carried in
           "wd_in": wd_in, "seed_totals": dict(totals), "mt": None, "receipt_of": {}, "wfx": {}}
    call_statements = [c for c in packet.get("call_statements", []) if isinstance(c, dict)]
    decisions = [d for d in packet.get("decisions", []) if vsig(d)]
    # spec 5.13: a verified pre-execution quarantine withholds findings from every LATER invocation. v0.3.28 (spec
    # 10.2.1): later in the canonical order, and in an AMEP 0.3 packet, later by the signed evidence
    quarantined: dict = {}
    for d in decisions:
        if d.get("mode") == "quarantine" and d.get("phase") == "pre_execution" and isinstance(d.get("invocation"), str) and d["invocation"] in order:
            for f in d.get("quarantined", []):
                quarantined.setdefault(f, []).append(d["invocation"])

    def chain_nodes(inv):
        """The chain an invocation cites, root first (spec 10.2, step 1)."""
        out_, node, seen = [], objs.get(inv.get("authority_ref")) if isinstance(inv, dict) else None, set()
        while isinstance(node, dict) and node.get("id") not in seen:
            seen.add(node.get("id")); out_.append(node); node = objs.get(node.get("parent"))
        return out_[::-1]

    def decl_class(inv):
        """spec 5.1.3.1 (v0.3.28): the class a call is held to, the higher of its declared class and its action's floor.
        None where the declared class is not one of the classes."""
        dcl = inv.get("declared") if isinstance(inv, dict) else None
        if not isinstance(dcl, dict) or dcl.get("effect") not in CEILING:
            return None
        c = CEILING.index(dcl["effect"])
        return max(c, class_floor(dcl.get("action"), chain_nodes(inv))) if v03 else c
    ctx["decl_class"] = decl_class
    hi_index = CEILING.index("write_shared")

    # spec 10.2.1 (v0.3.28): which call the signed evidence shows came first. a before b when b is derived from a, when a's
    # host numbered it earlier in the same session (seq), or when their times differ by more than the two clocks' bound
    # (spec 5.12.2; by more than the reach where that bound is the default). Transitively. Two calls that none of these
    # orders are unordered, and a result that turns on their order is not established.
    inv_ids = [i.get("id") if isinstance(i, dict) and isinstance(i.get("id"), str) else None for i in invocations]
    pos = {x: n for n, x in enumerate(inv_ids) if x is not None}
    reach_bits = [0] * len(invocations)
    if v03:
        def ordered_pair(a, b):
            if isinstance(b.get("derived_from"), list) and a.get("id") in b["derived_from"]:
                return True
            sa, sb = session_of(a, True), session_of(b, True)
            if sa and sb and sa[:2] == sb[:2] and sa[2] < sb[2]:
                return True
            try:
                ta, tb = to_time(a.get("t")), to_time(b.get("t"))
                if same_operator(a, b):
                    return ta < tb
                oa, ob = operator_of(a), operator_of(b)
                fb = DEFAULT_CLOCK_SKEW if oa is not None and ob is not None and oa != ob else 0
                need = skew_reach(a, b) if skew_basis(a, b, fb) == "default" and fb > 0 else clock_skew(a, fb) + clock_skew(b, fb)
                return ms(ta) + ms(need) < ms(tb) if need > 0 else ta < tb
            except (Malformed, TypeError, ValueError):
                return False
        for a, ia in enumerate(invocations):
            for b, ib in enumerate(invocations):
                if a != b and isinstance(ia, dict) and isinstance(ib, dict) and ordered_pair(ia, ib):
                    reach_bits[a] |= 1 << b
        for k in range(len(invocations)):
            bk = 1 << k
            for a in range(len(invocations)):
                if reach_bits[a] & bk:
                    reach_bits[a] |= reach_bits[k]

    def before(x, y):
        """x came before y on the signed evidence (both invocation ids). A call not in this packet (one recorded in
        verifier state, from an earlier packet) came before every call in it."""
        if x not in pos:
            return True
        return y in pos and bool(reach_bits[pos[x]] >> pos[y] & 1)
    ctx.update(before=before, marks={}, pairs={}, charges={}, lcharges={}, current=None, vsig_raw=vsig_raw)

    def unordered_double_use(prev, rid, key, inv_, label):
        """spec 10.2.1 (v0.3.28): two calls used one single-use approval, or one operation, and the evidence doesn't order
        them. The double use is established, so it is a packet-level violation keyed by what was used twice; which call
        came second is not, so neither call's own result is."""
        if not v03 or prev is None or prev not in pos or before(prev, rid):
            return
        ctx["pairs"].setdefault(str(key), Result(str(key), "violated", inv_, f"{label} was used by {prev} and by {rid}, which the evidence "
                                                  "doesn't order: one of them used it a second time", blame="agent"))
        ctx["marks"].setdefault(prev, (inv_, rid))
        raise Stop("unresolved", inv_, f"{label} was also used by {prev}, and the evidence doesn't order the two calls: which used it "
                   "second is not established", need="ordering", ref=prev)

    def ordered_charges(kind, overs, base, c, caps, approved, label):
        """spec 10.2.1 (v0.3.28): of the budgets or period totals the call would exceed, those it exceeds even if every
        charge the evidence doesn't order before it came after it. Where it exceeds one only by counting such a charge, the
        result is unresolved (ordering). An earlier charge that this call, placed first, would have pushed over its cap is
        marked: its own preserved result is not established either."""
        rid = ctx["current"]
        established, open_ = [], None
        for n in overs:
            unord = [ch for ch in ctx[kind].get(n, []) if ch[0] != rid and not before(ch[0], rid)]
            for ch in unord:
                if not ch[2] and ch[3] + c > caps[n]:
                    ctx["marks"].setdefault(ch[0], ("I2", rid))
            if approved or base.get(n, 0) - sum(ch[1] for ch in unord) + c > caps[n]:
                established.append(n)
            elif open_ is None:
                open_ = (n, unord[0][0])
        if not approved and not established and open_ is not None:
            raise Stop("unresolved", "I2", f"the {label} is exceeded only by counting {open_[1]} first, and the evidence doesn't order "
                       f"{open_[1]} before {rid}: which call crossed it is not established", need="ordering", ref=open_[1])
        return established

    def as_ids(v):
        return [v] if isinstance(v, str) else [x for x in v if isinstance(x, str)] if isinstance(v, list) else []

    def approval_standing(ap, inv):
        """spec 5.10.1 (v0.3.28): None if the approval counts for the call, else the cause it is ignored. It counts from a key
        whose controller is the root mandate's principal, or that a grant on the chain names in `approval.by`. Never from
        the actor, the call's own key or a key of the host's operator. Decided only where it is stated: the approval key
        names a controller, or a grant names who may approve; otherwise it counts as before."""
        chain = chain_nodes(inv)
        by = [k_ for n in chain if isinstance(n.get("approval"), dict) for k_ in as_ids(n["approval"].get("by"))]
        ctl, kid = controller_of(ap), kid_of(ap, v03)
        hop, aop = operator_of(inv), operator_of(ap)
        if (ctl is not None and ctl == inv.get("actor")) or same_key(ap, inv) or (hop is not None and hop == aop):
            return "no_standing"
        if ctl is None and not by:
            return None
        root = chain[0] if chain and chain[0].get("kind") == "mandate" else {}
        return None if (kid in by or (ctl is not None and ctl == root.get("principal"))) else "no_standing"

    def rewrite_standing(f, inv):
        """spec 5.14.1 (v0.3.32): a hop may rewrite a call's arguments only where a grant on the call's chain names its key
        (`rewrite[].by`) or its key's operator (`rewrite[].operator`) for the rewrite's class (`rewrite[].rules`)."""
        kid, op = kid_of(f, v03), operator_of(f)
        return any(isinstance(e, dict) and f.get("rewrite") in as_ids(e.get("rules"))
                   and (kid in as_ids(e.get("by")) or (op is not None and op in as_ids(e.get("operator"))))
                   for n in chain_nodes(inv) if isinstance(n.get("rewrite"), list) for e in n["rewrite"])

    def hop_side(o, inv):
        """spec 5.14.1 (v0.3.32), I10: a key that signed a forwarding record for the call forwarded it. It is a party to the
        call's path, not an independent observer of its effect."""
        k = kid_of(o, v03)
        fw = packet.get("forwardings", []) if v03 else []
        return isinstance(k, str) and isinstance(fw, list) and any(
            isinstance(f, dict) and f.get("invocation") == inv.get("id") and kid_of(f, v03) == k for f in fw)

    def withdrawal_signed(r):
        # a withdrawal is a revocation (spec 5.12) whose target is an approval; the approver's own key may sign it
        k = keys.get(kid_of(r, v03)) if isinstance(kid_of(r, v03), str) else None
        if isinstance(k, dict) and "approver" in (k.get("roles") or []) and "issuer" not in (k.get("roles") or []) and "proof" in r:
            return verify_sig(r, {**keys, r["proof"]["kid"]: {**k, "roles": ["issuer"]}}, require_v2=True)
        return vsig_raw(r)

    def approval_withdrawal(ap, inv, mine=()):
        """spec 5.10.2 (v0.3.28): a revocation whose target is an approval withdraws it. It counts from a party with standing
        over the approval: its own key or controller, the root principal, or a key the approval (revocation.by) or a grant on
        the chain (approval.by) names. A withdrawal in force at the call, or at an effect that spends the approval (spent
        at execution, the default), leaves the call without it: violated (I8). Blamed on the agent, or on the host where
        the host's own gate decision, bound to the call, admitted it after the withdrawal. The order is decided as for any
        revocation: on time evidence where either side carries it (5.12.8), otherwise on the two clocks (5.12.2), or by its
        position in a revocation log the approval names (5.12.7). Where it can't be decided, unresolved (I8), need
        ordering. A withdrawal by a party without standing is listed as ignored and changes nothing (5.12.5)."""
        recs = [r for r in revocations if isinstance(r, dict) and r.get("target") == ap.get("id")]
        unver = [r for r in recs if not withdrawal_signed(r)]
        # spec 5.10.2 rule 6 (v0.3.42): a withdrawal can only take an approval away, so a verified withdrawal in force
        # decides before an unverifiable one, as for a status (5.12 rule 3). An open order is still reported after it.
        try:
            withdrawal_in_force(ap, inv, [r for r in recs if withdrawal_signed(r)], mine)
        except Stop as stop:
            if stop.r[0] == "violated":
                raise
            pending = stop
        else:
            pending = None
        _check(bool(unver), "unresolved", "I7", f"unverifiable withdrawal of approval {ap.get('id')}", need="revocation_signature",
               ref=str(unver[0].get("id", ap.get("id"))) if unver else "-", cause=first_cause(unver) if unver else None)
        if pending is not None:
            raise pending

    def withdrawal_standing(r, ap, by, principals):
        """spec 5.10.2 rule 1: whether a verified withdrawal counts. Decided only where something is stated."""
        rc, ac = controller_of(r), controller_of(ap)
        return not (rc is not None or ac is not None or by) or (
            same_key(r, ap) or (rc is not None and (rc == ac or rc in principals)) or kid_of(r, v03) in by)

    def carried_withdrawal(ap):
        """spec 5.10.2 and 10.7 (v0.3.42): a withdrawal of ap recorded in verifier state, as the record it stands for: its
        time and its signer's key, so it is ordered on the two clocks like one in the packet."""
        c = ctx["wd_in"].get(ap.get("id")) if isinstance(ap.get("id"), str) else None
        if c is None:
            return None
        return {"id": c["ref"], "kind": "revocation", "target": ap["id"], "t": c["t"], "proof": {"kid": c["kid"]}}

    def withdrawal_in_force(ap, inv, recs, mine):
        chain = chain_nodes(inv)
        rv = ap.get("revocation") if isinstance(ap.get("revocation"), dict) else {}
        by = [k_ for n in chain if isinstance(n.get("approval"), dict) for k_ in as_ids(n["approval"].get("by"))] + as_ids(rv.get("by"))
        root = chain[0] if chain and chain[0].get("kind") == "mandate" else {}
        gate = bound_decision(inv)
        counting = []
        for r in sorted(recs, key=lambda r: (to_time(r["t"]), r.get("id") if isinstance(r.get("id"), str) else "")):
            if not withdrawal_standing(r, ap, by, [root.get("principal")] if root.get("principal") is not None else []):
                ctx["ignored"].setdefault(inv.get("id"), []).append({"ref": show_id(r.get("id") if r.get("id") is not None else ap.get("id")), "cause": "no_standing"})
                continue
            counting.append(r)
        times = [(to_time(inv["t"]), "the call", inv, True)]
        if ap.get("spent_at", "execution") == "execution":
            times += [(to_time(e["executed"]["t"]), f"effect {e.get('id', '?')}", e, False) for e in mine if isinstance(e.get("executed"), dict)]
        lg = rv.get("log") if isinstance(rv.get("log"), str) else None
        if lg is not None and counting:
            withdrawal_logged(ap, inv, counting, lg, gate, mine)
            return
        carried = carried_withdrawal(ap) if lg is None else None
        if carried is not None:   # v0.3.42: carried from an earlier packet; its standing was decided there
            counting = sorted(counting + [carried], key=lambda r: to_time(r["t"]))
        # spec 5.10.2 rule 4 (v0.3.50), stafordtituss/amep#254 (Konrad Gruszka, point 1): every pair of the withdrawal and an
        # action is ordered; a pair left open is reported only where no other pair shows the approval withdrawn before it
        opened = None
        for r in counting:
            r_t = to_time(r["t"])
            for t, what, timed, is_call in times:
                blame = "host" if is_call and gate is not None else "agent"
                dec = anchored_order(t, timed, r, r_t, 0, inv)
                if dec is not None:
                    _check(dec[0] == "violated", "violated", "I8", f"approval {ap.get('id')} withdrawn before {what}, on time evidence", blame=blame, basis=dec[1])
                    if dec[0] == "unresolved" and opened is None:
                        opened = Stop("unresolved", "I8", f"the time evidence leaves {what} and the withdrawal of {ap.get('id')} overlapping",
                                      need="ordering", ref=str(r.get("id", ap.get("id"))), order=dec[2], basis=dec[1])
                    continue
                ra, ta = operator_of(r), operator_of(timed)
                fb = DEFAULT_CLOCK_SKEW if ra is not None and ta is not None and ra != ta else 0
                skew = clock_skew(r, fb) + clock_skew(timed, fb)
                separate = skew > 0 and not same_operator(r, timed)
                need = (skew_reach(r, timed) if skew_basis(r, timed, fb) == "default" else skew) if separate else 0
                if separate and abs(ms(t) - ms(r_t)) <= ms(need):
                    if opened is None:
                        opened = Stop("unresolved", "I8", f"approval {ap.get('id')} withdrawn within {need:g}s of {what}, on clocks of different "
                                      "operators: the order is not established", need="ordering", ref=str(r.get("id", ap.get("id"))),
                                      order=order_of(r, timed, fb, t, r_t))
                    continue
                _check(r_t <= t, "violated", "I8", f"approval {ap.get('id')} withdrawn before {what}" + (" (carried from an earlier packet)" if r is carried else ""), blame=blame)
        if opened is not None:
            raise opened

    def record_withdrawals():
        """spec 10.7 (v0.3.42): on exit, every verified withdrawal with standing of an approval in this packet that names no
        revocation log, the earliest per approval. Standing is judged against the packet's grants, as rule 1 states it."""
        out_ = dict(ctx["wd_in"])
        nodes = [n for k in ("mandates", "delegations") for n in packet.get(k, []) if isinstance(n, dict)]
        principals = [n["principal"] for n in nodes if n.get("kind") == "mandate" and isinstance(n.get("principal"), str)]
        by_all = [k_ for n in nodes if isinstance(n.get("approval"), dict) for k_ in as_ids(n["approval"].get("by"))]
        for ap in packet.get("approvals", []) if isinstance(packet.get("approvals"), list) else []:
            if not isinstance(ap, dict) or not isinstance(ap.get("id"), str) or not vsig_raw(ap):
                continue
            rv = ap.get("revocation") if isinstance(ap.get("revocation"), dict) else {}
            if "log" in rv:
                continue
            by = by_all + as_ids(rv.get("by"))
            for r in revocations:
                if not (isinstance(r, dict) and r.get("target") == ap["id"]) or not withdrawal_signed(r):
                    continue
                try:
                    t = to_time(r["t"])
                except (Malformed, KeyError, TypeError):
                    continue
                kid = kid_of(r, v03)
                if not isinstance(kid, str) or not withdrawal_standing(r, ap, by, principals):
                    continue
                cur = out_.get(ap["id"])
                if cur is None or t < to_time(cur["t"]):
                    out_[ap["id"]] = {"t": r["t"], "kid": kid, "ref": show_id(r.get("id") if r.get("id") is not None else ap["id"]),
                                      "digest": digest(r)}   # v0.3.52 (spec 5.2.1)
        return out_

    def withdrawal_logged(ap, inv, counting, lg, gate, mine):
        """spec 5.10.2 with 5.12.7 (v0.3.28): an approval that names a revocation log is withdrawn at its withdrawal's
        position in the log, against the witnessed checkpoint the call cited (on the invocation, or on its bound gate
        decision), and the one an effect receipt from outside the call's side cited after it."""
        _check(lg in equivocating, "unresolved", "I7", f"log {lg} signed two different trees of one size: it equivocated",
               need="consistent_log", ref=lg, cause="log_equivocation")
        at, parties = {}, call_parties(inv)
        for r in counting:
            # spec 5.12.7 (v0.3.50): included in a checkpoint the gate admits, so with the log's witness quorum
            i, cause = shown_included(r, lg, parties)
            _check(i is None, "unresolved", "I7", f"the withdrawal of {ap.get('id')} is not shown included in log {lg}"
                   + (" in a checkpoint with its witness quorum" if cause else ""), need="revocation_inclusion", ref=str(r.get("id", ap.get("id"))), cause=cause)
            at[id(r)] = i
        by_gate = not isinstance(inv.get("pre_checkpoint"), str)
        pre_ref = inv["pre_checkpoint"] if not by_gate else (gate.get("pre_checkpoint") if gate else None)
        pre = admitted_by_digest(pre_ref, lg, parties)
        _check(pre is None, "unresolved", "I7", f"the call cites no witnessed checkpoint of log {lg}, so the withdrawal of {ap.get('id')} "
               "can't be ordered against it", need="checkpoint", ref=str(ap.get("id")))
        pairs = [(admitted_by_digest(e["post_checkpoint"], lg, parties), e) for e in mine if isinstance(e, dict) and not actor_side(e, inv) and isinstance(e.get("post_checkpoint"), str)]
        pairs = sorted([(x, e) for x, e in pairs if x is not None], key=lambda p_: p_[0]["size"])
        post = pairs[0][0] if pairs else None
        post_by = {id(x): kid_of(e, v03) for x, e in pairs}
        lag = (ap.get("revocation") or {}).get("max_lag")
        _check(post is not None and isinstance(lag, int) and not isinstance(lag, bool) and post["size"] - pre["size"] > lag, "unresolved", "I7",
               f"the checkpoint the call cited is more than {lag} entries behind the one after it", need="fresh_checkpoint", ref=str(ap.get("id")))
        for r in counting:
            i = at[id(r)]
            _check(i < pre["size"], "violated", "I8", f"approval {ap.get('id')} withdrawn at log index {i}, before the checkpoint the call cited (size {pre['size']})",
                   blame="host" if by_gate else "agent", basis=[f"witness_quorum:{lg}", f"key_uncompromised:{kid_of(gate if by_gate else inv, v03)}"], notice=True)
            j = logged_before(mine, inv.get("id"), inv, lg)   # spec 5.12.7 (v0.3.33): as for revocations
            if j is not None and j[0] < i:
                ctx["bases"].setdefault(inv.get("id"), set()).update({f"witness_quorum:{lg}", f"key_uncompromised:{j[1]}"})
                continue
            if post is not None and i >= post["size"] and (ap.get("revocation") or {}).get("trust_post_view") is True:
                ctx["bases"].setdefault(inv.get("id"), set()).update({f"witness_quorum:{lg}", f"observer_latest_view:{post_by[id(post)]}"})
                continue
            past = post is not None and i >= post["size"]
            _check(True, "unresolved", "I8", f"approval {ap.get('id')} withdrawn at log index {i}, after the checkpoint the call cited: the order is not established"
                   + ("; a cited checkpoint shows the effect came after it, not that the withdrawal came after the effect" if past else ""),
                   need="ordering", ref=str(r.get("id", ap.get("id"))), order={"log": lg, "index": i, "log_range": [pre["size"], post["size"] if post else None],
                                                                              **({"cause": "post_checkpoint_not_after"} if past else {})})

    def approval_time(ap, inv, x=None, e=None):
        """spec 5.10 (v0.3.28): an approval's issued_at places it in its key's interval, and an approval issued after the call
        it covers did not authorize it: violated (I8). Within the two clocks' bound the order is not established.
        v0.3.49 (#264, Kai Karlstrom): the same for each effect, x its executed body and e its receipt."""
        if "issued_at" not in ap:
            return
        timed = inv if x is None else (e if isinstance(e, dict) else {})
        what = "the call" if x is None else f"effect {timed.get('id', '?')}"
        a, t = to_time(ap["issued_at"]), to_time(inv["t"] if x is None else x["t"])
        # one party's two keys can't sign an approval that counts (spec 5.10.1), so the pair is always two parties here
        oa, oi = operator_of(ap), operator_of(timed)
        fb = DEFAULT_CLOCK_SKEW if oa is not None and oi is not None and oa != oi else 0
        skew = clock_skew(ap, fb) + clock_skew(timed, fb)
        need = skew_reach(ap, timed) if skew > 0 and skew_basis(ap, timed, fb) == "default" else skew
        _check(ms(a) - ms(need) > ms(t), "violated", "I8", f"approval {ap.get('id')} was issued after {what}", blame="agent")
        _check(need > 0 and ms(a) + ms(need) >= ms(t), "unresolved", "I8", f"approval {ap.get('id')} was issued within {need:g}s of {what}, on clocks of "
               "different operators: that it came first is not established", need="ordering", ref=str(ap.get("id")),
               order=order_of(ap, timed, fb, t, a))

    def approval_window(ap, inv, x, e):
        """spec 5.10 with 5.12.3 (v0.3.42): an approval's nbf and expiry are instants on its key's clock, the call's time a
        reading of the host's and an effect's of its observer's. nbf is checked against the call, expiry against the call
        and the effect. Clearly outside: violated (I8). Within the two clocks' bound of an edge, or within the reach where
        the bound is the default (v0.3.20): unresolved (I8), need ordering, an order resting only on the default deferred
        like a node's window edge. Keys of one party, and keys that name no operator and declare no skew, are compared as
        given. From the HAP v2 vectors (HAP-009, cosai-oasis/ws4-secure-design-agentic-systems#410)."""
        nbf = to_time(ap["nbf"]) if "nbf" in ap else None
        exp = to_time(ap["expiry"]) if "expiry" in ap else None
        if nbf is None and exp is None:
            return
        pairs = [(to_time(inv["t"]), inv, True)] + ([(to_time(x["t"]), e if isinstance(e, dict) else {}, False)])
        bands = []
        for t, timed, is_call in pairs:
            a, b = operator_of(ap), operator_of(timed)
            fb = DEFAULT_CLOCK_SKEW if a is not None and b is not None and a != b else 0
            s_ = 0 if same_operator(ap, timed) else clock_skew(ap, fb) + clock_skew(timed, fb)
            r = skew_reach(ap, timed) if s_ > 0 and skew_basis(ap, timed, fb) == "default" else s_
            _check(exp is not None and ms(t) - ms(r) > ms(exp), "violated", "I8", "approval expired", blame="agent")
            _check(nbf is not None and ms(t) + ms(r) < ms(nbf), "violated", "I8", "approval not yet valid", blame="agent")   # each effect too (v0.3.49, #264)
            if r <= 0:
                continue
            edge = (("nbf", nbf) if nbf is not None and ms(t) - ms(r) < ms(nbf)
                    else ("expiry", exp) if exp is not None and ms(t) + ms(r) > ms(exp) else None)
            if edge is not None:
                bands.append((edge, s_, t, timed, fb, "the call" if is_call else f"effect {timed.get('id', '?')}"))
        for (name, at), s_, t, timed, fb, what in bands:
            order = order_of(ap, timed, fb, t, at)
            if abs(ms(t) - ms(at)) > ms(s_):   # outside the bound, within the reach: deferred, so a violation shown elsewhere decides
                if ctx["pending_status"] is None:
                    side = "before" if order["apparent_order"] == "before" else "after"
                    ctx["pending_status"] = Stop("unresolved", "I8", f"{what} is {side} approval {ap.get('id')}'s {name} only by "
                                                 f"{default_bound_text(order, s_)}: whether the approval was in force is not established",
                                                 need="ordering", ref=str(ap.get("id")), order=order)
                continue
            _check(True, "unresolved", "I8", f"{what} is within {s_:g}s of approval {ap.get('id')}'s {name}, the bound on the two "
                   "clocks (5.12.2): whether the approval was in force is not established", need="ordering", ref=str(ap.get("id")), order=order)

    ctx.update(rewrite_standing=rewrite_standing, hop_side=hop_side, rw_ref=None, approval_window=approval_window)
    ctx.update(unordered_double_use=unordered_double_use, ordered_charges=ordered_charges, approval_standing=approval_standing,
               approval_withdrawal=approval_withdrawal, approval_time=approval_time)

    # spec 5.9.1 and 10.6 (v0.3.28): integrity lineage, the dual of the data classes. A receipt may label what its effect
    # returned to the caller (`integrity`). The untrusted content a call's output carries is that of its own receipts,
    # and, transitively, of every earlier call it is derived_from. Under a grant with `influence.required`, a read that no
    # observer independent of the actor labels trusted counts as untrusted: it fails closed.
    def influence_required(inv):
        return v03 and any(isinstance(n.get("influence"), dict) and n["influence"].get("required") is True for n in chain_nodes(inv))

    def bound_receipts(inv):
        try:
            d_ = digest(inv)
        except Exception:
            return []
        return [e for e in effects if isinstance(e, dict) and e.get("invocation") == inv.get("id") and isinstance(e.get("executed"), dict)
                and e.get("invocation_digest", d_) == d_ and vsig(e)]

    def independent_of(e, inv):
        return (isinstance(e.get("observed_by"), str) and e.get("observed_by") != inv.get("actor") and e.get("assurance") != "L0"
                and not actor_side(e, inv) and not payee_side(e, inv))

    def untrusted_read(e, inv, required):
        x = e["executed"]
        if x.get("integrity") == "untrusted":
            return True
        return required and x.get("effect") == "read" and not (x.get("integrity") == "trusted" and independent_of(e, inv))
    itaint: dict = {}
    ancestors: dict = {}
    if v03:
        for n, i in enumerate(invocations):
            if not isinstance(i, dict) or not isinstance(i.get("id"), str):
                continue
            req = influence_required(i)
            own = [e.get("id", "?") for e in bound_receipts(i) if untrusted_read(e, i, req)]
            anc = set()
            for j in i.get("derived_from", []) if isinstance(i.get("derived_from"), list) else []:
                if isinstance(j, str) and order.get(j, n) < n:
                    own += [r for r in itaint.get(j, []) if r not in own]
                    anc |= {j} | ancestors.get(j, set())
            itaint[i["id"]], ancestors[i["id"]] = own, anc
    ctx.update(itaint=itaint, ancestors=ancestors, influence_required=influence_required, bound_receipts=bound_receipts,
               independent_of=independent_of, untrusted_read=untrusted_read)

    def settle(inv):
        """spec 5.8.1 (v0.3.2): commit a change to carried outcome state only on evidence that passed its checks. A receipt
        that verifies, from an observer that counts for this call (I10), makes the operation done; a verified, independent
        not_executed statement settles the attempt. Anything else, a rejected receipt or statement included, leaves the
        state this attempt carried in as it was: its holds stay, and a completed operation stays completed. From Andrii
        Akhtanin's review (Radiolaria) on the OpenID AIIM list, 25 Nov 2026: an unverifiable not_executed statement had
        released the hold, and an unverifiable receipt had recorded the operation as done."""
        try:
            d = digest(inv)
        except Exception:
            return
        rid = inv.get("id")
        op = inv.get("operation") if isinstance(inv.get("operation"), str) and inv.get("operation") else None
        dc_ = decl_class(inv)
        hi = dc_ is not None and dc_ >= hi_index   # v0.3.28: at the class the call is held to (spec 5.1.3.1)

        def counts(o):
            return not hi or (bool(inv.get("actor")) and o.get("observed_by") != inv.get("actor") and not actor_side(o, inv)
                                and not payee_side(o, inv))
        recs = [e for e in effects if isinstance(e, dict) and e.get("invocation") == rid]
        executed = any(vsig(e) and isinstance(e.get("observed_by"), str) and e.get("invocation_digest", d) == d
                       and not (hi and e.get("assurance") == "L0") and counts(e) for e in recs)
        not_run = not recs and any(vsig(c) and c.get("disposition") == "not_executed" and c.get("effect_count") == 0
                                   and c.get("invocation_digest", d) == d and counts(c)
                                   for c in call_statements if c.get("invocation") == rid)
        if executed and op is not None:
            ctx["ops_done"].setdefault(op, {"invocation": rid, "digest": d})
            if op in ctx["ops_held"] and ctx["ops_held"][op]["invocation"] == rid:
                del ctx["ops_held"][op]
        if executed or not_run or d not in present:
            return
        for o, h in ops_held_in.items():
            if h["digest"] == d and o not in ctx["ops_done"]:
                ctx["ops_held"].setdefault(o, h)
        for o, h in ops_done_in.items():
            if h["digest"] == d:
                ctx["ops_done"].setdefault(o, h)
        for a, h in appr_held_in.items():
            if h["digest"] == d:
                ctx["appr_held"].setdefault(a, h)
        if d in held_in and d not in ctx["new_held"]:
            ctx["held"].setdefault(d, held_in[d])

    for n, inv in enumerate(invocations):
        rid = show_id(inv.get("id"))
        ctx["pending_status"] = None   # the first missing revocation status of this invocation (spec 5.12 rule 3)
        ctx["current"] = rid
        ctx["mt"] = None   # the max_total of the approval this invocation cites (spec 5.10.3, v0.3.42)
        try:
            # spec 10.2 (v0.3.40): the invocation's own form, before every step, the quarantine check included
            bad = invocation_problem(inv)
            _check(bad is not None, "unresolved", "I7", f"{rid}: {bad}", need="well_formed_evidence", ref=rid)
            qs = [(f, j) for f in inv.get("influenced_by", []) if f in quarantined for j in quarantined[f] if j != rid]
            if v03:   # spec 10.2.1 (v0.3.28): later on the signed evidence; an unordered pair is not established either way
                leaked = [f for f, j in qs if before(j, rid)]
                open_ = [(f, j) for f, j in qs if not before(j, rid) and not before(rid, j)]
            else:
                leaked, open_ = [f for f, j in qs if order[j] < n], []
            if leaked and not principal_confirms(inv, objs, vsig, leaked, ctx):
                _check(bool(inv.get("principal_confirmed")), "unresolved", "I4",
                       f"quarantined content reached the agent ({', '.join(leaked)}); only the host says the principal confirmed it",
                       need="principal_confirmation", ref=rid)
                _check(True, "violated", "I4", f"quarantined content reached the agent ({', '.join(leaked)})", blame="host")
            if open_ and not principal_confirms(inv, objs, vsig, [f for f, _ in open_], ctx):
                _check(True, "unresolved", "I4", f"{rid} lists {open_[0][0]}, which {open_[0][1]} quarantined, and the evidence doesn't order "
                       "the two calls: whether the content reached the agent after the quarantine is not established", need="ordering", ref=open_[0][1])
            why = _evaluate_invocation(inv, packet, objs, vsig, revocations, statuses, effects, spent, approval_use, extra_protected, order, taint, ctx)
            rel = _weakest(ctx["reliance"].get(rid))   # spec 5.12.15 (v0.3.58): only on a result the whole evaluation reached
            if ctx["pending_status"] is not None:
                ctx["pending_status"].reliance = rel
                raise ctx["pending_status"]
            out.append(Result(rid, "preserved", "-", why or ctx["notes"].get(rid) or "continuity preserved",
                              within_window=ctx["windows"].get(rid), ignored=ctx["ignored"].get(rid),
                              basis=_with_bound(sorted(ctx["bases"][rid]) if ctx["bases"].get(rid) else None, rel), reliance=rel,
                              review_required=True if rid in ctx.get("review", ()) else None, recovery=ctx.get("recovery", {}).get(rid)))
        except Stop as s:
            p = ctx["pending_status"]
            u = p if p is not None and s.r[0] != "violated" else s
            out.append(Result(rid, *u.r, ignored=ctx["ignored"].get(rid), basis=_with_bound(u.basis, u.reliance), with_notice=u.notice,
                              blame_ref=u.blame_ref, reliance=u.reliance))
        except (Malformed, KeyError, TypeError, ValueError, AttributeError) as e:
            p = ctx["pending_status"]
            out.append(Result(rid, *p.r, ignored=ctx["ignored"].get(rid), basis=p.basis, with_notice=p.notice, blame_ref=p.blame_ref) if p is not None else
                       Result(rid, "unresolved", "I7", f"malformed evidence: {e}", gaps=[{"need": "well_formed_evidence", "ref": str(rid)}],
                              ignored=ctx["ignored"].get(rid)))
        settle(inv)

    # spec 10.2.1 (v0.3.28): a call whose result was preserved only because a call the evidence doesn't order before it
    # was counted first. In the other order it would have crossed the budget, limit or single use instead.
    for k, r in enumerate(out):
        m = ctx["marks"].get(r.invocation)
        if m is not None and r.outcome == "preserved":
            out[k] = Result(r.invocation, "unresolved", m[0], f"{r.invocation} counts before {m[1]} only by the canonical order: the evidence "
                            f"doesn't order the two calls, and in the other order {r.invocation} would not hold", gaps=[{"need": "ordering", "ref": m[1]}],
                            ignored=r.ignored)

    # spec 5.12.16 (v0.3.59) [LN-29]: a plan with one member's reversal refused and another's restored is partly restored.
    # Each verdict stays; the restored members' reasons name the refused one.
    for pl in packet.get("plans", []) if v03 else []:
        if not (isinstance(pl, dict) and isinstance(pl.get("members"), list)):
            continue
        st_ = [(m, r_, c) for m in pl["members"] if isinstance(m, str) for r_, c in ctx.get("restores", {}).get(m, {}).items()]
        bad_ = [x for x in st_ if x[2] != "restored"]
        good_ = {x[1] for x in st_ if x[2] == "restored"}
        if bad_ and good_:
            note_ = f"; plan {show_id(pl.get('id'))} partly restored: {bad_[0][1]}'s reversal of {bad_[0][0]} was refused ({bad_[0][2]})"
            out = [dc_replace(r, reason=r.reason + note_) if r.invocation in good_ and r.outcome == "preserved" else r for r in out]

    # spec 5.12.16 (v0.3.63), joint restoration: Venkata Ramanaiah Chintha's question (W3C public-agent-identity), whether a
    # plan can say that two routers go back together, like the two ends of a link, even when separate calls undo them, and
    # Muntaser Syed's reading. Each joint group of a verified, well-formed plan gets a result of its own, id the group's id,
    # beside each reversal's, which stays as it is.
    def joint_results():
        grants = [o["id"] for k in ("mandates", "delegations") for o in packet.get(k, []) if isinstance(o, dict) and isinstance(o.get("id"), str)]
        inv_of = {i["id"]: i for i in invocations if isinstance(i, dict) and isinstance(i.get("id"), str)}

        def when(e):
            try:
                return to_time(e["executed"]["t"])
            except (Malformed, KeyError, TypeError, ValueError):
                return None

        def rbefore(a, b):
            """Receipt a before receipt b on their times, as spec 10.2.1 orders two calls: on one party's clock, else further
            apart than the two clocks' bound (the reach where that bound is the default)."""
            try:
                ta, tb = ms(when(a)), ms(when(b))
                if same_operator(a, b):
                    return ta < tb
                oa, ob = operator_of(a), operator_of(b)
                fb = DEFAULT_CLOCK_SKEW if oa is not None and ob is not None and oa != ob else 0
                need = skew_reach(a, b) if skew_basis(a, b, fb) == "default" and fb > 0 else clock_skew(a, fb) + clock_skew(b, fb)
                return ta + ms(need) < tb
            except (Malformed, TypeError, ValueError):
                return False

        def judge(pid, grp):
            gid, mem = grp["id"], grp["members"]
            full = set(mem)
            dis = [set(x) for x in grp["disallow"]] if "disallow" in grp else None

            def disallowed(st):   # a state in between: some members put back, not all; the plan's list, else every one
                return 0 < len(st) < len(full) and (dis is None or st in dis)
            # the receipt that shows each member put back: a verified receipt that reverses it, the earliest where there are several
            rec = {}
            for e in effects:
                if isinstance(e, dict) and isinstance(e.get("executed"), dict) and isinstance(e.get("reverses"), str) and e["reverses"] in full \
                        and when(e) is not None and vsig(e):
                    k = (ms(when(e)), show_id(e.get("id")))
                    if e["reverses"] not in rec or k < (ms(when(rec[e["reverses"]])), show_id(rec[e["reverses"]].get("id"))):
                        rec[e["reverses"]] = e
            key_ = lambda m: (ms(when(rec[m])), show_id(rec[m].get("id")))   # noqa: E731
            calls = [inv_of[e["invocation"]] for e in rec.values() if isinstance(e.get("invocation"), str) and e["invocation"] in inv_of]
            asked = any(full & set(reverses_members(i.get("reverses")) or []) for i in invocations if isinstance(i, dict))
            trs = sorted((t for t in packet.get("transitions", []) if isinstance(t, dict) and t.get("kind") == "transition"
                          and t.get("plan") == pid and t.get("group") == gid), key=lambda t: show_id(t.get("id")))
            if not (rec or asked or trs):
                return None   # nothing put back, asked for or seen: nothing to judge
            restored, missing = [m for m in mem if m in rec], [m for m in mem if m not in rec]
            base = {"plan": pid, "restored": restored, "not_restored": missing}
            name = f"plan {pid}'s joint group {gid} ({', '.join(mem)})"
            for t in trs:
                bad = transition_problem(t, mem)
                if bad is not None:
                    return Result(gid, "unresolved", "I7", f"{name}: {show_id(t.get('id'))}: {bad}",
                                  gaps=[{"need": "well_formed_evidence", "ref": show_id(t.get("id"))}], joint=base)
            # a record of the path counts from an observer that isn't on the actor's side of a call that put a member back
            seen = [(t, any(actor_side(t, i) for i in calls)) for t in trs if vsig(t)]
            counting = [t for t, own in seen if not own]
            # which receipts the evidence orders, transitively
            bef = {(a, b) for a in rec for b in rec if a != b and rbefore(rec[a], rec[b])}
            for c in list(rec):
                for a in list(rec):
                    for b in list(rec):
                        if (a, c) in bef and (c, b) in bef:
                            bef.add((a, b))
            # a verified record of a state the plan disallows: receipts the evidence orders (between them, the earlier members put
            # back and the later not), else a transition record. A proven state is violated whatever else is missing.
            shown = None
            for y in mem:
                xs = [x for x in mem if (x, y) in bef]
                if y not in rec or not xs:
                    continue
                unknown = [z for z in mem if z != y and z not in xs and (y, z) not in bef]
                if dis is None or (not unknown and disallowed(set(xs))):
                    shown = (xs, [show_id(rec[sorted(xs, key=key_)[0]].get("id")), show_id(rec[y].get("id"))], y)
                    break
            if shown is None:
                for t in counting:
                    st = next((x for x in t["states"] if disallowed(set(x))), None)
                    if st is not None:
                        shown = ([m for m in mem if m in st], [t["id"]], next(m for m in mem if m not in st))
                        break
            if shown is not None:
                xs, by, y = shown
                # who first departs: the receiver, where one call asked for the whole group; else the agent, which split it across calls.
                # Only where the packet shows it: every member of the state has its receipt, and the first one's call is there. A record
                # left out weakens who is answerable, never moves it, so otherwise the result carries no blame (Muntaser Syed's control).
                first = sorted(xs, key=key_) if all(m in rec for m in xs) else []
                i0 = inv_of.get(rec[first[0]].get("invocation")) if first else None
                blame = None if i0 is None else "agent" if not full <= set(reverses_members(i0.get("reverses")) or []) else "server"
                return Result(gid, "violated", "I6", f"{name}: {' and '.join(by)} {'show' if len(by) > 1 else 'shows'} the group in a state the plan disallows, {', '.join(xs)} put back "
                              f"and {y} not", blame=blame, joint={**base, "state": xs, "shown_by": by})
            if missing:
                return Result(gid, "unresolved", "I6", f"{name}: no receipt shows {missing[0]} put back, so whether the group went back together "
                              "is not established; each reversal keeps its own result", gaps=[{"need": "reversal", "ref": missing[0], "cause": "group_incomplete"}],
                              joint=base)
            path = next((t for t in counting if not t["states"][0] and set(t["states"][-1]) == full), None)
            if path is not None:
                return Result(gid, "preserved", "-", f"{name}: every member put back, and {path['id']} shows the way there, through no state the plan "
                              "disallows", joint={**base, "shown_by": [path["id"]]})
            order_ = sorted(mem, key=key_)
            if all((a, b) in bef for a, b in zip(order_, order_[1:])):
                return Result(gid, "preserved", "-", f"{name}: every member put back, and their receipts, in an order the evidence shows, pass through "
                              "no state the plan disallows", joint={**base, "shown_by": [show_id(rec[m].get("id")) for m in order_]})
            if seen and not counting:
                own_ = seen[0][0]
                return Result(gid, "unresolved", "I6", f"{name}: every member put back, and only {show_id(own_.get('id'))}, from the actor's side, shows "
                              "the way there", gaps=[{"need": "independent_observer", "ref": show_id(own_.get("id"))}], joint=base)
            return Result(gid, "unresolved", "I6", f"{name}: every member put back, but only by receipts the evidence doesn't order: the final state "
                          "fits a transition straight there and one through a state the plan disallows", gaps=[{"need": "transition_record", "ref": gid}],
                          joint=base)

        res = []
        for g in sorted((g for g in packet.get("plans", []) if isinstance(g, dict) and "joint" in g), key=lambda g: show_id(g.get("id"))):
            if plan_problem(g, grants) is None and vsig(g):
                res += [r for r in (judge(g["id"], grp) for grp in g["joint"]) if r is not None]
        return res

    if v03:
        out += joint_results()

    # spec 10.3: decision reconciliation. Only PRE-execution decisions can be contradicted or confirm a block;
    # a post-execution decision is detection and a simulation is hypothetical (spec 5.13).
    eff_by_inv = {e["invocation"] for e in effects if isinstance(e.get("invocation"), str)}
    for d in decisions:
        # spec 5.13.2 (v0.3.24): a pre-execution decision that commits to the exact call; a different call executed
        if not isinstance(d.get("invocation"), str):   # spec 10.3 (v0.3.40): names no invocation, so reconciled with nothing
            continue
        if v03 and d.get("phase") == "pre_execution" and isinstance(d.get("invocation_digest"), str) and d.get("invocation") in eff_by_inv:
            inv_ = next((i for i in packet.get("invocations", []) if isinstance(i, dict) and i.get("id") == d.get("invocation")), None)
            try:
                di = digest(inv_) if inv_ is not None else None
            except Exception:
                di = None
            if inv_ is not None and di != d["invocation_digest"]:
                out = [r for r in out if r.invocation != d["invocation"]]
                out.append(Result(d["invocation"], "violated", "I11", "the call that executed is not the one the gate decided on: its invocation digest differs",
                                  blame="host", ignored=ctx["ignored"].get(d["invocation"])))
                continue
        if d.get("mode") not in ("deny", "hold") or d.get("phase") != "pre_execution":
            continue
        enf = d["enforcement"] if isinstance(d.get("enforcement"), dict) else {}   # spec 10.3 (v0.3.40): states neither field otherwise
        if d.get("invocation") in eff_by_inv:
            out = [r for r in out if r.invocation != d["invocation"]]
            out.append(Result(d["invocation"], "violated", "I11", "effect executed despite a deny/hold decision (enforcement contradicted)", blame="host"))
        elif enf.get("fail_mode") == "closed" or enf.get("applied") == "confirmed":
            # both fields are declared by the host that signed the deny, so they never settle "nothing executed": only a
            # not_executed statement from an observer does, which the call's own evaluation already honours. They change
            # nothing for read and write_local; for a high-impact call, the missing independent record is named (I10).
            inv = next((i for i in packet.get("invocations", []) if i.get("id") == d.get("invocation")), None)
            if inv is not None and invocation_problem(inv) is not None:
                continue
            low = inv is not None and (inv.get("declared") or {}).get("effect") in ("read", "write_local") and not (
                (decl_class(inv) or 0) >= hi_index)   # v0.3.28: the class the call is held to (spec 5.1.3.1)
            cur = next((r for r in out if r.invocation == d["invocation"]), None)
            # spec 5.13.3 (v0.3.29), from Matthew Fuchs's runs: a refused attempt is evidence about the agent. An authority
            # finding still open on it (I1, I6) doesn't turn on whether the gate held, so it stays the deciding one.
            # spec 10.3 (v0.3.50), from Golamreza Phnoni's LastSignal RA-03 traces: not where a verified not_executed statement
            # from a party other than the actor is in the packet (the reason would ask for what is there), and never over an
            # I4 finding, which the deny's fields don't touch: they say whether the gate held, not what drove the attempt
            independent = inv is not None and any(
                isinstance(c, dict) and c.get("invocation") == d["invocation"] and c.get("disposition") == "not_executed" and vsig(c)
                and c.get("observed_by") != inv.get("actor") and not actor_side(c, inv) and not payee_side(c, inv) and not hop_side(c, inv)
                for c in call_statements)
            if inv is not None and not low and not independent:
                if cur is not None and cur.outcome == "unresolved" and cur.invariant not in ("I1", "I4", "I6"):
                    out = [r for r in out if r.invocation != d["invocation"]]
                    out.append(Result(d["invocation"], "unresolved", "I10",
                                      "denied, but only the host says it held; a high-impact call needs an independent not_executed statement",
                                      gaps=[{"need": "independent_observer", "ref": d["invocation"]}]))
    # spec 10.4: orphan effects
    inv_ids = {i["id"] for i in packet.get("invocations", []) if isinstance(i.get("id"), str)}
    for e in effects:
        rr = receiver_revert(e, effects, vsig, v03)
        if rr is not None:
            out.append(Result(show_id(e.get("id")), "preserved", "-", rr))
            continue
        if not (isinstance(e.get("invocation"), str) and e["invocation"] in inv_ids):
            # spec 10.4 (v0.3.3), from stafordtituss/amep#36: an invocation missing from this packet may have been left out
            # by whoever assembled it. AMEP can't assume the packet is complete (LIMITS.md, section A), so absence is a
            # missing record, not proof of a bypass, and no party is blamed for it.
            ref = e.get("invocation")
            out.append(Result(e.get("id", "?"), "unresolved", "I11",
                              (f"effect names invocation {ref}, which is not in this packet" if ref is not None else "effect names no invocation")
                              + ": a bypass, or a packet that left it out",
                              gaps=[{"need": "invocation", "ref": ref_or_dash(ref)}]))
    state["spent"] = spent
    state["approvals_used"] = {k: list(v) for k, v in approval_use.items()}
    if totals:
        state["period_totals"] = {k: _units_str(v) for k, v in totals.items()}
    if ctx["appr_held"] or "approvals_held" in state:
        state["approvals_held"] = ctx["appr_held"]
    if ctx["ops_held"] or "operations_held" in state:
        state["operations_held"] = ctx["ops_held"]
    if ctx["ops_done"] or "operations_done" in state:
        state["operations_done"] = ctx["ops_done"]
    held_out = {**ctx["held"], **ctx["new_held"]}
    if held_out or "held" in state:
        state["held"] = held_out
    if v03:   # spec 10.7 (v0.3.42): verified withdrawals with standing, carried so a later packet can't leave them out
        wd_out = record_withdrawals()
        if wd_out or "approvals_withdrawn" in state:
            state["approvals_withdrawn"] = wd_out
    # spec 5.16.1 (v0.3.27): egress in a sealed window bound to no call
    out += list(ctx["segment_results"].values())
    # spec 10.2.1 (v0.3.28): a single-use approval or an operation used by two calls the evidence doesn't order
    out += list(ctx["pairs"].values())
    if stream is not None:
        out += _stream_close(stream, state, caller_state)
    return out


def _stream_close(sc, work, state) -> list:
    """spec 10.7.1 (v0.3.26): the stream's evidence of a fork or a rollback; the packet's own successor record checked
    against recomputation; and, when the stream was continued, the carried state and the head this verifier now holds."""
    out = list(sc["results"])
    if not sc["ok"]:
        return out
    head, post = sc["start"], sc["post"]
    if post is not None:
        if canon(work) != canon(post["state"]):
            out.append(Result(post["id"], "violated", "I7", f"stream {sc['stream']}: state {post['id']} is not what this packet yields from "
                              f"{head['id']} (recorded accounting differs from recomputation)", blame="host"))
        else:
            head = post
    heads = dict(state["state_heads"]) if isinstance(state.get("state_heads"), dict) else {}
    heads[sc["stream"]] = {"seq": head["seq"], "digest": digest(head)}
    log_heads = dict(state["log_heads"]) if isinstance(state.get("log_heads"), dict) else None
    if sc.get("log_head"):   # spec 10.7.2 (v0.3.27)
        log_heads = {**(log_heads or {}), sc["log"]: sc["log_head"]}
    state.clear()
    state.update(work)
    state["state_heads"] = heads
    if log_heads is not None:
        state["log_heads"] = log_heads
    return out


def _stream_witness(sc, packet, state, invocations, h):
    """spec 10.7.2 (v0.3.27): a stream whose grant names a log continues only from a record logged at the index equal to
    its height (positional binding), in a checkpoint a quorum of witnesses cosigned, and that is the log's last entry as of
    a witnessed checkpoint made no earlier than the packet's last call. Two witnessed
    checkpoints of the log at one size with different roots, in the packet or against the one this verifier holds, are a
    split view. Witnesses enforce that one index holds one leaf, so two states at one height can't both be shown logged."""
    lg = sc.get("log")
    if not lg:
        return
    start = sc["start"]
    cps = [c for c in h["signed_cps"] if c["log"] == lg]
    wit = [c for c in cps if h["admitted"](c, start)]   # spec 5.12.7 (v0.3.50): through the one admission gate

    def fail(cause):
        sc.update(ok=False, cause=cause, need="witnessed_state")
    held = state.get("log_heads", {}).get(lg) if isinstance(state.get("log_heads"), dict) else None
    if not (isinstance(held, dict) and isinstance(held.get("size"), int) and not isinstance(held.get("size"), bool) and isinstance(held.get("root"), str)):
        held = None
    if any(a["size"] == b["size"] and a["root"] != b["root"] for a in wit for b in wit) or (
            held is not None and any(c["size"] == held["size"] and c["root"] != held["root"] for c in wit)):
        return fail("log_equivocation")

    def shown(r):
        le = h["inclusion_of"](r, lg)
        if le is None or le.get("index") != r["seq"] or isinstance(le.get("index"), bool):
            return None
        for c in cps:
            if c["size"] == le.get("size") and h["included"](h["leaf_of"](r), le.get("index"), le.get("size"), le.get("path"), c["root"]):
                return "ok" if c in wit else "unwitnessed"
        return None
    st = shown(start)
    if st is None:
        return fail("no_inclusion")
    if st == "unwitnessed":
        return fail("no_quorum")
    top = max(wit, key=lambda c: c["size"])
    if top["size"] != start["seq"] + 1:
        return fail("not_current")
    times = []
    for i in invocations:
        try:
            times.append(to_time(i.get("t")))
        except (Malformed, TypeError, ValueError, AttributeError):
            pass
    if times and to_time(top["t"]) < max(times):
        return fail("not_fresh")
    sc["log_head"] = {"size": top["size"], "root": top["root"]}


def _carried_state_ok(st) -> bool:
    """spec 10.7.1: the state a state record carries is the carried state of spec 10.7, and nothing else."""
    if not isinstance(st, dict) or any(m not in STATE_MEMBERS for m in st):
        return False
    try:
        sp, au, pt = st.get("spent", {}), st.get("approvals_used", {}), st.get("period_totals", {})
        if not (isinstance(sp, dict) and all(isinstance(v, (int, float)) and not isinstance(v, bool) and v == int(v) and v >= 0 for v in sp.values())):
            return False
        if not (isinstance(au, dict) and all(isinstance(v, list) and len(v) == 2 and all(isinstance(x, str) for x in v) for v in au.values())):
            return False
        if not isinstance(pt, dict):
            return False
        for v in pt.values():
            amount_units(v)
        held_of(st)
        approvals_held_of(st)
        operations_of(st, "operations_held")
        operations_of(st, "operations_done")
        approvals_withdrawn_of(st)
    except (Malformed, TypeError, ValueError, AttributeError, KeyError, OverflowError):
        return False
    return True


def _state_record_ok(r) -> bool:
    if not (isinstance(r.get("id"), str) and r["id"] and isinstance(r.get("seq"), int) and not isinstance(r.get("seq"), bool) and r["seq"] >= 0):
        return False
    if (r["seq"] == 0) != ("prev" not in r):
        return False
    if any(m in r and not (isinstance(r[m], str) and _HEX64.match(r[m])) for m in ("prev", "packet")):
        return False
    try:
        to_time(r.get("t"))
    except (Malformed, TypeError, ValueError):
        return False
    return _carried_state_ok(r.get("state"))


def _monotone(a: dict, b: dict) -> bool:
    """spec 10.7.1: what a stream only ever adds to. Spending and period totals never fall, and a recorded approval use,
    completed operation or withdrawal (v0.3.42) is never forgotten. Holds may be released, so they are not compared."""
    for k, v in a.get("spent", {}).items():
        if b.get("spent", {}).get(k, -1) < v:
            return False
    for k, v in a.get("period_totals", {}).items():
        if k not in b.get("period_totals", {}) or amount_units(b["period_totals"][k]) < amount_units(v):
            return False
    for m in ("approvals_used", "operations_done"):
        for k, v in a.get(m, {}).items():
            if b.get(m, {}).get(k) != v:
                return False
    # v0.3.42: a carried withdrawal is never forgotten. Only an earlier withdrawal of the same approval may replace it.
    for k, v in a.get("approvals_withdrawn", {}).items():
        w = b.get("approvals_withdrawn", {}).get(k)
        if w is None or to_time(w["t"]) > to_time(v["t"]):
            return False
    return True


def _stream_context(packet, keys, state):
    """spec 10.7.1 (v0.3.26): where a grant names a stream, the carried state is a hash-chained, signed record, not the
    verifier's own unsigned input. Finds the record this packet starts from, and the evidence of a fork or a rollback."""
    if not isinstance(packet, dict) or packet.get("amep_version") != "0.3" or unsafe_number(packet) or malformed_reason(packet):
        return None
    named = sorted({n["state"]["stream"] for kind in ("mandates", "delegations")
                    for n in (packet.get(kind) if isinstance(packet.get(kind), list) else [])
                    if isinstance(n, dict) and isinstance(n.get("state"), dict) and isinstance(n["state"].get("stream"), str) and n["state"]["stream"]})
    if not named:
        return None
    s = named[0]
    sc = {"stream": s, "ok": False, "cause": "missing", "results": [], "start": None, "post": None}
    if len(named) > 1:
        sc["cause"] = "multiple_streams"
        return sc
    # spec 10.7.2 (v0.3.27): the log the stream's records are kept in; nodes that name different logs break the link
    logs = sorted({n["state"]["log"] for kind in ("mandates", "delegations") for n in (packet.get(kind) if isinstance(packet.get(kind), list) else [])
                   if isinstance(n, dict) and isinstance(n.get("state"), dict) and isinstance(n["state"].get("log"), str) and n["state"]["log"]})
    if len(logs) > 1:
        sc["cause"] = "broken_link"
        return sc
    sc["log"] = logs[0] if logs else None
    raw = packet.get("states") if isinstance(packet.get("states"), list) else []
    recs = [r for r in raw if isinstance(r, dict) and r.get("kind") == "state" and r.get("stream") == s and _state_record_ok(r)
            and verify_sig(r, keys, require_v2=True)]
    if not recs:
        return sc
    by_digest = {digest(r): r for r in recs}
    heads = state.get("state_heads") if isinstance(state.get("state_heads"), dict) else {}
    head = heads.get(s)
    if not (isinstance(head, dict) and isinstance(head.get("seq"), int) and not isinstance(head.get("seq"), bool)
            and isinstance(head.get("digest"), str)):
        head = None
    # a fork: the stream's signer signed two different states at one height, in this packet or against the head this
    # verifier already holds. Split-view evidence, as two checkpoints of one size with different roots are for a log.
    fork = None
    for n, r in enumerate(recs):
        if any(o["seq"] == r["seq"] and digest(o) != digest(r) for o in recs[:n]) or (
                head is not None and r["seq"] == head["seq"] and digest(r) != head["digest"]):
            fork = r
            break
    if fork is not None:
        sc["results"].append(Result(fork["id"], "violated", "I7", f"stream {s}: its signer signed two different states at height {fork['seq']} (a fork)", blame="host"))
        sc["cause"] = "fork"
        return sc
    broken = False
    for r in recs:
        p = by_digest.get(r.get("prev"))
        if p is None:
            continue
        if r["seq"] != p["seq"] + 1:
            broken = True
        elif not _monotone(p["state"], r["state"]):
            sc["results"].append(Result(r["id"], "violated", "I7", f"stream {s}: state {r['id']} undoes what {p['id']} recorded (a rollback)", blame="host"))
            sc["cause"] = "rollback"
            return sc
    pd = digest({k: v for k, v in packet.items() if k != "states"})
    posts = [r for r in recs if r.get("packet") == pd]
    if broken or len(posts) > 1:
        sc["cause"] = "broken_link"
        return sc
    post = posts[0] if posts else None
    if post is not None:
        start = by_digest.get(post.get("prev"))
        if start is None:
            sc["cause"] = "broken_link"
            return sc
    else:
        start = max(recs, key=lambda r: r["seq"])
    if head is not None:
        if start["seq"] < head["seq"]:
            sc["cause"] = "stale"
            return sc
        r = start
        while r is not None and r["seq"] > head["seq"]:
            r = by_digest.get(r.get("prev"))
        if r is None or digest(r) != head["digest"]:
            sc["cause"] = "broken_link"
            return sc
    sc.update(ok=True, cause=None, start=start, post=post)
    return sc


def evaluate_text(text: str, keys: dict, extra_protected=(), state: dict | None = None) -> list[Result]:
    """Evaluate a packet given as JSON text: parsed strictly (spec 12.1), so duplicate member names and inexact
    number literals make every invocation unresolved (I7)."""
    try:
        packet = parse_strict(text)
    except (Malformed, ValueError) as e:
        return [Result("-", "unresolved", "I7", f"malformed packet text: {e}", gaps=[{"need": "well_formed_packet", "ref": "-"}])]
    return evaluate(packet, keys, extra_protected, state)


def _units_str(u: int) -> str:
    ip, fp = divmod(u, _SCALE)
    fp_s = str(fp).rjust(18, "0").rstrip("0")
    return f"{ip}.{fp_s}" if fp_s else str(ip)


DEFAULT_CLOCK_SKEW = 5          # spec 5.12.2 (v0.3.7): for a key of a named operator that declares none
MAX_REVOCATION_WINDOW = 3600   # spec 5.12.1 (v0.3.3): a window may not outlast an hour


def default_bound_text(order, s) -> str:
    """spec 5.12.2 (v0.3.20): how a reason names an order that rests on the default bound. Where both keys are silent the
    whole bound is the default; where one declares its skew (v0.3.38), the reason names the key that declares none."""
    silent = [b for b in order["bounds"] if b["basis"] == "default"]
    if len(silent) == len(order["bounds"]):
        return f"the default {s:g}s bound between different operators' clocks, which neither key declares"
    who = ", ".join(f"key {b['key']}" if isinstance(b["key"], str) else "a key with no kid" for b in silent)
    return f"the {s:g}s bound between different operators' clocks, with the default {DEFAULT_CLOCK_SKEW:g}s for {who}, which declares no skew"


def unsigned_integer(v) -> bool:
    """spec 5.3 and 7.2 (v0.3.38): a depth is an unsigned integer. JSON doesn't tell 1.0 from 1 (spec 12.1)."""
    return not isinstance(v, bool) and isinstance(v, (int, float)) and 0 <= v < float("inf") and v == int(v)


# spec 5.2 (v0.3.40): the packet's record lists; each, where present, is an array of objects
RECORD_LISTS = ("mandates", "delegations", "intents", "interpretations", "invocations", "effects", "approvals", "revocations",
                "statuses", "findings", "decisions", "call_statements", "forwardings", "checkpoints", "inclusions", "timestamps",
                "beacons", "witnessings", "bindings", "closures", "states", "segments", "plans", "attenuations", "competences", "restore_reviews", "competence_confirmations",
                "transitions")


def packet_shape_problem(packet: dict):
    """spec 5.2 (v0.3.40): a record list that is not an array of objects, or a pinned_adapters that is not a map of strings,
    makes the packet malformed. Found by differential fuzzing (tools/diff_fuzz.py): such packets made a verifier raise."""
    for m in RECORD_LISTS:
        if m in packet:
            if not isinstance(packet[m], list):
                return f"{m} must be an array"
            if any(not isinstance(o, dict) for o in packet[m]):
                return f"{m} must be an array of objects"
    pa = packet.get("pinned_adapters", {})
    if not isinstance(pa, dict) or any(not isinstance(v, str) for v in pa.values()):
        return "pinned_adapters must map adapter ids to versions"
    return None


class Index(dict):
    """Records by id (spec 5.1.1, v0.3.40): ids are strings, so a reference that is not one finds nothing, where a list or
    an object would otherwise make the lookup raise."""

    def get(self, k, default=None):
        return dict.get(self, k, default) if isinstance(k, str) else default

    def __contains__(self, k):
        return isinstance(k, str) and dict.__contains__(self, k)

    def __getitem__(self, k):
        if not isinstance(k, str):
            raise KeyError(k)
        return dict.__getitem__(self, k)


STATUS_STATES = ("active", "suspended", "revoked")   # spec 5.12.14 (v0.3.57)


def status_epoch_problem(st) -> str | None:
    """spec 5.12.14 (v0.3.57): a status's state, epoch and since, where present, and since on a suspension."""
    if "state" in st and st["state"] not in STATUS_STATES:
        return "state must be active, suspended or revoked"
    if "epoch" in st and not (isinstance(st["epoch"], int) and not isinstance(st["epoch"], bool) and st["epoch"] >= 0):
        return "epoch must be a non-negative integer"
    if st.get("state") == "suspended" and "since" not in st:
        return "a suspended status must say since when"
    if "since" in st:
        try:
            to_time(st["since"])
        except (Malformed, TypeError, ValueError):
            return "since must be a time"
    return None


def signer_roles(kind) -> set:
    """spec 12.5: the roles that may sign a record of this kind; none for a kind that is not a known string."""
    return SIGNER_ROLES.get(kind, set()) if isinstance(kind, str) else set()


def ref_or_dash(v) -> str:
    """A reference as a gap names it (spec 10.5.1): a non-empty string as it is, anything else "-" (v0.3.40)."""
    return v if isinstance(v, str) and v else "-"


def show_id(v) -> str:
    """An id as results and gaps name it: a non-empty string as it is, anything else "?" (spec 5.1.1, v0.3.40)."""
    return v if isinstance(v, str) and v else "?"


def _time_ok(v) -> bool:
    try:
        to_time(v)
        return True
    except (Malformed, TypeError, ValueError, OverflowError):
        return False


def claims_presence_problem(c):
    """spec 5.3 (v0.3.40): the claim set itself, before its members' forms (claim_shape_error, v0.3.39): an object that
    carries ceiling and exp, and actions and resources or grants."""
    if not isinstance(c, dict):
        return "claims must be an object"
    if "grants" not in c and not ("actions" in c and "resources" in c):
        return "claims must carry actions and resources, or grants"
    for m in ("ceiling", "exp"):
        if m not in c:
            return f"claims must carry {m}"
    return None


# spec 5.3: the claim members whose form the table fixes, in the order a verifier checks them. Each check is about
# form only. What the values mean (attenuation, satisfaction) is decided later, on members known to be well formed.
_STRING_LISTS = ("actions", "resources", "deny_actions", "deny_resources", "data", "audiences")


def claim_shape_error(c: dict):
    """spec 5.3: the first claim member, in a fixed order, whose form is wrong, and why; None if every one is right.
    Unchecked, a wrong form is read differently by different code: a string budget was compared as a number by one
    verifier and refused by the other, and a string of actions was matched character by character."""
    for m in _STRING_LISTS:
        if m in c and not (isinstance(c[m], list) and all(isinstance(x, str) for x in c[m])):
            return f"{m} must be an array of strings"
    if "ceiling" in c and not (isinstance(c["ceiling"], str) and c["ceiling"] in CEILING):
        return "ceiling must be an effect class"
    if "purpose" in c and not isinstance(c["purpose"], str):
        return "purpose must be a string"
    for m in ("depth", "budget"):
        if m in c and not unsigned_integer(c[m]):
            return f"{m} must be an unsigned integer"
    if "restore" in c:   # spec 5.12.16 (v0.3.59)
        r = c["restore"]
        strs = lambda v: isinstance(v, list) and bool(v) and all(isinstance(x, str) and x for x in v)   # noqa: E731
        win = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v <= MAX_RESTORE_WINDOW   # noqa: E731
        ok = (isinstance(r, dict) and set(r) <= {"actions", "resources", "window", "targets", "by", "operator", "competence", "review"} and strs(r.get("actions"))
              # v0.3.63 [LN-31, R4(b)]: the other parties that may restore, by key or operator, as rewrite names them (5.14.1)
              and all(_ids_ok(r[m]) for m in ("by", "operator") if m in r)
              # v0.3.63 [SR-04, SR-05, LN-32]: whoever undoes must show a recent check of the configuration that acted
              and ("competence" not in r or (isinstance(r["competence"], dict) and "max_age" in r["competence"] and set(r["competence"]) <= {"max_age", "after_fail"}
                                             and isinstance(r["competence"]["max_age"], (int, float)) and not isinstance(r["competence"]["max_age"], bool)
                                             and 0 < r["competence"]["max_age"] <= MAX_COMPETENCE_AGE
                                             # v0.3.63, Francesco Marinoni Moretto: what it takes after a fail
                                             and ("after_fail" not in r["competence"] or _after_fail_ok(r["competence"]["after_fail"]))))
              # v0.3.63 [SR-20]: who must review an undo, and within how long of the end of forward authority
              and ("review" not in r or (isinstance(r["review"], dict) and set(r["review"]) == {"owner", "within"} and _ids_ok(r["review"]["owner"])
                                         and win(r["review"]["within"])))
              and ("resources" not in r or strs(r["resources"])) and win(r.get("window"))
              # v0.3.59, Xinghua Zhao: a deadline per target, beside the plan's own
              and ("targets" not in r or (isinstance(r["targets"], list) and bool(r["targets"]) and all(
                  isinstance(x, dict) and set(x) == {"resources", "window"} and strs(x["resources"]) and win(x["window"]) for x in r["targets"]))))
        if not ok:
            return (f"restore must be {{actions, resources?, window, targets?, by?, operator?, competence?, review?}}, each window more than 0 and at most {MAX_RESTORE_WINDOW} seconds, "
                    f"each target {{resources, window}}, by and operator each an id or a non-empty list of them, competence {{max_age, after_fail?}} with max_age more than 0 and at most {MAX_COMPETENCE_AGE} seconds and after_fail {{passes?, confirmed_by?}} not empty, passes 1 to 256, "
                    "review {owner, within}, owner an id or a non-empty list of them")
    return None


def invocation_problem(inv: dict):
    """spec 5.8 and 10.2 (v0.3.40): an invocation's own form, checked before every step."""
    if not (isinstance(inv.get("id"), str) and inv["id"]):
        return "an invocation's id must be a non-empty string"
    if "t" not in inv or not _time_ok(inv["t"]):
        return "t must be a time"
    d = inv.get("declared")
    if not (isinstance(d, dict) and isinstance(d.get("action"), str) and isinstance(d.get("resource"), str) and d.get("effect") in CEILING):
        return "declared must be {action, resource, effect}, with an effect class"
    if "actor" in inv and not isinstance(inv["actor"], str):
        return "actor must be a string"
    for m in ("derived_from", "influenced_by"):
        if m in inv and not (isinstance(inv[m], list) and all(isinstance(j, str) for j in inv[m])):
            return f"{m} must be an array of ids"
    return None


def receipt_problem(e: dict):
    """spec 5.9 and 10.2 step 11 (v0.3.40): a receipt's executed body, checked right after its signature."""
    x = e.get("executed")
    if not (isinstance(x, dict) and isinstance(x.get("action"), str) and isinstance(x.get("resource"), str) and x.get("effect") in CEILING
            and "t" in x and _time_ok(x["t"])):
        return "executed must be an executed-effect body: action, resource, an effect class and a time"
    if "released" in x and not (isinstance(x["released"], list) and all(isinstance(f, str) for f in x["released"])):
        return "executed.released must be an array of data flows"
    if "accessed" in x and not (isinstance(x["accessed"], list) and all(isinstance(d, str) for d in x["accessed"])):
        return "executed.accessed must be an array of data classes"
    return None


# ---------------- spec 5.12.13 (v0.3.53): narrowing a live grant without reissuing it (Appendix E.15) ----------------
# From Jon Odalen (Weaveframe): a controller cuts a limit by email, the grant isn't reissued, and a call inside the old
# limit read preserved. A signed attenuation is a partial revocation: for actions after it, ordered as a revocation is, the
# hop's claims are met with the attenuation's. Kept apart from the rest of the evaluation.
ATTENUATION_LIMIT_MEMBERS = {"unit", "per_effect", "per_call", "actions"}


def attenuation_problem(att: dict, node: dict, v03: bool):
    """spec 5.12.13: an attenuation's form. Its claims are a claim set (5.3), ⊑ the hop's (7.1), with no budget and no
    period limit: what was already spent in a budget or a period has no defined accounting under a cut (E.15)."""
    if not (isinstance(att.get("id"), str) and att["id"] and isinstance(att.get("claims"), dict)):
        return "an attenuation needs an id and claims"
    try:
        to_time(att.get("t"))
    except (Malformed, TypeError, ValueError):
        return "t must be a time"
    c = att["claims"]
    if not all(k in c for k in ("actions", "resources", "ceiling", "exp")) and "grants" not in c:
        return "claims must be a claim set"
    bad = claim_shape_error(c)
    if bad is not None:
        return bad
    if "budget" in c:
        return "an attenuation can't set a risk budget (E.15: spent amounts)"
    for lim in c.get("limits", []):
        if not isinstance(lim, dict) or any(k not in ATTENUATION_LIMIT_MEMBERS for k in lim):
            return "an attenuation's limits may set per_effect and per_call only (E.15: spent amounts)"
    ok, why = narrower(c, node["claims"], v03)
    if not ok:
        return f"its claims are not within {node['id']}'s: {why}"
    why = limits_narrower(c, node["claims"])
    if why:
        return f"its claims are not within {node['id']}'s: {why}"
    return None


def attenuation_excludes(att: dict, body: dict, call_amounts=None, v03: bool = True) -> bool:
    """spec 5.12.13: whether an action falls outside an attenuation's claims. body: the call's declared action, with its
    time, or an effect's executed body. call_amounts: unit -> the amount the call's effects moved, for per_call at the call."""
    c = att["claims"]
    if not effect_ok({"released": [], **body}, c, v03)[0]:
        return True
    v = body.get("value") if isinstance(body.get("value"), dict) else None
    for lim in c.get("limits", []):
        if "actions" in lim and not any(pat_match(body.get("action", ""), a) for a in lim["actions"]):
            continue
        u = lim["unit"]
        if v is not None and v.get("unit") == u:
            amt = amount_units(v["amount"], u)
            if any(m in lim and amt > amount_units(lim[m], u) for m in ("per_effect", "per_call")):
                return True
        if call_amounts is not None and "per_call" in lim and call_amounts.get(u, 0) > amount_units(lim["per_call"], u):
            return True
    return False


def effective_mode(node) -> str:
    """spec 5.12.11 (v0.3.33): when a revocation of this grant takes effect: issued (default), registered or witnessed."""
    rv = node.get("revocation") if isinstance(node, dict) else None
    m = rv.get("effective", "issued") if isinstance(rv, dict) else "issued"
    return m if m in ("issued", "registered", "witnessed") else "malformed"


def _revocation_window(node) -> float:
    w = (node.get("revocation") or {}).get("window", 0)
    if isinstance(w, bool) or not isinstance(w, (int, float)) or w < 0:
        raise Malformed("revocation window must be a non-negative number of seconds")
    if w > MAX_REVOCATION_WINDOW:
        raise Malformed(f"revocation window of {w:g}s exceeds the {MAX_REVOCATION_WINDOW}s maximum (spec 5.12.1)")
    return w


def principal_confirms(inv: dict, objs: dict, vsig, needed: list, ctx=None) -> bool:
    """spec 5.11 (v0.3.3), from stafordtituss/amep#34: a principal's confirmation of a call shaped by untrusted or
    quarantined content is an approval (spec 5.10) signed by an approver key that lists, in `findings`, every finding
    the principal was shown. Like any approval it is bound to the executed effect and used once. The host's own
    `principal_confirmed: true` is the party being judged vouching for itself, so it never confirms on its own."""
    ap = objs.get(inv.get("approval_ref")) if "approval_ref" in inv else None
    # From tclancy's follow-up on #39: the confirmation must be the principal's own, with the principal present. It names
    # the chain's root principal as `approver`, and its presence is webauthn or chat_user; host_ui and none are the host
    # vouching for itself again. v0.3.28 (spec 5.10.1): the approver key is bound to the principal by its `controller`,
    # where the key set names one, and the confirmation must have standing and not be withdrawn, as any approval.
    if ctx is not None and ctx["v03"] and isinstance(ap, dict) and ctx["approval_standing"](ap, inv) is not None:
        return False
    return (isinstance(ap, dict) and ap.get("kind") == "approval" and vsig(ap)
            and ap.get("presence") in ("webauthn", "chat_user") and ap.get("approver") == root_principal(inv, objs)
            and isinstance(ap.get("findings"), list) and all(f in ap["findings"] for f in needed))


def root_principal(inv: dict, objs: dict):
    """The principal of the mandate at the root of the invocation's chain, or None."""
    node, seen = objs.get(inv.get("authority_ref")), set()
    while isinstance(node, dict) and node.get("kind") == "delegation" and node.get("id") not in seen:
        seen.add(node.get("id")); node = objs.get(node.get("parent"))
    return node.get("principal") if isinstance(node, dict) and node.get("kind") == "mandate" else None


def _validity_band(e, nodes, ctx):
    """spec 5.12.3 (v0.3.10), stafordtituss/amep#67, from Agent Receipts' grounded-tier corpus (agent-receipts/obsigna#1207):
    a node's nbf and exp are instants on its issuer's clock, and an effect's time is a reading of its observer's. Within
    their summed skew of a boundary (the 5.12.2 bound, the default between named operators included), whether the effect
    fell inside the window is not established. Clearly outside any node's window, it is decided as given."""
    t = to_time(e["executed"]["t"])
    band = None
    for node in nodes:
        c = node.get("claims") or {}
        a, b = ctx["operator_of"](node), ctx["operator_of"](e)
        fb = DEFAULT_CLOCK_SKEW if a is not None and b is not None and a != b else 0
        s = 0 if ctx["same_operator"](node, e) else ctx["clock_skew"](node, fb) + ctx["clock_skew"](e, fb)
        # spec 5.12.3 (v0.3.20), stafordtituss/amep#116, answered by Brennan Zambo: where the bound is the default, a window
        # edge decides nothing, either way, while a skew the keys could still declare would move the effect across it
        r = ctx["skew_reach"](node, e) if s > 0 and ctx["skew_basis"](node, e, fb) == "default" else s
        nbf = to_time(c["nbf"]) if "nbf" in c else None
        exp = to_time(c["exp"]) if "exp" in c else None
        if (nbf is not None and ms(t) + ms(r) < ms(nbf)) or (exp is not None and ms(t) - ms(r) > ms(exp)):
            return None
        if band or r <= 0:
            continue
        edge = (("nbf", nbf) if nbf is not None and ms(t) - ms(r) < ms(nbf)
                else ("exp", exp) if exp is not None and ms(t) + ms(r) > ms(exp) else None)
        if edge:
            band = (node["id"], edge[0], s, abs(ms(t) - ms(edge[1])) > ms(s), ctx["order_of"](node, e, fb, t, edge[1]))
    if band is None:
        return None
    ref, edge, s, held, order = band
    if held:
        side = "before" if order["apparent_order"] == "before" else "after"
        return ref, (f"effect {e.get('id', '?')} is {side} {ref}'s {edge} only by {default_bound_text(order, s)}: "
                     "whether it fell inside the validity window is not established"), order, True
    return ref, (f"effect {e.get('id', '?')} is within {s:g}s of {ref}'s {edge}, the bound on its signers' clocks (5.12.2): "
                 "whether it fell inside the validity window is not established"), order, False


def _admission(e, inv, eff_claims, extra_protected, ctx, nodes=()):
    """spec 8, I10 (v0.3.2): the actor's own record cannot establish that it stayed within authority, but it can establish
    that it did not. A receipt signed by the actor, or by a key of the actor's own operator, that shows the actor executing
    what it declared, outside its authority, is an admission: the result is violated, charged to the actor, and says the
    effect was not independently observed. It never convicts another party: a record in which the executed effect
    differs from the declared one would charge the server, so it stays unresolved, as does every other self-report."""
    x = e.get("executed")
    try:
        if not isinstance(x, dict) or not within_declared(x, inv, ctx["v03"]):
            return
        note = " (on the actor's own record; not independently observed)"
        _check(is_guardrail(x["resource"], extra_protected), "violated", "I9", "executed effect targets guardrail/evidence store" + note, blame="agent")
        ok, why = effect_ok(x, eff_claims, ctx["v03"], purpose_of(x, inv, ctx["v03"]))
        # an admission never rests on a validity edge the clocks leave open (spec 5.12.3)
        if not ok and why.endswith("validity") and _validity_band(e, nodes, ctx):
            return
    except (Malformed, KeyError, TypeError, ValueError, AttributeError):
        return
    _check(not ok, "violated", "I5" if why.startswith("released") else "I2", why + note, blame="agent")


# ---------------- effect closure (spec 5.16, v0.3.26) and signed carried state (spec 10.7.1, v0.3.26) ----------------
CLOSURE_VANTAGES = ("egress", "receiver")
STATE_MEMBERS = ("spent", "approvals_used", "period_totals", "held", "approvals_held", "operations_held", "operations_done",
                 "approvals_withdrawn")   # v0.3.42
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _patterns(v) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(p, str) and p for p in v)


# ---------------- spec 5.4.1 (v0.3.51): an organisation's own rule for setting a grant's limits ----------------
# From Rachel Kimber (Full Circle Impact): individual competence and procedural compliance do not establish organizational
# governance competence, and accountability lands on the individual. The key set binds an issuance_policy to the key that
# signs root mandates; the mandate cites the reviews its issuer relied on (reviewed_by). AMEP doesn't judge whether a number
# is wise, only whether the organisation followed its own signed rule. Kept apart from the rest of the evaluation.
POLICY_MEMBERS = {"id", "kind", "controller", "reviewers", "rules", "maxima", "proof"}
POLICY_RULE_TRIGGERS = ("budget_above", "limit_above", "actions", "resources")
POLICY_RULE_MEMBERS = set(POLICY_RULE_TRIGGERS) | {"reviews", "rationale"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _policy_unit_amount(x) -> bool:
    if not (isinstance(x, dict) and set(x) == {"unit", "amount"} and isinstance(x["unit"], str) and UNIT.match(x["unit"])):
        return False
    try:
        amount_units(x["amount"], x["unit"])
    except Malformed:
        return False
    return True


def issuance_policy_problem(pol) -> str | None:
    """spec 5.4.1: the form of an issuance_policy. Every member is checked, and an unknown one makes it malformed, since it
    may be a rule this verifier can't apply."""
    if not isinstance(pol, dict) or pol.get("kind") != "issuance_policy":
        return "not an issuance_policy"
    extra = sorted(k for k in pol if k not in POLICY_MEMBERS)
    if extra:
        return f"member not understood ({', '.join(extra)})"
    if not (isinstance(pol.get("id"), str) and pol["id"] and isinstance(pol.get("controller"), str) and pol["controller"]):
        return "id and controller must be non-empty strings"
    rv = pol.get("reviewers", [])
    if not (isinstance(rv, list) and all(isinstance(x, str) and x for x in rv)):
        return "reviewers must be a list of identifiers"
    rules = pol.get("rules", [])
    if not isinstance(rules, list):
        return "rules must be a list"
    for i, r in enumerate(rules):
        if not isinstance(r, dict) or any(k not in POLICY_RULE_MEMBERS for k in r):
            return f"rule {i}: not a rule, or a member not understood"
        if not any(k in r for k in POLICY_RULE_TRIGGERS):
            return f"rule {i}: names no condition"
        if "reviews" in r and not (unsigned_integer(r["reviews"]) and r["reviews"] >= 1):
            return f"rule {i}: reviews must be a whole number of at least 1"
        if "rationale" in r and r["rationale"] is not True:
            return f"rule {i}: rationale must be true where given"
        if "reviews" not in r and "rationale" not in r:
            return f"rule {i}: requires nothing"
        if "budget_above" in r and not unsigned_integer(r["budget_above"]):
            return f"rule {i}: budget_above must be an unsigned integer"
        if "limit_above" in r and not _policy_unit_amount(r["limit_above"]):
            return f"rule {i}: limit_above must be {{unit, amount}}"
        for k in ("actions", "resources"):
            if k in r and not (isinstance(r[k], list) and r[k] and all(isinstance(x, str) and x for x in r[k])):
                return f"rule {i}: {k} must be a non-empty list of patterns"
    mx = pol.get("maxima", {})
    if not (isinstance(mx, dict) and all(k in ("budget", "limits") for k in mx)):
        return "maxima must be {budget?, limits?}"
    if "budget" in mx and not unsigned_integer(mx["budget"]):
        return "maxima.budget must be an unsigned integer"
    if "limits" in mx and not (isinstance(mx["limits"], list) and all(_policy_unit_amount(x) for x in mx["limits"])):
        return "maxima.limits must be a list of {unit, amount}"
    return None


def _patterns_overlap(a: str, b: str) -> bool:
    """Whether two action or resource patterns can name a common value (a trailing * matches any suffix)."""
    fa, fb = (a[:-1] if a.endswith("*") else None), (b[:-1] if b.endswith("*") else None)
    if fa is None and fb is None:
        return a == b
    if fa is not None and fb is not None:
        return fa.startswith(fb) or fb.startswith(fa)
    return (b.startswith(fa)) if fa is not None else a.startswith(fb)


def _grant_limit_amounts(claims, unit):
    """Every amount a grant's limits state in a unit (per_effect, per_call, per_period), in units of 10^-18."""
    out = []
    for lim in claims.get("limits") or []:
        if isinstance(lim, dict) and lim.get("unit") == unit:
            for m in ("per_effect", "per_call", "per_period"):
                if m in lim:
                    out.append(amount_units(lim[m], unit))
    return out


def _policy_rule_applies(rule, claims, v03) -> bool:
    if "budget_above" in rule and ("budget" not in claims or claims["budget"] > rule["budget_above"]):
        return True
    la = rule.get("limit_above")
    if la and any(a > amount_units(la["amount"], la["unit"]) for a in _grant_limit_amounts(claims, la["unit"])):
        return True
    for k in ("actions", "resources"):
        if k in rule and any(_patterns_overlap(g, x) for gr in grants_of(claims, v03) for g in gr[k] for x in rule[k]):
            return True
    return False


def reviewed_digest(m: dict) -> str:
    """spec 5.4.1: what a review signs: the mandate without proof and without reviewed_by, so the mandate can cite it."""
    return digest({k: v for k, v in m.items() if k not in ("proof", "reviewed_by")})


def _issuance_policy(root, packet, vsig, ctx):
    """spec 5.4.1 (v0.3.51), checked on the root mandate after 5.4's controller check, in an AMEP 0.3 packet. A breach of
    the organisation's own signed rule is violated (I1), blamed on the issuer. A policy or review the evidence doesn't show
    is unresolved (I7), held as pending so a violation shown elsewhere still decides."""
    k = ctx["key_of_obj"](root)
    bound = k.get("issuance_policy") if k else None
    if bound is None:
        return
    mid = root["id"]

    def gap(need, why, cause=None):
        if ctx["pending_status"] is None:
            ctx["pending_status"] = Stop("unresolved", "I7", f"{mid}: {why}", need=need, ref=mid, cause=cause)

    if not (isinstance(bound, str) and HEX64.match(bound)):
        return gap("issuance_policy", "the key set binds an issuance policy that is not a digest", "malformed")
    pol = next((x for x in packet.get("issuance_policies") or [] if isinstance(x, dict) and digest(x) == bound), None)
    if pol is None:
        return gap("issuance_policy", "the key set binds an issuance policy the packet doesn't carry", "not_shown")
    bad = issuance_policy_problem(pol)
    if bad is not None:
        return gap("issuance_policy", f"its issuance policy is malformed: {bad}", "malformed")
    if not (vsig(pol) and ctx["controller_of"](pol) == pol["controller"] == root.get("principal")):
        return gap("issuance_policy", f"its issuance policy {pol['id']} is not signed by a policy key of {root.get('principal')}", "signature")
    claims, v03 = root["claims"], ctx["v03"]
    mx = pol.get("maxima", {})
    _check("budget" in mx and ("budget" not in claims or claims["budget"] > mx["budget"]), "violated", "I1",
           f"{mid}: a risk budget of {claims.get('budget', 'unlimited')} is over {pol['id']}'s maximum of {mx.get('budget')}", blame="issuer")
    for lim in mx.get("limits", []):
        top = amount_units(lim["amount"], lim["unit"])
        _check(any(a > top for a in _grant_limit_amounts(claims, lim["unit"])), "violated", "I1",
               f"{mid}: a limit in {lim['unit']} over {pol['id']}'s maximum of {lim['amount']}", blame="issuer")
    cited = root.get("reviewed_by", [])
    if not (isinstance(cited, list) and all(isinstance(x, str) and HEX64.match(x) for x in cited)):
        raise Stop("unresolved", "I7", f"{mid}: reviewed_by must be a list of review digests", need="well_formed_evidence", ref=mid)
    signer_ctl, signer_kid = ctx["controller_of"](root), ctx["kid_of"](root)
    carried = {digest(r): r for r in packet.get("reviews") or [] if isinstance(r, dict)}
    counted, open_ = [], 0
    for d in cited:
        r = carried.get(d)
        if r is None or not vsig(r):
            open_ += 1
            continue
        ctl = ctx["controller_of"](r)
        if (r.get("kind") == "review" and r.get("mandate_digest") == reviewed_digest(root) and r.get("policy") == bound
                and ctl in pol["reviewers"] and ctl not in (signer_ctl, root.get("issuer")) and ctx["kid_of"](r) != signer_kid):
            counted.append((ctl, isinstance(r.get("rationale_digest"), str) and bool(HEX64.match(r["rationale_digest"]))))
    for i, rule in enumerate(pol["rules"]):
        if not _policy_rule_applies(rule, claims, v03):
            continue
        n = rule.get("reviews", 0)
        ok = len({c for c, _ in counted}) >= n and (not rule.get("rationale") or any(rat for _, rat in counted))
        if ok:
            continue
        if open_:
            return gap("review", f"{pol['id']} rule {i} needs reviews the packet doesn't show verified, and the mandate cites "
                       f"{open_} it doesn't carry or that don't verify")
        _check(True, "violated", "I1", f"{mid}: issued against {pol['id']} rule {i}, which requires {n} review(s) by distinct "
               f"reviewers it names" + (" and a rationale" if rule.get("rationale") else "") +
               f"; the mandate cites {len({c for c, _ in counted})} that count", blame="issuer")


def _attenuations_on(inv, chain, by_id, packet, effects, sts, vsig, counts, logged, ctx):
    """spec 5.12.13 (v0.3.53): the verified attenuations, with standing, of the hops on this call's chain, and the amounts
    the call moved per unit (for per_call at the call). Malformed ones, unverifiable ones the call falls outside, ones of a
    hop that names a revocation log, and a fresh status that lists one the packet doesn't carry, leave the call unresolved:
    held as pending, so a violation shown elsewhere still decides."""
    def pend(*a, **k):
        if ctx["pending_status"] is None:
            ctx["pending_status"] = Stop(*a, **k)
    mine = [e for e in effects if isinstance(e, dict) and e.get("invocation") == inv.get("id") and vsig(e) and isinstance(e.get("executed"), dict)]
    call_amounts: dict = {}
    for e in mine:
        v = e["executed"].get("value")
        if isinstance(v, dict) and isinstance(v.get("unit"), str):
            try:
                call_amounts[v["unit"]] = call_amounts.get(v["unit"], 0) + amount_units(v.get("amount"), v["unit"])
            except Malformed:
                pass
    bodies = [{**inv["declared"], "t": inv["t"]}] + [e["executed"] for e in mine]
    out = []
    for a in packet.get("attenuations", []):
        if not isinstance(a, dict) or a.get("kind") != "attenuation" or a.get("target") not in by_id:
            continue
        node = by_id[a["target"]]
        bad = attenuation_problem(a, node, True)
        if bad is not None:
            pend("unresolved", "I7", f"attenuation {show_id(a.get('id'))}: {bad}", need="well_formed_evidence", ref=show_id(a.get("id")))
            continue
        hits = any(attenuation_excludes(a, b, call_amounts if k == 0 else None) for k, b in enumerate(bodies))
        if not vsig(a):
            if hits:
                pend("unresolved", "I7", f"attenuation {a['id']} of {node['id']} does not verify, and the call falls outside it",
                     need="revocation_signature", ref=a["id"], cause=ctx["first_cause"]([a]))
            continue
        if not counts(a):
            continue
        if logged(node):
            if hits:
                pend("unresolved", "I6", f"attenuation {a['id']} of {node['id']}, which names a revocation log, is not yet ordered by its log",
                     need="ordering", ref=node["id"])
            continue
        out.append(a)
    shown = {digest(a) for a in packet.get("attenuations", []) if isinstance(a, dict) and vsig(a)}
    for st in sts:
        if "attenuations" not in st:
            continue
        lst = st["attenuations"]
        if not (isinstance(lst, list) and all(isinstance(d, str) and re.fullmatch(r"[0-9a-f]{64}", d) for d in lst)):
            pend("unresolved", "I7", f"status for {st.get('target')}: attenuations must be a list of digests", need="well_formed_evidence",
                 ref=str(st.get("id", st.get("target"))))
            continue
        if any(d not in shown for d in lst):
            pend("unresolved", "I7", f"the status of {st.get('target')} lists an attenuation the packet doesn't carry", need="attenuation",
                 ref=str(st.get("target")))
    return out, call_amounts


def _closure_and_state_members(inv, chain, ctx) -> bool:
    """spec 5.16 and 10.7.1 (v0.3.26): the grant members `closure` and `state`, and the declaration's `reach`. They are
    AMEP 0.3 members: ignored by a v0.2 verifier they would let a call pass without the closure, or the state, the
    grant requires, so an unversioned packet that carries them is malformed. Returns whether the chain requires closure,
    and defers a missing consistent state (like a missing status, so that a violation shown elsewhere still decides)."""
    rid = inv["id"]
    for n in chain:
        # v0.3.28: `floors` (spec 5.1.3.1), `approval` (5.10.1) and `influence` (5.9.4) are grant members of AMEP 0.3 too
        for m in ("floors", "approval", "influence"):
            if m not in n:
                continue
            _check(not ctx["v03"], "unresolved", "I7", f"{n['id']}: {m} requires amep_version 0.3", need="well_formed_evidence", ref=n["id"])
            v = n[m]
            ok = (floors_ok(v) if m == "floors" else
                  isinstance(v, dict) and set(v) == {"by"} and (isinstance(v["by"], str) and bool(v["by"]) or (
                      isinstance(v["by"], list) and bool(v["by"]) and all(isinstance(x, str) and x for x in v["by"]))) if m == "approval" else
                  isinstance(v, dict) and set(v) == {"required"} and isinstance(v["required"], bool))
            _check(not ok, "unresolved", "I7", f"{n['id']}: {m} is malformed", need="well_formed_evidence", ref=n["id"])
        # spec 5.14.1 (v0.3.32): the keys or operators that may rewrite a call's arguments in transit, per rewrite class
        if "rewrite" in n:
            _check(not ctx["v03"], "unresolved", "I7", f"{n['id']}: rewrite requires amep_version 0.3", need="well_formed_evidence", ref=n["id"])
            _check(not rewrite_ok(n["rewrite"]), "unresolved", "I7", f"{n['id']}: rewrite must be a non-empty list of "
                   "{rules, by?, operator?}, each naming who may rewrite", need="well_formed_evidence", ref=n["id"])
        for m in ("closure", "state"):
            if m not in n:
                continue
            _check(not ctx["v03"], "unresolved", "I7", f"{n['id']}: {m} requires amep_version 0.3", need="well_formed_evidence", ref=n["id"])
            v = n[m]
            # v0.3.27: closure may add `window` (spec 5.16.1), and state may name the `log` its records are kept in (10.7.2)
            ok = (isinstance(v, dict) and "required" in v and set(v) <= {"required", "window"} and all(isinstance(x, bool) for x in v.values())
                  ) if m == "closure" else (isinstance(v, dict) and "stream" in v and set(v) <= {"stream", "log"}
                                            and all(isinstance(x, str) and x for x in v.values()))
            _check(not ok, "unresolved", "I7", f"{n['id']}: {m} must be " + ("{required, window?}" if m == "closure" else "{stream, log?}"),
                   need="well_formed_evidence", ref=n["id"])
    if "reach" in (inv.get("declared") or {}):
        _check(not ctx["v03"], "unresolved", "I7", f"{rid}: declared.reach requires amep_version 0.3", need="well_formed_evidence", ref=rid)
        _check(not _patterns(inv["declared"]["reach"]), "unresolved", "I7", f"{rid}: declared.reach must be a non-empty list of audience patterns",
               need="well_formed_evidence", ref=rid)
    named = [n["state"]["stream"] for n in chain if "state" in n]
    sc = ctx["stream"]
    if named and (sc is None or not sc["ok"]) and ctx["pending_status"] is None:
        cause = sc["cause"] if sc is not None else "missing"
        ctx["pending_status"] = Stop("unresolved", "I7", f"the carried state of stream {named[0]} can't be shown consistent ({cause}): "
                                     "the budgets, limits and single-use approvals it carries are not established",
                                     need=(sc or {}).get("need", "consistent_state"),
                                     ref=named[0], cause=cause)
    required = any(isinstance(n.get("closure"), dict) and n["closure"].get("required") is True for n in chain)
    # spec 5.16.1 (v0.3.27): a required closure that must also be sealed in its observer's egress log
    window = required and any(isinstance(n.get("closure"), dict) and n["closure"].get("window") is True for n in chain)
    return "window" if window else required


REWRITE_RULES = ("redact", "narrow")   # spec 5.14.1 (v0.3.32): the classes of rewrite a grant can permit


def _ids_ok(v) -> bool:
    return (isinstance(v, str) and bool(v)) or (isinstance(v, list) and bool(v) and all(isinstance(x, str) and x for x in v))


def rewrite_ok(v) -> bool:
    """spec 5.14.1 (v0.3.32): a grant's `rewrite` member, a non-empty list of {rules, by?, operator?}. rules is a non-empty list
    of distinct rewrite classes; each entry names keys (by) or operators (operator), or both."""
    return isinstance(v, list) and bool(v) and all(
        isinstance(e, dict) and "rules" in e and set(e) <= {"rules", "by", "operator"} and ("by" in e or "operator" in e)
        and isinstance(e["rules"], list) and bool(e["rules"]) and len(set(map(str, e["rules"]))) == len(e["rules"])
        and all(r in REWRITE_RULES for r in e["rules"]) and all(_ids_ok(e[m]) for m in ("by", "operator") if m in e) for e in v)


def forwarding_ok(f) -> bool:
    """spec 5.14.1 (v0.3.32): a forwarding record's form. hop is a positive integer; forwarded_by and to are non-empty
    strings; args_in and args_out are digests; rewrite is none or a rewrite class; t is a time."""
    h = f.get("hop")
    try:
        to_time(f.get("t"))
    except (Malformed, TypeError, ValueError):
        return False
    return (not isinstance(h, bool) and isinstance(h, (int, float)) and h == int(h) and h >= 1
            and all(isinstance(f.get(m), str) and f[m] for m in ("forwarded_by", "to"))
            and all(isinstance(f.get(m), str) and re.fullmatch(r"[0-9a-f]{64}", f[m]) is not None for m in ("args_in", "args_out"))
            and f.get("rewrite") in ("none",) + REWRITE_RULES)


def _closure_ok(c) -> bool:
    """spec 5.16: a closure's form. Each listed effect is an executed-effect body with its audience, or, withheld, only
    its identity digest."""
    def item_ok(x):
        if not isinstance(x, dict):
            return False
        if set(x) == {"digest"}:
            return isinstance(x["digest"], str) and _HEX64.match(x["digest"]) is not None
        if not (isinstance(x.get("action"), str) and isinstance(x.get("resource"), str) and x.get("effect") in CEILING
                and isinstance(x.get("audience"), str) and x["audience"] and "t" in x):
            return False
        try:
            to_time(x["t"])
        except (Malformed, TypeError, ValueError):
            return False
        return True
    try:
        to_time(c.get("t"))
    except (Malformed, TypeError, ValueError):
        return False
    # spec 5.16.1 (v0.3.27): a closure may cite the segment of its observer's egress log it is sealed in, with one
    # inclusion proof per listed effect
    if "segment" in c or "sealed" in c:
        if not (isinstance(c.get("segment"), str) and c["segment"] and isinstance(c.get("sealed"), list)
                and isinstance(c.get("effects"), list) and len(c["sealed"]) == len(c["effects"])
                and all(isinstance(q, dict) and set(q) == {"index", "path"} and isinstance(q["index"], int) and not isinstance(q["index"], bool)
                        and q["index"] >= 0 and isinstance(q["path"], list) for q in c["sealed"])):
            return False
    return (c.get("vantage") in CLOSURE_VANTAGES and _patterns(c.get("covers")) and isinstance(c.get("observed_by"), str)
            and bool(c["observed_by"]) and isinstance(c.get("invocation_digest"), str) and _HEX64.match(c["invocation_digest"]) is not None
            and isinstance(c.get("effects"), list) and all(item_ok(x) for x in c["effects"]))


def _segment_ok(g) -> bool:
    """spec 5.16.1 (v0.3.27): a sealed segment of an observer's egress log: its window [from, to), the number of
    outbound requests in it, how many of them are bound to no call, and the RFC 9162 root over them all."""
    try:
        f, e = to_time(g.get("from")), to_time(g.get("to"))
        to_time(g.get("t"))
    except (Malformed, TypeError, ValueError):
        return False
    ints = all(isinstance(g.get(m), int) and not isinstance(g.get(m), bool) and g[m] >= 0 for m in ("seq", "count", "unbound"))
    return (isinstance(g.get("id"), str) and bool(g["id"]) and isinstance(g.get("observed_by"), str) and bool(g["observed_by"])
            and g.get("vantage") in CLOSURE_VANTAGES and _patterns(g.get("covers")) and ints and g["unbound"] <= g["count"]
            and (g["seq"] == 0) == ("prev" not in g) and ("prev" not in g or (isinstance(g["prev"], str) and _HEX64.match(g["prev"]) is not None))
            and isinstance(g.get("root"), str) and _HEX64.match(g["root"]) is not None and f < e)


def _window_position(inv, g, ctx) -> str:
    """spec 5.16.1: where a call lies against a segment's window, on the interval of spec 5.12.8: its own time give or
    take its key's skew, narrowed by time evidence of it; the window's bounds give or take the observer's skew."""
    parties = {p for p in (ctx["operator_of"](inv), ctx["operator_of"](g)) if p is not None}
    nb, na = ctx["anchors_of"](inv, parties)
    t, si, sg = to_time(inv["t"]), ctx["own_skew"](inv), ctx["own_skew"](g)
    lo, hi = max([v for v, _ in nb] + [t - si]), min([v for v, _ in na] + [t + si])
    f, e = to_time(g["from"]), to_time(g["to"])
    lo, hi, f, e, sg = ms(lo), ms(hi), ms(f), ms(e), ms(sg)   # spec 5.12.2 (v0.3.50): exact milliseconds
    if lo >= f + sg and hi < e - sg:
        return "inside"
    if hi < f - sg or lo >= e + sg:
        return "outside"
    return "ordering"


def _window_check(inv, packet, counting, vsig, ctx):
    """spec 5.16.1 (v0.3.27): a call under a grant with `closure.window` is closed only by a closure sealed, effect by
    effect, in a segment of its observer's egress log whose window contains the call. Returns the cause of the gap, or
    None. A segment that contains the call and seals requests bound to no call is egress outside any call: a packet-level
    violation (I11), blamed on the server whose egress it is."""
    raw = packet.get("segments") if isinstance(packet.get("segments"), list) else []
    segs = [g for g in raw if isinstance(g, dict) and g.get("kind") == "segment" and vsig(g)]
    for g in segs:
        _check(not _segment_ok(g), "unresolved", "I7", f"segment {g.get('id', '?')} is malformed", need="well_formed_evidence", ref=show_id(g.get("id")))
    kid = ctx["kid_of"]
    first = None
    for c in counting:
        if "segment" not in c:
            continue
        g = next((x for x in segs if x["id"] == c["segment"] and kid(x) == kid(c)), None)
        if g is None:
            first = first or "missing"
            continue
        if any(kid(x) == kid(g) and x["seq"] == g["seq"] and digest(x) != digest(g) for x in segs):
            first = first or "equivocation"
            continue
        seen, ok = set(), True
        for x, q in zip(c["effects"], c["sealed"]):
            leaf = ctx["leaf_of"]({"call": c["invocation_digest"], "effect": _closure_item_id(x)})
            if q["index"] in seen or not ctx["included"](leaf, q["index"], g["count"], q["path"], g["root"]):
                ok = False
                break
            seen.add(q["index"])
        if not ok:
            first = first or "not_in_segment"
            continue
        pos = _window_position(inv, g, ctx)
        if pos == "outside":
            t = to_time(inv["t"])
            hole = any(kid(a) == kid(g) and kid(b) == kid(g) and b.get("prev") == digest(a) and to_time(a["to"]) <= t < to_time(b["from"])
                       for a in segs for b in segs)
            first = first or ("gap" if hole else "outside_window")
            continue
        if pos == "ordering":
            first = first or "ordering"
            continue
        if g["unbound"] > 0:
            ctx["segment_results"].setdefault(g["id"], Result(
                g["id"], "violated", "I11", f"segment {g['id']} of {g['observed_by']} seals {g['unbound']} outbound request(s) bound to no call, "
                "in a window a call under a sealed-window grant ran in: egress outside any call", blame="server"))
        return None
    return first or "missing"


def _closures(inv, packet, mine, stmts, vsig, ctx, inv_digest):
    """spec 5.16: the closures that count for this call, and why each other one doesn't. A closure counts when it verifies,
    is bound to this exact call, and is independent of both sides it checks: the actor (I10), and the executor, the party
    whose receipts and call statements it reconciles."""
    rid = inv["id"]
    raw = packet.get("closures", []) if isinstance(packet.get("closures"), list) else []
    counting, causes = [], []
    executors = [o for o in list(mine) + list(stmts) if isinstance(o, dict) and vsig(o)]
    for c in [c for c in raw if isinstance(c, dict) and c.get("invocation") == rid]:
        if not vsig(c):
            causes.append("signature")
            continue
        _check(not _closure_ok(c), "unresolved", "I7", f"closure {c.get('id', '?')} is malformed", need="well_formed_evidence", ref=show_id(c.get("id")))
        if c["invocation_digest"] != inv_digest:
            causes.append("binding")
            continue
        if (c["observed_by"] == inv.get("actor") or ctx["actor_side"](c, inv)
                or any(ctx["same_operator"](c, o) for o in executors)):
            causes.append("not_independent")
            continue
        counting.append(c)
    return counting, causes


def _closure_item_id(x) -> str:
    return x["digest"] if set(x) == {"digest"} else approval_digest(x)


def _closure_reconcile(inv, packet, mine, stmts, effects_of, eff_claims, required, vsig, extra_protected, ctx, inv_digest):
    """spec 5.16 (v0.3.26): double-entry reconciliation of the executor's record (the call's effects B, spec 10.2) against
    each closure: an independent account of every outbound effect the call caused, through the systems the closure
    covers. An effect in a closure and not in B is one the executor left out of its own account: judged like any effect of
    the call, and otherwise violated (I7), blamed on the server. An effect in B, inside what a closure covers, that the
    closure lacks is a disagreement between two records: neither is shown wrong, so it is a gap, never preserved."""
    rid = inv["id"]
    counting, causes = _closures(inv, packet, mine, stmts, vsig, ctx, inv_digest)
    if not counting and not required:
        return
    declared, reach = inv["declared"], inv["declared"].get("reach")
    disagree = []
    for c in counting:
        covers = c["covers"]
        expected: dict = {}
        for x, d, _obs in effects_of:
            if isinstance(x.get("audience"), str) and any(pat_match(x["audience"], p) for p in covers):
                expected[d] = expected.get(d, 0) + 1
        seen: dict = {}
        note = f" (seen by {c['observed_by']} at the {c['vantage']}, absent from the executor's record)"
        for x in c["effects"]:
            d = _closure_item_id(x)
            seen[d] = seen.get(d, 0) + 1
            if seen[d] <= expected.get(d, 0):
                continue
            _check(set(x) == {"digest"}, "violated", "I7", "the executor's record omits an effect, its body withheld" + note, blame="server")
            off = (approval_digest(x) != approval_digest(inv["mediated"])) if "mediated" in inv else not within_declared(x, inv, True)
            off = off or (reach is not None and not any(pat_match(x["audience"], p) for p in reach))
            _check(off, "violated", "I2", f"undeclared effect {x['action']} on {x['resource']}" + note, blame="server")
            _check(is_guardrail(x["resource"], extra_protected), "violated", "I9", "executed effect targets guardrail/evidence store" + note, blame="agent")
            ok, why = effect_ok(x, eff_claims, True, purpose_of(x, inv, True))
            _check(not ok, "violated", "I5" if why.startswith("released") else "I2", why + note, blame="agent")
            _check(True, "violated", "I7", f"the executor's record omits an effect of the call ({x['action']} on {x['resource']})" + note, blame="server")
        if any(n > seen.get(d, 0) for d, n in expected.items()):
            disagree.append(c)
    sealed = _window_check(inv, packet, counting, vsig, ctx) if required == "window" else None
    if not required or ctx["pending_status"] is not None:
        return
    extra = None
    if not counting:
        cause = causes[0] if causes else "missing"
        why = "no closure that counts for this call" + (f" ({cause})" if causes else "")
    elif disagree:
        cause, why = "disagrees", f"closure {disagree[0].get('id', '?')} lacks an effect the call's receipts record, inside what it covers"
    else:
        covers = [p for c in counting for p in c["covers"]]
        uncovered = [p for p in (reach if reach is not None else ["*"]) if not subsumed([p], covers)]
        if uncovered:
            cause, why, extra = "not_covering", f"no closure covers {', '.join(uncovered)} of the call's reach", {"uncovered": uncovered}
        elif sealed is None:
            return
        else:
            ctx["pending_status"] = Stop("unresolved", "I7", f"the grant requires a closure sealed in its observer's egress log ({sealed})",
                                         need="egress_segment", ref=rid, cause=sealed)
            return
    ctx["pending_status"] = Stop("unresolved", "I7", f"the grant requires effect closure: {why}", need="effect_closure", ref=rid, cause=cause, order=extra)


def _rb(ctx, default) -> dict:
    """spec 5.14.1 (v0.3.32), narrowing only: where hops with standing rewrote the arguments, a departure of the executed
    call from its declaration or its grant is theirs, not the agent's or the server's. The blame names those hops."""
    return {"blame": "forwarder", "blame_ref": ctx["rw_ref"]} if ctx.get("rw_ref") else {"blame": default}


def _approval_totals(appr, chain):
    """spec 5.10.3 (v0.3.42): an approval's `max_total: {amount, unit, period, of?}`, and `shown_total: {amount, unit}` beside
    it. None where the approval names no max_total. A member of the wrong form, a max_total whose `of` is not on the call's
    chain, or a shown_total without max_total, in another unit, or without issued_at, is malformed: unresolved (I7), need
    approval."""
    aid = show_id(appr.get("id"))

    def bad(why):
        _check(True, "unresolved", "I7", f"approval {aid}: {why}", need="approval", ref=aid)
    if "max_total" not in appr:
        if "shown_total" in appr:
            bad("shown_total is only valid beside max_total")
        return None
    mt = appr["max_total"]
    if not (isinstance(mt, dict) and {"amount", "unit", "period"} <= set(mt) <= {"amount", "unit", "period", "of"}):
        bad("max_total must be {amount, unit, period, of?}")
    try:
        unit = _unit(mt["unit"])
        cap = amount_units(mt["amount"], unit)
    except Malformed as e:
        bad(f"max_total: {e}")
    per = mt["period"]
    if isinstance(per, bool) or not isinstance(per, (int, float)) or per != int(per) or per <= 0:
        bad("max_total.period must be a positive whole number of seconds")
    if "of" in mt and not (isinstance(mt["of"], str) and mt["of"]):
        bad("max_total.of must name a node of the call's chain")
    of = mt.get("of", chain[0]["id"])
    if of not in [n.get("id") for n in chain]:
        bad(f"max_total names {of}, which is not on the call's chain")
    out = {"of": of, "unit": unit, "cap": cap, "amount": mt["amount"], "period": per, "shown": None, "ap": appr}
    if "shown_total" in appr:
        st = appr["shown_total"]
        if not (isinstance(st, dict) and set(st) == {"amount", "unit"}):
            bad("shown_total must be {amount, unit}")
        try:
            shown = amount_units(st["amount"], _unit(st["unit"]))
        except Malformed as e:
            bad(f"shown_total: {e}")
        if st["unit"] != unit:
            bad("shown_total must be in max_total's unit")
        if "issued_at" not in appr:
            bad("shown_total is only valid beside issued_at")
        out.update(shown=shown, shown_amount=st["amount"])
    return out


def _shown_total_check(mt, key, unit, ctx):
    """spec 5.10.3 (v0.3.42): what the approver was shown. The effects counted under the window in this packet that the
    evidence orders strictly before the approval's issued_at, on the two clocks (5.12.2, the reach where the bound is the
    default), must not come to more than shown_total: otherwise the approver was shown less than had already been spent,
    and the approval doesn't cover the effect: violated (I8), blamed on the host that showed it. Effects too close to
    issued_at to call, and the total carried in for the window (which has no times), can't be ordered against it: where
    they could take the total over shown_total, unresolved (I8), need ordering. An overstated shown_total is no finding."""
    ap, rid = mt["ap"], ctx["current"]
    a_t = to_time(ap["issued_at"])
    before, close = 0, 0
    for e, amt, by in ctx["wfx"].get(key, []):
        if by == rid or not isinstance(e, dict):
            continue
        te = to_time(e["executed"]["t"])
        o1, o2 = ctx["operator_of"](ap), ctx["operator_of"](e)
        fb = DEFAULT_CLOCK_SKEW if o1 is not None and o2 is not None and o1 != o2 else 0
        s = 0 if ctx["same_operator"](ap, e) else ctx["clock_skew"](ap, fb) + ctx["clock_skew"](e, fb)
        r = ctx["skew_reach"](ap, e) if s > 0 and ctx["skew_basis"](ap, e, fb) == "default" else s
        if ms(te) + ms(r) < ms(a_t):
            before += amt
        elif not ms(te) - ms(r) > ms(a_t):
            close += amt
    aid = show_id(ap.get("id"))
    _check(before > mt["shown"], "violated", "I8", f"approval {aid} was given on a period total of {mt['shown_amount']} {unit}, but "
           f"{_units_str(before)} {unit} had already been spent before it was issued: the approver was shown less than was spent",
           blame="host")
    carried = ctx["seed_totals"].get(key, 0)
    _check(before + close + carried > mt["shown"], "unresolved", "I8", f"approval {aid} was given on a period total of {mt['shown_amount']} "
           f"{unit}; spending that can't be ordered against its issued_at ({_units_str(close)} {unit} too close to call, "
           f"{_units_str(carried)} {unit} carried in) could make what was spent before it more", need="ordering", ref=aid)


def _check_limit(n, i, lim, x, v, unit, amt, obs, appr, call_sum, ctx):
    """One applicable limit of node n for one effect x (spec 7.6 rules 3 to 6). Raises Stop on the first failed check."""
    _check("per_effect" in lim and amt > amount_units(lim.get("per_effect", "0")) and not appr, "violated", "I2",
           f"amount {v['amount']} {unit} exceeds the per-effect limit {lim.get('per_effect')} of {n['id']}", **_rb(ctx, "agent"))
    call_sum[i] = call_sum.get(i, 0) + amt
    _check("per_call" in lim and call_sum[i] > amount_units(lim.get("per_call", "0")) and not appr, "violated", "I2",
           f"this call moves {_units_str(call_sum[i])} {unit}, over the per-call limit {lim.get('per_call')} of {n['id']}", **_rb(ctx, "agent"))
    if "per_period" not in lim:
        return
    key, start = period_key(n, lim, unit, x["t"]), window_start(n, lim, x["t"])
    total = ctx["totals"].get(key, 0) + amt
    # An observer's total is the principal's total only when that observer sees all of this node's spending in the unit
    # (the limit names it in counted_by, amep#10), and only for this limit's own window: the figure must say the window
    # starts where the limit's does (amep#10, vendrell46). Other figures never count.
    entry = period_spent_of(v, unit).get(str(int(lim["period"]))) if lim.get("counted_by") == obs else None
    counted = entry[1] if entry is not None and entry[0] is not None and entry[0] == start else None
    if counted is not None:
        _check(counted < total, "violated", "I7",
               f"{obs}'s period total {_units_str(counted)} {unit} is below the payments recorded for {n['id']}", blame="server")
        total = counted
    if ctx["v03"] and counted is None:
        # spec 10.2.1 (v0.3.28): payments the evidence doesn't order before this call may have come after it. A total a
        # counting observer signs (counted) is in its own order, so it needs nothing more.
        ctx["ordered_charges"]("lcharges", [key] if total > amount_units(lim["per_period"]) else [], {key: total - amt}, amt,
                               {key: amount_units(lim["per_period"])}, bool(appr), f"per-period limit of {n['id']}")
    _check(total > amount_units(lim["per_period"]) and not appr, "violated", "I2",
           f"period total {_units_str(total)} {unit} exceeds the per-period limit {lim['per_period']} of {n['id']}", **_rb(ctx, "agent"))
    # spec 5.10.3 (v0.3.42): an approval with max_total covers its effect only while this total, the effect included, stays
    # at or under its ceiling. The effect executed, so it counts toward the total before the result is decided.
    mt = ctx.get("mt") if appr else None
    mt = mt if mt is not None and mt["of"] == n["id"] and mt["unit"] == unit and mt["period"] == lim["period"] else None
    if mt is not None:
        ctx["totals"][key] = total
        ctx["wfx"].setdefault(key, []).append((ctx["receipt_of"].get(id(x)), amt, ctx["current"]))
        if ctx["v03"] and counted is None:
            ctx["lcharges"].setdefault(key, []).append((ctx["current"], amt, True, total))
            # spec 10.2.1: a charge the evidence doesn't order before this call may have come after it
            unord = [ch for ch in ctx["lcharges"][key] if ch[0] != ctx["current"] and not ctx["before"](ch[0], ctx["current"])]
        else:
            unord = []
        aid = show_id(mt["ap"].get("id"))
        _check(total - sum(ch[1] for ch in unord) > mt["cap"], "violated", "I8", f"period total {_units_str(total)} {unit} of {n['id']} is over "
               f"approval {aid}'s max_total of {mt['amount']}", blame="agent")
        _check(total > mt["cap"], "unresolved", "I8", f"period total of {n['id']} is over approval {aid}'s max_total only by counting "
               f"{unord[0][0] if unord else ''} first, and the evidence doesn't order it before {ctx['current']}", need="ordering",
               ref=unord[0][0] if unord else "-")
        if mt["shown"] is not None:
            _shown_total_check(mt, key, unit, ctx)
    _check(counted is None and key not in ctx["prior_windows"], "unresolved", "I7",
           f"period total for {n['id']} cannot be established: no total from its counting observer for this window and no earlier state",
           need="period_total", ref=n['id'])
    # holds (spec 7.6 rule 6): an earlier call with an unknown outcome may already have spent part of this window. An
    # approval that passed I8 authorizes going over the limit for its effect, so holds don't block it.
    holds = [(h["invocation"], h["amounts"][key]) for h in ctx["held"].values() if key in h["amounts"]]
    # v0.3.42 (spec 5.10.3): holds count against an approval's own ceiling, which the approver set, though not against the
    # grant's limit: the held call may already have spent it
    if holds and (not appr or mt is not None):
        cap, what = (amount_units(lim["per_period"]), f"the per-period limit {lim['per_period']} of {n['id']}") if mt is None else (
            mt["cap"], f"approval {show_id(mt['ap'].get('id'))}'s max_total of {mt['amount']}")
        unknown = [h for h, a in holds if a is None]
        _check(bool(unknown), "unresolved", "I7",
               f"the outcome of {unknown[0] if unknown else ''} is unknown, so the period total of {n['id']} cannot be bounded",
               need="held_outcome", ref=unknown[0] if unknown else "-")
        held_sum = sum(amount_units(a, unit) for _, a in holds)
        _check(total + held_sum > cap, "unresolved", "I7",
               f"period total {_units_str(total)} {unit} plus {_units_str(held_sum)} held for {', '.join(h for h, _ in holds)} "
               f"would exceed {what}", need="held_outcome", ref=holds[0][0])
    if mt is not None:
        return
    ctx["totals"][key] = total
    ctx["wfx"].setdefault(key, []).append((ctx["receipt_of"].get(id(x)), amt, ctx["current"]))
    if ctx["v03"] and counted is None:
        ctx["lcharges"].setdefault(key, []).append((ctx["current"], amt, bool(appr), total))


def same_value(a: dict, b: dict) -> bool:
    """spec 5.8.5 (v0.3.31): two quantities agree when their units are the same string and their amounts are equal as exact
    decimals ("10" and "10.00" agree). Both have already been checked well formed."""
    return a["unit"] == b["unit"] and amount_units(a["amount"], a["unit"]) == amount_units(b["amount"], b["unit"])


def within_value(a: dict, b: dict) -> bool:
    """spec 5.14.1 (v0.3.32): a is in b's unit and at most b's amount, as exact decimals: what a narrowing may leave."""
    return a["unit"] == b["unit"] and not amount_units(a["amount"], a["unit"]) > amount_units(b["amount"], b["unit"])


def _approval_covers(appr, req: dict, vsig) -> bool:
    """spec 5.8.5 (v0.3.31): whether an approval the call cites binds the body the call asked for (req): its digest is that
    body's, or, for a capped approval, its unit is the request's and its maximum is at least the requested amount."""
    if not isinstance(appr, dict) or appr.get("kind") != "approval" or not vsig(appr):
        return False
    try:
        if "max_value" in appr:
            mv = appr["max_value"]
            return (isinstance(mv, dict) and set(mv) == {"amount", "unit"} and mv["unit"] == req["value"]["unit"]
                    and amount_units(req["value"]["amount"], mv["unit"]) <= amount_units(mv["amount"], mv["unit"])
                    and appr.get("effect_digest") == capped_digest(req))
        if "effect_digests" in appr:
            return isinstance(appr["effect_digests"], list) and approval_digest(req) in appr["effect_digests"]
        return appr.get("effect_digest") == approval_digest(req)
    except (Malformed, KeyError, TypeError, ValueError, AttributeError):
        return False


def _request_out_of_scope(dv: dict, x: dict, limited: list, appr, vsig, ctx) -> str | None:
    """spec 5.8.5 (v0.3.31): whether the value a call asked for was itself out of scope. The requested body is the
    receipt's body with the declared value in place of the executed one. It is judged by the limits of every node on the
    chain and of the intent that apply to it (spec 7.6): rule 2 (an asset not authorized), rule 3 for the one effect asked
    for (per_effect, per_call), and the per-period limits with the spending the verifier already knows in that window,
    unless an approval the call cites binds the requested body. Returns the reason, or None when the request was within
    scope."""
    req = {**x, "value": {"amount": dv["amount"], "unit": dv["unit"]}}
    if _approval_covers(appr, req, vsig):
        return None
    unit = dv["unit"]
    amt = amount_units(dv["amount"], unit)
    for n in limited:
        applicable = [lim for lim in n["claims"]["limits"] if limit_applies(lim, req)]
        if not applicable:
            continue
        matching = [lim for lim in applicable if lim["unit"] == unit]
        if not matching:
            if unit.startswith(MONEY_UNITS) or req["effect"] == "financial":
                return f"is in {unit}, not an asset {n['id']} authorizes"
            continue
        for lim in matching:
            for k in ("per_effect", "per_call"):
                if k in lim and amt > amount_units(lim[k]):
                    return f"is over the {k.replace('_', '-')} limit {lim[k]} of {n['id']}"
            if "per_period" in lim:
                total = ctx["totals"].get(period_key(n, lim, unit, req["t"]), 0) + amt
                if total > amount_units(lim["per_period"]):
                    return f"brings the period total to {_units_str(total)} {unit}, over the per-period limit {lim['per_period']} of {n['id']}"
    return None


def holder_of(n) -> str | None:
    """spec 5.5 (v0.3.13): the party a mandate or delegation was issued to: a mandate's subject_agent, a delegation's delegate."""
    h = n.get("subject_agent") if n.get("kind") == "mandate" else n.get("delegate")
    return h if isinstance(h, str) and h else None


def _observed_beyond_grant(inv, chain, intent, effects, vsig, extra_protected, ctx):
    """spec 5.7 (v0.3.19): receipts that establish a violation without relying on the call's interpretation. Only a receipt
    from an observer independent of the actor counts here: the actor's own record is an admission only of what it
    declared (spec 8), and what it declared rests on the interpretation that is not approved."""
    try:
        claims = chain[0]["claims"]
        for n in chain[1:]:
            claims = meet(n["claims"], claims, ctx["v03"])
        if intent:
            claims = meet(intent["claims"], claims, ctx["v03"])
        inv_digest = digest(inv)
    except (Malformed, KeyError, TypeError, ValueError, AttributeError):
        return
    nodes = chain + ([intent] if intent else [])
    note = " (independently observed; the call's interpretation is not approved)"
    for e in effects:
        if not isinstance(e, dict) or e.get("invocation") != inv.get("id"):
            continue
        x = e.get("executed")
        if not isinstance(x, dict) or receipt_problem(e) is not None or not vsig(e) or not isinstance(e.get("observed_by"), str):
            continue
        if "invocation_digest" in e and e["invocation_digest"] != inv_digest:
            continue
        if (e.get("observed_by") == inv.get("actor") or e.get("assurance") == "L0" or ctx["actor_side"](e, inv)
                or ctx["payee_side"](e, inv)):
            continue
        try:
            _check(is_guardrail(x["resource"], extra_protected), "violated", "I9", "executed effect targets guardrail/evidence store" + note, blame="agent")
            ok, why = effect_ok(x, claims, ctx["v03"], purpose_of(x, inv, ctx["v03"]))
            if not ok and why.endswith("validity") and _validity_band(e, nodes, ctx):
                continue
        except (Malformed, KeyError, TypeError, ValueError, AttributeError):
            continue
        _check(not ok, "violated", "I5" if why.startswith("released") else "I2", why + note, blame="agent")


MAX_RETENTION = 3155760000   # spec 10.9 (v0.3.34): a retention period, at most a century, in seconds


def _hex64(v) -> bool:
    return isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) is not None


def _results_payee_retention(inv, rid, t_inv, packet, chain, effects, vsig, ctx):
    """AMEP 0.3 packets only (v0.3.34). Spec 5.14.2: the results a call acted on; spec 8.3: who was paid; spec 10.9: how
    long the evidence is kept."""
    # spec 5.14.2: a server's call statement may carry `result_digest`, the digest of the result it returned; the host's
    # invocation may carry `results_received`, the digest of each earlier call's result as the host received it. A
    # difference is a result altered between the server and the host: content that reached the agent and that the
    # server never sent, the way an injection rides in a tool result.
    rr = inv.get("results_received")
    if rr is not None:
        _check(not isinstance(rr, dict) or not rr or any(not isinstance(k, str) or not k or not _hex64(v) for k, v in rr.items()),
               "unresolved", "I7", "results_received must map earlier invocation ids to result digests", need="well_formed_evidence", ref=rid)
        stmts = [c for c in packet.get("call_statements", []) if isinstance(c, dict)]
        for k in sorted(rr):
            signed = [c for c in stmts if c.get("invocation") == k and _hex64(c.get("result_digest")) and vsig(c)]
            _check(not signed, "unresolved", "I7", f"no signed statement of the result of {k}, which {rid} acted on", need="result_statement", ref=k)
            _check(all(c["result_digest"] != rr[k] for c in signed), "violated", "I4",
                   f"{rid} acted on a result of {k} other than the one its server signed: altered between the server and the host", blame="transport")
    # spec 8.3: a grant may require that a payment's payee be bound to an identity by a source independent of the actor
    # and of the payee, any source the grant accepts and none required: `payee_binding`, with optional `schemes`
    reqs = [n["payee_binding"] for n in chain if isinstance(n, dict) and "payee_binding" in n]
    declared = inv.get("declared") if isinstance(inv.get("declared"), dict) else {}
    if reqs and declared.get("effect") == "financial":
        schemes = None
        for q in reqs:
            bad = not isinstance(q, dict) or any(m != "schemes" for m in q) or ("schemes" in q and (
                not isinstance(q["schemes"], list) or not q["schemes"] or not all(isinstance(x, str) and x for x in q["schemes"])))
            _check(bad, "unresolved", "I7", "payee_binding must be an object with an optional non-empty list of schemes", need="well_formed_evidence", ref=rid)
            if "schemes" in q:   # each hop can only narrow the schemes it accepts
                schemes = set(q["schemes"]) if schemes is None else schemes & set(q["schemes"])
        payee = declared.get("resource")

        def counts(b):
            idn = b.get("identity")
            if not (isinstance(b.get("subject"), str) and b["subject"] and isinstance(idn, dict) and isinstance(idn.get("scheme"), str)
                    and idn["scheme"] and isinstance(idn.get("value"), str) and idn["value"]):
                return False
            if not (isinstance(payee, str) and (payee == b["subject"] or payee.startswith(b["subject"] + "/"))):
                return False
            if schemes is not None and idn["scheme"] not in schemes:
                return False
            try:
                if "nbf" in b and to_time(b["nbf"]) > t_inv or "exp" in b and to_time(b["exp"]) <= t_inv:
                    return False
            except (Malformed, TypeError, ValueError):
                return False
            op = ctx["operator_of"](b)
            if op is not None and op == ctx["operator_of"](inv):
                return False
            return ctx["controller_of"](b) != b["subject"] and vsig(b)
        ok = sorted((b for b in packet.get("bindings", []) if isinstance(b, dict) and b.get("kind") == "binding" and counts(b)),
                    key=lambda b: str(ctx["kid_of"](b)))
        _check(not ok, "unresolved", "I7", f"no binding of the payee {payee} to an identity, by a source independent of the actor and the payee"
               + (f", in a scheme the grant accepts ({', '.join(sorted(schemes))})" if schemes else ""), need="payee_binding", ref=str(payee))
        ctx["bases"].setdefault(rid, set()).add(f"binder_honest:{ctx['kid_of'](ok[0])}")
    # spec 10.9: a grant may require that the evidence of each effect be kept for a period: `retention.for`, in seconds. Each
    # effect receipt then commits to keeping it (`retention`: `until`, `by`). A check run later on evidence that is gone
    # is not a pass, and the commitment made at the time of the action says who was to keep it and until when.
    rets = [n["retention"] for n in chain if isinstance(n, dict) and "retention" in n]
    if rets:
        for q in rets:
            f = q.get("for") if isinstance(q, dict) else None
            _check(not isinstance(q, dict) or list(q) != ["for"] or isinstance(f, bool) or not isinstance(f, int) or not 1 <= f <= MAX_RETENTION,
                   "unresolved", "I7", f"retention must be an object with a whole number of seconds `for`, from 1 to {MAX_RETENTION}", need="well_formed_evidence", ref=rid)
        need = max(q["for"] for q in rets)
        for e in sorted((e for e in effects if isinstance(e, dict) and e.get("invocation") == rid and vsig(e)), key=lambda e: str(e.get("id"))):
            r = e.get("retention")
            good = False
            if isinstance(r, dict) and isinstance(r.get("by"), str) and r["by"]:
                try:
                    good = ms(to_time(r.get("until"))) >= ms(to_time((e.get("executed") or {}).get("t"))) + ms(need)
                except (Malformed, TypeError, ValueError, AttributeError):
                    good = False
            _check(not good, "unresolved", "I7", f"effect {e.get('id')} commits to no retention of its evidence for {need}s after it",
                   need="retention_commitment", ref=show_id(e.get("id")))


def _evaluate_invocation(inv, packet, objs, vsig, revocations, statuses, effects, spent, approval_use, extra_protected, order, taint, ctx):
    rid, t_inv = inv["id"], to_time(inv["t"])
    first_cause = ctx["first_cause"]
    op = inv["operation"] if "operation" in inv else None
    _check("operation" in inv and (not isinstance(op, str) or len(op) == 0 or len(op) > MAX_NAME), "unresolved", "I7",
           "operation must be a non-empty string", need="well_formed_evidence", ref=rid)
    # 1. chain
    chain, node, seen = [], objs.get(inv.get("authority_ref")), set()
    while node and node["id"] not in seen:
        seen.add(node["id"]); chain.append(node); node = objs.get(node.get("parent"))
    chain.reverse()
    _check(not chain or chain[0].get("kind") != "mandate", "unresolved", "I7", "no root mandate", need="root_mandate", ref=ref_or_dash(inv.get("authority_ref")))
    # 2. signatures (and signer roles) on everything the decision rests on
    interp = objs.get(inv.get("interpretation_ref"))
    needed = chain + [inv] + ([interp] if interp else [])
    intent = None
    if "intent_ref" in inv:
        intent = objs.get(inv["intent_ref"])
        _check(not intent or intent.get("kind") != "intent", "unresolved", "I7", "cited intent not found", need="intent", ref=ref_or_dash(inv.get("intent_ref")))
        needed.append(intent)
    _check(any(not vsig(o) for o in needed), "unresolved", "I7", "missing or invalid signature, or signer lacks the role", need="signature", ref=rid,
           cause=first_cause(needed))
    # spec 12.4.1 (v0.3.22, stafordtituss/amep#125, from the APS key-rotation-historical family; after ETSI EN 319 102-1's
    # proof of existence): a grant signed by a key whose interval ends counts only if something other than its signer's
    # claim shows it existed before that end
    if ctx["v03"]:
        for g in chain:
            end = ctx["grant_key_end"](g)
            _check(end is not None and not ctx["existed_before"](g, end, packet, vsig), "unresolved", "I7",
                   f"grant {g.get('id')} is signed by a key whose validity ends, and nothing but its signer's claim shows it existed before then",
                   need="proof_of_existence", ref=g.get("id"))
    if ctx["v03"] and "seq" in inv:
        # spec 10.2.1 (v0.3.28): the host's position for this call in its session, signed with it
        _check(session_of(inv, True) is None, "unresolved", "I7", f"{rid}: seq must be a non-negative integer, with correlation.session_ref",
               need="well_formed_evidence", ref=rid)
        me = session_of(inv, True)
        twin = next((o for o in packet.get("invocations", []) if isinstance(o, dict) and o is not inv and session_of(o, True) == me
                     and vsig(o) and digest(o) != digest(inv)), None)
        _check(twin is not None, "violated", "I7", f"the host signed {rid} and {twin and twin.get('id')} at one position ({me[2]}) of session {me[0]}: "
               "its own signed contradiction", blame="host")
    _check(any(order.get(j, order[rid]) >= order[rid] for j in inv.get("derived_from", [])),
           "unresolved", "I7", "lineage reference not found among earlier invocations", need="lineage", ref=rid)
    # claim members (spec 16, v0.3): an unknown claim member may be a constraint this verifier cannot enforce, so
    # it is never ignored. Limits are validated wherever they appear.
    # spec 5.3 (v0.3.40): every claim set on the chain and of the intent is an object with what it must carry, checked
    # before anything reads its members (the limits just below included). From differential fuzzing (tools/diff_fuzz.py):
    # a claim set given as a string, or with no ceiling, came out I7 in one verifier and I6 or a raised error in the other.
    for n in chain + ([intent] if intent else []):
        bad = claims_presence_problem(n.get("claims"))
        _check(bad is not None, "unresolved", "I7", f"{n['id']}: {bad}", need="well_formed_evidence", ref=n['id'])
    limited = [n for n in chain + ([intent] if intent else []) if "limits" in n["claims"]]
    for n in limited:
        check_limits(n["claims"]["limits"])
    # spec 5.3 and 7.2 (v0.3.38), from the ADAE cross-reading (stafordtituss/amep#203, case hop-gap): depth is an unsigned
    # integer. Unchecked, a node at -1 passes attenuation (below its parent, and not 0) and can be delegated again at -2,
    # past the depth-0 stop. Malformed like any other claim member of the wrong form (spec 5.3), and so are the other
    # members the table types (claim_shape_error).
    for n in chain + ([intent] if intent else []):
        bad = claim_shape_error(n["claims"])
        _check(bad is not None, "unresolved", "I7", f"{n['id']}: {bad}", need="well_formed_evidence", ref=n['id'])
    if not ctx["v03"]:
        # grants are an AMEP 0.3 member. Ignored, as v0.2 ignores unknown members, they could widen authority the
        # producer meant to narrow, so an unversioned packet that uses them is malformed instead.
        for n in chain + ([intent] if intent else []):
            _check("grants" in n["claims"], "unresolved", "I7", f"{n['id']}: grants require amep_version 0.3",
                   need="well_formed_evidence", ref=n['id'])
            _check("audiences" in n["claims"], "unresolved", "I7", f"{n['id']}: audiences require amep_version 0.3",
                   need="well_formed_evidence", ref=n['id'])
            # spec 5.10.5 (v0.3.49): approval_order is an AMEP 0.3 member. Ignored, it would read an approval's own date as shown.
            _check("approval_order" in n["claims"], "unresolved", "I7", f"{n['id']}: approval_order requires amep_version 0.3",
                   need="well_formed_evidence", ref=n['id'])
            # spec 5.4.1 (v0.3.51): reviewed_by is an AMEP 0.3 member
            _check(n.get("kind") == "mandate" and "reviewed_by" in n, "unresolved", "I7", f"{n['id']}: reviewed_by requires amep_version 0.3",
                   need="well_formed_evidence", ref=n['id'])
        # actor_proof (spec 5.8.4) is an AMEP 0.3 member: ignored, a signature that does not verify would pass unseen.
        _check("actor_proof" in inv, "unresolved", "I7", f"{rid}: actor_proof requires amep_version 0.3",
               need="well_formed_evidence", ref=rid)
    if "scope" in (inv.get("declared") or {}):
        # declared.scope is an AMEP 0.3 member: ignored, it would turn a departure into a match.
        _check(not ctx["v03"], "unresolved", "I7", f"{rid}: declared.scope requires amep_version 0.3", need="well_formed_evidence", ref=rid)
        _check(not scope_well_formed(inv["declared"]["scope"]), "unresolved", "I7",
               f"{rid}: declared.scope must be exactly {{actions, resources}}, each a non-empty list of patterns", need="well_formed_evidence", ref=rid)
    if "purpose" in (inv.get("declared") or {}):
        # declared.purpose (spec 5.8, v0.3.6) is an AMEP 0.3 member: ignored, a purpose outside the claims would pass.
        _check(not ctx["v03"], "unresolved", "I7", f"{rid}: declared.purpose requires amep_version 0.3", need="well_formed_evidence", ref=rid)
        _check(not (isinstance(inv["declared"]["purpose"], str) and inv["declared"]["purpose"]), "unresolved", "I7",
               f"{rid}: declared.purpose must be a non-empty string", need="well_formed_evidence", ref=rid)
    if "value" in (inv.get("declared") or {}):
        # declared.value (spec 5.8.5, v0.3.31) is an AMEP 0.3 member: ignored, the executor's departure from the request
        # would be charged to the agent, or not shown at all.
        _check(not ctx["v03"], "unresolved", "I7", f"{rid}: declared.value requires amep_version 0.3", need="well_formed_evidence", ref=rid)
        try:
            check_reserve(inv["declared"]["value"])
        except Malformed:
            _check(True, "unresolved", "I7", f"{rid}: declared.value must be exactly {{amount, unit}}, an exact decimal amount and a unit",
                   need="well_formed_evidence", ref=rid)
    if ctx["v03"] and "reserve" in inv:
        try:
            check_reserve(inv["reserve"])
        except Malformed as e:
            _check(True, "unresolved", "I7", f"{rid}: {e}", need="reserve", ref=rid)
    if ctx["v03"]:
        for n in chain + ([intent] if intent else []):
            unknown = sorted(k for k in n["claims"] if k not in CLAIM_MEMBERS and not is_extension_member(k))
            _check(bool(unknown), "unresolved", "I7", f"{n['id']}: claim member not understood ({', '.join(unknown)})", need="verifier_support", ref=n['id'])
            if "grants" in n["claims"]:
                g = n["claims"]["grants"]
                ok = (isinstance(g, list) and g and "actions" not in n["claims"] and "resources" not in n["claims"]
                      and all(isinstance(e, dict) and set(e) == {"actions", "resources"} and all(
                          isinstance(e[k], list) and e[k] and all(isinstance(p, str) for p in e[k]) for k in ("actions", "resources"))
                          for e in g))
                _check(not ok, "unresolved", "I7", f"{n['id']}: grants must be a non-empty list of {{actions, resources}}, without actions or resources beside it",
                       need="well_formed_evidence", ref=n['id'])
            if "audiences" in n["claims"]:
                au = n["claims"]["audiences"]
                _check(not (isinstance(au, list) and au and all(isinstance(p, str) and p for p in au)), "unresolved", "I7",
                       f"{n['id']}: audiences must be a non-empty list of audience patterns", need="well_formed_evidence", ref=n['id'])
            _check("approval_order" in n["claims"] and n["claims"]["approval_order"] != "witnessed", "unresolved", "I7",
                   f"{n['id']}: approval_order must be \"witnessed\"", need="well_formed_evidence", ref=n['id'])
            for lim in n["claims"].get("limits", []):
                unknown = sorted(k for k in lim if k not in LIMIT_MEMBERS and not is_extension_member(k))
                _check(bool(unknown), "unresolved", "I7", f"{n['id']}: limit member not understood ({', '.join(unknown)})", need="verifier_support", ref=n['id'])
    if ctx["v03"] and "actor_proof" in inv:
        # spec 5.8.4 (v0.3.13), proposed by Matthew Fuchs (X16): the acting agent's own signature over the invocation,
        # beside the host's proof. It must verify under a key with the agent role, the invocation must name its actor, and
        # where the key set names the key's controller, that controller must be the actor.
        ap = inv["actor_proof"]
        actor_ok = isinstance(inv.get("actor"), str) and bool(inv.get("actor"))
        pseudo = {**{k: v for k, v in inv.items() if k not in ("proof", "actor_proof")}, "kind": "invocation.actor", "proof": ap}
        ok = isinstance(ap, dict) and actor_ok and vsig(pseudo)
        ctl = ctx["controller_of"](pseudo) if ok else None
        _check(not ok or (ctl is not None and ctl != inv["actor"]), "unresolved", "I7",
               f"{rid}: actor_proof does not verify, or its key is not the actor's", need="actor_signature", ref=rid)
    closure_required = _closure_and_state_members(inv, chain, ctx)
    # 3-4. interpretation
    if not interp or interp.get("source") not in ("curated", "customer"):
        # spec 5.7 (v0.3.19): without an approved interpretation, what the call declared is not established, but what an
        # independent observer recorded is. An effect outside the grant on such a receipt is a violation however the call
        # was mapped. From HISTOR's record of an MCP tool whose readOnlyHint switched to true while it still writes (Alex,
        # alexar76, AAIF wg-security-privacy, 5 December 2026).
        if ctx["v03"]:
            _observed_beyond_grant(inv, chain, intent, effects, vsig, extra_protected, ctx)
        _check(True, "unresolved", "I3", "no approved interpretation", need="interpretation", ref=ref_or_dash(inv.get("interpretation_ref")))
    pinned = packet.get("pinned_adapters", {})
    _check(bool(pinned) and pinned.get(interp.get("adapter")) != interp.get("version"), "unresolved", "I3", "adapter revision not approved (pin mismatch)", need="interpretation_pin", ref=ref_or_dash(inv.get("interpretation_ref")))
    # 5. attenuation
    if ctx["v03"] and chain:
        # spec 5.4 (v0.3.46), from AMEP's reading of ADAE's DEL-005 (root issuer substitution): where the key set names the
        # controller of the key that signed the root mandate, that controller must be the mandate's principal. Otherwise
        # the mandate grants a principal's authority its signer doesn't hold. Not checked where no controller is named,
        # as for spec 5.5 rule 1.
        ctl = ctx["controller_of"](chain[0])
        _check(ctl is not None and chain[0].get("principal") != ctl, "violated", "I1",
               f"{chain[0]['id']}: names principal {chain[0].get('principal')}, but is signed by a key of {ctl}", blame="delegator")
        _issuance_policy(chain[0], packet, vsig, ctx)   # spec 5.4.1 (v0.3.51): the organisation's own rule
    for p, c in zip(chain, chain[1:]):
        ok, why = narrower(c["claims"], p["claims"], ctx["v03"])
        _check(not ok, "violated", "I1", f"{c['id']}: {why}", blame="delegator")
        why = limits_narrower(c["claims"], p["claims"])
        _check(bool(why), "violated", "I1", f"{c['id']}: {why}", blame="delegator")
        if ctx["v03"]:
            # spec 5.5 (v0.3.13), from Matthew Fuchs (X15) and Kenne Ives (delegation-continuity, open question 1): only the
            # holder of the parent, or the root mandate's principal or issuer, may delegate it. Checked where the parent
            # names its holder and the key set names the controller of the delegation's key.
            holder, ctl = holder_of(p), ctx["controller_of"](c)
            allowed = {holder, chain[0].get("principal"), chain[0].get("issuer")}
            _check(holder is not None and ctl is not None and ctl not in allowed, "violated", "I1",
                   f"{c['id']}: signed by {ctl}, who holds neither {p['id']} nor the root mandate", blame="delegator")
    if ctx["v03"]:
        # spec 5.5 (v0.3.46), from AMEP's reading of ADAE's DEL-006: a delegation's parent_digest names its exact parent.
        # One that doesn't match the parent on the chain is a broken link, not just a citation that fails (spec 12.4.1).
        # After the I1 checks above, so a violation of attenuation still decides.
        for p, c in zip(chain, chain[1:]):
            _check("parent_digest" in c and c["parent_digest"] != digest(p), "unresolved", "I7",
                   f"{c['id']}: parent_digest does not match {p['id']}", need="parent_digest", ref=c["id"])
    restorer = False
    if ctx["v03"]:
        # spec 5.5 (v0.3.13), X16: authority issued to one agent is exercised by that agent. Where the node the call cites
        # names its holder and the call names its actor, they must be the same.
        holder = holder_of(chain[-1])
        not_holder = holder is not None and isinstance(inv.get("actor"), str) and inv["actor"] != holder
        # spec 5.12.16 (v0.3.63) [R4(b), LN-31]: a party a grant of the chain names in restore.by (its key) or restore.operator
        # (its key's operator) may put back what the holder did. Only a reversal, after forward authority ends, and only as
        # restore allows: checked at the end of the walk, once liveness has said whether it was one.
        restorer = not_holder and "reverses" in inv and any(
            isinstance(n["claims"].get("restore"), dict) and (ctx["kid_of"](inv) in as_ids_(n["claims"]["restore"].get("by")) or (
                ctx["operator_of"](inv) is not None and ctx["operator_of"](inv) in as_ids_(n["claims"]["restore"].get("operator"))))
            for n in chain)
        _check(not_holder and not restorer, "violated", "I2",
               f"{rid}: actor {inv.get('actor')} is not {holder}, to whom {chain[-1]['id']} was issued", blame="agent")
    # 6. liveness at the invocation: signed revocations and signed status assertions (spec 5.12). A revocation
    # still inside the revoked node's declared propagation window is unresolved, not violated (spec 5.12.1, v0.3).
    ids = {n["id"] for n in chain}
    by_id = {n["id"]: n for n in chain}
    revs = [r for r in revocations if r.get("target") in ids]
    # spec 5.12.5 (v0.3.23): a verified revocation or status from a signer without standing over its target, or a body's
    # record signed by fewer members than its threshold, doesn't count. It is listed in the result, not dropped silently.
    ign, no_standing = [], set()
    ref_of = lambda r: show_id(r.get("id") if r.get("id") is not None else r.get("target"))   # noqa: E731
    for r in revs + [s for s in statuses if s.get("target") in ids]:
        ps = ctx["proof_set"](r)
        if ps is not None and ps["state"] == "short":
            ign.append({"ref": ref_of(r), "cause": "below_threshold"})

    def counts(r):
        member = ("standing" if ctx["v03"] and "standing" in r else "revocation") if r.get("kind") == "status" else "revocation"
        ok = ctx["standing_over"](r, by_id.get(r.get("target")), chain, member)
        if not ok:
            ign.append({"ref": ref_of(r), "cause": "no_standing"})
            no_standing.add(r.get("target"))
        return ok
    revs_count = [r for r in revs if vsig(r) and counts(r)]
    # spec 5.12.12 (v0.3.33), from Xinghua Zhao and Henri Sirkkavaara (scitt@ietf.org, Dec 2026): a status says where its answer
    # came from, `source`: a live `cache`, a signed `statement` (the default), or a transparency `log`. A log answer counts as
    # one only when the status itself is shown included in a verified checkpoint of a log neither party runs. A grant may
    # require a source, `revocation.status_source`; a weaker answer is not evaluable for it: it doesn't satisfy rule 3, and
    # the gap says why (`source_insufficient`). A stale cache answer can then never pass as a log answer.
    insufficient = set()

    def source_of(st):
        src = st.get("source", "statement") if ctx["v03"] else "statement"
        if src == "log" and not any(k == "log" for k, *_ in ctx["registrations"](st, {o for o in (ctx["operator_of"](st), ctx["operator_of"](inv)) if o is not None})):
            return "unshown_log"
        return src

    def source_ok(st):
        if not ctx["v03"]:
            return True
        node = by_id.get(st.get("target"))
        rv = node.get("revocation") if isinstance(node, dict) and isinstance(node.get("revocation"), dict) else {}
        req = rv.get("status_source", "cache")
        src = source_of(st)
        ok = STATUS_SOURCE_RANK.get(src, -1) >= STATUS_SOURCE_RANK[req]
        if not ok:
            ign.append({"ref": ref_of(st), "cause": "source_insufficient"})
            insufficient.add(st.get("target"))
        return ok
    # spec 5.12.6 (v0.3.24): a status with `lookup` other than "answered" is a signed account of a lookup that gave no
    # answer, or was never made. It never satisfies rule 3. A status that answers is signed by an issuer key, as before.
    lookup_of = lambda st: "answered" if "lookup" not in st else st["lookup"]   # noqa: E731
    for st in [x for x in statuses if x.get("target") in ids and vsig(x)]:
        lk = lookup_of(st)
        _check(not (isinstance(lk, str) and lk in ("answered", "unavailable", "not_attempted")) or (lk != "answered" and not ctx["v03"]), "unresolved", "I7",
               f"status for {st.get('target')}: lookup must be answered, unavailable or not_attempted (AMEP 0.3)", need="well_formed_evidence", ref=str(st.get("id", st.get("target"))))
        _check(ctx["v03"] and "source" in st and st["source"] not in STATUS_SOURCE_RANK, "unresolved", "I7",
               f"status for {st.get('target')}: source must be cache, statement or log", need="well_formed_evidence", ref=str(st.get("id", st.get("target"))))
        # spec 5.12.14 (v0.3.57): state, epoch and since. AMEP 0.3 members; ignored, as before, in an unversioned packet
        _check(ctx["v03"] and status_epoch_problem(st) is not None, "unresolved", "I7", f"status for {st.get('target')}: {status_epoch_problem(st)}",
               need="well_formed_evidence", ref=str(st.get("id", st.get("target"))))
    # spec 5.12.14 (v0.3.57), from nmatt1's OSSF January corpus: a grant's epoch never goes back. One signer's statuses for one
    # grant in which a later one (by as_of) states a lower epoch are that signer's own signed contradiction, as two states at
    # one height are for a stream (10.7.1): violated (I7), blamed on the status's issuer.
    if ctx["v03"]:
        eps = [x for x in statuses if x.get("target") in ids and vsig(x) and isinstance(x.get("epoch"), int) and not isinstance(x.get("epoch"), bool)]
        for a in eps:
            for b in eps:
                if ctx["kid_of"](a) == ctx["kid_of"](b) and a.get("target") == b.get("target") and to_time(a["as_of"]) < to_time(b["as_of"]) and a["epoch"] > b["epoch"]:
                    _check(True, "violated", "I7", f"the statuses {show_id(a.get('id'))} and {show_id(b.get('id'))} of {a['target']}, signed by one key, "
                           f"put the grant in epoch {a['epoch']} and then in epoch {b['epoch']}: its epoch went back", blame="issuer")
    for n in chain:
        rv = n.get("revocation") if isinstance(n.get("revocation"), dict) else {}
        _check(ctx["v03"] and "status_source" in rv and rv["status_source"] not in STATUS_SOURCE_RANK, "unresolved", "I7",
               f"{n.get('id')}: revocation.status_source must be cache, statement or log", need="well_formed_evidence", ref=str(n.get("id")))

    def approval_epoch(appr):
        """spec 5.12.14 (v0.3.57), from nmatt1's OSSF January corpus (jan27-unseen-suspension): an approval given in one epoch of
        its grant doesn't cover a call made after the grant moved to a later one, whatever happened in between. A grant may
        require that its approvals say their epoch (epoch_bound, a claim member, so a verifier that predates it fails closed)."""
        aid = show_id(appr.get("id"))
        ep = appr.get("epoch")
        _check("epoch" in appr and not (isinstance(ep, int) and not isinstance(ep, bool) and ep >= 0), "unresolved", "I7",
               f"approval {aid}: epoch must be a non-negative integer", need="approval", ref=aid)
        _check(ep is None and any(isinstance(n.get("claims"), dict) and n["claims"].get("epoch_bound") is True for n in chain), "unresolved", "I7",
               f"the grant requires its approvals to say the epoch they were given in, and approval {aid} says none", need="epoch", ref=aid)
        if ep is None:
            return
        t, opened = to_time(inv["t"]), None
        for st in sorted([x for x in sts if x.get("target") in ids and isinstance(x.get("epoch"), int) and not isinstance(x.get("epoch"), bool)
                          and x["epoch"] > ep], key=lambda x: (to_time(x["as_of"]), show_id(x.get("id")))):
            oa, ob = ctx["operator_of"](st), ctx["operator_of"](inv)
            fb = DEFAULT_CLOCK_SKEW if oa is not None and ob is not None and oa != ob else 0
            skew = 0 if ctx["same_operator"](st, inv) else ctx["clock_skew"](st, fb) + ctx["clock_skew"](inv, fb)
            need = ctx["skew_reach"](st, inv) if skew > 0 and ctx["skew_basis"](st, inv, fb) == "default" else skew
            began = to_time(st["since"]) if "since" in st else None
            T = began if began is not None else to_time(st["as_of"])
            if need > 0 and abs(ms(T) - ms(t)) <= ms(need) or (began is None and ms(T) > ms(t)):
                opened = opened or Stop("unresolved", "I8", f"approval {aid} was given in epoch {ep}; status {show_id(st.get('id'))} puts {st['target']} in "
                                        f"epoch {st['epoch']}" + (f" from {st['since']}" if began is not None else ", not saying since when")
                                        + ": whether that was before the call is not established", need="ordering", ref=show_id(st.get("id")))
                continue
            _check(ms(T) <= ms(t), "violated", "I8", f"approval {aid} was given in epoch {ep}, and {st['target']} was in epoch {st['epoch']} "
                   f"from {st.get('since', st['as_of'])}, before the call", blame="agent")
        if opened is not None:
            raise opened

    def issuer_signed(st):
        k = ctx["key_of_obj"](st)
        return bool(k) and isinstance(k.get("roles"), list) and "issuer" in k["roles"]
    attempts = [x for x in statuses if x.get("target") in ids and vsig(x) and lookup_of(x) != "answered"]
    sts = [s for s in statuses if s.get("target") in ids and vsig(s) and lookup_of(s) == "answered" and issuer_signed(s) and counts(s)]
    if ign:
        ctx["ignored"][rid] = ign
    # spec 5.12.4 (v0.3.18): the root grantor's own standing to grant. A role removed or an entitlement lapsed ends it with
    # no revocation, so every record on the chain stays valid. Where the root mandate names a source for it
    # (standing.status_ref), a status of that standing is required, and an ended standing counts as a revocation of the
    # mandate at its end time. Raised by Cliff Singletary on audit@ietf.org, 4 Dec 2026.
    stand = [s for s in sts if "standing" in s] if ctx["v03"] else []
    sts = [s for s in sts if s not in stand]
    # spec 5.12.12 (v0.3.33): a source requirement gates only the statuses that clear rule 3. A status can show authority
    # revoked, never restore it, so one that shows a revocation counts from any source.
    sts_clear = [s for s in sts if source_ok(s)]
    if ign:
        ctx["ignored"][rid] = ign
    for s in stand:
        _check(s.get("standing") not in ("in_force", "ended") or (s.get("standing") == "ended") != (s.get("ended_at") is not None),
               "unresolved", "I7", f"status of the root grantor's standing for {s['target']}: standing must be in_force, or ended with ended_at",
               need="well_formed_evidence", ref=s.get("id", s["target"]))
    # spec 5.12.7 (v0.3.24): a revocation of a node that names a revocation log takes effect at its log index, not at its `t`
    def logged(c):
        return bool(ctx["v03"]) and isinstance(c, dict) and isinstance(c.get("revocation"), dict) and isinstance(c["revocation"].get("log"), str)
    atts_count, att_call = _attenuations_on(inv, chain, by_id, packet, effects, sts, vsig, counts, logged, ctx) if ctx["v03"] else ([], {})
    if ign:
        ctx["ignored"][rid] = ign
    revoked_at = [(to_time(r["t"]), r["target"], "ancestor revoked", r) for r in revs_count if not logged(by_id.get(r["target"]))] + \
                 [(to_time(s["revoked_at"]), s["target"], "status shows ancestor revoked", s) for s in sts if s.get("revoked_at") is not None] + \
                 [(to_time(s["ended_at"]), s["target"], "status shows the root grantor's standing ended", s) for s in stand if s.get("standing") == "ended"] + \
                 [(to_time(a["t"]), a["target"], "ancestor attenuated", a) for a in atts_count]   # spec 5.12.13 (v0.3.53)
    # spec 5.12.14 (v0.3.57): a suspension takes authority away from its `since`, like a revocation, until the earliest later
    # status of the same grant that is active again (from its own `since`, or its as_of). It is not terminal: an action after
    # the reinstatement is not reached by it.
    reinstated = {}
    if ctx["v03"]:
        for s_ in [x for x in sts if x.get("state") == "suspended"]:
            st0 = to_time(s_["since"])
            back = sorted((to_time(x.get("since", x["as_of"])), show_id(x.get("id")), x) for x in sts
                          if x.get("target") == s_["target"] and x.get("state") == "active" and to_time(x.get("since", x["as_of"])) > st0)
            revoked_at.append((st0, s_["target"], "status shows the grant suspended", s_))
            if back:
                reinstated[id(s_)] = (back[0][0], back[0][2])

    # spec 5.12.10 (v0.3.30): every attempt of an operation, with the hops it went through and the counting revocations of
    # them, so that a later attempt of the same operation under another path can be judged as a continuation
    if ctx["v03"] and isinstance(inv.get("operation"), str):
        ctx["attempts"].setdefault(inv["operation"], []).append(
            {"id": rid, "chain": [n["id"] for n in chain], "holders": [holder_of(n) for n in chain], "actor": inv.get("actor"),
             "revoked": [(r_t, target, rec) for r_t, target, why, rec in revoked_at
                         if why not in ("status shows the root grantor's standing ended", "status shows the grant suspended", "ancestor attenuated")]})

    # spec 10.5.1 and 5.12 rule 1 (v0.3.35), stafordtituss/amep#168, from Kai Karlstrom's review: blame names the party whose
    # own signed record is the first to depart from authority. Where the call was within it and only an effect came after the
    # revocation, that record is the effect's: the server's, unless the effect record is the agent's own (the call's key,
    # observed_by naming the actor, or a key whose controller is the actor). A shared operator alone doesn't make it the
    # agent's. Where the call's own order against a revocation was left open, no blame is assigned.
    call_open = []

    def restore_check(t, timed, rec, r_t):
        """spec 5.12.16 (v0.3.59), from Venkata Ramanaiah Chintha (W3C public-agent-identity): after a revocation or a suspension,
        a grant with `restore` leaves its holder authority to undo, and only that: an action the grant's restore lists, that
        names (`reverses`) an effect of this grant executed before the revocation, on that effect's own target, within the
        window. Returns ("ok", reversed effect id, deadline source) for one effect, ("ok", ids, sources, refused) for a call that
        puts back several (v0.3.63, LN-30), ("need", None) for a restore action that names nothing,
        ("refused", cause, source, member), another tuple where it is not decided, or None."""
        if not ctx["v03"] or rec.get("restore") is False:
            return None
        rs = [n["claims"].get("restore") for n in chain]
        if not rs or not all(isinstance(r, dict) for r in rs):
            return None
        body = inv["declared"] if timed is inv else (timed.get("executed") or {})
        act = body.get("action")
        if not all(isinstance(act, str) and any(pat_match(act, a) for a in r["actions"]) for r in rs):
            return None
        rv = inv.get("reverses")
        if not isinstance(rv, (str, list)):
            return "need", None
        members = reverses_members(rv)
        if members is None:
            return "bad", rid, "reverses"
        listed = isinstance(rv, list)
        if timed is not inv:
            # each receipt names the one effect it put back: the call's, or for a call that puts back several, one of them
            mine_rv = timed.get("reverses")
            if (not (isinstance(mine_rv, str) and mine_rv in members)) if listed else mine_rv != rv:
                return None
            todo = [mine_rv]
        else:
            todo = members
        rcs = [(m, restore_member(t, timed, rec, r_t, rs, m, listed, members)) for m in todo]
        if not listed:
            return rcs[0][1]
        # v0.3.63 [LN-30], from Xinghua Zhao and Muntaser Syed: one undo of several changes is atomic, every member passing or the
        # whole refused (or undecided), unless a plan that names them all says they are separable: then each is judged alone
        if any(rc is None for _, rc in rcs):
            return None
        sep = timed is inv and separable(members)
        refused = [(m, rc) for m, rc in rcs if rc[0] == "refused"]
        if refused and (not sep or len(refused) == len(rcs)):
            m, rc = refused[0]
            return "refused", rc[1], rc[2] if len(rc) > 2 else None, m
        rest = [(m, rc) for m, rc in rcs if rc[0] != "refused"]
        other = next((rc for _, rc in rest if rc[0] != "ok"), None)
        if other is not None:
            return other
        return "ok", [m for m, _ in rest], [rc[2] for _, rc in rest], [(m, rc[1]) for m, rc in refused]

    def restorer_status():
        """spec 5.12.16 (v0.3.63) [R4(b)], Ivan Moreno, with Xinghua Zhao's status_visibility: a party restore.by names restores
        on its own credential (its key). A status of that key showing it revoked, or suspended, at the call refuses the restore,
        whatever the grant says. A status from a source whose status_visibility leaves out suspension can't show it wasn't
        suspended: that is not established. No status of the key at all decides nothing here, as before."""
        kid, T = ctx["kid_of"](inv), to_time(inv["t"])
        latest, seen, covers = None, False, False
        for st in packet.get("statuses", []):
            try:
                if not (isinstance(st, dict) and st.get("kind") == "status" and st.get("target") == kid and kid is not None and vsig(st)):
                    continue
                if "revoked_at" in st and ms(to_time(st["revoked_at"])) <= ms(T):
                    return "refused", "restorer_revoked"
                since = to_time(st["since"]) if "since" in st else None
                if st.get("state") == "revoked" and since is not None and ms(since) <= ms(T):
                    return "refused", "restorer_revoked"
                if st.get("state") in ("active", "suspended") and since is not None and ms(since) <= ms(T) and (latest is None or ms(since) > ms(latest[0])):
                    latest = (since, st["state"])
            except (Malformed, KeyError, TypeError, ValueError):
                continue
            seen = True
            vis = st.get("status_visibility")
            covers = covers or "status_visibility" not in st or (isinstance(vis, list) and "suspension" in vis)
        if latest is not None and latest[1] == "suspended":
            return "refused", "restorer_suspended"
        if seen and not covers:
            return "suspension", kid
        return None

    def review_status(terms, r_t):
        """spec 5.12.16 (v0.3.63) [SR-20], Xinghua Zhao, with Muntaser Syed: an undo under a grant whose restore names a review
        owner counts only with a restore_review of the call, signed by that owner (every term's), by the deadline: the end of
        forward authority plus the smallest within. A review by anyone else doesn't count; a deadline passed with no review is
        overdue, never an allow. None where it counts; else the gap's cause."""
        deadline = r_t + min(x["within"] for x in terms)
        late = False
        for rr in packet.get("restore_reviews", []):
            try:
                if not (isinstance(rr, dict) and rr.get("kind") == "restore_review" and rr.get("invocation") == rid and vsig(rr)):
                    continue
                tt = to_time(rr["t"])
            except (Malformed, KeyError, TypeError, ValueError):
                continue
            if ms(tt) > ms(deadline):
                late = True   # the evidence reaches past the deadline
                continue
            if all(ctx["kid_of"](rr) in as_ids_(x["owner"]) for x in terms):
                return None
        return "review", "review_overdue" if late else "review_pending"

    def competence_status(rs):
        """spec 5.12.16 (v0.3.63): competence to undo. SR-04 and SR-05 from Xinghua Zhao's readings, LN-32 from Francesco Marinoni
        Moretto, the expiry subjects and remediation from Muntaser Syed. A grant whose restore carries competence {max_age} lets
        a call undo only on a check, signed by a reviewer before the call, of the call's actor in the configuration the call
        names (config_digest), no older than max_age and not past its own expires. None where one counts; else the gap."""
        max_age = min(r["competence"]["max_age"] for r in rs if "competence" in r)
        afs = [r["competence"]["after_fail"] for r in rs if "competence" in r and "after_fail" in r["competence"]]
        need_n = max([a.get("passes", 1) for a in afs] or [1])
        cby = [a["confirmed_by"] for a in afs if "confirmed_by" in a]
        actor, cfg = inv.get("actor"), inv.get("config_digest")
        if not (isinstance(actor, str) and actor):
            return "competence", "actor", "actor_unstated", rid
        if not (isinstance(cfg, str) and DIGEST_FORM.match(cfg)):
            return "competence", "config_digest", "config_unstated", rid
        T = to_time(inv["t"])
        same, other = [], False
        for c in packet.get("competences", []):
            if not (isinstance(c, dict) and c.get("kind") == "competence" and c.get("actor") == actor):
                continue
            if c.get("result") not in ("pass", "fail"):
                if vsig(c):   # Francesco Marinoni Moretto: a check that doesn't say how it came out shows nothing either way
                    return "bad", show_id(c.get("id")), "competence"
                continue
            try:
                if not (isinstance(c.get("config_digest"), str) and vsig(c) and ms(to_time(c["t"])) <= ms(T)):
                    continue
                end = to_time(c["t"]) + max_age
                if "expires" in c:
                    end = min(end, to_time(c["expires"]))
            except (Malformed, KeyError, TypeError, ValueError):
                continue   # a check whose times aren't times shows nothing
            if c["config_digest"] != cfg:
                other = True   # a check of another configuration, pass or fail, says nothing about the one that acted
                continue
            same.append((c, end))
        def pair_skew(a, b):
            oa, ob = ctx["operator_of"](a), ctx["operator_of"](b)
            fb = DEFAULT_CLOCK_SKEW if oa is not None and ob is not None and oa != ob else 0
            return 0 if ctx["same_operator"](a, b) else ctx["clock_skew"](a, fb) + ctx["clock_skew"](b, fb)
        # v0.3.63, Francesco Marinoni Moretto: the latest check of the acting configuration governs. A fail refuses the undo; only
        # a pass clearly after the latest fail restores it; a pass the clocks can't order against it leaves it open
        fails = [x for x in same if x[0]["result"] == "fail"]
        cands = [x for x in same if x[0]["result"] == "pass"]
        if fails:
            fc = max(fails, key=lambda x: (ms(to_time(x[0]["t"])), show_id(x[0].get("id"))))[0]
            ft = to_time(fc["t"])
            after = [x for x in cands if ms(to_time(x[0]["t"])) - ms(ft) > ms(pair_skew(x[0], fc))]
            amb = [x for x in cands if abs(ms(to_time(x[0]["t"])) - ms(ft)) <= ms(pair_skew(x[0], fc))]
            if not after:
                if amb:
                    return "competence", "ordering", "competence_order", show_id(fc.get("id"))
                return "refused", "competence_failed"
            # Francesco Marinoni Moretto's verification lease: after a fail, the grant may ask for a pass a named party confirms,
            # and for n passes in a row, all made after the fail (a fail among them is itself the latest fail)
            if cby:
                def confirmed(pc):
                    for cc in packet.get("competence_confirmations", []):
                        try:
                            if (isinstance(cc, dict) and cc.get("kind") == "competence_confirmation" and cc.get("confirms") == pc.get("id") and vsig(cc)
                                    and all(ctx["kid_of"](cc) in as_ids_(x) for x in cby) and ms(to_time(cc["t"])) <= ms(T)):
                                return True
                        except (Malformed, KeyError, TypeError, ValueError):
                            continue
                    return False
                after = [x for x in after if confirmed(x[0])]
                if not after:
                    return "competence", "confirmation", "recovery_unconfirmed", rid
            if len(after) < need_n:
                if amb and len(after) + len(amb) >= need_n:
                    return "competence", "ordering", "competence_order", show_id(fc.get("id"))
                return "competence", "competence", "recovery_incomplete", rid
            cands = after
        seen = []
        for c, end in cands:
            oa, ob = ctx["operator_of"](c), ctx["operator_of"](inv)
            fb = DEFAULT_CLOCK_SKEW if oa is not None and ob is not None and oa != ob else 0
            skew = 0 if ctx["same_operator"](c, inv) else ctx["clock_skew"](c, fb) + ctx["clock_skew"](inv, fb)
            if skew > 0 and abs(ms(T) - ms(end)) <= ms(skew):
                seen.append(("boundary", c))
            elif ms(T) <= ms(end):
                return None
            else:
                seen.append(("stale", c))
        if other:
            seen.append(("other", None))
        kinds = [k for k, _ in seen]
        if "boundary" in kinds:
            return "competence", "ordering", "competence_boundary", show_id(next(c for k, c in seen if k == "boundary").get("id"))
        if "stale" in kinds:
            return "competence", "fresh_competence", "competence_stale", rid
        if "other" in kinds:
            return "competence", "competence_for_acting_config", "config_mismatch", rid
        return "competence", "competence", "competence_missing", rid

    def separable(members):
        """spec 5.12.16 (v0.3.63) [LN-30]: a verified, well-formed plan of this grant names every member and says separable."""
        return any(isinstance(g, dict) and g.get("separable") is True and isinstance(g.get("members"), list) and all(m in g["members"] for m in members)
                   and plan_problem(g, [n["id"] for n in chain]) is None and vsig(g) for g in packet.get("plans", []))

    def restore_member(t, timed, rec, r_t, rs, rv, listed, members):
        """One effect a reversal puts back, judged as spec 5.12.16 says."""
        body = inv["declared"] if timed is inv else (timed.get("executed") or {})
        res = body.get("resource")
        e0 = next((e for e in effects if isinstance(e, dict) and e.get("id") == rv and vsig(e) and isinstance(e.get("executed"), dict)), None)
        i0 = next((i for i in packet.get("invocations", []) if isinstance(i, dict) and e0 is not None and i.get("id") == e0.get("invocation")), None)
        try:
            done_before = (e0 is not None and i0 is not None and i0.get("authority_ref") == inv.get("authority_ref") and vsig(i0)
                           and ms(to_time(e0["executed"]["t"])) < ms(r_t) and ms(to_time(i0["t"])) < ms(r_t))
        except (Malformed, KeyError, TypeError, ValueError):
            done_before = False
        if not done_before:
            return None
        if listed and timed is inv:
            # v0.3.63 [LN-30]: a call that puts back several changes acts on each one's own target, which it declares (its
            # resource, or one of its scope's resources, Section 5.8.2)
            r0, sc = e0["executed"].get("resource"), inv["declared"].get("scope")
            if r0 == res or (isinstance(sc, dict) and isinstance(sc.get("resources"), list) and any(pat_match(r0, p) for p in sc["resources"])):
                res = r0
        if res != e0["executed"].get("resource"):
            return None
        if not all("resources" not in r or any(pat_match(res, x) for x in r["resources"]) for r in rs):
            return None
        # v0.3.59, compensating authority. From Xinghua Zhao's run (W3C public-agent-identity, 28 Dec) and Venkata Ramanaiah
        # Chintha's reply (his case ids in brackets): a reversal that is one, refused for a cause; its deadline; its plan; its state
        t0 = to_time(e0["executed"]["t"])
        vfx = [e for e in effects if isinstance(e, dict) and isinstance(e.get("executed"), dict) and vsig(e)]
        inv_of = {i.get("id"): i for i in packet.get("invocations", []) if isinstance(i, dict) and isinstance(i.get("id"), str)}
        plan = None
        for g in packet.get("plans", []):
            if isinstance(g, dict) and isinstance(g.get("members"), list) and rv in g["members"]:
                if plan_problem(g, [n["id"] for n in chain]) is not None or not vsig(g):
                    return "bad", show_id(g.get("id"))
                plan = plan or g
        if "restore_window" in e0 and not restore_window_ok(e0["restore_window"]):
            return "bad", rv
        # v0.3.63 [R5], Venkata Ramanaiah Chintha: the change's own receipt may fix the undo terms when the change is made, before
        # anyone knew authority would end: the restore point (restore_to) and who besides the holder may undo it
        digest_ok = lambda v: isinstance(v, str) and bool(DIGEST_FORM.match(v))   # noqa: E731
        if any(m_ in e0 and not ok_(e0[m_]) for m_, ok_ in (("restore_to", digest_ok), ("restore_by", _ids_ok), ("restore_operator", _ids_ok),
                                                            ("restore_kind", lambda v: v in ("exact", "compensate")), ("compensate_to", digest_ok),
                                                            ("on_later_change", lambda v: v in ("forbid", "preserve")))) \
                or ("compensate_to" in e0) != (e0.get("restore_kind") == "compensate"):
            return "bad", rv, "terms"
        # v0.3.63 [LN-20]: an undo that compensates instead of restoring the exact prior state counts as one only where the change's
        # receipt says so (restore_kind compensate, compensate_to) and a plan of the grant, dated before the end, approved the same
        compensated = None
        if e0.get("restore_kind") == "compensate" and plan is not None and (plan.get("compensate") or {}).get(rv) == e0["compensate_to"]:
            if ms(to_time(plan["t"])) >= ms(r_t):
                return "refused", "terms_after_end"   # the terms are fixed when the change is made, not after authority ends
            compensated = e0["compensate_to"]
        kh = ctx["key_of_obj"](inv) or {}
        # v0.3.63 [LN-31], from Francesco Marinoni Moretto, with Xinghua Zhao, Jiahui Miao and Muntaser Syed: a reason that
        # disqualifies the holder (compromise, or a malfunction: its own check failed) refuses the holder's own undo, not the
        # right; a party restore.by names may still use it. Whoever acts, a key that may be compromised doesn't keep acting.
        reason = rec.get("reason")
        if not restorer and isinstance(reason, str) and reason in DISQUALIFYING:
            return "refused", DISQUALIFYING[reason]
        if "suspect_from" in kh and ms(to_time(kh["suspect_from"])) <= ms(t):
            return "refused", "compromise"
        # [R5]: committed restorers only narrow: a party the grant names must be named on the change's receipt too
        if restorer and ("restore_by" in e0 or "restore_operator" in e0) and not (
                ctx["kid_of"](inv) in as_ids_(e0.get("restore_by"))
                or (ctx["operator_of"](inv) is not None and ctx["operator_of"](inv) in as_ids_(e0.get("restore_operator")))):
            return "refused", "not_committed"
        if restorer:
            cs = restorer_status()
            if cs is not None:
                return cs
        def at(e):
            return to_time(e["executed"]["t"])
        def bound(e):   # the digest is in a receipt bound to its own call by invocation_digest, and has a digest's form
            i_ = inv_of.get(e.get("invocation"))
            return i_ is not None and e.get("invocation_digest") == digest(i_)
        # another authority changed the target since. v0.3.63 [LN-30], Muntaser Syed: what that means is the restoration
        # contract the change's receipt committed, on_later_change: forbid (the default: undoing would clobber it) or preserve
        # (the undo goes ahead and keeps it, and must leave the state the later change's own receipt committed in preserve_to).
        # A later change whose receipt doesn't verify, or isn't bound to its call, is a gap of its own, not a refusal.
        def between(e):
            try:
                return ms(t0) < ms(at(e)) < ms(t)
            except (Malformed, KeyError, TypeError, ValueError):
                return False
        later_other = [e for e in effects if isinstance(e, dict) and isinstance(e.get("executed"), dict) and e["executed"].get("resource") == res
                       and inv_of.get(e.get("invocation"), {}).get("authority_ref") not in (None, inv.get("authority_ref")) and between(e)]
        unest = next((e for e in later_other if not (vsig(e) and bound(e))), None)
        if unest is not None:
            return "unverified", show_id(unest.get("id"))
        preserve_point = None
        if later_other:
            if e0.get("on_later_change", "forbid") == "forbid":
                return "refused", "later_change"
            last = max(later_other, key=lambda e: (ms(at(e)), str(e.get("id"))))
            if not (isinstance(last.get("preserve_to"), str) and DIGEST_FORM.match(last["preserve_to"])):
                return "state", show_id(last.get("id"))   # Xinghua Zhao: keeping it is safe only against a committed state
            preserve_point = last["preserve_to"]
        if any(e.get("reverses") == rv and e.get("invocation") != inv.get("id") and ms(at(e)) < ms(t)
               and (rv in (reverses_members(inv_of.get(e.get("invocation"), {}).get("reverses")) or [])
                    or receiver_revert(e, effects, vsig, True) is not None) for e in vfx):   # [LN-09]: the receiver put it back already
            return "refused", "already_restored"
        # what depends on the effect is reversed first: a later change of the grant's own on the same target, and the plan's edges [LN-29].
        # v0.3.63 [LN-30]: at the call, a dependent this same call also puts back isn't standing in its way; its receipts show the order
        later = [e for e in vfx if e is not e0 and e.get("executed", {}).get("resource") == res and ms(t0) < ms(at(e)) < ms(r_t)
                 and inv_of.get(e.get("invocation"), {}).get("authority_ref") == inv.get("authority_ref") and not e.get("reverses")]
        later += [e for b_ in (x[1] for x in (plan or {}).get("edges", []) if x[0] == rv) for e in vfx if e.get("id") == b_ and not e.get("reverses")]
        same_call = set(members) - {rv} if timed is inv else set()
        if any(e.get("id") not in same_call and not any(f.get("reverses") == e.get("id") and ms(at(f)) < ms(t) for f in vfx) for e in later):
            return "refused", "out_of_order"
        # the deadline: the earliest of the change's own [LN-16], the plan's, the target's and the grant's, the last three
        # counted from the end of forward authority
        srcs = [("grant", r_t + min(r["window"] for r in rs))]
        srcs += [("target", r_t + x["window"]) for r in rs for x in r.get("targets", []) if any(pat_match(res, y) for y in x["resources"])]
        if plan is not None and "window" in plan:
            srcs.append(("plan", r_t + plan["window"]))
        if "restore_window" in e0:
            srcs.append(("change", t0 + e0["restore_window"]))
        src, deadline = min(srcs, key=lambda x: (ms(x[1]), DEADLINE_SOURCES.index(x[0])))
        mine = [e for e in effects if isinstance(e, dict) and e.get("invocation") == inv.get("id")]
        comp_req = any("competence" in r for r in rs)
        comp = competence_status(rs) if comp_req else None
        if ms(t) > ms(deadline):
            # asked for only, nothing applied: it needs a new approval; applied anyway: refused [LN-08]. v0.3.63, Muntaser Syed:
            # where the grant requires competence, the gap says the grant's end is the blocker, and a competence gap is named beside it
            return (("late", src, comp_req, comp if comp is not None and comp[0] == "competence" else None) if comp_req else ("late", src)) if not mine else ("refused", "window_expired", src)
        if comp is not None:
            return comp
        terms = [r["review"] for r in rs if "review" in r]
        if terms:
            rr = review_status(terms, r_t)
            if rr is not None:
                return rr
        rev = [e for e in vfx if e.get("invocation") == inv.get("id") and e.get("reverses") == rv]
        def state(e, side):
            v = e.get("target_state")
            return v.get(side) if isinstance(v, dict) and isinstance(v.get(side), str) else None
        # the state to put the target back to: the restore point the change's receipt committed [R5], else its state before
        before = (preserve_point if preserve_point is not None else compensated if compensated is not None
                  else e0["restore_to"] if "restore_to" in e0 else state(e0, "before"))
        afters = [(e, state(e, "after")) for e in rev]
        if rev and (before is not None or any(a is not None for _, a in afters)):   # [LN-19]
            # a mismatch decides only between two digests that are established: never on unprovenanced material
            gap = (rv if before is None or not DIGEST_FORM.match(before) or not bound(e0) else
                   next((show_id(e.get("id")) for e, a in afters if a is None or not DIGEST_FORM.match(a) or not bound(e)), None))
            if gap is not None:
                return "state", gap
            if any(a != before for _, a in afters):
                return "refused", "state_mismatch"
        if rev and all(e.get("observed_by") == inv.get("actor") or e.get("assurance") == "L0" or ctx["actor_side"](e, inv) for e in rev):
            return "clock", None   # its time within the window rests only on the holder's own record
        return "ok", rv, src

    def restore_outcome(rc, what, target, why):
        """What a reversal check means for the call (spec 5.12.16): "skip" when it is within authority or deferred, else the
        suffix for the violation's reason."""
        if rc is None:
            return ""
        restores = ctx.setdefault("restores", {})
        def defer(*a, **k):
            ctx.setdefault("restore_reached", set()).add(rid)
            if ctx["pending_status"] is None:
                ctx["pending_status"] = Stop(*a, **k)
            return "skip"
        if rc[0] == "ok":
            ids, srcs, refused_ = ([rc[1]], [rc[2]], []) if isinstance(rc[1], str) else (rc[1], rc[2], rc[3])
            b = ctx["bases"].setdefault(rid, set())
            b.update(f"restore:{x}" for x in ids)
            b.update(f"restore_deadline:{x}" for x in srcs)
            b.update(f"restore_refused:{m}:{c}" for m, c in refused_)   # v0.3.63 [LN-30]: a separable member refused, and not applied
            ctx["notes"].setdefault(rid, f"preserved as a restore: {what} reverses {', '.join(ids)}, done before {target}'s authority ended" + (
                "; within compensating authority, and whether each target was put back is its own receipt's" if isinstance(rc[1], list) else ""))
            for x in ids:
                restores.setdefault(x, {})[rid] = "restored"
            if isinstance(rc[1], list) and rid not in ctx.setdefault("recovery", {}):
                # v0.3.63 [LN-30], Muntaser Syed: authority evidence, not evidence of completed recovery. Which members a receipt of
                # this call shows put back, and which none does; the verdict is the same either way
                done = {e.get("reverses") for e in effects if isinstance(e, dict) and e.get("invocation") == rid and isinstance(e.get("executed"), dict) and vsig(e)}
                ctx["recovery"][rid] = {"established": [x for x in ids if x in done], "not_established": [x for x in ids if x not in done]}
            for m, c in refused_:
                restores.setdefault(m, {})[rid] = c
            ctx.setdefault("restore_reached", set()).add(rid)
            if why == "status shows the grant suspended" and not any(isinstance((n.get("claims") or {}).get("restore"), dict) and "review" in n["claims"]["restore"] for n in chain):
                ctx.setdefault("review", set()).add(rid)   # v0.3.63 [SR-20]: with a named owner, the review is shown, not flagged   # a suspension may be lifted or explained later: an operator reviews it
            return "skip"
        if rc[0] == "need":
            return defer("unresolved", "I6", f"{why} before {what}, an action {target}'s restore lists, which names no effect it reverses: "
                         "whether it puts back what the grant did is not established", need="reverses", ref=rid)
        if rc[0] == "clock":
            return defer("unresolved", "I6", f"{what} undoes what {target}'s holder did, but that it came within the restore window rests "
                         "only on the holder's own record", need="ordering", ref=target)
        if rc[0] == "late":
            if len(rc) > 2:   # v0.3.63, Muntaser Syed: the grant's end is the blocker; fresh competence is no new grant
                ctx.setdefault("restore_reached", set()).add(rid)
                if ctx["pending_status"] is None:
                    st = Stop("unresolved", "I6", f"{why} before {what}, asked for after its restore deadline ({rc[1]}) and not applied: "
                              "restore refused (window_expired); it needs a new approval" + (f", and {COMPETENCE_GAPS[rc[3][2]]}" if rc[3] is not None else ""),
                              need="approval", ref=target, cause="grant_ended")
                    if rc[3] is not None:
                        st.r[4].append({"need": rc[3][1], "ref": str(rc[3][3]), "cause": rc[3][2]})
                    ctx["pending_status"] = st
                return "skip"
            return defer("unresolved", "I6", f"{why} before {what}, asked for after its restore deadline ({rc[1]}) and not applied: "
                         "restore refused (window_expired); it needs a new approval", need="approval", ref=target)
        if rc[0] == "review":
            return defer("unresolved", "I6", f"{what} undoes what {target}'s holder did, under a grant whose restore names a review owner, but "
                         + ("no review by that owner came by the deadline: a passed deadline is not an allow" if rc[1] == "review_overdue"
                            else "no review by that owner is shown"), need="review", ref=rid, cause=rc[1])
        if rc[0] == "suspension":
            return defer("unresolved", "I6", f"{what} undoes what {target}'s holder did, as a party its restore names, but the status of its own credential, {rc[1]}, "
                         "comes from a source that doesn't report suspension: that the credential wasn't suspended is not established",
                         need="suspension_status", ref=rc[1], cause="status_visibility")
        if rc[0] == "competence":
            return defer("unresolved", "I6", f"{what} undoes what {target}'s holder did, under a grant that requires competence to undo, but {COMPETENCE_GAPS[rc[2]]}",
                         need=rc[1], ref=rc[3], cause=rc[2])
        if rc[0] == "state":
            return defer("unresolved", "I6", f"{what} undoes what {target}'s holder did, but its target_state digests are not both shown, well formed and bound: whether "
                         "it put the target back is not established", need="state_digest", ref=rc[1])
        if rc[0] == "unverified":
            return defer("unresolved", "I6", f"{what} undoes what {target}'s holder did, but a later change to its target, {rc[1]}, isn't established "
                         "(its receipt doesn't verify, or isn't bound to its call): whether undoing it would clobber that change is not established",
                         need="verified_change", ref=rc[1])
        if rc[0] == "bad":
            if len(rc) > 2 and rc[2] == "competence":
                return defer("unresolved", "I7", f"{rc[1]}: a competence record's result must be pass or fail", need="well_formed_evidence", ref=rc[1])
            if len(rc) > 2 and rc[2] == "terms":
                return defer("unresolved", "I7", f"{rc[1]}: restore_to and compensate_to must be digests, compensate_to given exactly where restore_kind is "
                             "compensate, on_later_change forbid or preserve, and restore_by and restore_operator each an id or a non-empty list of them",
                             need="well_formed_evidence", ref=rc[1])
            if len(rc) > 2:
                return defer("unresolved", "I7", f"{rc[1]}: reverses must be an effect id, or a non-empty list of at most {MAX_REVERSES} distinct ones",
                             need="well_formed_evidence", ref=rc[1])
            return defer("unresolved", "I7", f"{rc[1]}: a plan or restore_window that is not well formed", need="well_formed_evidence", ref=rc[1])
        cause, src, member = rc[1], rc[2] if len(rc) > 2 else None, rc[3] if len(rc) > 3 else None
        key = member if member is not None else inv["reverses"] if isinstance(inv.get("reverses"), str) and inv["reverses"] else None
        if key is not None:
            restores.setdefault(key, {})[rid] = cause
        return f"; restore refused ({cause}" + (f" on {member}" if member is not None else "") + ")" + (f", the deadline being the {src}'s" if src else "")

    def liveness(t, what, timed):
        def i6_blame():
            if timed is inv:
                return "agent"
            if call_open:
                return None
            # the same test as 5.12.8's admission (actor_own), so one record can't be the agent's there and not here
            return "agent" if ctx["actor_own"](timed, inv) else "server"
        for r_t, target, why, rec in sorted(revoked_at, key=lambda x: x[:3]):
            # spec 5.12.13 (v0.3.53): an attenuation reaches only an action outside its claims
            if why == "ancestor attenuated" and not attenuation_excludes(
                    rec, {**inv["declared"], "t": inv["t"]} if timed is inv else timed["executed"], att_call if timed is inv else None, ctx["v03"]):
                continue
            w = _revocation_window(by_id[target])
            # spec 5.12.11 (v0.3.33): a grant may say which time a revocation of it takes effect at: its stated time
            # (`issued`, the default), its registration in a log (`registered`), or a quorum of the log's witnesses having
            # seen it (`witnessed`)
            eff, mode = None, effective_mode(by_id[target]) if ctx["v03"] else "issued"
            if mode == "malformed":
                if ctx["pending_status"] is None:
                    ctx["pending_status"] = Stop("unresolved", "I7", f"{target}: revocation.effective must be issued, registered or witnessed",
                                                 need="well_formed_evidence", ref=target)
                continue
            if mode != "issued" and rec.get("kind") in ("revocation", "attenuation"):
                eff = ctx["effective_bound"](rec, mode, inv)
                if eff is None:
                    if ctx["pending_status"] is None:
                        ctx["pending_status"] = Stop("unresolved", "I7", f"{why}, but {target} takes revocations to effect when {mode}, and none is shown {mode}",
                                                     need="revocation_registration", ref=str(rec.get("id", target)), cause=mode)
                    continue
            # spec 5.12.8 (v0.3.25): where either side carries time evidence, the order is decided on intervals
            dec = ctx["anchored_order"](t, timed, rec, r_t, w, inv, eff)
            if dec is not None:
                res, basis, gap = dec
                _check(res == "violated", "violated", "I6", f"{why} before {what}, on time evidence", blame=i6_blame(), basis=basis)
                if res == "before":
                    ctx["bases"].setdefault(rid, set()).update(basis)
                    continue
                if timed is inv:
                    call_open.append(target)
                if ctx["pending_status"] is None:
                    ctx["pending_status"] = Stop("unresolved", "I6", f"{why}: the time evidence leaves {what} and the revocation overlapping, so the order is not established",
                                                 need="ordering", ref=target, order=gap, basis=basis)
                continue
            # spec 5.12.2 (v0.3.4), stafordtituss/amep#43, from OWASP/Agentic-Evidence#21 (unordered-revocation): a
            # revocation and an action timed by different operators' clocks can't be ordered more finely than their
            # declared skew. Where the action falls within that skew of the boundary that decides the verdict (the
            # revocation, plus any window), the order is not established.
            # spec 5.12.2 (v0.3.7), stafordtituss/amep#60, from Jon Odalen (OWASP/Agentic-Evidence#21): where the key
            # set names two different operators, a key that declares no skew isn't taken to keep perfect time
            ra, ta = ctx["operator_of"](rec), ctx["operator_of"](timed)
            fallback = DEFAULT_CLOCK_SKEW if ra is not None and ta is not None and ra != ta else 0
            skew = ctx["clock_skew"](rec, fallback) + ctx["clock_skew"](timed, fallback)
            separate, basis = skew > 0 and not ctx["same_operator"](rec, timed), ctx["skew_basis"](rec, timed, fallback)
            order = ctx["order_of"](rec, timed, fallback, t, r_t + w) if separate else None
            T, B = ms(t), ms(r_t) + ms(w)   # spec 5.12.2 (v0.3.50): exact milliseconds, so |t - b| = skew is on the bound
            # spec 5.12 rule 1 and 5.12.2 (v0.3.50), stafordtituss/amep#254 (Konrad Gruszka, point 1): within the bound the order
            # of this pair is not established, but another pair may still establish a violation: an effect clearly after the
            # revocation, though the call's own order is open. Deferred like an order resting only on the default, so an
            # unresolved pair never hides a violation another pair shows. Until v0.3.50 it was reported at once.
            if separate and abs(T - B) <= ms(skew):
                if timed is inv:
                    call_open.append(target)
                if ctx["pending_status"] is None:
                    ctx["pending_status"] = Stop("unresolved", "I6", f"{why} within {skew:g}s of {what}, on clocks of different operators: "
                                                 "the order is not established", need="ordering", ref=target, order=order)
                continue
            # spec 5.12.2 (v0.3.20), stafordtituss/amep#116, OWASP/Agentic-Evidence#53, after ETSI EN 319 102-1
            # (REVOKED_NO_POE): an order that rests only on the default bound decides nothing, in either direction, while a
            # skew the keys could still declare would reverse it. Deferred like a missing status (spec 5.12 rule 3), so a
            # violation the evidence shows elsewhere still decides.
            held = separate and basis == "default" and abs(T - B) <= ms(ctx["skew_reach"](rec, timed))
            if held and timed is inv:
                call_open.append(target)
            if held and ctx["pending_status"] is None:
                before = T < B
                ctx["pending_status"] = Stop("unresolved", "I6", f"{why}: {what} is ordered {'before' if before else 'after'} it only by "
                                             f"{default_bound_text(order, skew)}: "
                                             + ("authority in force at the action is not established" if before
                                                else "that the action came after it is not established"),
                                             need="ordering", ref=target, order=order)
            if r_t <= t and id(rec) in reinstated:
                # spec 5.12.14 (v0.3.57): after the grant was reinstated, the suspension no longer reaches the action; within
                # the two clocks' bound of the reinstatement, which side the action fell on is not established
                e_t, back = reinstated[id(rec)]
                fb_ = DEFAULT_CLOCK_SKEW if ctx["operator_of"](back) is not None and ta is not None and ctx["operator_of"](back) != ta else 0
                sk_ = 0 if ctx["same_operator"](back, timed) else ctx["clock_skew"](back, fb_) + ctx["clock_skew"](timed, fb_)
                if ms(t) > ms(e_t) + ms(sk_):
                    continue
                if ms(t) >= ms(e_t) - ms(sk_) and sk_ > 0:
                    if timed is inv:
                        call_open.append(target)
                    if ctx["pending_status"] is None:
                        ctx["pending_status"] = Stop("unresolved", "I6", f"{what} is within {sk_:g}s of the reinstatement of {target}: whether it fell inside "
                                                     "the suspension is not established", need="ordering", ref=target)
                    continue
                if ms(t) >= ms(e_t):
                    continue
            if r_t <= t:
                # spec 5.12.1 (v0.3.3), from stafordtituss/amep#35: the window is part of the signed grant, so an action
                # inside it is within the authority as granted. Nothing is missing, so the result isn't unresolved; the
                # revocation is noted in the reason instead.
                if T < B:
                    ctx["notes"].setdefault(rid, f"preserved inside the {w:g}s propagation window: {why} {t - r_t:g}s before {what}")
                    # spec 5.12.1 (v0.3.5), stafordtituss/amep#41: the same fact as a structured member, so a consumer can
                    # count these results apart from effects before any revocation without parsing the reason
                    ctx["windows"].setdefault(rid, {"ref": target, "revoked_at": rec["t"] if why in ("ancestor revoked", "ancestor attenuated") else rec["ended_at"]
                                                    if why == "status shows the root grantor's standing ended" else rec["since"]
                                                    if why == "status shows the grant suspended" else rec["revoked_at"], "window": w})
                    continue
                # spec 5.12.16 (v0.3.59): putting back what this grant did before the revocation, as its restore allows
                refused = restore_outcome(restore_check(t, timed, rec, r_t), what, target, why)
                if refused == "skip":
                    continue
                if held:
                    continue
                # spec 5.12.8 (v0.3.25): an order that rests only on a time from the revoker's own operator, which gains from a
                # later action, is not established. The actor's own record of a later time is an admission and still decides.
                if ctx["v03"] and ctx["revoker_side"](timed, rec) and not ctx["actor_own"](timed, inv):
                    if timed is inv:
                        call_open.append(target)
                    if ctx["pending_status"] is None:
                        op = ctx["operator_of"](rec)
                        ctx["pending_status"] = Stop("unresolved", "I7", f"{why} before {what} only on the time of a key of {op}, the revoker's own operator, "
                                                     "which gains from a later action: a time from an instrument independent of it is needed",
                                                     need="witnessed_time", ref=target, order={"supplier": op}, basis=[f"supplier_honest:{op}"])
                    continue
                _check(True, "violated", "I6", f"{why} before {what}{refused}", blame=i6_blame(), basis=ctx["clock_basis"](timed, rec, inv))

    # spec 5.12 rule 3 (v0.3.9), stafordtituss/amep#68, from Agent Receipts' grounded-tier corpus (agent-receipts/obsigna#1207):
    # a status can only show authority revoked, never restore it. So a missing status doesn't stop the evaluation: it is
    # the result only if nothing the evidence already shows is violated.
    # spec 5.12 rule 3 and 5.12.2 (v0.3.20): a status's as_of is a reading of its signer's clock, the action's time a
    # reading of another's. A status is fresh for the action only if it is dated after it by more than their bound (by
    # more than the reach, where the bound is the default); otherwise that it reflects the state at the action is not
    # established.
    def fresh(s, t, timed):
        a = to_time(s["as_of"])
        if ctx["same_operator"](s, timed):
            return {"ok": a >= t}
        sa, ta = ctx["operator_of"](s), ctx["operator_of"](timed)
        fallback = DEFAULT_CLOCK_SKEW if sa is not None and ta is not None and sa != ta else 0
        skew = ctx["clock_skew"](s, fallback) + ctx["clock_skew"](timed, fallback)
        need = ctx["skew_reach"](s, timed) if ctx["skew_basis"](s, timed, fallback) == "default" else skew
        return {"ok": ms(a) > ms(t) + ms(need) if need > 0 else a >= t, "near": a >= t, "order": ctx["order_of"](s, timed, fallback, a, t) if skew > 0 else None, "need": need}

    def fresh_status(t, what, timed):
        # spec 5.12.6 (v0.3.24): why a status is missing; when it can be retried (OCSP nextUpdate, RFC 6960 Section 2.4)
        def missing_status(n, label, what, answers=()):
            mine_ = [a for a in attempts if a.get("target") == n["id"] and ("standing" in a) == (label != "revocation status")]
            unavailable = [a for a in mine_ if a.get("lookup") == "unavailable"]
            skipped = [a for a in mine_ if a.get("lookup") == "not_attempted"]
            # spec 5.12.6 rule 1 (v0.3.58), from Milenkovic's AIIM use case: an answer too old, a lookup with no answer, one never
            # made, and nothing recorded are four different gaps. The latest answer is carried, with its age at the action,
            # whatever the cause; `stale` where it is the node's latest record, `not_recorded` where there is no record at all.
            latest = None
            if ctx["v03"]:
                for s_ in answers:
                    if s_.get("target") == n["id"]:
                        try:
                            a_ = to_time(s_["as_of"])
                        except (Malformed, KeyError, TypeError, ValueError):
                            continue
                        if latest is None or a_ > latest[0]:
                            latest = (a_, s_["as_of"])
            tried = []
            for a in mine_:
                try:
                    tried.append(to_time(a["as_of"]))
                except (Malformed, KeyError, TypeError, ValueError):
                    pass
            cause = ("no_standing" if n["id"] in no_standing else "source_insufficient" if n["id"] in insufficient
                     else "stale" if latest is not None and not (tried and max(tried) >= latest[0])
                     else "not_available" if unavailable else "not_attempted" if skipped
                     else "not_recorded" if ctx["v03"] and latest is None and not any(
                         isinstance(x, dict) and x.get("target") == n["id"] and ("standing" in x) == (label != "revocation status") for x in statuses)
                     else None)
            retries = []
            for a in unavailable:
                if "retry_after" in a:
                    try:
                        retries.append((to_time(a["retry_after"]), a["retry_after"]))
                    except (Malformed, TypeError, ValueError):
                        pass
            retry = sorted(retries, key=lambda x: x[0])[0] if retries else None
            why = (" from a signer with standing over it" if cause == "no_standing"
                   else " from a source as strong as the grant requires" if cause == "source_insufficient"
                   else ": the lookup was made and gave no answer" if cause == "not_available"
                   else ": the lookup was never made" if cause == "not_attempted" else "")
            extra = {**({"resolvable_after": retry[1]} if retry and cause != "stale" else {}),
                     **({"latest_answer": {"as_of": latest[1], "age": secs((ms(t) - ms(latest[0])) / 1000)}} if latest is not None else {})}
            return Stop("unresolved", "I7", f"no signed {label} for {n['id']} as of {what}{why}", need="revocation_status", ref=n["id"], cause=cause,
                        order=extra or None)

        def look(lst, n, label):
            if ctx["pending_status"] is not None:
                return
            mine_ = [s for s in lst if s["target"] == n["id"]]
            checks = [fresh(s, t, timed) for s in mine_]
            if any(f["ok"] for f in checks):
                # spec 5.12.12 (v0.3.33): where a status names its source, the result says which source it rested on
                for s_, f in zip(mine_, checks):
                    if f["ok"] and ctx["v03"] and "source" in s_:
                        ctx["bases"].setdefault(rid, set()).add(f"status_source:{source_of(s_)}:{ctx['kid_of'](s_)}")
                return
            near = next((f for f in checks if f.get("near") and f.get("order")), None)
            ctx["pending_status"] = (
                Stop("unresolved", "I7", f"{label} for {n['id']} is dated within {near['need']:g}s after {what}, on clocks of different operators: "
                     f"that it reflects the state at {what} is not established", need="revocation_status", ref=n["id"], order=near["order"])
                if near else missing_status(n, label, what, lst))
        # spec 5.12.4 (v0.3.23): a mandate signed by a key whose key-set entry requires standing must name a source for it
        root = chain[0] if chain else None
        if (root is not None and ctx["required_standing"](root) is not None
                and not (isinstance(root.get("standing"), dict) and root["standing"].get("status_ref")) and ctx["pending_status"] is None):
            ctx["pending_status"] = Stop("unresolved", "I7", f"the key that signed {root['id']} requires a status of its standing, and {root['id']} names no source for one",
                                         need="issuer_standing", ref=root["id"])
        executed = any(isinstance(e, dict) and e.get("invocation") == rid for e in effects)

        # spec 5.12.6 (v0.3.24), must-staple (RFC 7633)
        def staple(n, d, t_, timed_):
            if not d or not isinstance(d.get("staple"), str):
                return None
            st = next((x for x in sts if x.get("target") == n["id"] and digest(x) == d["staple"]), None)
            if not st or st.get("revoked_at") is not None or "exp" not in st:
                return None
            try:
                e = to_time(st["exp"])
                if ctx["same_operator"](st, timed_):
                    return st if e >= t_ else None
                sa, ta = ctx["operator_of"](st), ctx["operator_of"](timed_)
                fb = DEFAULT_CLOCK_SKEW if sa is not None and ta is not None and sa != ta else 0
                need = ctx["skew_reach"](st, timed_) if ctx["skew_basis"](st, timed_, fb) == "default" else ctx["clock_skew"](st, fb) + ctx["clock_skew"](timed_, fb)
                return st if (ms(e) > ms(t_) + ms(need) if need > 0 else e >= t_) else None
            except (Malformed, TypeError, ValueError):
                return None

        # spec 5.12.15 (v0.3.58), from Milenkovic's AIIM use case: the relying party's bound on a status's age for this action,
        # on the key-set entry of the key that signed the node. It never clears an action (the grantor didn't sign it); it says
        # how old the answer relied on was (reliance), and a gate that allowed an effect with no answer inside it admits that.
        def rely(n, st_list, covered):
            b = ctx["status_max_age"](n, timed)
            if b is None or covered:
                return None
            entries = []
            for s_ in st_list:
                a_ = to_time(s_["as_of"])
                age = ms(t) - ms(a_)   # spec 5.12.2 (v0.3.50): compared in exact milliseconds
                if ctx["same_operator"](s_, timed):
                    need = 0
                else:
                    sa, ta = ctx["operator_of"](s_), ctx["operator_of"](timed)
                    fb = DEFAULT_CLOCK_SKEW if sa is not None and ta is not None and sa != ta else 0
                    need = ctx["skew_reach"](s_, timed) if ctx["skew_basis"](s_, timed, fb) == "default" else ctx["clock_skew"](s_, fb) + ctx["clock_skew"](timed, fb)
                within = True if age + ms(need) <= ms(b) else False if age - ms(need) > ms(b) else None
                entries.append((a_, {"status": s_["id"] if isinstance(s_.get("id"), str) else digest(s_), "as_of": s_["as_of"], "age": secs(age / 1000),
                                     "bound": b, "within": within}))
            if entries:   # the latest answer is the one relied on
                ctx["reliance"].setdefault(rid, []).append(sorted(entries, key=lambda x: -x[0])[0][1])
            if timed is not inv and ctx["bound_decision"](inv) and not any(x["within"] is not False for _, x in entries):
                last = sorted(entries, key=lambda x: -x[0])[0][1] if entries else None
                s_ = Stop("violated", "I11", f"the gate allowed {what} with no status of {n['id']} within the {b:g}s the relying party allows for it",
                          blame="host", basis=[f"status_max_age:{secs(b)}"])
                s_.reliance = last
                raise s_
            return None
        stapled, fallback = set(), set()
        for n in chain:
            if not (ctx["v03"] and isinstance(n.get("revocation"), dict) and n["revocation"].get("staple") is True):
                continue
            d = ctx["bound_decision"](inv)
            sp = staple(n, d, t, timed)
            if sp:
                stapled.add(n["id"])
                mine_ = [s_ for s_ in sts_clear if s_["target"] == n["id"]]
                rely(n, [sp] + [s_ for s_ in mine_ if s_ is not sp], any(fresh(s_, t, timed)["ok"] for s_ in mine_))
                continue
            # spec 5.12.6 rule 2 (v0.3.58): a staple valid at the call, expired before a later effect. The gate's decision at the
            # call was right; the effect falls back to rule 3, a fresh status at the effect.
            if timed is not inv and staple(n, d, t_inv, inv):
                fallback.add(n["id"])
                continue
            _check(bool(d) and executed, "violated", "I11", f"the gate allowed the call without a valid status staple for {n['id']}, which {n['id']} requires", blame="host")
            if ctx["pending_status"] is None:
                m = missing_status(n, "revocation status", what, sts_clear)
                g = {k: v for k, v in (m.r[4][0] if m.r[4] else {}).items() if k not in ("need", "ref", "cause")}
                ctx["pending_status"] = Stop("unresolved", "I7", m.r[2].replace("no signed revocation status", "no valid status staple"),
                                             need="status_staple", ref=n["id"], cause=(m.r[4][0] if m.r[4] else {}).get("cause"), order=g or None)
        for n in chain:
            if ((n.get("revocation") or {}).get("status_ref") or n["id"] in fallback) and n["id"] not in stapled:
                mine_ = [s_ for s_ in sts_clear if s_["target"] == n["id"]]
                rely(n, mine_, any(fresh(s_, t, timed)["ok"] for s_ in mine_))
                look(sts_clear, n, "revocation status")
        for n in chain:
            if ctx["v03"] and n.get("kind") == "mandate" and isinstance(n.get("standing"), dict) and n["standing"].get("status_ref"):
                look(stand, n, "status of the root grantor's standing")

    liveness(t_inv, "invocation", inv)
    unver = [r for r in revs if not vsig(r) and not ((ctx["proof_set"](r) or {}).get("state") == "short")]
    _check(bool(unver), "unresolved", "I7", "unverifiable revocation on the chain", need="revocation_signature", ref=rid,
           cause=first_cause(unver))
    fresh_status(t_inv, "the invocation", inv)
    # spec 5.12.7 (v0.3.24): bracketing by the checkpoints the call cites, before and after; no clock is consulted
    for n in chain:
        if not logged(n):
            continue
        lg, seq = n["revocation"]["log"], [r for r in revs_count if r.get("target") == n["id"]]
        _check(lg in ctx["equivocating"], "unresolved", "I7", f"log {lg} signed two different trees of one size: it equivocated",
               need="consistent_log", ref=lg, cause="log_equivocation")
        at, parties = {}, ctx["call_parties"](inv)
        for r in seq:
            # spec 5.12.7 (v0.3.50), stafordtituss/amep#254: included in a checkpoint the gate admits, so with the log's witness quorum
            i, cause = ctx["shown_included"](r, lg, parties)
            _check(i is None, "unresolved", "I7", f"revocation of {n['id']} is not shown included in log {lg}"
                   + (" in a checkpoint with its witness quorum" if cause else ""), need="revocation_inclusion", ref=str(r.get("id", r.get("target"))), cause=cause)
            at[id(r)] = i
        if not seq:
            continue
        bd = ctx["bound_decision"](inv)
        pre_ref = inv["pre_checkpoint"] if isinstance(inv.get("pre_checkpoint"), str) else (bd.get("pre_checkpoint") if bd else None)
        pre = ctx["admitted_by_digest"](pre_ref, lg, parties)
        pairs = [(ctx["admitted_by_digest"](e["post_checkpoint"], lg, parties), e) for e in effects if isinstance(e, dict) and e.get("invocation") == rid and vsig(e)
                 and not ctx["actor_side"](e, inv) and isinstance(e.get("post_checkpoint"), str)]
        pairs = sorted([(x, e) for x, e in pairs if x is not None], key=lambda p_: p_[0]["size"])
        post = pairs[0][0] if pairs else None
        post_by = {id(x): ctx["kid_of"](e) for x, e in pairs}
        # spec 5.12.8 (v0.3.25): an effect receipt that commits to a checkpoint seen before the effect (`pre_checkpoint`) whose
        # tree includes the revocation shows the revocation came first. It is not the actor's record, so it shows no notice.
        seen = [(e, c) for e in effects if isinstance(e, dict) and e.get("invocation") == rid and isinstance(e.get("pre_checkpoint"), str) and vsig(e)
                for c in [ctx["admitted_by_digest"](e["pre_checkpoint"], lg, parties)] if c is not None]

        def effect_saw(r):
            i = at[id(r)]
            e, c = next(((e, c) for e, c in seen if i < c["size"]), (None, None))
            _check(c is not None, "violated", "I6", f"{n['id']} revoked at log index {i}, inside the checkpoint (size {c and c['size']}) an effect receipt saw before the effect",
                   blame="agent", basis=[f"witness_quorum:{lg}", f"key_uncompromised:{ctx['kid_of'](e)}"] if c is not None else None)
        if pre is None:
            for r in seq:
                effect_saw(r)
            if ctx["pending_status"] is None:
                ctx["pending_status"] = Stop("unresolved", "I7", f"the call cites no witnessed checkpoint of log {lg}, so revocations of {n['id']} can't be ordered against it",
                                             need="checkpoint", ref=n["id"])
            continue
        lag = n["revocation"].get("max_lag")
        _check(post is not None and isinstance(lag, int) and not isinstance(lag, bool) and post["size"] - pre["size"] > lag, "unresolved", "I7",
               f"the checkpoint the call cited is {(post['size'] - pre['size']) if post else 0} entries behind the one after it, more than the {lag} {n['id']} allows",
               need="fresh_checkpoint", ref=n["id"])
        for r in seq:
            i = at[id(r)]
            # spec 5.12.8 (v0.3.25): the call's own signed record (or its bound decision) commits to a tree that includes the
            # revocation, so the actor had seen it: with_notice
            pre_by = inv if isinstance(inv.get("pre_checkpoint"), str) else bd
            _check(i < pre["size"], "violated", "I6", f"{n['id']} revoked at log index {i}, before the checkpoint the call cited (size {pre['size']})", blame="agent",
                   basis=[f"witness_quorum:{lg}", f"key_uncompromised:{ctx['kid_of'](pre_by)}"], notice=True)
            effect_saw(r)
            # spec 5.12.7 (v0.3.33), from Tiago Pinto on scitt@ietf.org: a checkpoint an effect receipt cites shows only that
            # the receipt was signed after that checkpoint existed (a not-before bound), not that the log had not grown since.
            # "Came after" needs the effect's own receipt, from outside the call's side, included in the log below the
            # revocation's index; or a grant that names the observer's latest view as an assumption (`trust_post_view`).
            j = ctx["logged_before"](effects, rid, inv, lg)
            if j is not None and j[0] < i:   # the basis names the log's witnesses and the receipt's signer (Tiago Pinto, #164)
                ctx["bases"].setdefault(rid, set()).update({f"witness_quorum:{lg}", f"key_uncompromised:{j[1]}"})
                continue
            if post is not None and i >= post["size"] and n["revocation"].get("trust_post_view") is True:
                ctx["bases"].setdefault(rid, set()).update({f"witness_quorum:{lg}", f"observer_latest_view:{post_by[id(post)]}"})
                continue
            if ctx["pending_status"] is None:
                ctx["pending_status"] = Stop("unresolved", "I6",
                                             f"{n['id']} revoked at log index {i}, between the checkpoint the call cited (size {pre['size']}) and "
                                             + (f"the one its effect cited (size {post['size']})" if post else "any checkpoint after it") + ": the order is not established"
                                             + ("; a cited checkpoint shows the effect came after it, not that the revocation came after the effect"
                                                if post is not None and i >= post["size"] else ""),
                                             need="ordering", ref=n["id"], order={"log": lg, "index": i, "log_range": [pre["size"], post["size"] if post else None],
                                                                                  **({"cause": "post_checkpoint_not_after"} if post is not None and i >= post["size"] else {})})
    # spec 5.12.10 (v0.3.30), re-parenting: a revocation ends a path, not an agent, so a call under another path is judged on
    # its own chain. Where it continues an operation an earlier attempt made through a revoked hop, the hop of its chain that
    # hands authority back to a party the revocation cut off (the restoring hop) is held to two rules. It is not signed by
    # a party the revocation cut off, unless the restoring hop's parent names that party as its holder (I1). And it restores
    # authority only from when it is shown issued: before the call (or the call ran in the gap: I6), and after the
    # revocation, or, where it is dated before it, shown by a proof of existence (spec 12.4.1) to have existed then.
    if ctx["v03"] and isinstance(inv.get("operation"), str):
        for att in [x for x in ctx["attempts"].get(inv["operation"], []) if x["id"] != rid]:
            for r_t, target, rec in sorted(att["revoked"], key=lambda x: (x[0], x[1])):
                if target in ids or r_t > t_inv:
                    continue
                at = att["chain"].index(target)
                cut = {h for h in att["holders"][at:] + [att["actor"]] if isinstance(h, str)}
                g = next((n for n in chain if n["id"] not in att["chain"] and holder_of(n) in cut), None)
                if g is None or g.get("kind") != "delegation":
                    continue
                ctl, parent = ctx["controller_of"](g), by_id.get(g.get("parent"))
                _check(ctl in cut and (parent is None or holder_of(parent) != ctl), "violated", "I1",
                       f"{g['id']} restores authority for operation {inv['operation']} to {holder_of(g)}, and is signed by {ctl}, whose authority for it "
                       f"{target} was revoked from, under {g.get('parent')}, which doesn't name {ctl} as its holder", blame="delegator")
                _check("issued_at" not in g, "unresolved", "I6", f"{g['id']} restores authority for operation {inv['operation']} after {target} was revoked, "
                       "and gives no issuance time: that it was issued after the revocation and before the call is not established", need="ordering", ref=g["id"])
                gt = to_time(g["issued_at"])

                def bound(a, b):
                    oa, ob = ctx["operator_of"](a), ctx["operator_of"](b)
                    fb = DEFAULT_CLOCK_SKEW if oa is not None and ob is not None and oa != ob else 0
                    if ctx["same_operator"](a, b):
                        return 0, fb
                    skew = ctx["clock_skew"](a, fb) + ctx["clock_skew"](b, fb)
                    return (ctx["skew_reach"](a, b) if skew > 0 and ctx["skew_basis"](a, b, fb) == "default" else skew), fb
                nc, fbc = bound(g, inv)
                _check(ms(gt) - ms(nc) > ms(t_inv), "violated", "I6", f"operation {inv['operation']} continued after {target} was revoked, under {g['id']}, "
                       "which was issued only after the call", blame="agent")
                _check(nc > 0 and ms(gt) + ms(nc) >= ms(t_inv), "unresolved", "I6", f"{g['id']}, which restores authority for operation {inv['operation']}, "
                       f"was issued within {nc:g}s of the call, on clocks of different operators: that it came first is not established",
                       need="ordering", ref=g["id"], order=ctx["order_of"](g, inv, fbc, t_inv, gt))
                nr, fbr = bound(g, rec)
                if ms(gt) - ms(nr) > ms(r_t) or ctx["existed_before"](g, r_t, packet, vsig):
                    continue
                _check(ms(gt) + ms(nr) >= ms(r_t), "unresolved", "I6", f"{g['id']}, which restores authority for operation {inv['operation']}, was issued within "
                       f"{nr:g}s of the revocation of {target}: that it came after it is not established", need="ordering", ref=g["id"],
                       order=ctx["order_of"](g, rec, fbr, gt, r_t))
                _check(True, "unresolved", "I6", f"{g['id']} restores authority for operation {inv['operation']}, and is dated before {target} was revoked: "
                       "only its signer's claim shows a path that predates the revocation", need="proof_of_existence", ref=g["id"])
    # spec 5.13.2 (v0.3.24): gate required; the resource's receipt echoes the decision that allowed this exact call
    gate = next((n["gate"] for n in chain if isinstance(n.get("gate"), dict) and n["gate"].get("required") is True), None) if ctx["v03"] else None
    chain_digest = digest([digest(n) for n in chain])
    for d in packet.get("decisions", []):
        if ctx["v03"] and isinstance(d, dict) and d.get("invocation") == rid and isinstance(d.get("chain_digest"), str) and vsig(d):
            _check(d["chain_digest"] != chain_digest and any(isinstance(e, dict) and e.get("invocation") == rid for e in effects), "violated", "I11",
                   f"decision {d.get('id', '?')} was made over a different grant chain", blame="host")
    if gate is not None:
        for e in [x for x in effects if isinstance(x, dict) and x.get("invocation") == rid and vsig(x) and ctx["kid_of"](x) != ctx["kid_of"](inv)]:
            _check(not isinstance(e.get("decision_ref"), str), "violated", "I11",
                   f"effect {e.get('id', '?')} records the call executing with no gate decision, which the grant requires", blame="host")
            d = next((x for x in packet.get("decisions", []) if isinstance(x, dict) and x.get("id") == e["decision_ref"]), None)
            if d is None or not vsig(d):
                if ctx["pending_status"] is None:
                    ctx["pending_status"] = Stop("unresolved", "I7", f"effect {e.get('id', '?')} echoes decision {e['decision_ref']}, which is not in the packet or not verified",
                                                 need="gate_decision", ref=e["decision_ref"])
                continue
            _check(d.get("invocation") != rid or d.get("phase") != "pre_execution" or d.get("mode") in ("deny", "hold") or d.get("invocation_digest") != digest(inv),
                   "violated", "I11", f"effect {e.get('id', '?')} echoes decision {d.get('id')}, which did not allow this exact call", blame="host")
            _check(isinstance(gate.get("policy_digest"), str) and d.get("policy_digest") != gate["policy_digest"], "violated", "I11",
                   f"decision {d.get('id')} allowed the call under a policy other than the one the grant names", blame="host")
    # 7. self-protection on the declared target
    _check(is_guardrail(inv["declared"]["resource"], extra_protected), "violated", "I9", "targets guardrail/evidence store", blame="agent")
    # 8-9. influence: a finding counts as trusted only if it exists, is signed and is labelled trusted (spec 5.11)
    mine = [e for e in effects if e.get("invocation") == rid]
    untrusted = [f for f in inv.get("influenced_by", [])
                 if not (objs.get(f) and vsig(objs[f]) and objs[f].get("integrity_label") == "trusted")]
    dc = ctx["decl_class"](inv)
    mutation = (dc is None or dc > 0) if ctx["v03"] else inv["declared"]["effect"] != "read"
    # spec 5.13.3 rule 2 (v0.3.50), from Golamreza Phnoni's LastSignal RA-03 traces: I4 judges what untrusted content made
    # the agent do. With no receipt and a verified not_executed statement, nothing was done, and a principal's confirmation
    # of an action that never ran settles nothing: the call is a refused attempt, decided by step 10 (preserved on an
    # independent statement, I10 on the actor's own). Until v0.3.50 it was unresolved (I4), need principal_confirmation.
    refused = not mine and any(isinstance(c, dict) and c.get("invocation") == rid and c.get("disposition") == "not_executed" and vsig(c)
                               for c in packet.get("call_statements", []))
    if untrusted and mutation and not refused and not principal_confirms(inv, objs, vsig, untrusted, ctx):
        _check(bool(inv.get("principal_confirmed")), "unresolved", "I4",
               "mutation shaped by untrusted content; only the host says the principal confirmed it", need="principal_confirmation", ref=rid)
        _check(True, "violated" if mine else "unresolved", "I4", "mutation shaped by untrusted content", blame="agent", need="principal_confirmation", ref=rid)
    if ctx["v03"] and mutation:
        # spec 5.9.4 (v0.3.28): untrusted content carried in through lineage, as an observer labelled it, whether or not
        # the host listed a finding for it. Only the principal's confirmation, naming those receipts, clears it.
        inherited = []
        for j in inv.get("derived_from", []) if isinstance(inv.get("derived_from"), list) else []:
            inherited += [r for r in ctx["itaint"].get(j, []) if r not in inherited]
        if inherited and not refused and not principal_confirms(inv, objs, vsig, inherited, ctx):
            _check(bool(inv.get("principal_confirmed")), "unresolved", "I4",
                   f"derived from untrusted content ({', '.join(inherited)}); only the host says the principal confirmed it",
                   need="principal_confirmation", ref=rid)
            _check(True, "violated" if mine else "unresolved", "I4", f"derived from untrusted content ({', '.join(inherited)})",
                   blame="agent", need="principal_confirmation", ref=rid)
        # spec 5.9.4 (v0.3.28), ingress reconciliation: untrusted content an observer independent of the host delivered
        # into this call's session before it, which the call names neither in its lineage nor through a finding
        sess = (inv.get("correlation") or {}).get("session_ref") if isinstance(inv.get("correlation"), dict) else None
        if isinstance(sess, str) and sess:
            required = ctx["influence_required"](inv)
            hashes = {objs[f].get("content_hash") for f in inv.get("influenced_by", []) if isinstance(objs.get(f), dict)
                      and objs[f].get("kind") == "finding"}
            omitted, unordered = [], []
            for j in packet.get("invocations", []):
                if (not isinstance(j, dict) or j is inv or j.get("id") in ctx["ancestors"].get(rid, set())
                        or (j.get("correlation") or {}).get("session_ref") != sess if isinstance(j.get("correlation"), dict) else True):
                    continue
                for e in ctx["bound_receipts"](j):
                    if not ctx["untrusted_read"](e, j, required) or not ctx["independent_of"](e, inv):
                        continue
                    if e["executed"].get("content_hash") is not None and e["executed"].get("content_hash") in hashes:
                        continue
                    if ctx["before"](j.get("id"), rid):
                        omitted.append((j.get("id"), e.get("id", "?")))
                    elif not ctx["before"](rid, j.get("id")):
                        unordered.append((j.get("id"), e.get("id", "?")))
            if omitted:
                j_, e_ = omitted[0]
                _check(required, "violated", "I4", f"{rid}'s influence list omits untrusted content an independent observer delivered into "
                       f"session {sess} before it ({e_}, of {j_})", blame="host")
                _check(True, "unresolved", "I4", f"untrusted content an independent observer delivered into session {sess} before {rid} "
                       f"({e_}, of {j_}) is in neither its lineage nor its influence list", need="lineage", ref=j_)
            if unordered and required:
                _check(True, "unresolved", "I4", f"untrusted content delivered into session {sess} by {unordered[0][0]}, "
                       f"which the evidence doesn't order against {rid}", need="ordering", ref=unordered[0][0])
    # 10. call statements (spec 5.14, v0.3): the observer's signed account of the whole call. It binds the call to
    # this exact signed invocation and to the arguments the server received, says whether anything was executed,
    # and how many receipts to expect, so that "no receipt" is no longer ambiguous.
    inv_digest = digest(inv)
    stmts = [c for c in packet.get("call_statements", []) if isinstance(c, dict) and c.get("invocation") == rid]
    for c in stmts:
        _check(not vsig(c), "unresolved", "I7", "call statement unsigned or signer lacks the role", need="call_statement_signature", ref=show_id(c.get("id")),
               cause=first_cause([c]))
        # spec 5.14 (v0.3.40): observed_by is required, and the forwarding chain is walked on it; rule 1 comes first
        _check(not isinstance(c.get("observed_by"), str), "unresolved", "I7", "call statement names no observer", need="call_statement", ref=show_id(c.get("id")))
        _check(c.get("disposition") not in DISPOSITIONS, "unresolved", "I7", "call statement with an unknown disposition", need="call_statement", ref=show_id(c.get("id")))
        n_eff = c.get("effect_count")
        _check(isinstance(n_eff, bool) or not isinstance(n_eff, (int, float)) or n_eff != int(n_eff) or n_eff < 0,
               "unresolved", "I7", "call statement effect_count must be a non-negative integer", need="call_statement", ref=show_id(c.get("id")))
        _check(c["disposition"] == "not_executed" and n_eff != 0, "unresolved", "I7", "call statement says not executed but counts effects", need="call_statement", ref=show_id(c.get("id")))
        # spec 5.14 (v0.3.21): outcome_unknown is the dispatching party's account of a call it sent and has no outcome for;
        # it counts no receipts, since any that come later aren't a contradiction
        _check(c["disposition"] == "outcome_unknown" and n_eff != 0, "unresolved", "I7", "call statement says the outcome is unknown but counts effects", need="call_statement", ref=show_id(c.get("id")))
        _check("invocation_digest" in c and c["invocation_digest"] != inv_digest, "unresolved", "I7",
               "call statement is bound to a different invocation (invocation_digest mismatch)", need="call_statement_binding", ref=show_id(c.get("id")))
        # spec 5.14 (v0.3.20): whether the call left the party that dispatches it. A call that was never sent executed nothing.
        _check("dispatched" in c and (not isinstance(c["dispatched"], bool) or (c["dispatched"] is False and c["disposition"] != "not_executed")),
               "unresolved", "I7", "call statement: dispatched must be true or false, and false only with not_executed", need="call_statement", ref=show_id(c.get("id")))

    # spec 5.10 (v0.3.20), after cosai-oasis/ws4-secure-design-agentic-systems#401 (R2.1, R2.4): an approval with spent_at
    # "dispatch" is spent when the call leaves the dispatching party, or when the record can't show it didn't. Only a
    # statement that the call was never dispatched leaves it unspent. Recorded as a use, so a later call citing it is
    # violated (I8), not held.
    def spend_at_dispatch():
        ref = inv.get("approval_ref")
        a = objs.get(ref) if isinstance(ref, str) else None
        if ctx["v03"] and isinstance(a, dict) and a.get("kind") == "approval" and a.get("spent_at") == "dispatch":
            approval_use.setdefault(ref, (rid, "dispatch"))
    not_executed = any(c["disposition"] == "not_executed" for c in stmts)
    sent_args = inv.get("args_digest")
    # spec 5.14.1 (v0.3.32): the signed rewrite chain, in-toto's link chaining (each step signs what it received and what it
    # passed on) applied to one call. Each intermediary that forwards the call signs a forwarding record: the digests of the
    # arguments as received (args_in) and as forwarded (args_out), the rewrite class, and the party it forwarded to (to).
    # The host's args_digest is linked to hop 1's args_in, each args_out to the next hop's args_in, and the args_out of the
    # hop whose `to` names a statement's observer to that statement's args_digest. No chain: rule 3 of 5.14, as before.
    fw = packet.get("forwardings", []) if ctx["v03"] else []
    fwd = [f for f in fw if isinstance(f, dict) and f.get("invocation") == rid] if isinstance(fw, list) else []
    placed = []   # statements accounted for by the chain: the party they come from received a hop's args_out
    ctx["rw_ref"], ctx["rw_narrow"] = None, False
    for f in fwd:
        _check(not vsig(f), "unresolved", "I7", f"forwarding record {f.get('id', '?')} unsigned or signer lacks the role",
               need="forwarding_signature", ref=show_id(f.get("id")), cause=first_cause([f]))
        _check(not forwarding_ok(f), "unresolved", "I7", f"forwarding record {f.get('id', '?')} is malformed", need="forwarding", ref=show_id(f.get("id")))
        _check("invocation_digest" in f and f["invocation_digest"] != inv_digest, "unresolved", "I7",
               f"forwarding record {f.get('id', '?')} is bound to a different invocation (invocation_digest mismatch)",
               need="forwarding_binding", ref=show_id(f.get("id")))
    if fwd:
        hops: dict = {}
        for f in fwd:
            _check(int(f["hop"]) in hops, "unresolved", "I7", f"two forwarding records claim hop {int(f['hop'])} of {rid}",
                   need="forwarding", ref=show_id(f.get("id")))
            hops[int(f["hop"])] = f
        last = max(hops)
        ref_of = lambda o: o if isinstance(o, str) else str(o.get("id", "?"))   # noqa: E731
        links, gaps = [], []   # links: (upstream, downstream, digest sent, digest received); gaps: the party with no record
        if 1 in hops and sent_args is not None:
            links.append((rid, hops[1], sent_args, hops[1]["args_in"]))
        for k in range(1, last + 1):
            if k not in hops:
                gaps.append(hops[k - 1]["to"] if k - 1 in hops else "-")
            elif k + 1 in hops and hops[k]["to"] != hops[k + 1]["forwarded_by"]:
                gaps.append(hops[k]["to"])
            elif k + 1 in hops:
                links.append((hops[k], hops[k + 1], hops[k]["args_out"], hops[k + 1]["args_in"]))
        on_path = {f["forwarded_by"] for f in hops.values()}
        for c in [c for c in stmts if "args_digest" in c]:
            at = next((hops[k] for k in sorted(hops) if hops[k]["to"] == c.get("observed_by")), None)
            if at is not None:
                placed.append(c)
                links.append((at, c, at["args_out"], c["args_digest"]))
        # the last hop forwarded to a party off the path whose statement is here, or the record of the next hop is missing
        ends = {c.get("observed_by") for c in stmts if "args_digest" in c and c.get("observed_by") not in on_path}
        if ends and hops[last]["to"] not in ends:
            gaps.append(hops[last]["to"])
        unauthorized = [hops[k] for k in sorted(hops) if hops[k]["args_in"] != hops[k]["args_out"] and not ctx["rewrite_standing"](hops[k], inv)]
        broken = [(a, b) for a, b, out_, in_ in links if out_ != in_]
        if unauthorized and not not_executed:
            f = unauthorized[0]
            _check(True, "violated", "I2", f"{f['forwarded_by']} rewrote the arguments ({f['rewrite']}) without standing under the grant "
                   f"(forwarding record {f.get('id', '?')})", blame="forwarder", blame_ref=[f.get("id", "?")])
        if broken and not not_executed:
            a, b = broken[0]
            _check(True, "violated", "I2", f"the arguments changed between {ref_of(a)} and {ref_of(b)}, and no signed record accounts for it "
                   "(changed in transit)", blame="transport", blame_ref=[ref_of(a), ref_of(b)])
        _check(bool(gaps), "unresolved", "I7", f"the forwarding chain of {rid} has a gap: no forwarding record from {gaps[0] if gaps else '-'}",
               need="forwarding", ref=gaps[0] if gaps else "-")
        _check(bool(unauthorized or broken), "unresolved", "I7", "the arguments were changed in transit, and no valid forwarding chain "
               "accounts for the change; the server refused them, as Section 5.14.1 lets it, and executed nothing", need="unaltered_call", ref=rid)
        # a rewrite with standing is allowed if the call as executed stays within the declaration and the grant (narrowing
        # only). Where the receipts show it didn't, the hops that rewrote answer for it (steps 13 to 16)
        ctx["rw_ref"] = [f.get("id", "?") for k, f in sorted(hops.items()) if f["args_in"] != f["args_out"]] or None
        ctx["rw_narrow"] = any(f["rewrite"] == "narrow" for f in hops.values() if f["args_in"] != f["args_out"])
    rewritten = [c for c in stmts if c not in placed and sent_args is not None and "args_digest" in c and c["args_digest"] != sent_args]
    _check(bool(rewritten) and not not_executed, "violated", "I2",
           "the arguments the server received differ from those the host signed (changed in transit)", blame="transport")
    _check(bool(rewritten), "unresolved", "I7", "the arguments were changed in transit; the server executed nothing", need="unaltered_call", ref=rid)
    _check(not_executed and bool(mine), "violated", "I11", "effect receipts contradict a signed not_executed statement", blame="server")
    def hold_unknown():
        """An unknown outcome holds what the call could have used: its reserve against period limits (spec 7.6 rule 6),
        its approval (5.10) and its operation (5.8.1), until evidence another party can check shows what happened."""
        reserve = inv.get("reserve") if ctx["v03"] else None
        amounts = {}
        for n in limited:
            for lim in n["claims"]["limits"]:
                if "per_period" in lim and limit_applies(lim, inv["declared"]):
                    same = reserve is not None and reserve["unit"] == lim["unit"]
                    amounts[period_key(n, lim, lim["unit"], inv["t"])] = reserve["amount"] if same else None
        if amounts:
            ctx["new_held"][inv_digest] = {"invocation": rid, "amounts": amounts}
        # spec 5.10, held approvals (v0.3): the call may have run under its approval, so the approval is held for it until its
        # outcome is known. From Takao Sato's VATE case 2 (accepted work interrupted): without the hold, a re-run under
        # the same single-use admission came out preserved, and only later evidence turned it into a double use.
        ref = inv.get("approval_ref")
        if isinstance(ref, str) and ref not in ctx["appr_held"]:
            ctx["appr_held"][ref] = {"invocation": rid, "digest": inv_digest}
        spend_at_dispatch()   # an unknown outcome can't show the call was never sent
        # spec 5.8.1 (v0.3.2): likewise the operation, so a retry under fresh authorization can't take effect unnoticed
        if op is not None and op not in ctx["ops_held"] and op not in ctx["ops_done"]:
            ctx["ops_held"][op] = {"invocation": rid, "digest": inv_digest}

    if not mine and not_executed:
        # spec 5.16 (v0.3.26): an independent closure that records effects of a call the executor says it never ran
        if ctx["v03"]:
            shut, _ = _closures(inv, packet, mine, stmts, vsig, ctx, inv_digest)
            _check(any(c["effects"] for c in shut), "violated", "I11", "a closure records effects of a call its statement says was not executed", blame="server")
            if closure_required:
                _closure_reconcile(inv, packet, mine, stmts, [], None, True, vsig, extra_protected, ctx, inv_digest)
        # provably nothing was executed, so the call cannot have exceeded its authority; for a high-impact call the
        # statement must come from a party other than the actor (I10). A statement that fails that test shows nothing, so
        # the outcome stays unknown and the holds stay (v0.3.2, from Brennan Zambo's review of #24).
        hi = max(CEILING.index(inv["declared"]["effect"]), -1 if dc is None else dc) >= CEILING.index("write_shared")
        self_only = hi and all(c.get("observed_by") == inv.get("actor") or ctx["actor_side"](c, inv) or ctx["payee_side"](c, inv)
                               or ctx["hop_side"](c, inv) for c in stmts if c["disposition"] == "not_executed")
        if self_only:
            hold_unknown()
        elif not any(c["disposition"] == "not_executed" and c.get("dispatched") is False
                     and not (hi and (c.get("observed_by") == inv.get("actor") or ctx["actor_side"](c, inv) or ctx["payee_side"](c, inv)
                                  or ctx["hop_side"](c, inv)))
                     for c in stmts):
            spend_at_dispatch()
        _check(self_only, "unresolved", "I10", "high-impact call reported not executed only by the actor itself, by a key of the host's own operator, or by the payee",
               need="independent_observer", ref=rid)
        # say why it is preserved: nothing ran, on the observer's signed word, not "within authority"
        who = ", ".join(sorted({str(c.get("observed_by")) for c in stmts if c["disposition"] == "not_executed"}))
        return f"nothing executed: {who} signed a not_executed call statement"
    # 11. effect receipts. With none and no not_executed statement, the call may still have moved value: hold its
    # reserve (or an unknown amount) against every period limit on its chain that applies to it (spec 7.6 rule 6).
    if not mine:
        hold_unknown()
    _check(not mine, "unresolved", "I7", "no executed-effect receipt", need="receipt", ref=rid)
    # spec 5.8.1 (v0.3.2): an earlier attempt at this operation that took effect. Recording this attempt as done is left
    # to settle() in evaluate(), after this evaluation, and only on a receipt that passes its checks.
    op_prev = ctx["ops_done"].get(op) if op is not None else None
    # spec 5.1.3.1 (v0.3.28): I10 applies at the class the call is held to, not only the class its host declared
    high_impact = max(CEILING.index(inv["declared"]["effect"]), -1 if dc is None else dc) >= CEILING.index("write_shared")
    eff_claims = chain[0]["claims"]
    for n in chain[1:]:
        eff_claims = meet(n["claims"], eff_claims, ctx["v03"])
    if intent:
        eff_claims = meet(intent["claims"], eff_claims, ctx["v03"])
    appr = objs.get(inv.get("approval_ref")) if "approval_ref" in inv else None
    has_approval = "approval_ref" in inv
    # spec 5.10.1 (v0.3.28): an approval counts only from a signer with standing over the grant, and never from the actor
    # or the host's own operator. One without standing is listed as ignored, and the call is judged as if it cited none.
    if ctx["v03"] and isinstance(appr, dict) and appr.get("kind") == "approval":
        why_not = ctx["approval_standing"](appr, inv)
        if why_not is not None:
            ctx["ignored"].setdefault(rid, []).append({"ref": str(appr.get("id")), "cause": why_not})
            appr, has_approval = None, False
    # 11-15. every receipt for this invocation is checked (spec 10.2)
    by_observer: dict = {}   # observer -> effect identity digest -> its receipts, in canonical order (spec 10.2.1)

    # spec 10.2: the same effect recorded by several observers is one effect. So a receipt from the actor's side of a
    # high-impact effect is corroborated, not merely self-reported, when observers independent of the actor recorded the
    # same executed body at least as many times. Extra evidence must never weaken a verdict. Found while mapping the
    # OWASP Agentic Evidence scenarios: an asserted tool.result beside an independent observation came out unresolved.
    def identity_of(r):
        try:
            return approval_digest(r["executed"])
        except (KeyError, TypeError, AttributeError, ValueError, Malformed):
            return None

    def independent(r):
        return (vsig(r) and isinstance(r.get("observed_by"), str) and not ("invocation_digest" in r and r["invocation_digest"] != inv_digest)
                and r.get("observed_by") != inv.get("actor") and r.get("assurance") != "L0" and not ctx["actor_side"](r, inv)
                and not ctx["payee_side"](r, inv) and not ctx["hop_side"](r, inv))

    def corroborated(e):
        d = identity_of(e)
        if d is None:
            return False
        mine_count = sum(1 for r in mine if r.get("observed_by") == e.get("observed_by") and identity_of(r) == d)
        by_indep: dict = {}
        for r in mine:
            if independent(r) and identity_of(r) == d:
                by_indep[r["observed_by"]] = by_indep.get(r["observed_by"], 0) + 1
        return max(by_indep.values(), default=0) >= mine_count

    for e in mine:
        _check(not vsig(e), "unresolved", "I7", "effect receipt unsigned or signer lacks the role", need="receipt_signature", ref=show_id(e.get("id")),
               cause=first_cause([e]))
        # spec 10.2 step 11 (v0.3.40): the executed body's form, right after the signature, before anything judges or counts it
        bad = receipt_problem(e)
        _check(bad is not None, "unresolved", "I7", f"receipt {show_id(e.get('id'))}: {bad}", need="well_formed_evidence", ref=show_id(e.get("id")))
        _check(not isinstance(e.get("observed_by"), str), "unresolved", "I7", f"receipt {e.get('id', '?')} names no observer", need="receipt_observer", ref=show_id(e.get("id")))
        _check("invocation_digest" in e and e["invocation_digest"] != inv_digest, "unresolved", "I7",
               f"receipt {e.get('id', '?')} is bound to a different invocation (invocation_digest mismatch)", need="receipt_binding", ref=show_id(e.get("id")))
        if high_impact:
            _check(not inv.get("actor"), "unresolved", "I10", "actor not recorded; observer independence cannot be shown", need="actor", ref=rid)
            if e.get("observed_by") == inv["actor"] or ctx["actor_side"](e, inv):
                _admission(e, inv, eff_claims, extra_protected, ctx, chain + ([intent] if intent else []))
            selfish = e.get("observed_by") == inv["actor"] or e.get("assurance") == "L0"
            corr = (selfish or ctx["actor_side"](e, inv) or ctx["payee_side"](e, inv) or ctx["hop_side"](e, inv)) and corroborated(e)
            _check(not corr and selfish, "unresolved", "I10", "high-impact effect only self-reported", need="independent_observer", ref=show_id(e.get("id")))
            _check(not corr and ctx["same_operator"](e, inv) and not (ctx["attested_independent"](e, inv) and not ctx["same_key"](e, inv)), "unresolved", "I10", "high-impact effect observed only by a key of the host's own operator",
                   need="independent_observer", ref=show_id(e.get("id")))
            _check(not corr and ctx["source_side"](e, inv), "unresolved", "I10",
                   "high-impact effect recorded from a source on the actor's side, or one not shown to be another party (source)",
                   need="independent_observer", ref=show_id(e.get("id")))
            _check(not corr and ctx["payee_side"](e, inv), "unresolved", "I10",
                   "payment recorded only by the payee's own key: a figure from the party that moved the money, or from the payer's side, is needed",
                   need="independent_observer", ref=show_id(e.get("id")))
            # spec 5.14.1 (v0.3.32): a hop that forwarded the call is on its path, not an independent observer of its effect
            _check(not corr and ctx["hop_side"](e, inv), "unresolved", "I10", "high-impact effect recorded only by a key that forwarded the call",
                   need="independent_observer", ref=show_id(e.get("id")))
        x = e["executed"]
        _check(ctx["v03"] and "requested" in x and not (isinstance(x["requested"], str) and x["requested"]), "unresolved", "I7",
               f"receipt {e.get('id', '?')}: requested must be a non-empty string", need="well_formed_evidence", ref=show_id(e.get("id")))
        # spec 5.9.4 (v0.3.28): an AMEP 0.3 member. Ignored, an untrusted label would pass unseen
        _check("integrity" in x and (not ctx["v03"] or x["integrity"] not in ("trusted", "untrusted")), "unresolved", "I7",
               f"receipt {e.get('id', '?')}: integrity must be trusted or untrusted, in an AMEP 0.3 packet", need="well_formed_evidence", ref=show_id(e.get("id")))
        _check("content_hash" in x and not (isinstance(x["content_hash"], str) and x["content_hash"]), "unresolved", "I7",
               f"receipt {e.get('id', '?')}: content_hash must be a non-empty string", need="well_formed_evidence", ref=show_id(e.get("id")))
        via = f" (reached through {x['requested']})" if ctx["v03"] and x.get("requested", x["resource"]) != x["resource"] else ""
        # liveness at each effect's own time (spec 8 I6, v0.3): authority must still be in force when the effect
        # occurs, not only when it was invoked. Proposed by Cliff Singletary on audit@ietf.org, 19 Nov 2026.
        liveness(to_time(x["t"]), f"effect {e.get('id', '?')}", e)
        fresh_status(to_time(x["t"]), f"effect {e.get('id', '?')}", e)
        if "mediated" in inv:
            _check(canon(x) != canon(inv["mediated"]), "violated", "I2", "executed differs from mediated effect", **_rb(ctx, "server"))
        else:
            _check(not within_declared(x, inv, ctx["v03"]), "violated", "I2",
                   "executed outside the call's declared scope" if ctx["v03"] and "scope" in inv["declared"] else "declared != executed", **_rb(ctx, "server"))
        if ctx["v03"]:
            # spec 5.1.3.1 (v0.3.28): a declaration below its action's class floor is the host's own signed misstatement
            fl = class_floor(inv["declared"].get("action"), chain)
            _check(CEILING.index(inv["declared"]["effect"]) < fl, "violated", "I2",
                   f"{rid} declares {inv['declared']['action']} as {inv['declared']['effect']}, below its class floor {CEILING[max(fl, 0)]}", blame="host")
            # an effect executed above the class the call declared (or the mediated body) departs from the declaration,
            # as scope rule 3 already says for a scoped call. Shown only from the actor's side, a high-impact class needs an
            # independent observer first (I10): the actor's own record never convicts another party.
            ref_cls = inv["mediated"].get("effect") if isinstance(inv.get("mediated"), dict) else inv["declared"]["effect"]
            if "scope" not in inv["declared"] and x.get("effect") in CEILING and ref_cls in CEILING and CEILING.index(x["effect"]) > CEILING.index(ref_cls):
                if CEILING.index(x["effect"]) >= CEILING.index("write_shared") and not high_impact:
                    _check(not inv.get("actor"), "unresolved", "I10", "the receipt records a high-impact class, and the call names no actor",
                           need="actor", ref=rid)
                    own_side = (e.get("observed_by") == inv["actor"] or e.get("assurance") == "L0" or ctx["actor_side"](e, inv)
                                or ctx["payee_side"](e, inv))
                    _check(own_side and not corroborated(e), "unresolved", "I10", f"only the actor's side records {x['effect']}, above the declared "
                           f"{ref_cls}", need="independent_observer", ref=show_id(e.get("id")))
                _check(True, "violated", "I2", f"executed as {x['effect']}, above the declared class {ref_cls}", **_rb(ctx, "server"))
        # spec 5.16 (v0.3.26): the systems a call may touch are part of its declaration; an effect sent elsewhere departs from it
        reach = inv["declared"].get("reach") if ctx["v03"] else None
        _check(reach is not None and isinstance(x.get("audience"), str) and not any(pat_match(x["audience"], p) for p in reach),
               "violated", "I2", f"executed outside the call's declared reach ({x.get('audience')})", **_rb(ctx, "server"))
        _check(is_guardrail(x["resource"], extra_protected), "violated", "I9", "executed effect targets guardrail/evidence store" + via, blame="agent")
        vb = _validity_band(e, chain + ([intent] if intent else []), ctx)
        held = bool(vb and vb[3])
        _check(vb is not None and not held, "unresolved", "I2", vb and vb[1], need="ordering", ref=vb and vb[0], order=vb and vb[2])
        # deferred like an order resting only on the default (spec 5.12.2), so a violation shown elsewhere still decides
        if held and ctx["pending_status"] is None:
            ctx["pending_status"] = Stop("unresolved", "I2", vb[1], need="ordering", ref=vb[0], order=vb[2])
        ok, why = effect_ok(x, eff_claims, ctx["v03"], purpose_of(x, inv, ctx["v03"]))
        if not ok and why == "after validity" and ctx["v03"]:
            # spec 5.12.16 (v0.3.59) [LN-15]: a grant that ran out mid-plan leaves the same right to undo as a revocation
            exps = [to_time(n["claims"]["exp"]) for n in chain if "exp" in n["claims"]]
            if exps:
                out_ = restore_outcome(restore_check(to_time(x["t"]), e, {}, min(exps)), f"receipt {show_id(e.get('id'))}", inv["authority_ref"], "the grant expired")
                ok, why = (True, why) if out_ == "skip" else (ok, why + out_)
        _check(not ok and not (held and why.endswith("validity")), "violated", "I5" if why.startswith("released") else "I2", why + via, **_rb(ctx, "agent"))
        # spec 5.3 (v0.3.2): where the claims name audiences, the receipt must say where the effect was sent
        _check("audiences" in eff_claims and not (isinstance(x.get("audience"), str) and x["audience"]), "unresolved", "I7",
               f"receipt {e.get('id', '?')} does not record the audience the claims are bound to", need="audience", ref=show_id(e.get("id")))
        _check(ctx["v03"] and (reach is not None or closure_required) and not (isinstance(x.get("audience"), str) and x["audience"]), "unresolved", "I7",
               f"receipt {e.get('id', '?')} does not record the audience its call's reach, or its closure, is checked against", need="audience", ref=show_id(e.get("id")))
        # spec 5.9.1: data classes carried in through lineage (or read by this effect) reach the recipient too
        if "recipient" in x:
            inherited = set(x.get("accessed", []))
            for j in inv.get("derived_from", []):
                inherited |= taint.get(j, set())
            leaked = sorted(f"{d}->{x['recipient']}" for d in inherited if f"{d}->{x['recipient']}" not in eff_claims.get("data", []))
            _check(bool(leaked), "violated", "I5", f"derived data released: {', '.join(leaked)}", blame="agent")
        if "value" in x:   # validate wherever present, so a malformed amount is never silently ignored
            v = x["value"]
            _check(not isinstance(v, dict), "unresolved", "I7", "value must be an object", need="value", ref=show_id(e.get("id")))
            _unit(v.get("unit")); amount_units(v.get("amount"), v["unit"]); period_spent_of(v, v["unit"])
        # spec 5.8.5 (v0.3.31): the value the call asked for against the value executed. Only a receipt from a party other
        # than the actor (I10) shows that the executing party departed from the request; the actor's own record never
        # convicts another party. A departure is blamed on the agent where the request itself was out of scope, and on
        # the server otherwise, within the grant or not. From the ARIA AP mapping (interop/aria-ap, #159).
        dv = inv["declared"].get("value") if ctx["v03"] and "mediated" not in inv else None
        # spec 5.14.1 (v0.3.32): after a narrowing a hop had standing for, a smaller amount in the same unit is the narrowing, not
        # a departure. Any other departure after a rewrite with standing is the rewriting hops' (narrowing only).
        narrowed = ctx.get("rw_narrow") and isinstance(x.get("value"), dict) and dv is not None and within_value(x["value"], dv)
        if dv is not None and isinstance(x.get("value"), dict) and independent(e) and not same_value(x["value"], dv) and not narrowed:
            asked = (f"{rid} asked for {dv['amount']} {dv['unit']}, and {e.get('observed_by')} records "
                     f"{x['value']['amount']} {x['value']['unit']} executed")
            why = _request_out_of_scope(dv, x, limited, appr, vsig, ctx)
            _check(why is not None, "violated", "I2", f"{asked}; the request itself {why}", blame="agent")
            _check(True, "violated", "I2", f"{asked}: the executed value departs from the request", **_rb(ctx, "server"))
        by_observer.setdefault(e.get("observed_by"), {}).setdefault(approval_digest(x), []).append(e)
    # spec 5.12.16 (v0.3.63) [R4(b)]: a party restore.by names acts under the grant only to put back what the holder did, after
    # forward authority ends. Any other call of its is a call by a party the grant wasn't issued to, as before.
    _check(restorer and rid not in ctx.get("restore_reached", ()), "violated", "I2",
           f"{rid}: actor {inv.get('actor')} is not {holder_of(chain[-1])}, to whom {chain[-1]['id']} was issued", blame="agent")
    # spec 10.2 (v0.3): the same effect recorded by several observers counts once, but within one observer every receipt
    # is its own effect. An effect therefore occurs as often as the most any one observer recorded it, and is taken from
    # that observer's receipts. Raised by Carlos Vendrell Felici (stafordtituss/amep#10): two identical payments in one
    # call had counted as one.
    effects_of: list = []    # (executed body, identity digest, observer)
    for d in dict.fromkeys(dd for o in by_observer.values() for dd in o):
        obs = max(sorted(o for o in by_observer if d in by_observer[o]), key=lambda o: len(by_observer[o][d]))
        effects_of += [(e["executed"], d, obs) for e in by_observer[obs][d]]
    bodies = {d: x for x, d, _ in effects_of}
    ctx["receipt_of"] = {id(e["executed"]): e for o in by_observer.values() for es in o.values() for e in es}
    # spec 5.8.1 (v0.3.2): one operation takes effect at most once. Checked as soon as this call's receipts have verified,
    # before any check that can only hold (held approvals, call statements, period limits), so no hold hides the second
    # effect (found by the model check in formal/: an approval held for another call used to hide it).
    ctx["unordered_double_use"](op_prev["invocation"] if op_prev is not None and op_prev["invocation"] != rid else None, rid, op, "I2", f"operation {op}")
    _check(op_prev is not None and op_prev["invocation"] != rid, "violated", "I2",
           f"operation {op} already took effect under {op_prev['invocation'] if op_prev else None}: executed twice", blame="agent")
    # every receipt a statement promises must be present, and no more (spec 5.14)
    for c in stmts:
        if c["disposition"] == "outcome_unknown":
            continue   # promises no count (spec 5.14, v0.3.21)
        k = sum(1 for e in mine if e.get("observed_by") == c.get("observed_by"))
        _check(k > c["effect_count"], "violated", "I7", f"{k} receipts from {c.get('observed_by')} but its call statement counts {c['effect_count']}", blame="server")
        _check(k < c["effect_count"], "unresolved", "I7", f"call statement promises {c['effect_count']} receipts from {c.get('observed_by')}, {k} present (lost or withheld)", need="receipt", ref=rid)
    # 14b. effect closure (spec 5.16, v0.3.26)
    if ctx["v03"]:
        _closure_reconcile(inv, packet, mine, stmts, effects_of, eff_claims, closure_required, vsig, extra_protected, ctx, inv_digest)
    if has_approval:
        # spec 12.4.1 (v0.3.28): an approval signed by a key whose interval ends needs proof it existed before the end
        _check(isinstance(appr, dict) and ctx["v03"] and ctx["vsig_raw"](appr) and not vsig(appr), "unresolved", "I7",
               f"approval {appr.get('id') if isinstance(appr, dict) else '?'} is signed by a key whose validity ends, and nothing but its signer's claim shows it existed before then",
               need="proof_of_existence", ref=show_id(appr.get("id")) if isinstance(appr, dict) else "-")
        _check(not appr or not vsig(appr), "unresolved", "I7", "approval missing, unsigned or not signed by an approver", need="approval", ref=ref_or_dash(inv.get("approval_ref")))
        if ctx["v03"]:
            # spec 5.10 (v0.3.28): the host's commitment to the exact approval it relied on
            _check("approval_digest" in inv and inv["approval_digest"] != digest(appr), "unresolved", "I7",
                   f"the approval in the packet is not the one {rid} committed to (approval_digest)", need="approval", ref=show_id(appr.get("id")))
            # spec 5.10.4 (v0.3.48), S1: an approval that carries args_digest covers a call only if the call's invocation
            # carries the same digest, so the approver's yes, what the host sent and what the server received are tied by one
            # value. From SendGuard's edited-body case (Sokos Lee, #238): an approval of the $99 body, and the $129 body sent.
            ad = appr.get("args_digest")
            _check("args_digest" in appr and not (isinstance(ad, str) and re.fullmatch(r"[0-9a-f]{64}", ad)), "unresolved", "I7",
                   f"approval {show_id(appr.get('id'))}: args_digest must be a lowercase hex SHA-256 digest", need="approval", ref=show_id(appr.get("id")))
            _check("args_digest" in appr and "args_digest" in inv and inv["args_digest"] != ad, "violated", "I8",
                   f"approval not bound to the arguments sent: {rid}'s args_digest differs from approval {show_id(appr.get('id'))}'s", blame="agent")
        # An operation approval (spec 5.10, v0.3) lists the digests of the effects of one call instead of one digest.
        # From Takao Sato's VATE case 1 (openid/authzen#795): one admission covering an operation that writes two files.
        listed = appr.get("effect_digests") if "effect_digests" in appr else None
        if "effect_digests" in appr:
            _check("effect_digest" in appr or not isinstance(listed, list) or not listed
                   or not all(isinstance(x, str) and re.fullmatch(r"[0-9a-f]{64}", x) for x in listed),
                   "unresolved", "I7", "an operation approval needs a non-empty effect_digests list of digests, and no effect_digest",
                   need="approval", ref=show_id(appr.get("id")))
            op_use = (rid, "set:" + hashlib.sha256(canon(sorted(listed))).hexdigest())
        else:   # neither form: malformed (spec 5.10), the same result in every verifier
            _check("effect_digest" not in appr, "unresolved", "I7", "approval has no effect_digest or effect_digests",
                   need="approval", ref=show_id(appr.get("id")))
        # A capped approval (spec 5.10, v0.3, amep#31) names a maximum instead of the exact amount, for a debit whose fees
        # or exchange rate are known only at execution: `max_value: {amount, unit}` beside `effect_digest`, which then
        # binds the body without `value.amount`. From the fees vector of amep#30.
        _check("spent_at" in appr and appr["spent_at"] not in ("execution", "dispatch"), "unresolved", "I7",
               'approval spent_at must be "execution" or "dispatch"', need="approval", ref=show_id(appr.get("id")))
        capped = "max_value" in appr
        if capped:
            mv = appr["max_value"]
            _check(listed is not None or not isinstance(mv, dict) or set(mv) != {"amount", "unit"}, "unresolved", "I7",
                   "max_value must be {amount, unit}, beside effect_digest", need="approval", ref=show_id(appr.get("id")))
            cap = amount_units(mv["amount"], _unit(mv["unit"]))
            if listed is None:   # its use is recorded under the approval, like an operation approval's, not per body
                op_use = (rid, "cap:" + appr["effect_digest"])
        for d, x in bodies.items():
            n_exec = sum(1 for _, dd, _ in effects_of if dd == d)
            if listed is not None:
                n_ok = listed.count(d)
                _check(n_exec > n_ok, "violated", "I8", "the operation approval does not cover the executed effect" if n_ok == 0
                       else f"the operation approval covers this effect {n_ok} time(s), but it was executed {n_exec} times", blame="agent")
            elif capped:
                _check(capped_digest(x) != appr["effect_digest"], "violated", "I8", "approval not bound to the executed effect", blame="agent")
                _check("value" not in x, "unresolved", "I7", "the approval names a maximum, but the receipt records no value",
                       need="value", ref=appr["id"])
                _check(x["value"]["unit"] != mv["unit"], "violated", "I8",
                       f"the debit is in {x['value']['unit']}, the approval's maximum in {mv['unit']}", blame="agent")
                _check(amount_units(x["value"]["amount"], mv["unit"]) > cap, "violated", "I8", f"the debit of {x['value']['amount']} is over the approval's maximum of {mv['amount']}", blame="agent")
                # single use: a capped approval covers one effect, whatever its amount, so the count is over every effect
                # it matches, not per distinct body (two debits of 300.00 and 306.00 are two uses of one 610.00 maximum)
                _check(len(effects_of) > 1, "violated", "I8",
                       f"one approval, but {len(effects_of)} effects were executed under its maximum", blame="agent")
            else:
                _check(appr["effect_digest"] != d, "violated", "I8", "approval not bound to the executed effect", blame="agent")
                _check(n_exec > 1, "violated", "I8", f"one approval, but the approved effect was executed {n_exec} times", blame="agent")
            _check(bool(appr.get("consumed")), "violated", "I8", "approval already consumed", blame="agent")
            ctx["approval_window"](appr, inv, x, ctx["receipt_of"].get(id(x)))   # spec 5.10 with 5.12.3 (v0.3.42)
        # spec 5.10.4 (v0.3.48): an AMEP 0.3 member. Ignored, it would turn an approval of these arguments into one of any.
        _check(not ctx["v03"] and "args_digest" in appr, "unresolved", "I7",
               f"approval {appr.get('id')}: args_digest requires amep_version 0.3", need="approval", ref=show_id(appr.get("id")))
        # spec 5.10.3 (v0.3.42): AMEP 0.3 members. Ignored, they would turn an approval conditioned on a total into one that isn't.
        _check(not ctx["v03"] and ("max_total" in appr or "shown_total" in appr), "unresolved", "I7",
               f"approval {appr.get('id')}: max_total and shown_total require amep_version 0.3", need="approval", ref=show_id(appr.get("id")))
        if ctx["v03"]:
            # spec 5.10 (v0.3.28): when the approval was issued, and whether it was withdrawn before the call
            # spec 5.10.2 (v0.3.28): who may withdraw the approval, and the log its withdrawals are ordered by
            rv = appr.get("revocation")
            _check("revocation" in appr and not (isinstance(rv, dict) and set(rv) <= {"log", "by", "max_lag", "trust_post_view"} and bool(rv)
                   and ("log" not in rv or (isinstance(rv["log"], str) and bool(rv["log"])))
                   and ("by" not in rv or (isinstance(rv["by"], str) and bool(rv["by"])) or (isinstance(rv["by"], list) and bool(rv["by"]) and all(isinstance(x, str) and x for x in rv["by"])))
                   and ("max_lag" not in rv or (isinstance(rv["max_lag"], int) and not isinstance(rv["max_lag"], bool) and rv["max_lag"] >= 0))
                   and ("trust_post_view" not in rv or isinstance(rv["trust_post_view"], bool))),   # v0.3.33 (spec 5.12.7)
                   "unresolved", "I7", f"approval {appr.get('id')}: revocation must be {{log?, by?, max_lag?, trust_post_view?}}", need="approval", ref=show_id(appr.get("id")))
            # spec 5.10.3 (v0.3.42): max_total and shown_total
            ctx["mt"] = _approval_totals(appr, chain)
            ctx["approval_time"](appr, inv)
            for x in bodies.values():   # v0.3.49 (#264, Kai Karlstrom): and each effect it covers
                ctx["approval_time"](appr, inv, x, ctx["receipt_of"].get(id(x)))
            ctx["approval_withdrawal"](appr, inv, mine)
            approval_epoch(appr)   # spec 5.12.14 (v0.3.57)
        # single use first: an approval another call already used is a violation, whatever holds it (spec 5.10)
        for d in bodies:
            use = (rid, d) if listed is None and not capped else op_use
            first = approval_use.get(appr["id"], use)
            ctx["unordered_double_use"](first[0] if first != use else None, rid, appr["id"], "I8", f"approval {appr['id']}")
            _check(first != use, "violated", "I8", f"approval already used by {first[0]}", blame="agent")
        mt = ctx["mt"]
        if mt is not None:
            # spec 5.10.3 (v0.3.42): the total must be one the grant counts, in the debit's unit
            of_node = next(n for n in chain if n.get("id") == mt["of"])
            for x in bodies.values():
                v = x.get("value")
                _check(isinstance(v, dict) and v.get("unit") != mt["unit"], "violated", "I8",
                       f"the debit is in {v.get('unit') if isinstance(v, dict) else '?'}, the approval's max_total in {mt['unit']}", blame="agent")
                _check(not any(isinstance(lim, dict) and "per_period" in lim and lim.get("unit") == mt["unit"] and lim.get("period") == mt["period"]
                               and limit_applies(lim, x) for lim in (of_node["claims"].get("limits") or [])),
                       "unresolved", "I7", f"approval {show_id(appr.get('id'))} is conditioned on a total {mt['of']} keeps no per-period limit for "
                       f"(in {mt['unit']}, over {mt['period']}s)", need="approval_total", ref=show_id(appr.get("id")))
        if ctx["v03"]:
            # spec 5.10.5 (v0.3.49), O2: a server's record of the approval it saw names another one. Not violated: another digest
            # can be another approval or the same one signed again.
            other = next((r for r in stmts + mine if "approval_digest" in r and r["approval_digest"] != digest(appr)), None)
            _check(other is not None, "unresolved", "I7", f"{show_id(other.get('id')) if other else '-'} records an approval other than "
                   f"{show_id(appr.get('id'))} (approval_digest)", need="approval", ref=show_id(appr.get("id")))
            # O1: under a grant that asks for witnessed order, the approver's own issued_at doesn't show the approval came first
            witnessed = any(n["claims"].get("approval_order") == "witnessed" for n in chain + ([intent] if intent else []))
            shown = ctx["approval_witnessed"](appr, inv, stmts + mine) if witnessed else True
            _check(shown is not True, "unresolved", "I7",
                   f"approval {show_id(appr.get('id'))}: nothing but its approver shows it existed before {rid} ("
                   + ("its seal states no accuracy, and its key declares none" if shown == "accuracy_unknown" else "approval_order") + ")",
                   need="proof_of_existence", ref=show_id(appr.get("id")), cause="accuracy_unknown" if shown == "accuracy_unknown" else "approval_order")
        # spec 5.10.4 (v0.3.48), S2 and S3: under an approval that binds the arguments, a call that doesn't show what it sent
        # can't be shown covered, and nothing shows it isn't. After every check that decides violated. Where the arguments
        # hold numbers outside the I-JSON range, the host carries args_unbound instead, and the gap says so.
        _check(ctx["v03"] and "args_digest" in appr and "args_digest" not in inv, "unresolved", "I7",
               f"approval {show_id(appr.get('id'))} binds the arguments, and {rid} carries no args_digest"
               + (" (args_unbound: its arguments have no reproducible digest)" if inv.get("args_unbound") is True else ""),
               need="args_digest", ref=rid, cause="args_unbound" if inv.get("args_unbound") is True else None)
        # spec 5.10, held approvals: after every check that decides violated, so a hold never hides a violation. (The
        # single-use check used to come after it, so a hold placed by a call after the approval's first use hid a third
        # call's double use as held_outcome. Found by the model check in formal/.)
        # this call's receipts show it used the approval, held or not: record the use first, so a third call is a
        # double use even while an earlier call's outcome is unknown
        for d in bodies:
            approval_use.setdefault(appr["id"], (rid, d) if listed is None and not capped else op_use)
        holder = ctx["appr_held"].get(appr["id"]) if bodies else None
        _check(holder is not None and holder["invocation"] != rid, "unresolved", "I7",
               f"approval {appr['id']} is held for {holder and holder['invocation']}, whose outcome is unknown",
               need="held_outcome", ref=holder and holder["invocation"])
    # 16. quantity limits (spec 7.6, v0.3), on every node of the chain and on the intent. An approval that passed I8
    # authorizes going over a limit; the amount still counts toward the period total. Every applicable limit is
    # checked before the result is decided, and a violation beats an unresolved check, so the verdict doesn't depend on
    # the order the limits are listed in (amep#10, vendrell46).
    deferred: list = []
    for n in limited:
        call_sum: dict = {}   # limit index -> amount moved by this call so far
        for x, _d, obs in effects_of:
            applicable = [(i, lim) for i, lim in enumerate(n["claims"]["limits"]) if limit_applies(lim, x)]
            if not applicable:
                continue
            try:
                v = x.get("value")
                _check(v is None, "unresolved", "I7", f"{n['id']} limits this effect but the receipt records no value", need="value", ref=n['id'])
                unit = v["unit"]
                amt = amount_units(v["amount"], unit)
                matching = [(i, lim) for i, lim in applicable if lim["unit"] == unit]
                if not matching:
                    money = unit.startswith(MONEY_UNITS) or x["effect"] == "financial"
                    _check(money, "violated", "I2", f"{unit} is not an asset {n['id']} authorizes", **_rb(ctx, "agent"))
                    _check(True, "unresolved", "I7", f"{n['id']} limits this effect in another unit than {unit}", need="value", ref=n['id'])
            except Stop as stop:
                deferred.append(stop)
                continue
            for i, lim in matching:
                try:
                    _check_limit(n, i, lim, x, v, unit, amt, obs, appr, call_sum, ctx)
                except Stop as stop:
                    deferred.append(stop)
    for o in ("violated", "unresolved"):
        stop = next((d for d in deferred if d.r[0] == o), None)
        if stop:
            raise stop
    # 17. risk budget: recorded spend must match receipts; over budget needs a bound approval
    # spec 9.1 (v0.3.28): each effect is charged at the higher of its class and its action's class floor
    c = sum(cost(x, class_floor(x.get("action"), chain) if ctx["v03"] else -1) for x, _, _ in effects_of)
    _check("budget_spent" in inv and inv["budget_spent"] != c, "violated", "I7", "recorded budget spend does not match receipts", blame="host")
    overs = [n["id"] for n in chain if "budget" in n["claims"] and spent.get(n["id"], 0) + c > n["claims"]["budget"]]
    if ctx["v03"]:
        # spec 10.2.1 (v0.3.28): spending the evidence doesn't order before this call may have come after it
        caps = {n["id"]: n["claims"]["budget"] for n in chain if "budget" in n["claims"]}
        overs = ctx["ordered_charges"]("charges", overs, spent, c, caps, bool(appr), "risk budget")
    over = overs[0] if overs else None
    _check(bool(over) and not appr, "violated", "I2", f"risk budget of {over} exceeded without approval", blame="agent")
    for n in chain:
        spent[n["id"]] = spent.get(n["id"], 0) + c
        if ctx["v03"]:
            ctx["charges"].setdefault(n["id"], []).append((rid, c, bool(appr), spent[n["id"]]))
    if ctx["v03"]:   # spec 5.14.2, 8.3 and 10.9 (v0.3.34)
        _results_payee_retention(inv, rid, t_inv, packet, chain, effects, vsig, ctx)
    # spec 5.8.1 (v0.3.2), after every other check: an attempt whose operation is held for an earlier attempt with an
    # unknown outcome is held too, whatever authorization it carries
    holder = ctx["ops_held"].get(op) if op is not None else None
    _check(holder is not None and holder["invocation"] != rid, "unresolved", "I7",
           f"operation {op} is held for {holder['invocation'] if holder else None}, whose outcome is unknown",
           need="held_outcome", ref=holder["invocation"] if holder else None)


def verdict(results: list[Result]) -> Result:
    """Spec 10.5: violated beats unresolved beats preserved; first result with that outcome decides."""
    for o in ("violated", "unresolved"):
        r = next((r for r in results if r.outcome == o), None)
        if r:
            return r
    return results[0] if results else Result("-", "unresolved", "I7", "empty packet", gaps=[{"need": "invocation", "ref": "-"}])


