"""Synthetic workloads for the verifier benchmark (tools/bench/bench.py).

Every workload is an AMEP 0.3 packet (or a sequence of them) that both reference verifiers judge `preserved`, built
with deterministic TEST keys (verifier/python/amep_verifier.py, Signer), so two runs on one commit time the same bytes.
The workloads only scale what a real deployment scales: the number of calls and receipts in one packet, the length of
the delegation chain behind a call, and the number of packets judged one after another with carried state (spec 10.7).

- records(n):  one mandate, one interpretation, n invocations and n effect receipts (2n signed records besides the grant).
- depth(k):    one mandate, a chain of k delegations (each with parent_digest, spec 5.5), one call at the end, one receipt.
- sequence(n): n packets under one mandate, one call and one receipt each, judged in order with one state object.
               Each call names its own operation (spec 5.8.1), so the carried state grows by one entry per packet,
               as it does for payments with idempotency keys.

Keys are TEST keys; never use them for anything else.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import digest  # noqa: E402

ISSUER = Signer("bench-issuer", ["issuer"])
HOST = Signer("bench-host", ["host"])
OBSERVER = Signer("bench-observer", ["observer"])


def keys() -> dict:
    out = {s.kid: s.public() for s in (ISSUER, HOST, OBSERVER)}
    out["bench-host"]["operator"] = "org:agent-runtime"
    out["bench-observer"]["operator"] = "org:storage-provider"
    return out


CLAIMS = {"actions": ["fs.write"], "resources": ["repo:app/*"], "data": [], "ceiling": "write_local", "exp": 1000000,
          "budget": 100000000}


def _mandate():
    return ISSUER.sign({"id": "m-1", "kind": "mandate", "principal": "user:alice", "subject_agent": "agent:a",
                        "claims": dict(CLAIMS), "issued_at": 1}, v=2)


def _interp():
    return HOST.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "host_shell",
                      "version": "r1"}, v=2)


def _call(i: int, authority: dict, t: int, operation: str | None = None) -> tuple[dict, dict]:
    res = f"repo:app/src/file-{i}.ts"
    body = {"id": f"i-{i}", "kind": "invocation", "authority_ref": authority["id"],
            "authority_digest": digest(authority), "interpretation_ref": "a-1", "actor": "agent:a", "t": t,
            "declared": {"action": "fs.write", "resource": res, "effect": "write_local"}}
    if operation:
        body["operation"] = operation   # spec 5.8.1: carried state records each operation done
    inv = HOST.sign(body, v=2)
    eff = OBSERVER.sign({"id": f"e-{i}", "kind": "effect", "invocation": f"i-{i}", "invocation_digest": digest(inv),
                         "observed_by": "fs-audit:storage", "assurance": "L2",
                         "executed": {"action": "fs.write", "resource": res, "effect": "write_local", "released": [],
                                      "t": t + 1}}, v=2)
    return inv, eff


def records(n: int) -> dict:
    m = _mandate()
    calls = [_call(i, m, 10 + 2 * i) for i in range(1, n + 1)]
    return {"amep_version": "0.3", "mandates": [m], "interpretations": [_interp()],
            "invocations": [c[0] for c in calls], "effects": [c[1] for c in calls]}


def depth(k: int) -> dict:
    m = _mandate()
    chain, parent = [], m
    for j in range(1, k + 1):
        holder = "agent:a" if j == k else f"agent:hop-{j}"
        d = ISSUER.sign({"id": f"d-{j}", "kind": "delegation", "parent": parent["id"], "parent_digest": digest(parent),
                         "delegate": holder, "claims": dict(CLAIMS), "issued_at": 1 + j}, v=2)
        chain.append(d)
        parent = d
    inv, eff = _call(1, parent, 100)
    return {"amep_version": "0.3", "mandates": [m], "delegations": chain, "interpretations": [_interp()],
            "invocations": [inv], "effects": [eff]}


def sequence(n: int) -> list[dict]:
    m, a = _mandate(), _interp()
    out = []
    for i in range(1, n + 1):
        inv, eff = _call(i, m, 10 + 2 * i, operation=f"op-{i:06d}")
        out.append({"amep_version": "0.3", "mandates": [m], "interpretations": [a], "invocations": [inv],
                    "effects": [eff]})
    return out
