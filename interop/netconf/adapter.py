"""NETCONF to AMEP: turns a recorded NETCONF session into a signed AMEP 0.3 packet.

The input is a session file (see README.md, "The session file"): the controller's NETCONF exchanges with one or more
routers, in order, with their times, which agent made each request, and the <get-config> replies the controller fetched
of the running datastore before and after each change. Plus the authority records (grants, plans, revocations,
suspensions) and a key file. The output is an AMEP 0.3 packet:

  - an invocation (signed by the agent's key) for each change the agent asked for: <edit-config> on the candidate
    followed by its <commit>, or <edit-config> straight on running;
  - an effect receipt (signed by the controller, the receiver's side) for each change that took effect, with
    target_state {before, after} digests of the canonical running config, restore_window from <confirm-timeout> when
    the commit was a confirmed one, and the plan it belongs to;
  - reversals: <cancel-commit>, or a rollback edit the session marks with amep.reverses, as an invocation and receipt
    that name in `reverses` the effect they put back; and a confirmed commit that timed out (RFC 6241 section 8.4,
    seen as the RFC 6470 netconf-confirmed-commit notification with confirm-event "timeout") as a controller receipt
    that names the effect it reverses and has NO invocation, since no agent asked for it.

Python standard library only for the mapping. Signing reuses the reference verifier's Signer (Ed25519 over the AMEP 0.3
signing input of spec 12.2), which needs the `cryptography` package, as the reference verifier does.

  python3 -I interop/netconf/adapter.py SESSION.json --test-keys [--out PACKET.json] [--keys-out KEYS.json]
  python3 -I interop/netconf/adapter.py SESSION.json --key-file MYKEYS.json [--out ...]

--test-keys signs with the suite's deterministic TEST keys (derived from each key id; never use them for anything
else). --key-file takes your own Ed25519 seeds: {"<kid>": {"seed_hex": "<64 hex>"}, ...}. Keep that file private.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
NCN = "urn:ietf:params:xml:ns:yang:ietf-netconf-notifications"   # RFC 6470
ACTION = "net.configure"
EFFECT = "write_shared"
ADAPTER_VERSION = "0.1"


class SessionError(Exception):
    pass


# ---------------- canonical running config ----------------
def _norm_text(s: str | None) -> str:
    """Collapse every run of whitespace (spaces, tabs, CR, LF) to one space and trim the ends."""
    return " ".join((s or "").split())


def _canon_el(el: ET.Element, out: list, depth: int) -> None:
    attrs = "".join(f' {k}="{v}"' for k, v in sorted(el.attrib.items()))
    text = _norm_text(el.text)
    kids = list(el)
    if not kids:
        out.append(f"{'  ' * depth}<{el.tag}{attrs}>{text}</{el.tag}>")
        return
    out.append(f"{'  ' * depth}<{el.tag}{attrs}>{text}")
    for c in kids:   # document order is kept: ordered-by-user lists depend on it
        _canon_el(c, out, depth + 1)
    out.append(f"{'  ' * depth}</{el.tag}>")


def _canon_text(s: str) -> str:
    lines = [ln.rstrip() for ln in s.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    out: list = []
    for ln in lines:
        if ln == "" and (not out or out[-1] == ""):
            continue
        out.append(ln)
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out) + "\n"


def canonical_config(reply_xml: str) -> str:
    """The canonical text of the running config in a <get-config> reply (README.md, "Canonicalization").

    XML (<rpc-reply><data>...</data></rpc-reply>): parsed, each element written on its own line as
    <{namespace-uri}local-name attr="v"...>, attributes sorted, element text with whitespace runs collapsed to one space
    and trimmed, whitespace-only text and all tails dropped, children in document order, two spaces of indent per level.
    Comments and processing instructions are dropped by the parser. Prefixes don't matter, only namespace URIs.

    Text (a CLI running-config inside <data> as a single text node, or a bare string that isn't XML): CRLF and CR
    become LF, trailing whitespace on each line is removed, runs of blank lines become one, and leading and trailing
    blank lines go.
    """
    try:
        root = ET.fromstring(reply_xml)
    except ET.ParseError:
        return _canon_text(reply_xml)
    data = root.find(f"{{{NC}}}data") if root.tag == f"{{{NC}}}rpc-reply" else root
    if data is None:
        raise SessionError("a <get-config> reply without <data>")
    if not list(data):
        return _canon_text(data.text or "")
    out: list = []
    for c in data:
        _canon_el(c, out, 0)
    return "\n".join(out) + "\n"


def config_digest(reply_xml: str) -> str:
    return "sha256:" + hashlib.sha256(canonical_config(reply_xml).encode("utf-8")).hexdigest()


# ---------------- reading the session ----------------
RFC3339 = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$")


def rfc3339(t: str) -> float:
    if not isinstance(t, str) or not RFC3339.match(t):
        raise SessionError(f"time {t!r} is not RFC 3339")
    return datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()


def _rpc_op(rpc_xml: str):
    root = ET.fromstring(rpc_xml)
    if root.tag != f"{{{NC}}}rpc":
        raise SessionError("an exchange's rpc is not a NETCONF <rpc>")
    ops = list(root)
    if len(ops) != 1:
        raise SessionError("an <rpc> must hold exactly one operation")
    return root.get("message-id"), ops[0]


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1]


def _reply_ok(reply_xml: str) -> bool:
    root = ET.fromstring(reply_xml)
    return root.find(f"{{{NC}}}ok") is not None and root.find(f"{{{NC}}}rpc-error") is None


def _confirmed(op: ET.Element):
    """(confirmed?, confirm-timeout seconds) of a <commit>. RFC 6241 8.4.5.1: the default timeout is 600 seconds."""
    if op.find(f"{{{NC}}}confirmed") is None:
        return False, None
    to = op.find(f"{{{NC}}}confirm-timeout")
    return True, int(to.text.strip()) if to is not None else 600


def _datastore(op: ET.Element, which: str) -> str | None:
    t = op.find(f"{{{NC}}}{which}")
    return _local(list(t)[0].tag) if t is not None and len(t) else None


# ---------------- keys and signing ----------------
def make_signers(session: dict, test_keys: bool, key_file: str | None = None) -> dict:
    from amep_verifier import Signer   # the repo's signer: Ed25519 over the spec 12.2 signing input
    seeds = {}
    if key_file:
        with open(key_file, encoding="utf-8") as f:
            seeds = json.load(f)
    signers = {}
    for kid, meta in session["keys"].items():
        s = Signer(kid, meta["roles"])   # deterministic TEST key for this kid
        if not test_keys:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            if kid not in seeds:
                raise SessionError(f"no seed for key {kid} in the key file")
            s.key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seeds[kid]["seed_hex"]))
        signers[kid] = s
    return signers


def public_keys(session: dict, signers: dict) -> dict:
    out = {}
    for kid, meta in session["keys"].items():
        k = dict(signers[kid].public())
        for m in ("operator", "controller", "clock_skew"):
            if m in meta:
                k[m] = meta[m]
        out[kid] = k
    return out


# ---------------- the mapping ----------------
def adapt(session: dict, signers: dict) -> tuple[dict, dict]:
    """Returns (packet, index). The index maps each NETCONF exchange to the AMEP record it became, for people and for
    check.py; it is not part of the packet."""
    from amep_protocol.core import digest   # the digest of a record's canonical form (RFC 8785), as invocation_digest needs
    agents = session["agents"]            # "agent:x": {"kid": ..., "authority_ref": ...}
    controller = session["controller"]    # {"kid": ..., "observed_by": ...}
    ctl = signers[controller["kid"]]
    packet: dict = {"amep_version": "0.3"}
    index: dict = {"records": {}, "notes": []}

    # authority records, signed by whoever the session names (the operator's issuer key, normally)
    plans_meta = {}
    for rec in session.get("authority", []):
        body, kid = dict(rec["record"]), rec["signer"]
        if body.get("kind") == "plan":
            plans_meta[body["id"]] = (body, kid)   # its members are filled in from the exchanges below
            continue
        group = {"mandate": "mandates", "delegation": "delegations", "revocation": "revocations",
                 "status": "statuses"}.get(body.get("kind"))
        if group is None:
            raise SessionError(f"authority record of kind {body.get('kind')!r} is not mapped")
        packet.setdefault(group, []).append(signers[kid].sign(body, v=2))

    # one interpretation of NETCONF per agent, signed by the agent's key (the host role)
    interp = {}
    for name, a in agents.items():
        iid = f"a-netconf-{name.split(':')[-1]}"
        interp[name] = iid
        packet.setdefault("interpretations", []).append(signers[a["kid"]].sign(
            {"id": iid, "kind": "interpretation", "source": "curated", "adapter": "netconf-rfc6241", "version": ADAPTER_VERSION}, v=2))

    exchanges = session["exchanges"]
    for x in exchanges:
        x["_t"] = rfc3339(x["t"])
        if "reply_t" in x:
            x["_rt"] = rfc3339(x["reply_t"])

    reads = {}   # router -> the controller's <get-config source=running> exchanges
    for x in exchanges:
        if x.get("by") == "controller" and "rpc" in x:
            _, op = _rpc_op(x["rpc"])
            if _local(op.tag) == "get-config" and _datastore(op, "source") == "running":
                reads.setdefault(x["router"], []).append(x)

    def running_at(router, t, after):
        """The latest read of the router's running config at or before t, or the first at or after t."""
        c = [x for x in reads.get(router, []) if (x["_t"] >= t if after else x["_t"] <= t)]
        return (min if after else max)(c, key=lambda x: x["_t"]) if c else None

    def target_state(router, t_req, t_done):
        b, a = running_at(router, t_req, False), running_at(router, t_done, True)
        ts = {}
        if b is not None:
            ts["before"] = config_digest(b["reply"])
        if a is not None:
            ts["after"] = config_digest(a["reply"])
        return ts

    invs, effs = [], []
    pending = {}           # router -> candidate edits not yet committed
    confirmed_open = {}    # router -> effect id of a confirmed commit not yet confirmed
    effect_of = {}         # (router, message-id) -> effect id
    plan_members: dict = {}
    timeouts: dict = {}    # router -> confirmed-commit timeouts seen

    def emit(router, x_req, x_done, agent, mid, reverses=None, restore_window=None, plan=None, what="change"):
        a = agents[agent]
        resource = f"device:{router}/running"
        inv = {"id": f"i-{router}-{mid}", "kind": "invocation", "authority_ref": a["authority_ref"],
               "interpretation_ref": interp[agent], "actor": agent, "t": x_req["t"],
               "declared": {"action": ACTION, "resource": resource, "effect": EFFECT}}
        if reverses:
            inv["reverses"] = reverses
        inv = signers[a["kid"]].sign(inv, v=2)
        invs.append(inv)
        index["records"][inv["id"]] = {"from": f"{router} rpc message-id {mid}", "what": what}
        if x_done is None or not _reply_ok(x_done["reply"]):
            index["notes"].append(f"{inv['id']}: no <ok/> in the reply, so no effect receipt")
            return None
        e = {"id": f"e-{router}-{mid}", "kind": "effect", "invocation": inv["id"], "observed_by": controller["observed_by"],
             "assurance": "L2", "executed": {"action": ACTION, "resource": resource, "effect": EFFECT, "released": [], "t": x_done["reply_t"]},
             "invocation_digest": digest(inv)}
        ts = target_state(router, x_req["_t"], x_done["_rt"])
        if ts:
            e["target_state"] = ts
        if restore_window is not None:
            e["restore_window"] = restore_window
        if reverses:
            e["reverses"] = reverses
        effs.append(ctl.sign(e, v=2))
        effect_of[(router, mid)] = e["id"]
        index["records"][e["id"]] = {"from": f"{router} rpc-reply message-id {mid}", "what": what + ", applied"}
        if plan:
            plan_members.setdefault(plan, []).append(e["id"])
        return e["id"]

    def resolve_reverses(router, ann):
        rv = ann.get("reverses")
        if rv is None:
            return None
        if (router, str(rv)) not in effect_of:
            raise SessionError(f"amep.reverses names message-id {rv} on {router}, which applied no change")
        return effect_of[(router, str(rv))]

    for x in exchanges:
        router, ann = x.get("router"), x.get("amep", {})
        if "notification" in x:
            cc = ET.fromstring(x["notification"]).find(f"{{{NCN}}}netconf-confirmed-commit")
            if cc is None or (cc.findtext(f"{{{NCN}}}confirm-event") or "").strip() != "timeout":
                continue
            rv = confirmed_open.pop(router, None)
            if rv is None:
                raise SessionError(f"a confirmed-commit timeout on {router} with no confirmed commit open")
            # the device's own timer put it back: a receipt of the controller's, with no invocation [LN-09]
            timeouts[router] = timeouts.get(router, 0) + 1
            eid = f"e-{router}-timeout-{timeouts[router]}"
            e = {"id": eid, "kind": "effect", "observed_by": controller["observed_by"], "assurance": "L2",
                 "executed": {"action": ACTION, "resource": f"device:{router}/running", "effect": EFFECT, "released": [], "t": x["t"]},
                 "reverses": rv}
            ts = target_state(router, x["_t"], x["_t"])
            if ts:
                e["target_state"] = ts
            effs.append(ctl.sign(e, v=2))
            index["records"][eid] = {"from": f"{router} notification netconf-confirmed-commit, confirm-event timeout",
                                     "what": f"the device's confirmed-commit timer reverted {rv}; no agent invocation"}
            continue
        if "rpc" not in x or x.get("by") == "controller":
            continue
        agent = x["by"]
        if agent not in agents:
            raise SessionError(f"exchange by {agent!r}, who is not in the session's agents")
        mid, op = _rpc_op(x["rpc"])
        name = _local(op.tag)
        if name == "edit-config":
            if _datastore(op, "target") == "running":
                emit(router, x, x, agent, mid, reverses=resolve_reverses(router, ann), plan=ann.get("plan"),
                     what="rollback edit" if ann.get("reverses") else "change")
            else:
                pending.setdefault(router, []).append(x)
        elif name == "commit":
            edits = pending.pop(router, [])
            conf, timeout = _confirmed(op)
            if not edits and router in confirmed_open and not conf:
                index["notes"].append(f"{router} rpc message-id {mid}: confirming commit, {confirmed_open.pop(router)} stays")
                continue
            if not edits:
                index["notes"].append(f"{router} rpc message-id {mid}: a commit with nothing to commit")
                continue
            ann = {**{k: v for e_ in edits for k, v in e_.get("amep", {}).items()}, **ann}
            eid = emit(router, edits[0], x, agent, mid, reverses=resolve_reverses(router, ann),
                       restore_window=timeout if conf else None, plan=ann.get("plan"),
                       what="rollback edit" if ann.get("reverses") else ("confirmed commit" if conf else "change"))
            if conf and eid:
                confirmed_open[router] = eid
        elif name == "cancel-commit":
            rv = confirmed_open.pop(router, None)
            if rv is None:
                raise SessionError(f"<cancel-commit> on {router} with no confirmed commit open")
            emit(router, x, x, agent, mid, reverses=rv, what="cancel-commit")
        elif name == "discard-changes":
            pending.pop(router, None)
        # get-config, get, lock, unlock and the rest change nothing and are not mapped

    for pid, (body, kid) in plans_meta.items():
        members = plan_members.get(pid, [])
        if not members:
            raise SessionError(f"plan {pid} has no members in the session")
        packet.setdefault("plans", []).append(signers[kid].sign({**body, "members": members}, v=2))
    if invs:
        packet["invocations"] = invs
    if effs:
        packet["effects"] = effs
    return packet, index


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="NETCONF session to AMEP 0.3 packet")
    ap.add_argument("session")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--test-keys", action="store_true", help="sign with the deterministic TEST keys")
    g.add_argument("--key-file", help="JSON file of your own Ed25519 seeds, by key id")
    ap.add_argument("--out", help="write the packet here (default: stdout)")
    ap.add_argument("--keys-out", help="write the public key set here")
    ap.add_argument("--index-out", help="write the exchange-to-record index here")
    a = ap.parse_args(argv)
    with open(a.session, encoding="utf-8") as f:
        session = json.load(f)
    signers = make_signers(session, a.test_keys, a.key_file)
    packet, index = adapt(session, signers)
    outputs = [(a.out, packet), (a.keys_out, public_keys(session, signers) if a.keys_out else None), (a.index_out, index)]
    for path, obj in outputs:
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(obj, f, indent=1, ensure_ascii=False)
                f.write("\n")
    if not a.out:
        sys.stdout.write(json.dumps(packet, indent=1, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
