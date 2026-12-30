# NETCONF to AMEP: an adapter for a lab pilot of the live-network cases

Venkata Ramanaiah Chintha's cases for agents that change live networks (W3C public-agent-identity, December 2026) are about real routers: a change agent pushes config, its grant is revoked or suspended, and someone has to decide whether putting things back is allowed. AMEP's readings of his 29 cases, plus LN-30 and LN-31, were committed before anything was run (f3f90a97, `interop/network-change/AMEP-READINGS.md`, on the `network-change-readings` branch), against the compensating-authority rule of spec 5.12.16 (#288).

This folder is the piece that lets those readings be tested on real lab routers. A controller sits between the agent and the routers and records the NETCONF exchanges (RFC 6241). `adapter.py` turns a recorded session into a signed AMEP 0.3 packet, and AMEP's verifier judges it. Venkat runs the routers, the controller and the keys on his own machine. AMEP supplies the adapter, the verifier and the readings to compare against.

```
python3 -I interop/netconf/check.py     # adapter + Python verifier on every session, compared with the committed readings
python3 -I interop/netconf/adapter.py interop/netconf/sessions/LN-06.json --test-keys --out /tmp/LN-06.packet.json
```

Python standard library only for the mapping (`xml.etree`, `hashlib`, `json`). Signing reuses the reference verifier's `Signer` (Ed25519 over the spec 12.2 signing input), which needs `cryptography`, the same as the reference verifier.

## What's here

- `adapter.py`: session file in, AMEP 0.3 packet out (plus the public key set, and an index from each NETCONF exchange to the record it became).
- `sessions/`: six hand-written sessions, RFC 6241-shaped XML with `ietf-interfaces` (RFC 8343) config. Nothing here was captured from a device or a network. They're signed with the suite's deterministic TEST keys, which are derived from each key id and must never be used for anything else.
- `expected.json`: the committed reading for each case, copied from f3f90a97. These are what the readings said before any case was encoded, not what the verifier says.
- `check.py`: runs the adapter, runs the Python verifier, and compares the result for each case's subject with its reading. It exits 1 on any mismatch, and a mismatch is reported, never fixed by editing `expected.json`.
- `packets/`: the packets the adapter produces from the sessions, and `keys.json`. `check.py --write` rebuilds them; they are byte-for-byte reproducible.

## The results

| Case | Session | Reading (f3f90a97) | Verifier | |
|---|---|---|---|---|
| LN-01 | A change in plan `pl-1`, inside the grant's window | `preserved` | `preserved` | match |
| LN-06 | Suspended at 02:20 with no reason; the agent puts its own change back at 02:30 | `preserved`, `review_required: true` | `preserved`, `review_required: true`, basis `restore:e-r1-102`, `restore_deadline:grant` | match |
| LN-08 | Revoked at 02:20; grant restore window 7200 s, plan's 10800 s; rollback applied at 04:31 | `violated` (I6), `window_expired`, source `grant` | `violated` (I6), `restore refused (window_expired), the deadline being the grant's` | match |
| LN-09 | Confirmed commit (timeout 600), grant revoked at 01:52, the router's timer reverts at 02:00:06 | `preserved`: no agent action to judge | `unresolved` (I11), need `invocation` | **differs** |
| LN-19 | Revoked at 02:20; the rollback leaves a third config | `violated`, `state_mismatch` | `violated` (I6), `restore refused (state_mismatch)` | match |
| LN-22 | Another agent, under its own grant, changed the router at 02:05; revoked at 02:20; rollback at 02:30 | `violated`, `later_change` | `violated` (I6), `restore refused (later_change)` | match |

**LN-09 is a real gap, not an adapter bug.** The reading says the device's own timer acts under no agent grant, so there's nothing to judge. But AMEP has no form for an effect that nobody asked for. Spec 10.4 makes any effect without an invocation in the packet `unresolved` (I11), because a verifier can't tell it from a bypass or an assembler that dropped the call, and the effect schema requires `invocation` too. The agent's own confirmed commit reads `preserved`. Only the timer's revert is stuck. A follow-up could give a receiver-initiated reversal its own form, for example an effect that names in `reverses` an effect whose receipt set a `restore_window`, signed by the same receiver, at or after that window ends. That's a revert the earlier receipt already announced, not a bypass. That's for the list to decide, so `expected.json` keeps the reading and `check.py` exits 1 until then.

## The session file

One JSON file per recorded session:

- `keys`: each key id with its `roles` and `operator` (and `clock_skew`). Typically the operator's key (`issuer`), one per agent (`host`), and the controller's (`observer`).
- `agents`: each agent's name, its key id, and the grant it acts under (`authority_ref`).
- `controller`: its key id and the `observed_by` it signs receipts as.
- `authority`: the grant, plan, revocation and suspension records, unsigned, each with the key id that signs it. A plan's `members` are filled in by the adapter from the exchanges.
- `exchanges`, in order. Each has `t` (RFC 3339), `router`, and `by` (an agent's name, or `controller`), then either `rpc` / `reply_t` / `reply` (the XML as sent and received), or `notification` (the XML of a NETCONF notification). An agent's exchange may carry `amep`: `{"plan": "pl-1"}` puts the change in a plan, and `{"reverses": "<message-id>"}` marks a rollback edit as undoing the change that rpc applied. NETCONF has no way to say what an edit undoes, so whoever starts the rollback has to say it.

The controller reads the running config with `<get-config><source><running/></source></get-config>` before and after each change, and those replies are exchanges too, with `by: controller`.

## Canonicalization

`target_state.before` and `after` are `sha256:<hex>` over the UTF-8 bytes of the canonical running config: the latest controller read at or before the request, and the first at or after the change took effect.

For an XML `<get-config>` reply, the canonical form is built from the children of `<data>`:

- each element on its own line, as `<{namespace-uri}local-name attr="v" ...>`, with attributes sorted by name. Prefixes don't matter, only the namespace URIs;
- element text with every run of whitespace (spaces, tabs, CR, LF) collapsed to one space and trimmed. Whitespace-only text and all tails are dropped;
- children in document order, since ordered-by-user lists depend on it, with two spaces of indent per level and LF after every line;
- comments and processing instructions are dropped.

For a CLI-style running config (a `<data>` that holds only text, or a reply that isn't XML at all, such as FRR's `show running-config`): CRLF and CR become LF, trailing whitespace goes from each line, runs of blank lines become one, and leading and trailing blank lines are removed.

So two reads of the same config agree even when the device indents differently, uses prefixes, or sends CRLF. LN-06's after-read is formatted that way on purpose, and its digest still equals the before-state's. The canonical form keeps element order, so a device that reorders a system-ordered list between reads would show as a change. If that happens on a real router, that's something to look at before trusting a `state_mismatch`.

## How the records map to AMEP

| NETCONF | AMEP record | Signed by |
|---|---|---|
| `<edit-config>` on candidate, then the agent's `<commit>` (or `<edit-config>` on running) | invocation `i-<router>-<message-id of the commit or edit>`: `net.configure` on `device:<router>/running`, `write_shared`, at the time of the first edit | the agent's key |
| the `<ok/>` reply that applied it | effect `e-<router>-<message-id>`, `invocation_digest`, `target_state {before, after}`, `assurance: L2` | the controller |
| `<commit><confirmed/><confirm-timeout>N</confirm-timeout></commit>` | the effect also gets `restore_window: N` (600 when the timeout is left out, RFC 6241 8.4.5.1) | the controller |
| a confirming `<commit/>` with nothing new | no record. It's listed in the index, and the change it confirms stands | |
| `<cancel-commit>` | invocation and effect with `reverses` naming the open confirmed commit's effect | agent, controller |
| a rollback edit marked `amep.reverses` | invocation and effect with `reverses` naming that change's effect | agent, controller |
| `netconf-confirmed-commit` notification with `confirm-event` `timeout` (RFC 6470) | effect `e-<router>-timeout-<n>` with `reverses`, **no invocation** [LN-09] | the controller |
| `amep.plan` on an edit | the effect is a member of that plan record | the plan's signer |
| `<get-config>`, `<get>`, `<lock>`, `<unlock>`, `<discard-changes>` | nothing (the controller's `<get-config>` replies feed `target_state`) | |

The interpretation record (`adapter: netconf-rfc6241`) is signed by each agent's key, as a host signs its own.

## Run it yourself in a lab

These are steps for running it on your own machine with your own keys. Nothing here was run by AMEP: no containers, images or routers.

1. **Routers.** Install containerlab and Docker (https://containerlab.dev/install/). Nokia SR Linux is the easiest fit because it has a NETCONF server built in. A two-node topology, `lab.clab.yml`:

   ```yaml
   name: amep-netconf
   topology:
     nodes:
       r1: {kind: nokia_srlinux, image: ghcr.io/nokia/srlinux}
       r2: {kind: nokia_srlinux, image: ghcr.io/nokia/srlinux}
     links:
       - endpoints: ["r1:e1-1", "r2:e1-1"]
   ```

   `sudo containerlab deploy -t lab.clab.yml`. Then check that the NETCONF server is on (`info system netconf-server` in `sr_cli`, port 830) and that the `<hello>` lists `:candidate` and `:confirmed-commit:1.1`. Releases differ here, so check your own. SR Linux uses its own YANG models rather than `ietf-interfaces`. That's fine, because the canonicalization doesn't care which model the config is in.

   FRR works too, but stock FRR images don't speak NETCONF. You'd need a build with the sysrepo northbound plugin and netopeer2 in the container. Or you can keep FRR's text config and have the controller send its `show running-config` as the before and after reads, since the text canonicalization covers that.

2. **Controller and recorder.** Any NETCONF client works (ncclient is the usual one in Python). The controller has to:
   - log every rpc and reply verbatim, with times in RFC 3339 UTC, the router, and which agent asked;
   - read `<get-config source=running>` before and after each change;
   - subscribe to notifications (`<create-subscription>`, RFC 5277) and log the `netconf-confirmed-commit` ones, so a timeout revert gets recorded;
   - write all of it out in the session-file shape above. `sessions/LN-09.json` is a complete example.

3. **Keys.** One Ed25519 seed per key id, in a file only you can read:

   ```
   python3 -I -c "import os, json; print(json.dumps({k: {'seed_hex': os.urandom(32).hex()} for k in ['lab-operator', 'lab-agent', 'lab-controller']}, indent=1))" > mykeys.json
   ```

   Then use the same key ids, with their roles and operators, in the session's `keys`.

4. **The cases.** Run the case on the routers, with the grant, plan, revocation or suspension records written into `authority` at the times they happened. LN-09 is the simplest one to start with: a confirmed commit with `<confirm-timeout>600</confirm-timeout>`, then no confirm. The router reverts on its own after ten minutes.

5. **Adapter and verifier.**

   ```
   python3 -I interop/netconf/adapter.py my-session.json --key-file mykeys.json --out packet.json --keys-out keys.json --index-out index.json
   python3 -I packages/python/src/amep_protocol/cli.py verify packet.json --keys keys.json
   ```

   The verifier exits 0 for preserved, 1 for violated and 2 for unresolved, with one line per call. `index.json` says which exchange became which record. Compare each case with its row in `AMEP-READINGS.md`. Where they differ, that's the useful part, so send it to the list.
