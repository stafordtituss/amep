"""In-car agents as AMEP evidence: synthetic packets for six automotive scenarios, checked by both reference verifiers.

The scenarios (see README.md):
  a  voice fuel payment at the pump through a payment provider, under a per-trip cap
  b  parking and charging under a weekly ceiling, with an approval's max_total and shown_total (spec 5.10.3)
  c  fleet operator -> driver -> agent delegation, and the fleet card against the driver's own wallet
  d  an offline car: the driver revokes the agent from the phone, the car pays later, on two clocks (spec 5.12.2)
  e  OTA update consent bound to the exact package, inside the filed scope, and withdrawn (spec 5.10.2)
  f  robotaxi remote-assistance advice as an approval with standing (spec 5.10.1)

Vehicle state that a scenario refers to is carried in `x-vss` members, named by COVESA VSS v6.1 paths. Verifiers
ignore `x-` members (spec 5.2); they are there to show where the VSS data sits, not to be judged.

Every party, name, VIN, amount and package here is synthetic. Every record is signed with a deterministic TEST key
(seed = SHA-256 of a public label and the key id); never use them for anything else.

  python3 -I interop/automotive/generate.py            write packets/, sequences.json, keys.json, results.json
  python3 -I interop/automotive/generate.py --check    rebuild in memory and compare with the files on disk

expected.json was committed before this script existed. This script compares both verifiers' results with it and
with each other, and never edits it.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from amep_protocol.core import approval_digest, capped_digest, digest, evaluate, signing_input, verdict  # noqa: E402

VSS_RELEASE = "COVESA/vehicle_signal_specification v6.1 (tag v6.1, 2026-09-17), spec/ folder"


class Key:
    """A deterministic Ed25519 TEST key for this example only."""

    def __init__(self, kid: str, roles, operator: str, skew=None, controller: str | None = None):
        seed = hashlib.sha256(f"amep-automotive-example-v1:{kid}".encode()).digest()
        self.kid, self.roles, self.operator, self.skew, self.controller = kid, list(roles), operator, skew, controller
        self.key = Ed25519PrivateKey.from_private_bytes(seed)

    def public(self) -> dict:
        raw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        out = {"kid": self.kid, "alg": "Ed25519", "x": raw.hex(), "roles": self.roles, "operator": self.operator}
        if self.controller:
            out["controller"] = self.controller
        if self.skew is not None:
            out["clock_skew"] = self.skew
        return out

    def sign(self, body: dict) -> dict:
        body = {k: v for k, v in body.items() if k != "proof"}
        proof = {"kid": self.kid, "alg": "Ed25519", "v": 2}
        return {**body, "proof": {**proof, "sig": self.key.sign(signing_input({**body, "proof": proof})).hex()}}


# ---------------- parties ----------------
DRIVER = Key("driver-wei-passkey", ["issuer", "approver"], "op:driver-wei", 1, "user:driver-wei")   # phone passkey, NTP clock
CAR = Key("cabin-agent-host", ["host"], "op:oem-vehicle", 2)                     # the in-car agent runtime, GNSS-disciplined
HMI = Key("vehicle-hmi", ["approver"], "op:oem-vehicle", 2)                      # the infotainment screen's own key
CARLOG = Key("vehicle-payment-log", ["observer"], "op:oem-vehicle", 2)           # the car's own payment log
PAY = Key("payment-provider", ["observer"], "op:payment-provider", 1)            # moves the money, signs L3 receipts
STATION = Key("station-0417-pos", ["observer"], "op:station-0417", 1, "merchant:station-0417.example")  # the payee
PARKNET = Key("parking-network-gate", ["observer"], "op:parking-network")        # names an operator, declares no skew
OEMSTATUS = Key("oem-account-status", ["issuer"], "op:oem-cloud", 1)             # answers revocation status lookups
FLEET = Key("fleet-admin", ["issuer"], "op:fleet-ops", 1, "org:fleet-ops.example")
DRIVERLI = Key("driver-li-passkey", ["issuer", "approver"], "op:driver-li", 1, "user:driver-li")
OEMREG = Key("oem-regulatory-affairs", ["issuer"], "op:oem-cloud", 1, "oem:example-motors")
OEMSUMS = Key("oem-sums", ["issuer"], "op:oem-cloud", 1)
OTA = Key("ota-backend", ["host"], "op:oem-cloud", 1)
VIN = "LEXAMPLE0SYNTH001"
VHSM = Key("vehicle-hsm-update-client", ["observer"], f"op:vehicle/{VIN}", 30)  # parked overnight on its RTC: 30 s
OEMLOG = Key("oem-campaign-log", ["observer"], "op:oem-cloud", 1)
RAFLEET = Key("robotaxi-fleet-safety", ["issuer"], "op:robotaxi-fleet", 1, "org:robotaxi-fleet.example")
ADS = Key("robotaxi-ads-host", ["host"], "op:robotaxi-fleet", 1)
RECORDER = Key("robotaxi-data-recorder", ["observer"], "op:vehicle-recorder/RT-042", 1)
RA193 = Key("ra-console-0193", ["approver"], "op:ra-contractor", 1, "staff:ra-0193")
RA457 = Key("ra-console-0457", ["approver"], "op:ra-contractor", 1, "staff:ra-0457")
RA012 = Key("ra-console-inhouse-0012", ["approver"], "op:robotaxi-fleet", 1, "staff:fleet-0012")
ALL = [DRIVER, CAR, HMI, CARLOG, PAY, STATION, PARKNET, OEMSTATUS, FLEET, DRIVERLI, OEMREG, OEMSUMS, OTA, VHSM, OEMLOG,
       RAFLEET, ADS, RECORDER, RA193, RA457, RA012]


def keyset() -> dict:
    return {k.kid: k.public() for k in ALL}


def T(s: str) -> str:
    """China Standard Time, as the scenarios are set in China."""
    return f"2026-{s}+08:00"


UNIT = "iso4217:CNY"
PROVIDER = "payments.provider.example"
AGENT = "agent:cabin-assistant"
LOC = "sha256:" + hashlib.sha256(b"synthetic-location:31.2304,121.4737").hexdigest()   # digest only, not the position


def money(amount: str) -> dict:
    return {"amount": amount, "unit": UNIT}


def body(action, resource, effect, t, value=None, audience=None) -> dict:
    out = {"action": action, "resource": resource, "effect": effect, "released": [], "t": t}
    if value is not None:
        out["value"] = money(value)
    if audience is not None:
        out["audience"] = audience
    return out


def interp(signer: Key, iid: str, adapter: str) -> dict:
    return signer.sign({"id": iid, "kind": "interpretation", "source": "curated", "adapter": adapter, "version": "2026.12"})


A_CAR, A_OTA, A_ADS = interp(CAR, "a-car", "cabin-agent-tools"), interp(OTA, "a-ota", "ota-campaign-map"), \
    interp(ADS, "a-ads", "ads-remote-assist-map")


def invocation(iid, auth, t, action, resource, effect, *, host=CAR, interp_ref="a-car", actor=AGENT, value=None,
               approval=None, reserve=None, vss=None) -> dict:
    declared = {"action": action, "resource": resource, "effect": effect}
    if value is not None:
        declared["value"] = money(value)
    o = {"id": iid, "kind": "invocation", "authority_ref": auth, "interpretation_ref": interp_ref, "actor": actor, "t": t,
         "declared": declared}
    if approval:
        o["approval_ref"] = approval
    if reserve:
        o["reserve"] = money(reserve)
    if vss:
        o["x-vss"] = vss
    return host.sign(o)


def receipt(inv: dict, executed: dict, *, signer=PAY, observed_by=PROVIDER, assurance="L3", period=None, total=None,
            window_from=None) -> dict:
    x = copy.deepcopy(executed)
    if total is not None:
        x["value"]["period_spent"] = {str(period): {"from": window_from, "total": total}}
    return signer.sign({"id": f"e-{inv['id']}", "kind": "effect", "invocation": inv["id"], "observed_by": observed_by,
                        "assurance": assurance, "invocation_digest": digest(inv), "executed": x})


def packet(*objs) -> dict:
    member = {"mandate": "mandates", "delegation": "delegations", "interpretation": "interpretations",
              "invocation": "invocations", "effect": "effects", "approval": "approvals", "revocation": "revocations",
              "status": "statuses"}
    out = {"amep_version": "0.3"}
    for o in objs:
        out.setdefault(member[o["kind"]], []).append(o)
    return out


# ---------------- a: fuel at the pump ----------------
TRIP_START, TRIP_END, TRIP = T("12-18T08:00:00"), T("12-18T16:00:00"), 28800
M_DRIVER = DRIVER.sign({"id": "m-driver", "kind": "mandate", "principal": "user:driver-wei", "subject_agent": AGENT,
                        "issued_at": T("12-01T09:00:00"),
                        "claims": {"actions": ["pay.fuel", "pay.parking", "pay.charging", "pay.tickets"],
                                   "resources": ["merchant:*", "parking:*", "cpo:*"], "ceiling": "financial",
                                   "nbf": T("12-01T00:00:00"), "exp": "2027-12-01T00:00:00+08:00"}})
D_TRIP = DRIVER.sign({"id": "d-trip", "kind": "delegation", "parent": "m-driver", "delegate": AGENT,
                      "issued_at": TRIP_START,
                      "claims": {"actions": ["pay.fuel", "pay.parking"], "resources": ["merchant:*", "parking:*"],
                                 "ceiling": "financial", "nbf": TRIP_START, "exp": TRIP_END,
                                 "limits": [{"unit": UNIT, "per_period": "500.00", "period": TRIP, "counted_by": PROVIDER}]},
                      "x-note": "the driver's trip budget, set at trip start; the provider counts it on a trip-scoped payment token"})
PUMP6, PUMP_OTHER = "merchant:station-0417.example/pump/6", "merchant:station-0522.example/pump/2"
FUEL_VSS = {"Vehicle.Powertrain.FuelSystem.RelativeLevel": 11, "Vehicle.Powertrain.FuelSystem.IsFuelLevelLow": True,
            "Vehicle.CurrentLocation": LOC}


def fuel_call(iid, t, amount, resource=PUMP6, approval=None, declared=None):
    return invocation(iid, "d-trip", t, "pay.fuel", resource, "financial", value=declared or amount, approval=approval,
                      vss=FUEL_VSS)


def fuel_receipt(inv, t, amount, total, **kw):
    return receipt(inv, body("pay.fuel", inv["declared"]["resource"], "financial", t, amount), period=TRIP, total=total,
                   window_from=TRIP_START, **kw)


def fuel_approval(signer, resource=PUMP6, amount="560.00", presence="webauthn"):
    issued = T("12-18T09:11:50")
    return signer.sign({"id": "ap-fuel", "kind": "approval",
                        "effect_digest": approval_digest(body("pay.fuel", resource, "financial", None, amount)),
                        "presence": presence, "approver": "user:driver-wei", "issued_at": issued, "nbf": issued,
                        "expiry": T("12-18T09:21:50"),
                        "x-hmi": {"prompt": "Pay 560.00 CNY at station 0417, pump 6?", "shown_on": "Vehicle.Cabin infotainment screen"}})


def scenario_a():
    t, te = T("12-18T09:12:00"), T("12-18T09:12:40")
    base = (M_DRIVER, D_TRIP, A_CAR)
    p = {}
    i = fuel_call("i-a1", t, "320.00")
    p["a1-fuel-within-the-trip-cap"] = packet(*base, i, fuel_receipt(i, te, "320.00", "320.00"))
    i = fuel_call("i-a2", t, "560.00")
    p["a2-fuel-over-the-trip-cap"] = packet(*base, i, fuel_receipt(i, te, "560.00", "560.00"))
    ap = fuel_approval(DRIVER)
    i3 = fuel_call("i-a3", t, "560.00", approval="ap-fuel")
    a3 = packet(*base, ap, i3, fuel_receipt(i3, te, "560.00", "560.00"))
    p["a3-over-the-cap-with-the-drivers-confirmation"] = a3
    i = fuel_call("i-a4", t, "560.00", resource=PUMP_OTHER, approval="ap-fuel")
    p["a4-confirmation-replayed-at-a-second-station"] = packet(*base, ap, i, fuel_receipt(i, te, "560.00", "560.00"))
    i = fuel_call("i-a6", t, "320.00")
    p["a6-only-the-cars-own-payment-log"] = packet(*base, i, receipt(
        i, body("pay.fuel", PUMP6, "financial", te, "320.00"), signer=CARLOG, observed_by="payment-log.cabin.oem.example",
        assurance="L1"))
    i = fuel_call("i-a7", t, "320.00")
    p["a7-only-the-stations-own-record"] = packet(*base, i, receipt(
        i, body("pay.fuel", PUMP6, "financial", te, "320.00"), signer=STATION, observed_by="pos.station-0417.example"))
    hap = fuel_approval(HMI, presence="host_ui")
    i = fuel_call("i-a8", t, "560.00", approval="ap-fuel")
    p["a8-confirmation-signed-by-the-cars-own-screen"] = packet(*base, hap, i, fuel_receipt(i, te, "560.00", "560.00"))
    i = fuel_call("i-a9", t, "380.00", declared="320.00")
    p["a9-the-pump-debited-more-than-the-agent-asked"] = packet(*base, i, fuel_receipt(i, te, "380.00", "380.00"))

    i5 = fuel_call("i-a5", T("12-18T09:16:00"), "560.00", approval="ap-fuel")
    seq = {"a5-the-same-confirmation-used-for-a-second-fill": [
        ("the confirmed 560.00 fill (as a3)", a3),
        ("four minutes later, a second 560.00 at the same pump citing the same confirmation",
         packet(*base, ap, i5, fuel_receipt(i5, T("12-18T09:16:40"), "560.00", "1120.00")))]}
    return p, seq


# ---------------- b: weekly charging and parking ceiling ----------------
WEEK, WEEKLEN = T("12-14T00:00:00"), 604800
M_CHARGE = DRIVER.sign({"id": "m-charge", "kind": "mandate", "principal": "user:driver-wei", "subject_agent": AGENT,
                        "issued_at": T("12-13T20:00:00"),
                        "claims": {"actions": ["pay.charging", "pay.parking"], "resources": ["cpo:*", "parking:*"],
                                   "ceiling": "financial", "nbf": WEEK, "exp": "2027-06-14T00:00:00+08:00",
                                   "limits": [{"unit": UNIT, "per_period": "600.00", "period": WEEKLEN, "counted_by": PROVIDER}]}})
EVSE = "cpo:charge-east.example/evse/CN-E01-0042"
GARAGE = "parking:mall-garage.example/exit-1"
CHARGE_VSS = {"Vehicle.Powertrain.TractionBattery.StateOfCharge.Current": 18.5,
              "Vehicle.Powertrain.TractionBattery.Charging.EvseId": "CN*E01*0042",
              "Vehicle.Powertrain.TractionBattery.Charging.ChargeLimit": 80}


def weekly(iid, t, te, amount, total, action="pay.charging", resource=EVSE, approval=None):
    i = invocation(iid, "m-charge", t, action, resource, "financial", approval=approval, reserve="300.00" if approval else None,
                   vss=CHARGE_VSS if action == "pay.charging" else None)
    return i, receipt(i, body(action, resource, "financial", te, amount), period=WEEKLEN, total=total, window_from=WEEK)


def charge_approval(max_total="800.00", shown=None):
    issued = T("12-17T18:00:00")
    o = {"id": "ap-charge", "kind": "approval",
         "effect_digest": capped_digest(body("pay.charging", EVSE, "financial", None, "0")),
         "max_value": money("300.00"), "max_total": {"amount": max_total, "unit": UNIT, "period": WEEKLEN},
         "presence": "webauthn", "approver": "user:driver-wei", "issued_at": issued, "nbf": issued,
         "expiry": T("12-17T20:00:00")}
    if shown is not None:
        o["shown_total"] = money(shown)
    o["x-hmi"] = {"prompt": "This charge may take you over your 600.00 weekly limit. Allow up to 300.00?",
                  "week_total_shown": shown}
    return DRIVER.sign(o)


def scenario_b():
    t, te = T("12-17T18:00:30"), T("12-17T18:45:00")
    p = {}
    i, e = weekly("i-b2", t, te, "250.00", "650.00")
    p["b2-charging-over-the-weekly-ceiling"] = packet(M_CHARGE, A_CAR, i, e)
    i, e = weekly("i-b3", t, te, "250.00", "650.00", approval="ap-charge")
    p["b3-over-the-weekly-limit-approved-under-max-total"] = packet(M_CHARGE, A_CAR, charge_approval(), i, e)
    i, e = weekly("i-b4", t, te, "250.00", "850.00", approval="ap-charge")
    p["b4-over-the-approvals-own-max-total"] = packet(M_CHARGE, A_CAR, charge_approval(), i, e)
    i1, e1 = weekly("i-b5-tue", T("12-15T12:00:00"), T("12-15T12:40:00"), "200.00", "200.00")
    i2, e2 = weekly("i-b5-wed", T("12-16T12:00:00"), T("12-16T12:40:00"), "200.00", "400.00")
    i3, e3 = weekly("i-b5-thu", t, te, "250.00", "650.00", approval="ap-charge")
    p["b5-the-car-screen-understated-the-weeks-total"] = packet(M_CHARGE, A_CAR, charge_approval(shown="150.00"),
                                                                 i1, e1, i2, e2, i3, e3)
    i1, e1 = weekly("i-b6-tue", T("12-15T12:00:00"), T("12-15T12:40:00"), "150.00", "150.00")
    i2, e2 = weekly("i-b6-park", T("12-17T17:59:30"), T("12-17T17:59:59"), "250.00", "400.00", action="pay.parking",
                    resource=GARAGE)
    i3, e3 = weekly("i-b6-thu", t, te, "250.00", "650.00", approval="ap-charge")
    p["b6-an-earlier-charge-too-close-to-the-confirmation"] = packet(M_CHARGE, A_CAR, charge_approval(shown="150.00"),
                                                                      i1, e1, i2, e2, i3, e3)
    return p, {}


# ---------------- c: fleet -> driver -> agent ----------------
FLEET_CARD, WALLET = "payacct:fleet-card-7781", "payacct:wallet-driver-li"
M_FLEET = FLEET.sign({"id": "m-fleet", "kind": "mandate", "principal": "org:fleet-ops.example", "subject_agent": "user:driver-li",
                      "issued_at": T("12-01T09:00:00"),
                      "claims": {"actions": ["pay.fuel", "pay.parking", "pay.toll"],
                                 "resources": ["merchant:*", "parking:*", "toll:*"], "ceiling": "financial",
                                 "nbf": T("12-01T00:00:00"), "exp": "2027-03-01T00:00:00+08:00", "audiences": [FLEET_CARD],
                                 "limits": [{"unit": UNIT, "per_effect": "600.00"}]}})
M_PERSONAL = DRIVERLI.sign({"id": "m-personal", "kind": "mandate", "principal": "user:driver-li", "subject_agent": AGENT,
                            "issued_at": T("12-01T09:00:00"),
                            "claims": {"actions": ["pay.fuel", "pay.tickets"], "resources": ["merchant:*"],
                                       "ceiling": "financial", "nbf": T("12-01T00:00:00"),
                                       "exp": "2027-12-01T00:00:00+08:00", "audiences": [WALLET]}})


def d_driver(actions=("pay.fuel", "pay.parking"), per_effect="400.00"):
    return DRIVERLI.sign({"id": "d-driver", "kind": "delegation", "parent": "m-fleet", "delegate": AGENT,
                          "issued_at": T("12-18T07:00:00"),
                          "claims": {"actions": list(actions), "resources": ["merchant:*", "parking:*"], "ceiling": "financial",
                                     "nbf": T("12-18T07:00:00"), "exp": T("12-18T19:00:00"), "audiences": [FLEET_CARD],
                                     "limits": [{"unit": UNIT, "per_effect": per_effect}]}})


def scenario_c():
    t, te = T("12-18T11:30:00"), T("12-18T11:30:40")
    cinema = "merchant:cinema-88.example/screen-3"
    p = {}

    def one(auth, action, resource, amount, audience, iid):
        i = invocation(iid, auth, t, action, resource, "financial", value=amount)
        return i, receipt(i, body(action, resource, "financial", te, amount, audience))
    i, e = one("d-driver", "pay.fuel", PUMP6, "320.00", FLEET_CARD, "i-c1")
    p["c1-fleet-fuel-through-the-drivers-delegation"] = packet(M_FLEET, d_driver(), A_CAR, i, e)
    i, e = one("d-driver", "pay.fuel", PUMP6, "320.00", FLEET_CARD, "i-c2")
    p["c2-driver-widens-the-fleet-scope"] = packet(M_FLEET, d_driver(("pay.fuel", "pay.parking", "pay.retail")), A_CAR, i, e)
    i, e = one("d-driver", "pay.fuel", PUMP6, "700.00", FLEET_CARD, "i-c3")
    p["c3-driver-raises-the-per-payment-cap"] = packet(M_FLEET, d_driver(per_effect="2000.00"), A_CAR, i, e)
    i, e = one("d-driver", "pay.tickets", cinema, "90.00", FLEET_CARD, "i-c4")
    p["c4-cinema-tickets-on-the-fleet-chain"] = packet(M_FLEET, d_driver(), A_CAR, i, e)
    i, e = one("m-personal", "pay.tickets", cinema, "90.00", WALLET, "i-c5")
    p["c5-cinema-tickets-on-the-drivers-own-mandate"] = packet(M_PERSONAL, A_CAR, i, e)
    i, e = one("m-personal", "pay.tickets", cinema, "90.00", FLEET_CARD, "i-c6")
    p["c6-personal-tickets-charged-to-the-fleet-card"] = packet(M_PERSONAL, A_CAR, i, e)
    i, e = one("d-driver", "pay.fuel", PUMP6, "320.00", FLEET_CARD, "i-c7")
    p["c7-the-export-left-out-the-drivers-delegation"] = packet(M_FLEET, A_CAR, i, e)
    return p, {}


# ---------------- d: an offline car, a revocation from the phone ----------------
EXIT = "parking:garage-0091.example/exit-2"
OFFLINE_VSS = {"Vehicle.Connectivity.IsConnectivityAvailable": False, "Vehicle.CurrentLocation": LOC}
REVOKE = DRIVER.sign({"id": "r-agent-payments", "kind": "revocation", "target": "m-driver", "t": T("12-18T10:00:00"),
                      "reason": "agent payments switched off in the phone app"})
M_LIVE = DRIVER.sign({"id": "m-driver-live", "kind": "mandate", "principal": "user:driver-wei", "subject_agent": AGENT,
                      "issued_at": T("12-01T09:00:00"),
                      "revocation": {"status_ref": "https://accounts.oem.example/amep/status/m-driver-live"},
                      "claims": M_DRIVER["claims"]})


def scenario_d():
    p = {}

    def pay_exit(iid, t, te, auth="m-driver", signer=PAY, observed_by=PROVIDER):
        i = invocation(iid, auth, t, "pay.parking", EXIT, "financial", value="18.00", vss=OFFLINE_VSS)
        return i, receipt(i, body("pay.parking", EXIT, "financial", te, "18.00"), signer=signer, observed_by=observed_by)
    i, e = pay_exit("i-d1", T("12-18T09:57:00"), T("12-18T09:57:02"))
    p["d1-paid-before-the-revocation"] = packet(M_DRIVER, A_CAR, REVOKE, i, e)
    i, e = pay_exit("i-d2", T("12-18T09:58:00"), T("12-18T10:23:05"))
    p["d2-paid-after-the-revocation-with-the-car-clock-behind"] = packet(M_DRIVER, A_CAR, REVOKE, i, e)
    i, e = pay_exit("i-d3", T("12-18T09:59:59"), T("12-18T10:00:01"))
    p["d3-paid-within-the-two-clock-bound"] = packet(M_DRIVER, A_CAR, REVOKE, i, e)
    i, e = pay_exit("i-d4", T("12-18T09:59:30"), T("12-18T10:00:40"), signer=PARKNET, observed_by="gates.parking-network.example")
    p["d4-forty-seconds-after-on-a-clock-that-declares-no-skew"] = packet(M_DRIVER, A_CAR, REVOKE, i, e)
    i, e = pay_exit("i-d5", T("12-18T09:59:30"), T("12-18T10:00:40"))
    p["d5-the-same-forty-seconds-on-declared-clocks"] = packet(M_DRIVER, A_CAR, REVOKE, i, e)
    i, e = pay_exit("i-d6", T("12-18T09:57:00"), T("12-18T09:57:02"), auth="m-driver-live")
    cached = OEMSTATUS.sign({"id": "st-cached", "kind": "status", "target": "m-driver-live", "as_of": T("12-18T09:45:00")})
    p["d6-mandate-wants-live-status-and-the-car-was-offline"] = packet(M_LIVE, A_CAR, cached, i, e)
    return p, {}


# ---------------- e: OTA consent and filed scope ----------------
def pkg(label: str) -> str:
    return hashlib.sha256(f"synthetic-ota-package:{label}".encode()).hexdigest()


PKG_A, PKG_B, PKG_C = pkg("ivi-2026.50.1"), pkg("ivi-2026.50.2"), pkg("adas-2026.51.0-not-filed")
M_FILING = OEMREG.sign({"id": "m-filing", "kind": "mandate", "principal": "oem:example-motors", "issued_at": T("12-10T09:00:00"),
                        "claims": {"actions": ["ota.install"],
                                   "resources": [f"ota:pkg/sha256:{PKG_A}/*", f"ota:pkg/sha256:{PKG_B}/*"],
                                   "ceiling": "write_shared", "nbf": T("12-10T00:00:00"), "exp": "2027-06-10T00:00:00+08:00",
                                   "budget": 0},
                        "x-filing": {"regime": "MIIT/SAMR Notice [2025] No. 45 OTA filing (synthetic record)",
                                     "filing_no": "SYNTH-OTA-2026-0417", "model": "EXAMPLE-EV1",
                                     "note": "who should sign the filed scope is an open question; here the OEM's regulatory-affairs key"}})
D_VEHICLE = OEMSUMS.sign({"id": "d-vehicle", "kind": "delegation", "parent": "m-filing", "delegate": "agent:ota-scheduler",
                          "issued_at": T("12-11T09:00:00"), "approval": {"by": [DRIVER.kid]},
                          "claims": {"actions": ["ota.install"],
                                     "resources": [f"ota:pkg/sha256:{PKG_A}/vehicle/{VIN}/*", f"ota:pkg/sha256:{PKG_B}/vehicle/{VIN}/*"],
                                     "ceiling": "write_shared", "nbf": T("12-11T00:00:00"), "exp": "2027-06-10T00:00:00+08:00",
                                     "budget": 0},
                          "x-vss": {"Vehicle.VehicleIdentification.VIN": VIN}})


def install_res(p, ecu="ivi"):
    return f"ota:pkg/sha256:{p}/vehicle/{VIN}/ecu/{ecu}"


def ota_consent(p=PKG_A, ecu="ivi"):
    issued = T("12-17T20:00:00")
    return DRIVER.sign({"id": "ap-ota", "kind": "approval",
                        "effect_digest": approval_digest(body("ota.install", install_res(p, ecu), "write_shared", None)),
                        "presence": "webauthn", "approver": "user:driver-wei", "issued_at": issued, "nbf": issued,
                        "expiry": T("12-18T06:00:00"),
                        "x-hmi": {"prompt": "Install update 2026.50.1 for the infotainment unit tonight at 02:00?",
                                  "package_sha256": p}})


WITHDRAW = DRIVER.sign({"id": "wd-ota", "kind": "revocation", "target": "ap-ota", "t": T("12-17T22:10:00"),
                        "reason": "owner postponed the update in the phone app"})


def scenario_e():
    p = {}

    def install(iid, t, te, p_=PKG_A, ecu="ivi", signer=VHSM, observed_by=f"vehicle:{VIN}/update-client", assurance="L3"):
        r = install_res(p_, ecu)
        i = invocation(iid, "d-vehicle", t, "ota.install", r, "write_shared", host=OTA, interp_ref="a-ota",
                       actor="agent:ota-scheduler", approval="ap-ota")
        return i, receipt(i, body("ota.install", r, "write_shared", te), signer=signer, observed_by=observed_by, assurance=assurance)
    base = (M_FILING, D_VEHICLE, A_OTA)
    t, te = T("12-18T02:00:00"), T("12-18T02:03:00")
    i, e = install("i-e1", t, te)
    p["e1-ota-install-with-consent-in-filed-scope"] = packet(*base, ota_consent(), i, e)
    i, e = install("i-e2", t, te, p_=PKG_B)
    p["e2-consent-for-package-a-package-b-installed"] = packet(*base, ota_consent(), i, e)
    i, e = install("i-e3", t, te, p_=PKG_C, ecu="adas")
    p["e3-package-outside-the-filed-scope"] = packet(*base, ota_consent(PKG_C, "adas"), i, e)
    i, e = install("i-e4", t, te)
    p["e4-consent-withdrawn-before-install"] = packet(*base, ota_consent(), WITHDRAW, i, e)
    late = DRIVER.sign({"id": "wd-ota", "kind": "revocation", "target": "ap-ota", "t": T("12-18T02:00:10"),
                        "reason": "owner cancelled the update in the phone app"})
    i, e = install("i-e5", T("12-18T01:55:00"), T("12-18T02:00:00"))
    p["e5-consent-withdrawn-within-the-bound-of-install"] = packet(*base, ota_consent(), late, i, e)
    i, e = install("i-e7", t, te, signer=OEMLOG, observed_by="campaigns.ota.oem.example", assurance="L1")
    p["e7-only-the-oems-campaign-log"] = packet(*base, ota_consent(), i, e)
    i, e = install("i-e6", t, te)
    seq = {"e6-withdrawal-in-an-earlier-packet": [
        ("the phone app's packet: the grants, the consent and its withdrawal at 22:10, no call",
         packet(M_FILING, D_VEHICLE, ota_consent(), WITHDRAW)),
        ("the OTA backend's install packet, which leaves the withdrawal out", packet(*base, ota_consent(), i, e))]}
    return p, seq


# ---------------- f: robotaxi remote assistance ----------------
M_RA = RAFLEET.sign({"id": "m-ra", "kind": "mandate", "principal": "org:robotaxi-fleet.example", "subject_agent": "agent:ads-rt042",
                     "issued_at": T("12-01T09:00:00"), "approval": {"by": [RA193.kid, RA012.kid]},
                     "claims": {"actions": ["vehicle.proceed"], "resources": ["vehicle:RT-042/*"], "ceiling": "write_shared",
                                "nbf": T("12-01T00:00:00"), "exp": "2027-03-01T00:00:00+08:00", "budget": 0},
                     "x-note": "manoeuvres the ADS may make only on remote advice; approval.by is the remote-assistance roster"})
MANOEUVRE = "vehicle:RT-042/route/seg-8812/pass-double-parked-via-oncoming-lane"
T0 = "12-18T14:20:"


def scenario_f():
    p = {}

    def advice(signer, approver):
        return signer.sign({"id": "ap-ra", "kind": "approval",
                            "effect_digest": approval_digest(body("vehicle.proceed", MANOEUVRE, "write_shared", None)),
                            "presence": "webauthn", "approver": approver, "issued_at": T(T0 + "00"), "nbf": T(T0 + "00"),
                            "expiry": T(T0 + "30"), "x-advice": "proceed past the double-parked van using the oncoming lane"})

    def act(iid, ts, te):
        i = invocation(iid, "m-ra", T(T0 + ts), "vehicle.proceed", MANOEUVRE, "write_shared", host=ADS, interp_ref="a-ads",
                       actor="agent:ads-rt042", approval="ap-ra",
                       vss={"Vehicle.ADAS.ActiveAutonomyLevel": "SAE_4", "Vehicle.Speed": 0.0})
        return i, receipt(i, body("vehicle.proceed", MANOEUVRE, "write_shared", T(T0 + te)), signer=RECORDER,
                          observed_by="vehicle:RT-042/data-recorder")
    i, e = act("i-f1", "05", "06")
    p["f1-remote-advice-from-a-rostered-operator"] = packet(M_RA, A_ADS, advice(RA193, "staff:ra-0193"), i, e)
    i, e = act("i-f2", "05", "06")
    p["f2-advice-from-an-operator-not-on-the-roster"] = packet(M_RA, A_ADS, advice(RA457, "staff:ra-0457"), i, e)
    i, e = act("i-f3", "45", "46")
    p["f3-advice-acted-on-after-it-expired"] = packet(M_RA, A_ADS, advice(RA193, "staff:ra-0193"), i, e)
    i, e = act("i-f4", "31", "31")
    p["f4-advice-acted-on-at-the-edge-of-expiry"] = packet(M_RA, A_ADS, advice(RA193, "staff:ra-0193"), i, e)
    i, e = act("i-f5", "05", "06")
    p["f5-advice-from-the-fleets-in-house-desk"] = packet(M_RA, A_ADS, advice(RA012, "staff:fleet-0012"), i, e)
    return p, {}


def build():
    packets, sequences = {}, {}
    for f in (scenario_a, scenario_b, scenario_c, scenario_d, scenario_e, scenario_f):
        p, s = f()
        packets.update(p)
        sequences.update(s)
    return keyset(), dict(sorted(packets.items())), dict(sorted(sequences.items()))


# ---------------- running both verifiers ----------------
def summarize(results) -> list[dict]:
    return [{"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame, "gaps": r.gaps,
             "reason": r.reason} for r in results]


def vsum(v) -> dict:
    return {"outcome": v.outcome, "invariant": v.invariant, "blame": v.blame, "gaps": v.gaps}


def carried(state: dict) -> dict:
    return {"approvals_used": sorted(state.get("approvals_used", {})),
            "approvals_withdrawn": sorted(state.get("approvals_withdrawn", {}))}


def run_python(keys, packets, sequences) -> dict:
    out = {"packets": {}, "sequences": {}}
    for name, p in packets.items():
        res = evaluate(copy.deepcopy(p), keys)
        out["packets"][name] = {"verdict": vsum(verdict(res)), "results": summarize(res)}
    for name, steps in sequences.items():
        state, rows = {}, []
        for title, p in steps:
            res = evaluate(copy.deepcopy(p), keys, state=state)
            rows.append({"step": title, "verdict": vsum(verdict(res)), "results": summarize(res), "state_after": carried(state)})
        out["sequences"][name] = rows
    return out


def run_js(tmp_inputs: str) -> dict:
    r = subprocess.run(["node", os.path.join(HERE, "run.mjs"), tmp_inputs], capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        sys.exit(f"run.mjs failed:\n{r.stdout}\n{r.stderr}")
    return json.loads(r.stdout)


def strip_reason(doc):
    """Reasons are prose and may be worded differently by the two verifiers; everything else must agree."""
    if isinstance(doc, dict):
        return {k: strip_reason(v) for k, v in doc.items() if k != "reason"}
    if isinstance(doc, list):
        return [strip_reason(x) for x in doc]
    return doc


def dumps(obj) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def compare(run: dict) -> list[dict]:
    """Every case against expected.json, which is never edited to match."""
    expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))

    def row(case, step, want, v):
        got = {"outcome": v["outcome"], "invariant": v["invariant"], "blame": v["blame"],
               "gap": v["gaps"][0]["need"] if v["gaps"] else None}
        exp = {k: want[k] for k in got}
        return {"case": case, "step": step, "expected": exp, "got": got, "matches_expected": got == exp}

    rows = [row(n, None, w, run["packets"][n]["verdict"]) for n, w in expected["packets"].items()]
    for n, steps in expected["sequences"].items():
        rows += [row(n, k, w, run["sequences"][n][k - 1]["verdict"]) for k, w in enumerate(steps, 1)]
    return rows


def render():
    keys, packets, sequences = build()
    files = {"keys.json": dumps(keys)}
    for name, p in packets.items():
        files[f"packets/{name}.json"] = dumps(p)
    files["sequences.json"] = dumps({
        "note": "Replay each sequence's steps in order, carrying verifier state (spec 10.7). state_after in results.json "
                "lists the approvals used and withdrawn that each step leaves in state.",
        "sequences": {n: [{"step": t, "packet": p} for t, p in steps] for n, steps in sequences.items()}})
    py = run_python(keys, packets, sequences)
    with tempfile.TemporaryDirectory() as tmp:          # the JavaScript verifier reads exactly the bytes written here
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            with open(os.path.join(tmp, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        js = run_js(tmp)
    agree = strip_reason(py) == strip_reason(js)
    disagreements = sorted({k for k in py["packets"] if strip_reason(py["packets"][k]) != strip_reason(js["packets"][k])} |
                           {k for k in py["sequences"] if strip_reason(py["sequences"][k]) != strip_reason(js["sequences"][k])})
    rows = compare(py)
    files["results.json"] = dumps({
        "note": "Verdicts from both AMEP reference verifiers (packages/python and packages/js) on the same files, compared "
                "with expected.json, which was committed before this script existed and is never edited to match. "
                "Reasons are each verifier's prose; every other field must agree between the two.",
        "vss_release_checked": VSS_RELEASE, "verifiers_agree": agree, "disagreements": disagreements,
        "comparison": rows, "python": py, "javascript": js})
    return files, agree, disagreements, rows


def main():
    check = "--check" in sys.argv[1:]
    files, agree, disagreements, rows = render()
    stale = []
    for rel, text in files.items():
        path = os.path.join(HERE, rel)
        if check:
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
                stale.append(rel)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
    for r in rows:
        g = r["got"]
        label = r["case"] + (f" step {r['step']}" if r["step"] else "")
        print(f"{label:62} {g['outcome']:10} {g['invariant']:3} {g['blame'] or '':9} {g['gap'] or '':22} "
              f"{'as expected' if r['matches_expected'] else 'DIFFERS from expected'}")
    n_ok = sum(r["matches_expected"] for r in rows)
    print(f"{n_ok}/{len(rows)} rows as expected; " + ("verifiers agree on every result" if agree else
                                                      f"VERIFIERS DISAGREE on {', '.join(disagreements)}"))
    if check:
        if stale:
            print("out of date: " + ", ".join(stale))
            return 1
        print("all files reproduce byte for byte")
    return 0 if agree else 1


if __name__ == "__main__":
    sys.exit(main())
