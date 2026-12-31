#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.12.0 — SPEC §14: the closed AP2 mandates of a pack judged against the open mandates they descend from, under the
constraint rules of AP2 at e1ea56d (payment_mandate.md / checkout_mandate.md, "Evaluation"), and every payment of the pack
counted for the budget and the recurrence of its open payment mandate; in the reference (`payments`, `evaluate_payments`)
and in the JS verifier (`evaluatePayments`, verifiers/js/payments_many.mjs), which must agree on every receipt.

Up to 1.11.1 the package compared constraints only between two mandates (the restriction record, SPEC §11): no payment
was judged against its mandate, no spending was summed. Positive control: every test that states the new behaviour fails
on v1.11.1 (no `evaluate_payments`, no `payments` command)."""
import contextlib
import copy
import io
import itertools
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import ap2_evidence as ap2  # noqa: E402
from test_ap2_evidence import _disclosure, _make_signer, _sign_jwt  # noqa: E402
from test_ap2_mandate_type import Mandates  # noqa: E402

_JS = os.path.join(_HERE, "verifiers", "js", "ap2-verify.mjs")
_MANY = os.path.join(_HERE, "verifiers", "js", "payments_many.mjs")
EUR = {"currency": "EUR"}
M1 = {"id": "m1", "name": "Merchant One", "website": "https://m1.example"}
PI = {"id": "pi-1", "type": "card"}
PISP = {"legal_name": "PayCo Ltd", "brand_name": "PayCo", "domain_name": "payco.example"}


def ts(s):
    return int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def closed_pay(amount, **kw):
    c = {"vct": "mandate.payment.1", "transaction_id": "tx", "payee": dict(M1), "payment_amount": dict(EUR, amount=amount),
         "payment_instrument": dict(PI)}
    c.update(kw)
    return c


class Packs:
    """One open mandate signed by the user (cnf = the agent's key), closed mandates signed by the agent, each payment its
    own chain `open~~closed` (as the AP2 SDK presents them), all in one pack."""

    def __init__(self, d, seed=0):
        self.d, self.m = d, Mandates(seed)

    def build(self, open_content, closeds, name="p", family="payment", extra=()):
        usk, ujwk = _make_signer()
        ask, ajwk = _make_signer()
        root = self.m.token(usk, "ap2-mandate+sd-jwt", dict(open_content, cnf={"jwk": ajwk}))
        arts, keys = [], {}
        for i, (content, iat) in enumerate(closeds):
            top = {"iss": "agent"} if iat is None else {"iss": "agent", "iat": iat}
            hop = self.m.token(ask, "kb+sd-jwt", content, root, "sd_hash", top)
            if iat is None:   # a hop without iat is refused by §2.1 (chain_terminal_without_iat): keep the payment, drop the chain
                raise ValueError("iat is required on a terminal hop (SPEC §2.1)")
            arts.append({"name": f"{family[0]}{i}", "sd_jwt": root[:-1] + "~~" + hop})
            keys[f"{family[0]}{i}"] = {k: ujwk[k] for k in ("kty", "crv", "x", "y")}
        for n, tok, jwk in extra:
            arts.append({"name": n, "sd_jwt": tok}); keys[n] = jwk
        out = os.path.join(self.d, name + ".json")
        self.built = ap2.build_evidence(arts, out, keys=keys)
        return out


def js_payments(test, entries):
    if not shutil.which("node"):
        test.skipTest("node absent: the JS verifier is not measured")
    d = tempfile.mkdtemp(prefix="ap2-pay-js-"); test.addCleanup(shutil.rmtree, d, ignore_errors=True)
    m = os.path.join(d, "m.json")
    with open(m, "w", encoding="utf-8") as f:
        json.dump([{"name": n, "path": p, "flags": []} for n, p in entries], f)
    out = subprocess.run(["node", _MANY, _JS, m], capture_output=True, text=True, timeout=600, encoding="utf-8")
    test.assertEqual(out.returncode, 0, out.stderr[-500:])
    return json.loads(out.stdout)


def reasons(r, closed):
    return sorted((x["check"], x["state"], x["reason"]) for e in r["evaluations"] if e["closed"] == closed for x in e["results"]
                  if x["state"] != "verified")


class Payments(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="ap2-pay-"); self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.p = Packs(self.d, 14)
        self.paths = []

    def tearDown(self):   # every receipt computed here is also computed by the JS verifier, and must be the same
        if self.paths and shutil.which("node"):
            js = js_payments(self, self.paths)
            for n, p in self.paths:
                self.assertEqual(js[n], ap2.evaluate_payments(p), n)

    def ev(self, open_content, closeds, **kw):
        out = self.p.build(open_content, closeds, name=f"x{len(self.paths)}", **kw)
        self.paths.append((f"x{len(self.paths)}", out))
        return ap2.evaluate_payments(out)

    def open_(self, *cons, **kw):
        return dict({"vct": "mandate.payment.open.1", "constraints": list(cons)}, **kw)

    def test_each_payment_constraint_both_ways(self):
        t = ts("2026-03-01T00:00:00Z")
        cases = [
            ({"type": "payment.amount_range", "currency": "EUR", "max": 5000, "min": 100}, closed_pay(5000), None),
            ({"type": "payment.amount_range", "currency": "EUR", "max": 5000, "min": 100}, closed_pay(100), None),
            ({"type": "payment.amount_range", "currency": "EUR", "max": 5000}, closed_pay(5001), "above_max"),
            ({"type": "payment.amount_range", "currency": "EUR", "max": 5000, "min": 100}, closed_pay(99), "below_min"),
            ({"type": "payment.amount_range", "currency": "eur", "max": 5000}, closed_pay(1), "currency_mismatch"),
            ({"type": "payment.allowed_payees", "allowed": [{"id": "m1", "name": "x"}]}, closed_pay(1), None),
            ({"type": "payment.allowed_payees", "allowed": [{"name": "Merchant One", "website": "https://m1.example"}]},
             closed_pay(1, payee={"name": "Merchant One", "website": "https://m1.example"}), None),
            ({"type": "payment.allowed_payees", "allowed": [{"id": "m2", "name": "Merchant One", "website": "https://m1.example"}]},
             closed_pay(1), "not_allowed"),   # both carry an id: the id decides (the SDK's merchant_matches)
            ({"type": "payment.allowed_payees", "allowed": []}, closed_pay(1), "not_allowed"),
            ({"type": "payment.allowed_payment_instruments", "allowed": [{"id": "pi-1", "type": "x"}]}, closed_pay(1), None),
            ({"type": "payment.allowed_payment_instruments", "allowed": [{"type": "card"}]}, closed_pay(1), "not_allowed"),
            ({"type": "payment.allowed_pisps", "allowed": [PISP]}, closed_pay(1, pisp=dict(PISP)), None),
            ({"type": "payment.allowed_pisps", "allowed": [PISP]}, closed_pay(1), "closed_missing"),
            ({"type": "payment.allowed_pisps", "allowed": [PISP]}, closed_pay(1, pisp=dict(PISP, brand_name="Other")), "not_allowed"),
            ({"type": "payment.execution_date", "not_before": "2026-03-31", "not_after": "2026-04-30"},
             closed_pay(1, execution_date="2026-04-30"), None),
            ({"type": "payment.execution_date", "not_before": "2026-03-31"}, closed_pay(1, execution_date="2026-03-30"), "before_window"),
            ({"type": "payment.execution_date", "not_after": "2026-04-30T23:59:59Z"},
             closed_pay(1, execution_date="2026-05-01T00:00:00Z"), "after_window"),
            ({"type": "payment.execution_date", "not_after": "2026-04-30T23:59:59Z"}, closed_pay(1, execution_date="2026-05-01"), "date_form"),
            ({"type": "payment.execution_date", "not_after": "2026-04-30"}, closed_pay(1), "execution_date_absent"),
            ({"type": "payment.reference", "conditional_transaction_id": "x" * 43}, closed_pay(1), "checkout_not_in_pack"),
            ({"type": "com.example.unknown"}, closed_pay(1), "unknown_constraint"),
            ({"type": "checkout.allowed_merchants", "allowed": [M1]}, closed_pay(1), "constraint_wrong_family"),
            ({"type": "payment.amount_range", "currency": "EUR", "max": "5000"}, closed_pay(1), "constraint_malformed"),
            ({"type": "payment.amount_range", "currency": "EUR", "max": 5000, "note": 1}, closed_pay(1), "unknown_name"),
        ]
        for c, closed, why in cases:
            with self.subTest(c=c, why=why):
                r = self.ev(self.open_(c), [(closed, t)])
                self.assertTrue(r["valid"])
                got = reasons(r, "p0.1")
                if why is None:
                    self.assertEqual(got, [])
                    self.assertTrue(r["met"])
                else:
                    self.assertEqual([g[2] for g in got], [why], got)
                    self.assertFalse(r["met"])

    def test_presets(self):
        t = ts("2026-03-01T00:00:00Z")
        r = self.ev(self.open_(payee=dict(M1), payment_amount=dict(EUR, amount=10), pisp=dict(PISP)), [(closed_pay(10, pisp=dict(PISP)), t)])
        self.assertEqual(reasons(r, "p0.1"), [])
        r = self.ev(self.open_(payment_amount=dict(EUR, amount=10)), [(closed_pay(11), t)])
        self.assertEqual(reasons(r, "p0.1"), [("preset", "contradicted", "preset_changed")])
        r = self.ev(self.open_(pisp=dict(PISP)), [(closed_pay(11), t)])
        self.assertEqual(reasons(r, "p0.1"), [("preset", "contradicted", "closed_missing")])
        r = self.ev(self.open_(surprise=1), [(closed_pay(1, extra=2), t)])
        self.assertEqual(reasons(r, "p0.1"), [("closed_content", "not_evaluated", "unknown_name"), ("open_content", "not_evaluated", "unknown_name")])

    def test_budget_is_cumulative_over_the_payments_of_the_pack(self):
        """AP2 payment_mandate.md, Budget: "the requested amount plus the total sum of amounts from previously closed
        Payment Mandates MUST be less than or equal to max"; `max` in major units (the SDK: max * 100; @ar-agents/ap2:
        max * the currency's divisor), the amounts in minor units."""
        o = self.open_({"type": "payment.budget", "currency": "EUR", "max": 100},
                       {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"},
                       {"type": "payment.amount_range", "currency": "EUR", "max": 10000})
        days = [ts("2026-01-0%dT00:00:00Z" % i) for i in (1, 2, 3)]
        r = self.ev(o, [(closed_pay(4000), days[2]), (closed_pay(4000), days[0]), (closed_pay(2000), days[1])])
        self.assertEqual(r["budgets"][0]["budget"][0]["spent_minor"], 10000)
        self.assertTrue(r["met"])   # 4000 + 2000 + 4000 = 10000 = 100.00 EUR, in the order of iat
        self.assertEqual([p["closed"] for p in r["budgets"][0]["payments"]], ["p1.1", "p2.1", "p0.1"])
        r = self.ev(o, [(closed_pay(4000), days[2]), (closed_pay(4000), days[0]), (closed_pay(2001), days[1])])
        self.assertEqual(reasons(r, "p0.1"), [("payment.budget", "contradicted", "budget_exceeded")])   # the last in time
        self.assertEqual(reasons(r, "p1.1"), [])
        self.assertEqual(reasons(r, "p2.1"), [])
        r = self.ev(self.open_({"type": "payment.budget", "currency": "XYZ", "max": 1}), [(closed_pay(1, payment_amount={"currency": "XYZ", "amount": 1}), days[0])])
        self.assertEqual(reasons(r, "p0.1"), [("payment.budget", "not_evaluated", "currency_exponent_unknown")])
        r = self.ev(self.open_({"type": "payment.budget", "currency": "JPY", "max": 100}), [(closed_pay(100, payment_amount={"currency": "JPY", "amount": 100}), days[0])])
        self.assertTrue(r["met"])   # JPY has no minor unit: 100 yen is 100, not 10000

    def test_the_same_payment_twice_is_counted_once(self):
        o = self.open_({"type": "payment.budget", "currency": "EUR", "max": 50}, {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND", "max_occurrences": 1})
        out = self.p.build(o, [(closed_pay(4000), ts("2026-01-01T00:00:00Z"))], name="dup")
        with open(out, encoding="utf-8") as f:
            ev = json.load(f)
        a = copy.deepcopy(ev["artifacts"][0]); a["name"] = "again.0"
        b = copy.deepcopy(ev["artifacts"][1]); b["name"] = "again.1"; b["key"]["chain_from"] = "again.0"
        ev["artifacts"] += [a, b]
        ev["bindings"] = ap2.find_bindings([{"name": x["name"], "compact": x["sd_jwt_compact"], "resolved_claims": x["resolved_claims"]} for x in ev["artifacts"]])
        from test_ap2_chains import _rehash
        with open(out, "w", encoding="utf-8") as f:
            json.dump(_rehash(ev), f)
        self.paths.append(("dup", out))
        r = ap2.evaluate_payments(out)
        self.assertTrue(r["valid"], r)
        self.assertEqual(r["budgets"][0]["payments"][0]["same_payment"], ["again.1"])
        self.assertEqual(r["budgets"][0]["budget"][0]["spent_minor"], 4000)
        self.assertTrue(r["met"])

    def test_prior_payments_stated_by_the_caller(self):
        """1.15.0, SPEC §14.7 (reference only): the payments before those of the pack, as a statement"""
        days = [ts("2026-03-0%dT00:00:00Z" % d) for d in range(1, 6)]
        o = self.open_({"type": "payment.budget", "currency": "EUR", "max": 100},
                       {"type": "payment.agent_recurrence", "frequency": "DAILY", "max_occurrences": 4})
        path = self.p.build(o, [(closed_pay(3000), days[2]), (closed_pay(2000), days[3])], name="prior")
        plain = ap2.evaluate_payments(path)
        self.assertTrue(plain["met"]); self.assertNotIn("prior", plain["budgets"][0])   # nothing stated: as before

        def run(uses, total, currency="EUR", name="p0.0", **kw):
            st = dict({"uses": uses, "total_minor": total, "currency": currency}, **kw)
            r = ap2.evaluate_payments(path, prior={name: st})
            entry = r["budgets"][0]
            self.assertEqual(entry.pop("prior"), st)
            if ("payment.budget", "not_evaluated") in {x[:2] for x in reasons(r, "p0.1")}:   # not judged: null, as §14.4
                self.assertIsNone(entry["budget"][0]["spent_minor"]); entry["budget"][0]["spent_minor"] = 5000
            self.assertEqual(entry, plain["budgets"][0])   # every other member counts the pack alone
            return reasons(r, "p0.1"), reasons(r, "p1.1")
        B, R = "payment.budget", "payment.agent_recurrence"
        time_, over, many = (R, "not_evaluated", "prior_time_unknown"), (B, "contradicted", "budget_exceeded"), (R, "contradicted", "occurrences_exceeded")
        self.assertEqual(run(0, 0), ([], []))
        self.assertEqual(run(2, 5000, last_iat=days[1]), ([], []))   # 50 + 30 + 20 of 100, 4 payments of 4, a day apart
        self.assertEqual(run(2, 5001, last_iat=days[1]), ([], [over]))
        self.assertEqual(run(2, 7001, last_iat=days[1]), ([over], [over]))
        self.assertEqual(run(3, 0, last_iat=days[1]), ([], [many]))
        self.assertEqual(run(4, 0, last_iat=days[1]), ([many], [many]))
        self.assertEqual(run(1, 0, last_iat=days[1] + 1), ([(R, "contradicted", "frequency_too_close")], []))
        self.assertEqual(run(1, 0, name="p1.0"), ([time_], []))   # any name of the open mandate
        other = (B, "not_evaluated", "prior_currency_mismatch")
        self.assertEqual(run(1, 0, "USD", last_iat=days[1]), ([other], [other]))
        self.assertEqual(run(0, 0, "USD"), ([], []))
        far = (B, "not_evaluated", "amount_out_of_range")
        self.assertEqual(run(1, 2 ** 53 - 1 - 5000, last_iat=days[1]), ([over], [over]))
        self.assertEqual(run(1, 2 ** 53 - 5000, last_iat=days[1]), ([far], [far]))
        od = self.p.build(self.open_({"type": "payment.budget", "currency": "EUR", "max": 100}, {"type": R, "frequency": "ON_DEMAND"}),
                          [(closed_pay(1), days[2])], name="prior-od")
        self.assertTrue(ap2.evaluate_payments(od, prior={"p0.0": {"uses": 1, "total_minor": 0, "currency": "EUR"}})["met"])

    def test_a_withheld_checkout_has_its_own_reason(self):
        """1.17.0, SPEC §14.3 (asked by lifst-coder, AP2 #338): the form presented, another checkout and no checkout gave one
        reason. Every set of up to two open checkouts, in both orders, for three references; `build` says the same of the pack
        it writes, and so does the JS verifier (tearDown). Mandates and shops invented for the test."""
        usk, ujwk = _make_signer()
        pub = {k: ujwk[k] for k in ("kty", "crv", "x", "y")}
        shops = [{"id": f"invented-{i}", "name": f"Invented Shop {i}"} for i in (1, 2)]

        def issued(salt, decoy=()):
            ds = [_disclosure(salt + str(i), None, s) for i, s in enumerate(shops)]
            co = {"vct": "mandate.checkout.open.1", "constraints": [{"type": "checkout.allowed_merchants", "allowed": [{"...": ap2._disclosure_digest(x)} for x in ds] + list(decoy)}]}
            return self.p.m.token(usk, "ap2-mandate+sd-jwt", co) + "".join(x + "~" for x in ds), ds
        full, ds = issued("a")
        other, odd = issued("b")
        toks = {"issued": full, "presented": full.replace(ds[1] + "~", ""), "other": other, "other_held": other.replace(odd[0] + "~", ""),
                "decoy": issued("c", [{"...": "A" * 43}])[0]}
        hides = {"presented", "other_held", "decoy"}
        refs = {"sd_hash": (ap2._sha256_b64url(full.encode()), {"issued"}), "issuer_jwt": (ap2.issuer_jwt_hash(full), {"issued", "presented"}), "none": ("x" * 43, set())}
        seen = set()
        for form, (value, has) in refs.items():
            for names in [()] + [(n,) for n in toks] + list(itertools.permutations(toks, 2)):
                r = self.ev(self.open_({"type": "payment.reference", "conditional_transaction_id": value}), [(closed_pay(1), 1700000000)], extra=[(n, toks[n], pub) for n in names])
                hit, held = [f"{n}/{form}" for n in names if n in has], [n for n in names if n in hides]
                want = "checkout_in_pack:" + ",".join(hit) if hit else "checkout_may_be_undisclosed:" + ",".join(held) if held else "checkout_not_in_pack"
                e = r["evaluations"][0]["results"][-1]
                self.assertEqual((e["check"], e["state"], e["reason"], r["met"]), ("payment.reference", "verified" if hit else "not_evaluated", want, bool(hit)), (form, names))
                self.assertEqual(self.p.built.get("payment_references_not_in_pack"), None if hit else [{"mandate": "p0.0", "at": "constraints[0]", "reason": want}], (form, names))
                seen.add(want.split(":")[0])
        self.assertEqual(seen, {"checkout_in_pack", "checkout_may_be_undisclosed", "checkout_not_in_pack"})
        for vct in ("mandate.checkout.1", "mandate.payment.1", "mandate.invented.open.1"):   # no open checkout mandate: neither found nor named, whatever it withholds
            x = self.p.m.token(usk, "ap2-mandate+sd-jwt", {"vct": vct, "invented": [{"...": "A" * 43}]})
            for value in (ap2.issuer_jwt_hash(x), ap2._sha256_b64url(x.encode()), "x" * 43):
                r = self.ev(self.open_({"type": "payment.reference", "conditional_transaction_id": value}), [(closed_pay(1), 1700000000)], extra=[("x", x, pub)])
                self.assertEqual([e["reason"] for v in r["evaluations"] for e in v["results"] if e["check"] == "payment.reference" and e["state"] == "not_evaluated"], ["checkout_not_in_pack"], vct)
        for cons in ([], [{"type": "payment.reference"}], [{"type": "payment.reference", "conditional_transaction_id": 5}], [5], {"a": 1}):   # nothing to say, and never a crash
            self.ev(dict(self.open_(), constraints=cons), [(closed_pay(1), 1700000000)], extra=[("co", toks["presented"], pub)])
            self.assertNotIn("payment_references_not_in_pack", self.p.built, cons)
        one, two = ({"type": "payment.reference", "conditional_transaction_id": c * 43} for c in "xy")   # each reference at its place
        rng = {"type": "payment.amount_range", "currency": "EUR", "max": 5000}
        self.ev(self.open_(rng, one, dict(one, invented=1), two), [(closed_pay(1), 1700000000)], extra=[("co", toks["presented"], pub)])
        self.assertEqual(self.p.built["payment_references_not_in_pack"], [{"mandate": "p0.0", "at": f"constraints[{i}]", "reason": "checkout_may_be_undisclosed:co"} for i in (1, 3)])

    def test_a_whole_transaction_of_the_ap2_sdk(self):
        """sdk_transaction.json: both chains and both receipts by Google's SDK, whose own answers are in `sdk_verdicts`"""
        with open(os.path.join(_HERE, "spec", "vectors", "ap2_chains", "sdk_transaction.json"), encoding="utf-8") as f:
            d = json.load(f)
        k, arts = d["keys"], {"checkout": d["checkout_chain"], "payment": d["payment_chain"],
                              "checkout_receipt": d["checkout_receipt"] + "~", "payment_receipt": d["payment_receipt"] + "~"}
        self.assertNotIn("d", {m for jwk in k.values() for m in jwk})
        keys = {"checkout": k["user"], "payment": k["user"], "checkout_receipt": k["merchant"], "payment_receipt": k["psp"]}

        def run(names, mk=True, **kw):
            out = os.path.join(self.d, "sdk.json")
            ap2.build_evidence([{"name": n, "sd_jwt": arts[n]} for n in names], out, keys={n: keys[n] for n in names}, accept_integral_floats=True)
            r = ap2.evaluate_payments(out, accept_integral_floats=True, one_transaction=True, merchant_keys={"checkout.1": k["merchant"]} if mk else None, **kw)
            return r, sorted({x["reason"] for e in r["evaluations"] for x in e["results"] if x["state"] != "verified"})
        r, bad = run(arts)
        self.assertEqual((r["met"], bad, sorted((x["receipt"], x["mandate"], x["state"]) for x in r["receipts"])),
                         (True, [], [("checkout_receipt", "checkout.1", "verified"), ("payment_receipt", "payment.1", "verified")]))
        sdk = d["sdk_verdicts"]
        self.assertEqual((sdk["checkout"], sdk["payment"], sdk["receipts"]), ([], [], [{"verified": True}] * 2))
        for name, uses, total, why in (("payment, 2 uses and 50.00 before", 2, 5000, []), ("payment, 2 uses and 50.02 before", 2, 5002, ["budget_exceeded"]),
                                       ("payment, 3 uses before", 3, 0, ["occurrences_exceeded"])):
            r, bad = run(arts, prior={"payment.0": {"uses": uses, "total_minor": total, "currency": "EUR"}})
            self.assertEqual((r["met"], bad, bool(sdk[name])), (not why, why, bool(why)), name)
            self.assertNotIn("prior_not_stated", r)
        for left, missing in ((arts, []), (["checkout", "payment", "payment_receipt"], ["checkout"]), (["checkout", "payment", "checkout_receipt"], ["payment"]),
                              (["checkout", "payment"], ["checkout", "payment"])):   # 1.17.0, SPEC §15.3: said, and `met` stays
            r, bad = run(left)
            self.assertEqual((r["met"], bad, r["receipts_missing"], r["prior_not_stated"]), (True, [], [{"mandate": m + ".1", "kind": m} for m in missing], ["payment.0"]), left)
        r, bad = run(["payment", "payment_receipt"], mk=False)   # control: a part of the transaction is not the whole
        self.assertEqual((r["met"], bad), (False, ["checkout_not_in_pack"]))

    def test_prior_order_unknown(self):
        pay = [{"name": n, "index": i, "iat": None, "amount": dict(EUR, amount=10), "hidden": False, "issuer_jwt_hash": n, "same_payment": {}}
               for i, n in enumerate("ab")]
        o = self.open_({"type": "payment.budget", "currency": "EUR", "max": 1}, {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND", "max_occurrences": 3})

        def why(pays, uses, total, o=o):
            r = ap2._aggregate(["o"], "h", o, pays, {"uses": uses, "total_minor": total, "currency": "EUR"})
            return [e["reason"] for e in r["per"]["a"]]
        self.assertEqual(why(pay, 1, 80), [None, None])
        self.assertEqual(why(pay, 1, 81), ["order_unknown", None])
        self.assertEqual(why(pay, 2, 0), [None, "order_unknown"])
        daily = self.open_({"type": "payment.agent_recurrence", "frequency": "DAILY"}, {"type": "payment.budget", "currency": "EUR", "max": 1})
        self.assertEqual(why(pay[:1], 0, 0, daily), [None, None])
        self.assertEqual(why(pay[:1], 1, 0, daily), ["order_unknown", None])

    def test_prior_refused(self):
        t = ts("2026-03-01T00:00:00Z")
        path = self.p.build(self.open_({"type": "payment.budget", "currency": "EUR", "max": 100}), [(closed_pay(1), t), (closed_pay(2), t)], name="bad")
        ok = {"uses": 1, "total_minor": 1, "currency": "EUR"}
        bad = [{}, [], {"p0.0": None}, {"p0.0": {}}, {"": ok}, {"p0.1": ok}, {"nope": ok}, {"p0.0": ok, "p1.0": dict(ok, uses=2)},
               {"p0.0": dict(ok, last_iat=t + 1)}, {"p0.0": dict(ok, uses=0)}, {"p0.0": {"uses": 0, "total_minor": 0, "currency": "EUR", "last_iat": t}}]
        bad += [{"p0.0": dict(ok, **{k: v})} for k, vs in {
            "uses": (-1, True, 1.0, "1", None, 2 ** 53), "total_minor": (-1, True, 1.0, "1", None, 2 ** 53), "currency": ("", 1, None),
            "last_iat": (-1, True, 1.0, "1", None, 253402300800), "note": (1,)}.items() for v in vs]
        bad += [{"p0.0": {k: v for k, v in ok.items() if k != m}} for m in ok]
        for prior in bad:
            with self.subTest(prior=prior), self.assertRaises(ValueError) as cm:
                ap2.evaluate_payments(path, prior=prior)
            self.assertIn("prior", str(cm.exception))
        ap2.evaluate_payments(path, prior={"p0.0": dict(ok, last_iat=t), "p1.0": dict(ok, last_iat=t)})   # control
        for prior in ({"": ok}, {"p0.0": dict(ok, last_iat=253402300800)}):   # refused by the shape, before the pack is read
            with self.subTest(prior=prior), self.assertRaises(ValueError) as cm:
                ap2._check_prior_shape(prior)
            self.assertIn("is not uses, total_minor", str(cm.exception))
        later = self.p.build(self.open_({"type": "payment.budget", "currency": "EUR", "max": 100}), [(closed_pay(1), t), (closed_pay(2), t + 10)], name="later")
        with self.assertRaises(ValueError) as cm:   # later than the FIRST payment of the pack, not only than the last
            ap2.evaluate_payments(later, prior={"p0.0": dict(ok, last_iat=t + 5)})
        self.assertIn("last_iat is later than the first payment", str(cm.exception))
        big = self.p.build(self.open_({"type": "payment.budget", "currency": "EUR", "max": 2 ** 51}), [(closed_pay(1), t)], name="big")
        r = ap2.evaluate_payments(big, prior={"p0.0": dict(ok, currency="USD")})   # a maximum out of range is said first (§14.4)
        self.assertEqual(reasons(r, "p0.1"), [("payment.budget", "not_evaluated", "amount_out_of_range")])

    def test_prior_command_line(self):
        t = ts("2026-03-01T00:00:00Z")
        path = self.p.build(self.open_({"type": "payment.budget", "currency": "EUR", "max": 100}), [(closed_pay(5000), t)], name="cli")

        def cli(*args):
            r = subprocess.run([sys.executable, "-B", os.path.join(_HERE, "ap2_evidence.py"), "payments", path, *args], capture_output=True, text=True, encoding="utf-8")
            return r.returncode, r.stdout, r.stderr
        self.assertEqual(cli()[0], 0)
        rc, out, _ = cli("--prior", f"p0.0=2,5000,EUR,{t}")
        self.assertEqual((rc, json.loads(out)["budgets"][0]["prior"]), (0, {"uses": 2, "total_minor": 5000, "currency": "EUR", "last_iat": t}))
        self.assertEqual(cli("--prior=p0.0=2,5001,EUR")[0], 1)
        rc, out, _ = cli("--prior", "p0.0=1,0,EUR,0")   # a last_iat of 0 is a time, not an absent one
        self.assertEqual((rc, json.loads(out)["budgets"][0]["prior"]["last_iat"]), (0, 0))
        for args in (["--prior", "-p0.0=1,1,EUR"], ["--prior=-p0.0=1,1,EUR"], ["--prior", ""], ["--prior="]):
            rc, out, err = cli(*args)
            self.assertEqual((rc, out), (2, ""), args); self.assertIn("--prior needs a value (not empty, not starting with -)", err)
        for args in (["--prior", "p0.0=1,1,EU=R"], ["--prior", "p0.0=2,5000"], ["--prior", "p0.0=-2,5000,EUR"], ["--prior", "p0.0=2,5000,EUR,x"], ["--prior", "p0.0=\u0662,5000,EUR"],
                     ["--prior", "p0.0=2,5000,EUR,1,1"], ["--prior", "x=1,1,EUR"], ["--prior"], ["--prior", "p0.0=1,1,EUR", "--prior", "p0.0=1,1,EUR"]):
            rc, out, err = cli(*args)
            self.assertEqual((rc, out), (2, ""), args); self.assertIn("prior", err)

    def test_prior_not_stated_is_said(self):
        """1.17.0, SPEC §14.7: a budget or a recurrence judged on the pack alone is named, once for each open mandate, and
        `met` does not change; the JS verifier, which takes no `prior`, says the same (tearDown)"""
        t, B, R = ts("2026-03-01T00:00:00Z"), {"type": "payment.budget", "currency": "EUR", "max": 100}, {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"}
        rng = {"type": "payment.amount_range", "currency": "EUR", "max": 5000}
        for cons, said in (((B,), ["p0.0"]), ((B, R), ["p0.0"]), ((R,), ["p0.0"]), ((rng, B), ["p0.0"]), ((rng,), None), ((), None),
                           ((dict(B, max="x"),), None)):   # malformed: refuted, and no budget was judged
            r = self.ev(self.open_(*cons), [(closed_pay(1), t), (closed_pay(2), t + 1)])
            self.assertEqual((r.get("prior_not_stated"), r["met"]), (said, cons not in ((R,), (dict(B, max="x"),))), cons)
            if said:
                path = self.paths[-1][1]
                for name in ("p0.0", "p1.0"):   # either name of the one mandate; zero is a statement
                    got = ap2.evaluate_payments(path, prior={name: {"uses": 0, "total_minor": 0, "currency": "EUR"}})
                    self.assertNotIn("prior_not_stated", got)
                    self.assertEqual(got["met"], r["met"])
        a, b = (self.p.m.chain([self.open_(B), closed_pay(1)], iats=[t, t + 1]) for _ in "ab")
        out = os.path.join(self.d, "two.json")   # two open mandates: the one with no statement is named
        ap2.build_evidence([{"name": n, "sd_jwt": c[2]} for n, c in (("a", a), ("b", b))], out, keys={n: {k: c[0][k] for k in ("kty", "crv", "x", "y")} for n, c in (("a", a), ("b", b))})
        self.paths.append(("two", out))
        self.assertEqual(ap2.evaluate_payments(out)["prior_not_stated"], ["a.0", "b.0"])
        self.assertEqual(ap2.evaluate_payments(out, prior={"a.0": {"uses": 1, "total_minor": 1, "currency": "EUR"}})["prior_not_stated"], ["b.0"])

    def test_recurrence(self):
        o = self.open_({"type": "payment.budget", "currency": "EUR", "max": 1000},
                       {"type": "payment.agent_recurrence", "frequency": "MONTHLY", "max_occurrences": 2})
        r = self.ev(o, [(closed_pay(1), ts("2026-01-31T10:00:00Z")), (closed_pay(1), ts("2026-02-28T10:00:00Z"))])
        self.assertTrue(r["met"])   # 31 January + 1 calendar month = 28 February (clamped)
        r = self.ev(o, [(closed_pay(1), ts("2026-01-31T10:00:00Z")), (closed_pay(1), ts("2026-02-28T09:59:59Z"))])
        self.assertEqual(reasons(r, "p1.1"), [("payment.agent_recurrence", "contradicted", "frequency_too_close")])
        r = self.ev(o, [(closed_pay(1), ts("2026-01-01T00:00:00Z")), (closed_pay(1), ts("2026-02-01T00:00:00Z")), (closed_pay(1), ts("2026-03-01T00:00:00Z"))])
        self.assertEqual(reasons(r, "p2.1"), [("payment.agent_recurrence", "contradicted", "occurrences_exceeded")])
        r = self.ev(self.open_({"type": "payment.agent_recurrence", "frequency": "DAILY"}), [(closed_pay(1), ts("2026-01-01T00:00:00Z"))])
        self.assertEqual(reasons(r, "p0.1"), [("payment.agent_recurrence", "contradicted", "recurrence_without_budget")])

    def test_the_second_each_period_ends(self):
        for freq, a, b in (("DAILY", "2026-02-28T10:00:00Z", "2026-03-01T10:00:00Z"), ("WEEKLY", "2026-12-28T00:00:00Z", "2027-01-04T00:00:00Z"),
                           ("BIWEEKLY", "2024-02-20T00:00:00Z", "2024-03-05T00:00:00Z"), ("MONTHLY", "2026-12-31T23:59:59Z", "2027-01-31T23:59:59Z"),
                           ("MONTHLY", "2024-01-31T00:00:00Z", "2024-02-29T00:00:00Z"), ("MONTHLY", "2025-11-30T00:00:00Z", "2025-12-30T00:00:00Z"),
                           ("QUARTERLY", "2026-10-31T00:00:00Z", "2027-01-31T00:00:00Z"), ("QUARTERLY", "2026-11-30T00:00:00Z", "2027-02-28T00:00:00Z"),
                           ("ANNUALLY", "2024-02-29T00:00:00Z", "2025-02-28T00:00:00Z"), ("ANNUALLY", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
                           ("ANNUALLY", "2026-12-31T00:00:00Z", "2027-12-31T00:00:00Z")):
            o = self.open_({"type": "payment.budget", "currency": "EUR", "max": 10}, {"type": "payment.agent_recurrence", "frequency": freq})
            for late, want in ((0, []), (1, [("payment.agent_recurrence", "contradicted", "frequency_too_close")])):
                r = self.ev(o, [(closed_pay(1), ts(a)), (closed_pay(1), ts(b) - late)])
                self.assertEqual(reasons(r, "p1.1"), want, (freq, a, late))

    def test_checkout_constraints(self):
        """checkout_mandate.md, Line Items: the example's two valid carts and its invalid one; the max flow must equal both
        totals (the SDK lets a requirement go unfilled and reads an empty acceptable_items as a wildcard: declared)."""
        cons = [{"type": "checkout.line_items", "items": [
            {"id": "shoes", "acceptable_items": [{"id": "BAB1234"}, {"id": "FAF1234"}], "quantity": 1},
            {"id": "socks", "acceptable_items": [{"id": "QRT1234"}], "quantity": 1}]},
            {"type": "checkout.allowed_merchants", "allowed": [M1]}]
        o = {"vct": "mandate.checkout.open.1", "constraints": cons}
        from test_ap2_evidence import _sign_jwt
        msk, _ = _make_signer()

        def closed(items, merchant=M1, tamper=False):
            cj = _sign_jwt(msk, {"alg": "ES256"}, {"merchant": merchant, "line_items": [{"item": {"id": i}, "quantity": q} for i, q in items]})
            h = ap2._sha256_b64url(cj.encode("ascii"))
            return {"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": (("B" if h[0] == "A" else "A") + h[1:]) if tamper else h}   # "A" + h[1:] did nothing for 1 hash in 64
        t = ts("2026-01-01T00:00:00Z")
        for items, why in (([("BAB1234", 1), ("QRT1234", 1)], None), ([("FAF1234", 1), ("QRT1234", 1)], None),
                           ([("BAB1234", 1), ("FAF1234", 1)], "line_items_unmatched"), ([("BAB1234", 1)], "line_items_unmatched"),
                           ([("BAB1234", 1), ("QRT1234", 2)], "line_items_unmatched")):
            r = self.ev(o, [(closed(items), t)], family="checkout")
            got = [g[2] for g in reasons(r, "c0.1")]
            self.assertEqual(got, [] if why is None else [why], items)
        r = self.ev(o, [(closed([("BAB1234", 1), ("QRT1234", 1)], merchant={"id": "m9"}), t)], family="checkout")
        self.assertEqual([g[2] for g in reasons(r, "c0.1")], ["not_allowed"])
        r = self.ev(o, [(closed([("BAB1234", 1), ("QRT1234", 1)], tamper=True), t)], family="checkout")
        self.assertEqual([g[2] for g in reasons(r, "c0.1")], ["checkout_hash_mismatch"])

    def test_reference_found_in_the_pack(self):
        """payment.reference: the open checkout mandate of the pack whose hash (either form of SPEC §4.1) is the value."""
        usk, ujwk = _make_signer()
        co = self.p.m.token(usk, "ap2-mandate+sd-jwt", {"vct": "mandate.checkout.open.1", "constraints": []})
        hjwk = _make_signer()
        bound = self.p.m.token(usk, "ap2-mandate+sd-jwt", {"vct": "mandate.checkout.open.1", "constraints": []}, top={"iss": "u", "cnf": {"jwk": hjwk[1]}})
        kb = _sign_jwt(hjwk[0], {"alg": "ES256", "typ": "kb+jwt"}, {"iat": 1700000000, "aud": "v", "nonce": "n", "sd_hash": ap2._sha256_b64url(bound.encode())})
        r = self.ev(self.open_({"type": "payment.reference", "conditional_transaction_id": ap2._sha256_b64url(bound.encode())}), [(closed_pay(1), 1700000000)],
                    extra=[("co", bound + kb, {k: ujwk[k] for k in ("kty", "crv", "x", "y")})])   # beside a KB-JWT: the sd_hash form is without it
        self.assertTrue(r["met"], r)
        for form, val in (("issuer_jwt", ap2.issuer_jwt_hash(co)), ("sd_hash", ap2._sha256_b64url(co.encode("ascii")))):
            o = self.open_({"type": "payment.reference", "conditional_transaction_id": val})
            r = self.ev(o, [(closed_pay(1), ts("2026-01-01T00:00:00Z"))], extra=[("co", co, {k: ujwk[k] for k in ("kty", "crv", "x", "y")})])
            self.assertTrue(r["met"], r)
            self.assertIn("co/" + form, [x["reason"] for e in r["evaluations"] for x in e["results"] if x["check"] == "payment.reference"][0])

    def test_not_valid_pack_and_open_not_in_pack(self):
        out = self.p.build(self.open_({"type": "payment.amount_range", "currency": "EUR", "max": 1}), [(closed_pay(1), 1)], name="nv")
        with open(out, encoding="utf-8") as f:
            ev = json.load(f)
        ev["artifacts"][1]["resolved_claims"]["iss"] = "x"
        with open(out, "w", encoding="utf-8") as f:
            json.dump(ev, f)
        self.paths.append(("nv", out))
        r = ap2.evaluate_payments(out)
        self.assertEqual((r["valid"], r["evaluations"], r["met"]), (False, [], False))
        out2 = self.p.build(self.open_(), [(closed_pay(1), 1)], name="solo")
        with open(out2, encoding="utf-8") as f:
            ev = json.load(f)
        ev["artifacts"] = ev["artifacts"][1:]
        ev["artifacts"][0]["key"] = {"jwk": ev["artifacts"][0]["key"]["jwk"], "provenance_class": "supplied"}
        ev["bindings"] = []
        from test_ap2_chains import _rehash
        with open(out2, "w", encoding="utf-8") as f:
            json.dump(_rehash(ev), f)
        self.paths.append(("solo", out2))
        r = ap2.evaluate_payments(out2)
        self.assertTrue(r["valid"], r)
        self.assertEqual(r["evaluations"][0]["results"][0]["reason"], "open_mandate_not_in_pack")

    def _sd(self, consts, exp=None):
        """An open payment mandate whose constraints are array elements disclosed one by one: (open jwt, its content's
        disclosure, the constraints' disclosures, agent key, root jwk)."""
        usk, ujwk = _make_signer(); ask, ajwk = _make_signer()
        ds = [_disclosure("s%d" % i, None, c) for i, c in enumerate(consts)]
        content = {"vct": "mandate.payment.open.1", "constraints": [{"...": ap2._disclosure_digest(x)} for x in ds], "cnf": {"jwk": ajwk}}
        if exp is not None:
            content["exp"] = exp
        dc = _disclosure("sc", None, content)
        jwt = _sign_jwt(usk, {"alg": "ES256", "typ": "ap2-mandate+sd-jwt"},
                        {"iss": "u", "iat": 1700000000, "delegate_payload": [{"...": ap2._disclosure_digest(dc)}], "_sd_alg": "sha-256"})
        return jwt, dc, ds, ask, {k: ujwk[k] for k in ("kty", "crv", "x", "y")}

    def _sd_pack(self, sd, pays):
        """pays: [(indices of the constraints revealed, closed content, iat)], each its own chain under the same open JWT."""
        jwt, dc, ds, ask, root = sd
        arts = []
        for i, (reveal, closed, iat) in enumerate(pays):
            r = "~".join([jwt, dc] + [ds[j] for j in reveal]) + "~"
            arts.append({"name": f"p{i}", "sd_jwt": r[:-1] + "~~" + self.p.m.token(ask, "kb+sd-jwt", closed, r, "sd_hash", {"iss": "agent", "iat": iat})})
        out = os.path.join(self.d, f"sd{len(self.paths)}.json")
        ap2.build_evidence(arts, out, keys={a["name"]: root for a in arts})
        self.paths.append((f"sd{len(self.paths)}", out))
        return ap2.evaluate_payments(out)

    def test_a_hidden_constraint_is_never_verified(self):
        """The agent chooses which disclosures of the open mandate it presents: a budget left out is a digest with no
        disclosure. Before this test (never released) `met` was true with the budget hidden, and a presentation that revealed
        it was judged under the first one, which did not."""
        sd = self._sd([{"type": "payment.amount_range", "currency": "EUR", "max": 100000}, {"type": "payment.budget", "currency": "EUR", "max": 1}])
        t = ts("2026-03-01T00:00:00Z")
        r = self._sd_pack(sd, [([0], closed_pay(5000), t)])
        self.assertTrue(r["valid"])
        self.assertEqual(reasons(r, "p0.1"), [("disclosure", "not_evaluated", "undisclosed_digests")])
        self.assertFalse(r["met"])
        for first, second in (([0], [0, 1]), ([0, 1], [0])):
            r = self._sd_pack(sd, [(first, closed_pay(5000), t), (second, closed_pay(5000), t + 9)])
            self.assertIn(("payment.budget", "contradicted", "budget_exceeded"), reasons(r, "p0.1"))
            self.assertIn(("payment.budget", "contradicted", "budget_exceeded"), reasons(r, "p1.1"))
        r = self._sd_pack(sd, [([0, 1], closed_pay(100), t)])   # control: nothing hidden, within the budget
        self.assertTrue(r["met"])

    def test_hidden_elements_of_allowed_are_ap2s_own_selective_disclosure(self):
        t = ts("2026-03-01T00:00:00Z")
        d1, d2 = _disclosure("a", None, dict(M1)), _disclosure("b", None, {"id": "m2", "name": "x"})
        usk, ujwk = _make_signer(); ask, ajwk = _make_signer()
        content = {"vct": "mandate.payment.open.1", "cnf": {"jwk": ajwk}, "constraints": [
            {"type": "payment.allowed_payees", "allowed": [{"...": ap2._disclosure_digest(d1)}, {"...": ap2._disclosure_digest(d2)}]}]}
        dc = _disclosure("c", None, content)
        jwt = _sign_jwt(usk, {"alg": "ES256", "typ": "ap2-mandate+sd-jwt"}, {"iss": "u", "delegate_payload": [{"...": ap2._disclosure_digest(dc)}], "_sd_alg": "sha-256"})
        for reveal, want in (([d1], []), ([d2], [("payment.allowed_payees", "not_evaluated", "allowed_undisclosed")]),
                             ([d1, d2], []), ([], [("payment.allowed_payees", "not_evaluated", "allowed_undisclosed")])):
            r = self._sd_pack((jwt, dc, reveal, ask, {k: ujwk[k] for k in ("kty", "crv", "x", "y")}), [(range(len(reveal)), closed_pay(1), t)])
            self.assertEqual(reasons(r, "p0.1"), want)

    def test_where_a_hidden_digest_counts(self):
        """One digest with no disclosure at each place of an open or a closed content: a result `disclosure` on that side,
        but for the elements of an open content's `allowed` and `acceptable_items`."""
        t = 1700000000
        H, HM = {"...": "A" * 43}, {"_sd": ["B" * 43]}   # a hidden array element, a hidden member
        items = {"type": "checkout.line_items", "items": [{"id": "a", "acceptable_items": [], "quantity": 1}]}

        def li(**kw):
            return {"type": "checkout.line_items", "items": [dict(items["items"][0], **kw)]}
        rng = {"type": "payment.amount_range", "currency": "EUR", "max": 5}
        opens = [  # (family, constraints, other members, does it count)
            ("payment", [rng], {}, False), ("payment", [rng, H], {}, True), ("payment", [dict(rng, **HM)], {}, True), ("payment", [rng], HM, True),
            ("payment", [{"type": "payment.allowed_payees", "allowed": [M1, H]}], {}, False),
            ("payment", [{"type": "payment.allowed_payees", "allowed": [dict(M1, **HM)]}], {}, True),
            ("payment", [{"type": "payment.allowed_payees", "allowed": [M1], **HM}], {}, True),
            ("payment", [rng], {"risk_data": {"x": [[H]]}}, True), ("payment", [rng], {"risk_data": {"x": [{"y": HM}]}}, True),
            ("payment", [rng], {"risk_data": {"x": [[1], {"y": {}, "z": None}, None, "s"]}}, False), ("payment", [rng], {"risk_data": {"allowed": [[H]]}}, True),
            ("checkout", [items], {}, False), ("checkout", [li(acceptable_items=[H])], {}, False), ("checkout", [dict(items, items=items["items"] + [H])], {}, True),
            ("checkout", [li(acceptable_items=[{"id": "x", **HM}])], {}, True), ("checkout", [{"type": "checkout.allowed_merchants", "allowed": [M1, H]}], {}, False),
            ("checkout", [items, H], {}, True)]
        msk, _ = _make_signer()
        cj = _sign_jwt(msk, {"alg": "ES256"}, {"line_items": [], "merchant": M1})
        cc = {"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": ap2._sha256_b64url(cj.encode())}
        for fam, cons, more, counts in opens:
            r = self.ev(dict({"vct": f"mandate.{fam}.open.1", "constraints": cons}, **more), [(closed_pay(1) if fam == "payment" else cc, t)], family=fam)
            got = [x["at"] for x in r["evaluations"][0]["results"] if x["check"] == "disclosure"]
            self.assertEqual(got, ["open"] if counts else [], (fam, cons, more))
        for fam, kw, counts in (("payment", {"payee": dict(M1, **HM)}, True), ("payment", HM, True), ("payment", {"risk_data": {"allowed": [H]}}, True),
                                ("payment", {"risk_data": {"acceptable_items": [1, [H]]}}, True), ("payment", {"risk_data": {"a": [1]}}, False),
                                ("checkout", {"allowed": [H]}, True), ("checkout", {"allowed": [1]}, False)):
            o = {"vct": f"mandate.{fam}.open.1", "constraints": []}
            r = self.ev(o, [(dict(closed_pay(1) if fam == "payment" else cc, **kw), t)], family=fam)
            self.assertEqual([x["at"] for x in r["evaluations"][0]["results"] if x["check"] == "disclosure"], ["closed"] if counts else [], (fam, kw))

    def test_the_shape_of_line_items(self):
        ok = {"id": "a", "acceptable_items": [], "quantity": 1}
        cj = "a.e30.c"
        cc = {"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": ap2._sha256_b64url(cj.encode())}
        for items, why in (([ok], None), ([], "items"), ([1], "items"), ("x", "items"), ([ok, dict(ok, id=1)], "items[1]"), ([{k: v for k, v in ok.items() if k != "id"}], "items[0]"),
                           ([dict(ok, acceptable_items=1)], "items[0]"), ([dict(ok, acceptable_items=[1])], "items[0]"), ([dict(ok, quantity=0)], "items[0]"),
                           ([dict(ok, quantity="1")], "items[0]"), ([dict(ok, quantity=True)], "items[0]"), ([dict(ok, z=1)], "items[0].z")):
            r = self.ev({"vct": "mandate.checkout.open.1", "constraints": [{"type": "checkout.line_items", "items": items}]}, [(cc, 1700000000)], family="checkout")
            x = r["evaluations"][0]["results"][-1]
            want = ("constraints[0]", "contradicted", "closed_malformed") if why is None else ("constraints[0]." + why, *(("not_evaluated", "unknown_name") if why.endswith(".z") else ("contradicted", "constraint_malformed")))
            self.assertEqual((x["at"], x["state"], x["reason"]), want, items)

    def test_a_hidden_closed_member_is_not_a_missing_one(self):
        usk, ujwk = _make_signer(); ask, ajwk = _make_signer()
        root = self.p.m.token(usk, "ap2-mandate+sd-jwt", self.open_({"type": "payment.budget", "currency": "EUR", "max": 1},
                                                                    {"type": "payment.amount_range", "currency": "EUR", "max": 5}, cnf={"jwk": ajwk}))
        c = closed_pay(0); amount = c.pop("payment_amount")
        da = _disclosure("a", "payment_amount", dict(amount, amount=500))
        dc = _disclosure("c", None, dict(c, _sd=[ap2._disclosure_digest(da)]))
        hop = _sign_jwt(ask, {"alg": "ES256", "typ": "kb+sd-jwt"}, {"iss": "a", "aud": "m", "nonce": "n", "iat": 1700000000, "_sd_alg": "sha-256",
                        "sd_hash": ap2._sha256_b64url(root.encode()), "delegate_payload": [{"...": ap2._disclosure_digest(dc)}]}) + "~" + dc + "~"
        k = {x: ujwk[x] for x in ("kty", "crv", "x", "y")}
        for name, toks, want in (("hid", [hop], ("undisclosed_digests", "undisclosed_digests")), ("shown", [hop + da + "~"], ("above_max", "budget_exceeded")),
                                 ("both", [hop, hop + da + "~"], ("undisclosed_digests", "budget_exceeded"))):
            out = os.path.join(self.d, name + ".json")
            ap2.build_evidence([{"name": f"p{i}", "sd_jwt": root[:-1] + "~~" + h} for i, h in enumerate(toks)], out, keys={f"p{i}": k for i in range(len(toks))})
            self.paths.append((name, out))
            r = ap2.evaluate_payments(out)
            got = {x["check"]: x["reason"] for x in r["evaluations"][0]["results"]}
            self.assertEqual((got["payment.amount_range"], got["payment.budget"]), want, name)
            self.assertFalse(r["met"])

    def test_times_of_the_open_mandate(self):
        """The SDK's chain.py refuses a chain whose `exp` has passed or whose `iat` is ahead, 300 s of skew: judged here at
        the payment's own `iat`. Before this test (never released) a payment a year after `exp` was met."""
        exp = ts("2026-03-01T00:00:00Z")
        for t, want in ((exp, []), (exp + 300, []), (exp + 301, [("mandate_time", "contradicted", "open_mandate_expired")]),
                        (1700000000 - 300, []), (1700000000 - 301, [("mandate_time", "contradicted", "before_open_mandate")])):
            r = self.ev(self.open_(exp=exp), [(closed_pay(1), t)])
            self.assertEqual(reasons(r, "p0.1"), want, t)
        r = self.ev(self.open_(exp="soon"), [(closed_pay(1), exp)])
        self.assertEqual(reasons(r, "p0.1"), [("mandate_time", "not_evaluated", "open_time_malformed")])

    def test_times_and_amounts_at_the_limits(self):
        """Before this test (never released) an `iat` outside the years 1-9999 was a ValueError out of the reference and an answer of the JS
        verifier; a maximum beyond 2^53-1 gave two receipts; a negative amount lowered the sum of the others."""
        bud, mon = {"type": "payment.budget", "currency": "EUR", "max": 10}, {"type": "payment.agent_recurrence", "frequency": "MONTHLY"}
        last = 253402300799
        order = [("payment.agent_recurrence", "not_evaluated", "order_unknown")]
        for a, b, want in ((2 ** 53 - 1, 2 ** 53 - 2, order), (last + 1, last, order), (last, last, [("payment.agent_recurrence", "contradicted", "frequency_too_close")]),
                           (ts("2026-01-01T00:00:00Z"), ts("2026-02-01T00:00:00Z"), [])):
            r = self.ev(self.open_(bud, mon), [(closed_pay(1), a), (closed_pay(1), b)])
            self.assertEqual(reasons(r, "p1.1" if a <= b else "p0.1"), want, (a, b))
        for a, b, order in ((0, last, "iat"), (-1, 5, "unknown"), (5, last + 1, "unknown")):
            r = self.ev(self.open_(bud, mon), [(closed_pay(1), a), (closed_pay(1), b)])
            self.assertEqual(r["budgets"][0]["order"], order, (a, b))
        r = self.ev(self.open_(bud, mon), [(closed_pay(1), ts("9999-01-01T00:00:00Z")), (closed_pay(1), ts("9999-02-01T00:00:00Z"))])
        self.assertEqual(reasons(r, "p1.1"), [])   # the last year is measured as any other
        for m in (9007199254740989, -9007199254740989):
            r = self.ev(self.open_(dict(bud, max=m)), [(closed_pay(1), 1700000000)])
            self.assertEqual(reasons(r, "p0.1"), [("payment.budget", "not_evaluated", "amount_out_of_range")])
            self.assertIsNone(r["budgets"][0]["budget"][0]["max_minor"])
        for m, cur, amounts, out in ((90071992547409, "EUR", (1,), False), (90071992547410, "EUR", (1,), True), (2 ** 53 - 1, "JPY", (1,), False),
                                     (2 ** 53 - 1, "JPY", (2 ** 53 - 2, 1), False), (2 ** 53 - 1, "JPY", (2 ** 53 - 1, 1), True)):
            r = self.ev(self.open_(dict(bud, max=m, currency=cur)), [(closed_pay(1, payment_amount={"currency": cur, "amount": x}), 1700000000 + i) for i, x in enumerate(amounts)])
            self.assertEqual(reasons(r, "p0.1"), [("payment.budget", "not_evaluated", "amount_out_of_range")] if out else [], (m, cur, amounts))
            self.assertEqual(r["budgets"][0]["budget"][0]["spent_minor"], None if out else sum(amounts))
        r = self.ev(self.open_(bud), [(closed_pay(-500), 1700000000), (closed_pay(1200), 1700000001)])
        self.assertEqual(reasons(r, "p0.1"), [("payment.budget", "not_evaluated", "amount_negative"), ("payment_amount", "not_evaluated", "amount_negative")])
        self.assertEqual(reasons(r, "p1.1"), [("payment.budget", "contradicted", "budget_exceeded")])
        self.assertEqual(r["budgets"][0]["budget"][0]["spent_minor"], 1200)
        for kw, c, why in (({"payment_amount": None}, {"type": "payment.amount_range", "currency": "EUR", "max": 5}, "closed_malformed"),
                           ({"payment_amount": None}, bud, "closed_malformed"),
                           ({"execution_date": None}, {"type": "payment.execution_date", "not_before": "2026-01-01"}, "closed_malformed"),
                           ({"pisp": {}}, {"type": "payment.allowed_pisps", "allowed": [{}]}, "not_allowed"),
                           ({"pisp": {"domain_name": True}}, {"type": "payment.allowed_pisps", "allowed": [{"domain_name": 1}]}, "not_allowed"),
                           ({"payment_instrument": []}, {"type": "payment.allowed_payment_instruments", "allowed": []}, "closed_malformed")):
            r = self.ev(self.open_(c), [(closed_pay(1, **kw), 1700000000)])
            self.assertEqual([g[2] for g in reasons(r, "p0.1")], [why], kw)

    def test_order_unknown(self):
        """A payment whose `iat` is outside the years 1970-9999: what does not depend on the order is still judged. Before
        this test (never released) the second of two budgets was not judged then."""
        far, t = 253402300800, 1700000000
        def bud(m, c="EUR"):
            return {"type": "payment.budget", "currency": c, "max": m}
        def rec(f, **k):
            return dict({"type": "payment.agent_recurrence", "frequency": f}, **k)
        B, R = "payment.budget", "payment.agent_recurrence"
        unk = "order_unknown"
        for cons, pays, want in (
                ([bud(10)], [(500, far), (500, t)], []),                                        # 10.00 EUR: within whatever the order
                ([bud(10)], [(500, far), (501, t)], [(B, "not_evaluated", unk)]),
                ([bud(10), bud(4)], [(250, far), (251, t)], [(B, "not_evaluated", unk)]),       # the second budget is judged too
                ([bud(10), bud(5)], [(250, far), (250, t)], []),
                ([bud(1), rec("ON_DEMAND", max_occurrences=2)], [(1, far), (1, t)], []),
                ([bud(1), rec("ON_DEMAND", max_occurrences=1)], [(1, far), (1, t)], [(R, "not_evaluated", unk)]),
                ([bud(1), rec("ON_DEMAND")], [(1, far), (1, t)], []),
                ([bud(1), rec("DAILY")], [(1, far), (1, t)], [(R, "not_evaluated", unk)]),
                ([bud(1), rec("DAILY", max_occurrences=1)], [(1, far)], [])):
            r = self.ev(self.open_(*cons), [(closed_pay(a), i) for a, i in pays])
            self.assertEqual(r["budgets"][0]["order"], "unknown")
            for i in range(len(pays)):
                self.assertEqual(reasons(r, f"p{i}.1"), want, (cons, pays))
        r = self.ev(self.open_(bud(10), bud(10, "USD")), [(closed_pay(1), far)])
        self.assertEqual(reasons(r, "p0.1"), [(B, "contradicted", "currency_mismatch")])

    def test_whole_results(self):
        """Every result of one evaluation, in order, verified ones included: a rule that ran twice or fell through shows."""
        t = 1700000000
        iat = ("mandate_time", "payload.iat", "verified", None)
        M2 = {"id": "m2", "name": "Merchant One", "website": "https://m1.example"}
        NW = {"name": "Merchant One", "website": "https://m1.example"}
        ED, PA = "payment.execution_date", "payment.allowed_payees"
        for c, kw, want in (
                ({"type": "com.example.x"}, {}, ("com.example.x", "constraints[0]", "contradicted", "unknown_constraint")),
                ({"type": "checkout.line_items", "items": []}, {}, ("checkout.line_items", "constraints[0]", "contradicted", "constraint_wrong_family")),
                ({"type": PA, "allowed": 1}, {}, (PA, "constraints[0].allowed", "contradicted", "constraint_malformed")),
                ({"type": PA, "allowed": [], "z": 1}, {}, (PA, "constraints[0].z", "not_evaluated", "unknown_name")),
                ({"type": ap2.RESTRICTS_CONSTRAINT}, {}, (ap2.RESTRICTS_CONSTRAINT, "constraints[0]", "verified", "restriction_record_reported")),
                ({"type": ED, "not_before": "2026-01-01"}, {"execution_date": "2026-01-01"}, (ED, "constraints[0]", "verified", None)),
                ({"type": ED, "not_after": "2026-01-01"}, {"execution_date": "2026-01-01"}, (ED, "constraints[0]", "verified", None)),
                ({"type": ED, "not_before": "2026-01-02"}, {"execution_date": "2026-01-01"}, (ED, "constraints[0]", "contradicted", "before_window")),
                ({"type": ED, "not_after": "2025-12-31"}, {"execution_date": "2026-01-01"}, (ED, "constraints[0]", "contradicted", "after_window")),
                ({"type": ED}, {"execution_date": 7}, (ED, "constraints[0]", "contradicted", "closed_malformed")),
                ({"type": ED}, {"execution_date": "soon"}, (ED, "constraints[0]", "verified", None)),
                ({"type": PA, "allowed": [NW]}, {"payee": M2}, (PA, "constraints[0]", "verified", None)),           # one id only: name and website decide
                ({"type": PA, "allowed": [M2]}, {"payee": NW}, (PA, "constraints[0]", "verified", None)),
                ({"type": PA, "allowed": [M2]}, {}, (PA, "constraints[0]", "contradicted", "not_allowed")),             # two ids: they decide
                ({"type": PA, "allowed": [dict(NW, id="")]}, {"payee": dict(NW, id="m1")}, (PA, "constraints[0]", "verified", None)),
                ({"type": PA, "allowed": [{"name": "Merchant One", "website": "x"}]}, {"payee": NW}, (PA, "constraints[0]", "contradicted", "not_allowed")),
                ({"type": PA, "allowed": [{"name": "x", "website": NW["website"]}]}, {"payee": NW}, (PA, "constraints[0]", "contradicted", "not_allowed")),
                ({"type": PA, "allowed": [{"name": "", "website": ""}]}, {"payee": {"name": "", "website": ""}}, (PA, "constraints[0]", "contradicted", "not_allowed")),
                ({"type": PA, "allowed": [{"name": "n"}]}, {"payee": {"name": "n"}}, (PA, "constraints[0]", "contradicted", "not_allowed")),
                ({"type": PA, "allowed": [{"name": "n", "website": ""}]}, {"payee": {"name": "n", "website": ""}}, (PA, "constraints[0]", "contradicted", "not_allowed")),
                ({"type": PA, "allowed": [{"website": "w"}]}, {"payee": {"website": "w"}}, (PA, "constraints[0]", "contradicted", "not_allowed")),
                ({"type": PA, "allowed": [{}]}, {"payee": "x"}, (PA, "constraints[0]", "contradicted", "not_allowed"))):
            r = self.ev(self.open_(c), [(closed_pay(1, **kw), t)])
            self.assertEqual([(x["check"], x["at"], x["state"], x["reason"]) for x in r["evaluations"][0]["results"]], [iat, want], (c, kw))
        for cons in (None, {}, 1, "x"):
            r = self.ev({"vct": "mandate.payment.open.1", "constraints": cons}, [(closed_pay(1), t)])
            self.assertEqual([(x["check"], x["at"], x["state"], x["reason"]) for x in r["evaluations"][0]["results"]],
                             [iat, ("constraints", "constraints", "contradicted", "constraints_malformed")], cons)
        r = self.ev(self.open_({"type": "payment.budget", "currency": "EUR", "max": 1}), [(closed_pay(0), t), (closed_pay(1, payment_amount={"currency": "EUR"}), t + 1), (closed_pay(100), t + 2)])
        self.assertEqual([[(x["check"], x["state"], x["reason"]) for x in e["results"]][1:] for e in r["evaluations"]],   # 0 is an amount, 100 = the maximum
                         [[("payment.budget", "verified", None)], [("payment.budget", "contradicted", "closed_malformed")], [("payment.budget", "verified", None)]])
        self.assertEqual(r["budgets"][0]["budget"][0]["spent_minor"], 100)

    def test_whole_results_of_a_checkout(self):
        t = 1700000000
        msk, _ = _make_signer()
        LI, AM = "checkout.line_items", "checkout.allowed_merchants"
        items = {"type": LI, "items": [{"id": "a", "acceptable_items": [{"id": "x"}], "quantity": 1}]}
        good = {"merchant": M1, "line_items": [{"item": {"id": "x"}, "quantity": 1}]}
        ok = ("checkout_jwt", "checkout_jwt", "verified", "merchant_signature_not_verified")

        def run(con, co, **kw):
            cj = co if isinstance(co, str) else _sign_jwt(msk, {"alg": "ES256"}, co)
            c = {"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": ap2._sha256_b64url(cj.encode("utf-8"))}
            c.update(kw)
            r = self.ev({"vct": "mandate.checkout.open.1", "constraints": con}, [({k: v for k, v in c.items() if v != "absent"}, t)], family="checkout")
            return [(x["check"], x["at"], x["state"], x["reason"]) for x in r["evaluations"][0]["results"]][1:]
        for con, want in (([items], (LI, "constraints[0]", "verified", None)), ([{"type": AM, "allowed": [M1]}], (AM, "constraints[0]", "verified", None)),
                          ([{"type": AM, "allowed": []}], (AM, "constraints[0]", "contradicted", "allowed_empty")),
                          ([{"type": AM, "allowed": [M1], "z": 1}], (AM, "constraints[0].z", "not_evaluated", "unknown_name")),
                          ([{"type": AM, "allowed": 1}], (AM, "constraints[0].allowed", "contradicted", "constraint_malformed")),
                          ([{"type": "x.y"}], ("x.y", "constraints[0]", "contradicted", "unknown_constraint")),
                          ([{"type": ap2.RESTRICTS_CONSTRAINT}], (ap2.RESTRICTS_CONSTRAINT, "constraints[0]", "verified", "restriction_record_reported")),
                          ([{"type": "payment.budget", "currency": "EUR", "max": 1}], ("payment.budget", "constraints[0]", "contradicted", "constraint_wrong_family"))):
            self.assertEqual(run(con, good), [ok, want], con)
        self.assertEqual(run([{"type": AM, "allowed": [M1]}], {"line_items": []}), [ok, (AM, "constraints[0]", "contradicted", "closed_missing")])
        for li in (1, None, [1], [{}], [{"item": 1, "quantity": 1}], [{"item": {}, "quantity": 1}], [{"item": {"id": 1}, "quantity": 1}],
                   [{"item": {"id": "x"}}], [{"item": {"id": "x"}, "quantity": 0}], [{"item": {"id": "x"}, "quantity": True}]):
            self.assertEqual(run([items], {"line_items": li}), [ok, (LI, "constraints[0]", "contradicted", "closed_malformed")], li)
        bad, unread = ("checkout_jwt", "checkout_jwt", "contradicted", "checkout_jwt_malformed"), (LI, "constraints[0]", "not_evaluated", "checkout_unreadable")
        mism = ("checkout_hash", "checkout_hash", "contradicted", "checkout_hash_mismatch")
        for v in (7, None, "a.b", "a.b.c.d", "\u00e9.e30.x"):
            self.assertEqual(run([items], "a.b.c", checkout_jwt=v), [bad, unread], v)
        self.assertEqual(run([items], "a.b.c", checkout_jwt="absent"), [bad, unread])   # absent and nothing hidden
        self.assertEqual(run([items], "a.W10.c"), [bad, unread])                        # a payload that is no object
        self.assertEqual(run([items], "a.%%.c"), [bad, unread])
        self.assertEqual(run([items], good, checkout_hash="absent"), [ok, mism, (LI, "constraints[0]", "verified", None)])
        self.assertEqual(run(None, good), [ok, ("constraints", "constraints", "contradicted", "constraints_malformed")])

    def test_a_hidden_checkout_is_not_a_malformed_one(self):
        usk, ujwk = _make_signer(); ask, ajwk = _make_signer(); msk, _ = _make_signer()
        root = self.p.m.token(usk, "ap2-mandate+sd-jwt", {"vct": "mandate.checkout.open.1", "constraints": [], "cnf": {"jwk": ajwk}})
        cj = _sign_jwt(msk, {"alg": "ES256"}, {"line_items": []}); h = ap2._sha256_b64url(cj.encode())
        dj, dh = _disclosure("j", "checkout_jwt", cj), _disclosure("h", "checkout_hash", h)
        dc = _disclosure("c", None, {"vct": "mandate.checkout.1", "_sd": [ap2._disclosure_digest(dj), ap2._disclosure_digest(dh)]})
        hop = _sign_jwt(ask, {"alg": "ES256", "typ": "kb+sd-jwt"}, {"iss": "a", "aud": "m", "nonce": "n", "iat": 1700000000, "_sd_alg": "sha-256",
                        "sd_hash": ap2._sha256_b64url(root.encode()), "delegate_payload": [{"...": ap2._disclosure_digest(dc)}]}) + "~" + dc + "~"
        hid = ("disclosure", "not_evaluated", "undisclosed_digests")
        for n, extra, want in (("none", "", [("checkout_jwt", "not_evaluated", "undisclosed_digests"), hid]),
                               ("jwt", dj + "~", [("checkout_hash", "not_evaluated", "undisclosed_digests"), hid]),
                               ("hash", dh + "~", [("checkout_jwt", "not_evaluated", "undisclosed_digests"), hid]), ("both", dj + "~" + dh + "~", [])):
            out = os.path.join(self.d, "h" + n + ".json")
            ap2.build_evidence([{"name": "c0", "sd_jwt": root[:-1] + "~~" + hop + extra}], out, keys={"c0": {k: ujwk[k] for k in ("kty", "crv", "x", "y")}})
            self.paths.append(("h" + n, out))
            self.assertEqual(reasons(ap2.evaluate_payments(out), "c0.1"), want, n)

    def test_max_flow_against_every_assignment(self):
        """Small random graphs: the flow equals the largest number of cart units that can be given to distinct requirement
        units, found by trying every assignment."""
        rnd, cases = random.Random(1456), []

        def brute(units, cart):
            if not units:
                return 0
            best = brute(units[1:], cart)
            for s in {x for x in units[0] if cart.get(x, 0) > 0}:
                best = max(best, 1 + brute(units[1:], dict(cart, **{s: cart[s] - 1})))
            return best
        for _ in range(300):
            reqs = [{"id": str(i), "quantity": rnd.randint(1, 2), "acceptable_items": [{"id": rnd.choice("wxyz")} for _ in range(rnd.randint(0, 3))]} for i in range(rnd.randint(1, 4))]
            li = [{"item": {"id": rnd.choice("wxyz")}, "quantity": rnd.randint(1, 2)} for _ in range(rnd.randint(0, 4))]
            cart = {}
            for e in li:
                cart[e["item"]["id"]] = cart.get(e["item"]["id"], 0) + e["quantity"]
            units = [{a["id"] for a in r["acceptable_items"]} for r in reqs for _ in range(r["quantity"])]
            want = (brute(units, cart), len(units), sum(cart.values()))
            self.assertEqual(ap2.max_flow_line_items(reqs, li), want, (reqs, li))
            cases.append([reqs, li, list(want)])
        self.assertEqual(self._node("maxFlowLineItems", "T.map(([r, l, w]) => maxFlowLineItems(r, l))", cases), [w for _, _, w in cases])

    def _node(self, name, expr, table):
        if not shutil.which("node"):
            return self.skipTest("node absent: the JS verifier is not measured")
        prog, data = os.path.join(self.d, "n.mjs"), os.path.join(self.d, "n.json")
        with open(data, "w", encoding="utf-8") as f:
            json.dump(table, f)
        with open(prog, "w", encoding="utf-8") as f:
            f.write("import { readFileSync } from 'node:fs'; import { %s } from %s;\nconst T = JSON.parse(readFileSync(process.argv[2], 'utf8'));\n"
                    "process.stdout.write(JSON.stringify(%s));" % (name, json.dumps(pathlib.Path(_JS).as_uri()), expr))
        out = subprocess.run(["node", prog, data], capture_output=True, text=True, timeout=120, encoding="utf-8")
        self.assertEqual(out.returncode, 0, out.stderr[-400:])
        return json.loads(out.stdout)

    def test_merchants_match_the_same_in_both(self):
        vals = [None, 1, "x", [], {}, M1, {"id": "m1"}, {"id": ""}, {"id": 1}, {"id": "m2", "name": M1["name"], "website": M1["website"]},
                {"name": M1["name"], "website": M1["website"]}, {"name": "", "website": ""}, {"name": "n"}, {"website": "w"}, {"name": "n", "website": ""}, {"name": 1, "website": 1}]
        pairs = [[a, b] for a in vals for b in vals]

        def rule(a, b):   # SPEC §14.3, written here
            if type(a) is not dict or type(b) is not dict:
                return False
            if all(type(x.get("id")) is str and x["id"] for x in (a, b)):
                return a["id"] == b["id"]
            return all(type(x.get(k)) is str and x[k] for x in (a, b) for k in ("name", "website")) and a["name"] == b["name"] and a["website"] == b["website"]
        want = [rule(a, b) for a, b in pairs]
        self.assertEqual([ap2.merchant_matches(a, b) for a, b in pairs], want)
        self.assertEqual(self._node("merchantMatches", "T.map(([a, b]) => merchantMatches(a, b))", pairs), want)

    def test_calendar_dates(self):
        """An execution date is comparable only when it is a real date of one of the two forms: `datetime` is the oracle."""
        days = ["2024-02-29", "2023-02-29", "1900-02-29", "2000-02-29", "2100-02-29", "2400-02-29", "0001-01-01", "0000-01-01", "2026-00-10", "2026-01-00", "2026-13-01",
                "2026-12-31", "2026-12-01", "2026-12-32", "2026-01-32", "2026-04-30", "2026-04-31", "9999-12-31", "2026-1-01", "2026-01-01 ", "2026-01-01Z", "\u0662026-01-01", ""]
        times = ["2026-01-01T%s" % x for x in ("00:00:00Z", "23:59:59Z", "24:00:00Z", "23:60:00Z", "23:59:60Z", "01:01:01Z", "00:00:00", "00:00:00+00:00", "00:00:00z", "00:00Z")]
        for form, low, vals in (("%Y-%m-%d", "0001-01-01", days), ("%Y-%m-%dT%H:%M:%SZ", "0001-01-01T00:00:00Z", times)):
            for v in vals:
                try:
                    real = len(v) == len(low) and v.isascii() and v == v.upper() and bool(datetime.strptime(v, form))
                except ValueError:
                    real = False
                r = self.ev(self.open_({"type": "payment.execution_date", "not_before": low}), [(closed_pay(1, execution_date=v), 1700000000)])
                self.assertEqual(reasons(r, "p0.1"), [] if real else [("payment.execution_date", "not_evaluated", "date_form")], v)

    def test_an_artifact_of_another_form_beside_the_payment(self):
        usk, ujwk = _make_signer()
        for i, dp in enumerate((None, 1, [], [1], [{}, {}], {"vct": "mandate.payment.1"})):
            tok = _sign_jwt(usk, {"alg": "ES256"}, {"iss": "x", "vct": "mandate.payment.1", "delegate_payload": dp}) + "~"
            r = self.ev(self.open_(), [(closed_pay(1), 1700000000)], extra=[("odd", tok, {k: ujwk[k] for k in ("kty", "crv", "x", "y")})])
            # until 1.14.0 `odd` had no entry and the pack was met (SPEC §14.1)
            self.assertEqual([(e["closed"], [x["reason"] for x in e["results"] if x["check"] == "mandate_type"]) for e in r["evaluations"]],
                             [("p0.1", []), ("odd", ["mandate_form_unsupported"])], dp)
            self.assertFalse(r["met"])

    def test_another_valid_signature_is_not_another_mandate(self):
        """From an ES256 signature (r, s) anyone makes (r, n - s), valid too: the agent cannot get a second budget with it,
        nor a payment be counted twice."""
        import base64
        n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

        def other(tok):
            jwt, rest = tok.split("~", 1)
            h, p, s = jwt.split(".")
            raw = base64.urlsafe_b64decode(s + "==")
            raw = raw[:32] + (n - int.from_bytes(raw[32:], "big")).to_bytes(32, "big")
            return ".".join((h, p, base64.urlsafe_b64encode(raw).decode().rstrip("="))) + "~" + rest
        usk, ujwk = _make_signer()
        ask, ajwk = _make_signer()
        o = self.open_({"type": "payment.budget", "currency": "EUR", "max": 100}, cnf={"jwk": ajwk})
        root = self.p.m.token(usk, "ap2-mandate+sd-jwt", o)
        key = {k: ujwk[k] for k in ("kty", "crv", "x", "y")}

        def pay(r, tx):
            return self.p.m.token(ask, "kb+sd-jwt", closed_pay(9000, transaction_id=tx), r, "sd_hash", {"iss": "agent", "iat": 1700000000})
        one = pay(root, "1")
        for label, arts, spent, met in (("open", [(root, one), (other(root), pay(other(root), "2"))], 18000, False),
                                        ("closed", [(root, one), (root, other(one))], 9000, True)):
            out = os.path.join(self.d, label + ".json")
            ap2.build_evidence([{"name": f"p{i}", "sd_jwt": r[:-1] + "~~" + h} for i, (r, h) in enumerate(arts)], out,
                               keys={"p0": key, "p1": key})
            self.paths.append((label, out))
            r = ap2.evaluate_payments(out)
            self.assertTrue(r["valid"], r)
            self.assertEqual((len(r["budgets"]), r["budgets"][0]["budget"][0]["spent_minor"], r["met"]), (1, spent, met), label)

    def test_a_payment_of_an_unknown_type_is_never_passed_over(self):
        budget = {"type": "payment.budget", "currency": "EUR", "max": 100}
        for v in ("mandate.payment.2", "Mandate.payment.1", "mandate.payment.1 ", None, 1, ["mandate.payment.1"]):
            odd = closed_pay(9000000, vct=v)
            if v is None:
                del odd["vct"]
            r = self.ev(self.open_(budget), [(closed_pay(6000), 1700000000), (odd, 1700000010)])
            self.assertEqual([(e["closed"], e["open"], e["kind"], e["state"]) for e in r["evaluations"]],
                             [("p0.1", "p0.0", "payment", "verified"), ("p1.1", "p1.0", None, "not_evaluated")], v)
            self.assertEqual((reasons(r, "p1.1"), r["met"]), ([("mandate_type", "not_evaluated", "vct_unknown")], False), v)
        cj = "a.e30.c"   # the same under an open CHECKOUT mandate, with a type that does not begin with "mandate."
        for v in (1, "com.example.checkout"):
            odd = {"vct": v, "checkout_jwt": cj, "checkout_hash": ap2._sha256_b64url(cj.encode())}
            r = self.ev({"vct": "mandate.checkout.open.1", "constraints": []}, [(odd, 1700000000)], family="checkout")
            self.assertEqual([(e["kind"], e["open"] is not None) for e in r["evaluations"]], [(None, True)], v)
            self.assertEqual((reasons(r, r["evaluations"][0]["closed"]), r["met"]), ([("mandate_type", "not_evaluated", "vct_unknown")], False), v)
        usk, ujwk = _make_signer()     # with no chain: named when its type says it is a mandate, else another credential
        for v, named in (("mandate.payment.open.2", True), ("com.emvco.dpc", False)):
            tok = _sign_jwt(usk, {"alg": "ES256"}, {"iss": "x", "vct": v}) + "~"
            r = self.ev(self.open_(budget), [(closed_pay(1), 1700000000)], extra=[("odd", tok, {k: ujwk[k] for k in ("kty", "crv", "x", "y")})])
            self.assertEqual((r["met"], [e["open"] for e in r["evaluations"] if e["closed"] == "odd"]), (not named, [None] if named else []), v)

    def test_a_check_that_was_not_run_is_not_a_verdict(self):
        """SPEC §6.10, §14.2: verify could not run a check (a TSA check without openssl, …): the evaluation travels with
        the error, and the command exits 74 with it on stdout — never 0."""
        out = self.p.build(self.open_({"type": "payment.amount_range", "currency": "EUR", "max": 10}), [(closed_pay(1), 1700000000)], name="nr")
        real = ap2.verify_evidence

        def not_run(*a, **k):
            raise ap2.Ap2WriteError("openssl was not run", receipt=real(*a, **k))
        so, se = io.StringIO(), io.StringIO()
        with mock.patch.object(ap2, "verify_evidence", not_run):
            with self.assertRaisesRegex(ap2.Ap2WriteError, "openssl was not run") as cm:
                ap2.evaluate_payments(out)
            self.assertTrue(cm.exception.receipt["met"])
            with contextlib.redirect_stdout(so), contextlib.redirect_stderr(se), mock.patch.object(ap2, "_emit", lambda text: so.write(text) and None):
                self.assertEqual(ap2._main(["payments", out]), 74)
        self.assertEqual(json.loads(so.getvalue())["payment_profile"], ap2.PAYMENT_PROFILE)

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl (a TSA check)")
    def test_existed_by_needs_the_tsa_certificate(self):
        v = os.path.join(_HERE, "spec", "vectors", "ap2", "time_tsa_verified.json")
        r = ap2.evaluate_payments(v, tsa_cert=os.path.join(_HERE, "spec", "vectors", "ap2", "anchor_probe_tsa.crt"))
        self.assertEqual((r["valid"], r["time_anchor"]["state"], r["evaluations"], r["met"]), (True, "verified", [], False))
        self.assertIsNotNone(r["existed_by"])
        self.assertIsNone(ap2.evaluate_payments(v)["existed_by"])

    def test_the_callers_errors(self):
        out = self.p.build(self.open_(), [(closed_pay(1), 1700000000)], name="ce")
        with self.assertRaisesRegex(ValueError, "no PEM certificate"):
            ap2.evaluate_payments(out, tsa_cert=out)
        with self.assertRaisesRegex(ValueError, "must be a boolean"):
            ap2.evaluate_payments(out, accept_integral_floats=1)
        self.assertEqual(self._node("evaluatePayments", "T.map((v) => { try { return evaluatePayments(%s, { acceptIntegralFloats: v === 'undefined' ? undefined : v }).valid; } "
                                    "catch (e) { return e.constructor.name; } })" % json.dumps(out), [1, "true", None, True, False, "undefined"]),
                         ["TypeError", "TypeError", "TypeError", True, True, True])
        # 1.15.0: an option the JS verifier does not have (the reference's prior, merchant keys, one transaction, context) is refused
        self.assertEqual(self._node("evaluatePayments, verifyEvidence", "T.map((k) => [evaluatePayments, verifyEvidence].map((f) => { try { return f(%s, { [k]: {} }).valid; } "
                                    "catch (e) { return e.constructor.name + ': ' + e.message.slice(0, 41); } }))" % json.dumps(out),
                                    ["prior", "merchantKeys", "oneTransaction", "context", "ucpMerchantKeys", "accept_integral_floats"]),
                         [["TypeError: an option this verifier does not have (it"] * 2] * 6)
        self.assertIs(ap2.evaluate_payments(out, accept_integral_floats=True)["accept_integral_floats"], True)
        self.assertNotIn("accept_integral_floats", ap2.evaluate_payments(out))
        self.assertEqual(self._node("evaluatePayments", "T.map((v) => evaluatePayments(%s, { acceptIntegralFloats: v }).accept_integral_floats ?? null)" % json.dumps(out),
                                    [True, False]), [True, None])
        usk, ujwk = _make_signer()   # a valid pack with no closed mandate: nothing is met
        only = os.path.join(self.d, "only.json")
        ap2.build_evidence([{"name": "o", "sd_jwt": self.p.m.token(usk, "ap2-mandate+sd-jwt", self.open_())}], only, keys={"o": {k: ujwk[k] for k in ("kty", "crv", "x", "y")}})
        self.paths.append(("only", only))
        r = ap2.evaluate_payments(only)
        self.assertEqual((r["valid"], r["evaluations"], r["met"]), (True, [], False))

    def test_line_items_graph_is_bounded(self):
        """Before the bound 800 requirements against 800 items took 62 s in the reference (2026-11-25, this machine)."""
        msk, _ = _make_signer()

        def run(n):
            cj = _sign_jwt(msk, {"alg": "ES256"}, {"merchant": M1, "line_items": [{"item": {"id": f"i{j}"}, "quantity": 1} for j in range(n)]})
            o = {"vct": "mandate.checkout.open.1", "constraints": [{"type": "checkout.line_items", "items": [
                {"id": str(i), "acceptable_items": [{"id": f"i{i}"}], "quantity": 1} for i in range(n)]}]}
            return reasons(self.ev(o, [({"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": ap2._sha256_b64url(cj.encode())}, 1700000000)],
                                   family="checkout"), "c0.1")
        self.assertEqual(run(128), [])
        self.assertEqual(run(129), [("checkout.line_items", "not_evaluated", "line_items_too_many")])

    def test_unreadable_pack_is_a_receipt_in_both(self):
        for p in (os.path.join(self.d, "absent.json"), self.d):
            self.paths.append(("u" + str(len(self.paths)), p))
            self.assertEqual((ap2.evaluate_payments(p)["valid"], ap2.evaluate_payments(p)["met"]), (False, False))

    def test_cli(self):
        ok = self.p.build(self.open_({"type": "payment.amount_range", "currency": "EUR", "max": 10}), [(closed_pay(1), 1700000000)], name="ok")
        bad = self.p.build(self.open_({"type": "payment.amount_range", "currency": "EUR", "max": 10}), [(closed_pay(11), 1700000000)], name="bad")
        cli = [sys.executable, "-B", os.path.join(_HERE, "ap2_evidence.py"), "payments"]
        for path, code in ((ok, 0), (bad, 1)):
            p = subprocess.run(cli + [path], capture_output=True, text=True, encoding="utf-8", timeout=120)
            self.assertEqual(p.returncode, code, p.stderr)
            self.assertEqual(json.loads(p.stdout)["payment_profile"], ap2.PAYMENT_PROFILE)
        for argv in ([], [""], ["--tsa-cert"], [ok, "--accept-integral-floats=1"], [ok, "--accept-integral"], [os.path.join(self.d, "nope.json")]):
            p = subprocess.run(cli + argv, capture_output=True, text=True, encoding="utf-8", timeout=120)
            self.assertEqual((p.returncode, p.stdout), (2, ""), argv)

    def test_generative_parity_and_closure(self):
        """Random open contents (any subset of the ten types with values right, wrong, of the wrong type, with unknown
        names, unknown types) against random closed contents (each field present, absent, altered, of the wrong type, with
        unknown names), several payments per open mandate with random iat (some equal): the two verifiers must give the
        same receipt, and nothing is `verified` that one of the rules written out below contradicts."""
        rnd = random.Random(1203)
        types = list(ap2._CONSTRAINT_SCHEMAS)

        def val(kind):
            return rnd.choice({"int": [0, 1, 99, 100, 5000, -1, "100", None, True],
                               "str": ["EUR", "USD", "eur", "", 7, None, "2026-04-01", "2026-04-01T00:00:00Z", "2026-02-30"],
                               "list": [[], [dict(M1)], [dict(PI)], [dict(PISP)], [{"id": "zz"}], [1], "x", None]}[kind])

        def cons():
            t = rnd.choice(types + ["com.example.x", None, 3])
            c = {"type": t}
            for k in ("currency", "max", "min", "frequency", "max_occurrences", "allowed", "not_before", "not_after",
                      "conditional_transaction_id", "items", "extra"):
                if rnd.random() < 0.3:
                    c[k] = (rnd.choice(["MONTHLY", "DAILY", "ON_DEMAND", "weekly"]) if k == "frequency" else
                            val("int") if k in ("max", "min", "max_occurrences") else val("list") if k in ("allowed", "items") else val("str"))
            if t in ap2._CONSTRAINT_SCHEMAS and rnd.random() < 0.6:   # often a well-formed one
                c = {"type": t, **{"payment.amount_range": {"currency": "EUR", "max": rnd.choice([10, 5000])},
                                   "payment.budget": {"currency": "EUR", "max": rnd.choice([1, 100])},
                                   "payment.agent_recurrence": {"frequency": rnd.choice(["ON_DEMAND", "DAILY", "MONTHLY"]), "max_occurrences": rnd.choice([1, 3])},
                                   "payment.allowed_payees": {"allowed": [dict(M1)]}, "payment.allowed_payment_instruments": {"allowed": [dict(PI)]},
                                   "payment.allowed_pisps": {"allowed": [dict(PISP)]}, "checkout.allowed_merchants": {"allowed": [dict(M1)]},
                                   "payment.execution_date": {"not_before": "2026-01-01"},
                                   "payment.reference": {"conditional_transaction_id": "q"},
                                   "checkout.line_items": {"items": [{"id": "a", "acceptable_items": [{"id": "x"}], "quantity": 1}]}}[t]}
            return c

        def closed():
            c = closed_pay(rnd.choice([1, 10, 4999, 5000, 6000]))
            for k in list(c):
                x = rnd.random()
                if k != "vct" and x < 0.1:
                    c.pop(k)
                elif x < 0.2:
                    c[k] = rnd.choice([None, 1, "x", [], {}])
            if rnd.random() < 0.3:
                c["pisp"] = dict(PISP)
            if rnd.random() < 0.3:
                c["execution_date"] = rnd.choice(["2025-12-31", "2026-06-01", "2026-06-01T00:00:00Z"])
            if rnd.random() < 0.1:
                c["new_field"] = 1
            c["vct"] = "mandate.payment.1"
            return c
        entries = []
        for i in range(60):
            o = {"vct": "mandate.payment.open.1", "constraints": [cons() for _ in range(rnd.randint(0, 4))]}
            if rnd.random() < 0.2:
                o["payment_amount"] = dict(EUR, amount=10)
            base = ts("2026-01-01T00:00:00Z")
            pays = [(closed(), base + rnd.choice([0, 0, 86400, 40 * 86400, 400 * 86400])) for _ in range(rnd.randint(1, 3))]
            out = self.p.build(o, pays, name=f"gen{i}")
            entries.append((f"gen{i}", out))
            r = ap2.evaluate_payments(out)
            self.assertTrue(r["valid"])
            for e in r["evaluations"]:   # rules written out here: these closed contents are never verified
                c = [p for p, _ in pays][int(e["closed"][1:].split(".")[0])]
                cs = o["constraints"]
                if any(isinstance(x, dict) and x.get("type") not in ap2._CONSTRAINT_SCHEMAS and x.get("type") != ap2.RESTRICTS_CONSTRAINT for x in cs):
                    self.assertNotEqual(e["state"], "verified", ("unknown constraint", o, c))
                for x in cs:
                    if x.get("type") == "payment.amount_range" and set(x) == {"type", "currency", "max"} and type(x["max"]) is int \
                            and isinstance(c.get("payment_amount"), dict) and type(c["payment_amount"].get("amount")) is int \
                            and c["payment_amount"]["amount"] > x["max"]:
                        self.assertEqual(e["state"], "contradicted", ("above max", x, c))
                    if x.get("type") in ("checkout.allowed_merchants", "checkout.line_items"):
                        self.assertEqual(e["state"], "contradicted", ("wrong family", x))
        self.paths += entries


if __name__ == "__main__":
    unittest.main()
