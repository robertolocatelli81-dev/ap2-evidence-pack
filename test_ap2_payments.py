#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.12.0 — SPEC §14: the closed AP2 mandates of a pack judged against the open mandates they descend from, under the
constraint rules of AP2 at e1ea56d (payment_mandate.md / checkout_mandate.md, "Evaluation"), and every payment of the pack
counted for the budget and the recurrence of its open payment mandate; in the reference (`payments`, `evaluate_payments`)
and in the JS verifier (`evaluatePayments`, verifiers/js/payments_many.mjs), which must agree on every receipt.

Up to 1.11.0 the package compared constraints only between two mandates (the restriction record, SPEC §11): no payment
was judged against its mandate, no spending was summed. Positive control: every test that states the new behaviour fails
on v1.11.0 (no `evaluate_payments`, no `payments` command)."""
import copy
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import ap2_evidence as ap2  # noqa: E402
from test_ap2_evidence import _make_signer  # noqa: E402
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
        ap2.build_evidence(arts, out, keys=keys)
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

    def test_checkout_constraints(self):
        """checkout_mandate.md, Line Items: the example's two valid carts and its invalid one; the max flow must equal both
        totals (the SDK lets a requirement go unfilled and reads an empty acceptable_items as a wildcard: declared)."""
        cons = [{"type": "checkout.line_items", "items": [
            {"id": "shoes", "acceptable_items": [{"id": "BAB1234"}, {"id": "FAF1234"}], "quantity": 1},
            {"id": "socks", "acceptable_items": [{"id": "QRT1234"}], "quantity": 1}]},
            {"type": "checkout.allowed_merchants", "allowed": [M1]}]
        o = {"vct": "mandate.checkout.open.1", "constraints": cons}
        from test_ap2_evidence import _b64u, _sign_jwt
        msk, _ = _make_signer()

        def closed(items, merchant=M1, tamper=False):
            cj = _sign_jwt(msk, {"alg": "ES256"}, {"merchant": merchant, "line_items": [{"item": {"id": i}, "quantity": q} for i, q in items]})
            h = ap2._sha256_b64url(cj.encode("ascii"))
            return {"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": ("A" + h[1:]) if tamper else h}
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

    def test_cli(self):
        ok = self.p.build(self.open_({"type": "payment.amount_range", "currency": "EUR", "max": 10}), [(closed_pay(1), 1)], name="ok")
        bad = self.p.build(self.open_({"type": "payment.amount_range", "currency": "EUR", "max": 10}), [(closed_pay(11), 1)], name="bad")
        cli = [sys.executable, "-B", os.path.join(_HERE, "ap2_evidence.py"), "payments"]
        for path, code in ((ok, 0), (bad, 1)):
            p = subprocess.run(cli + [path], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(p.returncode, code, p.stderr)
            self.assertEqual(json.loads(p.stdout)["payment_profile"], ap2.PAYMENT_PROFILE)
        for argv in ([], [""], ["--tsa-cert"], [ok, "--accept-integral-floats=1"], [os.path.join(self.d, "nope.json")]):
            p = subprocess.run(cli + argv, capture_output=True, text=True, encoding="utf-8")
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
