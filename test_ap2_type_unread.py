#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.15.0 — SPEC §14.1, §16: a mandate whose type cannot be read (a `delegate_payload` that is not a list of one object, a
`vct` behind a digest with no disclosure) is named, never passed over: `payments` is not `met`, a UCP checkout in it is
checked, and a business's key given for another mandate asks for it too. Every form below, the Python reference and the
JavaScript verifier side by side. Positive control: at 2da4978 both tests fail."""
import json
import os
import pathlib
import shutil
import subprocess
from unittest import mock

import test_ap2_ucp_binding as U
from test_ap2_evidence import _disclosure, _make_signer, _sign_jwt
from test_ap2_mandate_type import CLOSED_PAY, OPEN_PAY, Mandates, _pub

ap2 = U.ap2
FORM, HIDDEN = "mandate_form_unsupported", "undisclosed_digests"
OTHER = ("other_type", "no_type", "no_type_hides_below",   # not a mandate, and it shows it
         "other_type_hides_payload", "other_first_hides_second", "null_type_hides", "twin_hides_beside")   # read as the type they show (§14.1)

HIDES = [x for x in OTHER if x != "no_type"]   # no entry, and what is hidden is said (`undisclosed`, SPEC §14.1, §16.3)


def _hide(name, value):
    return {"_sd": [ap2._disclosure_digest(_disclosure("s", name, value))], "_sd_alg": "sha-256"}


def forms(content):
    """(label, payload, the reason its type cannot be read or None, whether `content` can be seen in it)"""
    element = {"...": ap2._disclosure_digest(_disclosure("s", None, content))}
    for label, dp, why, seen in (
            ("two", [content, {}], FORM, True), ("two_after", [{}, content], FORM, True), ("twice", [content, content], FORM, True),
            ("beside_text", ["x", content], FORM, True), ("object", content, FORM, True), ("nested", [[content]], FORM, False),
            ("empty", [], FORM, False), ("null", None, FORM, False), ("text", "x", FORM, False), ("one", [content], None, True)):
        yield label, {"iss": "x", "delegate_payload": dp}, why, seen
    yield "one_hidden", {"iss": "x", "delegate_payload": [element], "_sd_alg": "sha-256"}, HIDDEN, False
    yield "one_and_hidden", {"iss": "x", "delegate_payload": [content, element], "_sd_alg": "sha-256"}, None, True
    yield "vct_hidden", dict({k: v for k, v in content.items() if k != "vct"}, **_hide("vct", content["vct"])), HIDDEN, False
    yield "all_hidden", dict({"iss": "x"}, **_hide("delegate_payload", [content])), HIDDEN, False
    yield "other_type", dict({"vct": "urn:example:id"}, **_hide("x", 1)), None, False   # it shows what it is (SPEC §16.5)
    yield "no_type", {"iss": "x", "note": {"a": 1}}, None, False
    yield "no_type_hides_below", {"iss": "x", "note": {"_sd": _hide("x", 1)["_sd"]}, "_sd_alg": "sha-256"}, None, False
    # SPEC §14.1 "Not seen", §16.5: the type shown is the type read, whatever a digest with no disclosure holds
    yield "other_type_hides_payload", dict({"iss": "x", "vct": "urn:example:id"}, **_hide("delegate_payload", [content])), None, False
    yield "other_first_hides_second", {"iss": "x", "delegate_payload": [{"vct": "urn:example:id"}, element], "_sd_alg": "sha-256"}, None, False
    yield "null_type_hides", {"iss": "x", "_sd_alg": "sha-256", "delegate_payload": [
        dict({k: v for k, v in content.items() if k != "vct"}, vct=None, _sd=_hide("vct", content["vct"])["_sd"])]}, None, False
    yield "twin_hides_beside", {"iss": "x", "_sd_alg": "sha-256", "delegate_payload": [{"a": 1}],   # an equal object is not the same object
                                "beside": {"a": 1, "_sd": _hide("x", 1)["_sd"]}}, None, False


class TypeUnread(U.Base):
    """`U.Generated` lends the business's key and the checkouts; its own tests are not run again here."""
    def setUp(self):
        super().setUp()
        self.g = U.Generated("test_the_same_checkout_written_in_other_ways_verifies")
        self.g.setUp(); self.addCleanup(self.g.doCleanups)

    def beside(self, first, root, payload, name):
        """A pack of the chain `first` and of a second artifact `m` over `payload`, from a producer that does not follow §16."""
        sk, jwk = _make_signer(); out = os.path.join(self.d, name + ".json")
        with mock.patch.object(ap2, "ucp_bindings", lambda *a: []):
            ap2.build_evidence([{"name": "a", "sd_jwt": first}, {"name": "m", "sd_jwt": _sign_jwt(sk, {"alg": "ES256"}, payload) + "~"}],
                               out, keys={"a": _pub(root), "m": _pub(jwk)})
        return out

    def js_payments(self, paths):
        prog = os.path.join(self.d, "n.mjs")
        with open(prog, "w", encoding="utf-8") as f:
            f.write("import { evaluatePayments } from %s;\nprocess.stdout.write(JSON.stringify(process.argv.slice(2).map((p) => evaluatePayments(p))));"
                    % json.dumps(pathlib.Path(U._JS).as_uri()))
        out = subprocess.run(["node", prog, *paths], capture_output=True, text=True, timeout=300, encoding="utf-8")
        self.assertEqual(out.returncode, 0, out.stderr[-400:])
        return json.loads(out.stdout)

    def test_payments_names_it_and_the_pack_is_not_met(self):
        root, _, chain = Mandates(1).chain([OPEN_PAY, CLOSED_PAY])
        paths, receipts = [], []
        for label, payload, why, _ in forms(CLOSED_PAY):
            with self.subTest(form=label):
                paths.append(self.beside(chain, root, payload, label))
                r = ap2.evaluate_payments(paths[-1]); receipts.append(r)
                mine = [(e["open"], e["kind"], e["state"], [(x["check"], x["at"], x["reason"]) for x in e["results"]])
                        for e in r["evaluations"] if e["closed"] == "m"]
                other = label in OTHER
                self.assertEqual(mine, [(None, None, "not_evaluated", [("mandate_type", "vct", why)])] if why else [] if other
                                 else [(None, "payment", "not_evaluated", [("open_mandate", "closed", "open_mandate_not_in_pack")])])
                self.assertEqual((r["valid"], r["met"]), (True, other))
                self.assertEqual(r.get("undisclosed"), ["m"] if label in HIDES else None)
        # under an open mandate the reason stays the one of 1.12.0 (§14.1): the last hop of a chain, its `vct` hidden
        hidden = dict({k: v for k, v in CLOSED_PAY.items() if k != "vct"}, _sd=_hide("vct", CLOSED_PAY["vct"])["_sd"])
        root, _, chain = Mandates(1).chain([OPEN_PAY, hidden])
        paths.append(os.path.join(self.d, "under.json"))
        ap2.build_evidence([{"name": "a", "sd_jwt": chain}], paths[-1], keys={"a": _pub(root)})
        receipts.append(ap2.evaluate_payments(paths[-1]))
        self.assertEqual([(e["closed"], e["open"], e["state"], e["results"][0]["reason"]) for e in receipts[-1]["evaluations"]],
                         [("a.1", "a.0", "not_evaluated", "vct_unknown")])
        # an open mandate that hides something is `open` of an entry: named there, not twice
        root, _, chain = Mandates(1).chain([dict(OPEN_PAY, _sd=_hide("x", 1)["_sd"]), CLOSED_PAY])
        paths.append(os.path.join(self.d, "open_hides.json"))
        ap2.build_evidence([{"name": "a", "sd_jwt": chain}], paths[-1], keys={"a": _pub(root)})
        receipts.append(ap2.evaluate_payments(paths[-1]))
        self.assertEqual(([e["open"] for e in receipts[-1]["evaluations"]], receipts[-1].get("undisclosed")), (["a.0"], None))
        # every one of them, in the order of the pack: one that hides in two places, the last hop of a chain, one more
        other = dict({"iss": "x", "vct": "urn:example:id"}, **_hide("x", 1))
        ks, kj = _make_signer(); tok = lambda payload: _sign_jwt(ks, {"alg": "ES256"}, payload) + "~"
        croot, _, c = Mandates(1).chain([{"vct": "urn:example:id"}, dict({"vct": "urn:example:id"}, _sd=_hide("x", 1)["_sd"])])
        paths.append(os.path.join(self.d, "order.json"))
        ap2.build_evidence([{"name": "z", "sd_jwt": tok(dict(other, deep={"_sd": _hide("y", 2)["_sd"]}))}, {"name": "c", "sd_jwt": c},
                            {"name": "b", "sd_jwt": tok(other)}], paths[-1], keys={"z": _pub(kj), "c": _pub(croot), "b": _pub(kj)})
        receipts.append(ap2.evaluate_payments(paths[-1]))
        self.assertEqual((receipts[-1]["evaluations"], receipts[-1]["met"], receipts[-1].get("undisclosed")), ([], False, ["z", "c.1", "b"]))
        if not shutil.which("node"):
            self.skipTest("node absent: the JS verifier is not measured")
        for label, r, j in zip([f[0] for f in forms(CLOSED_PAY)] + ["under", "open_hides", "order"], receipts, self.js_payments(paths)):
            self.assertEqual((j["met"], j["evaluations"], j.get("undisclosed")), (r["met"], r["evaluations"], r.get("undisclosed")), label)

    def test_a_checkout_in_it_is_checked_and_a_key_given_asks_for_it(self):
        g = self.g
        good, root = g.chain(g.content(g.jwt(g.signed())))
        changed = g.signed(); changed["totals"] = [{"type": "total", "amount": 1}]   # after the business signed
        bare = {k: v for k, v in changed.items() if k != "ap2"}
        for kind, content, alone in (("changed", g.content(g.jwt(changed)), ("not_evaluated", "merchant_key_not_given")),
                                     ("bare", g.content(g.jwt(bare)), ("contradicted", "merchant_authorization_missing"))):
            for label, payload, why, seen in forms(content):
                with self.subTest(checkout=kind, form=label):
                    p = self.beside(good, root, payload, kind + label)
                    refuted = seen and kind == "bare"
                    entry = [alone if refuted or not why else ("not_evaluated", why)] if seen else []
                    r = ap2.verify_evidence(p)
                    self.assertEqual([(u["state"], u["reason"]) for u in r["ucp_binding"] if u["mandate"] == "m"], entry)
                    self.assertEqual(r["valid"], not refuted)
                    if shutil.which("node"):
                        j = U._js(self, p)[1]
                        self.assertEqual((j["valid"], j["ucp_binding"]), (r["valid"], r["ucp_binding"]))
                    r = ap2.verify_evidence(p, context={"ucp_merchant_keys": {"a.1": g.mkey}})
                    failed = [] if refuted or label in OTHER else [("failed", why or alone[1])]
                    self.assertEqual([(x["state"], x["reason"]) for x in r["context"]["checks"] if x["artifact"] == "m"], failed)
                    self.assertEqual(r["valid"], not (refuted or failed))
                    self.assertEqual(r["context"].get("undisclosed"), ["m"] if label in HIDES else None)
                    r = ap2.verify_evidence(p, context={"ucp_merchant_keys": {"a.1": g.mkey, "m": g.mkey}})   # named: one check, failed
                    self.assertEqual([x["state"] for x in r["context"]["checks"] if x["artifact"] == "m"], ["failed"])
        two = {"iss": "x", "delegate_payload": [g.content(g.jwt(changed)), g.content(g.jwt(bare))]}   # the second is the one refuted
        r = ap2.verify_evidence(self.beside(good, root, two, "second"))
        self.assertEqual([(u["mandate"], u["state"], u["reason"]) for u in r["ucp_binding"]],
                         [("a.1", "not_evaluated", "merchant_key_not_given"), ("m", "contradicted", "merchant_authorization_missing")])
        whole = g.content(g.jwt(changed))   # a hidden checkout_hash is not a wrong one (§16.1)
        shown = dict({k: v for k, v in whole.items() if k != "checkout_hash"}, _sd=_hide("checkout_hash", whole["checkout_hash"])["_sd"])
        p = self.beside(good, root, {"iss": "x", "delegate_payload": [shown, {}], "_sd_alg": "sha-256"}, "hash_hidden"); r = ap2.verify_evidence(p)
        self.assertEqual((r["valid"], [(u["state"], u["reason"]) for u in r["ucp_binding"]][1:]), (True, [("not_evaluated", FORM)]))
        if shutil.which("node"):
            self.assertEqual(U._js(self, p)[1]["ucp_binding"], r["ucp_binding"])
        # §16.1, each a mutant of the first tests' own lines that lived (2026-12-25)
        whole, bare_c = g.content(g.jwt(g.signed())), g.content(g.jwt(bare))
        nohash = {k: v for k, v in whole.items() if k != "checkout_hash"}

        def entries(payload, name, **kw):
            p = self.beside(good, root, payload, name); r = ap2.verify_evidence(p, **kw)
            if shutil.which("node") and not kw:
                j = U._js(self, p)[1]
                self.assertEqual((j["valid"], j.get("ucp_binding")), (r["valid"], r.get("ucp_binding")), name)
            return r, [(u["state"], u["reason"]) for u in r.get("ucp_binding", []) if u["mandate"] == "m"]
        # a key given for it is not used: the entry of a good checkout in that form is never `verified`
        r, got = entries({"iss": "x", "delegate_payload": [whole, {}]}, "key_named", context={"ucp_merchant_keys": {"a.1": g.mkey, "m": g.mkey}})
        self.assertEqual((r["valid"], got), (False, [("not_evaluated", FORM)]))
        self.assertEqual([(x["state"], x["reason"]) for x in r["context"]["checks"] if x["artifact"] == "m"], [("failed", FORM)])
        r, got = entries({"iss": "x", "delegate_payload": [g.content(g.jwt(changed)), {}]}, "key_named_changed",
                         context={"ucp_merchant_keys": {"a.1": g.mkey, "m": g.mkey}})   # nor is it refuted under that key
        self.assertEqual(got, [("not_evaluated", FORM)])
        # §16.3: an artifact that hides something and is named with a key has its check, and is not in `undisclosed`; the
        # others are, sorted, whatever the order of the pack
        other = dict({"iss": "x", "vct": "urn:example:id"}, **_hide("x", 1))
        r, got = entries(other, "other_named", context={"ucp_merchant_keys": {"a.1": g.mkey, "m": g.mkey}})
        self.assertEqual(([x["reason"] for x in r["context"]["checks"] if x["artifact"] == "m" and x["state"] == "failed"], r["context"].get("undisclosed")),
                         (["not_closed_checkout_mandate"], None))
        ks, kj = _make_signer(); p = os.path.join(self.d, "sorted.json")
        ap2.build_evidence([{"name": "a", "sd_jwt": good}] + [{"name": n, "sd_jwt": _sign_jwt(ks, {"alg": "ES256"}, dict(other, n=n, deep={"_sd": _hide("y", 2)["_sd"]})) + "~"} for n in ("z", "b")],
                           p, keys={"a": _pub(root), "z": _pub(kj), "b": _pub(kj)})
        self.assertEqual(ap2.verify_evidence(p, context={"ucp_merchant_keys": {"a.1": g.mkey}})["context"]["undisclosed"], ["b", "z"])
        # nothing hidden there: an absent checkout_hash is a wrong one
        r, got = entries({"iss": "x", "delegate_payload": [nohash, {}]}, "no_hash")
        self.assertEqual((r["valid"], got), (False, [("contradicted", "checkout_hash_mismatch")]))
        # the first refuted, in the order of the list
        for i, (order, why) in enumerate((([bare_c, nohash], "merchant_authorization_missing"), ([nohash, bare_c], "checkout_hash_mismatch"))):
            self.assertEqual(entries({"iss": "x", "delegate_payload": order}, "first%d" % i)[1], [("contradicted", why)])
        # an object of another type in it is no checkout, whatever it holds
        for i, vct in enumerate(("mandate.payment.1", "mandate.checkout.open.1", "urn:example:id", None, 1)):
            r, got = entries({"iss": "x", "delegate_payload": [dict(bare_c, vct=vct), {}]}, "other%d" % i)
            self.assertEqual((r["valid"], got), (True, []), vct)
        sk, jwk = _make_signer()   # build refuses it too (§16.2)
        with self.assertRaises(ap2.Ap2EvidenceError):
            ap2.build_evidence([{"name": "m", "sd_jwt": _sign_jwt(sk, {"alg": "ES256"}, two) + "~"}], os.path.join(self.d, "b.json"), keys={"m": _pub(jwk)})


if __name__ == "__main__":
    import unittest
    unittest.main()
