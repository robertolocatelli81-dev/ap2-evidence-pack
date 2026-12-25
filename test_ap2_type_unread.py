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
OTHER = ("other_type", "no_type", "no_type_hides_below")   # not a mandate, and it shows it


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
        if not shutil.which("node"):
            self.skipTest("node absent: the JS verifier is not measured")
        for label, r, j in zip([f[0] for f in forms(CLOSED_PAY)], receipts, self.js_payments(paths)):
            self.assertEqual((j["met"], j["evaluations"]), (r["met"], r["evaluations"]), label)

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
        sk, jwk = _make_signer()   # build refuses it too (§16.2)
        with self.assertRaises(ap2.Ap2EvidenceError):
            ap2.build_evidence([{"name": "m", "sd_jwt": _sign_jwt(sk, {"alg": "ES256"}, two) + "~"}], os.path.join(self.d, "b.json"), keys={"m": _pub(jwk)})


if __name__ == "__main__":
    import unittest
    unittest.main()
