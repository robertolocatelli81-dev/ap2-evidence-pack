#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.12.0 — SPEC §4.1: an AP2 receipt's `reference` has two definitions today — the specification's text ("calculated in
the same manner as the sd_hash would be", e1ea56d) and the SDK's (`get_closed_mandate_jwt`, the issuer JWT alone; AP2
#405, PR #406 open on 2026-11-25). Both verifiers report, for every receipt, which artifacts the value names under EACH
definition (`receipt_references`), and choose neither; `build` returns the same list.

Positive control: 4 of the 5 tests fail on v1.11.1 (b00df7e), which has no `receipt_references` (measured with this file
run against that commit's ap2_evidence.py and verifiers/js/ap2-verify.mjs); the fifth, no `reference` no member, is the
control that passes on both."""
import base64
import hashlib
import json
import os
import random
import shutil
import sys
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import ap2_evidence as ap2  # noqa: E402
from test_ap2_evidence import _b64u, _make_sd_jwt, _make_signer, _sign_jwt  # noqa: E402
from test_ap2_chains import _js_many  # noqa: E402

_D = os.path.join(_HERE, "spec", "vectors", "ap2_chains")


def _rd(name):
    with open(os.path.join(_D, name), encoding="utf-8") as f:
        return json.load(f) if name.endswith(".json") else f.read().strip()


def _h(s):   # BASE64URL(SHA-256(ASCII)), written here independently of the module
    return base64.urlsafe_b64encode(hashlib.sha256(s.encode("ascii")).digest()).decode().rstrip("=")


class ReceiptReference(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="ap2-ref-"); self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.rsk, self.rjwk = _make_signer()

    def _receipt(self, reference):
        return _sign_jwt(self.rsk, {"alg": "ES256"}, {"status": "Success", "iss": "mpp", "iat": 1, "reference": reference}) + "~"

    def _both(self, path):
        js = _js_many(self, [("p", path, [])])["p"]
        return ap2.verify_evidence(path), js

    def test_sdk_receipt_names_the_closed_hop_under_issuer_jwt_only(self):
        """A receipt the AP2 SDK issued over chain A (spec/vectors/ap2_chains, measured 2026-11-18)."""
        out = os.path.join(self.d, "sdk.json")
        res = ap2.build_evidence([{"name": "chain", "sd_jwt": _rd("sdk_chainA.txt")}, {"name": "receipt", "sd_jwt": _rd("sdk_receiptA.jwt") + "~"}],
                                 out, keys={"chain": _rd("sdk_issuer_pub.json"), "receipt": _rd("sdk_mpp_pub.json")})
        want = [{"in": "receipt", "reference": json.loads(base64.urlsafe_b64decode(_rd("sdk_receiptA.jwt").split(".")[1] + "=="))["reference"],
                 "issuer_jwt": ["chain.1"], "sd_hash": []}]
        self.assertEqual(res["receipt_references"], want)
        for r in self._both(out):
            self.assertTrue(r["valid"])
            self.assertEqual(r["receipt_references"], want)

    def test_the_two_definitions_are_two_values_and_each_is_named(self):
        """A closed mandate with a KB-JWT: the specification's form (without the KB-JWT) is neither the issuer-JWT form nor
        the hash of the whole compact serialization; a receipt carrying each form names it under its own definition."""
        hsk, hjwk = _make_signer()
        isk, ijwk = _make_signer()
        sd = _make_sd_jwt(isk, {"iss": "w", "cnf": {"jwk": hjwk}}, {"amount": 10}, header_extra={"jwk": ijwk})
        kb = _sign_jwt(hsk, {"alg": "ES256", "typ": "kb+jwt"}, {"aud": "m", "nonce": "n", "iat": 1, "sd_hash": _h(sd)})
        closed = sd + kb
        ij, sh, whole = _h(closed.split("~")[0]), _h(sd), _h(closed)
        self.assertEqual(len({ij, sh, whole}), 3)
        cases = {"issuer": (ij, ["closed"], []), "spec": (sh, [], ["closed"]), "whole": (whole, [], []), "none": ("x" * 43, [], [])}
        for tag, (ref, want_ij, want_sh) in cases.items():
            out = os.path.join(self.d, tag + ".json")
            res = ap2.build_evidence([{"name": "closed", "sd_jwt": closed}, {"name": "receipt", "sd_jwt": self._receipt(ref)}], out,
                                     keys={"receipt": self.rjwk})
            want = [{"in": "receipt", "reference": ref, "issuer_jwt": want_ij, "sd_hash": want_sh}]
            self.assertEqual(res["receipt_references"], want, tag)
            for r in self._both(out):
                with self.subTest(tag=tag):
                    self.assertTrue(r["valid"])   # the member changes no verdict
                    self.assertEqual(r["receipt_references"], want)

    def test_no_reference_no_member(self):
        isk, ijwk = _make_signer()
        out = os.path.join(self.d, "n.json")
        res = ap2.build_evidence([{"name": "m", "sd_jwt": _make_sd_jwt(isk, {"iss": "w"}, {"a": 1}, header_extra={"jwk": ijwk})}], out)
        self.assertNotIn("receipt_references", res)
        for r in self._both(out):
            self.assertNotIn("receipt_references", r)

    def test_generative_near_misses_match_nothing(self):
        """Values derived from the right ones — hex, padding, the standard alphabet, spaces, case, a prefix, the other
        artifact's own form, non-strings — and the right ones: only the exact base64url forms match, in both verifiers."""
        isk, ijwk = _make_signer()
        closed = _make_sd_jwt(isk, {"iss": "w"}, {"a": 1}, header_extra={"jwk": ijwk})
        ij, sh = _h(closed.split("~")[0]), _h(closed)
        hexij = hashlib.sha256(closed.split("~")[0].encode()).hexdigest()
        rnd = random.Random(405)
        vals = [ij, sh, ij + "=", sh + "=", hexij, " " + ij, ij + " ", ij.upper(), ij[:-1], ij.replace("-", "+").replace("_", "/"),
                ij + "\n", "​" + ij, 1, None, [ij], {"reference": ij}, True, ""]
        vals += ["".join(rnd.choice("ABCDEFabcdef0123456789-_") for _ in range(43)) for _ in range(6)]
        entries, want = [], {}
        for i, v in enumerate(vals):
            out = os.path.join(self.d, f"g{i}.json")
            payload = {"status": "Success", "iss": "mpp", "iat": 1, "reference": v}
            rec = _sign_jwt(self.rsk, {"alg": "ES256"}, payload) + "~"
            ap2.build_evidence([{"name": "closed", "sd_jwt": closed}, {"name": "receipt", "sd_jwt": rec}], out, keys={"receipt": self.rjwk})
            entries.append((f"g{i}", out))
            if isinstance(v, str):
                want[f"g{i}"] = [{"in": "receipt", "reference": v, "issuer_jwt": ["closed"] if v == ij else [],
                                  "sd_hash": ["closed"] if v == sh else []}]
            else:
                want[f"g{i}"] = None
        js = _js_many(self, [(n, p, []) for n, p in entries])
        for n, p in entries:
            py = ap2.verify_evidence(p)
            self.assertEqual(py.get("receipt_references"), want[n], n)
            self.assertEqual(js[n].get("receipt_references"), want[n], n)

    def test_an_artifact_that_does_not_verify_is_not_counted(self):
        isk, ijwk = _make_signer()
        closed = _make_sd_jwt(isk, {"iss": "w"}, {"a": 1}, header_extra={"jwk": ijwk})
        out = os.path.join(self.d, "t.json")
        ap2.build_evidence([{"name": "closed", "sd_jwt": closed}, {"name": "receipt", "sd_jwt": self._receipt(_h(closed.split("~")[0]))}], out,
                           keys={"receipt": self.rjwk})
        with open(out, encoding="utf-8") as f:
            ev = json.load(f)
        ev["artifacts"][0]["resolved_claims"]["a"] = 2   # claims no longer the recomputation: that artifact does not verify
        from test_ap2_chains import _rehash
        with open(out, "w", encoding="utf-8") as f:
            json.dump(_rehash(ev), f)
        for r in self._both(out):
            self.assertFalse(r["valid"])
            self.assertEqual(r["receipt_references"], [{"in": "receipt", "reference": _h(closed.split("~")[0]), "issuer_jwt": [], "sd_hash": []}])


if __name__ == "__main__":
    unittest.main()
