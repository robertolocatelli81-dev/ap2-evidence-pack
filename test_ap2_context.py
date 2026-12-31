#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""SPEC §15 (1.13.0): what the relying party tells the verifier about the transaction.

§15.1-§15.2 `verify` with a context: the expected `aud` and `nonce` of an artifact, the time of the transaction (`at`),
and the `transaction_data` of an OpenID4VP request (OpenID4VP 1.0 Appendix B.3.3; IT-Wallet) whose hashes the verified
KB-JWT must carry. §15.3 `payments`: the merchant's signature on a `checkout_jwt` under a key given, and, for a pack
declared to hold one transaction, the `transaction_id` of each payment and the contents of each AP2 receipt.

Positive control: on commit 4daa063 (1.13.0 before §15; the same tree as the prototype's 5f4d3e8) `verify_evidence` has no `context`, `evaluate_payments` no
`one_transaction` and no `merchant_keys`, and the command line none of the six options: every test of this file but
`test_without_a_context_nothing_changes` fails there. The vectors `aud_mismatch`, `nonce_mismatch` and `expired` of
goodmeta/ap2-conformance and its receipts `missing_payment_id` and `error_without_error_code` were valid there
(test_ap2_chains.py, declared); here they are not, once the verifier is told what their author's verifier is told.
Each rule is also written out a second time in the test, and generated cases are judged by both."""
import base64
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import ap2_evidence as ap2  # noqa: E402
from test_ap2_evidence import _disclosure, _make_signer, _sign_jwt  # noqa: E402
from test_ap2_mandate_type import Mandates  # noqa: E402
from test_ap2_not_before import reseal  # noqa: E402

_D = os.path.join(_HERE, "spec", "vectors", "ap2_chains")
AT = 1780000000   # the clock of goodmeta/ap2-conformance (VECTORS.md)


def _load(name):
    with open(os.path.join(_D, name), encoding="utf-8") as f:
        return json.load(f)


def _pub(jwk):
    return {k: jwk[k] for k in ("kty", "crv", "x", "y")}


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def hashes(strings, alg="sha256"):
    return [b64u(hashlib.new(alg, s.encode()).digest()) for s in strings]


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = self._tmp.name
        self.n = 0

    def tearDown(self):
        self._tmp.cleanup()

    def build(self, arts, keys):
        self.n += 1
        out = os.path.join(self.d, "p%d.json" % self.n)
        ap2.build_evidence(arts, out, keys=keys)
        return out

    def presentation(self, kb_claims, issuer_claims=None, bind=True, kb=True):
        """An SD-JWT+KB: the issuer's JWT with `cnf` = the holder's key, and the holder's KB-JWT with `kb_claims`."""
        isk, ijwk = _make_signer()
        hsk, hjwk = _make_signer()
        claims = dict(issuer_claims or {}, iss="https://issuer.example")
        if bind:
            claims["cnf"] = {"jwk": hjwk}
        sd = _sign_jwt(isk, {"alg": "ES256", "typ": "dc+sd-jwt"}, claims) + "~"
        if kb:
            payload = dict({"aud": "https://rp.example", "nonce": "n-1", "iat": AT - 5}, **kb_claims)
            payload["sd_hash"] = b64u(hashlib.sha256(sd.encode()).digest())
            sd += _sign_jwt(hsk, {"alg": "ES256", "typ": "kb+jwt"}, payload)
        return self.build([{"name": "vp", "sd_jwt": sd}], {"vp": _pub(ijwk)})

    def row(self, receipt, check, artifact=None):
        rows = [c for c in receipt["context"]["checks"] if c["check"] == check and artifact in (None, c["artifact"])]
        self.assertEqual(len(rows), 1, receipt["context"])
        return rows[0]


class ExpectedContext(Base):
    def goodmeta(self, name):
        v = [x for x in _load("goodmeta_chain.json") if x["name"] == name][0]
        out = self.build([{"name": "chain", "sd_jwt": v["chain"]}], {"chain": _pub(v["rootKey"])})
        last = "chain.%d" % v["chain"].count("~~")
        return out, {"at": AT, "aud": {last: v["expectedAud"]}, "nonce": {last: v["expectedNonce"]}}, last

    def test_goodmeta_vectors_with_what_their_verifier_is_told(self):
        for name, check, reason in (("valid_payment_2hop", None, None), ("valid_payment_3hop", None, None),
                                    ("valid_payment_3hop_issuer_jwt_hash", None, None), ("aud_mismatch", "aud", "aud_mismatch"),
                                    ("nonce_mismatch", "nonce", "nonce_mismatch"), ("expired", "time", "expired:exp")):
            with self.subTest(vector=name):
                out, ctx, last = self.goodmeta(name)
                r = ap2.verify_evidence(out, context=ctx)
                self.assertEqual(r["valid"], check is None, r["context"])
                self.assertEqual(r["policy"]["unmet"], [] if check is None else ["context"])
                self.assertEqual(r["context"]["met"], check is None)
                self.assertEqual(r["context"]["at"], AT)
                failed = [(c["check"], c["reason"]) for c in r["context"]["checks"] if c["state"] != "verified"]
                self.assertEqual(failed, [] if check is None else [(check, reason)])
                self.assertEqual({c["read_from"] for c in r["context"]["checks"] if c["check"] != "time"}, {"payload"})
                self.assertEqual(self.row(r, "aud")["artifact"], last)

    def test_without_a_context_nothing_changes(self):
        for name in ("valid_payment_2hop", "aud_mismatch", "nonce_mismatch", "expired"):
            out, _, _ = self.goodmeta(name)
            r = ap2.verify_evidence(out)
            self.assertTrue(r["valid"])
            self.assertNotIn("context", r)
            self.assertEqual(r["policy"], {"met": True, "unmet": []})

    def test_a_claim_under_no_verified_signature_proves_nothing(self):
        """The KB-JWT of a credential without `cnf` is present and not verified (holder key unknown): its aud, nonce and
        hashes are bytes anyone can write, and equal values do not meet the context."""
        td = ["eyJ0eXBlIjoicGF5bWVudCJ9"]
        claims = {"transaction_data_hashes": hashes(td)}
        ctx = {"aud": {"vp": "https://rp.example"}, "nonce": {"vp": "n-1"}, "transaction_data": {"vp": td}}
        r = ap2.verify_evidence(self.presentation(claims), context=ctx)
        self.assertTrue(r["valid"])
        self.assertEqual([(c["state"], c["read_from"]) for c in r["context"]["checks"]], [("verified", "kb_jwt")] * 3)
        r = ap2.verify_evidence(self.presentation(claims, bind=False), context=ctx)
        self.assertFalse(r["valid"])
        self.assertEqual([(c["state"], c["reason"]) for c in r["context"]["checks"]], [("failed", "kb_jwt_not_verified")] * 3)
        self.assertFalse(r["context"]["met"])
        r = ap2.verify_evidence(self.presentation(claims, kb=False), context=ctx)
        self.assertEqual([(c["state"], c["reason"]) for c in r["context"]["checks"]],
                         [("failed", "aud_absent"), ("failed", "nonce_absent"), ("failed", "kb_jwt_absent")])
        r = ap2.verify_evidence(self.presentation(claims), context={"aud": {"other": "x"}, "transaction_data": {"other": td}})
        self.assertEqual([c["reason"] for c in r["context"]["checks"]], ["artifact_not_verified"] * 2)
        self.assertEqual(r["policy"]["unmet"], ["context"])

    def test_an_expectation_is_compared_byte_for_byte(self):
        out = self.presentation({})
        for claim, good in (("aud", "https://rp.example"), ("nonce", "n-1")):
            for value, ok in ((good, True), (good + " ", False), (good.upper(), False), (good[:-1], False), ("x", False)):
                r = ap2.verify_evidence(out, context={claim: {"vp": value}})
                self.assertEqual((r["valid"], self.row(r, claim)["reason"]), (ok, None if ok else claim + "_mismatch"), value)

    def test_aud_of_a_payload_may_be_an_array(self):
        """RFC 7519 §4.1.3: `aud` is a string or an array of strings. A KB-JWT's is a string (RFC 9901 §4.3), so the
        array is read only from an artifact's own payload."""
        isk, ijwk = _make_signer()
        for aud, want, ok in ((["a", "b"], "b", True), (["a", "b"], "c", False), (["a", ["b"]], "b", False), (["a", ["b"]], "a", False), (["a", 7], "a", False), ("ab", "a", False),
                              ([], "a", False), ({"a": 1}, "a", False), (7, "7", False)):
            out = self.build([{"name": "t", "sd_jwt": _sign_jwt(isk, {"alg": "ES256"}, {"aud": aud}) + "~"}], {"t": _pub(ijwk)})
            r = ap2.verify_evidence(out, context={"aud": {"t": want}})
            self.assertEqual(r["valid"], ok, (aud, want))

    def test_transaction_data(self):
        a, b = b64u(b'{"type":"payment","amount":"12.00"}'), b64u(b'{"type":"payment","amount":"13.00"}')
        ab = b64u(b'{"type":"payment","amount":"12.00","transaction_data_hashes_alg":["sha-384","sha-512"]}')
        cases = [
            ({"transaction_data_hashes": hashes([a, b])}, [a, b], None),
            ({"transaction_data_hashes": hashes([a, b]), "transaction_data_hashes_alg": "sha-256"}, [a, b], None),
            ({"transaction_data_hashes": hashes([ab], "sha384"), "transaction_data_hashes_alg": "sha-384"}, [ab], None),
            ({"transaction_data_hashes": hashes([ab], "sha512"), "transaction_data_hashes_alg": "sha-512"}, [ab], None),
            # OpenID4VP 1.0 B.3.3.1: not named in the request -> "MUST be sha-256"; named -> "one of its values", and then
            # the KB-JWT's transaction_data_hashes_alg is "REQUIRED"
            ({"transaction_data_hashes": hashes([a, b], "sha384"), "transaction_data_hashes_alg": "sha-384"}, [a, b], "hash_alg_not_requested"),
            ({"transaction_data_hashes": hashes([a, ab], "sha512"), "transaction_data_hashes_alg": "sha-512"}, [a, ab], "hash_alg_not_requested"),
            ({"transaction_data_hashes": hashes([ab]), "transaction_data_hashes_alg": "sha-256"}, [ab], "hash_alg_not_requested"),
            ({"transaction_data_hashes": hashes([ab])}, [ab], "hash_alg_absent"),
            ({"transaction_data_hashes": hashes([b, a])}, [a, b], "transaction_data_hashes_mismatch"),
            ({"transaction_data_hashes": hashes([a])}, [a, b], "transaction_data_hashes_mismatch"),
            ({"transaction_data_hashes": hashes([a, b, b])}, [a, b], "transaction_data_hashes_mismatch"),
            ({"transaction_data_hashes": hashes([a, b])}, [a, b[:-1] + ("A" if b[-1] != "A" else "B")], "transaction_data_hashes_mismatch"),
            ({"transaction_data_hashes": hashes([a, b], "sha384")}, [a, b], "transaction_data_hashes_mismatch"),
            ({"transaction_data_hashes": hashes([ab]), "transaction_data_hashes_alg": "sha-384"}, [ab], "transaction_data_hashes_mismatch"),
            ({"transaction_data_hashes": hashes([a], "sha1"), "transaction_data_hashes_alg": "sha-1"}, [a], "hash_alg_unsupported"),
            ({"transaction_data_hashes": hashes([a], "md5"), "transaction_data_hashes_alg": "md5"}, [a], "hash_alg_unsupported"),
            ({"transaction_data_hashes": hashes([a]), "transaction_data_hashes_alg": "SHA-256"}, [a], "hash_alg_unsupported"),
            ({"transaction_data_hashes": hashes([a]), "transaction_data_hashes_alg": ["sha-256"]}, [a], "hash_alg_unsupported"),
            ({"transaction_data_hashes": hashes([a]), "transaction_data_hashes_alg": None}, [a], "hash_alg_unsupported"),
            ({}, [a], "transaction_data_hashes_absent"),
            ({"transaction_data_hashes": []}, [a], "transaction_data_hashes_malformed"),
            ({"transaction_data_hashes": hashes([a])[0]}, [a], "transaction_data_hashes_malformed"),
            ({"transaction_data_hashes": [hashes([a])[0], 7]}, [a], "transaction_data_hashes_malformed"),
            ({"transaction_data_hashes": {"0": hashes([a])[0]}}, [a], "transaction_data_hashes_malformed"),
        ]
        for i, (claims, sent, reason) in enumerate(cases):
            with self.subTest(case=i):
                r = ap2.verify_evidence(self.presentation(claims), context={"transaction_data": {"vp": sent}})
                row = self.row(r, "transaction_data")
                self.assertEqual((row["state"], row["reason"]), ("verified" if reason is None else "failed", reason))
                named = claims.get("transaction_data_hashes_alg", "sha-256")
                self.assertEqual(row["hash_alg"], named if isinstance(named, str) else None)
                self.assertEqual(r["valid"], reason is None)
                self.assertEqual(r["policy"]["unmet"], [] if reason is None else ["context"])

    def test_a_request_with_a_decimal_amount_names_its_algorithm(self):
        """1.17.0: 12.50 made the whole object unread, and a right sha-384 answer was refused as not requested."""
        for amount in ("12", "12.50", "0.1", "1e2"):
            td = [b64u(b'{"type":"x","amount":%s,"transaction_data_hashes_alg":["sha-384"]}' % amount.encode())]
            for alg, name, reason in (("sha384", "sha-384", None), ("sha256", "sha-256", "hash_alg_not_requested")):
                r = ap2.verify_evidence(self.presentation({"transaction_data_hashes": hashes(td, alg), "transaction_data_hashes_alg": name}),
                                        context={"transaction_data": {"vp": td}})
                self.assertEqual((self.row(r, "transaction_data")["reason"], r["valid"]), (reason, reason is None), amount)

    # TS12 1.0.1 §3.6, copied by hand from the text and not from the module
    TS12 = {"knowledge": "pin_less_than_6_digits pin_6_or_more_digits passphrase_less_than_8_chars passphrase_8_to_11_chars passphrase_12_or_more_chars pattern other",
            "possession": "key_in_remote_wscd key_in_local_external_wscd key_in_local_internal_wscd key_in_local_native_wscd other",
            "inherence": "fingerprint_device fingerprint_external face_device face_external other"}
    # invented test data: no real payee, amount or person
    PAY = {"type": "urn:eudi:sca:payment:1", "credential_ids": ["sca"], "payload": {
        "transaction_id": "invented-1", "payee": {"name": "Invented Shop", "id": "INVENTED"}, "currency": "EUR", "amount": 12.5}}

    def sca(self, amr, td=None, drop=(), **more):
        td = td or [b64u(json.dumps(self.PAY).encode())]
        claims = dict({"jti": "j-1", "response_mode": "direct_post.jwt", "amr": amr, "transaction_data_hashes": hashes(td)}, **more)
        r = ap2.verify_evidence(self.presentation({k: v for k, v in claims.items() if k not in drop}), context={"transaction_data": {"vp": td}})
        row = self.row(r, "sca")
        self.assertEqual((r["valid"], row["state"]), (True, "verified") if row["reason"] is None else (False, "failed"))
        return row

    def test_sca_each_pair_of_methods(self):
        every = [(c, m) for c, ms in self.TS12.items() for m in ms.split()]
        self.assertEqual({c: " ".join(ms) for c, ms in ap2.SCA_METHODS.items()}, self.TS12)
        for a in every:
            for b in every:
                row = self.sca([dict([a]), dict([b])])
                self.assertEqual(row["reason"], None if a[0] != b[0] else "amr_one_category", (a, b))
                self.assertEqual(row["methods"], [{"category": c, "method": m} for c, m in (a, b)])

    def test_sca_what_ts12_does_not_define_is_refused(self):
        k, i = {"knowledge": "pattern"}, {"inherence": "face_device"}
        for amr, reason in (([k], "amr_one_category"), ([], "amr_malformed"), (None, "amr_malformed"), ("face", "amr_malformed"), ({"knowledge": "pattern"}, "amr_malformed"),
                            ([dict(k, **i)], "amr_malformed"), ([k, i, {}], "amr_malformed"), ([k, "face"], "amr_malformed"), ([k, {"inherence": 1}], "amr_malformed"),
                            ([k, {"inherence": ["face_device"]}], "amr_malformed"), ([k, {"location": "home"}], "amr_category_unknown"), ([k, i, {"location": "home"}], "amr_category_unknown"),
                            ([k, {"Inherence": "face_device"}], "amr_category_unknown"), ([k, {"inherence": "iris"}], "amr_method_unknown"),
                            ([k, i, {"inherence": "iris"}], "amr_method_unknown"), ([k, {"inherence": "pattern"}], "amr_method_unknown")):
            row = self.sca(amr)
            self.assertEqual(row["reason"], reason, amr)
            self.assertEqual(row["methods"], [{"category": "knowledge", "method": "pattern"}] if reason == "amr_one_category" else [])
        for name, *more in (("jti",), ("response_mode",), ("amr",), ("jti", "response_mode")):   # of two, the first in the order of TS12
            self.assertEqual(self.sca([k, i], drop=(name, *more))["reason"], name + "_absent")
        for name in ("jti", "response_mode"):
            for bad in ("", None, 1, ["a"], {}):
                self.assertEqual(self.sca([k, i], **{name: bad})["reason"], name + "_malformed")
        self.assertEqual(self.sca([k, i], transaction_data_hashes=hashes(["b3RoZXI"]))["reason"], "transaction_data_not_verified")

    def test_sca_is_asked_by_the_type_of_the_request(self):
        def td(**k):
            return b64u(json.dumps(dict(self.PAY, **k)).encode())
        k, i = {"knowledge": "pattern"}, {"inherence": "face_device"}
        for kind in ("payment:1", "login_risk_transaction:1", "account_access:1", "emandate:1", "later:9"):
            self.assertIsNone(self.sca([k, i], td=[td(type="urn:eudi:sca:" + kind)])["reason"])
        self.assertIsNone(self.sca([k, i], td=[td(type="x"), td()])["reason"])   # one object of the request is enough
        for sent, unread in (([td(type="x")], None), ([td(type=1)], None), ([td(type="urn:eudi:sca")], None), ([td(type="urn:eudi:other:1")], None),
                             ([td(type="URN:EUDI:SCA:payment:1")], None), ([td(type=["urn:eudi:sca:payment:1"])], None), (["AAAA"], [0]), ([td(type="x"), "AAAA"], [1])):
            r = ap2.verify_evidence(self.presentation({"transaction_data_hashes": hashes(sent)}), context={"transaction_data": {"vp": sent}})
            self.assertEqual([c["check"] for c in r["context"]["checks"]], ["transaction_data"])
            self.assertEqual(self.row(r, "transaction_data").get("objects_unread"), unread)

    def test_sca_jti_of_two_presentations(self):
        isk, ijwk = _make_signer()
        hsk, hjwk = _make_signer()
        td = [b64u(json.dumps(self.PAY).encode())]
        sd = _sign_jwt(isk, {"alg": "ES256", "typ": "dc+sd-jwt"}, {"iss": "https://issuer.example", "cnf": {"jwk": hjwk}}) + "~"

        def kb(jti, nonce):
            return sd + _sign_jwt(hsk, {"alg": "ES256", "typ": "kb+jwt"}, {
                "aud": "a", "nonce": nonce, "iat": AT, "jti": jti, "response_mode": "dc_api", "transaction_data_hashes": hashes(td),
                "amr": [{"possession": "other"}, {"inherence": "other"}], "sd_hash": b64u(hashlib.sha256(sd.encode()).digest())})
        one = kb("j-1", "1")
        for second, reason in ((kb("j-1", "2"), "jti_repeated"), (kb("j-2", "2"), None), (one, None)):
            out = self.build([{"name": "a", "sd_jwt": one}, {"name": "b", "sd_jwt": second}], {"a": _pub(ijwk), "b": _pub(ijwk)})
            r = ap2.verify_evidence(out, context={"transaction_data": {"a": td, "b": td}})
            self.assertEqual((self.row(r, "sca", "a")["reason"], self.row(r, "sca", "b")["reason"], r["valid"]), (None, reason, reason is None))

    def test_transaction_data_after_a_disclosure(self):
        """The KB-JWT is the last segment of an SD-JWT that also carries disclosures (NEMESIS 2026-12-19: a mutant reading
        the segment before it lived, every presentation of this file having none)."""
        isk, ijwk = _make_signer()
        hsk, hjwk = _make_signer()
        d = _disclosure("s1", "amount", "12.00")
        sd = _sign_jwt(isk, {"alg": "ES256", "typ": "dc+sd-jwt"}, {"iss": "https://issuer.example", "cnf": {"jwk": hjwk},
                                                                  "_sd": [ap2._disclosure_digest(d)]}) + "~" + d + "~"
        td = [b64u(b'{"type":"payment"}')]
        payload = {"aud": "https://rp.example", "nonce": "n-1", "iat": AT - 5, "transaction_data_hashes": hashes(td),
                   "sd_hash": b64u(hashlib.sha256(sd.encode()).digest())}
        out = self.build([{"name": "vp", "sd_jwt": sd + _sign_jwt(hsk, {"alg": "ES256", "typ": "kb+jwt"}, payload)}], {"vp": _pub(ijwk)})
        r = ap2.verify_evidence(out, context={"transaction_data": {"vp": td}})
        row = self.row(r, "transaction_data")
        self.assertEqual((r["valid"], row["state"], row["reason"], row["hash_alg"]), (True, "verified", None, "sha-256"))

    def test_transaction_data_generated(self):
        """300 presentations: the hashes the wallet wrote and the strings the verifier sent, each changed or not; the
        rule written out here (OpenID4VP 1.0 Appendix B.3.3) decides, and the verifier must say the same."""
        rng = random.Random(1219)
        names = {"sha-256": "sha256", "sha-384": "sha384", "sha-512": "sha512"}
        seen = set()
        for i in range(300):
            asked = [rng.choice([None, None, ["sha-256"], ["sha-384", "sha-512"], ["sha-512"], ["sha-256", "sha-384"]]) for _ in range(rng.randint(1, 4))]
            sent = [b64u(json.dumps(dict({"type": "t%d" % rng.randrange(3), "n": rng.randrange(10 ** 6)},
                                         **({} if q is None else {"transaction_data_hashes_alg": q}))).encode()) for q in asked]
            alg = rng.choice([None, "sha-256", "sha-384", "sha-512", "sha-1", "sha3-256", "md5", ""])
            signed = list(sent)
            what = rng.choice(["same", "same", "same", "swap", "drop", "add", "alter", "other_alg"])
            if what == "swap" and len(signed) > 1:
                signed[0], signed[1] = signed[1], signed[0]
            elif what == "drop":
                signed = signed[1:]
            elif what == "add":
                signed.append(signed[0])
            elif what == "alter":
                signed[-1] = signed[-1][:-2] + ("QQ" if signed[-1][-2:] != "QQ" else "RR")
            named = "sha-256" if alg is None else alg
            used = names.get(named, "sha256") if what != "other_alg" else "sha3_256"
            claims = {"transaction_data_hashes": hashes(signed, used)}
            if alg is not None:
                claims["transaction_data_hashes_alg"] = alg
            ok_alg = (alg is not None or all(q is None for q in asked)) and all(named in (q or ["sha-256"]) for q in asked)
            want = named in names and bool(signed) and ok_alg and claims["transaction_data_hashes"] == hashes(sent, names[named])
            if not signed:
                claims["transaction_data_hashes"] = []
            r = ap2.verify_evidence(self.presentation(claims), context={"transaction_data": {"vp": sent}})
            self.assertEqual(r["valid"], want, (i, what, alg, self.row(r, "transaction_data")))
            seen.add((what if what != "swap" or len(sent) > 1 else "same", want))
            seen.add(self.row(r, "transaction_data")["reason"])
        self.assertTrue({("same", True), ("same", False), ("swap", False), ("drop", False), ("add", False), ("alter", False),
                         ("other_alg", False), "hash_alg_absent", "hash_alg_not_requested", None} <= seen, seen)

    def test_time_generated(self):
        """400 tokens with exp, nbf and iat present or not, at the limits of `at`: RFC 7519 §4.1.4 ("the current date/time
        MUST be before the expiration"), §4.1.5 ("MUST be after or equal to" nbf), and no iat later than `at`."""
        rng = random.Random(46)
        isk, ijwk = _make_signer()
        seen = set()
        for i in range(400):
            at = rng.randrange(10, 2 * 10 ** 9)
            claims, mandate = {}, {}
            for where in (claims, mandate):
                for k in ("exp", "nbf", "iat"):
                    if rng.random() < 0.45:
                        where[k] = at + rng.choice([-1, 0, 1, -10 ** 6, 10 ** 6])
            if mandate and rng.random() < 0.5:
                claims["delegate_payload"] = [mandate]
            else:
                mandate = {}
            out = self.build([{"name": "t", "sd_jwt": _sign_jwt(isk, {"alg": "ES256"}, dict(claims, sub="s")) + "~"}], {"t": _pub(ijwk)})
            ok = True
            for where in (claims, mandate):
                ok = ok and not ("exp" in where and at >= where["exp"]) and not ("nbf" in where and at < where["nbf"]) \
                    and not ("iat" in where and where["iat"] > at)
            r = ap2.verify_evidence(out, context={"at": at})
            times = {k for k in claims if k != "delegate_payload"} | {"delegate_payload[0]." + k for k in mandate}
            if times:
                row = self.row(r, "time")
                self.assertEqual(set(row["claims"]), times)
                self.assertEqual(row["state"] == "verified", ok, (at, claims, row))
            else:
                self.assertEqual(r["context"]["checks"], [])
            self.assertEqual(r["valid"], ok, (at, claims))
            seen.add((bool(times), ok))
        self.assertEqual(seen, {(True, True), (True, False), (False, True)})

    def test_a_time_that_is_not_an_integer_is_not_a_time(self):
        isk, ijwk = _make_signer()
        for k in ("exp", "nbf", "iat"):
            for v in ("1780000000", None, True, [1], {"t": 1}):
                out = self.build([{"name": "t", "sd_jwt": _sign_jwt(isk, {"alg": "ES256"}, {k: v}) + "~"}], {"t": _pub(ijwk)})
                r = ap2.verify_evidence(out, context={"at": AT})
                self.assertEqual((r["valid"], self.row(r, "time")["reason"]), (False, "not_integer:" + k), (k, v))

    def test_time_of_an_artifact_that_did_not_verify_is_not_read(self):
        isk, ijwk = _make_signer()
        _, other = _make_signer()
        arts = [{"name": "a", "sd_jwt": _sign_jwt(isk, {"alg": "ES256"}, {"exp": AT + 10}) + "~"},
                {"name": "b", "sd_jwt": _sign_jwt(isk, {"alg": "ES256"}, {"exp": AT - 10}) + "~"}]
        out = self.build(arts, {"a": _pub(ijwk), "b": _pub(ijwk)})
        self.assertTrue(ap2.verify_evidence(out)["valid"])
        self.assertEqual(self.row(ap2.verify_evidence(out, context={"at": AT}), "time", "b")["reason"], "expired:exp")   # control
        with open(out, encoding="utf-8") as f:
            ev = json.load(f)
        ev["artifacts"][1]["key"]["jwk"] = _pub(other)   # b no longer verifies; the pack is re-sealed by its producer
        reseal(out, ev)
        r = ap2.verify_evidence(out, context={"at": AT})
        self.assertFalse(r["valid"])
        self.assertEqual([(c["artifact"], c["state"]) for c in r["context"]["checks"]], [("a", "verified")])

    def test_kb_jwt_iat_is_judged_only_when_the_holder_signed_it(self):
        r = ap2.verify_evidence(self.presentation({"iat": AT + 1}), context={"at": AT})
        self.assertEqual((r["valid"], self.row(r, "time")["reason"]), (False, "issued_after_at:kb_jwt.iat"))
        r = ap2.verify_evidence(self.presentation({"iat": AT}), context={"at": AT})
        self.assertEqual((r["valid"], self.row(r, "time")["claims"]), (True, {"kb_jwt.iat": AT}))
        r = ap2.verify_evidence(self.presentation({"iat": AT + 1}, bind=False), context={"at": AT})
        self.assertEqual((r["valid"], r["context"]["checks"]), (True, []))

    def test_the_context_is_a_closed_object(self):
        """Generated: a member this format does not define, a wrong type, an empty value, at every level -> ValueError,
        and the valid shapes are read."""
        out = self.presentation({})
        td = ["eyJ0eXBlIjoieCJ9"]
        good = [{"at": 0}, {"at": 253402300799}, {"aud": {"vp": "a"}}, {"nonce": {"vp": "n"}}, {"transaction_data": {"vp": td}},
                {"at": 5, "aud": {"vp": "a", "x": "b"}, "nonce": {"y": "n"}, "transaction_data": {"vp": td, "z": td + td}}]
        for c in good:
            self.assertIn("context", ap2.verify_evidence(out, context=c))
        junk = [None, True, False, 0, 1, -1, 1.0, 1e3, "", "a", [], ["a"], {}, {"a": "b"}, {"vp": ""}, {"": "a"}, {"vp": 1},
                {"vp": None}, {"vp": []}, {"vp": [""]}, {"vp": ["a", 1]}, {"vp": ["é"]}, {"vp": "a"}, {"vp": ["a"]}, {"vp": {"a": "b"}},
                253402300800, "1780000000"]
        valid_for = {"at": lambda v: type(v) is int and 0 <= v <= 253402300799,
                     "aud": lambda v: v in ({"a": "b"}, {"vp": "a"}), "nonce": lambda v: v in ({"a": "b"}, {"vp": "a"}),
                     "transaction_data": lambda v: v == {"vp": ["a"]}}
        refused = 0
        for k in ("at", "aud", "nonce", "transaction_data"):
            for v in junk:
                ctx = {k: v}
                if valid_for[k](v):
                    ap2.verify_evidence(out, context=ctx)
                    continue
                with self.assertRaises(ValueError, msg=repr(ctx)):
                    ap2.verify_evidence(out, context=ctx)
                refused += 1
        for bad in ({}, [], "at", 5, {"at": 5, "skew": 1}, {"AT": 5}, {"at": 5, "": 1}, {"aud": {"vp": "a"}, "iss": {"vp": "a"}},
                    {"at": 5, "transaction_data_hashes": {"vp": td}}, {"aud": {"vp": "a", "x": ""}}, {"nonce": {"vp": "n", "x": 1}},
                    {"transaction_data": {"vp": td, "x": []}}, {"transaction_data": {"vp": td, "x": [""]}},
                    *({"transaction_data": {"vp": [b64u(json.dumps({"type": "x", "transaction_data_hashes_alg": q}).encode())]}}
                      for q in ("sha-256", [], [""], [1], None, {"a": 1}))):
            with self.assertRaises(ValueError, msg=repr(bad)):
                ap2.verify_evidence(out, context=bad)
        self.assertGreater(refused, 80)
        self.assertEqual(ap2.CONTEXT_KEYS, ("at", "aud", "nonce", "transaction_data", "ucp_merchant_keys"))
        self.assertEqual(ap2.POLICY_UNMET[-1], "context")


class OneTransaction(Base):
    def receipt_pack(self, name):
        roots = {c["rootKey"]["kid"]: c["rootKey"] for c in _load("goodmeta_chain.json") if c.get("rootKey") and c["expect"] == "valid"}
        v = [x for x in _load("goodmeta_receipts.json") if x["name"] == name][0]
        kid = ap2.parse_sd_jwt(v["mandateChain"].split("~~")[0] + "~")["header"]["kid"]
        out = self.build([{"name": "chain", "sd_jwt": v["mandateChain"]}, {"name": "receipt", "sd_jwt": v["receiptJwt"] + "~"}],
                         {"chain": _pub(roots[kid]), "receipt": _pub(v["issuerPublicKey"])})
        return out, "chain.%d" % v["mandateChain"].count("~~")

    def test_goodmeta_receipts(self):
        for name, state, reasons, kind in (
                ("payment_receipt_valid", "verified", [], "payment"), ("payment_receipt_valid_3hop", "verified", [], "payment"),
                ("checkout_receipt_valid", "verified", [], "checkout"),
                ("payment_receipt_missing_payment_id", "contradicted", ["missing:payment_id"], "payment"),
                ("payment_receipt_error_without_error_code", "contradicted", ["missing:error", "missing:error_description",
                                                                             "not_with_status_Error:network_confirmation_id",
                                                                             "not_with_status_Error:psp_confirmation_id"], "payment"),
                ("payment_receipt_reference_mismatch", "not_evaluated", ["mandate_not_in_pack"], None),
                ("payment_receipt_missing_reference", None, None, None)):
            with self.subTest(vector=name):
                out, last = self.receipt_pack(name)
                r = ap2.evaluate_payments(out, accept_integral_floats=True, one_transaction=True)
                self.assertIs(r["one_transaction"], True)
                if state is None:   # no `reference`: not an AP2 receipt this rule can name; require_binding refuses it (§6.9)
                    self.assertEqual(r["receipts"], [])
                    continue
                self.assertEqual(r["receipts"], [{"receipt": "receipt", "mandate": last if kind else None, "kind": kind,
                                                  "state": state, "reasons": reasons}])
                self.assertEqual(r["met"], False if state != "verified" else all(e["state"] == "verified" for e in r["evaluations"]))
                plain = ap2.evaluate_payments(out, accept_integral_floats=True)   # control: without the declaration, as before §15
                self.assertNotIn("receipts", plain)
                self.assertNotIn("one_transaction", plain)

    def test_the_sdk_receipt_and_its_nulls(self):
        with open(os.path.join(_D, "sdk_receiptA.jwt"), encoding="utf-8") as f:
            rec = f.read().strip() + "~"
        with open(os.path.join(_D, "sdk_chainA.txt"), encoding="utf-8") as f:
            chain = f.read().strip()
        out = os.path.join(self.d, "sdk.json")
        ap2.build_evidence([{"name": "chain", "sd_jwt": chain}, {"name": "receipt", "sd_jwt": rec}], out,
                           keys={"chain": _load("sdk_issuer_pub.json"), "receipt": _load("sdk_mpp_pub.json")}, accept_integral_floats=True)
        r = ap2.evaluate_payments(out, accept_integral_floats=True, one_transaction=True)
        self.assertEqual(r["receipts"], [{"receipt": "receipt", "mandate": "chain.1", "kind": "payment", "state": "verified",
                                          "reasons": [], "null_members_read_as_absent": ["error", "error_description"]}])
        tid = [x for e in r["evaluations"] for x in e["results"] if x["check"] == "transaction_id"]
        self.assertEqual([(x["state"], x["reason"]) for x in tid], [("not_evaluated", "checkout_not_in_pack")])
        self.assertFalse(r["met"])
        self.assertTrue(ap2.evaluate_payments(out, accept_integral_floats=True)["met"])

    def test_receipt_contents_against_the_schema_written_out(self):
        """3000 generated receipts against AP2's two schemas at e1ea56d, written here as JSON Schema reads them:
        `required`, the `oneOf` of Success and Error, the types, and the descriptions' "present (if and) only if"."""
        rng = random.Random(406)
        strs = {"payment": ["iss", "reference", "payment_id", "psp_confirmation_id", "network_confirmation_id", "error", "error_description"],
                "checkout": ["iss", "reference", "order_id", "error", "error_description"]}
        req = {"payment": ["status", "iss", "iat", "reference", "payment_id"], "checkout": ["status", "iss", "iat", "reference"]}
        branch = {"payment": {"Success": ["psp_confirmation_id", "network_confirmation_id"], "Error": ["error", "error_description"]},
                  "checkout": {"Success": ["order_id"], "Error": ["error", "error_description"]}}
        only = {"error": "Error", "error_description": "Error", "order_id": "Success", "psp_confirmation_id": "Success", "network_confirmation_id": "Success"}
        seen = set()
        for i in range(3000):
            kind = rng.choice(["payment", "checkout"])
            status = rng.choice(["Success", "Success", "Error", "Error", "success", "Pending", None, 1, ["Success"], {"s": 1}])
            c = {"status": status, "iat": rng.choice([AT, AT, AT, "1", 1.5, None, True])}
            for m in strs[kind]:
                c[m] = rng.choice(["v", "v", "v", "", 7, None, ["v"]])
            for m in list(c):
                want = m in req[kind] or m in branch[kind].get(status if isinstance(status, str) else "", [])
                if rng.random() < (0.06 if want else 0.85):
                    del c[m]
            if rng.random() < 0.3:
                c["extension"] = {"x": 1}
            live = {k: v for k, v in c.items() if v is not None}
            st = live.get("status")
            ok = isinstance(st, str) and st in branch[kind] and all(m in live for m in req[kind] + branch[kind][st])
            ok = ok and type(live.get("iat")) is int and all(type(live[m]) is str for m in strs[kind] if m in live)
            ok = ok and all(only[m] == st for m in only if m in live and m in strs[kind])
            got = ap2.receipt_contents(kind, c)
            self.assertEqual(got == [], ok, (kind, c, got))
            seen.add(ok)
        self.assertEqual(seen, {True, False})
        for st in (["Success"], {"Success": 1}):   # unhashable: a reason, never a TypeError (NEMESIS 2026-12-19)
            self.assertEqual(ap2.receipt_contents("payment", {"status": st, "iss": "m", "iat": 1, "reference": "r", "payment_id": "p"}),
                             ["status_unknown", "wrong_type:status"])
        self.assertEqual(ap2.receipt_contents("checkout", {"status": "Success", "iss": "m", "iat": 1, "reference": "r", "order_id": "o", "payment_id": 5}), [])
        self.assertEqual(ap2.receipt_contents("payment", {"status": "Error", "iss": "m", "iat": True, "reference": "r", "psp_confirmation_id": "p"}),
                         ["missing:payment_id", "missing:error", "missing:error_description", "wrong_type:iat", "not_with_status_Error:psp_confirmation_id"])

    def transaction(self, tid=None, merchant_alg="ES256", checkout=True, hide=None, checkout_jwt=None, closed_checkout=None):
        """One pack: a checkout chain and a payment chain; -> (pack, merchant key, closed checkout name, checkout_jwt).
        `hide`: a member of the closed payment mandate made selectively disclosable and not disclosed; `checkout_jwt`:
        the value the closed checkout mandate carries instead of the merchant's JWT; `closed_checkout`: its whole content."""
        m = Mandates(7)
        usk, ujwk = _make_signer()
        ask, ajwk = _make_signer()
        msk, mjwk = _make_signer()
        merchant = {"id": "m1", "name": "Merchant One", "website": "https://m1.example"}
        cj = _sign_jwt(msk, {"alg": merchant_alg}, {"merchant": merchant, "line_items": [{"item": {"id": "sku"}, "quantity": 1}]})
        arts, keys = [], {}

        def chain(name, open_content, closed):
            root = m.token(usk, "ap2-mandate+sd-jwt", dict(open_content, cnf={"jwk": ajwk}))
            if hide in closed:
                closed = dict(closed, _sd=[ap2._disclosure_digest(_disclosure("h", hide, closed.pop(hide)))])
            hop = m.token(ask, "kb+sd-jwt", closed, root, "sd_hash", {"iss": "agent", "iat": AT})
            arts.append({"name": name, "sd_jwt": root[:-1] + "~~" + hop})
            keys[name] = _pub(ujwk)
        if checkout:
            chain("c", {"vct": "mandate.checkout.open.1", "constraints": [{"type": "checkout.allowed_merchants", "allowed": [merchant]}]},
                  closed_checkout or {"vct": "mandate.checkout.1", "checkout_jwt": cj if checkout_jwt is None else checkout_jwt,
                   "checkout_hash": ap2._sha256_b64url(cj.encode())})
        chain("p", {"vct": "mandate.payment.open.1", "constraints": [{"type": "payment.allowed_payees", "allowed": [merchant]}]},
              {"vct": "mandate.payment.1", "transaction_id": ap2._sha256_b64url(cj.encode()) if tid is None else tid, "payee": merchant,
               "payment_amount": {"currency": "EUR", "amount": 100}, "payment_instrument": {"id": "pi-1", "type": "card"}})
        return self.build(arts, keys), _pub(mjwk), "c.1", cj

    def check(self, r, name):
        rows = [x for e in r["evaluations"] for x in e["results"] if x["check"] == name]
        self.assertEqual(len(rows), 1, r["evaluations"])
        return rows[0]["state"], rows[0]["reason"]

    def test_transaction_id_names_the_checkout_of_the_pack(self):
        out, _, _, cj = self.transaction()
        r = ap2.evaluate_payments(out, one_transaction=True)
        self.assertEqual(self.check(r, "transaction_id"), ("verified", "checkout_in_pack:c.1"))
        self.assertTrue(r["met"])
        self.assertEqual([x for e in ap2.evaluate_payments(out)["evaluations"] for x in e["results"] if x["check"] == "transaction_id"], [])
        good = ap2._sha256_b64url(cj.encode())
        for tid in ("tx", good[:-1] + ("A" if good[-1] != "A" else "B"), good + "=", good.upper(), "", ap2._sha256_b64url(cj.split(".")[1].encode()),
                    hashlib.sha256(cj.encode()).hexdigest(), 5, [good]):
            out, _, _, _ = self.transaction(tid=tid)
            r = ap2.evaluate_payments(out, one_transaction=True)
            self.assertEqual(self.check(r, "transaction_id"), ("contradicted", "transaction_id_mismatch"), tid)
            self.assertFalse(r["met"])
            self.assertTrue(ap2.evaluate_payments(out)["met"], tid)   # control: before §15 it is not read
        out, _, _, _ = self.transaction(checkout=False)
        r = ap2.evaluate_payments(out, one_transaction=True)
        self.assertEqual(self.check(r, "transaction_id"), ("not_evaluated", "checkout_not_in_pack"))
        self.assertFalse(r["met"])
        for hide, checkout, want in (("transaction_id", True, ("not_evaluated", "undisclosed_digests")),
                                     ("transaction_id", False, ("not_evaluated", "undisclosed_digests")),
                                     ("payment_instrument", True, ("verified", "checkout_in_pack:c.1")),
                                     ("payment_instrument", False, ("not_evaluated", "checkout_not_in_pack"))):
            out, _, _, _ = self.transaction(checkout=checkout, hide=hide)
            self.assertEqual(self.check(ap2.evaluate_payments(out, one_transaction=True), "transaction_id"), want, (hide, checkout))
        for value in (5, ["x"], {"a": 1}, "é" + cj[1:]):   # a checkout_jwt that is no ASCII string names no checkout, never a crash
            out, _, _, _ = self.transaction(checkout_jwt=value)
            r = ap2.evaluate_payments(out, one_transaction=True)
            self.assertEqual(self.check(r, "transaction_id"), ("not_evaluated", "checkout_not_in_pack"), value)

    def test_a_closed_checkout_that_withholds_its_jwt(self):
        """1.17.0, SPEC §15.3: the checkout_jwt under a digest with no disclosure may be the one the payment names"""
        for hide, want in (("checkout_jwt", "checkout_may_be_undisclosed:c.1"), ("checkout_hash", "checkout_in_pack:c.1")):
            out, _, _, _ = self.transaction(hide=hide)
            r = ap2.evaluate_payments(out, one_transaction=True)
            self.assertEqual(self.check(r, "transaction_id"), ("verified" if hide == "checkout_hash" else "not_evaluated", want))
            self.assertFalse(r["met"])
        out, _, _, _ = self.transaction(hide="checkout_hash", checkout_jwt=5)   # shown, and no string: nothing withheld could be it
        self.assertEqual(self.check(ap2.evaluate_payments(out, one_transaction=True), "transaction_id"), ("not_evaluated", "checkout_not_in_pack"))
        digest = {"_sd": ["A" * 43]}   # absent and not withheld: a digest elsewhere is not one of the mandate's own members
        for content, why in (({}, "checkout_not_in_pack"), ({"invented": digest}, "checkout_not_in_pack"), (digest, "checkout_may_be_undisclosed:c.1")):
            out, _, _, _ = self.transaction(closed_checkout=dict(content, vct="mandate.checkout.1"))
            self.assertEqual(self.check(ap2.evaluate_payments(out, one_transaction=True), "transaction_id"), ("not_evaluated", why), content)
        with open(out, encoding="utf-8") as h:
            art = {a["name"]: a for a in json.load(h)["artifacts"]}
        names = ("z", "a", "m")   # every one of them, in the order of the pack
        out = self.build([{"name": n, "sd_jwt": art[s + ".0"]["sd_jwt_compact"][:-1] + "~~" + art[s + ".1"]["sd_jwt_compact"]} for n, s in [*((n, "c") for n in names), ("p", "p")]],
                         {**{n: art["c.0"]["key"]["jwk"] for n in names}, "p": art["p.0"]["key"]["jwk"]})
        self.assertEqual(self.check(ap2.evaluate_payments(out, one_transaction=True), "transaction_id"), ("not_evaluated", "checkout_may_be_undisclosed:z.1,a.1,m.1"))

    def test_a_missing_receipt_is_named(self):
        """1.17.0, SPEC §15.3 (asked by lifst-coder, AP2 #338): each of the two receipts absent, right (by either definition of
        its reference) or with a fault, in every pair; `met` is false for a fault and not for an absence. Invented data."""
        rsk, rjwk = _make_signer()
        base, _, _, _ = self.transaction()
        with open(base, encoding="utf-8") as h:
            art = {a["name"]: a for a in json.load(h)["artifacts"]}
        kinds = {"c": ("checkout", {"order_id": "o"}), "p": ("payment", {"payment_id": "i", "psp_confirmation_id": "s", "network_confirmation_id": "n"})}
        chains = {n: (art[n + ".0"]["sd_jwt_compact"][:-1] + "~~" + art[n + ".1"]["sd_jwt_compact"], art[n + ".0"]["key"]["jwk"]) for n in kinds}

        def ask(refs, arts):
            keys = {n: jwk for n, (_, jwk) in arts.items()}
            toks = [{"name": n, "sd_jwt": t} for n, (t, _) in arts.items()]
            for n, (ref, drop) in refs.items():
                claims = dict({"status": "Success", "iss": "invented", "iat": AT, "reference": ref}, **kinds[n][1])
                toks.append({"name": "r_" + n, "sd_jwt": _sign_jwt(rsk, {"alg": "ES256"}, {k: v for k, v in claims.items() if k != drop}) + "~"})
                keys["r_" + n] = _pub(rjwk)
            out = self.build(toks, keys)
            plain = ap2.evaluate_payments(out)
            self.assertTrue(plain["met"]); self.assertNotIn("receipts_missing", plain)   # control: only with the declaration
            return ap2.evaluate_payments(out, one_transaction=True)
        ref = {n: {"sd_hash": ap2._sha256_b64url(art[n + ".1"]["sd_jwt_compact"].encode()), "issuer_jwt": ap2.issuer_jwt_hash(art[n + ".1"]["sd_jwt_compact"])} for n in kinds}
        states = ("absent", "sd_hash", "issuer_jwt", "fault")
        for c in states:
            for p in states:
                said = (("c", c), ("p", p))
                got = ask({n: (ref[n].get(s, ref[n]["sd_hash"]), "iss" if s == "fault" else None) for n, s in said if s != "absent"}, chains)
                self.assertEqual(got["receipts_missing"], [{"mandate": n + ".1", "kind": kinds[n][0]} for n, s in said if s == "absent"], said)
                self.assertEqual((got["met"], len(got["receipts"])), ("fault" not in (c, p), 2 - (c, p).count("absent")), said)
        twice = dict(chains, p2=chains["p"])   # one mandate presented twice: missing once, and its receipt is one
        self.assertEqual([x["mandate"] for x in ask({}, twice)["receipts_missing"]], ["c.1", "p.1"])
        self.assertEqual([x["mandate"] for x in ask({"p": (ref["p"]["sd_hash"], None)}, twice)["receipts_missing"]], ["c.1"])
        stray = ask({"p": ("x" * 43, None)}, chains)   # a receipt of another mandate is not the receipt of this one
        self.assertEqual((stray["met"], [x["mandate"] for x in stray["receipts_missing"]]), (False, ["c.1", "p.1"]))

    def test_the_receipt_of_either_presentation(self):
        """1.17.0, SPEC §15.3: the closed mandate with and without one disclosure is one mandate with two sd_hash"""
        out, _, _, _ = self.transaction(hide="payment_instrument")
        with open(out, encoding="utf-8") as h:
            art = {a["name"]: a for a in json.load(h)["artifacts"]}
        opened, less, jwk = art["p.0"]["sd_jwt_compact"], art["p.1"]["sd_jwt_compact"], art["p.0"]["key"]["jwk"]
        more = less + _disclosure("h", "payment_instrument", {"id": "pi-1", "type": "card"}) + "~"
        rsk, rjwk = _make_signer()
        for name, named in (("less", less), ("more", more)):
            rec = {"status": "Success", "iss": "invented", "iat": AT, "reference": ap2._sha256_b64url(named.encode()), "payment_id": "i",
                   "psp_confirmation_id": "s", "network_confirmation_id": "n"}
            two = self.build([{"name": n, "sd_jwt": opened[:-1] + "~~" + t} for n, t in (("less", less), ("more", more))]
                             + [{"name": "r", "sd_jwt": _sign_jwt(rsk, {"alg": "ES256"}, rec) + "~"}], {"less": jwk, "more": jwk, "r": _pub(rjwk)})
            r = ap2.evaluate_payments(two, one_transaction=True)
            self.assertEqual((r["receipts"][0]["mandate"], r["receipts_missing"]), (name + ".1", []))

    def test_merchant_signature(self):
        out, mkey, closed, _ = self.transaction()
        self.assertEqual(self.check(ap2.evaluate_payments(out), "checkout_jwt"), ("verified", "merchant_signature_not_verified"))
        r = ap2.evaluate_payments(out, merchant_keys={closed: mkey})
        self.assertEqual(self.check(r, "checkout_jwt"), ("verified", "merchant_signature_verified"))
        self.assertTrue(r["met"])
        _, other = _make_signer()
        r = ap2.evaluate_payments(out, merchant_keys={closed: _pub(other)})
        self.assertEqual(self.check(r, "checkout_jwt"), ("contradicted", "merchant_signature_invalid"))
        self.assertFalse(r["met"])
        for bad in ({"kty": "EC", "crv": "P-256", "x": mkey["x"], "y": mkey["x"]}, {"kty": "EC"}, {"kty": "OKP", "crv": "Ed25519", "x": mkey["x"]}):
            r = ap2.evaluate_payments(out, merchant_keys={closed: bad})
            self.assertEqual(self.check(r, "checkout_jwt"), ("contradicted", "merchant_signature_invalid"), bad)
        for alg in ("ES384", "none", "HS256", "es256"):
            out2, mkey2, closed2, _ = self.transaction(merchant_alg=alg)
            r = ap2.evaluate_payments(out2, merchant_keys={closed2: mkey2})
            self.assertEqual(self.check(r, "checkout_jwt"), ("not_evaluated", "merchant_alg_not_es256"), alg)
            self.assertFalse(r["met"])

    def test_the_callers_errors(self):
        out, mkey, closed, _ = self.transaction()
        for keys in ({}, [], "c.1", {"": mkey}, {closed: {}}, {closed: "jwk"}, {closed: None}, {closed: dict(mkey, d="AA")},
                     {closed: dict(mkey, priv="AA")}, {"c.0": mkey}, {"p.1": mkey}, {"nobody": mkey}, {closed: mkey, "nobody": mkey}):
            with self.assertRaises(ValueError, msg=repr(keys)[:60]):
                ap2.evaluate_payments(out, merchant_keys=keys)
        for keys in ({closed: mkey, "nobody": {}}, {closed: mkey, "nobody": "jwk"}, {closed: mkey, "": mkey}):   # the shape before the names
            with self.assertRaisesRegex(ValueError, "non-empty object of artifact name -> JWK", msg=repr(keys)[:60]):
                ap2.evaluate_payments(out, merchant_keys=keys)
        for flag in (1, 0, None, "yes", []):
            with self.assertRaises(ValueError, msg=repr(flag)):
                ap2.evaluate_payments(out, one_transaction=flag)


class CommandLine(Base):
    def run_cli(self, *args):
        p = subprocess.run([sys.executable, os.path.join(_HERE, "ap2_evidence.py")] + list(args), capture_output=True, text=True, encoding="utf-8")
        return p.returncode, p.stdout, p.stderr

    def test_verify_options(self):
        td = ["eyJ0eXBlIjoicGF5bWVudCJ9"]
        out = ExpectedContext.presentation(self, {"transaction_data_hashes": hashes(td)})
        f = os.path.join(self.d, "td.json")
        with open(f, "w", encoding="utf-8") as h:
            json.dump(td, h)
        rc, so, _ = self.run_cli("verify", out, "--at", str(AT), "--expect-aud", "vp=https://rp.example", "--expect-nonce", "vp=n-1",
                                 "--transaction-data", "vp=" + f)
        r = json.loads(so)
        self.assertEqual((rc, r["valid"], r["context"]["met"], r["context"]["at"]), (0, True, True, AT))
        self.assertEqual(sorted(c["check"] for c in r["context"]["checks"]), ["aud", "nonce", "time", "transaction_data"])
        for args, check in ((["--at", str(AT - 6)], "time"), (["--expect-aud", "vp=https://other.example"], "aud"),
                            (["--expect-nonce", "vp=n-2"], "nonce"), (["--expect-aud", "vp=a=b"], "aud")):
            rc, so, _ = self.run_cli("verify", out, *args)
            r = json.loads(so)
            self.assertEqual((rc, r["valid"], r["policy"]["unmet"]), (1, False, ["context"]), args)
            self.assertEqual([c["check"] for c in r["context"]["checks"] if c["state"] == "failed"], [check])
        with open(f, "w", encoding="utf-8") as h:
            json.dump(td + td, h)
        rc, so, _ = self.run_cli("verify", out, "--transaction-data", "vp=" + f)
        self.assertEqual((rc, json.loads(so)["context"]["checks"][0]["reason"]), (1, "transaction_data_hashes_mismatch"))
        rc, so, _ = self.run_cli("verify", out)
        self.assertEqual((rc, "context" in json.loads(so)), (0, False))
        files = {}
        for name, content in (("obj", '{"a": 1}'), ("empty", "[]"), ("num", "[1]"), ("notjson", "eyJ0"), ("dup", '["a", "a"'), ("str", '"a"')):
            files[name] = os.path.join(self.d, name)
            with open(files[name], "w", encoding="utf-8") as h:
                h.write(content)
        usage = [["--at"], ["--at", ""], ["--at", "-1"], ["--at", "+1"], ["--at", "1e3"], ["--at", "01"], ["--at", "1.0"], ["--at", " 1"],
                 ["--at", "253402300800"], ["--at", "١٢"], ["--at", "nan"], ["--at", "1", "--at"],
                 ["--expect-aud"], ["--expect-aud", "vp"], ["--expect-aud", "=a"], ["--expect-aud", "vp="], ["--expect-aud", ""],
                 ["--expect-aud", "vp=a", "--expect-aud", "vp=b"], ["--expect-aud", "vp=a", "--expect-aud", "vp=a"],
                 ["--expect-nonce"], ["--expect-nonce", "vp"], ["--expect-nonce", "=n"], ["--expect-nonce", "vp="],
                 ["--expect-nonce", "vp=a", "--expect-nonce", "vp=b"],
                 ["--transaction-data"], ["--transaction-data", "vp"], ["--transaction-data", "=" + f], ["--transaction-data", "vp="],
                 ["--transaction-data", "vp=" + os.path.join(self.d, "absent")], ["--transaction-data", "vp=" + self.d],
                 ["--transaction-data", "vp=" + f, "--transaction-data", "vp=" + f]] + \
                [["--transaction-data", "vp=" + p] for p in files.values()]
        for args in usage:
            rc, so, se = self.run_cli("verify", out, *args)
            self.assertEqual((rc, so), (2, ""), (args, se[-200:]))
        for flag, form in (("--expect-aud", "NAME=VALUE"), ("--expect-nonce", "NAME=VALUE"), ("--transaction-data", "NAME=FILE")):
            for spec in ("vp", "=" + f, "vp="):   # each half of the rule, by its own message
                se = self.run_cli("verify", out, flag, spec)[2]
                self.assertIn(flag + " expects " + form, se, (flag, spec))
        for args in ((out, "--"), ("--", out), (out, "--", "--at", str(AT))):   # 1.1.0 grammar: "--" is a usage error, not a separator
            rc, so, _ = self.run_cli("verify", *args)
            self.assertEqual((rc, so), (2, ""), args)
        big = os.path.join(self.d, "big.json")   # an option file is at most 1 MiB, never cut there and read as JSON
        with open(big, "w", encoding="utf-8") as h:
            h.write(json.dumps(td) + " " * (1 << 20))   # valid JSON one MiB and more: refused by its size (a9fd727 read the first MiB)
        self.assertEqual(self.run_cli("verify", out, "--transaction-data", "vp=" + big)[:2], (2, ""))
        with open(big, "w", encoding="utf-8") as h:   # exactly 1 MiB is still read
            h.write(json.dumps(td) + " " * ((1 << 20) - len(json.dumps(td))))
        self.assertEqual(os.path.getsize(big), 1 << 20)
        self.assertEqual(self.run_cli("verify", out, "--transaction-data", "vp=" + big)[0], 0)
        eq = os.path.join(self.d, "p=-1.json")   # "=" in the pack's path is no NAME=VALUE of an option
        with open(out, "rb") as h, open(eq, "wb") as g:
            g.write(h.read())
        self.assertEqual(self.run_cli("verify", eq, "--at", str(AT))[0], 0)
        rc, so, _ = self.run_cli("verify", out, "--at", "253402300799")   # the last second of 9999 is a time
        self.assertEqual((rc, self.row(json.loads(so), "time")["reason"]), (0, None))

    def test_payments_options(self):
        out, mkey, closed, _ = OneTransaction.transaction(self)
        k = os.path.join(self.d, "m.json")
        with open(k, "w", encoding="utf-8") as h:
            json.dump(mkey, h)
        rc, so, _ = self.run_cli("payments", out, "--one-transaction", "--merchant-key", closed + "=" + k)
        r = json.loads(so)
        self.assertEqual((rc, r["met"], r["one_transaction"], r["receipts"], [x["mandate"] for x in r["receipts_missing"]]), (0, True, True, [], ["c.1", "p.1"]))
        got = {x["check"]: x["reason"] for e in r["evaluations"] for x in e["results"] if x["check"] in ("checkout_jwt", "transaction_id")}
        self.assertEqual(got, {"checkout_jwt": "merchant_signature_verified", "transaction_id": "checkout_in_pack:c.1"})
        rc, so, _ = self.run_cli("payments", out)
        self.assertEqual((rc, "one_transaction" in json.loads(so)), (0, False))
        out2, _, _, _ = OneTransaction.transaction(self, tid="tx")
        self.assertEqual(self.run_cli("payments", out2)[0], 0)
        self.assertEqual(self.run_cli("payments", out2, "--one-transaction")[0], 1)
        self.assertEqual(self.run_cli("payments", out2, "--merchant-key", closed + "=" + k)[0], 1)   # another merchant's key
        priv = os.path.join(self.d, "priv.json")
        with open(priv, "w", encoding="utf-8") as h:
            json.dump(dict(mkey, d="AA"), h)
        lst = os.path.join(self.d, "list.json")
        with open(lst, "w", encoding="utf-8") as h:
            h.write("[]")
        empty = os.path.join(self.d, "empty.json")
        with open(empty, "w", encoding="utf-8") as h:
            h.write("{}")
        big = os.path.join(self.d, "big.json")
        with open(big, "w", encoding="utf-8") as h:
            h.write(json.dumps(mkey) + " " * (1 << 20))
        self.assertEqual(self.run_cli("payments", out, "--merchant-key", closed + "=" + big)[:2], (2, ""))
        for spec in (closed, "=" + k, closed + "="):
            self.assertIn("--merchant-key expects NAME=FILE", self.run_cli("payments", out, "--merchant-key", spec)[2], spec)
        for f in (lst, empty):
            self.assertIn("is not a non-empty JSON object", self.run_cli("payments", out, "--merchant-key", closed + "=" + f)[2], f)
        for args in (["--merchant-key"], ["--merchant-key", closed], ["--merchant-key", "=" + k], ["--merchant-key", closed + "="],
                     ["--merchant-key", closed + "=" + os.path.join(self.d, "absent")], ["--merchant-key", closed + "=" + lst],
                     ["--merchant-key", closed + "=" + priv], ["--merchant-key", "c.0=" + k], ["--merchant-key", "nobody=" + k],
                     ["--merchant-key", closed + "=" + k, "--merchant-key", closed + "=" + k], ["--one-transaction=1"], ["--one-transaction", "1"]):
            rc, so, se = self.run_cli("payments", out, *args)
            self.assertEqual((rc, so), (2, ""), (args, se[-200:]))
            self.assertNotIn('"d"', se)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFO here (Windows: a named pipe is no path argparse is given)")
    def test_a_fifo_given_as_a_file_is_refused_not_waited_on(self):
        """NEMESIS 2026-12-19: open() of a FIFO without a writer blocked --transaction-data and --merchant-key for ever."""
        fifo = os.path.join(self.d, "fifo")
        os.mkfifo(fifo)
        out = ExpectedContext.presentation(self, {})
        pk, _, closed, _ = OneTransaction.transaction(self)
        for args in (["verify", out, "--transaction-data", "vp=" + fifo], ["payments", pk, "--merchant-key", closed + "=" + fifo]):
            p = subprocess.run([sys.executable, os.path.join(_HERE, "ap2_evidence.py")] + args, capture_output=True, text=True,
                               encoding="utf-8", timeout=60)
            self.assertEqual((p.returncode, p.stdout), (2, ""), args)
            self.assertIn("cannot read", p.stderr)


if __name__ == "__main__":
    unittest.main()
