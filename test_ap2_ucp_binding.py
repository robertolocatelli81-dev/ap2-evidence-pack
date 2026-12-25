#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.15.0 — SPEC §16: the UCP nested binding of a closed AP2 checkout mandate. The mandate must hold the full UCP checkout
with `ap2.merchant_authorization`, the business's detached JWS over JCS(checkout without `ap2`); `verify` reports it for
every closed checkout mandate (`ucp_binding`), refuses what is refuted without a key, and checks the signatures under the
key given with --ucp-merchant-key. Third-party vectors: vishkaty/ucp-conformance (spec/vectors/ucp_conformance/).

Positive control: on v1.14.0 the three nested negatives build and verify, and every test here but
test_the_fifteen_altered_copies_are_refused fails."""
import contextlib
import copy
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import ap2_evidence as ap2  # noqa: E402
from ap2_nucleo.canonical import canonical_json_jcs  # noqa: E402
from test_ap2_evidence import _make_signer, _sign_jwt  # noqa: E402
from test_ap2_mandate_type import Mandates  # noqa: E402

VDIR = os.path.join(_HERE, "spec", "vectors", "ucp_conformance")
_JS = os.path.join(_HERE, "verifiers", "js", "ap2-verify.mjs")
NEGATIVES = {"hash_mismatch": "checkout_hash_mismatch", "missing_mauth": "merchant_authorization_missing",
             "tampered_terms": "merchant_authorization_invalid"}
VALID = ("checkout_chain", "payment_chain", "nested_ucp.valid")
HOSTILE = (None, True, 0, 1, 1.5, "", "a", "a..b", "a.b.c", [], ["a"], {}, {"a": 1})
CHECKOUT = {"ucp": {"version": "2026-08-25"}, "id": "chk_1", "status": "ready_for_complete", "currency": "USD",
            "line_items": [{"id": "li_1", "item": {"id": "sku_1", "title": "Caf\u00e9 \"x\"\n", "price": 1000}, "quantity": 2}],
            "totals": [{"type": "total", "amount": 2000}], "links": [], "geo": {"latitude": 45.4642, "longitude": 9.0},
            "\ufb33": 1, "\U0001f600": 2, "tiny": 1e-7, "zero": -0.0}   # U+FB33 sorts after U+1F600 in UTF-16, before it by code point


def _load(name):
    with open(os.path.join(VDIR, name + ".json"), encoding="utf-8") as f:
        return json.load(f)


def _pub(jwk):
    return {k: jwk[k] for k in ("kty", "crv", "x", "y")}


def _flip(s, i):
    return s[:i] + ("A" if s[i] != "A" else "B") + s[i + 1:]


def _segment(obj):
    return ap2._b64url(obj if isinstance(obj, bytes) else json.dumps(obj).encode())


def _js(test, path):
    if not shutil.which("node"):
        test.skipTest("node absent: the JS verifier is not measured")
    p = subprocess.run(["node", _JS, path], capture_output=True, text=True, timeout=120, encoding="utf-8")
    test.assertIn(p.returncode, (0, 1), p.stderr[-300:])
    return p.returncode, json.loads(p.stdout)


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="ap2-ucp-"); self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def write(self, name, obj):
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(obj if isinstance(obj, str) else json.dumps(obj))
        return p

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = ap2.main(list(args))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def pack(self, wire, root, name="p.json", unchecked=False):
        """The pack of one chain; `unchecked`: as a producer that does not follow §16 writes it."""
        out = os.path.join(self.d, name)
        with mock.patch.object(ap2, "ucp_bindings", lambda *a: []) if unchecked else contextlib.nullcontext():
            ap2.build_evidence([{"name": "m", "sd_jwt": wire}], out, keys={"m": _pub(root)})
        return out


class ThirdPartyVectors(Base):
    KEY = _load("merchant_public_jwk")

    def test_the_three_nested_negatives_are_refused_each_with_its_reason(self):
        key = self.write("k.json", self.KEY)
        for name, reason in NEGATIVES.items():
            v = _load("nested_ucp." + name)
            keyless = name != "tampered_terms"   # the changed terms are seen only under the business's key
            wire, jwk = self.write("m.sdjwt", v["wire"]), self.write("u.json", v["user_public_jwk"])
            rc, _, err = self.cli("build", os.path.join(self.d, "b.json"), "m=" + wire, "--key", "m=" + jwk)
            self.assertEqual(rc, 1 if keyless else 0, name)
            if keyless:
                self.assertIn(reason, err)
            p = self.pack(v["wire"], v["user_public_jwk"], unchecked=True)
            rc, out, _ = self.cli("verify", p)
            u = json.loads(out)["ucp_binding"]
            self.assertEqual((rc, len(u), u[0]["mandate"], u[0]["state"], u[0]["reason"]),
                             (1, 1, "m.1", "contradicted", reason) if keyless else (0, 1, "m.1", "not_evaluated", "merchant_key_not_given"), name)
            self.assertEqual(_js(self, p)[1]["ucp_binding"], u)
            rc, out, _ = self.cli("verify", p, "--ucp-merchant-key", "m.1=" + key)
            r = json.loads(out)
            self.assertEqual((rc, r["valid"], r["ucp_binding"][0]["reason"], r["policy"]["unmet"]), (1, False, reason, ["context"]), name)
            self.assertEqual(r["context"]["checks"], [{"artifact": "m.1", "check": "ucp_binding", "state": "failed", "reason": reason}])

    def test_the_three_valid_chains_are_accepted(self):
        want = {"checkout_chain": [("not_evaluated", "not_ucp_checkout")], "payment_chain": None,
                "nested_ucp.valid": [("not_evaluated", "merchant_key_not_given")]}
        for name in VALID:
            v = _load(name)
            p = self.pack(v["wire"], v["user_public_jwk"], name + ".pack.json")
            r = ap2.verify_evidence(p)
            self.assertTrue(r["valid"], name)
            self.assertEqual([(u["state"], u["reason"]) for u in r["ucp_binding"]] if "ucp_binding" in r else None, want[name])
            self.assertEqual(_js(self, p)[1].get("ucp_binding"), r.get("ucp_binding"))
        r = ap2.verify_evidence(p, context={"ucp_merchant_keys": {"m.1": self.KEY}})
        self.assertEqual((r["valid"], r["ucp_binding"], r["context"]["met"]),
                         (True, [{"mandate": "m.1", "state": "verified", "reason": None, "kid": "merchant-2026"}], True))

    def test_a_key_given_for_one_checkout_asks_for_all(self):
        """SPEC §16.3: an honest checkout and one with the terms changed, the key given only for the honest one: the
        other is a failed check (merchant_key_not_given) and the pack is not valid; with both keys it is contradicted."""
        good, bad = _load("nested_ucp.valid"), _load("nested_ucp.tampered_terms")
        out = os.path.join(self.d, "two.json")
        with mock.patch.object(ap2, "ucp_bindings", lambda *a: []):   # a producer that does not follow §16
            ap2.build_evidence([{"name": "a", "sd_jwt": good["wire"]}, {"name": "b", "sd_jwt": bad["wire"]}], out,
                               keys={"a": _pub(good["user_public_jwk"]), "b": _pub(bad["user_public_jwk"])})
        self.assertTrue(ap2.verify_evidence(out)["valid"])   # without any key: SPEC §16.5
        r = ap2.verify_evidence(out, context={"ucp_merchant_keys": {"a.1": self.KEY}})
        self.assertEqual((r["valid"], r["policy"]["unmet"]), (False, ["context"]))
        self.assertEqual([(x["artifact"], x["state"], x["reason"]) for x in r["context"]["checks"]],
                         [("a.1", "verified", None), ("b.1", "failed", "merchant_key_not_given")])
        r = ap2.verify_evidence(out, context={"ucp_merchant_keys": {"a.1": self.KEY, "b.1": self.KEY}})
        self.assertEqual([(u["mandate"], u["state"], u["reason"]) for u in r["ucp_binding"]],
                         [("a.1", "verified", None), ("b.1", "contradicted", "merchant_authorization_invalid")])
        self.assertFalse(r["valid"])

    def test_the_fifteen_altered_copies_are_refused(self):
        n = 0
        chains = {name: _load(name) for name in VALID}
        for name, v in chains.items():
            wire, own = v["wire"], v["user_public_jwk"]
            other = next(c["user_public_jwk"] for m, c in chains.items() if m != name)
            copies = [(wire, other)]
            for hop in wire.split("~~"):
                parts = hop.split("~")
                copies.append((_flip(wire, wire.index(parts[0]) + parts[0].rindex(".") + 20), own))
                copies.append((_flip(wire, wire.index(parts[1]) + 30), own))
            for w, k in copies:
                with self.assertRaises(ap2.Ap2EvidenceError):
                    ap2.build_evidence([{"name": "m", "sd_jwt": w}], os.path.join(self.d, "x.json"), keys={"m": _pub(k)})
                n += 1
        self.assertEqual(n, 15)


class Generated(Base):
    """UCP checkouts minted here. The oracle is this file's own: which part was changed, and the JCS form of the checkout."""

    def setUp(self):
        super().setUp()
        self.msk, mjwk = _make_signer(); self.mkey = _pub(mjwk)
        self.m = Mandates(16)

    def auth(self, checkout, header=None, sk=None, octets=None):
        """The authorization of `checkout`; under a header that names another algorithm, or with `octets`, bytes of that length."""
        body = canonical_json_jcs({k: v for k, v in checkout.items() if k != "ap2"})
        h = _segment({"alg": "ES256", "kid": "m1"} if header is None else header)
        sig = self.sign(sk or self.msk, (h + "." + ap2._b64url(body)).encode())
        alg = header.get("alg") if isinstance(header, dict) else None
        n = octets or (96 if alg == "ES384" else 132 if alg == "ES512" else 64)
        return h + ".." + ap2._b64url(sig if n == 64 else (sig * 3)[:n])

    @staticmethod
    def sign(sk, data):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        r, s = utils.decode_dss_signature(sk.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def jwt(self, payload, sk=None):
        """A checkout_jwt over `payload`, an object or the text of one."""
        text = payload if isinstance(payload, str) else json.dumps(payload)
        h = _segment({"alg": "ES256", "kid": "m1"})
        si = h + "." + ap2._b64url(text.encode())
        return si + "." + ap2._b64url(self.sign(sk or self.msk, si.encode()))

    def content(self, cj, **kw):
        return dict({"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": ap2._sha256_b64url(cj.encode())}, **kw)

    def signed(self, checkout=None):
        c = copy.deepcopy(CHECKOUT if checkout is None else checkout)
        return dict(c, ap2={"merchant_authorization": self.auth(c)})

    def verdict(self, content, hides=False, key=True):
        u = ap2.ucp_binding(content, hides, self.mkey if key else None)
        return u["state"], u["reason"]

    def test_the_same_checkout_written_in_other_ways_verifies(self):
        rnd = random.Random(1)

        def shuffled(v):
            if isinstance(v, dict):
                items = [(k, shuffled(x)) for k, x in v.items()]; rnd.shuffle(items); return dict(items)
            return [shuffled(x) for x in v] if isinstance(v, list) else v
        c = self.signed()
        for i in range(60):
            text = json.dumps(shuffled(c), ensure_ascii=bool(i % 2), indent=i % 3 or None).replace("9.0", ("9.0", "9", "90e-1", "0.9E1")[i % 4])
            self.assertEqual(self.verdict(self.content(self.jwt(text))), ("verified", None), text)

    def test_any_change_of_the_terms_after_the_business_signed_is_refused(self):
        paths = []

        def walk(node, path):
            for k, x in (node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()):
                paths.append(path + [k]); walk(x, path + [k])
        base = self.signed()
        walk({k: v for k, v in base.items() if k != "ap2"}, [])
        n = 0
        for path in paths:
            for how in ("delete", "new_member", *HOSTILE):
                c = copy.deepcopy(base); at = c
                for k in path[:-1]:
                    at = at[k]
                if how == "delete":
                    del at[path[-1]]
                elif how == "new_member":
                    if not isinstance(at[path[-1]], dict):
                        continue
                    at[path[-1]]["new"] = 1
                elif canonical_json_jcs(how) == canonical_json_jcs(at[path[-1]]):
                    continue
                else:
                    at[path[-1]] = how
                self.assertEqual(self.verdict(self.content(self.jwt(c))), ("contradicted", "merchant_authorization_invalid"), (path, how))
                n += 1
        self.assertGreater(n, 200)
        self.assertEqual(self.verdict(self.content(self.jwt(dict(base, new=None)))), ("contradicted", "merchant_authorization_invalid"))
        two = copy.deepcopy(base); two["line_items"].append(two["line_items"][0])   # a repeated line
        self.assertEqual(self.verdict(self.content(self.jwt(two))), ("contradicted", "merchant_authorization_invalid"))

    def test_a_checkout_the_parser_takes_is_one_jcs_takes(self):
        """An answer for every payload, never a traceback of the canonicalisation: nesting, surrogates, the ends of the numbers."""
        a, seen = self.auth(CHECKOUT), set()
        for x in ["[" * n + "]" * n for n in (1, 50, *range(80, 140, 3), *range(480, 530, 3), 1000, 5000)] + [
                '"\\ud800"', '{"\\ud800": 1}', '"\\u0000"', "1e-400", "-0", "-0.0", "1e300", "-9007199254740991", "9007199254740992", "1e309"]:
            state, reason = self.verdict(self.content(self.jwt('{"ucp": %s, "ap2": {"merchant_authorization": "%s"}}' % (x, a))))
            self.assertIn((state, reason), {("contradicted", "merchant_authorization_invalid"), ("not_evaluated", "checkout_jwt_malformed")}, x[:40])
            seen.add(reason)
        self.assertEqual(len(seen), 2)

    def test_the_authorization_is_closed(self):
        c = copy.deepcopy(CHECKOUT); good = self.auth(c)
        h, sig = good.split("..")
        for bad in (*HOSTILE, good + "\n", " " + good, good.replace("..", "."), good.replace("..", "..."), good.replace("..", "." + h + "."), h + "..", ".." + sig,
                    good + "=", good + "..", h + ".." + sig + "\u0661", h + ".A" + sig, h + "A." + sig, h + "AA" + sig):   # two dots, not two characters
            want = "merchant_authorization_malformed"
            for key in (True, False):
                self.assertEqual(self.verdict(self.content(self.jwt(dict(c, ap2={"merchant_authorization": bad}))), key=key), ("contradicted", want), repr(bad))
        for bad in HOSTILE:   # `ap2` itself
            want = "merchant_authorization_missing" if isinstance(bad, dict) else "merchant_authorization_malformed"
            self.assertEqual(self.verdict(self.content(self.jwt(dict(c, ap2=bad)))), ("contradicted", want), repr(bad))
        self.assertEqual(self.verdict(self.content(self.jwt(c))), ("contradicted", "merchant_authorization_missing"))
        ok = {"alg": "ES256", "kid": "m1"}
        for header, want in [({k: v for k, v in ok.items() if k != x}, "merchant_authorization_malformed") for x in ok] + \
                [(dict(ok, **{k: b}), "merchant_authorization_malformed") for k in ok for b in HOSTILE if not isinstance(b, str) or not b] + \
                [(dict(ok, crit=["b64"], b64=False), "merchant_authorization_malformed"), ([], "merchant_authorization_malformed"),
                 (b'{"alg": "ES256", "kid": "m1", "kid": "m2"}', "merchant_authorization_malformed"), (b"\xff", "merchant_authorization_malformed")] + \
                [(dict(ok, alg=a), "merchant_authorization_alg_not_allowed") for a in ("none", "HS256", "RS256", "es256", "ES256 ", "ES256K", "ML-DSA-65")]:
            for key in (True, False):
                self.assertEqual(self.verdict(self.content(self.jwt(dict(c, ap2={"merchant_authorization": self.auth(c, header)}))), key=key),
                                 ("contradicted", want), header)
        for alg in ("ES384", "ES512", "EdDSA", "Ed25519"):   # named by UCP or AP2, not checked here: never verified, never refused
            self.assertEqual(self.verdict(self.content(self.jwt(dict(c, ap2={"merchant_authorization": self.auth(c, dict(ok, alg=alg))})))),
                             ("not_evaluated", "merchant_alg_not_es256"))
        # RFC 7518 §3.4, RFC 8032: octets that are no signature of the algorithm named are refuted without a key (a DER
        # ECDSA signature, 70 to 72 octets, is the usual one)
        sizes = {"ES256": (64,), "ES384": (96,), "ES512": (132,), "EdDSA": (64, 114), "Ed25519": (64,)}
        self.assertEqual(ap2._UCP_SIGNATURE_OCTETS, sizes)
        for alg, good in sizes.items():
            for n in (1, 3, 63, 64, 65, 70, 71, 72, 95, 96, 97, 114, 131, 132, 133, 200):
                a = self.auth(c, dict(ok, alg=alg), octets=n)
                for key in (True, False):
                    state, reason = self.verdict(self.content(self.jwt(dict(c, ap2={"merchant_authorization": a}))), key=key)
                    if n not in good:
                        self.assertEqual((state, reason), ("contradicted", "merchant_authorization_malformed"), (alg, n, key))
                    else:
                        self.assertNotEqual(reason, "merchant_authorization_malformed", (alg, n, key))
                        self.assertEqual(state, "verified" if key and alg == "ES256" else "not_evaluated", (alg, n, key))
        other = "e30." + self.jwt(self.signed()).split(".")[1] + ".AA"   # the checkout_jwt itself under a header that names no ES256
        for cj in (other, _segment({"alg": "ES384"}) + other[3:]):
            self.assertEqual(self.verdict(self.content(cj)), ("not_evaluated", "merchant_alg_not_es256"))
            self.assertEqual(self.verdict({k: v for k, v in self.content(cj).items() if k != "checkout_hash"}, hides=True), ("not_evaluated", "undisclosed_digests"))
        u = ap2.ucp_binding(self.content(self.jwt(dict(c, ap2={"merchant_authorization": self.auth(c, dict(ok, z=1, y=2)), "later": 1, "checkout_mandate": "x"}))), False, self.mkey)
        self.assertEqual(u, {"state": "verified", "reason": None, "kid": "m1", "ignored": ["y", "z", "ap2.checkout_mandate", "ap2.later"]})
        long = "urn:example:business:key:2026-12-25/\u00e9"   # the kid as the header writes it, whole
        u = ap2.ucp_binding(self.content(self.jwt(dict(c, ap2={"merchant_authorization": self.auth(c, dict(ok, kid=long))}))), False, self.mkey)
        self.assertEqual(u, {"state": "verified", "reason": None, "kid": long})

    def test_the_mandate_around_the_checkout(self):
        cj = self.jwt(self.signed()); good = self.content(cj)
        self.assertEqual(self.verdict(good), ("verified", None))
        self.assertEqual(self.verdict(good, key=False), ("not_evaluated", "merchant_key_not_given"))
        for bad in (*HOSTILE, good["checkout_hash"] + "=", good["checkout_hash"].lower()):
            self.assertEqual(self.verdict(dict(good, checkout_hash=bad), key=False), ("contradicted", "checkout_hash_mismatch"), repr(bad))
        no_hash = {k: v for k, v in good.items() if k != "checkout_hash"}
        self.assertEqual(self.verdict(no_hash), ("contradicted", "checkout_hash_mismatch"))
        self.assertEqual(self.verdict(no_hash, hides=True), ("not_evaluated", "undisclosed_digests"))   # hidden: never verified
        no_jwt = {k: v for k, v in good.items() if k != "checkout_jwt"}
        self.assertEqual(self.verdict(no_jwt, hides=True), ("not_evaluated", "undisclosed_digests"))
        self.assertEqual(self.verdict(good, hides=True), ("verified", None))   # what is hidden is another member
        self.assertEqual(self.verdict(dict(good, checkout_hash="x"), hides=True), ("contradicted", "checkout_hash_mismatch"))
        changed = self.jwt(dict(self.signed(), ap2={}))
        self.assertEqual(self.verdict({k: v for k, v in self.content(changed).items() if k != "checkout_hash"}, hides=True),
                         ("contradicted", "merchant_authorization_missing"))   # what is refuted is said, whatever is hidden
        self.assertEqual(self.verdict(no_jwt), ("not_evaluated", "checkout_jwt_malformed"))
        for bad in [b for b in HOSTILE] + [cj + ".x", cj + "\u00e9", "a." + _segment(b"[]") + ".c", "a." + _segment(b"{") + ".c",
                                           "a." + _segment(b'{"ucp": 1, "ucp": 2}') + ".c", "a." + _segment(b'{"ucp": 1e999}') + ".c", "a." + _segment(b'{"ucp": -1e999}') + ".c",
                                           "a." + _segment(b'{"ucp": 9007199254740992}') + ".c", "a." + _segment(b'{"ucp": NaN}') + ".c"]:
            self.assertEqual(self.verdict(dict(good, checkout_jwt=bad)), ("not_evaluated", "checkout_jwt_malformed"), repr(bad))
        self.assertEqual(self.verdict(self.content(self.jwt({"id": "x", "merchant": {}}))), ("not_evaluated", "not_ucp_checkout"))
        other, ojwk = _make_signer()
        self.assertEqual(self.verdict(self.content(self.jwt(self.signed(), other))), ("contradicted", "merchant_signature_invalid"))
        c = dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, sk=other)})
        self.assertEqual(self.verdict(self.content(self.jwt(c))), ("contradicted", "merchant_authorization_invalid"))
        c = dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT)[:-4] + "AAAA"})   # 64 octets that are not its signature
        self.assertEqual(self.verdict(self.content(self.jwt(c))), ("contradicted", "merchant_authorization_invalid"))
        self.assertEqual(self.verdict(self.content(self.jwt(c)), key=False), ("not_evaluated", "merchant_key_not_given"))
        for k in (_pub(ojwk), {"kty": "OKP"}, dict(self.mkey, crv="P-384")):
            u = ap2.ucp_binding(good, False, k)
            self.assertEqual((u["state"], u["reason"]), ("contradicted", "merchant_signature_invalid"))

    def chain(self, content):
        root, _, wire = self.m.chain([{"vct": "mandate.checkout.open.1", "constraints": []}, content])
        return wire, root

    def test_both_verifiers_and_the_profile_give_the_same_answer(self):
        good = self.signed()
        cases = {"ok": (good, None), "missing": (CHECKOUT, "merchant_authorization_missing"), "ap2_null": (dict(CHECKOUT, ap2=None), "merchant_authorization_malformed"),
                 "alg": (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, {"alg": "none", "kid": "m1"})}), "merchant_authorization_alg_not_allowed"),
                 "crit": (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, {"alg": "ES256", "kid": "m1", "crit": ["x"], "x": 1})}), "merchant_authorization_malformed"),
                 "ignored": (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, {"alg": "ES384", "kid": "m1", "\ufb33": 1, "\U0001f600": 1}), "b": 1, "a": 1}), None),
                 "overflow": ('{"ucp": 1e999}', "checkout_jwt_malformed"), "overflow_below": ('{"ucp": -1e999, "ap2": {}}', "checkout_jwt_malformed"), "plain": ({"id": "c"}, "not_ucp_checkout"), "ap2_only": ({"ap2": {}}, "merchant_authorization_missing"),
                 "list": ("[]", "checkout_jwt_malformed"), "not_ascii": (good, "checkout_jwt_malformed")}
        ok = {"alg": "ES256", "kid": "m1"}
        for i, h in enumerate([{k: v for k, v in ok.items() if k != x} for x in ok] + [dict(ok, **{k: b}) for k in ok for b in ("", 1, None)] + [[]]):
            cases["header_%d" % i] = (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, h)}), "merchant_authorization_malformed")
        cases["no_hash"] = (good, "checkout_hash_mismatch")
        cases["header_proto"] = (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, {"alg": "ES256", "kid": "m1", "__proto__": 1, "constructor": 2})}), None)
        for a in ("HS256", "RS256", "es256", "ES256K", "ML-DSA-65", "Ed448", "toString"):
            cases["alg_" + a] = (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, {"alg": a, "kid": "m1"})}), "merchant_authorization_alg_not_allowed")
        for i, tail in enumerate(("=", "\n", ".", "..AA", " ")):   # nothing after the signature
            cases["tail_%d" % i] = (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT) + tail}), "merchant_authorization_malformed")
        cases["one_dot"] = (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT).replace("..", ".A")}), "merchant_authorization_malformed")
        cases["der"] = (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, octets=71)}), "merchant_authorization_malformed")   # no ES256 signature
        cases["es384_64"] = (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, {"alg": "ES384", "kid": "m1"}, octets=64)}), "merchant_authorization_malformed")
        cases["ed448"] = (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, {"alg": "EdDSA", "kid": "m1"}, octets=114)}), None)
        cases["proto"] = (dict(CHECKOUT, ap2={"merchant_authorization": self.auth(CHECKOUT, {"alg": "__proto__", "kid": "m1"})}), "merchant_authorization_alg_not_allowed")
        for i, a in enumerate((1, "", "a.b.c", self.auth(CHECKOUT).split("..")[0] + "..A")):   # "A": no base64url text has that length
            cases["auth_%d" % i] = (dict(CHECKOUT, ap2={"merchant_authorization": a}), "merchant_authorization_malformed")
        for name, (payload, reason) in cases.items():
            content = self.content(self.jwt(payload) + ("\u00e9" if name == "not_ascii" else ""))
            if name == "no_hash":   # absent and not hidden: the hash that is not there names nothing
                del content["checkout_hash"]
            wire, root = self.chain(content)
            p = self.pack(wire, root, name + ".json", unchecked=True)
            r, (rc, js) = ap2.verify_evidence(p), _js(self, p)
            u = r["ucp_binding"][0]
            refuted = u["state"] == "contradicted"
            self.assertEqual((u["reason"], r["valid"], js["valid"], rc), (reason or "merchant_key_not_given", not refuted, not refuted, int(refuted)), name)
            self.assertEqual(js["ucp_binding"], r["ucp_binding"], name)
            self.assertEqual(r["states"]["sealed_content"]["state"], "verified")
            if refuted:   # build writes no such pack
                with self.assertRaisesRegex(ap2.Ap2EvidenceError, reason):
                    self.pack(wire, root, "refused.json")
                self.assertFalse(os.path.exists(os.path.join(self.d, "refused.json")))

    def test_a_hidden_member_is_not_a_missing_one(self):
        """`build` and both verifiers read which digests have no disclosure: the presentation that hides checkout_hash is
        not refuted, and is not verified either."""
        good = self.content(self.jwt(self.signed())); usk, ujwk = _make_signer(); ask, ajwk = _make_signer()
        from test_ap2_evidence import _disclosure
        root = self.m.token(usk, "ap2-mandate+sd-jwt", {"vct": "mandate.checkout.open.1", "constraints": [], "cnf": {"jwk": ajwk}})
        for hide in ("checkout_hash", "checkout_jwt"):
            shown = {k: v for k, v in good.items() if k != hide}
            d = _disclosure("s", hide, good[hide])
            hop = self.m.token(ask, "kb+sd-jwt", dict(shown, _sd=[ap2._disclosure_digest(d)]), root)
            p = self.pack(root[:-1] + "~~" + hop, ujwk, hide + ".json")
            r = ap2.verify_evidence(p, context={"ucp_merchant_keys": {"m.1": self.mkey}})
            self.assertEqual((r["ucp_binding"][0]["state"], r["ucp_binding"][0]["reason"], r["policy"]["unmet"]), ("not_evaluated", "undisclosed_digests", ["context"]))
            self.assertEqual(_js(self, p)[1]["ucp_binding"], ap2.verify_evidence(p)["ucp_binding"])

    def test_a_key_given_is_not_escaped_by_hiding_or_breaking_the_checkout(self):
        """SPEC §16.3: the key given for an honest checkout `a`; the terms of `b` were changed after the business signed.
        Hiding `checkout_hash`, `checkout_jwt` or `vct` of `b`, a `checkout_jwt` that cannot be read, or the same changed
        terms shown without `ucp` and `ap2`, does not make the pack valid: the one who presents decides all of these."""
        from test_ap2_evidence import _disclosure
        changed = self.signed(); changed["totals"] = [{"type": "total", "amount": 1}]   # after the business signed
        tampered = self.content(self.jwt(changed))
        cases = (("clear", tampered, None, "merchant_key_not_given"), ("hash", tampered, "checkout_hash", "undisclosed_digests"),
                 ("jwt", tampered, "checkout_jwt", "undisclosed_digests"), ("unreadable", self.content("a.b.c"), None, "checkout_jwt_malformed"),
                 ("plain", self.content(self.jwt({k: v for k, v in changed.items() if k not in ("ucp", "ap2")})), None, "not_ucp_checkout"),
                 ("vct", tampered, "vct", "undisclosed_digests"))
        for label, content, hide, reason in cases:
            wa, ra = self.chain(self.content(self.jwt(self.signed())))
            usk, ujwk = _make_signer(); ask, ajwk = _make_signer()
            root = self.m.token(usk, "ap2-mandate+sd-jwt", {"vct": "mandate.checkout.open.1", "constraints": [], "cnf": {"jwk": ajwk}})
            shown = {k: v for k, v in content.items() if k != hide}
            if hide:
                shown["_sd"] = [ap2._disclosure_digest(_disclosure("s", hide, content[hide]))]
            out = os.path.join(self.d, label + ".json")
            with mock.patch.object(ap2, "ucp_bindings", lambda *a: []):   # a producer that does not follow §16
                ap2.build_evidence([{"name": "a", "sd_jwt": wa}, {"name": "b", "sd_jwt": root[:-1] + "~~" + self.m.token(ask, "kb+sd-jwt", shown, root)}],
                                   out, keys={"a": _pub(ra), "b": _pub(ujwk)})
            self.assertTrue(ap2.verify_evidence(out)["valid"], label)   # without any key: SPEC §16.5
            r = ap2.verify_evidence(out, context={"ucp_merchant_keys": {"a.1": self.mkey}})
            checks = [(x["artifact"], x["state"], x["reason"]) for x in r["context"]["checks"]]
            self.assertEqual((r["valid"], r["policy"]["unmet"], checks),
                             (False, ["context"], [("a.1", "verified", None), ("b.1", "failed", reason)]), label)
            self.assertEqual("b.1" in [u["mandate"] for u in r["ucp_binding"]], label != "vct", label)   # a hidden vct has no entry of §16.2
            self.assertEqual({x["check"] for x in r["context"]["checks"]}, {"ucp_binding"}, label)
            both = ap2.verify_evidence(out, context={"ucp_merchant_keys": {"a.1": self.mkey, "b.1": self.mkey}})   # a name given has one check, not two
            self.assertEqual([x["artifact"] for x in both["context"]["checks"]], ["a.1", "b.1"], label)
        # outside a chain (SPEC §11.1): the payload itself with its vct hidden, delegate_payload hidden, its one element hidden;
        # an artifact that hides nothing, or shows another vct, is left alone
        sk, jwk = _make_signer(); wa, ra = self.chain(self.content(self.jwt(self.signed())))
        sd = lambda name, value: [ap2._disclosure_digest(_disclosure("s", name, value))]   # noqa: E731
        element = {"...": ap2._disclosure_digest(_disclosure("s", None, tampered))}
        singles = (("payload", dict({k: v for k, v in tampered.items() if k != "vct"}, _sd=sd("vct", tampered["vct"]), _sd_alg="sha-256"), True),
                   ("member", {"iss": "x", "_sd": sd("delegate_payload", [tampered]), "_sd_alg": "sha-256"}, True),
                   ("element", {"iss": "x", "delegate_payload": [element], "_sd_alg": "sha-256"}, True),
                   ("nothing", {"iss": "x", "note": "y"}, False),
                   ("deeper", {"iss": "x", "note": {"_sd": sd("x", 1)}, "_sd_alg": "sha-256"}, False),   # a digest below: no vct can be behind it
                   ("payment", {"vct": "mandate.payment.1", "_sd": sd("x", 1), "_sd_alg": "sha-256"}, False))
        for label, payload, fails in singles:
            out = os.path.join(self.d, "single_" + label + ".json")
            with mock.patch.object(ap2, "ucp_bindings", lambda *a: []):
                ap2.build_evidence([{"name": "a", "sd_jwt": wa}, {"name": "m", "sd_jwt": _sign_jwt(sk, {"alg": "ES256"}, payload) + "~"}], out,
                                   keys={"a": _pub(ra), "m": _pub(jwk)})
            r = ap2.verify_evidence(out, context={"ucp_merchant_keys": {"a.1": self.mkey}})
            self.assertEqual((r["valid"], [(x["artifact"], x["state"], x["reason"]) for x in r["context"]["checks"]][1:]),
                             (not fails, [("m", "failed", "undisclosed_digests")] if fails else []), label)
            named = ap2.verify_evidence(out, context={"ucp_merchant_keys": {"a.1": self.mkey, "m": self.mkey}})   # named: one check, its own reason
            self.assertEqual([(x["artifact"], x["state"], x["reason"]) for x in named["context"]["checks"]][1:], [("m", "failed", "not_closed_checkout_mandate")], label)
        # the unnamed ones by name, whatever the pack's order; one that is contradicted is refused by §16.2, not here
        def second(name, content):
            usk, ujwk = _make_signer(); ask, ajwk = _make_signer()
            root = self.m.token(usk, "ap2-mandate+sd-jwt", {"vct": "mandate.checkout.open.1", "constraints": [], "cnf": {"jwk": ajwk}})
            return {"name": name, "sd_jwt": root[:-1] + "~~" + self.m.token(ask, "kb+sd-jwt", content, root)}, _pub(ujwk)
        wa, ra = self.chain(self.content(self.jwt(self.signed())))
        arts, keys = [{"name": "a", "sd_jwt": wa}], {"a": _pub(ra)}
        for name, content in (("z", tampered), ("c", dict(tampered, checkout_hash="x")), ("b", tampered)):
            art, key = second(name, content); arts.append(art); keys[name] = key
        out = os.path.join(self.d, "order.json")
        with mock.patch.object(ap2, "ucp_bindings", lambda *a: []):
            ap2.build_evidence(arts, out, keys=keys)
        r = ap2.verify_evidence(out, context={"ucp_merchant_keys": {"a.1": self.mkey}})
        self.assertEqual([(u["mandate"], u["state"]) for u in r["ucp_binding"]],
                         [("a.1", "verified"), ("z.1", "not_evaluated"), ("c.1", "contradicted"), ("b.1", "not_evaluated")])
        self.assertEqual([(x["artifact"], x["state"], x["reason"]) for x in r["context"]["checks"]],
                         [("a.1", "verified", None), ("b.1", "failed", "merchant_key_not_given"), ("z.1", "failed", "merchant_key_not_given")])

    def test_the_expectation_of_the_relying_party(self):
        wire, root = self.chain(self.content(self.jwt(self.signed())))
        p = self.pack(wire, root)
        plain, proot = self.chain(self.content(self.jwt({"id": "c"})))
        q = self.pack(plain, proot, "plain.json")
        for path, name, reason in ((p, "m.0", "not_closed_checkout_mandate"), (p, "x", "artifact_not_verified"), (q, "m.1", "not_ucp_checkout")):
            r = ap2.verify_evidence(path, context={"ucp_merchant_keys": {name: self.mkey}})   # a session that is not what UCP was negotiated for
            self.assertEqual((r["valid"], r["policy"]["unmet"], r["context"]["checks"][0]["reason"]), (False, ["context"], reason))
        priv = dict(self.mkey, d="AA")
        for bad in (None, [], {}, "k", {"m.1": {}}, {"m.1": None}, {"": self.mkey}, {1: self.mkey}, {"m.1": priv},
                    *({"m.1": dict(self.mkey, **{m: "AA"})} for m in ap2._JWK_PRIVATE), {"m.1": self.mkey, "m.0": priv}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                ap2.verify_evidence(p, context={"ucp_merchant_keys": bad})
        k = self.write("k.json", self.mkey)
        rc, out, _ = self.cli("verify", p, "--ucp-merchant-key", "m.1=" + k)
        self.assertEqual((rc, json.loads(out)["ucp_binding"][0]["state"]), (0, "verified"))
        for args in (["m.1"], ["=" + k], ["m.1="], ["m.1=" + k + "x"], ["m.1=" + k, "--ucp-merchant-key", "m.1=" + k],
                     ["m.1=" + self.write("priv.json", priv)], ["m.1=" + self.write("list.json", [])]):
            rc, out, err = self.cli("verify", p, "--ucp-merchant-key", *args)
            self.assertEqual((rc, out), (2, ""), args)
            self.assertNotIn('"d"', err)
        for args in (["--ucp-merchant-key", "-x"], ["--ucp-merchant-key=-x"], ["--ucp-merchant-key", ""], ["--ucp-merchant-key="], ["--ucp-merchant-key"]):
            rc, out, err = self.cli("verify", p, *args)
            self.assertEqual((rc, out), (2, ""), args)
            self.assertIn("--ucp-merchant-key needs a value", err, args)
        rc, out, err = self.cli("verify", p, "--ucp-merchant-key", "m.1=" + "SECRETKEY" * 8)   # a key given where the file's name goes is not repeated
        self.assertEqual((rc, out), (2, ""))
        self.assertNotIn("SECRETKEY", err)

    def test_payments_judges_it_too(self):
        wire, root = self.chain(self.content(self.jwt(self.signed())))
        p = self.pack(wire, root)

        def row(**kw):
            r = ap2.evaluate_payments(p, **kw)
            return [(x["state"], x["reason"]) for x in r["evaluations"][0]["results"] if x["check"] == "ucp_binding"], r["met"]
        self.assertEqual(row(), ([("not_evaluated", "merchant_key_not_given")], False))
        wire, root = self.chain(self.content(self.jwt(self.signed({k: v for k, v in CHECKOUT.items() if k not in ("geo", "tiny", "zero")}))))
        p = self.pack(wire, root, "ucp.json")
        self.assertEqual(row(merchant_keys={"m.1": self.mkey}), ([("verified", None)], True))
        wire, root = self.chain(self.content(self.jwt({"id": "c"})))
        p = self.pack(wire, root)
        self.assertEqual(row(), ([], True))   # a checkout that is not UCP's: the answer of 1.14.0
        if shutil.which("node"):
            m = self.write("m.json", [{"name": n, "path": os.path.join(self.d, n)} for n in ("ucp.json", "p.json")])
            js = subprocess.run(["node", os.path.join(_HERE, "verifiers", "js", "payments_many.mjs"), _JS, m], capture_output=True, text=True, timeout=120, encoding="utf-8")
            self.assertEqual(json.loads(js.stdout), {n: ap2.evaluate_payments(os.path.join(self.d, n)) for n in ("ucp.json", "p.json")})

    def test_two_mandates_and_a_mandate_that_is_not_one(self):
        """Every closed checkout mandate of the pack has its own entry; another type has none; a type that cannot be read is a failed check."""
        a, ra = self.chain(self.content(self.jwt(self.signed())))
        b, rb = self.chain(self.content(self.jwt(self.signed()), vct="mandate.checkout.2"))
        out = os.path.join(self.d, "two.json")
        sk, jwk = _make_signer()
        none = _sign_jwt(sk, {"alg": "ES256"}, {"iss": "x", "delegate_payload": []}) + "~"   # no Mandate Content at all
        res = ap2.build_evidence([{"name": "a", "sd_jwt": a}, {"name": "b", "sd_jwt": b}, {"name": "c", "sd_jwt": a}, {"name": "d", "sd_jwt": none}], out,
                                 keys={"a": _pub(ra), "b": _pub(rb), "c": _pub(ra), "d": _pub(jwk)})
        self.assertEqual(res["ucp_binding"], ap2.verify_evidence(out)["ucp_binding"])
        self.assertEqual(_js(self, out)[1]["ucp_binding"], res["ucp_binding"])
        r = ap2.verify_evidence(out, context={"ucp_merchant_keys": {"a.1": self.mkey}})
        self.assertEqual([(u["mandate"], u["state"]) for u in r["ucp_binding"]], [("a.1", "verified"), ("c.1", "not_evaluated")])
        # a key given asks for the business's signature on every UCP checkout of the pack (SPEC §16.3): c.1 has none
        self.assertFalse(r["valid"])
        self.assertEqual(r["policy"]["unmet"], ["context"])
        self.assertEqual([(x["artifact"], x["state"], x["reason"]) for x in r["context"]["checks"]],
                         [("a.1", "verified", None), ("c.1", "failed", "merchant_key_not_given"), ("d", "failed", "mandate_form_unsupported")])
        r = ap2.verify_evidence(out, context={"ucp_merchant_keys": {"c.1": self.mkey, "b.1": self.mkey, "a.1": self.mkey}})   # the checks by name, whatever the order given
        self.assertEqual([(x["artifact"], x["state"]) for x in r["context"]["checks"]], [("a.1", "verified"), ("b.1", "failed"), ("c.1", "verified"), ("d", "failed")])
        # the mandate as the payload itself (SPEC §11.1), no chain
        ap2.build_evidence([{"name": "m", "sd_jwt": _sign_jwt(sk, {"alg": "ES256"}, self.content(self.jwt(self.signed()))) + "~"}], out, keys={"m": _pub(jwk)})
        self.assertEqual(ap2.verify_evidence(out)["ucp_binding"][0]["mandate"], "m")


if __name__ == "__main__":
    unittest.main()
