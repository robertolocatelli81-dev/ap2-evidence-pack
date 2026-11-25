#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.12.0 — SPEC §2.4: the issuer signature in ML-DSA-65 as RFC 9964 writes it for JOSE (alg "ML-DSA-65", key kty "AKP"
with alg and pub, FIPS 204 ML-DSA pure with the empty context), beside ES256, in `build` and in both verifiers. The
RFC's own ML-DSA-65 example (Appendix A.1) verifies in both.

Up to 1.11.1 an issuer header naming ML-DSA-65 was `issuer_alg_not_es256` (SPEC §6 step 2, 1.10.0). Positive control:
the tests that state the new behaviour fail on v1.11.1."""
import base64
import copy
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

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import ap2_evidence as ap2  # noqa: E402
from test_ap2_evidence import _b64u, _disclosure, _make_signer, _sign_jwt  # noqa: E402
from test_ap2_chains import _js_many, _rehash  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:   # cryptography without the mldsa module: no ML-DSA here
    mldsa = None
_VEC = os.path.join(_HERE, "spec", "vectors", "rfc9964", "a1_mldsa65.json")
_JS = pathlib.Path(_HERE, "verifiers", "js", "ap2-verify.mjs").as_uri()


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@unittest.skipUnless(mldsa is not None, "cryptography >= 48 (FIPS 204 ML-DSA) required")
class IssuerMlDsa(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="ap2-mldsa-"); self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.sk = mldsa.MLDSA65PrivateKey.generate()
        self.jwk = {"kty": "AKP", "alg": "ML-DSA-65", "pub": _b64u(self.sk.public_key().public_bytes_raw())}

    def tok(self, header, payload, discs=(), sk=None):
        si = _b64u(json.dumps(header).encode()) + "." + _b64u(json.dumps(payload).encode())
        return si + "." + _b64u((sk or self.sk).sign(si.encode())) + "~" + "".join(d + "~" for d in discs)

    def _node(self, body):
        if not shutil.which("node"):
            self.skipTest("node absent")
        p = os.path.join(self.d, "t.mjs")
        with open(p, "w", encoding="utf-8") as f:
            f.write("import { verifyIssuer } from " + json.dumps(_JS) + ";\n" + body)
        out = subprocess.run(["node", p], capture_output=True, text=True, timeout=120, encoding="utf-8")
        self.assertEqual(out.returncode, 0, out.stderr[-500:])
        return json.loads(out.stdout)

    def test_rfc9964_appendix_a1_example_in_both(self):
        with open(_VEC, encoding="utf-8") as f:
            v = json.load(f)
        h, p, s = v["jws"].split(".")
        si, sig = (h + "." + p).encode("ascii"), _b64d(s)
        self.assertEqual(json.loads(_b64d(h)), {"alg": "ML-DSA-65", "kid": v["jwk"]["kid"]})
        bad = bytearray(sig); bad[100] ^= 1
        self.assertTrue(ap2.verify_issuer("ML-DSA-65", si, sig, v["jwk"]))
        self.assertFalse(ap2.verify_issuer("ML-DSA-65", si, bytes(bad), v["jwk"]))
        self.assertFalse(ap2.verify_issuer("ML-DSA-65", si + b"x", sig, v["jwk"]))
        js = self._node("const v = " + json.dumps(v) + "; const [h, p, s] = v.jws.split('.'); const si = Buffer.from(h + '.' + p);"
                        " const sig = Buffer.from(s, 'base64url'); const bad = Buffer.from(sig); bad[100] ^= 1;"
                        " process.stdout.write(JSON.stringify([verifyIssuer('ML-DSA-65', si, sig, v.jwk), verifyIssuer('ML-DSA-65', si, bad, v.jwk),"
                        " verifyIssuer('ML-DSA-65', Buffer.concat([si, Buffer.from('x')]), sig, v.jwk)]));")
        if js != [True, False, False]:
            self.assertEqual(js, [True, False, False])
        # the RFC's thumbprint rule (§6) gives the example's kid: the members read are the ones RFC 9964 names
        tp = _b64u(__import__("hashlib").sha256(json.dumps({k: v["jwk"][k] for k in ("alg", "kty", "pub")}, separators=(",", ":")).encode()).digest())
        self.assertEqual(tp, v["jwk"]["kid"])

    def test_build_and_verify_supplied_and_header_key_in_both(self):
        d = _disclosure("s", "amount", 10)
        t1 = self.tok({"alg": "ML-DSA-65", "typ": "ap2-mandate+sd-jwt"}, {"iss": "u", "_sd": [ap2._disclosure_digest(d)], "_sd_alg": "sha-256"}, [d])
        t2 = self.tok({"alg": "ML-DSA-65", "jwk": self.jwk}, {"iss": "u"})
        esk, ejwk = _make_signer()
        t3 = _sign_jwt(esk, {"alg": "ES256", "jwk": ejwk}, {"iss": "e"}) + "~"   # an ES256 artifact beside them, as before
        out = os.path.join(self.d, "ok.json")
        ap2.build_evidence([{"name": "a", "sd_jwt": t1}, {"name": "b", "sd_jwt": t2}, {"name": "c", "sd_jwt": t3}], out, keys={"a": self.jwk})
        js = _js_many(self, [("ok", out, [])])["ok"]
        for r in (ap2.verify_evidence(out), js):
            self.assertTrue(r["valid"], [x.get("error") for x in r["artifacts"]])
            self.assertEqual([x["provenance_class"] for x in r["artifacts"]], ["supplied", "jwk_header", "jwk_header"])
            self.assertEqual([x["ignored"] for x in r["artifacts"]], [{}, {}, {}])   # pub is a registered JWK member (RFC 9964 §8.1.6)

    def test_build_refusals(self):
        t = self.tok({"alg": "ML-DSA-65"}, {"iss": "u"})
        esk, ejwk = _make_signer()
        other = {"kty": "AKP", "alg": "ML-DSA-65", "pub": _b64u(mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw())}
        cases = [({"a": dict(self.jwk, priv="AAAA")}, None, "issuer_key_private"), ({"a": dict(self.jwk, alg="ML-DSA-44")}, None, "issuer_key_alg_mismatch"),
                 ({"a": dict(self.jwk, pub=self.jwk["pub"][:-4])}, None, "issuer_key_malformed"), ({"a": ejwk}, None, "issuer_key_alg_mismatch"),
                 ({"a": other}, None, "signature INVALID"), (None, {"a": "https://keys.example/jwks"}, "a JWKS or an x5c is not read"),
                 (None, None, "a JWKS or an x5c is not read")]
        for keys, jwks, why in cases:
            with self.subTest(why=why, keys=keys):
                out = os.path.join(self.d, "r.json")
                with self.assertRaisesRegex(ap2.Ap2EvidenceError, why):
                    ap2.build_evidence([{"name": "a", "sd_jwt": t}], out, keys=keys, jwks_urls=jwks)
                self.assertFalse(os.path.exists(out))
        es = _sign_jwt(esk, {"alg": "ES256"}, {"iss": "e"}) + "~"
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "issuer_key_alg_mismatch"):
            ap2.build_evidence([{"name": "a", "sd_jwt": es}], os.path.join(self.d, "r.json"), keys={"a": self.jwk})
        t44 = self.tok({"alg": "ML-DSA-44"}, {"iss": "u"})
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "unsupported"):
            ap2.build_evidence([{"name": "a", "sd_jwt": t44}], os.path.join(self.d, "r.json"), keys={"a": self.jwk})

    def test_another_alg_is_named_whatever_the_key(self):
        esk, ejwk = _make_signer()
        si, algs = b"e30.e30", ["RS256", "none", "ES384", "ML-DSA-87", "ml-dsa-65", "", None, 5]
        for alg in algs:
            for k in (self.jwk, ejwk):
                with self.assertRaisesRegex(ap2.Ap2EvidenceError, "^issuer_alg_not_es256:"):
                    ap2.verify_issuer(alg, si, self.sk.sign(si), k)
        js = self._node("const out = []; for (const a of " + json.dumps(algs) + ") for (const k of " + json.dumps([self.jwk, ejwk]) +
                        ") { try { out.push(verifyIssuer(a, Buffer.from('e30.e30'), Buffer.alloc(3309), k)); } catch (e) { out.push(String(e.message).split(':')[0]); } }"
                        " process.stdout.write(JSON.stringify(out));")
        self.assertEqual(js, ["issuer_alg_not_es256"] * 16)
        with self.assertRaisesRegex(ap2.Ap2EvidenceError, "^issuer_key_alg_mismatch:"):
            ap2.verify_issuer("ES256", si, b"\0" * 64, self.jwk)
        self.assertEqual(self._node("try { verifyIssuer('ES256', Buffer.from('e30.e30'), Buffer.alloc(64), " + json.dumps(self.jwk) +
                                    "); } catch (e) { process.stdout.write(JSON.stringify(String(e.message).split(':')[0])); }"), "issuer_key_alg_mismatch")

    def test_tampered_packs_in_both(self):
        t = self.tok({"alg": "ML-DSA-65", "jwk": self.jwk}, {"iss": "u"})
        out = os.path.join(self.d, "b.json")
        ap2.build_evidence([{"name": "a", "sd_jwt": t}], out)
        with open(out, encoding="utf-8") as f:
            base = json.load(f)
        other = _b64u(mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw())
        entries, want = [], {}

        def put(n, f, why):
            e = copy.deepcopy(base); f(e)
            p = os.path.join(self.d, n + ".json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(_rehash(e), fh)
            entries.append((n, p)); want[n] = why
        key = lambda e: e["artifacts"][0]["key"]  # noqa: E731
        put("class-jwks", lambda e: key(e).__setitem__("provenance_class", "jwks_fetched"), "issuer_mldsa_key_source")
        put("class-x5c", lambda e: key(e).__setitem__("provenance_class", "x5c_header"), "issuer_mldsa_key_source")
        put("class-supplied", lambda e: key(e).__setitem__("provenance_class", "supplied"), None)
        put("key-other", lambda e: (key(e)["jwk"].__setitem__("pub", other), key(e).__setitem__("provenance_class", "supplied")), "valid False")
        put("key-other-header-class", lambda e: key(e)["jwk"].__setitem__("pub", other), "no matching jwk")
        put("key-priv", lambda e: (key(e)["jwk"].__setitem__("priv", "AA"), key(e).__setitem__("provenance_class", "supplied")), "issuer_key_private")
        put("key-ec", lambda e: (key(e).__setitem__("jwk", _make_signer()[1]), key(e).__setitem__("provenance_class", "supplied")), "names another key")
        put("key-ec-header-class", lambda e: key(e).__setitem__("jwk", _make_signer()[1]), "no matching jwk")
        put("key-unknown-member", lambda e: (key(e)["jwk"].__setitem__("zz", 1), key(e).__setitem__("provenance_class", "supplied")), None)
        sig_bad = t.split("~")[0][:-6] + ("AAAAAA" if not t.split("~")[0].endswith("AAAAAA") else "BBBBBB") + "~"
        put("sig-tampered", lambda e: e["artifacts"][0].__setitem__("sd_jwt_compact", sig_bad), "valid False")
        js = _js_many(self, [(n, p, []) for n, p in entries])
        for n, p in entries:
            for r in (ap2.verify_evidence(p), js[n]):
                with self.subTest(n=n):
                    errs = [a.get("error", "") for a in r["artifacts"]]
                    if want[n] is None:
                        self.assertTrue(r["valid"], errs)
                    elif want[n] == "valid False":
                        self.assertFalse(r["valid"])
                    else:
                        self.assertFalse(r["valid"]); self.assertTrue(any(want[n] in x for x in errs), errs)
        self.assertEqual(js["key-unknown-member"]["artifacts"][0]["ignored"], {"key_jwk": ["zz"], "key_material": ["jwk"]})   # §9.2, §2 (d)

    def test_without_backend_no_verdict_is_a_pass(self):
        t = self.tok({"alg": "ML-DSA-65", "jwk": self.jwk}, {"iss": "u"})
        out = os.path.join(self.d, "nb.json")
        ap2.build_evidence([{"name": "a", "sd_jwt": t}], out)
        saved = ap2._sigsuite.MLDSA_AVAILABLE
        ap2._sigsuite.MLDSA_AVAILABLE = False
        try:
            r = ap2.verify_evidence(out)
            with self.assertRaisesRegex(ap2.Ap2EvidenceError, "issuer_mldsa_backend_absent"):
                ap2.build_evidence([{"name": "a", "sd_jwt": t}], os.path.join(self.d, "nb2.json"))
        finally:
            ap2._sigsuite.MLDSA_AVAILABLE = saved
        self.assertFalse(r["valid"])
        self.assertIn("issuer_mldsa_backend_absent", r["artifacts"][0]["error"])
        from cryptography.exceptions import UnsupportedAlgorithm   # the module without an OpenSSL that has ML-DSA

        class NoBackend:
            @staticmethod
            def from_public_bytes(b):
                raise UnsupportedAlgorithm("ML-DSA-65 is not supported by this version of OpenSSL")
        with mock.patch.object(mldsa, "MLDSA65PublicKey", NoBackend):
            self.assertIn("issuer_mldsa_backend_absent", ap2.verify_evidence(out)["artifacts"][0]["error"])
            with self.assertRaisesRegex(ap2.Ap2EvidenceError, "issuer_mldsa_backend_absent"):
                ap2.build_evidence([{"name": "a", "sd_jwt": t}], os.path.join(self.d, "nb2.json"))

    def test_generative_signatures_and_keys(self):
        """Random single-byte changes of the signing input, the signature and pub, random lengths, and key members of
        the wrong type: Python and JS give the same answer (true, false, or the same reason) on every one."""
        rnd = random.Random(9964)
        si = b"eyJhbGciOiJNTC1EU0EtNjUifQ.eyJpc3MiOiJ1In0"
        sig = self.sk.sign(si)
        cases = []
        for i in range(120):
            s2, m2, k2 = bytearray(sig), bytearray(si), dict(self.jwk)
            x = rnd.random()
            if x < 0.25:
                s2[rnd.randrange(len(s2))] ^= 1 << rnd.randrange(8)
            elif x < 0.4:
                m2[rnd.randrange(len(m2))] ^= 1
            elif x < 0.5:
                s2 = s2[:rnd.randrange(len(s2))]
            elif x < 0.6:
                k2["pub"] = rnd.choice([k2["pub"] + "A", k2["pub"][:-1], k2["pub"].replace("-", "+"), 1, None, ""])
            elif x < 0.7:
                k2[rnd.choice(["kty", "alg"])] = rnd.choice(["akp", "EC", "ML-DSA-87", 7, None])
            elif x < 0.75:
                k2["priv"] = "AA"
            cases.append([base64.b64encode(bytes(m2)).decode(), base64.b64encode(bytes(s2)).decode(), k2])
        py = []
        for m, s, k in cases:
            try:
                py.append(ap2.verify_issuer("ML-DSA-65", base64.b64decode(m), base64.b64decode(s), k))
            except ap2.Ap2EvidenceError as e:
                py.append(str(e).split(":", 1)[0])
        js = self._node("const c = " + json.dumps(cases) + "; const out = []; for (const [m, s, k] of c) { try { out.push(verifyIssuer('ML-DSA-65', Buffer.from(m, 'base64'), Buffer.from(s, 'base64'), k)); }"
                        " catch (e) { out.push(String(e.message).split(':')[0]); } } process.stdout.write(JSON.stringify(out));")
        self.assertEqual(py, js)
        self.assertIn(True, py); self.assertIn(False, py)
        self.assertTrue({"issuer_key_malformed", "issuer_key_alg_mismatch", "issuer_key_private"} <= set(py), set(map(str, py)))


if __name__ == "__main__":
    unittest.main()
