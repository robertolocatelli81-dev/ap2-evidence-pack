#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""1.13.0 (SPEC §9.1): an Ed25519 producer signature that OpenSSL's cofactorless verify accepts is still a FAIL when the key is
of mixed order or R is of small order, in BOTH verifiers (the JS one when node is present). Each case first proves that
OpenSSL (the `cryptography` package) accepts the signature, so the refusal comes from the check, not from a broken signature;
each has its must-pass twin. The identity key with an ordinary R is the forgery on any message that the fixed list
of 1.2.1 already refused; here it checks that the key check alone refuses it. Up to 1.12.x both verifiers passed these two signatures (the fixed list held only 10 keys)."""
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.join(_HERE, "verifiers"))
import ap2_evidence as ap2  # noqa: E402
import schema_mutants as M  # noqa: E402
from ap2_nucleo import ed25519_order as o  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

JS = os.path.join(_HERE, "verifiers", "js", "ap2-verify.mjs")
HAVE_NODE = shutil.which("node") is not None
L = 2 ** 252 + 27742317777372353535851937790883648493
B = o.decode(bytes.fromhex("58" + "66" * 31))
T8 = o.decode(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))   # a point of order 8
IDENTITY = bytes([1]) + bytes(31)


def _h(*parts):
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little") % L


def _sign(a, pub, msg, R=None, r=None):
    """S = r + H(R || pub || msg)·a mod L, with R = [r]B unless R is given (then r = 0)."""
    renc = R if R is not None else o.encode(o.scalar_mul(r, B))
    s = ((0 if R is not None else r) + _h(renc, pub, msg) * a) % L
    return renc + s.to_bytes(32, "little")


class TestEd25519Order(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="ap2-ed25519-")
        with open(os.path.join(_HERE, "spec", "vectors", "ap2", "valid_signed.json"), encoding="utf-8") as f:
            cls.base = M.strip(json.load(f))
        cls.msg = cls.base["evidence_digest_sha256"].encode("ascii")
        cls.a = _h(b"ap2 test scalar") or 1
        cls.A = o.encode(o.scalar_mul(cls.a, B))
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def _openssl_accepts(self, pub, sig):
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, self.msg)
            return True
        except Exception:
            return False

    def _status(self, pub, sig):
        import base64
        ev = copy.deepcopy(self.base)
        ev["producer_signatures"] = {"scheme": "classical-only", "over": "evidence_digest_sha256", "signatures": [
            {"sig_alg": "ed25519", "public_key_b64": base64.b64encode(pub).decode(),
             "signature_b64": base64.b64encode(sig).decode(), "post_quantum": False}]}
        self.__class__.n += 1
        p = os.path.join(self.d, f"c{self.n}.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(ev, f)
        py = ap2.verify_evidence(p)["producer_signatures"]["signatures"][0]["status"]
        if HAVE_NODE:
            out = subprocess.run(["node", JS, p], capture_output=True, text=True, timeout=120, encoding="utf-8")
            js = json.loads(out.stdout)["producer_signatures"]["signatures"][0]["status"]
            self.assertEqual(py, js, "the two verifiers disagree")
        return py

    def test_twin_a_key_in_the_subgroup_passes(self):
        sig = _sign(self.a, self.A, self.msg, r=12345)
        self.assertTrue(self._openssl_accepts(self.A, sig))
        self.assertIsNone(o.key_problem(self.A))
        self.assertEqual(self._status(self.A, sig), "PASS")

    def test_mixed_order_key_accepted_by_openssl_is_a_fail(self):
        A2 = o.encode(o.add(o.scalar_mul(self.a, B), T8))   # A + T: [k]T vanishes when 8 divides k
        r = 1
        while _h(o.encode(o.scalar_mul(r, B)), A2, self.msg) % 8:
            r += 1
        sig = _sign(self.a, A2, self.msg, r=r)
        self.assertTrue(self._openssl_accepts(A2, sig), "positive control: OpenSSL accepts it")
        self.assertEqual(o.key_problem(A2), "mixed_order_key")
        self.assertEqual(self._status(A2, sig), "FAIL")

    def test_small_order_r_accepted_by_openssl_is_a_fail(self):
        sig = _sign(self.a, self.A, self.msg, R=IDENTITY)   # R = identity, S = k·a
        self.assertTrue(self._openssl_accepts(self.A, sig), "positive control: OpenSSL accepts it")
        self.assertEqual(o.r_problem(sig), "small_order_r")
        self.assertEqual(self._status(self.A, sig), "FAIL")

    def test_identity_key_with_an_ordinary_r_is_a_fail(self):
        r = 4242   # A = identity: [S]B = R + [k]A holds with S = r for R = [r]B, on any message, with no secret
        sig = o.encode(o.scalar_mul(r, B)) + r.to_bytes(32, "little")
        self.assertTrue(self._openssl_accepts(IDENTITY, sig), "positive control: OpenSSL accepts it")
        self.assertEqual((o.key_problem(IDENTITY), o.r_problem(sig)), ("small_order_key", None))
        self.assertEqual(self._status(IDENTITY, sig), "FAIL")


if __name__ == "__main__":
    unittest.main()
