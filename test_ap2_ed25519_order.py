#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""1.13.0 (SPEC §5): an Ed25519 producer signature that OpenSSL's cofactorless verify accepts is still a FAIL when the key is
of mixed order or R is of small order, in BOTH verifiers (the JS one when node is present). Each case first proves that
OpenSSL (the `cryptography` package) accepts the signature, so the refusal comes from the check, not from a broken signature;
each has its must-pass twin. The identity key with an ordinary R is the forgery on any message that the fixed list
of 1.2.1 already refused; here it checks that the key check alone refuses it. Up to 1.12.x both verifiers passed these two signatures (the fixed list held only 10 keys)."""
import copy
import hashlib
import json
import os
import pathlib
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
        return self._statuses([(pub, sig)])[0]

    def _statuses(self, pairs):
        import base64
        ev = copy.deepcopy(self.base)
        ev["producer_signatures"] = {"scheme": "classical-only", "over": "evidence_digest_sha256", "signatures": [
            {"sig_alg": "ed25519", "public_key_b64": base64.b64encode(pub).decode(),
             "signature_b64": base64.b64encode(sig).decode(), "post_quantum": False} for pub, sig in pairs]}
        self.__class__.n += 1
        p = os.path.join(self.d, f"c{self.n}.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(ev, f)
        py = [s["status"] for s in ap2.verify_evidence(p)["producer_signatures"]["signatures"]]
        self.assertEqual(len(py), len(pairs))
        if HAVE_NODE:
            out = subprocess.run(["node", JS, p], capture_output=True, text=True, timeout=120, encoding="utf-8")
            js = [s["status"] for s in json.loads(out.stdout)["producer_signatures"]["signatures"]]
            self.assertEqual(py, js, "the two verifiers disagree")
        return py

    def _accepted_under(self, pub, order):
        """A signature OpenSSL accepts under `pub` = [a]B + T with T of the given order: r chosen so that the order divides k."""
        r = 1
        while _h(o.encode(o.scalar_mul(r, B)), pub, self.msg) % order:
            r += 1
        sig = _sign(self.a, pub, self.msg, r=r)
        self.assertTrue(self._openssl_accepts(pub, sig), "positive control: OpenSSL accepts it")
        return sig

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

    def test_mixed_order_key_with_each_point_of_small_order(self):
        # T of order 2 and 4 too: [L](A + T) = T, and for the point of order 2 that is (0, -1), whose x is 0 like the neutral point's
        Apt = o.scalar_mul(self.a, B)
        for i in range(1, 8):
            order = 8 if i % 2 else (4 if i % 4 else 2)
            with self.subTest(i=i, order=order):
                A2 = o.encode(o.add(Apt, o.scalar_mul(i, T8)))
                sig = self._accepted_under(A2, order)
                self.assertEqual(o.key_problem(A2), "mixed_order_key")
                self.assertTrue(ap2._sigsuite.weak_ed25519_key(A2))
                self.assertEqual(self._status(A2, sig), "FAIL")

    def test_each_point_of_small_order_as_the_key(self):
        # the eight points [i]T: with R = [r]B and S = r, [S]B = R + [k]A whenever the order of A divides k: no secret needed
        for i in range(8):
            order = 1 if i == 0 else 8 if i % 2 else (4 if i % 4 else 2)
            with self.subTest(i=i, order=order):
                pub = o.encode(o.scalar_mul(i, T8))
                r = 1
                while _h(o.encode(o.scalar_mul(r, B)), pub, self.msg) % order:
                    r += 1
                sig = o.encode(o.scalar_mul(r, B)) + r.to_bytes(32, "little")
                self.assertTrue(self._openssl_accepts(pub, sig), "positive control: OpenSSL accepts it")
                self.assertEqual(o.key_problem(pub), "small_order_key")
                self.assertTrue(ap2._sigsuite.weak_ed25519_key(pub))
                self.assertEqual(self._status(pub, sig), "FAIL")

    def test_key_that_does_not_decode_accepted_by_openssl_is_a_fail(self):
        # RFC 8032 5.1.7 step 1 refuses them; OpenSSL reads y mod p and ignores the sign bit of x = 0: the identity and a point of order 4
        for name, y, sign, order in (("identity, x = 0 with the sign bit set", 1, 1, 1), ("identity, y = p + 1", o.p + 1, 0, 1),
                                     ("order 4, y = p", o.p, 0, 4), ("order 4, y = p, the other x", o.p, 1, 4)):
            with self.subTest(key=name):
                pub = (y | (sign << 255)).to_bytes(32, "little")
                r = 1
                while _h(o.encode(o.scalar_mul(r, B)), pub, self.msg) % order:
                    r += 1
                sig = o.encode(o.scalar_mul(r, B)) + r.to_bytes(32, "little")   # [S]B = R + [k]A with [k]A neutral
                self.assertTrue(self._openssl_accepts(pub, sig), "positive control: OpenSSL accepts it")
                self.assertEqual(o.key_problem(pub), "key_not_decodable")
                self.assertTrue(ap2._sigsuite.weak_ed25519_key(pub))
                self.assertEqual(self._status(pub, sig), "FAIL")

    def test_several_signatures_in_one_pack_each_judged_by_its_own_key(self):
        # one process, several keys: what is remembered for one key is not the answer for another, in either order
        good = (self.A, _sign(self.a, self.A, self.msg, r=777))
        A2 = o.encode(o.add(o.scalar_mul(self.a, B), T8))
        mixed = (A2, self._accepted_under(A2, 8))
        small_r = (self.A, _sign(self.a, self.A, self.msg, R=IDENTITY))
        ident = (IDENTITY, o.encode(o.scalar_mul(9, B)) + (9).to_bytes(32, "little"))
        b = _h(b"ap2 second scalar") or 1
        Bk = o.encode(o.scalar_mul(b, B))
        good2 = (Bk, _sign(b, Bk, self.msg, r=31))
        for pairs, want in (([good, mixed, small_r, ident, good2, good], ["PASS", "FAIL", "FAIL", "FAIL", "PASS", "PASS"]),
                            ([mixed, ident, good, mixed, good2, small_r], ["FAIL", "FAIL", "PASS", "FAIL", "PASS", "FAIL"])):
            self.assertEqual(self._statuses(pairs), want)

    def test_the_key_answers_kept_are_bounded(self):
        # a process that lives long (a server calling verify_evidence) is given any number of keys: at most 4096 answers are kept
        kept = ap2._sigsuite._ed25519_key_problem
        self.assertEqual(kept.cache_info().maxsize, 4096)
        before = kept.cache_info()
        sig = _sign(self.a, self.A, self.msg, r=5)
        import base64
        for _ in range(2):
            self.assertIs(ap2._sigsuite.verify("ed25519", base64.b64encode(self.A).decode(), base64.b64encode(sig).decode(), self.msg), True)
        after = kept.cache_info()
        self.assertGreaterEqual(after.hits - before.hits, 1)   # the second time the answer for the key is not computed again
        self.assertLessEqual(after.currsize, 4096)


    @unittest.skipUnless(HAVE_NODE, "node absent")
    def test_the_key_answers_kept_by_the_javascript_verifier_are_bounded(self):
        # verifyEvidence is exported: a Node process that lives long is given any number of keys; at most 4096 answers are kept
        import base64
        ev = copy.deepcopy(self.base)
        ev["producer_signatures"] = {"scheme": "classical-only", "over": "evidence_digest_sha256", "signatures": [
            {"sig_alg": "ed25519", "public_key_b64": base64.b64encode(hashlib.sha256(b"%d" % i).digest()).decode(),
             "signature_b64": base64.b64encode(bytes(64)).decode(), "post_quantum": False} for i in range(4100)]}
        p = os.path.join(self.d, "bound.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(ev, f)
        # the paths in the environment: in argv the module would see itself named and run as the command line
        code = ("const m = await import(process.env.AP2_JS_URL); m.verifyEvidence(process.env.AP2_PACK); "
                "console.log(m.ed25519KeysKept());")
        out = subprocess.run(["node", "--input-type=module", "-e", code], capture_output=True, text=True, timeout=300,
                             encoding="utf-8", env=dict(os.environ, AP2_JS_URL=pathlib.Path(JS).as_uri(), AP2_PACK=p))
        self.assertEqual(out.returncode, 0, out.stderr[-500:])
        self.assertEqual(out.stdout.strip(), "4096")


if __name__ == "__main__":
    unittest.main()
