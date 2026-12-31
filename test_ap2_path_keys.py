#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.14.0, SPEC §3.2 "The keys of the path" and §6 step 7: every key of a TSA path and of an x5c chain is admitted on its
day (rule 6 of omega-nucleo-comune 0.11.1, run from ap2_nucleo/). Generated: each kind of key in each position (the root
the relying party supplies, the intermediate, the TSA's own or the x5c leaf), the other keys on P-256; the TSA token in
both forms of `sid` (`openssl ts -verify`, and `key_id_token_problem` step by step). Weak certificates off the path, a
weak twin of the intermediate, a weak anchor beside an admitted one, a second certificate of the intermediate that leads
nowhere, and files with openssl trust settings. RSA sizes and curves on the days around 2019-10-01 and 2029-01-01,
against `admitted`, the rule written out here. Positive control: on 1.13.0 (c186b6f), with `_check_day` given to that
module, 11 of the 13 tests fail (RSA-1024, secp256k1 and RSA e = 3 in every position were accepted, tsa_verified and
chain_verified true; a cross-certificate under a root not given hid the path beside it); the two that pass are controls."""
import base64
import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import ap2_evidence as A  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

OPENSSL = shutil.which("openssl")
DIGEST = hashlib.sha256(b"a payment ledger head").hexdigest()
TODAY, LAST, FIRST = "2026-12-22", "2028-12-31", "2029-01-01"   # the days of the check used here
OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
KEYS = {}   # one key of each kind for each name, made once


CURVES = {"p256": ec.SECP256R1, "p384": ec.SECP384R1, "p521": ec.SECP521R1, "p224": ec.SECP224R1, "secp256k1": ec.SECP256K1,
          "bp256": ec.BrainpoolP256R1, "bp384": ec.BrainpoolP384R1, "bp512": ec.BrainpoolP512R1}


def _rsa(bits, e=65537):
    if bits >= 1024:
        return rsa.generate_private_key(e, bits)
    pk = subprocess.run([OPENSSL, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:%d" % bits],
                        check=True, capture_output=True, timeout=120).stdout   # pyca makes no RSA key under 1024 bits
    return serialization.load_pem_private_key(pk, None)


def key(kind, name):
    """kind: rsa<bits>, rsa3072_e3, a name of CURVES, ed25519 or ed448"""
    if (kind, name) not in KEYS:
        if kind == "rsa3072_e3":
            KEYS[kind, name] = _rsa(3072, 3)
        elif kind.startswith("rsa"):
            KEYS[kind, name] = _rsa(int(kind[3:]))
        elif kind == "ed25519":
            KEYS[kind, name] = ed25519.Ed25519PrivateKey.generate()
        elif kind == "ed448":
            KEYS[kind, name] = ed448.Ed448PrivateKey.generate()
        else:
            KEYS[kind, name] = ec.generate_private_key(CURVES[kind]())
    return KEYS[kind, name]


def admitted(kind, day):
    """rule 6 of omega-nucleo-comune 0.11.1 written out here, for the kinds of this file: the oracle of the generated tests"""
    if kind == "rsa3072_e3" or kind in ("p224", "secp256k1"):
        return False
    if kind.startswith("rsa"):
        bits = int(kind[3:])
        return bits >= 3000 or (1900 <= bits and day < "2029-01-01") or (1024 <= bits and day < "2019-10-01")
    return True


# kind -> admitted on TODAY, on LAST, on FIRST (rule 6 of the core 0.9.0)
KINDS = {"rsa1024": (False, False, False), "secp256k1": (False, False, False), "rsa3072_e3": (False, False, False),
         "rsa2048": (True, True, False), "p256": (True, True, True), "rsa3072": (True, True, True),
         "bp256": (True, True, True), "ed25519": (True, True, True)}


def cert(cn, issuer_cn, kind, signer_kind, role, serial=None, until=2032, own=None, by=None, pathlen=None):
    """a certificate of `cn` with the key of `kind`, signed by the key of `signer_kind`; role: ca, tsa or leaf. Valid
    2018-01-01 to 2032-01-01, so that a proven time of 2019 or of 2028 is inside it (`until`: to the first day of another year).
    `own`, `by`: the name its key and its signer's key are kept under, when not `cn` and `issuer_cn` (two keys of one name)"""
    pub = key(kind, own or cn).public_key()
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
         .public_key(pub).serial_number(serial or x509.random_serial_number())
         .not_valid_before(datetime.datetime(2018, 1, 1)).not_valid_after(datetime.datetime(until, 1, 1))
         .add_extension(x509.BasicConstraints(ca=role == "ca", path_length=pathlen), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False))
    usage = dict(digital_signature=role != "ca", content_commitment=False, key_encipherment=False, data_encipherment=False,
                 key_agreement=False, key_cert_sign=role == "ca", crl_sign=role == "ca", encipher_only=False,
                 decipher_only=False)
    b = b.add_extension(x509.KeyUsage(**usage), critical=True)
    if role == "tsa":
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
    sk = key(signer_kind, by or issuer_cn)
    return b.sign(sk, None if isinstance(sk, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)) else hashes.SHA256())


def pem(*certs):
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def der(c):
    return c.public_bytes(serialization.Encoding.DER)


def _tlv(tag, v):
    n = len(v)
    ln = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + ln + v


@unittest.skipUnless(OPENSSL, "needs openssl")
class PathKeys(unittest.TestCase):
    def test_the_table_is_the_oracle(self):
        for kind, want in KINDS.items():
            self.assertEqual(tuple(admitted(kind, d) for d in (TODAY, LAST, FIRST)), want, kind)

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="ap2keys_")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.day = TODAY
        p = mock.patch.object(A, "_check_day", side_effect=lambda: self.day)
        p.start()
        self.addCleanup(p.stop)

    def j(self, n):
        return os.path.join(self.d, n)

    def put(self, n, data):
        with open(self.j(n), "wb") as f:
            f.write(data)
        return self.j(n)

    def run_(self, *a):
        return subprocess.run([OPENSSL] + list(a), check=True, capture_output=True, timeout=120)

    def chain(self, root="p256", sub="p256", end="p256", role="tsa"):
        """root -> sub -> the TSA (role tsa) or the x5c leaf (role leaf)"""
        return (cert("root", "root", root, root, "ca"), cert("sub", "root", sub, root, "ca"),
                cert("end", "sub", end, sub, role))

    def tokens(self, tsa, extra=(), end_kind="p256"):
        """the reply of `openssl ts -reply` by `tsa` with `extra` in its certificates, and the same TSTInfo signed again
        with the signer named by subjectKeyIdentifier (`openssl cms -sign -keyid -cades`)"""
        self.put("tsa.crt", pem(tsa))
        self.put("tsa.key", key(end_kind, "end").private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
        self.put("certs.pem", pem(*extra))
        self.put("serial", b"01\n")
        c = {n: self.j(n).replace(os.sep, "/") for n in ("serial", "tsa.crt", "tsa.key", "certs.pem")}
        self.put("tsa.cnf", ("[ t1 ]\nserial = %s\ncrypto_device = builtin\nsigner_cert = %s\nsigner_key = %s\ncerts = %s\n"
                             "signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\ness_cert_id_alg = sha256\n"
                             % (c["serial"], c["tsa.crt"], c["tsa.key"], c["certs.pem"])).encode())
        self.run_("ts", "-query", "-digest", DIGEST, "-sha256", "-cert", "-out", self.j("q.tsq"))
        self.run_("ts", "-reply", "-queryfile", self.j("q.tsq"), "-config", self.j("tsa.cnf"), "-section", "t1",
                  "-token_out", "-out", self.j("tok.der"))
        self.run_("cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in", self.j("tok.der"), "-out", self.j("tst.der"))
        self.run_("cms", "-sign", "-binary", "-nodetach", "-econtent_type", OID_TSTINFO, "-keyid", "-cades", "-md", "sha256",
                  "-nosmimecap", "-signer", self.j("tsa.crt"), "-inkey", self.j("tsa.key"), "-certfile", self.j("certs.pem"),
                  "-in", self.j("tst.der"), "-outform", "DER", "-out", self.j("re.der"))
        out = []
        for n in ("tok.der", "re.der"):
            with open(self.j(n), "rb") as f:
                out.append(_tlv(0x30, _tlv(0x30, b"\x02\x01\x00") + f.read()))
        return out

    def tsa(self, replies, anchors):
        """(tsa_verified, tsa_note) of each reply under the file `anchors` (PEM bytes)"""
        path = self.put("anchors.pem", anchors)
        got = [A._verify_rfc3161(base64.b64encode(r).decode(), DIGEST, tsa_cert=path) for r in replies]
        return [(g["tsa_verified"], g.get("tsa_note")) for g in got]

    def x5c(self, certs, anchors, at_time=None):
        diag = {}
        ok = A._verify_x5c_chain([base64.b64encode(der(c)).decode() for c in certs], self.put("anchors.pem", anchors),
                                 at_time=at_time, diag=diag)
        return ok, diag.get("weak")

    def weak(self, day):
        return "a certificate of the path holds a key not admitted on %s (weak_key; SPEC §3.2, rule 6 of omega-nucleo-comune 0.11.1)" % day

    def test_every_kind_in_every_position_of_a_tsa_path(self):
        for kind, admitted in KINDS.items():
            for pos in ("root", "sub", "tsa"):
                if kind == "ed25519" and pos == "tsa":
                    continue   # a TSA key of the TSA's signature: openssl ts -reply signs with ECDSA or RSA here
                ks = {"root": "p256", "sub": "p256", "tsa": "p256", pos: kind}
                root, sub, tsa = self.chain(ks["root"], ks["sub"], ks["tsa"])
                replies = self.tokens(tsa, [sub], ks["tsa"])
                for day, ok in zip((TODAY, LAST, FIRST), admitted):
                    self.day = day
                    want = (True, None) if ok else (False, self.weak(day))
                    self.assertEqual(self.tsa(replies, pem(root)), [want, want], (kind, pos, day))

    def test_every_kind_in_every_position_of_an_x5c_chain(self):
        for kind, admitted in KINDS.items():
            for pos in ("root", "sub", "end"):
                ks = {"root": "p256", "sub": "p256", "end": "p256", pos: kind}
                root, sub, leaf = self.chain(ks["root"], ks["sub"], ks["end"], role="leaf")
                for day, ok in zip((TODAY, LAST, FIRST), admitted):
                    self.day = day
                    self.assertEqual(self.x5c([leaf, sub], pem(root)), (True, None) if ok else (False, self.weak(day)),
                                     (kind, pos, day))

    def test_the_x5c_keys_are_judged_on_the_day_of_the_proven_time(self):
        """with a TSA-verified genTime the chain's keys are judged on its day (a proof of existence), the clock's day
        without one: RSA-2048 in 2030 passes with a time of 2028-12-31, RSA-1024 with a time of 2019-09-30"""
        self.day = "2030-06-01"
        for kind, at, want in (("rsa2048", "20281231235959Z", True), ("rsa2048", "20290101000000Z", False),
                               ("rsa1024", "20190930120000Z", True), ("rsa1024", "20191001000000Z", False),
                               ("secp256k1", "20190930120000Z", False), ("rsa2048", None, False), ("p256", None, True)):
            root, sub, leaf = self.chain("p256", kind, "p256", role="leaf")
            ok, why = self.x5c([leaf, sub], pem(root), at_time=at)
            self.assertIs(ok, want, (kind, at, why))
        self.assertEqual(A._day_of("20281231235959.5Z"), "2028-12-31")
        self.assertEqual(A._day_of("00010101000000Z"), "1970-01-01")
        for bad in (None, "", "2028", "20281332000000Z", 20281231):
            self.assertEqual(A._day_of(bad), "2030-06-01", bad)

    def test_sizes_and_curves_on_the_days_at_the_bounds(self):
        """generated: RSA of 1023, 1024, 1899, 1900, 2999 and 3000 bits, P-224, P-384, P-521, brainpoolP384r1/P512r1 and
        Ed448 as the intermediate of an x5c chain, judged on the day of a proven time one day before, on and after
        2019-10-01 and 2029-01-01, against `admitted` above; a refused key that openssl takes under LOOSE is named"""
        days = ("2019-09-30", "2019-10-01", "2019-10-02", "2028-12-31", "2029-01-01", "2029-01-02")
        self.day = "2030-06-01"
        for kind in ("rsa1023", "rsa1024", "rsa1899", "rsa1900", "rsa2999", "rsa3000", "p224", "p384", "p521", "bp384",
                     "bp512", "ed448"):
            root, sub, leaf = self.chain("p256", kind, "p256", role="leaf")
            for day in days:
                ok, why = self.x5c([leaf, sub], pem(root), at_time=day.replace("-", "") + "120000Z")
                want = admitted(kind, day)
                self.assertIs(ok, want, (kind, day, why))
                if kind == "rsa1023" and why is None:   # an openssl whose level 1 refuses it by itself: that refusal stands
                    continue
                self.assertEqual(why, None if want else self.weak(day), (kind, day))   # OpenSSL 3.0.22 takes RSA-1023 at level 1

    def test_the_tsa_path_on_the_days_of_the_check_at_the_bounds(self):
        """the TSA path is judged on the day of the check: RSA-2048 as the intermediate one day before, on and after
        2029-01-01, RSA-1024 one day before and on 2019-10-01 (both forms of sid)"""
        for kind, days in (("rsa2048", ("2028-12-30", "2028-12-31", "2029-01-01", "2029-01-02")),
                           ("rsa1024", ("2019-09-30", "2019-10-01"))):
            root, sub, tsa = self.chain("p256", kind, "p256")
            replies = self.tokens(tsa, [sub])
            for day in days:
                self.day = day
                want = (True, None) if admitted(kind, day) else (False, self.weak(day))
                self.assertEqual(self.tsa(replies, pem(root)), [want, want], (kind, day))

    def test_weak_certificates_off_the_path_change_nothing(self):
        """a secp256k1 and an RSA-1024 certificate in the token and in the anchors file, and a weak twin of the
        intermediate (its name, a secp256k1 key, signed by the root) before it: the valid path is found and taken"""
        root, sub, tsa = self.chain()
        far = cert("far", "far", "secp256k1", "secp256k1", "ca")
        old = cert("old", "old", "rsa1024", "rsa1024", "ca")
        twin = cert("sub", "root", "secp256k1", "p256", "ca")
        replies = self.tokens(tsa, [twin, far, old, sub])
        self.assertEqual(self.tsa(replies, pem(far, old, root)), [(True, None), (True, None)])
        root2, sub2, leaf = self.chain(role="leaf")
        twin2 = cert("sub", "root", "secp256k1", "p256", "ca")
        self.assertEqual(self.x5c([leaf, twin2, far, sub2], pem(old, root2, far)), (True, None))

    def test_a_weak_anchor_beside_an_admitted_one(self):
        """the anchors file holds the weak root of the path and an admitted root of another name: only the admitted one is
        given to openssl, so the path is refused for the key, in the TSA check and in the x5c check"""
        other = cert("other", "other", "p256", "p256", "ca")
        root, sub, tsa = self.chain("secp256k1")
        self.assertEqual(self.tsa(self.tokens(tsa, [sub]), pem(root, other)), [(False, self.weak(TODAY))] * 2)
        root, sub, leaf = self.chain("secp256k1", role="leaf")
        self.assertEqual(self.x5c([leaf, sub], pem(other, root)), (False, self.weak(TODAY)))

    def test_a_cross_certificate_that_leads_nowhere(self):
        """the intermediate has a second certificate (its name and key) under another root, before or after the one under
        the root of the path: a weak root that is in the file too, or an admitted root that is not given. openssl builds
        on the first and does not go back; the valid path over admitted keys is found in both orders, in the TSA check
        (both forms of sid) and in the x5c check, also when the other root is two certificates up, and when the second
        certificate is in the file of anchors itself. With the weak root alone in the file the path is refused for the
        key. On 304b5b0 "the other first" was tsa_verified / chain_verified false, for the key when the root was weak."""
        root, sub, tsa = self.chain()
        leaf = cert("end", "sub", "p256", "p256", "leaf")
        for kind, given in (("secp256k1", True), ("rsa1024", True), ("p256", False)):
            far = cert("far", "far", kind, kind, "ca")
            cross = cert("sub", "far", "p256", kind, "ca")
            mid = cert("mid", "far", "p256", kind, "ca")
            cross2 = cert("sub", "mid", "p256", "p256", "ca")
            anchors = pem(far, root) if given else pem(root)
            for order in ([cross, sub], [sub, cross], [cross2, mid, sub]):
                self.assertEqual(self.tsa(self.tokens(tsa, order), anchors), [(True, None)] * 2, (kind, len(order), order[0] is sub))
                self.assertEqual(self.x5c([leaf] + order, anchors), (True, None), (kind, len(order), order[0] is sub))
            if given:
                self.assertEqual(self.tsa(self.tokens(tsa, [cross, sub]), pem(far))[0], (False, self.weak(TODAY)), kind)
                self.assertEqual(self.x5c([leaf, cross, sub], pem(far)), (False, self.weak(TODAY)), kind)
                # the second certificate in the file of anchors, where openssl looks first; with its weak root alone, nothing is left
                self.assertEqual(self.tsa(self.tokens(tsa, [sub]), pem(cross, far, root)), [(True, None)] * 2, kind)
                self.assertEqual(self.x5c([leaf, sub], pem(cross, far, root)), (True, None), kind)
                self.assertEqual(self.tsa(self.tokens(tsa, [sub]), pem(cross, far)), [(False, self.weak(TODAY))] * 2, kind)
                self.assertEqual(self.x5c([leaf], pem(cross, far)), (False, self.weak(TODAY)), kind)
                # and both in the token and in the file, before the certificate of the path
                self.assertEqual(self.tsa(self.tokens(tsa, [cross, sub]), pem(cross, far, root)), [(True, None)] * 2, kind)
                self.assertEqual(self.x5c([leaf, cross, sub], pem(cross, far, root)), (True, None), kind)
        # a refusal keeps the reason of the certificates as given: the run without those that lead nowhere only finds a path
        token = self.tokens(tsa, [cert("sub", "far", "p256", "p256", "ca")])

        def reasons(notes):   # without the thread id and the folder of the run
            return [re.sub(r"(?m)^[0-9A-F]+:|ap2-openssl-[0-9a-f]+", "", n or "") for _, n in notes]
        got = self.tsa(token, pem(root))
        with mock.patch.object(A, "_issued_ones", side_effect=lambda exe, ders, *a: list(dict.fromkeys(ders))):
            as_given = self.tsa(token, pem(root))
        self.assertEqual([v for v, _ in got], [False, False])
        self.assertEqual(reasons(got), reasons(as_given))
        self.assertTrue(all(reasons(got)))
        # certificates that ended in 2020, at a proven time of 2019: which lead somewhere is asked at that time, and
        # which certificates of the file reach a root of it without the clock
        old = {n: cert(n, i, k, s, r, until=2020) for n, i, k, s, r in (
            ("root", "root", "p256", "p256", "ca"), ("far", "far", "secp256k1", "secp256k1", "ca"),
            ("cross", "far", "p256", "secp256k1", "ca"), ("sub", "root", "p256", "p256", "ca"), ("end", "sub", "p256", "p256", "leaf"))}
        old["cross"] = cert("sub", "far", "p256", "secp256k1", "ca", until=2020)
        for anchors in (pem(old["far"], old["root"]), pem(old["cross"], old["far"], old["root"])):
            self.assertEqual(self.x5c([old["end"], old["cross"], old["sub"]], anchors, at_time="20190601120000Z"), (True, None))
            self.assertIs(self.x5c([old["end"], old["cross"], old["sub"]], anchors)[0], False)   # at the clock they have ended
        # which certificates lead somewhere is asked at the time the check itself is made at
        far = cert("far", "far", "p256", "p256", "ca")
        seen, real = [], A._run_openssl

        def spy(args, *a, **k):
            seen.append(list(args))
            return real(args, *a, **k)
        with mock.patch.object(A, "_run_openssl", spy):
            self.assertEqual(self.tsa(self.tokens(tsa, [cert("sub", "far", "p256", "p256", "ca"), sub]), pem(root)), [(True, None)] * 2)
            self.assertEqual(self.x5c([leaf, cert("sub", "far", "p256", "p256", "ca"), sub], pem(root), at_time="20260101120000Z"), (True, None))
        asked = [a for a in seen if "-partial_chain" in a and a[a.index("-CAfile") + 1].endswith("issuers.pem")]
        self.assertGreaterEqual(len(asked), 6)   # two certificates, in three checks
        for a in asked:
            self.assertIn("-attime", a)

    def test_every_path_up_from_the_signer_is_tried(self):
        """1.15.0 (SPEC §3.2, §6 step 7): openssl builds on the first certificate of the issuer's name and does not go back.
        Two intermediates of one name and two keys, both under the root, or one level above the signer's; a second certificate of the intermediate under a
        CA whose pathLenConstraint that path breaks; two CAs that certify each other, the intermediate with pathlen 0.
        The valid path is found in every order of the certificates, in the TSA check (both forms of sid) and in the x5c
        check. On fcab593 and on 1.14.0 each case was refused in one order at least (measured 2026-12-25, OpenSSL 3.0.22).
        Controls: each case is refused in some order when the search may run openssl no more; a path that is not there is
        refused; a certificate past the first SEARCH_CERTIFICATES is not looked at."""
        import itertools
        root = cert("root", "root", "p256", "p256", "ca")
        tsa, leaf = cert("end", "sub", "p256", "p256", "tsa"), cert("end", "sub", "p256", "p256", "leaf")
        cases = {
            "two keys of one name": [cert("sub", "root", "p256", "p256", "ca", own="twin"), cert("sub", "root", "p256", "p256", "ca")],
            "two keys of one name, a level up": [cert("mid", "root", "p256", "p256", "ca", own="twin"), cert("mid", "root", "p256", "p256", "ca"),
                                                 cert("sub", "mid", "p256", "p256", "ca")],
            "a path that breaks a pathlen": [cert("sub", "mid", "p256", "p256", "ca"), cert("mid", "root", "p256", "p256", "ca", pathlen=0),
                                             cert("sub", "root", "p256", "p256", "ca")],
            "a loop": [cert("sub", "far", "p256", "p256", "ca", pathlen=0), cert("far", "sub", "p256", "p256", "ca"),
                       cert("sub", "root", "p256", "p256", "ca", pathlen=0)]}

        def in_order(reply, ders):   # the token's certificates in that order: the field is under no signature (RFC 5652 §5.1)
            ci = A._ski_items(A._ski_one(A._ski_token(reply), "ContentInfo", 0x30), "ContentInfo")
            sd = A._ski_items(A._ski_one(ci[1][1], "SignedData", 0x30), "SignedData")
            body = b"".join(A._ski_tlv(t, b"".join(ders) if t == 0xA0 and i > 2 else v) for i, (t, v) in enumerate(sd))
            return _tlv(0x30, _tlv(0x30, b"\x02\x01\x00") + _tlv(0x30, _tlv(ci[0][0], ci[0][1]) + _tlv(0xA0, _tlv(0x30, body))))
        for label, certs in cases.items():
            made, refused = self.tokens(tsa, certs), [0, 0, 0]   # the two forms of sid, the x5c chain
            for order in itertools.permutations(certs):
                at = (label, [certs.index(c) for c in order])
                replies = [in_order(r, [der(tsa)] + [der(c) for c in order]) for r in made]
                self.assertEqual(self.tsa(replies, pem(root)), [(True, None)] * 2, at)
                self.assertEqual(self.x5c([leaf] + list(order), pem(root)), (True, None), at)
                with mock.patch.object(A, "SEARCH_CALLS", 0):   # the search is what finds it, in each of the three checks
                    for i, v in enumerate([v for v, _ in self.tsa(replies, pem(root))] + [self.x5c([leaf] + list(order), pem(root))[0]]):
                        refused[i] += v is False
            self.assertTrue(all(refused), (label, refused))
        old = {n: cert(n, i, "p256", "p256", r, until=2020, own=o) for n, i, r, o in (   # which certificate issued which is asked at the proven time
            ("root", "root", "ca", None), ("twin", "root", "ca", "twin"), ("sub", "root", "ca", None), ("end", "sub", "leaf", None))}
        old["twin"] = cert("sub", "root", "p256", "p256", "ca", until=2020, own="twin")
        self.assertEqual(self.x5c([old["end"], old["twin"], old["sub"]], pem(old["root"]), at_time="20190601120000Z"), (True, None))
        self.assertIs(self.x5c([old["end"], old["twin"], old["sub"]], pem(old["root"]))[0], False)   # at the clock they have ended
        twin_tsa, twin_leaf = (cert("end", "sub", "p256", "p256", r, by="twin") for r in ("tsa", "leaf"))   # no certificate under the root holds that key
        only = [cert("sub", "root", "p256", "p256", "ca"), cert("sub", "far", "p256", "p256", "ca", own="twin")]
        for order in (only, only[::-1]):
            self.assertEqual([v for v, _ in self.tsa(self.tokens(twin_tsa, order), pem(root))], [False, False])
            self.assertIs(self.x5c([twin_leaf] + order, pem(root))[0], False)
        diag = {}   # and the refusal is the one of the certificates as given (§6.9: a signature inside the chain does not verify)
        self.assertIs(A._verify_x5c_chain([base64.b64encode(der(c)).decode() for c in [twin_leaf] + only], self.put("anchors.pem", pem(root)), diag=diag), False)
        self.assertEqual(diag.get("broken"), "certificate signature failure")
        many = [cert("sub", "root", "p256", "p256", "ca", own="other%d" % i) for i in range(A.SEARCH_CERTIFICATES)]
        self.assertIs(self.x5c([leaf] + many + [cases["two keys of one name"][1]], pem(root))[0], False)   # the 33rd is the one
        self.assertIs(self.x5c([leaf] + many[1:] + [cases["two keys of one name"][1]], pem(root))[0], True)   # the 32nd
        for runs, found in ((33, False), (34, True)):   # the leaf alone, 32 times who issued it, the path: 34 runs of openssl
            with mock.patch.object(A, "SEARCH_CALLS", runs):
                self.assertIs(self.x5c([leaf] + many[1:] + [cases["two keys of one name"][1]], pem(root))[0], found, runs)
        self.assertEqual((A.SEARCH_CERTIFICATES, A.SEARCH_CALLS), (32, 256))

    def test_the_digest_of_the_token_is_judged_before_the_keys(self):
        """SPEC §3.2: rule 5 before rule 6 and before openssl. A path of P-256 keys, admitted on every day, and a token
        that names SHA-224: refused for the digest from 2029-01-01, in both forms of sid, and for nothing of the keys;
        with an RSA intermediate of 2048 bits, refused by both rules on that day, the reason is the digest's, and the
        SHA-256 token of that path carries the key's"""
        sha256, sha224 = bytes.fromhex("0609608648016503040201"), bytes.fromhex("0609608648016503040204")
        late = "the token's signature is made over SHA-224 (SignerInfo digestAlgorithm), admitted before 2029-01-01"
        for kind in ("p256", "rsa2048"):
            root, sub, tsa = self.chain("p256", kind, "p256")
            replies = self.tokens(tsa, [sub])
            named = [r.replace(sha256, sha224) for r in replies]
            self.assertNotEqual(named, replies)
            self.day = LAST
            self.assertEqual(self.tsa(replies, pem(root)), [(True, None)] * 2, kind)
            for verified, note in self.tsa(named, pem(root)):   # the name alone: the signature is over SHA-256
                self.assertIs(verified, False, kind)
                self.assertNotIn("admitted", note, kind)
            self.day = FIRST
            self.assertEqual(self.tsa(named, pem(root)), [(False, late)] * 2, kind)
            self.assertEqual(self.tsa(replies, pem(root)), [(True, None) if kind == "p256" else (False, self.weak(FIRST))] * 2, kind)

    def test_an_eddsa_root_anyone_signs_under(self):
        """nucleo 0.9.0 (NEMESIS 22/12): a root of Ed25519 or Ed448 whose key is put to a point of small order, and a
        certificate "signed" by R of small order, S = 0, by one without the root's key. With the core of 0.8.0 each was
        taken (OpenSSL 3.0.22). The root is given as it is, with its outer length not in the shortest form (openssl reads
        it), and in a block X509 CERTIFICATE; refused in the three checks, by the reason eddsa_point and not weak_key"""
        note = ("a certificate given holds an Ed25519 or Ed448 key under which anyone signs (eddsa_point; SPEC §3.2, "
                "rule 6 of omega-nucleo-comune 0.11.1)")
        self.assertLess(len(note), 160)
        for alg, point in (("ed25519", bytes([1]) + bytes(31)), ("ed448", (1 << 455).to_bytes(57, "little"))):
            sig = point + bytes(len(point))
            KEYS.pop((alg, "root"), None)
            root = cert("root", "root", alg, alg, "ca")
            raw = key(alg, "root").public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            self.assertEqual(der(root).count(raw), 1)
            forged = der(root).replace(raw, point)[:-len(sig)] + sig
            self.assertIn(forged[1], (0x81, 0x82))

            def block(d, label=b"CERTIFICATE"):
                return b"-----BEGIN " + label + b"-----\n" + base64.encodebytes(d) + b"-----END " + label + b"-----\n"
            forms = {"as it is": block(forged), "a longer length": block(bytes([0x30, forged[1] + 1, 0]) + forged[2:]),
                     "X509 CERTIFICATE": block(forged, b"X509 CERTIFICATE")}
            for role in ("tsa", "leaf"):
                end = cert("end", "root", "p256", alg, role)
                fend = x509.load_der_x509_certificate(der(end)[:-len(sig)] + sig)
                if role == "tsa":
                    self.assertEqual(self.tsa(self.tokens(end, [root]), pem(root)), [(True, None)] * 2, alg)   # the real chain
                    for name, anchors in forms.items():
                        self.assertEqual(self.tsa(self.tokens(fend, [end]), anchors), [(False, note)] * 2, (alg, name))
                else:
                    self.assertEqual(self.x5c([end], pem(root)), (True, None), alg)
                    for name, anchors in forms.items():
                        self.assertEqual(self.x5c([fend], anchors), (False, note), (alg, name))
        KEYS.pop(("ed25519", "root"), None)
        KEYS.pop(("ed448", "root"), None)

    def test_an_rsa_root_anyone_signs_under(self):
        """nucleo 0.9.0 (NEMESIS 22/12): a root of RSA whose modulus is put to a prime (2^3217 - 1), and a certificate
        signed with the exponent anyone computes, d = e^-1 mod (n - 1). 1.13.0 took each (OpenSSL 3.0.22). Refused in the
        three checks, by the reason rsa_key and not weak_key; the real chain passes"""
        core = A._nucleo_openssl
        note = ("a certificate given holds an RSA key that fails NIST SP 800-89 5.3.3 (rsa_key; SPEC §3.2, rule 6 of "
                "omega-nucleo-comune 0.11.1)")
        self.assertLess(len(note), 160)
        n, e = 2 ** 3217 - 1, 65537
        d = pow(e, -1, n - 1)

        def integer(x):
            return _tlv(0x02, x.to_bytes(x.bit_length() // 8 + 1, "big"))

        def signed(c):
            """the certificate `c` signed sha256WithRSAEncryption with d mod n (RFC 8017 9.2)"""
            tbs = _tlv(*core._der_items(core._der_items(der(c))[0][1])[0])
            k = (n.bit_length() + 7) // 8
            info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(tbs).digest()
            em = b"\x00\x01" + b"\xff" * (k - 3 - len(info)) + b"\x00" + info
            alg = _tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d01010b")) + b"\x05\x00")
            return x509.load_der_x509_certificate(
                _tlv(0x30, tbs + alg + _tlv(0x03, b"\x00" + pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big"))))
        KEYS.pop(("rsa3072", "root"), None)
        root = cert("root", "root", "rsa3072", "rsa3072", "ca")
        parts = core._der_items(core._der_items(der(root))[0][1])
        tbs = core._der_items(parts[0][1])
        spki = core._der_items(tbs[6][1])
        tbs[6] = (0x30, _tlv(*spki[0]) + _tlv(0x03, b"\x00" + _tlv(0x30, integer(n) + integer(e))))
        forged = _tlv(0x30, _tlv(0x30, b"".join(_tlv(*x) for x in tbs)) + b"".join(_tlv(*x) for x in parts[1:]))
        anchors = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(forged) + b"-----END CERTIFICATE-----\n"
        self.put("forged_root.pem", anchors)
        for role in ("tsa", "leaf"):
            end = cert("end", "root", "p256", "rsa3072", role)
            fend = signed(end)
            self.put("fend.pem", pem(fend))   # the control of the forgery: openssl alone takes it, and not one bit off
            self.assertEqual(subprocess.run([OPENSSL, "verify", "-CAfile", self.j("forged_root.pem"), "-no-CApath",
                                             "-no-CAstore", self.j("fend.pem")], capture_output=True).returncode, 0)
            off = der(fend)[:-1] + bytes([der(fend)[-1] ^ 1])
            self.put("off.pem", b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(off) + b"-----END CERTIFICATE-----\n")
            self.assertNotEqual(subprocess.run([OPENSSL, "verify", "-CAfile", self.j("forged_root.pem"), "-no-CApath",
                                                "-no-CAstore", self.j("off.pem")], capture_output=True).returncode, 0)
            if role == "tsa":
                self.assertEqual(self.tsa(self.tokens(end, [root]), pem(root)), [(True, None)] * 2)   # the real chain
                self.assertEqual(self.tsa(self.tokens(fend, [root]), anchors), [(False, note)] * 2)
            else:
                self.assertEqual(self.x5c([end], pem(root)), (True, None))
                self.assertEqual(self.x5c([fend], anchors), (False, note))
        KEYS.pop(("rsa3072", "root"), None)

    def test_the_second_run_is_a_closed_list(self):
        """nucleo 0.9.0: the second run with LOOSE only when every reason left out is weak_key; a reason a later core adds
        is the answer, as not_read, eddsa_point and rsa_key are"""
        self.assertEqual(A.SECOND_RUN, ("weak_key",))
        for left, word in ((["weak_key", "eddsa_point"], "eddsa_point"), (["rsa_key", "weak_key"], "rsa_key"),
                           (["not_read"], "not_read"), (["weak_key", "a_later_reason"], "a_later_reason"),
                           (["not a file of certificates alone"], "not a file of certificates alone")):
            self.assertIn("(" + word + ";", A._refused_note(left), left)
            self.assertTrue(A._refused_note(left).endswith("rule 6 of omega-nucleo-comune %s)" % sys.modules["ap2_nucleo"].__version__), left)   # the copy's own version, in every note
            self.assertLess(len(A._refused_note(left)), 160)
        self.assertLess(len(A._refused_note(["x" * 400])), 160)
        self.assertIn("a key that is not read, which openssl may read (not_read;", A._refused_note(["not_read", "weak_key"]))
        self.assertIn("is refused (a_later_reason;", A._refused_note(["not_read", "a_later_reason", "weak_key"]))
        self.assertIn("(eddsa_point;", A._refused_note(["rsa_key", "eddsa_point"]))   # both: the first of the two
        root, sub, tsa = self.chain("p256", "secp256k1", "p256")   # weak_key alone: the second run is made, and says so
        replies = self.tokens(tsa, [sub])
        self.assertEqual(self.tsa(replies, pem(root)), [(False, self.weak(TODAY))] * 2)
        core = A._nucleo_openssl
        real = core.path_key_problem, core.admitted_certificates, core.token_with_admitted_certificates

        def later(reasons):
            return ["a_later_reason" if r == "weak_key" else r for r in reasons]
        with mock.patch.object(core, "path_key_problem",   # the same path, the reason a later core gives it
                               side_effect=lambda certs, at: (lambda r: r and ("a_later_reason", r[1]))(real[0](certs, at=at))), \
             mock.patch.object(core, "admitted_certificates",
                               side_effect=lambda pem, at: (lambda r: (r[0], later(r[1])))(real[1](pem, at=at))), \
             mock.patch.object(core, "token_with_admitted_certificates",
                               side_effect=lambda reply, at: (lambda r: r and (r[0], later(r[1])))(real[2](reply, at=at))):
            got = self.tsa(replies, pem(root))
            leaf = self.chain("p256", "secp256k1", "p256", "leaf")
            x5c = self.x5c([leaf[2], leaf[1]], pem(leaf[0]))
        self.assertEqual([ok for ok, _ in got], [False] * 2)
        for _, why in got + [x5c]:
            self.assertIn("(a_later_reason;", why)
        self.assertFalse(x5c[0])

    def test_a_key_anyone_signs_under_off_the_path(self):
        """nucleo 0.9.0, rule 6: "a certificate of another key off the path changes nothing". An Ed25519 root of small
        order that issued nothing here, beside the root of a path of P-256 keys (in the file of anchors, in the token, in
        the x5c): verified, in the three checks, as with a weak key off the path. When the path itself is refused (another
        root of the same name) the reason left out is the answer, and it says "given", not "of the path" """
        note = ("a certificate given holds an Ed25519 or Ed448 key under which anyone signs (eddsa_point; SPEC §3.2, "
                "rule 6 of omega-nucleo-comune 0.11.1)")
        KEYS.pop(("ed25519", "aside"), None)
        aside = cert("aside", "aside", "ed25519", "ed25519", "ca")
        raw = key("ed25519", "aside").public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.assertEqual(der(aside).count(raw), 1)
        forged = der(aside).replace(raw, bytes([1]) + bytes(31))
        self.assertEqual(A._nucleo_openssl.path_key_problem([forged], at=TODAY)[0], "eddsa_point")   # the control
        block = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(forged) + b"-----END CERTIFICATE-----\n"
        inside = x509.load_der_x509_certificate(forged)
        root, sub, tsa = self.chain()
        lroot, lsub, leaf = self.chain(role="leaf")
        self.assertEqual(self.tsa(self.tokens(tsa, [sub]), pem(root) + block), [(True, None)] * 2)
        self.assertEqual(self.tsa(self.tokens(tsa, [sub]), block + pem(root)), [(True, None)] * 2)
        self.assertEqual(self.tsa(self.tokens(tsa, [inside, sub]), pem(root)), [(True, None)] * 2)
        self.assertEqual(self.x5c([leaf, lsub], pem(lroot) + block), (True, None))
        self.assertEqual(self.x5c([leaf, inside, lsub], pem(lroot)), (True, None))
        KEYS.pop(("p256", "root"), None)   # another root of the same name: the path is refused
        other = cert("root", "root", "p256", "p256", "ca")
        self.assertNotEqual(der(other), der(root))
        self.assertEqual(self.tsa(self.tokens(tsa, [sub]), pem(other) + block), [(False, note)] * 2)
        self.assertEqual(self.tsa(self.tokens(tsa, [inside, sub]), pem(other)), [(False, note)] * 2)
        self.assertEqual(self.x5c([leaf, lsub], pem(other) + block), (False, note))
        self.assertEqual(self.x5c([leaf, inside, lsub], pem(other)), (False, note))
        self.assertEqual(self.x5c([leaf, lsub], pem(other)), (False, None))   # and without it, the refusal alone
        KEYS.pop(("p256", "root"), None)
        KEYS.pop(("ed25519", "aside"), None)

    def test_the_work_of_the_keys_has_one_bound(self):
        """1.15.1: the certificates given together are judged under one bound of the core (RSA_WORK, 8 for a key of 2048
        bits); each had its own. The order of those kept is the order given"""
        ders = [der(cert("bound%d" % i, "bound", "rsa2048", "p256", "ca")) for i in range(4)]
        for work, want in ((8, 1), (24, 3), (32, 4)):
            with mock.patch.object(A._nucleo_openssl, "RSA_WORK", work):
                kept, left = A._admitted_ders(ders, TODAY)
            self.assertEqual((kept, len(left)), (ders[:want], 4 - want), work)
        self.assertEqual(A._admitted_ders([], TODAY), ([], []))

    def test_the_anchors_of_the_relying_party_keep_their_own_bound(self):
        """1.15.1: the one bound is for what the pack gives. A file of anchors whose keys are over it is judged certificate
        by certificate, as up to 1.15.0: the root of the path is not left out for its place in the file"""
        others = [cert("other%d" % i, "other%d" % i, "rsa2048", "rsa2048", "ca") for i in range(2)]
        root = cert("root", "root", "rsa2048", "rsa2048", "ca")
        leaf = cert("end", "root", "p256", "rsa2048", "leaf")
        with mock.patch.object(A._nucleo_openssl, "RSA_WORK", 8):   # one key of 2048 bits
            for anchors in (pem(root, *others), pem(*others, root), pem(others[0], root, others[1])):
                self.assertEqual(self.x5c([leaf], anchors), (True, None))
            self.assertEqual(self.x5c([leaf], pem(*others)), (False, None))   # control: not issued under them
        for n in ("other0", "other1", "root"):
            KEYS.pop(("rsa2048", n), None)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFO on this system")
    def test_a_file_of_anchors_that_is_not_a_regular_file(self):
        """1.16.0: a FIFO given as anchors to the library blocked open() for ever, before openssl and its time limit"""
        with tempfile.TemporaryDirectory() as d:
            fifo = os.path.join(d, "f")
            os.mkfifo(fifo)
            code = ("import sys, ap2_evidence as A; f, d = sys.argv[1:]; "
                    "assert A._admitted_anchors('openssl', f, '2026-12-30', d) == (None, ['not_read']); "
                    "assert A._anchors_above('openssl', f, f, [], [], d) is None")
            r = subprocess.run([sys.executable, "-c", code, fifo, d], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr[-600:])

    def test_the_certificates_looked_at_again_are_bounded(self):
        """1.15.1: over SEARCH_CERTIFICATES untrusted certificates, openssl is not run for each of them"""
        ders = [der(cert("many%d" % i, "nobody", "p256", "p256", "ca")) for i in range(3)]
        self.put("root.pem", pem(cert("root", "root", "p256", "p256", "ca")))
        twice = ders + ders[:2]   # a certificate given twice is one
        for most, given, want, runs in ((3, ders, [], 3), (3, twice, [], 3), (2, ders, ders, 0), (2, twice, ders, 0)):
            with mock.patch.object(A, "SEARCH_CERTIFICATES", most), \
                    mock.patch.object(A, "_run_openssl", side_effect=A._run_openssl) as run:
                self.assertEqual(A._issued_ones(OPENSSL, given, self.j("root.pem"), [], self.j("")), want, most)
            self.assertEqual(run.call_count, runs, most)

    def test_the_chains_of_a_pack_have_one_time(self):
        """1.15.1 (SPEC §6.10): over CHAIN_SECONDS for all its chains, the next is a check not run here, never a failed one"""
        root, above, tsa = self.chain()
        leaf = cert("end", "root", "p256", "p256", "leaf")
        reply = base64.b64encode(self.tokens(tsa, [above])[0]).decode()
        anchors = self.put("root.pem", pem(root))

        def both():
            t = A._verify_rfc3161(reply, DIGEST, tsa_cert=anchors)
            return t["tsa_verified"], t.get("_not_run")
        spent = [A.CHAIN_SECONDS + 1.0, None]
        token = A._CHAIN_TIME.set(spent)
        try:
            why = "the certificate chains of this pack took over 120 s"
            self.assertEqual(both(), (None, why))
            with self.assertRaises(A.Ap2WriteError) as c:
                self.x5c([leaf], pem(root))
            self.assertEqual(str(c.exception), why)
            spent[0] = 0.0
            self.assertEqual((both(), self.x5c([leaf], pem(root))), ((True, None), (True, None)))   # control
            self.assertGreater(spent[0], 0.0)   # what they took is counted
            self.assertIsNone(spent[1])
        finally:
            A._CHAIN_TIME.reset(token)
        with mock.patch.object(A, "_verify_evidence", side_effect=lambda *a, **k: {"t": A._CHAIN_TIME.get()}):
            self.assertEqual(A.verify_evidence("x"), {"t": [0.0, None]})   # each verification starts from none
        self.assertIsNone(A._CHAIN_TIME.get())

    def test_the_time_bound_inside_a_chain_is_never_a_refusal(self):
        """1.15.1 (SPEC §6.10): the bound met at any run of openssl of one valid chain is a check not run here, never a
        failed one. The chain has a cross-certificate that leads nowhere first, so its path is found by the checks made
        again. Ap2WriteError is a ValueError: where a token not read keeps openssl's refusal, the token of the issuerSerial
        form was `tsa_verified` false (so was, from 1.14.0, an openssl that gave no answer there)"""
        root, sub, tsa = self.chain()
        leaf = cert("end", "sub", "p256", "p256", "leaf")
        cross = cert("sub", "far", "p256", "p256", "ca")
        der = lambda c: c.public_bytes(serialization.Encoding.DER)
        while der(cross) > der(sub):   # a token holds its certificates in the order of their bytes: this one first
            cross = cert("sub", "far", "p256", "p256", "ca")
        replies = self.tokens(tsa, [cross, sub])
        real, judge = A._run_openssl, A._nucleo_openssl.admitted_certificates
        for form in (lambda: self.tsa(replies[:1], pem(root))[0][0], lambda: self.tsa(replies[1:], pem(root))[0][0],
                     lambda: self.x5c([leaf, cross, sub], pem(root))[0]):
            for n in range(12):
                spent, runs, late = [0.0, None], [0], []

                def run(*a, **k):
                    runs[0] += 1
                    r = real(*a, **k)
                    if runs[0] == n:
                        spent[0] = A.CHAIN_SECONDS + 1.0   # the time is over when this run ends
                    return r

                def judged(*a, **k):
                    late.extend([n] * (spent[0] > A.CHAIN_SECONDS))
                    return judge(*a, **k)
                token = A._CHAIN_TIME.set(spent)
                try:
                    with mock.patch.object(A, "_run_openssl", side_effect=run), \
                            mock.patch.object(A._nucleo_openssl, "admitted_certificates", side_effect=judged):
                        A._ANCHORS_KEPT.clear()
                        A._anchor_file_left.cache_clear()
                        try:
                            got = form()
                        except A.Ap2WriteError:
                            got = None
                finally:
                    A._CHAIN_TIME.reset(token)
                if n == 0:
                    whole = runs[0]   # the runs of the chain when the time is not over
                    self.assertGreater(whole, 3)   # control: the checks made again were needed
                self.assertIs(got, None if 1 <= n < whole else True, (n, whole))   # over after the last run: the answer
                self.assertEqual(late, [], "keys judged past the bound")

    def test_the_time_of_the_chains_adds_up(self):
        """1.15.1: the time of each chain is added to that of the chains before it, and the time of the one that is
        running counts: one chain alone is stopped too"""
        root, sub, leaf = self.chain(role="leaf")
        end = cert("end", "root", "p256", "p256", "leaf")
        clock, real = [0.0], A._run_openssl

        def run(*a, **k):
            r = real(*a, **k)
            clock[0] += 50.0   # each run of openssl takes 50 s
            return r
        spent = [0.0, None]
        token = A._CHAIN_TIME.set(spent)
        try:
            with mock.patch.object(A, "time", mock.Mock(monotonic=lambda: clock[0])), \
                    mock.patch.object(A, "_run_openssl", side_effect=run) as ran:
                for want in (50.0, 100.0, 150.0):   # one run each; the third begins at 100 s
                    self.assertEqual(self.x5c([end], pem(root)), (True, None))
                    self.assertEqual(spent, [want, None])
                with self.assertRaises(A.Ap2WriteError):
                    self.x5c([end], pem(root))
                self.assertEqual((spent, ran.call_count), ([150.0, None], 3))
                spent[0] = 0.0
                ran.reset_mock()   # the runs counted from none (the side effect stays)
                with self.assertRaises(A.Ap2WriteError):   # not issued under this root: more than 3 runs
                    self.x5c([leaf, sub], pem(cert("other", "other", "p256", "p256", "ca")))
                self.assertEqual((spent, ran.call_count), ([150.0, None], 4))   # the fourth was not made
        finally:
            A._CHAIN_TIME.reset(token)

    def test_past_the_bound_nothing_is_done_for_a_chain(self):
        """1.15.1: once the time is over no key is judged and no folder is made for the chains that follow (a token of
        the issuerSerial form had its keys judged first: 3 s for each token with two keys of RSA 8192 bits)"""
        root, above, tsa = self.chain()
        leaf = cert("end", "root", "p256", "p256", "leaf")
        replies = self.tokens(tsa, [above])
        why = "the certificate chains of this pack took over 120 s"
        token = A._CHAIN_TIME.set([A.CHAIN_SECONDS + 1.0, None])
        try:
            with mock.patch.object(A._nucleo_openssl, "token_with_admitted_certificates") as keys, \
                    mock.patch.object(A._nucleo_openssl, "admitted_certificates") as more, \
                    mock.patch.object(A, "_openssl_tmpdir") as folder:
                got = [A._verify_rfc3161(base64.b64encode(r).decode(), DIGEST, tsa_cert=self.put("root.pem", pem(root)))
                       for r in replies]
                self.assertEqual([(g["tsa_verified"], g.get("_not_run")) for g in got], [(None, why)] * 2)
                with self.assertRaises(A.Ap2WriteError):
                    self.x5c([leaf], pem(root))
            self.assertEqual((keys.call_count, more.call_count, folder.call_count), (0, 0, 0))
        finally:
            A._CHAIN_TIME.reset(token)

    def test_a_timed_check_inside_another_is_timed_once(self):
        @A._timed_chain
        def inner():
            return A._CHAIN_TIME.get()[1]

        @A._timed_chain
        def outer():
            return inner(), A._CHAIN_TIME.get()[1]
        spent = [0.0, None]
        token = A._CHAIN_TIME.set(spent)
        try:
            a, b = outer()
        finally:
            A._CHAIN_TIME.reset(token)
        self.assertTrue(a is not None and a == b, (a, b))   # the start of the outer one is kept
        self.assertIsNone(spent[1])
        self.assertGreaterEqual(spent[0], 0.0)

    def test_a_file_of_anchors_is_judged_once(self):
        root, leaf = cert("root", "root", "p256", "p256", "ca"), cert("end", "root", "p256", "p256", "leaf")
        weak = cert("other", "other", "secp256k1", "p256", "ca")
        A._anchor_file_left.cache_clear()
        for anchors, want in ((pem(root), 1), (pem(root, weak), 2)):
            for _ in range(3):
                self.assertEqual(self.x5c([leaf], anchors)[0], True)
            self.assertEqual(A._anchor_file_left.cache_info().misses, want)
        with mock.patch.object(A, "_check_day", return_value="2031-01-01"):   # another day is another judgement
            self.x5c([leaf], pem(root))

    def test_a_file_of_anchors_with_a_key_left_out_is_filtered_once(self):
        """1.15.1: the file openssl is given in place of one with a key not admitted (one run of openssl for each of its
        certificates) is worked out once for the bytes of the file and the day, not once for each chain; a file that
        changes, at the same path, is judged again"""
        root, leaf = cert("root", "root", "p256", "p256", "ca"), cert("end", "root", "p256", "p256", "leaf")
        weak = cert("other", "other", "secp256k1", "p256", "ca")
        A._ANCHORS_KEPT.clear()

        def runs(anchors):
            with mock.patch.object(A, "_run_openssl", side_effect=A._run_openssl) as run:
                got = self.x5c([leaf], anchors)
            return got, run.call_count
        ok = (True, None)
        self.assertEqual([runs(pem(root, weak)) for _ in range(3)], [(ok, 3), (ok, 1), (ok, 1)])   # crl2pkcs7, the one kept, the chain
        self.assertEqual([runs(pem(weak, root)) for _ in range(2)], [(ok, 3), (ok, 1)])   # other bytes
        self.assertEqual(runs(pem(weak))[0], (False, None))   # the root taken out of the file, at the same path: no answer kept
        self.assertEqual(runs(pem(root, weak)), (ok, 1))
        self.day = LAST   # another day is another judgement
        self.assertEqual(runs(pem(root, weak)), (ok, 3))
        self.day = TODAY
        for i in range(5):   # no more than a few files are kept
            self.x5c([leaf], pem(root, weak, cert("more%d" % i, "more%d" % i, "p256", "p256", "ca")))
        self.assertLessEqual(len(A._ANCHORS_KEPT), 4)
        real = A._run_openssl

        def silent(cmd, *a, **k):   # openssl gives no answer when the file is read: a check not run is not kept
            if cmd[1] == "crl2pkcs7":
                raise A.Ap2WriteError("openssl gave no answer")
            return real(cmd, *a, **k)
        A._ANCHORS_KEPT.clear()
        with mock.patch.object(A, "_run_openssl", side_effect=silent):
            with self.assertRaises(A.Ap2WriteError):
                self.x5c([leaf], pem(root, weak))
        self.assertEqual(A._ANCHORS_KEPT, {})
        self.assertEqual(runs(pem(root, weak)), (ok, 3))

    def test_a_refusal_stands(self):
        """a path that is not valid with the weak key either keeps its own refusal: another root, of the same name"""
        root, sub, tsa = self.chain("p256", "secp256k1", "p256")
        other = cert("root", "root", "rsa3072", "rsa3072", "ca")   # the name of the root, another key
        for verified, note in self.tsa(self.tokens(tsa, [sub]), pem(other)):
            self.assertIs(verified, False)
            self.assertNotIn("not admitted", note)
        root, sub, leaf = self.chain("p256", "secp256k1", "p256", role="leaf")
        self.assertEqual(self.x5c([leaf, sub], pem(other)), (False, None))

    def test_a_file_of_trust_settings(self):
        """a --tsa-cert file with a TRUSTED CERTIFICATE block is given to openssl as it is: all keys admitted, the check
        passes as before; a weak key in it, nothing filtered: refused for the key when the file as given passes"""
        root, sub, tsa = self.chain()
        replies = self.tokens(tsa, [sub])
        self.put("root.pem", pem(root))
        self.run_("x509", "-in", self.j("root.pem"), "-trustout", "-addtrust", "timeStamping", "-out", self.j("t.pem"))
        with open(self.j("t.pem"), "rb") as f:
            trusted = f.read()
        self.assertIn(b"TRUSTED CERTIFICATE", trusted)
        self.assertEqual(self.tsa(replies, trusted), [(True, None)] * 2)
        far = cert("far", "far", "secp256k1", "secp256k1", "ca")
        self.assertEqual(self.tsa(replies, trusted + pem(far)), [(False, self.weak(TODAY))] * 2)
        # the root with openssl's trust settings itself on secp256k1: crl2pkcs7 reads the block, the key is judged
        root, sub, tsa = self.chain("secp256k1")
        replies = self.tokens(tsa, [sub])
        self.put("root.pem", pem(root))
        self.run_("x509", "-in", self.j("root.pem"), "-trustout", "-addtrust", "timeStamping", "-out", self.j("t.pem"))
        with open(self.j("t.pem"), "rb") as f:
            self.assertEqual(self.tsa(replies, f.read()), [(False, self.weak(TODAY))] * 2)

    def test_the_issuer_identity_names_the_key(self):
        """end to end: an ES256 artifact whose x5c leaf is issued under a secp256k1 intermediate, --trust-anchor the
        root: chain_verified false and issuer_identity not_evaluated chain_unresolved with the key named; P-256 there
        verifies (the control)"""
        for kind, want in (("p256", ("verified", ["ca_certified"], None)),
                           ("secp256k1", ("not_evaluated", ["chain_unresolved"], self.weak(TODAY)))):
            root, sub, leaf = self.chain("p256", kind, "p256", role="leaf")
            hdr = {"alg": "ES256", "typ": "example+sd-jwt", "x5c": [base64.b64encode(der(c)).decode() for c in (leaf, sub)]}
            claims = {"vct": "mandate.payment.1", "transaction_id": "dGVzdC10cmFuc2FjdGlvbg",
                      "payee": {"id": "m", "name": "M"}, "payment_amount": {"amount": 1250, "currency": "EUR"},
                      "payment_instrument": {"id": "i", "type": "card"}}

            def b64u(b):
                return base64.urlsafe_b64encode(b).decode().rstrip("=")
            si = b64u(json.dumps(hdr).encode()) + "." + b64u(json.dumps(claims).encode())
            r, s = decode_dss_signature(key("p256", "end").sign(si.encode(), ec.ECDSA(hashes.SHA256())))
            tok = si + "." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big")) + "~"
            pack = self.j("pack.json")
            A.build_evidence([{"name": "payment", "sd_jwt": tok}], pack, tsa_url=None)
            rec = A.verify_evidence(pack, trust_anchor=self.put("root.pem", pem(root)))
            st = rec["states"]["issuer_identity"]
            self.assertEqual((st["state"], st["reasons"], st.get("detail")), want, kind)
            self.assertIs(rec["artifacts"][0]["x5c_leaf"]["chain_verified"], kind == "p256")
            self.assertNotIn("_weak", rec["artifacts"][0]["x5c_leaf"])

    def test_a_file_of_anchors_that_is_not_read_is_not_given_to_openssl(self):
        """1.16.0 (NEMESIS 2026-12-30): over MAX_ANCHORS_BYTES the keys of the file were not judged (rule 6) and openssl still
        built the path on it, so an x5c leaf under a secp256k1 root was chain_verified with a large file and not with a
        small one; a FIFO, a folder and a device went to openssl too, which waited on the FIFO until its time limit"""
        root, sub, tsa = self.chain("secp256k1")
        replies = self.tokens(tsa, [sub])
        leaf = cert("end", "sub", "p256", "p256", "leaf")
        self.assertEqual(self.x5c([leaf, sub], pem(root)), (False, self.weak(TODAY)))
        good_root, good_sub, good_tsa = self.chain()
        good = self.tokens(good_tsa, [good_sub])
        self.assertEqual(self.tsa(good, pem(good_root)), [(True, None)] * 2)   # the control: the bound below is over this file
        self.assertLess(len(pem(good_root)), 2048)
        self.assertEqual(self.tsa(good, b"\n" * (1 << 20) + pem(good_root)), [(True, None)] * 2)   # over the 1 MiB of the other options
        self.assertEqual(self.x5c([good_tsa, good_sub], b"\n" * (1 << 20) + pem(good_root))[0], True)
        self.assertEqual([v for v, _ in self.tsa(replies, b"\n" * (1 << 20) + pem(root))], [False] * 2)   # and its keys are judged
        with mock.patch.object(A, "tsa_signer_certificate_absent", wraps=A.tsa_signer_certificate_absent) as absent:
            self.tsa(good[:1], b"\n" * (1 << 20) + pem(good_root))
        self.assertEqual(absent.call_count, 1)   # and the signer is looked for in it
        with mock.patch.object(A, "MAX_ANCHORS_BYTES", 2048), mock.patch.object(A, "_run_openssl", wraps=A._run_openssl) as ran:
            large = pem(root) + b"\n" * 2048
            self.assertEqual(self.x5c([leaf, sub], large), (False, None))
            self.assertEqual(self.tsa(replies, large), [(False, "the file of trust anchors is not read: file too large")] * 2)
            self.assertEqual(self.tsa(good, pem(good_root) + b"\n" * 2048), [(False, "the file of trust anchors is not read: file too large")] * 2)
            self.assertEqual(A.key_id_token_problem(replies[1], DIGEST, self.j("anchors.pem"), 0, self.d, OPENSSL),
                             "the file of trust anchors is not read: file too large")
            with self.assertRaisesRegex(ValueError, "over 2048 bytes is not read"):
                A.verify_evidence(self.j("no-pack.json"), tsa_cert=self.j("anchors.pem"))
            with self.assertRaisesRegex(ValueError, "over 2048 bytes is not read"):
                A.verify_evidence(self.j("no-pack.json"), trust_anchor=self.j("anchors.pem"))
            others = [(self.d, "not a regular file"), (os.devnull, "not a regular file"), (self.j("none.pem"), "FileNotFoundError")]
            if hasattr(os, "mkfifo"):
                os.mkfifo(self.j("fifo"))
                others.append((self.j("fifo"), "not a regular file"))
            for path, why in others:
                with self.subTest(why=why, path=os.path.basename(path)):
                    got = A._verify_rfc3161(base64.b64encode(good[0]).decode(), DIGEST, tsa_cert=path)
                    self.assertEqual((got["tsa_verified"], got["tsa_note"]), (False, "the file of trust anchors is not read: " + why))
                    self.assertIs(A._verify_x5c_chain([base64.b64encode(der(leaf)).decode()], path), False)
                    self.assertEqual(A.key_id_token_problem(good[1], DIGEST, path, 0, self.d, OPENSSL),
                                     "the file of trust anchors is not read: " + why)
            self.assertEqual(ran.call_count, 0)   # openssl was given none of them

    def test_openssl_not_run_on_the_file_of_anchors_is_a_check_not_run(self):
        """1.16.0: the file holds a key not admitted and openssl, which lists its certificates, does not run: no answer on
        the file, so no answer on the token (not a refusal, not the file as given)"""
        root, sub, tsa = self.chain()
        replies = self.tokens(tsa, [sub])
        both = pem(root, cert("other", "other", "secp256k1", "secp256k1", "ca"))
        self.assertEqual(self.tsa(replies, both), [(True, None)] * 2)   # the control
        A._ANCHORS_KEPT.clear()
        with mock.patch.object(A, "_file_certificates", side_effect=A.Ap2WriteError("cannot run openssl here")):
            for verified, note in self.tsa(replies, both):
                self.assertIsNone(verified)
                self.assertIn("check not run here", note)
            self.assertEqual(A._admitted_anchors(OPENSSL, self.j("none.pem"), TODAY, self.d), (None, ["not_read"]))
        A._ANCHORS_KEPT.clear()

    def test_the_command_line_names_a_file_of_anchors_over_the_bound(self):
        """1.16.0: exit 2 with the reason, before the pack is judged, in the three commands that take the file"""
        self.assertEqual(A.MAX_ANCHORS_BYTES, 64 << 20)
        big = self.put("big.pem", pem(cert("root", "root", "p256", "p256", "ca")))
        with open(big, "ab") as f:
            f.truncate(A.MAX_ANCHORS_BYTES + 1)   # a hole on the systems that have them; NULs to the reader
        pack = os.path.join(ROOT, "spec", "vectors", "ap2", "valid_signed.json")
        for argv in (["verify", pack, "--tsa-cert", big], ["verify", pack, "--trust-anchor", big],
                     ["restriction", pack, "--tsa-cert", big], ["payments", pack, "--tsa-cert", big]):
            with self.subTest(argv[0], flag=argv[2]):
                r = subprocess.run([sys.executable, os.path.join(ROOT, "ap2_evidence.py")] + argv, capture_output=True, text=True,
                                   encoding="utf-8", timeout=120)
                self.assertEqual((r.returncode, r.stdout), (2, ""), r.stderr[-300:])
                self.assertIn("(over 64 MiB)", r.stderr)
                self.assertNotIn("Traceback", r.stderr)
        node = shutil.which("node")
        if node:   # the second verifier: the same usage error (it took the file up to this release)
            js = [node, os.path.join(ROOT, "verifiers", "js", "ap2-verify.mjs"), pack, "--tsa-cert"]
            r = subprocess.run(js + [big], capture_output=True, text=True, encoding="utf-8", timeout=120)
            self.assertEqual((r.returncode, r.stdout), (2, ""), r.stderr[-300:])
            with open(big, "ab") as f:
                f.truncate(A.MAX_ANCHORS_BYTES)
            self.assertEqual(subprocess.run(js + [big], capture_output=True, timeout=120).returncode, 0)   # the bound itself is read
            self.assertEqual(subprocess.run([sys.executable, os.path.join(ROOT, "ap2_evidence.py"), "verify", pack, "--tsa-cert", big],
                                            capture_output=True, timeout=120).returncode, 0)

    def test_a_file_of_anchors_that_grows_after_the_command_line_looked(self):
        """1.16.0 (NEMESIS 2026-12-30): the command line looks at the file, and the check reads it afterwards. Grown past the
        bound in between, `verify` ended with a traceback and exit 1, the exit of a pack that is not valid: exit 2, as
        `restriction` and `payments` gave already."""
        pack = os.path.join(ROOT, "spec", "vectors", "ap2", "valid_signed.json")
        looked = A._holds_pem_certificate

        def grows(path):
            held = looked(path)
            with open(path, "ab") as f:
                f.truncate(A.MAX_ANCHORS_BYTES + 1)
            return held
        for n, argv in enumerate((["verify", pack, "--tsa-cert"], ["verify", pack, "--trust-anchor"], ["restriction", pack, "--tsa-cert"],
                                  ["payments", pack, "--tsa-cert"])):
            with self.subTest(argv[0], flag=argv[2]):
                grown = self.put("grown%d.pem" % n, pem(cert("root", "root", "p256", "p256", "ca")))
                err, out = io.StringIO(), io.StringIO()
                with mock.patch.object(A, "MAX_ANCHORS_BYTES", 4096), mock.patch.object(A, "_holds_pem_certificate", grows), \
                        contextlib.redirect_stderr(err), contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ended:
                    A.main(argv + [grown])
                self.assertEqual((ended.exception.code, out.getvalue()), (2, ""), err.getvalue()[-300:])
                self.assertIn("a file of trust anchors over", err.getvalue())


if __name__ == "__main__":
    unittest.main()
