#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.13.0, SPEC §3.2: the token's own signature. `-auth_level 1` looks at the certificates of the chain, not at the digest
the TSA signed the token with (SignerInfo digestAlgorithm, RFC 5652 §5.3): on 1.12.0 a token signed over SHA-1 or MD5
under a SHA-256 chain was `tsa_verified: true`, and so was one whose digestAlgorithm names SHA-1 or MD5 as
sha1WithRSAEncryption / md5WithRSAEncryption (OpenSSL 3.0.22, 2026-12-17). Both forms of `sid` are covered: the
issuerAndSerialNumber form (`openssl ts -verify`) and the subjectKeyIdentifier form (`key_id_token_problem`)."""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ap2_evidence as A  # noqa: E402

OPENSSL = shutil.which("openssl")
DIGEST = hashlib.sha256(b"a payment ledger head").hexdigest()
TSTINFO = "1.2.840.113549.1.9.16.1.4"
EXT = ("[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\nsubjectKeyIdentifier = hash\n"
       "[ tsa ]\nextendedKeyUsage = critical,timeStamping\nbasicConstraints = CA:FALSE\nsubjectKeyIdentifier = hash\n")
SHA1, MD5 = "2b0e03021a", "2a864886f70d0205"
SHA1_RSA, MD5_RSA = "2a864886f70d010105", "2a864886f70d010104"   # sha1WithRSAEncryption, md5WithRSAEncryption


def reason(name):
    return "the token's signature is made over %s (SignerInfo digestAlgorithm)" % name


NOT_READ = "the token's SignerInfo is not read"
DAY = "2026-12-22"   # 1.14.0: the day the digest is judged on (rule 5 of omega-nucleo-comune 0.10.0), fixed here
NO_DAY = {5: "SHA-512/224", 7: "SHA3-224"}   # 1.14.0: admitted on no day; SHA-224 (4) before 2029-01-01


def no_day(name):
    return reason(name)[:-1] + "), admitted on no day"


def _tlv(tag, v):
    n = len(v)
    if n < 0x80:
        return bytes([tag, n]) + v
    k = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | k]) + n.to_bytes(k, "big") + v


def _items(b):
    return A._ski_items(b, "test")


def _cat(els):
    return b"".join(_tlv(t, v) for t, v in els)


def _rebuild(reply, change, si_tag=0x30):
    """`reply` (a TimeStampResp) with change(signer_infos, signed_data) applied to its lists of elements; `si_tag` is
    the tag each SignerInfo is written with"""
    kids = _items(_items(reply)[0][1])
    ci = _items(kids[1][1])
    sd = _items(_items(ci[1][1])[0][1])
    sis = [_items(v) for _t, v in _items(sd[-1][1])]
    change(sis, sd)
    sd[-1] = (0x31, b"".join(_tlv(si_tag, _cat(si)) for si in sis))
    return _tlv(0x30, _cat(kids[:1]) + _tlv(0x30, _cat(ci[:1]) + _tlv(0xA0, _tlv(0x30, _cat(sd)))))


def with_digest_oid(reply, oid_hex, which=0):
    """the digest of SignerInfo `which` (and of digestAlgorithms) written as `oid_hex`; nothing else changes"""
    def change(sis, sd):
        alg = _tlv(0x06, bytes.fromhex(oid_hex)) + _cat(_items(sis[which][2][1])[1:])
        sis[which][2] = (0x30, alg)
        sd[1] = (0x31, _tlv(0x30, alg))
    return _rebuild(reply, change)


def digest_oid(reply):
    sd = _items(_items(_items(_items(_items(reply)[0][1])[1][1])[1][1])[0][1])
    return _items(_items(_items(sd[-1][1])[0][1])[2][1])[0][1].hex()


@unittest.skipUnless(OPENSSL, "openssl not on PATH")
class TokenDigest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.mkdtemp()
        with open(cls.p("ext.cnf"), "w", encoding="utf-8") as fh:
            fh.write(EXT)
        for name, cn, ext, by in (("root", "r", "ca", None), ("tsa", "t", "tsa", "root")):
            cls.run_("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", cls.p(name + ".key"))
            cls.run_("req", "-new", "-key", cls.p(name + ".key"), "-subj", "/CN=" + cn, "-out", cls.p(name + ".csr"))
            signer = ["-CA", cls.p(by + ".crt"), "-CAkey", cls.p(by + ".key")] if by else ["-signkey", cls.p(name + ".key")]
            cls.run_("x509", "-req", "-in", cls.p(name + ".csr"), *signer, "-set_serial", "9", "-sha256", "-days", "2",
                     "-extfile", cls.p("ext.cnf"), "-extensions", ext, "-out", cls.p(name + ".crt"))
        cls.run_("ts", "-query", "-digest", DIGEST, "-sha256", "-cert", "-out", cls.p("q.tsq"))
        cls.replies = {}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    @classmethod
    def p(cls, n):
        return os.path.join(cls.td, n)

    @staticmethod
    def run_(*a):
        return subprocess.run([OPENSSL] + list(a), check=True, capture_output=True, timeout=120)

    def reply(self, md):
        """a TimeStampResp of `openssl ts -reply`, its SignerInfo named by issuerAndSerialNumber, signed over `md`"""
        if md not in self.replies:
            c = {n: self.p(n).replace(os.sep, "/") for n in ("serial", "tsa.crt", "tsa.key")}   # openssl: \\ is an escape
            with open(self.p("serial"), "w", encoding="utf-8") as fh:
                fh.write("01\n")
            with open(self.p("tsa.cnf"), "w", encoding="utf-8") as fh:
                fh.write("[ t1 ]\nserial = %s\ncrypto_device = builtin\nsigner_cert = %s\nsigner_key = %s\n"
                         "signer_digest = %s\ndefault_policy = 1.2.3.4.1\ndigests = sha256\ness_cert_id_alg = sha256\n"
                         % (c["serial"], c["tsa.crt"], c["tsa.key"], md))
            out = self.p("r_%s.tsr" % md)   # a name of its own: a reply that openssl did not write is not the one before
            self.run_("ts", "-reply", "-queryfile", self.p("q.tsq"), "-config", self.p("tsa.cnf"), "-section", "t1", "-out", out)
            with open(out, "rb") as fh:
                self.replies[md] = fh.read()
        return self.replies[md]

    def setUp(self):   # 1.14.0: RSA keys of 2048 bits, admitted up to 2028-12-31: the day of the check is fixed here
        day = mock.patch.object(A, "_check_day", return_value=DAY)
        day.start()
        self.addCleanup(day.stop)

    def key_id_reply(self, md):
        """the TSTInfo of the SHA-256 reply signed again by the TSA key over `md`, the signer named by subjectKeyIdentifier"""
        tok = A._ski_token(self.reply("sha256"))
        with open(self.p("in.der"), "wb") as fh:
            fh.write(tok)
        self.run_("cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in", self.p("in.der"), "-out", self.p("tst.der"))
        out = self.p("re_%s.der" % md)
        self.run_("cms", "-sign", "-binary", "-nodetach", "-econtent_type", TSTINFO, "-keyid", "-cades", "-md", md,
                  "-nosmimecap", "-signer", self.p("tsa.crt"), "-inkey", self.p("tsa.key"), "-in", self.p("tst.der"),
                  "-outform", "DER", "-out", out)
        with open(out, "rb") as fh:
            return _tlv(0x30, _tlv(0x30, b"\x02\x01\x00") + fh.read())

    def verify(self, der):
        return A._verify_rfc3161(base64.b64encode(der).decode(), DIGEST, tsa_cert=self.p("root.crt"))

    def refused(self, der, why):
        r = self.verify(der)
        self.assertEqual((r["tsa_verified"], r.get("tsa_note")), (False, why))
        self.assertIs(r["verified"], True)   # the binding (§3.2) is another fact, unchanged

    def test_sha2_verifies(self):
        """positive control: the same chain and TSA, over SHA-256, SHA-384 and SHA-512, in both forms of sid"""
        for md in ("sha256", "sha384", "sha512", "sha3-256"):
            self.assertIs(self.verify(self.reply(md))["tsa_verified"], True, md)
            self.assertIs(A.signer_named_by_key_id(self.key_id_reply(md)), True)
            self.assertIs(self.verify(self.key_id_reply(md))["tsa_verified"], True, md)

    def test_sha1_and_md5_signed(self):
        """tokens openssl signed over SHA-1 and MD5. Where the openssl here does not write that digest in the token there
        is nothing to refuse (on 2026-12-17 OpenSSL 4.1.0 on Windows gave such a token for sha1): the name alone is in
        the next test, on every openssl"""
        for md, name, oid in (("sha1", "SHA-1", SHA1), ("md5", "MD5", MD5)):
            with self.subTest(md):
                try:
                    der = self.reply(md)
                except subprocess.CalledProcessError:
                    self.skipTest("openssl here does not sign a token over %s" % name)
                if digest_oid(der) != oid:
                    self.skipTest("openssl here did not sign the token over %s" % name)
                self.refused(der, reason(name))

    def test_sha1_signed_key_id_form(self):
        """the subjectKeyIdentifier form: key_id_token_problem gives the reason before `openssl cms -verify`"""
        try:
            der = self.key_id_reply("sha1")
        except subprocess.CalledProcessError:
            self.skipTest("openssl here does not sign over SHA-1")
        if digest_oid(der) != SHA1:
            self.skipTest("openssl here did not sign the token over SHA-1")
        self.refused(der, reason("SHA-1"))
        d = tempfile.mkdtemp(dir=self.td)
        self.assertEqual(A.key_id_token_problem(der, DIGEST, self.p("root.crt"), __import__("time").time(), d), reason("SHA-1"))

    def test_named_only(self):
        """the same answer where openssl does not sign over SHA-1 or MD5: the name alone, in a SHA-256 token, both forms"""
        for base in (self.reply("sha256"), self.key_id_reply("sha256")):
            for oid, name in ((SHA1, "SHA-1"), (MD5, "MD5"), ("2a864886f70d0202", "MD2"), ("2a864886f70d0204", "MD4")):
                self.refused(with_digest_oid(base, oid), reason(name))
            self.refused(with_digest_oid(base, "2b0e03021d"), reason("the algorithm 1.3.14.3.2.29"))   # sha1WithRSASignature
        # key_id_token_problem asked directly, on every openssl (the test above is skipped where openssl does not sign over SHA-1)
        d = tempfile.mkdtemp(dir=self.td)
        for oid, name in ((SHA1, "SHA-1"), (MD5, "MD5"), (SHA1_RSA, "the algorithm 1.2.840.113549.1.1.5")):
            self.assertEqual(A.key_id_token_problem(with_digest_oid(self.key_id_reply("sha256"), oid), DIGEST, self.p("root.crt"),
                                                    time.time(), d), reason(name))
        self.assertIsNone(A.key_id_token_problem(self.key_id_reply("sha256"), DIGEST, self.p("root.crt"), time.time(), d))
        with mock.patch.object(A, "_which_absolute", return_value=None):   # this form too is read before openssl is looked for
            self.refused(with_digest_oid(self.key_id_reply("sha256"), SHA1), reason("SHA-1"))

    def test_signature_algorithm_written_as_the_digest(self):
        """openssl reads sha1WithRSAEncryption there as SHA-1 and md5WithRSAEncryption as MD5, and verified the token"""
        for md, oid, dotted in (("sha1", SHA1_RSA, "1.2.840.113549.1.1.5"), ("md5", MD5_RSA, "1.2.840.113549.1.1.4"),
                                ("sha256", "2a864886f70d01010b", "1.2.840.113549.1.1.11")):   # sha256WithRSAEncryption: not in the list either
            try:
                der = self.reply(md)
            except subprocess.CalledProcessError:
                der = self.reply("sha256")
            self.refused(with_digest_oid(der, oid), reason("the algorithm " + dotted))

    def test_every_signer_info(self):
        """a second SignerInfo over SHA-1 behind a SHA-256 one: every SignerInfo is read"""
        def twice(sis, sd):
            sis.append(list(sis[0]))
        two = _rebuild(self.reply("sha256"), twice)
        self.refused(with_digest_oid(two, SHA1, which=1), reason("SHA-1"))

    def test_signer_info_not_read(self):
        """a reply that is not DER as a whole, a digest identifier not in its shortest form, a digestAlgorithm that is
        not an OID: refused with the reason, never passed to openssl"""
        base = self.reply("sha256")
        self.refused(base + b"\x00", NOT_READ)                                            # a byte after the reply
        self.refused(with_digest_oid(base, "6080864801650304" + "0201"), NOT_READ)       # 2.16.840.1.101.3.4.2.1, a 0x80 pad
        self.refused(with_digest_oid(base, "608648016503040281"), NOT_READ)              # its last arc not ended
        self.refused(_rebuild(base, lambda sis, sd: sis[0].__setitem__(2, (0x30, _tlv(0x05, b"")))), NOT_READ)
        self.refused(_rebuild(base, lambda sis, sd: sis.clear()), NOT_READ)                # no SignerInfo at all
        self.refused(_rebuild(base, lambda sis, sd: None, si_tag=0x31), NOT_READ)        # a SignerInfo that is not a SEQUENCE
        two = _rebuild(base, lambda sis, sd: sis.append(list(sis[0])))
        self.assertIsNone(A.weak_token_signature(two, at=DAY))                           # the twin: two SEQUENCEs are read

    def test_the_closed_list(self):
        """the ten SHA-2 and SHA-3 identifiers of 2.16.840.1.101.3.4.2 are the list; the arcs next to them are not. 1.14.0:
        SHA-512/224 and SHA3-224 are refused on every day (up to 1.13.0 they passed)"""
        base = self.reply("sha256")
        for n in range(1, 11):
            got = A.weak_token_signature(with_digest_oid(base, "6086480165030402%02x" % n), at=DAY)
            self.assertEqual(got, no_day(NO_DAY[n]) if n in NO_DAY else None, n)
        for n in (0, 11, 12, 17):   # 12: SHAKE128, 17: SHAKE128-LEN
            self.assertEqual(A.weak_token_signature(with_digest_oid(base, "6086480165030402%02x" % n), at=DAY),
                             reason("the algorithm 2.16.840.1.101.3.4.2.%d" % n))

    def test_the_digests_of_224_bits_have_a_day(self):
        """1.14.0 (SPEC §3.2, rule 5 of omega-nucleo-comune 0.10.0): SHA-224 up to 2028-12-31, SHA-512/224 and SHA3-224 on
        no day, SHA-256 on every day (the control); `at` is required, as in the core. On 1.13.0 the three passed on
        every day and `at` was not taken"""
        base = self.reply("sha256")
        sha224 = with_digest_oid(base, "608648016503040204")
        late = reason("SHA-224")[:-1] + "), admitted before 2029-01-01"
        for day, want in (("1970-01-01", None), ("2028-12-30", None), ("2028-12-31", None), ("2029-01-01", late),
                          ("2029-01-02", late), ("9999-12-31", late)):
            self.assertEqual(A.weak_token_signature(sha224, at=day), want, day)
            self.assertIsNone(A.weak_token_signature(base, at=day), day)
            for n, name in NO_DAY.items():
                self.assertEqual(A.weak_token_signature(with_digest_oid(base, "6086480165030402%02x" % n), at=day), no_day(name))
        with self.assertRaises(TypeError):
            A.weak_token_signature(base)
        for bad in ("2026-13-01", "26-12-22", "1969-12-31", ""):
            with self.assertRaises(ValueError):
                A.weak_token_signature(base, at=bad)
        # the name alone, on every openssl (OpenSSL 4.1.0 on Windows writes another digest for sha224: run 51002576656).
        # The keys here are RSA of 2048 bits, not admitted from 2029-01-01 either: the digest is judged first (SPEC §3.2),
        # and the SHA-256 token of the same path carries the reason of the key
        key = "a certificate of the path holds a key not admitted on 2029-01-01 (weak_key; SPEC §3.2, rule 6 of omega-nucleo-comune 0.10.0)"
        with mock.patch.object(A, "_check_day", return_value="2029-01-01"):
            for token, want in ((sha224, late), (with_digest_oid(self.key_id_reply("sha256"), "608648016503040204"), late),
                                (base, key), (self.key_id_reply("sha256"), key)):
                r = self.verify(token)
                self.assertEqual((r["tsa_verified"], r.get("tsa_note")), (False, want))
        # the subjectKeyIdentifier form asked directly: its `day`, else the day of the check
        d = tempfile.mkdtemp(dir=self.td)
        ski = self.key_id_reply("sha224")   # signed over SHA-224 by `openssl cms -sign -keyid -md sha224`
        self.assertEqual(digest_oid(ski), "608648016503040204")
        self.assertIsNone(A.key_id_token_problem(ski, DIGEST, self.p("root.crt"), time.time(), d, day="2028-12-31"))
        self.assertEqual(A.key_id_token_problem(ski, DIGEST, self.p("root.crt"), time.time(), d, day="2029-01-01"), late)
        with mock.patch.object(A, "_check_day", return_value="2029-01-01"):
            self.assertEqual(A.key_id_token_problem(ski, DIGEST, self.p("root.crt"), time.time(), d), late)

    def test_a_token_signed_over_sha224(self):
        """1.14.0: a token openssl signed over SHA-224 verifies up to 2028-12-31 and is refused for its digest from
        2029-01-01; skipped where the openssl here writes another digest in the token (the name alone: the test above)"""
        try:
            signed = self.reply("sha224")
        except subprocess.CalledProcessError:
            self.skipTest("openssl here does not sign a token over SHA-224")
        if digest_oid(signed) != "608648016503040204":
            self.skipTest("openssl here did not sign the token over SHA-224")
        for day, want in (("2028-12-31", (True, None)), ("2029-01-01", (False, reason("SHA-224")[:-1] + "), admitted before 2029-01-01"))):
            with mock.patch.object(A, "_check_day", return_value=day):
                r = self.verify(signed)
            self.assertEqual((r["tsa_verified"], r.get("tsa_note")), want, day)

    def test_generated(self):
        """generated: 1 to 3 SignerInfos, each with an identifier of the list, a named weak one or random arcs, against
        the rule written out here; and every single byte of the reply changed: an answer, never an exception"""
        import random
        rnd = random.Random(20261217)
        base = self.reply("sha256")

        def enc(arcs):
            out = bytes([40 * arcs[0] + arcs[1]])
            for v in arcs[2:]:
                b = [v & 0x7F]
                v >>= 7
                while v:
                    b.insert(0, 0x80 | (v & 0x7F))
                    v >>= 7
                out += bytes(b)
            return out.hex()
        names = {"1.3.14.3.2.26": "SHA-1", "1.2.840.113549.2.5": "MD5", "1.2.840.113549.2.2": "MD2", "1.2.840.113549.2.4": "MD4"}
        for _ in range(300):
            oids = []
            for _k in range(rnd.randint(1, 3)):
                pick = rnd.random()
                if pick < 0.4:
                    oids.append("2.16.840.1.101.3.4.2.%d" % rnd.randint(1, 10))
                elif pick < 0.6:
                    oids.append(rnd.choice(sorted(names)))
                else:
                    oids.append(".".join(str(a) for a in [rnd.randint(0, 2), rnd.randint(0, 39)]
                                         + [rnd.choice((0, 1, 127, 128, 16383, 16384, rnd.getrandbits(40)))
                                            for _a in range(rnd.randint(0, 6))]))

            def change(sis, sd, oids=oids):
                first = sis[0]
                sis.clear()
                for o in oids:
                    si = list(first)
                    si[2] = (0x30, _tlv(0x06, bytes.fromhex(enc([int(a) for a in o.split(".")]))))
                    sis.append(si)
            bad = [o for o in oids if not o.startswith("2.16.840.1.101.3.4.2.") or not 1 <= int(o.rsplit(".", 1)[1]) <= 10
                   or int(o.rsplit(".", 1)[1]) in NO_DAY]
            want = None if not bad else (no_day(NO_DAY[int(bad[0].rsplit(".", 1)[1])]) if bad[0].startswith("2.16.840.1.101.3.4.2.")
                                         and int(bad[0].rsplit(".", 1)[1]) in NO_DAY else reason(names.get(bad[0], "the algorithm " + bad[0])))
            self.assertEqual(A.weak_token_signature(_rebuild(base, change), at=DAY), want, oids)
        for i in range(len(base)):
            for x in (0x01, 0x80, 0xFF):
                got = A.weak_token_signature(base[:i] + bytes([base[i] ^ x]) + base[i + 1:], at=DAY)
                self.assertTrue(got is None or got.startswith("the token's "), (i, got))


class WithoutOpenssl(unittest.TestCase):
    """never skipped: the token of the vector anchor_valid.json (no openssl is needed to have a token), and openssl
    taken away from the verifier. The token's own signature is read before openssl and without it: a digest outside the
    list is `tsa_verified: false` with the reason there too; any other token stays `null` (SPEC §6.10)."""

    def setUp(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "spec", "vectors", "ap2", "anchor_valid.json"), encoding="utf-8") as fh:
            ev = json.load(fh)
        self.base, self.digest = base64.b64decode(ev["rfc3161_timestamp"]["tsr_b64"]), ev["evidence_digest_sha256"]

    def verify(self, der):
        with mock.patch.object(A, "_which_absolute", return_value=None):
            r = A._verify_rfc3161(base64.b64encode(der).decode(), self.digest, tsa_cert=os.devnull)
        self.assertIs(r["verified"], True)   # the binding, another fact
        return r["tsa_verified"], r.get("tsa_note")

    def test_the_vector_token_is_not_judged_without_openssl(self):
        """the twin that passes the new check: its digest is in the list, so without openssl nothing is said (null)"""
        self.assertIn(digest_oid(self.base), ["6086480165030402%02x" % n for n in range(1, 11)])
        self.assertIsNone(A.weak_token_signature(self.base, at=DAY))
        self.assertEqual(self.verify(self.base), (None, "openssl absent — TSA signature/chain NOT verified"))

    def test_a_named_digest_outside_the_list_is_refused_without_openssl(self):
        for oid, name in ((SHA1, "SHA-1"), (MD5, "MD5"), (SHA1_RSA, "the algorithm 1.2.840.113549.1.1.5"),
                          (MD5_RSA, "the algorithm 1.2.840.113549.1.1.4"), ("2b24030201", "the algorithm 1.3.36.3.2.1")):
            der = with_digest_oid(self.base, oid)
            self.assertEqual(A.weak_token_signature(der, at=DAY), reason(name))
            self.assertEqual(self.verify(der), (False, reason(name)))
        self.assertEqual(self.verify(self.base + b"\x00"), (False, NOT_READ))

    def test_the_copy_of_the_common_core_is_the_one_its_manifest_names(self):
        """the check is ap2_nucleo/openssl.py: a line changed in the copy changes the answer; the manifest written by
        nucleo_sync.py names every file by its SHA-256 (CI compares the copy with the tag itself)"""
        d = os.path.dirname(os.path.abspath(A._nucleo_openssl.__file__))
        self.assertEqual(os.path.basename(d), "ap2_nucleo")
        with open(os.path.join(d, "NUCLEO_MANIFEST.json"), encoding="utf-8") as fh:
            man = json.load(fh)
        self.assertEqual(man["nucleo_version"], "0.10.0")   # 1.15.0; 0.9.0: eddsa_point (NEMESIS R3)
        self.assertEqual(sorted(n for n in os.listdir(d) if n not in ("NUCLEO_MANIFEST.json", "__pycache__")), sorted(man["files"]))
        for name, want in man["files"].items():
            with open(os.path.join(d, name), "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), want, name)


if __name__ == "__main__":
    unittest.main()
