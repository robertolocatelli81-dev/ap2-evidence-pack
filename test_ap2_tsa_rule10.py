#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.16.0, SPEC §3.2: what a good signature and a good path do not say of a time-stamp token, rule 10 of the common core
(omega-nucleo-comune, README): the form of genTime, a critical extension, the certificates the token
names. 1.17.0: a certificate the check does not need, malformed or not. Tokens signed here with the key of a test TSA by `openssl dgst`, in both forms of `sid`; every fault alone and with
each of the others. The bench is that of omega-evidence's tests/test_tsa_rule10_20261229.py, by the same author."""
import base64
import hashlib
import itertools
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

EXE = shutil.which("openssl")
DIGEST = hashlib.sha256(b"an evidence pack manifest").digest()
tlv = A._ski_tlv
SHA256 = tlv(0x30, bytes.fromhex("0609608648016503040201"))
CNF = ("[ req ]\ndistinguished_name = dn\n[ dn ]\n[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\n"
       "subjectKeyIdentifier = hash\n[ tsa ]\nextendedKeyUsage = critical,timeStamping\nsubjectKeyIdentifier = hash\n")


def oid(hexed):
    return tlv(0x06, bytes.fromhex(hexed))


def extension(kind, critical=b"\x01\x01\xff"):
    return tlv(0xA1, tlv(0x30, oid(kind) + critical + tlv(0x04, b"\x05\x00")))


@unittest.skipUnless(EXE, "openssl not on PATH")
class Rule10(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.d, True)
        with open(cls.p("c.cnf"), "w", encoding="ascii") as f:
            f.write(CNF)
        cls.der = {}
        for name, cn, kind, by, key in (("root", "root", "ca", None, "root"), ("sub", "sub", "ca", "root", "sub"),
                                        ("twin", "sub", "ca", "root", "sub"), ("tsa", "tsa", "tsa", "sub", "tsa"),
                                        ("root2", "root2", "ca", None, "root2"), ("cross", "root", "ca", "root2", "root"),
                                        ("stranger", "stranger", "ca", "root2", "stranger")):
            if not os.path.exists(cls.p(key + ".key")):
                cls.run_("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", cls.p(key + ".key"))
            cls.run_("req", "-new", "-key", cls.p(key + ".key"), "-subj", "/CN=" + cn, "-config", cls.p("c.cnf"), "-out", cls.p("r.csr"))
            signer = ["-CA", cls.p(by + ".crt"), "-CAkey", cls.p(by + ".key")] if by else ["-signkey", cls.p(key + ".key")]
            cls.run_("x509", "-req", "-in", cls.p("r.csr"), *signer, "-set_serial", str(10 + len(cls.der)), "-days", "2", "-sha256",
                     "-extfile", cls.p("c.cnf"), "-extensions", kind, "-out", cls.p(name + ".crt"))
            with open(cls.p(name + ".crt"), "rb") as f:
                cls.der[name] = base64.b64decode(b"".join(f.read().split(b"-----")[2].split()))
        cls.now = time.strftime("%Y%m%d%H%M%SZ", time.gmtime()).encode()   # after the certificates: they are valid at it

    @classmethod
    def p(cls, name):
        return os.path.join(cls.d, name)

    @staticmethod
    def run_(*a, **k):
        return subprocess.run([EXE, *a], check=True, capture_output=True, timeout=60, **k).stdout

    def token(self, when=None, ext=b"", names=("tsa",), certs=("tsa", "sub"), key_id=False, more=b""):
        tst = tlv(0x30, b"\x02\x01\x01" + oid("2a0304") + tlv(0x30, SHA256 + tlv(0x04, DIGEST)) + b"\x02\x01\x07"
                  + tlv(0x18, self.now if when is None else when) + ext)
        ids = b"".join(tlv(0x30, tlv(0x04, hashlib.sha256(self.der[n]).digest())) for n in names)
        attrs = b"".join(sorted(tlv(0x30, oid(k) + tlv(0x31, v)) for k, v in (
            ("2a864886f70d010903", oid("2a864886f70d0109100104")), ("2a864886f70d010904", tlv(0x04, hashlib.sha256(tst).digest())),
            ("2a864886f70d010910022f", tlv(0x30, tlv(0x30, ids))))))
        signature = self.run_("dgst", "-sha256", "-sign", self.p("tsa.key"), input=tlv(0x31, attrs))
        tbs = A._ski_items(A._ski_items(A._ski_one(self.der["tsa"], "c", 0x30), "c")[0][1], "t")
        sid = (b"\x02\x01\x03" + tlv(0x80, hashlib.sha1(A._ski_items(tbs[6][1], "k")[1][1][1:]).digest()) if key_id else   # nosec B324 - RFC 5280 4.2.1.2 (1)
               b"\x02\x01\x01" + tlv(0x30, tlv(0x30, tbs[3][1]) + tlv(0x02, tbs[1][1])))
        signer = tlv(0x30, sid + SHA256 + tlv(0xA0, attrs) + tlv(0x30, oid("2a8648ce3d040302")) + tlv(0x04, signature))
        sd = tlv(0x30, b"\x02\x01\x03" + tlv(0x31, SHA256) + tlv(0x30, oid("2a864886f70d0109100104") + tlv(0xA0, tlv(0x04, tst)))
                 + tlv(0xA0, b"".join(self.der[c] for c in certs) + more) + tlv(0x31, signer))
        return tlv(0x30, b"\x30\x03\x02\x01\x00" + tlv(0x30, oid("2a864886f70d010702") + tlv(0xA0, sd)))

    def ask(self, anchors=("root",), **token):
        """(tsa_verified, the notes) for the two forms of sid: one answer, or the test fails"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(b"".join(A._ski_pem(self.der[a]) for a in anchors))
        got = [self.verify(self.token(key_id=k, **token)) for k in (False, True)]
        self.assertEqual(got[0]["tsa_verified"], got[1]["tsa_verified"], got)
        for r in got:
            self.assertIs(r["verified"], True)   # the binding, a field of its own
            self.assertEqual(r["tsa_verified"], "tsa_note" not in r, r)
        return got[0]["tsa_verified"], [r.get("tsa_note") for r in got]

    def verify(self, reply):
        return A._verify_rfc3161(base64.b64encode(reply).decode(), DIGEST.hex(), tsa_cert=self.p("roots.pem"))

    QC = "2b06010505070103"   # qcStatements, ETSI EN 319 422 9.1

    def test_good_tokens(self):
        for token in ({}, {"when": self.now[:-1] + b".5Z"}, {"ext": extension("2a0305", b"")}, {"ext": extension(self.QC, b"")},
                      {"ext": extension("2a0305", b"\x01\x01\x00")}, {"ext": extension(self.QC, b"\x01\x01\x00")}):
            with self.subTest(sorted(token)):
                self.assertIs(self.ask(**token)[0], True)

    def test_an_extension_out_of_form_or_critical(self):
        for kind in ("2a0305", self.QC):
            for critical in (b"\x01\x01\xff", b"\x01\x01\x01", b"\x01\x00", b"\x01\x02\xff\xff", b"\x02\x01\xff",
                             b"\x01\x01\x00" * 2):
                with self.subTest(kind=kind, critical=critical):
                    self.assertIs(self.ask(ext=extension(kind, critical))[0], False)
        for member in (b"\x01\x01\x01", b"\x01\x00", b"\x02\x00", b"\x02\x02\x00\x01", b"\x02\x02\xff\xff"):   # ordering, nonce
            with self.subTest(member):
                self.assertIs(self.ask(ext=member)[0], False)
        self.assertIs(self.ask(ext=b"\x01\x01\xff\x02\x02\x00\x80")[0], True)

    def test_each_form_of_the_time(self):
        n = self.now
        for when in (n[:-3] + b"Z", n[:-5] + b"Z", n[:-1], n[:-1] + b"+0000", n[:-1] + b"+0100", n[:-1] + b",5Z", n[:-1] + b".Z",
                     n[:-1] + b".50Z", n[:4] + b"1301000000Z", n[:8] + b"240000Z", n[:-3] + b"60Z", n[:-1] + b"z", n + b" ", b"", b"now"):
            with self.subTest(when):
                self.assertIs(self.ask(when=when)[0], False)

    def test_the_certificates_named(self):
        both = ("tsa", "sub", "twin")
        for names, certs, anchors, want in (
                (("sub",), ("tsa", "sub"), ("root",), True), (("sub", "root"), ("tsa", "sub"), ("root",), True),
                (("root", "sub"), ("tsa", "sub", "root"), ("root",), True), (("sub",), both, ("root",), True),
                (("twin",), both, ("root",), True), (("sub", "twin"), both, ("root",), False),
                (("sub", "cross"), ("tsa", "sub", "cross"), ("root", "root2"), True),
                (("sub", "cross"), ("tsa", "sub", "cross"), ("root",), False),
                (("stranger",), ("tsa", "sub", "stranger"), ("root",), False), (("root",), ("tsa", "sub"), ("root",), False),
                (("sub", "stranger"), ("tsa", "sub"), ("root",), False),
                (("sub", "stranger"), ("tsa", "sub", "stranger"), ("root", "root2"), False)):
            for order in itertools.permutations(certs):   # openssl's answer can depend on it
                with self.subTest(names, certs=order, anchors=anchors):
                    self.assertIs(self.ask(names=("tsa",) + names, certs=order, anchors=anchors)[0], want)

    def test_each_fault_and_every_pair(self):
        faults = {"genTime": {"when": self.now[:-3] + b"Z"}, "critical extension": {"ext": extension("2a0305")},
                  "names": {"names": ("tsa", "sub", "stranger")}}
        for n in (1, 2, 3):
            for some in itertools.combinations(faults, n):
                with self.subTest(some):
                    ok, why = self.ask(**{k: v for f in some for k, v in faults[f].items()})
                    self.assertIs(ok, False)
                    if some == ("critical extension",):
                        self.assertEqual(set(why), {"the token has a critical extension"})

    def test_a_time_not_read_is_never_the_current_time(self):
        """1.15.1: a time before the certificates began, refused in its form and taken without its seconds"""
        for when in (b"20200101000000Z", b"202001010000Z", b"20200101000000", b""):
            with self.subTest(when):
                ok, notes = self.ask(when=when)
                self.assertIs(ok, False)
                if when[-1:] != b"Z" or len(when) != 15:   # the time is not read: no certificate is judged
                    self.assertTrue(all(n.startswith("genTime is absent") for n in notes), notes)

    def test_a_status_that_is_not_granted_holds_no_token(self):
        """1.16.0 (RFC 3161 §2.4.2): up to 1.15.1 a valid token beside a status of rejection was tsa_verified true"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(A._ski_pem(self.der["root"]))
        for status, want in ((b"\x00", True), (b"\x01", True), (b"\x02", False), (b"\x05", False)):
            for key_id in (False, True):
                with self.subTest(status=status, key_id=key_id):
                    reply = self.token(key_id=key_id)
                    at = reply.index(b"\x30\x03\x02\x01\x00")
                    r = self.verify(reply[:at + 4] + status + reply[at + 5:])
                    self.assertEqual((r["tsa_verified"], r["verified"]), (want, want), r)
                    if not want:
                        self.assertEqual(r["tsa_note"], "the status of the response is not granted: it holds no token (RFC 3161 §2.4.2)")

    def test_trust_settings_are_not_given_to_the_core(self):
        """a token refused under a file in openssl's TRUSTED CERTIFICATE form stays refused: the core, which does not read
        trust settings, is not asked; under CERTIFICATE blocks it is"""
        for trusted, asked in ((False, True), (True, False)):
            with open(self.p("roots.pem"), "wb") as f:
                f.write(A._ski_pem(self.der["root2"]))   # not the root of the token
            if trusted:
                self.run_("x509", "-in", self.p("roots.pem"), "-trustout", "-addtrust", "timeStamping", "-out", self.p("t.pem"))
                os.replace(self.p("t.pem"), self.p("roots.pem"))
            for key_id in (False, True):
                with self.subTest(trusted=trusted, key_id=key_id):
                    with mock.patch.object(A._nucleo_rfc3161, "token_check", wraps=A._nucleo_rfc3161.token_check) as core:
                        self.assertIs(self.verify(self.token(key_id=key_id))["tsa_verified"], False)
                    self.assertEqual(core.call_count > 0, asked)

    def unneeded(self):
        """certificates of no path to the TSA, made for the test, (well-formed, malformed): with a key admitted and with one that
        is not"""
        if not os.path.exists(self.p("weak.der")):
            self.run_("req", "-x509", "-newkey", "rsa:1024", "-nodes", "-keyout", self.p("weak.key"), "-subj", "/CN=weak", "-days", "2",
                      "-config", self.p("c.cnf"), "-extensions", "ca", "-outform", "DER", "-out", self.p("weak.der"))
        with open(self.p("weak.der"), "rb") as f:
            weak = f.read()
        good, bad = {"admitted": self.der["stranger"], "weak": weak}, {}
        for name, cert in good.items():
            body, algorithm, signature = A._ski_items(A._ski_one(cert, "c", 0x30), "c")
            tbs = A._ski_items(body[1], "t")
            self.assertEqual([t for t, _ in tbs[:7]], [0xA0, 0x02, 0x30, 0x30, 0x30, 0x30, 0x30])

            def made(changed, tag=0x30, end=b""):
                fields = b"".join(tlv(*changed.get(i, f)) for i, f in enumerate(tbs))
                return tlv(0x30, tlv(tag, fields) + tlv(*algorithm) + tlv(*signature) + end)
            self.assertEqual(made({}), cert)
            bad.update({(name, "tbs is a SET"): made({}, 0x31), (name, "a member too many"): made({}, end=b"\x05\x00"),
                        (name, "no dates"): made({4: (0x30, b"")}), (name, "a serial number of no octets"): made({1: (2, b"")}),
                        (name, "a key without its bits"): made({6: (0x30, A._ski_items(tbs[6][1], "k")[0][1])}),
                        (name, "a SET"): b"\x31" + cert[1:], (name, "another choice"): b"\xa4" + cert[1:]})
        bad.update({"empty": b"\x30\x00", "NULL": b"\x05\x00"})
        # RFC 5652 10.2.2: an attribute certificate may be there; openssl cms takes it as a SEQUENCE, and does not read inside
        return {**good, "attribute certificate": tlv(0xA2, b"\x05\x00")}, bad

    MALFORMED = "a certificate the token carries is malformed; the check does not need it and the signature of the TSA does not cover it"

    def test_a_certificate_more_than_needed(self):
        good = self.unneeded()[0]
        for name, cert in good.items():
            for more in (cert, cert * 2, cert + good["weak"]):
                with self.subTest(name):
                    self.assertIs(self.ask(more=more)[0], True)

    def test_a_malformed_certificate_not_needed(self):
        good, bad = self.unneeded()
        twice = [(n, bad[n]) for n in (("weak", "no dates"), ("admitted", "no dates"))]
        for (name, cert), (other, beside) in itertools.product(bad.items(), [("nothing", b""), *good.items(), *twice]):
            with self.subTest(name=name, beside=other):
                taken, why = self.ask(more=cert + beside)
                self.assertEqual((taken, why[0]), (False, self.MALFORMED))
                if why[1] != self.MALFORMED:   # by key identifier openssl was given an admitted one, and said so in its own words
                    self.assertIn("admitted", (name[0], other[0]))
                    self.assertIn(":asn1 encoding routines:", why[1])

    def test_a_malformed_certificate_and_another_fault(self):
        """every other fault with a malformed certificate beside: still refused, and for the fault that was there"""
        cert = self.unneeded()[1]["weak", "no dates"]
        for fault in ({"when": self.now[:-3] + b"Z"}, {"ext": extension("2a0305")}, {"names": ("tsa", "sub", "stranger")},
                      {"anchors": ("root2",)}):
            for more in (b"", cert):
                with self.subTest(fault, more=bool(more)):
                    ok, why = self.ask(more=more, **fault)
                    self.assertIs(ok, False)
                    self.assertNotIn(self.MALFORMED, why)

    def test_a_malformed_status(self):
        """the status is under no signature and openssl ts reads it for one form of sid alone: the same answer for both, that of openssl"""
        text, bits = tlv(0x30, tlv(0x0C, b"ok")), b"\x03\x02\x00\x01"
        with open(self.p("roots.pem"), "wb") as f:
            f.write(A._ski_pem(self.der["root"]))
        for more, want in ((b"", True), (text, True), (tlv(0x30, tlv(0x0C, b"a") * 2), True), (bits, True), (text + bits, True), (b"\x03\x02\x07\x80", True), (b"\x30\x00", True),
                           (tlv(0x30, b"\x05\x00"), False), (tlv(0x30, tlv(0x0C, b"a") + b"\x05\x00"), False), (tlv(0x30, b"\x0c\x05a"), False),
                           (b"\x05\x00", False), (bits + text, False), (text * 2, False), (bits * 2, False), (text + bits + b"\x05\x00", False),
                           (b"\x03\x00", False), (b"\x03\x02\x08\x01", False), (b"\x0c\x01a", False), (b"\x04\x02\x00\x01", False), (b"\x30", False)):
            for key_id in (False, True):
                _, token = A._ski_items(A._ski_one(self.token(key_id=key_id), "r", 0x30), "r")
                reply = tlv(0x30, tlv(0x30, b"\x02\x01\x00" + more) + tlv(*token))
                with self.subTest(more=more, key_id=key_id):
                    r = self.verify(reply)
                    self.assertIs(r["tsa_verified"], want, r)
                    if not want and more not in (b"\x30", tlv(0x30, b"\x0c\x05a")):   # not DER: refused before, in other words
                        self.assertEqual(r["tsa_note"], A._CORE_NOTE["status"])
                    if not key_id:
                        with open(self.p("reply"), "wb") as f:
                            f.write(reply)
                        o = subprocess.run([EXE, "ts", "-verify", "-digest", DIGEST.hex(), "-in", self.p("reply"), "-CAfile", self.p("roots.pem")],
                                           capture_output=True, timeout=60)
                        self.assertIs(b"Verification: OK" in o.stdout + o.stderr, want, o)

    def test_a_signature_that_is_not_the_tsa_s(self):
        """the certificates are under no signature, the rest is: one changed bit in serialNumber, genTime or the signature, alone
        and with a certificate more (well formed, malformed), is refused, in both forms of sid"""
        good, bad = self.unneeded()
        with open(self.p("roots.pem"), "wb") as f:
            f.write(A._ski_pem(self.der["root"]))
        for key_id, more in itertools.product((False, True), (b"", good["weak"], bad["weak", "no dates"])):
            reply = self.token(key_id=key_id, more=more)
            times = reply.index(tlv(0x18, self.now))
            for part, at in (("serialNumber", times - 1), ("genTime", times + len(self.now)), ("signature", len(reply) - 1)):
                forged = reply[:at] + bytes([reply[at] ^ 1]) + reply[at + 1:]
                with self.subTest(key_id=key_id, more=len(more), part=part):
                    r = self.verify(forged)
                    self.assertEqual((r["verified"], r["tsa_verified"]), (True, False), r)
                    self.assertNotEqual(r["tsa_note"], self.MALFORMED)

    def test_a_token_not_read_whole_for_another_reason_is_a_check_not_run(self):
        """`openssl cms` is exit 2 also when it cannot open its file, and the folder may be full: no refusal of the token"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(A._ski_pem(self.der["root"]))
        real_run, real_open = subprocess.run, open

        def cannot_open(cmd, *a, **k):
            if "-cmsout" in cmd:
                seen.append(cmd)
                cmd = [*cmd[:-1], self.p("no such file")]
            return real_run(cmd, *a, **k)

        def no_answer(cmd, *a, **k):
            if "-cmsout" in cmd:
                seen.append(cmd)
                raise subprocess.TimeoutExpired(cmd, 1)
            return real_run(cmd, *a, **k)

        def full(path, mode="r", *a, **k):
            if "whole" in os.path.basename(str(path)) and "w" in mode:
                seen.append(path)
                raise OSError(28, "No space left on device")
            return real_open(path, mode, *a, **k)
        for what, patch, why in (("not opened", mock.patch.object(subprocess, "run", cannot_open), "cannot run openssl here"),
                                 ("no answer", mock.patch.object(subprocess, "run", no_answer), "cannot run openssl here: no answer within"),
                                 ("full", mock.patch("builtins.open", full), "cannot write a temporary file for openssl")):
            for key_id in (False, True):
                seen = []
                reply = self.token(key_id=key_id)
                with self.subTest(what, key_id=key_id):
                    with patch:
                        r = self.verify(reply)
                    self.assertEqual(len(seen), 1)
                    self.assertEqual((r["tsa_verified"], "_not_run" in r), (None, True), r)
                    self.assertTrue(r["tsa_note"].startswith("check not run here: " + why), r)
                    self.assertIs(self.verify(reply)["tsa_verified"], True)

    def test_a_core_without_an_answer_is_a_check_not_run(self):
        """for a token refused so far the core is asked: no answer from it is not a refusal"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(A._ski_pem(self.der["root2"]))
        self.assertIs(self.verify(self.token())["tsa_verified"], False)
        with mock.patch.object(A._nucleo_rfc3161, "token_check", return_value=lambda *a: ("not_established", "not_run")):
            r = self.verify(self.token())
        self.assertEqual((r["tsa_verified"], "_not_run" in r), (None, True))


if __name__ == "__main__":
    unittest.main()
