#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.11.3, SPEC §3.2 and §6 step 7: no certificate of a chain signed with MD5 or SHA-1, and the order of the certificates
of `--trust-anchor` / `--tsa-cert` decides nothing. Positive control, measured on 1.11.2: MD5 and SHA-1 were accepted in
the x5c chain and in both forms of the TSA check, and a valid chain was refused when another CA of the same name came
first."""
import base64
import itertools
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import ap2_evidence as A  # noqa: E402
import test_ap2_tsa_key_id as K  # noqa: E402

NO_KEY_ID = ("[ x_ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\nsubjectKeyIdentifier = none\n"
             "authorityKeyIdentifier = none\n[ x_leaf ]\nbasicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature\n"
             "subjectKeyIdentifier = none\nauthorityKeyIdentifier = none\n[ x_tsa ]\nextendedKeyUsage = critical,timeStamping\n"
             "basicConstraints = CA:FALSE\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = none\n")


@K.NEEDS
class ChainDigestsAndOrder(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.d = td.name
        with open(self.p("ext.cnf"), "w", encoding="utf-8") as f:
            f.write(NO_KEY_ID)

    def p(self, n):
        return os.path.join(self.d, n)

    def cert(self, name, cn, ext, by=None, md="sha256"):
        """an RSA certificate (ECDSA has no MD5 identifier) with no key identifiers, signed by `by` or by itself"""
        K._run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.p(name + ".key"))
        K._run("openssl", "req", "-new", "-key", self.p(name + ".key"), "-subj", "/CN=" + cn, "-out", self.p(name + ".csr"))
        signer = ["-CA", self.p(by + ".crt"), "-CAkey", self.p(by + ".key")] if by else ["-signkey", self.p(name + ".key")]
        K._run("openssl", "x509", "-req", "-in", self.p(name + ".csr"), *signer, "-set_serial", "9", "-" + md, "-days", "2",
               "-extfile", self.p("ext.cnf"), "-extensions", ext, "-out", self.p(name + ".crt"))

    def bundle(self, names):
        with open(self.p("bundle.pem"), "wb") as out:
            for n in names:
                with open(self.p(n + ".crt"), "rb") as f:
                    out.write(f.read())
        return self.p("bundle.pem")

    def x5c(self, names, anchors):
        ders = [K._run("openssl", "x509", "-in", self.p(n + ".crt"), "-outform", "DER").stdout for n in names]
        return A._verify_x5c_chain([base64.b64encode(c).decode() for c in ders], self.bundle(anchors))

    def tsa(self, anchors):
        """tsa_verified of one token in the two forms of `sid`, by the TSA certificate tsa.crt under sub.crt"""
        lab = K.Lab(tempfile.mkdtemp(dir=self.d), "lab")
        for mine, theirs in (("tsa", "tsa"), ("sub", "ca")):
            for e in (".crt", ".key"):
                with open(self.p(mine + e), "rb") as f, open(lab.j(theirs + e), "wb") as g:
                    g.write(f.read())
        tok = lab.token()
        got = {A._verify_rfc3161(base64.b64encode(K.reply(t)).decode(), K.DIGEST.hex(), tsa_cert=self.bundle(order))["tsa_verified"]
               for t in (tok, lab.resign(tok)) for order in itertools.permutations(anchors)}
        self.assertEqual(len(got), 1, anchors)
        return got.pop()

    def test_md5_and_sha1(self):
        self.cert("root", "r", "x_ca")
        for md, want in (("sha256", True), ("sha1", False), ("md5", False)):
            self.cert("sub", "s", "x_ca", "root", md)                # the intermediate
            self.cert("leaf", "l", "x_leaf", "sub")
            self.cert("tsa", "t", "x_tsa", "sub")
            self.assertIs(self.x5c(["leaf", "sub"], ["root"]), want, md)
            self.assertIs(self.tsa(["root"]), want, md)
            self.cert("sub", "s", "x_ca", md=md)                     # a supplied root: its signature on itself is no link
            self.cert("leaf", "l", "x_leaf", "sub")
            self.assertIs(self.x5c(["leaf"], ["sub"]), True, md)
            self.cert("leaf", "l", "x_leaf", "sub", md)              # the leaf
            self.cert("tsa", "t", "x_tsa", "sub", md)
            self.assertIs(self.x5c(["leaf"], ["sub"]), want, md)
            self.assertIs(self.tsa(["sub"]), want, md)

    def test_every_order_of_anchors_of_one_name(self):
        for n, cn, by in (("root", "r", None), ("root2", "r", None), ("sub", "s", "root"), ("sub2", "s", "root2")):
            self.cert(n, cn, "x_ca", by)
        self.cert("leaf", "l", "x_leaf", "sub")
        self.cert("tsa", "t", "x_tsa", "sub")
        for order in itertools.permutations(["root", "root2", "sub", "sub2"]):   # two names, each at its level
            self.assertIs(self.x5c(["leaf"], order), True, order)
        self.assertIs(self.x5c(["leaf", "sub"], ["sub2", "root"]), True)         # the name of one the chain carries, another key
        self.assertIs(self.tsa(["root2", "root", "sub2"]), True)
        for anchors in (["root2"], ["root2", "sub2"], ["sub"], ["sub", "root2"], ["sub2", "sub", "root2"]):   # no path to a supplied root
            for order in itertools.permutations(anchors):
                self.assertIs(self.x5c(["leaf", "sub"], order), False, order)
            self.assertIs(self.tsa(anchors), False, anchors)

    def test_a_certificate_the_file_rejects_stays_rejected(self):
        """a TRUSTED CERTIFICATE block with `-addreject`: no subset of the file is tried, in any order. Positive control,
        measured on a4ab27f: chain_verified and tsa_verified true"""
        for n, cn, by in (("root", "r", None), ("sub", "s", "root"), ("other", "o", None)):
            self.cert(n, cn, "x_ca", by)
        self.cert("leaf", "l", "x_leaf", "sub")
        self.cert("tsa", "t", "x_tsa", "sub")
        K._run("openssl", "x509", "-in", self.p("sub.crt"), "-addreject", "anyExtendedKeyUsage", "-trustout", "-out", self.p("no.crt"))
        self.assertIs(self.x5c(["leaf", "sub"], ["root", "other"]), True)        # control: the same chain without the block
        self.assertIs(self.tsa(["root", "other"]), True)
        for anchors in (["no", "root"], ["no", "root", "other"]):
            for order in itertools.permutations(anchors):
                self.assertIs(self.x5c(["leaf", "sub"], order), False, order)
            self.assertIs(self.tsa(anchors), False, anchors)
        with open(self.p("bad.crt"), "wb") as f:             # a block openssl cannot load: the file is refused as before
            f.write(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
        for order in itertools.permutations(["root", "bad", "other"]):
            self.assertIs(self.x5c(["leaf", "sub"], order), False, order)
        self.assertIs(self.tsa(["root", "bad", "other"]), False)
        with open(self.p("root.crt"), "rb") as f, open(self.p("hid.crt"), "wb") as g:
            g.write(b"# " + f.read())                    # a BEGIN line that does not start its line: no block for openssl
        for order in itertools.permutations(["hid", "other"]):
            self.assertIs(self.x5c(["leaf", "sub"], order), False, order)
            self.assertIs(self.tsa(list(order)), False, order)


if __name__ == "__main__":
    unittest.main()
