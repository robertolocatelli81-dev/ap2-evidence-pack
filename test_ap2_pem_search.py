#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.15.0: the search for the PEM blocks of a --tsa-cert / --trust-anchor file takes a time that grows with the file, and
finds what the regular expressions of 1.14.0 found (written out here as the oracle). Positive control: on 1.14.0 the file
of 8000 BEGIN lines without an END takes several seconds in each search, and `test_time` fails."""
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import ap2_evidence as A  # noqa: E402
from ap2_nucleo.programs import which_absolute  # noqa: E402

OLD_BODY = re.compile(rb"-----BEGIN ((?:X509 |TRUSTED )?CERTIFICATE)-----[^\n]*\n(.+?)-----END \1-----", re.DOTALL)
OLD_CERT = re.compile(rb"(?m)^-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----[ \t\r]*\n.*?-----END [A-Z0-9 ]+-----", re.S)
LABELS = (b"CERTIFICATE", b"X509 CERTIFICATE", b"TRUSTED CERTIFICATE", b"PUBLIC KEY")
PIECES = [b"-----%s %s-----" % (k, n) for k in (b"BEGIN", b"END") for n in LABELS] + [
    b"\n", b"\n", b"\n", b"\r\n", b" ", b"A", b"MAA=", b"-----", b"-----END ", b"-",
    b"-----END CERTIFICATE-----BEGIN CERTIFICATE-----\n",   # five dashes shared: they close the END, they open no BEGIN
    b"-----BEGIN X509 CERTIFICATE-----BEGIN CERTIFICATE-----\n",   # shared by two BEGIN: the second opens a block when the first has no END
    b"-----BEGIN TRUSTED CERTIFICATE-----BEGIN CERTIFICATE-----\n"]
NODE = which_absolute("node")
LONG = {"no END": b"-----BEGIN CERTIFICATE-----\n" * 8000,
        "no new line": b"-----BEGIN CERTIFICATE-----" * 8000,
        "the END of another label": b"-----BEGIN CERTIFICATE-----\n" * 8000 + b"-----END X509 CERTIFICATE-----\n",
        "three labels": b"".join(b"-----BEGIN %s-----\n" % n for n in LABELS[:3]) * 3000}


def cases():
    rnd = random.Random(20261225)
    return [b"".join(rnd.choice(PIECES) for _ in range(rnd.randrange(1, 24))) for _ in range(20000)]


class PemSearch(unittest.TestCase):
    def test_same_blocks(self):
        found = 0
        for data in cases():
            want = [m.group(2) for m in OLD_BODY.finditer(data)]
            found += len(want)
            self.assertEqual(list(A._pem_bodies(data)), want, data)
            self.assertEqual(A._pem_certificates(data), OLD_CERT.findall(data), data)
        self.assertGreater(found, 1000)   # the cases hold blocks

    def test_time(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "f.pem")
            for name, data in LONG.items():
                with open(path, "wb") as fh:
                    fh.write(data)
                for search in (lambda: A._pem_certificate_file(path),
                               lambda: A._anchors_above("openssl", path, path, [], [], d)):
                    t = time.process_time()
                    self.assertIsNone(search(), name)
                    self.assertLess(time.process_time() - t, 1, name)

        for name, data in LONG.items():   # bytes.find is fast: a search that is repeated shows on a longer file
            t = time.process_time()
            self.assertEqual(list(A._pem_bodies(data * 5)), [], name)
            self.assertLess(time.process_time() - t, 1, name)

    @unittest.skipUnless(NODE, "node absent")
    def test_javascript(self):
        with open(os.path.join(ROOT, "verifiers", "js", "ap2-verify.mjs"), encoding="utf-8") as fh:
            source = re.search(r"^function\* pemBodies.*?^}$", fh.read(), re.M | re.S).group()
        some = cases()[:5000]
        code = source + """
const c = JSON.parse(require("fs").readFileSync(0, "utf8")), t = process.cpuUsage().user;
for (const x of c.long) if ([...pemBodies(x)].length) throw new Error("a block");
const ms = (process.cpuUsage().user - t) / 1000;
console.log(JSON.stringify({ ms, found: c.some.map((x) => [...pemBodies(x)]) }));"""
        r = subprocess.run([NODE, "-e", code], capture_output=True, timeout=120, input=json.dumps(
            {"some": [x.decode() for x in some], "long": [x.decode() for x in LONG.values()]}).encode())
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out["found"], [[m.group(2).decode() for m in OLD_BODY.finditer(x)] for x in some])
        self.assertLess(out["ms"], 1000)


if __name__ == "__main__":
    unittest.main()
