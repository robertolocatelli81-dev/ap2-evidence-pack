#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.17.0, SPEC §2: a private key given on the command line by mistake, in any place, ends the command with exit 2, before it reads
or writes a file, and is not repeated. The keys are invented here: hashes of a word. Up to 1.16.0 eight of the places repeated it."""
import argparse
import base64
import contextlib
import hashlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import ap2_evidence as ap2  # noqa: E402

HEX = hashlib.sha256(b"an invented key").hexdigest()
B64 = base64.b64encode(hashlib.sha384(b"an invented key").digest()).decode()
KEYS = {"hex": HEX, "base64": B64[:43] + "=", "groups": " ".join(HEX[i:i + 8] for i in range(0, 64, 8)),
        "pem": "\n".join(["-----BEGIN " + "PRIVATE KEY-----", B64, "-----END " + "PRIVATE KEY-----"]),
        "jwk": '{"kty": "EC", "crv": "P-256", "d": "%s"}' % B64[:43].replace("+", "-").replace("/", "_")}
# every option with a value and every place of every command: a new one is written here, or in _Parser.public, by who adds it
OTHER = set("""--key --status-token --status-fetch --status-key --mandate-type --trust-anchor --min-anchors --require-binding --at
    --transaction-data --ucp-merchant-key --tsa-cert --merchant-key --prior cmd out artifacts evidence""".split())


def said(argv):
    """(exit, stdout and stderr) of the command line"""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            code = ap2.main(argv)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue()


def pieces(key):
    body = "".join(B64 if key == "pem" else KEYS[key].replace('"}', "").rpartition('"')[2].split())
    return [body[i:i + 20] for i in range(len(body) - 19)]


class KeyArgument(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(t.name)
        with open("x.json", "w", encoding="utf-8", newline="\n") as f:
            f.write("{}\n")

    def parser(self):
        seen = []

        def stop(p, args=None, namespace=None):
            seen.append(p)
            raise SystemExit(0)
        with mock.patch.object(argparse.ArgumentParser, "parse_args", stop), contextlib.suppress(SystemExit):
            ap2._main(["x"])
        return seen[0]

    def arguments(self):
        """(command, its parser, argument) of every argument with a value"""
        top = self.parser()
        sub = next(a for a in top._actions if isinstance(a, argparse._SubParsersAction))
        yield None, top, sub
        for name, p in sub.choices.items():
            for a in p._actions:
                if a.nargs != 0:
                    yield name, p, a

    def test_every_argument_is_sorted(self):
        found = {(a.option_strings or [a.dest])[0] for _, _, a in self.arguments()}
        self.assertGreater(len(found), 20)
        self.assertEqual(found, OTHER | ap2._Parser.public)
        self.assertEqual(OTHER & ap2._Parser.public, set())

    def test_a_key_in_every_place(self):
        """the other arguments of the command are in their place, so the key is what ends it"""
        need = {"build": ["new.json", "a=x.json"], "stamp": ["x.json", "--tsa", "https://tsa.example"], "verify": ["x.json"],
                "restriction": ["x.json"], "payments": ["x.json"]}
        for command, _, a in self.arguments():
            for name, k in KEYS.items():
                o = a.option_strings[0] if a.option_strings else None
                cases = [[command, *need[command], o, k], [command, *need[command], o + "=" + k], [command, *need[command], o, "a=" + k]] if o else \
                    [[command, *need[command], k], [command, k], [command, "x.json", "a=" + k], [command, "x.json " + k]] if command else [[k], [k, "x.json"]]
                for argv in cases:
                    if o in ap2._Parser.public and name != "pem":
                        continue
                    with self.subTest(command=command, argument=o or a.dest, key=name):
                        code, text = said(argv)
                        self.assertEqual(code, 2, text)
                        if not (o and name == "pem"):     # a value that starts with "-" has its own error
                            self.assertIn("form of a private key", " ".join(text.split()))
                        self.assertEqual([x for x in pieces(name) if x in "".join(text.split())], [])
                        self.assertEqual(os.listdir("."), ["x.json"])

    def test_a_long_path_in_a_folder_that_is_not_there(self):
        """the form of a key, as a temporary folder of macOS with a name after it; the error says what to do, and that works"""
        path = "AgentPayments/evidence/2027/january/customers/pack"
        code, text = said(["build", path, "a=x.json"])
        self.assertEqual(code, 2)
        self.assertIn("make the folder", " ".join(text.split()))
        taken = ["./" + path, path + ".json"] + (["/./no/such/" + path] if os.name != "nt" else [])
        with mock.patch.object(ap2, "build_evidence", return_value={}) as b:
            for out in taken:
                self.assertEqual(said(["build", out, "a=x.json"])[0], 0, out)
            os.makedirs(os.path.dirname(path))
            self.assertEqual(said(["build", path, "a=x.json"])[0], 0)
        self.assertEqual(b.call_count, len(taken) + 1)

    def test_public_values_are_taken(self):
        with mock.patch.object(ap2, "verify_evidence", return_value={"valid": True}) as v:
            code, text = said(["verify", "x.json", "--trusted-producer-key", "ed25519=" + B64[:43] + "=", "--expect-nonce", "a=" + HEX,
                               "--expect-aud=a=x509_hash:" + B64[:43]])
        self.assertEqual(code, 0, text)
        self.assertEqual(v.call_args[1]["context"], {"nonce": {"a": HEX}, "aud": {"a": "x509_hash:" + B64[:43]}})
        with mock.patch.object(ap2, "build_evidence", return_value={}) as b:
            self.assertEqual(said(["build", "./" + HEX, "a=x.json", "--subject", "order " + HEX])[0], 0)     # asked for with its folder
            self.assertEqual(b.call_args[0][1:], ("./" + HEX,))
            self.assertEqual(said(["build", HEX, "a=x.json"])[0], 2)
        self.assertEqual(b.call_count, 1)


if __name__ == "__main__":
    unittest.main()
