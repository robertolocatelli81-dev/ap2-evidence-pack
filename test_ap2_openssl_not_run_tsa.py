#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.10.0, SPEC §3.2, §6.10: three places of the RFC 3161 path that ran outside the rules of the rest of the file.

1. The key-identifier step (`key_id_token_problem`, a token whose SignerInfo names its signer by subjectKeyIdentifier)
   called openssl with a bare subprocess.run: measured on 2026-11-20 on 1.9.0, an openssl killed by SIGKILL in
   `cms -verify` or in `verify -purpose timestampsign` gave `tsa_verified: false` ("openssl ... : refused"), and one that
   did not answer within 30 s gave `tsa_verified: false` (TimeoutExpired) — a finding about the token where the check had
   not run. Now through `_run_openssl`: `tsa_verified` null and the reason in `tsa_note`, as for `openssl ts -verify`.
2. The reply of a TSA (`stamp --tsa`, `build --tsa`) was read whole: measured on 2026-11-20 on 1.9.0, an 8 MiB reply was
   read to the last byte. Now at most MAX_TSA_REPLY_BYTES + 1 are read and a larger reply is not anchored, as the JWKS
   fetch already was (1 MiB).

3. On the same key-identifier step two temporary files openssl reads (the token, the certificates of the token) were
   written with a bare open(): one that cannot be written (a full disk) gave `tsa_verified: false` (OSError), where
   SPEC §6.10 names it a check not run. Measured on 2026-11-20 on 1.9.0 with open() raising ENOSPC on each of the two
   files. Now through `_tmp_write`: null, as for the file of the `openssl ts -verify` path.

Positive control: on 1.9.0 eight of the ten tests below fail: five give false where null is expected, two read
8 388 608 and 1 048 577 bytes and anchor nothing with another note, and the test of a reply of exactly the bound is an
error (the constant does not exist there). The other two (the control, a refusal staying false) pass on both."""
import base64
import http.server
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import ap2_evidence as A  # noqa: E402

NEEDS = unittest.skipUnless(shutil.which("openssl"), "needs openssl")   # 1.11.0: the fake openssl is a program on every system


@NEEDS
class KeyIdStepNotRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_ap2_tsa_key_id as K
        cls.K = K
        cls.td = tempfile.mkdtemp(prefix="ap2kid_")
        cls.lab = K.Lab(cls.td, "lab")
        cls.tsr = base64.b64encode(K.reply(cls.lab.resign(cls.lab.token()))).decode()
        cls.real = shutil.which("openssl")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _verify(self):
        return A._verify_rfc3161(self.tsr, self.K.DIGEST.hex(), tsa_cert=self.lab.j("ca.crt"))

    def _with_fake(self, name, case):
        """An openssl in front of the real one: on the arguments `case` names (its first two) it crashes (POSIX: SIGKILL
        to itself; Windows, which has no signals: a real access violation, exit 0xC0000005) or answers nothing for 45 s;
        otherwise it runs the real openssl with the same arguments and streams. (1.11.0: a Python program on every
        system, _ap2_platform.fake_tool; it was a POSIX shell script.)"""
        import _ap2_platform as P
        when, what = case
        crash = P.WIN_CRASH.strip().replace("\n", "; ") if os.name == "nt" else "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"
        act = {"crash": crash, "slow": "import time; time.sleep(45)"}[what]
        code = ("import subprocess, sys\n"
                "if ' '.join(sys.argv[1:3]) == %r:\n    %s\n"
                "sys.exit(subprocess.run([%r] + sys.argv[1:]).returncode)\n") % (when, act, self.real)
        d = P.fake_tool(os.path.join(self.td, name), "openssl", code)
        old = os.environ["PATH"]
        os.environ["PATH"] = d + os.pathsep + old
        try:
            return self._verify()
        finally:
            os.environ["PATH"] = old

    def test_control_real_openssl_verifies(self):
        self.assertTrue(A.signer_named_by_key_id(base64.b64decode(self.tsr)))
        self.assertIs(self._verify()["tsa_verified"], True)

    def test_killed_in_cms_verify_is_not_run(self):
        r = self._with_fake("kill_cms", ("cms -verify", "crash"))
        self.assertIsNone(r["tsa_verified"], r)
        self.assertIn("not run here", r["tsa_note"])
        self.assertIn("_not_run", r)

    def test_killed_in_verify_purpose_is_not_run(self):
        r = self._with_fake("kill_verify", ("verify -auth_level", "crash"))
        self.assertIsNone(r["tsa_verified"], r)
        self.assertIn("ended by exception 0xC0000005" if os.name == "nt" else "terminated by signal", r["tsa_note"])

    def test_no_answer_in_cms_verify_is_not_run(self):   # the first of the two calls has the same 30 s
        r = self._with_fake("slow_cms", ("cms -verify", "slow"))
        self.assertIsNone(r["tsa_verified"], r)
        self.assertIn("no answer within 30 s", r["tsa_note"])

    def test_no_answer_is_not_run(self):
        r = self._with_fake("slow", ("verify -auth_level", "slow"))
        self.assertIsNone(r["tsa_verified"], r)
        self.assertIn("no answer within", r["tsa_note"])

    def test_an_option_openssl_does_not_know_is_not_run(self):
        """1.11.3: `ts -verify` too (LibreSSL, the openssl of macOS); up to 1.11.2 tsa_verified false"""
        import _ap2_platform as P
        token = base64.b64encode(self.K.reply(self.lab.token())).decode()
        # LibreSSL (apps.c), OpenSSL 3 and 4, OpenSSL 1.1.1w (two forms, by command)
        for err, want in (("unknown option '-auth_level'", None), ("ts: Unknown option: -auth_level", None),
                          ("ts: Unrecognized flag propquery", None),
                          ("verify: Option unknown option -no-CAstore", None),
                          ("Status info: unknown option", False)):      # the words inside another text: an answer
            p = mock.Mock(returncode=1, stdout="Verification: FAILED\n", stderr=err + "\n")
            with mock.patch("subprocess.run", side_effect=P.all_but_whoami(p)) as run, mock.patch.object(A, "_tsa_anchors", return_value=None):
                r = A._verify_rfc3161(token, self.K.DIGEST.hex(), tsa_cert=self.lab.j("ca.crt"))
            self.assertIs(r["tsa_verified"], want, r)
            # the option OpenSSL 1.1.1 does not know: it accepts SHA-1 at -auth_level 1
            self.assertTrue(any(x[0][0][1:3] == ["ts", "-verify"] and "-propquery" in x[0][0] for x in run.call_args_list))

    def test_temporary_file_not_written_is_not_run(self):   # SPEC §6.10: "a temporary file openssl needs that cannot be written"
        import builtins
        import errno
        real_open = builtins.open
        for name in ("ski_token.der", "ski_untrusted.pem", "t.tsr"):   # t.tsr: the file both paths write, null before too
            def full_disk(path, *a, **k):
                if isinstance(path, str) and os.path.basename(path) == name and a and "w" in a[0]:
                    raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
                return real_open(path, *a, **k)
            with self.subTest(file=name):
                with mock.patch("builtins.open", full_disk):
                    r = self._verify()
                self.assertIsNone(r["tsa_verified"], r)
                self.assertIn("check not run here: cannot write a temporary file for openssl", r["tsa_note"])
                self.assertIn("_not_run", r)
        self.assertIs(self._verify()["tsa_verified"], True)   # and with the files written, the same token verifies

    def test_a_refusal_stays_false(self):   # the other direction: a real "no" of openssl is still a finding
        r = A._verify_rfc3161(self.tsr, self.K.DIGEST.hex(), tsa_cert=self.lab.j("tsa.crt"))
        self.assertIs(r["tsa_verified"], False, r)


class _Big(http.server.BaseHTTPRequestHandler):
    size = 8 << 20

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200)
        self.send_header("Content-Type", "application/timestamp-reply")
        self.send_header("Content-Length", str(self.size))
        self.end_headers()
        try:
            for _ in range(self.size // 65536):
                self.wfile.write(b"\x30" * 65536)
            self.wfile.write(b"\x30" * (self.size % 65536))   # the exact size, also when it is not a multiple of 64 KiB
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *a):
        pass


@NEEDS
class TsaReplyBounded(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Big)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/" % self.srv.server_address[1]
        self.read = []
        real = urllib.request.urlopen
        test = self

        class Spy:
            def __init__(self, r):
                self.r = r

            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.r.close()

            def read(self, *a):
                b = self.r.read(*a)
                test.read.append(len(b))
                return b

        self.orig = A.urllib.request.urlopen
        A.urllib.request.urlopen = lambda *a, **k: Spy(real(*a, **k))

    def tearDown(self):
        A.urllib.request.urlopen = self.orig
        self.srv.shutdown()
        self.srv.server_close()

    def test_large_reply_not_read_whole(self):
        r = A._rfc3161_stamp("ab" * 32, self.url)
        self.assertFalse(r["anchored"])
        self.assertEqual(r["tsa_url"], self.url)   # the note names the TSA asked, as the other notes of a reply do
        self.assertIn("larger than", r["note"])
        self.assertLessEqual(sum(self.read), A.MAX_TSA_REPLY_BYTES + 1)

    def test_the_bound_is_one_mebibyte(self):   # a literal, not the constant: a bound moved to 2 MiB must turn this red
        _Big.size = (1 << 20) + 1
        try:
            r = A._rfc3161_stamp("ab" * 32, self.url)
        finally:
            _Big.size = 8 << 20
        self.assertFalse(r["anchored"])
        self.assertEqual(r["note"], "TSA reply larger than 1048576 bytes: not read further, not anchored")
        self.assertEqual(sum(self.read), (1 << 20) + 1)

    def test_reply_at_the_bound_is_read(self):   # the other direction: a reply of exactly the bound is read and parsed
        _Big.size = A.MAX_TSA_REPLY_BYTES
        try:
            r = A._rfc3161_stamp("ab" * 32, self.url)
        finally:
            _Big.size = 8 << 20
        self.assertEqual(sum(self.read), A.MAX_TSA_REPLY_BYTES)
        self.assertEqual(r["note"], "TSA reply is not a granted token for this digest")


if __name__ == "__main__":
    unittest.main()
