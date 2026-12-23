#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.14.0: the helpers of _ap2_platform.py the tests use.

cpu_seconds promises OSError when the process is gone. On Linux the process can end between the check and open(), or
between open() and read(), which then gives b"": up to 2915a92 that was an IndexError (class C81). Windows' icacls is
run by its full path in System32 (class C94), never by its bare name, which CreateProcess looks up in the current folder
first.

And what the tools (verifiers/, spec/vectors/ap2/: not in the wheel) do from 1.14.0 where they stopped half way: the
ablation script without its copy, the generator of the 1.12.0 vectors and the differential oracle without ML-DSA-65."""
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "verifiers"))
sys.path.insert(0, os.path.join(ROOT, "spec", "vectors", "ap2"))
import _ap2_platform as P  # noqa: E402


class CpuSeconds(unittest.TestCase):
    def test_a_live_process_has_a_time(self):
        self.assertGreaterEqual(P.cpu_seconds(os.getpid()), 0)

    def test_a_process_that_has_ended_is_oserror(self):
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        p.wait()
        if os.name == "nt":   # Popen holds the process's handle: with it open the process object (and its times) stays
            p._handle.Close()
        with self.assertRaises(OSError):
            P.cpu_seconds(p.pid)

    @unittest.skipUnless(os.path.exists("/proc/self/stat"), "the /proc branch is Linux's; the others are tested above")
    def test_a_stat_file_read_empty_is_oserror(self):
        """the process ended between open() and read(): read() gives b"" (the positive control: IndexError on
        2915a92)"""
        with mock.patch("builtins.open", return_value=io.BytesIO(b"")):
            with self.assertRaises(OSError) as c:
                P.cpu_seconds(os.getpid())
        self.assertEqual(str(c.exception), "process gone")


class Icacls(unittest.TestCase):
    def test_icacls_is_the_full_path_of_system32(self):
        root = os.environ.get("SystemRoot", r"C:\Windows")
        self.assertEqual(P._ICACLS, os.path.join(root, "System32", "icacls.exe"))
        if os.name == "nt":
            self.assertTrue(os.path.isfile(P._ICACLS), P._ICACLS)


class FakedRun(unittest.TestCase):
    def test_a_faked_run_still_runs_whoami(self):
        """all_but_whoami: the answer (returned, or raised) for every program; Windows' whoami.exe goes to the real
        subprocess.run, the one in place when the fake was made."""
        who = [os.path.join("C:", "Windows", "System32", "WHOAMI.exe"), "/user"]
        with mock.patch("subprocess.run", return_value="real") as real:
            answers, refuses = P.all_but_whoami("fake"), P.all_but_whoami(OSError(11, "refused"))
        self.assertEqual((answers(["openssl", "ts"]), answers(["whoami"]), answers("whoami.exe")), ("fake",) * 3)
        with self.assertRaises(OSError):
            refuses(["openssl", "ts"])
        real.assert_not_called()
        self.assertEqual((answers(who, timeout=60), refuses(who)), ("real", "real"))
        self.assertEqual(real.call_args_list, [mock.call(who, timeout=60), mock.call(who)])


class Tools(unittest.TestCase):
    def test_the_ablation_without_its_copy_touches_nothing(self):
        """lax_python_ablation.sh when mktemp fails: exit 1, the reference untouched (up to 2915a92 `cd ""` stayed in
        the checkout and the reference itself was edited: the positive control, its SHA-256 changes there)."""
        bash = P.which_absolute("bash")
        if os.name == "nt" or bash is None:
            self.skipTest("the script is run by the CI step on every system; here a failing mktemp is put first on "
                          "PATH, and Git's bash.exe on Windows puts its own usr/bin before the PATH it is given "
                          "(git-wrapper.c): not run there")
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        os.mkdir(os.path.join(d, "verifiers"))
        shutil.copy(os.path.join(ROOT, "verifiers", "lax_python_ablation.sh"), os.path.join(d, "verifiers"))
        ref = shutil.copy(os.path.join(ROOT, "ap2_evidence.py"), d)

        def digest():
            with open(ref, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        before = digest()
        # a mktemp that fails, first on PATH: macOS' mktemp does not fail on a TMPDIR that is missing (CI, 2026-12-23)
        fake = os.path.join(d, "bin"); os.mkdir(fake)
        with open(os.path.join(fake, "mktemp"), "w", encoding="utf-8", newline="\n") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(os.path.join(fake, "mktemp"), 0o755)
        # cwd=d, as the CI step runs it: a script that went on without its copy edits the file of the folder it is in
        p = subprocess.run([bash, os.path.join(d, "verifiers", "lax_python_ablation.sh")], capture_output=True, timeout=300, cwd=d,
                           env=dict(os.environ, PATH=fake + os.pathsep + os.environ.get("PATH", ""), PYTHON=sys.executable))
        self.assertEqual((p.returncode, digest() == before), (1, True), p.stdout + p.stderr)
        self.assertIn(b"cannot make the copy to ablate", p.stdout)

    def test_without_ml_dsa_65_the_generator_writes_nothing_and_the_oracle_has_no_cases(self):
        """cryptography 47.0.0 has the mldsa module and not the algorithm (generate: UnsupportedAlgorithm; measured
        2026-12-23). make_vectors_1120.main() then is exit 2 before its first file (up to 2915a92: 30 files rewritten,
        then the traceback) and the oracle's _mldsa_cases is {} (it was the traceback)."""
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
        import differential_oracle as O
        import make_vectors_1120 as G

        def absent(*a, **k):
            raise UnsupportedAlgorithm("ML-DSA-65 is not supported by this backend.")
        writers = ("mandate_type_vectors", "status_vectors", "mldsa_vectors", "reference_vector", "payment_vectors")
        with mock.patch.object(mldsa.MLDSA65PrivateKey, "generate", absent), mock.patch("sys.stderr", io.StringIO()) as err:
            with mock.patch.multiple(G, **{w: mock.DEFAULT for w in writers}) as called:
                self.assertEqual(G.main(), 2)
            self.assertEqual([w for w in writers if called[w].called], [])
            self.assertIn("nothing written", err.getvalue())
            self.assertEqual(O._mldsa_cases(tempfile.gettempdir(), None), {})

    def test_the_oracle_takes_a_boolean_not_a_number(self):
        """openssl_vector_divergence under trust_anchor: the reference's `valid` is a boolean (up to 2915a92 `in (True,
        False)` took 1, 0, 1.0 and 0.0, which are equal to them)."""
        import differential_oracle as O
        got = [O.openssl_vector_divergence({"trust_anchor": "ca.pem"}, (v,), ("USAGE",)) for v in (True, False, 1, 0, 1.0, 0.0, None, "true")]
        self.assertEqual(got, [True, True] + [False] * 6)
        self.assertIs(O.openssl_vector_divergence({"trust_anchor": "ca.pem"}, (True,), ("OK",)), False)


if __name__ == "__main__":
    unittest.main()
