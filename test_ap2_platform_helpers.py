#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""1.14.0: the helpers of _ap2_platform.py the tests use.

cpu_seconds promises OSError when the process is gone. On Linux the process can end between the check and open(), or
between open() and read(), which then gives b"": up to 2915a92 that was an IndexError (class C81). Windows' icacls is
run by its full path in System32 (class C94), never by its bare name, which CreateProcess looks up in the current folder
first."""
import io
import os
import subprocess
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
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


if __name__ == "__main__":
    unittest.main()
