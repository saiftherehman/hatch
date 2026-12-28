#!/usr/bin/env python3
"""Run program: ssh X11 options, the check whether this screen allows limited access, and the
explanations shown when a program fails. Runs against a temporary home folder.
Run: python3 tests/test_run_program.py"""
import atexit
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest

os.environ["HOME"] = tempfile.mkdtemp(prefix="hatch-test-")
atexit.register(shutil.rmtree, os.environ["HOME"], True)
spec = importlib.util.spec_from_file_location(
    "hatch", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hatch.py"))
hatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hatch)

ACCOUNT = {"user": "jdoe", "host": "server.example.com"}


class X11Options(unittest.TestCase):
    def test_limited_by_default(self):
        opts = hatch.x11_opts(False)
        self.assertIn("-X", opts)
        self.assertNotIn("-Y", opts)
        self.assertIn("ForwardX11Trusted=no", opts)     # Debian / Ubuntu make -X trusted
        self.assertIn("ForwardX11Timeout=24h", opts)

    def test_full_access_only_when_asked(self):
        self.assertEqual(hatch.x11_opts(True), ["-Y"])


class ScreenCheck(unittest.TestCase):
    def setUp(self):
        hatch._x11_problem.clear()
        self.path = os.environ.get("PATH", "")

    def tearDown(self):
        os.environ["PATH"] = self.path
        hatch._x11_problem.clear()

    def test_missing_xauth(self):
        os.environ["PATH"] = tempfile.mkdtemp()
        self.assertEqual(hatch.untrusted_x11_problem(), "xauth")

    def test_xauth_that_fails_means_no_security_extension(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "xauth"), "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(os.path.join(d, "xauth"), 0o755)
        os.environ["PATH"] = d
        self.assertEqual(hatch.untrusted_x11_problem(), "security")

    def test_xauth_that_works(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "xauth"), "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(d, "xauth"), 0o755)
        os.environ["PATH"] = d
        self.assertIsNone(hatch.untrusted_x11_problem())


class Explanations(unittest.TestCase):
    def head(self, text, trusted=False, rc=1):
        return hatch.explain_program(rc, text, dict(ACCOUNT, x_trusted=trusted))[0]

    def test_x_errors_suggest_full_access(self):
        for text in ("X Error of failed request:  BadAccess (attempt to access private resource)",
                     "qt.qpa.xcb: QXcbConnection: XCB error: 10 (BadAccess)",
                     'Xlib:  extension "GLX" missing on display "localhost:10.0".'):
            self.assertIn("full access", self.head(text))

    def test_x_errors_with_full_access_are_plain_errors(self):
        self.assertNotIn("full access", self.head("X Error of failed request: BadAccess", True))

    def test_untrusted_setup_failed(self):
        self.assertIn("limited access", self.head(
            "Warning: untrusted X11 forwarding setup failed: xauth key data not generated\n"
            "Error: Can't open display:"))

    def test_server_without_x11_forwarding(self):
        self.assertIn("does not allow", self.head("X11 forwarding request failed on channel 0"))


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
