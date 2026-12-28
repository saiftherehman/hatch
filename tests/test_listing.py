#!/usr/bin/env python3
"""Remote file list: names must come back exactly, odd names must be marked, and a folder
whose path has control characters must be refused. The listing script runs through the local
sh and find on a folder full of unusual names. Run: python3 tests/test_listing.py"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

os.environ["HOME"] = tempfile.mkdtemp(prefix="hatch-test-")
spec = importlib.util.spec_from_file_location(
    "hatch", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hatch.py"))
hatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hatch)

NAMES = ["data.txt", " data.txt", "a\x0bb", "line\nbreak", "tab\there", "plain dir",
         "-rf", "it's \"quoted\"", "ünïcode.txt"]


def run(script_cmd):
    """Runs a command line the way the server's login shell would, decoded like Hatch does."""
    p = subprocess.run(["sh", "-c", "echo login banner; " + script_cmd], stdout=subprocess.PIPE)
    return p.returncode, p.stdout.decode(errors="replace")


@unittest.skipUnless(shutil.which("find"), "needs find")
class Listing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="hatch-list-")
        for n in NAMES:
            open(os.path.join(cls.dir, n), "w").close()
        os.mkdir(os.path.join(cls.dir, "proj\nx"))
        os.mkdir(os.path.join(cls.dir, "folder"))
        os.symlink("data.txt", os.path.join(cls.dir, "link"))
        open(os.path.join(cls.dir.encode(), b"bad\xffbyte"), "w").close()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)
        shutil.rmtree(os.environ["HOME"])

    def listing(self, path):
        rc, out = run(hatch.list_command(path))
        self.assertEqual(rc, 0)
        return hatch.parse_listing(out)

    def test_names_are_exact(self):
        cwd, home, entries = self.listing(self.dir)
        self.assertEqual(cwd, self.dir)
        self.assertEqual(home, os.environ["HOME"])
        names = [e[0] for e in entries]
        for n in NAMES + ["proj\nx", "folder", "link"]:
            self.assertIn(n, names)
        self.assertEqual(names.count("data.txt"), 1)    # " data.txt" stays separate

    def test_kinds_and_sizes(self):
        _, _, entries = self.listing(self.dir)
        by_name = {e[0]: e for e in entries}
        self.assertTrue(by_name["folder"][1].startswith("d"))
        self.assertTrue(by_name["link"][1].startswith("l"))
        self.assertEqual(by_name["data.txt"][4], "0")
        self.assertRegex(by_name["data.txt"][5], r"^\d{4}-\d\d-\d\d \d\d:\d\d$")

    def test_odd_names_are_marked(self):
        _, _, entries = self.listing(self.dir)
        odd = {e[0] for e in entries if hatch.odd_name(e[0])}
        self.assertEqual(odd, {"a\x0bb", "line\nbreak", "tab\there", "proj\nx",
                               "bad\ufffdbyte"})
        self.assertFalse(hatch.odd_name(" data.txt"))
        self.assertEqual(hatch.shown_name("line\nbreak"), "line\\x0abreak")

    def test_folder_with_newline_is_refused(self):
        rc, out = run(hatch.list_command(os.path.join(self.dir, "proj\nx")))
        self.assertEqual(rc, 0)
        with self.assertRaises(ValueError):
            hatch.parse_listing(out)

    def test_missing_folder_fails(self):
        rc, _ = run(hatch.list_command(os.path.join(self.dir, "no such folder")))
        self.assertNotEqual(rc, 0)

    def test_existing_check_is_exact(self):
        paths = [os.path.join(self.dir, n) for n in ("data.txt", " data.txt", "missing", "link")]
        rc, out = run(hatch.existing_command(paths))
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(hatch.after_mark(out)), sorted(
            os.path.join(self.dir, n) for n in ("data.txt", " data.txt", "link")))

    def test_answer_without_marker_is_refused(self):
        with self.assertRaises(ValueError):
            hatch.parse_listing("/data/x\n/data/x\ntotal 0\n")


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
