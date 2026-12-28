#!/usr/bin/env python3
"""Rename / Move must never replace anything: the target check, the decision, and the move
itself (mv -n plus a check that the source is gone). The scripts run through the local sh on a
temporary folder. Run: python3 tests/test_move.py"""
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


def run(cmd):
    p = subprocess.run(["sh", "-c", "echo login banner; " + cmd],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout.decode(errors="replace")


class Move(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="hatch-move-")
        for name, text in (("one.txt", "one"), ("two.txt", "two"), ("sp.txt ", "spaced"),
                           ("sp.txt", "plain"), ("folder/one.txt", "inner")):
            os.makedirs(os.path.dirname(self.p(name)), exist_ok=True)
            with open(self.p(name), "w") as f:
                f.write(text)
        os.mkdir(self.p("empty"))

    def tearDown(self):
        shutil.rmtree(self.dir)

    def p(self, name):
        return os.path.join(self.dir, name)

    def read(self, name):
        with open(self.p(name)) as f:
            return f.read()

    def plan(self, src, dst):
        """The decision the window makes, from a real check of the target."""
        src, dst = self.p(src), self.p(dst)
        inside = hatch.rjoin(dst, os.path.basename(src))
        rc, out = run(hatch.kinds_command([dst, inside]))
        self.assertEqual(rc, 0)
        return hatch.plan_move(src, dst, *hatch.parse_kinds(out, 2))[0]

    def test_existing_file_is_refused(self):
        self.assertEqual(self.plan("one.txt", "two.txt"), "refuse")

    def test_move_never_replaces_even_without_the_check(self):
        rc, _ = run(hatch.move_command(self.p("one.txt"), self.p("two.txt")))
        self.assertNotEqual(rc, 0)
        self.assertEqual((self.read("one.txt"), self.read("two.txt")), ("one", "two"))

    def test_new_name_moves(self):
        self.assertEqual(self.plan("one.txt", "three.txt"), "move")
        rc, _ = run(hatch.move_command(self.p("one.txt"), self.p("three.txt")))
        self.assertEqual(rc, 0)
        self.assertEqual(self.read("three.txt"), "one")
        self.assertFalse(os.path.exists(self.p("one.txt")))

    def test_into_folder_asks_then_moves(self):
        self.assertEqual(self.plan("two.txt", "empty"), "ask")
        rc, _ = run(hatch.move_command(self.p("two.txt"), self.p("empty")))
        self.assertEqual(rc, 0)
        self.assertEqual(self.read("empty/two.txt"), "two")

    def test_folder_with_same_name_inside_is_refused(self):
        self.assertEqual(self.plan("one.txt", "folder"), "refuse")
        rc, _ = run(hatch.move_command(self.p("one.txt"), self.p("folder")))
        self.assertNotEqual(rc, 0)
        self.assertEqual((self.read("one.txt"), self.read("folder/one.txt")), ("one", "inner"))

    def test_trailing_space_is_kept(self):
        # "sp.txt " to "sp.txt": a different, existing name, so refused
        self.assertEqual(self.plan("sp.txt ", "sp.txt"), "refuse")
        self.assertEqual(self.plan("sp.txt ", "sp2.txt "), "move")
        rc, _ = run(hatch.move_command(self.p("sp.txt "), self.p("sp2.txt ")))
        self.assertEqual(rc, 0)
        self.assertEqual((self.read("sp2.txt "), self.read("sp.txt")), ("spaced", "plain"))

    def test_bad_answer_is_refused(self):
        with self.assertRaises(ValueError):
            hatch.parse_kinds("no marker here", 2)
        with self.assertRaises(ValueError):
            hatch.parse_kinds(hatch.LIST_MARK + "\0d\0", 2)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(os.environ["HOME"])


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
