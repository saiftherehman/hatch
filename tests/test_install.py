#!/usr/bin/env python3
"""install.sh on an upgrade: the top bar link is pointed to the new folder (keeping its GNOME
variant), other links and folders are left alone, and the last lines tell a first start from an
upgrade. Runs install.sh with a temporary HOME. Run: python3 tests/test_install.py"""
import os
import subprocess
import tempfile
import unittest

HERE = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
REL = os.path.join(".local", "share", "gnome-shell", "extensions", "hatch@local")


class Install(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="hatch-install-")
        self.link = os.path.join(self.home, REL)

    def install(self):
        env = dict(os.environ, HOME=self.home)
        p = subprocess.run([os.path.join(HERE, "install.sh")], env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = p.stdout.decode(errors="replace")
        self.assertEqual(p.returncode, 0, out)
        return out

    def make_link(self, target):
        os.makedirs(os.path.dirname(self.link), exist_ok=True)
        os.symlink(target, self.link)

    def test_old_link_points_to_new_folder(self):
        self.make_link("/gone/hatch-2.2.1/gnome-extension/gnome-3.32-44/hatch@local")
        out = self.install()
        self.assertEqual(os.readlink(self.link),
                         os.path.join(HERE, "gnome-extension", "gnome-3.32-44", "hatch@local"))
        self.assertIn("Top bar button now uses this folder", out)

    def test_current_link_untouched(self):
        target = os.path.join(HERE, "gnome-extension", "gnome-45-50", "hatch@local")
        self.make_link(target)
        out = self.install()
        self.assertEqual(os.readlink(self.link), target)
        self.assertNotIn("now uses this folder", out)

    def test_unknown_link_untouched(self):
        self.make_link("/somewhere/else/hatch@local")
        self.install()
        self.assertEqual(os.readlink(self.link), "/somewhere/else/hatch@local")

    def test_variant_names_of_2_0_0(self):
        self.make_link("/gone/hatch-2.0.0/gnome-extension/gnome-45/hatch@local")
        self.install()
        self.assertEqual(os.readlink(self.link),
                         os.path.join(HERE, "gnome-extension", "gnome-45-50", "hatch@local"))

    def test_unknown_variant_untouched_with_hint(self):
        old = "/gone/hatch-9/gnome-extension/gnome-99/hatch@local"
        self.make_link(old)
        out = self.install()
        self.assertEqual(os.readlink(self.link), old)
        self.assertIn("turn it off and on in Settings", out)

    def test_relative_slash_or_dotdot_untouched(self):
        for old in ("../x/gnome-extension/gnome-45-50/hatch@local",
                    "/gone/gnome-extension/gnome-45-50/hatch@local/",
                    "/gone/gnome-extension/../hatch@local"):
            with self.subTest(old=old):
                if os.path.lexists(self.link):
                    os.remove(self.link)
                self.make_link(old)
                self.install()
                self.assertEqual(os.readlink(self.link), old)

    def test_second_run_changes_nothing(self):
        self.make_link("/gone/a b/gnome-extension/gnome-3.32-44/hatch@local")
        self.install()
        first = os.readlink(self.link)
        out = self.install()
        self.assertEqual(os.readlink(self.link), first)
        self.assertNotIn("now uses this folder", out)

    def test_folder_not_made_by_hatch_untouched(self):
        os.makedirs(self.link)
        self.install()
        self.assertFalse(os.path.islink(self.link))

    def test_first_start_message(self):
        out = self.install()
        self.assertIn("First start: create a master password", out)
        self.assertNotIn("were kept", out)

    def test_upgrade_message(self):
        os.makedirs(os.path.join(self.home, ".config", "hatch"))
        open(os.path.join(self.home, ".config", "hatch", "config.json"), "w").close()
        out = self.install()
        self.assertIn("were kept", out)
        self.assertNotIn("First start", out)


if __name__ == "__main__":
    unittest.main()
