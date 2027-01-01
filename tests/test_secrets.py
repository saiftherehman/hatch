#!/usr/bin/env python3
"""Saved secrets: encrypt / decrypt, wrong master, changed data, master change and settings
from versions before 3.0.0. Runs against a temporary home folder.
Run: python3 tests/test_secrets.py"""
import atexit
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest

HOME = tempfile.mkdtemp(prefix="hatch-test-")
os.environ["HOME"] = HOME                   # CONFIG_DIR is read when hatch.py is loaded
atexit.register(shutil.rmtree, os.environ["HOME"], True)
spec = importlib.util.spec_from_file_location(
    "hatch", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hatch.py"))
hatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hatch)

MASTER = "correct horse battery"
ACCOUNT = {"user": "jdoe", "host": "server.example.com"}
CTX = hatch.secret_context(ACCOUNT, "password")


def config_with_secret():
    cfg = hatch.load_config()
    cfg["check"] = hatch.encrypt(hatch.CHECK_TOKEN, MASTER, hatch.CHECK_CONTEXT)
    cfg["accounts"] = [dict(ACCOUNT, password=hatch.encrypt("s3cret", MASTER, CTX))]
    return cfg


class Secrets(unittest.TestCase):
    def setUp(self):
        os.makedirs(hatch.CONFIG_DIR, exist_ok=True)

    def test_round_trip(self):
        c = hatch.encrypt("s3cret", MASTER, CTX)
        self.assertTrue(c.startswith("v3$"))
        self.assertEqual(hatch.decrypt(c, MASTER, CTX), "s3cret")

    def test_wrong_master_refused(self):
        with self.assertRaises(ValueError):
            hatch.decrypt(hatch.encrypt("s3cret", MASTER, CTX), "wrong master pass", CTX)

    def test_changed_data_refused(self):
        fmt, c, tag = hatch.encrypt("s3cret", MASTER, CTX).split("$")
        with self.assertRaises(ValueError):
            hatch.decrypt("$".join((fmt, c[:-2] + ("A" if c[-2] != "A" else "B") + c[-1], tag)),
                          MASTER, CTX)

    def test_secret_moved_to_other_account_refused(self):
        c = hatch.encrypt("s3cret", MASTER, CTX)
        for other in (dict(ACCOUNT, host="attacker.example.com"), dict(ACCOUNT, user="root")):
            with self.assertRaises(ValueError):
                hatch.decrypt(c, MASTER, hatch.secret_context(other, "password"))
        with self.assertRaises(ValueError):
            hatch.decrypt(c, MASTER, hatch.secret_context(ACCOUNT, "key_pass"))

    def test_master_not_in_environment_or_command_line(self):
        seen = []
        real = hatch.subprocess.run

        def spy(args, **kw):
            seen.append((" ".join(args), kw.get("env") or {}))
            return real(args, **kw)
        hatch.subprocess.run = spy
        try:
            hatch.decrypt(hatch.encrypt("s3cret", MASTER, CTX), MASTER, CTX)
        finally:
            hatch.subprocess.run = real
        for cmd, env in seen:
            self.assertNotIn(MASTER, cmd)
            self.assertNotIn(MASTER, " ".join(env.values()))

    def test_other_format_refused(self):
        with self.assertRaises(ValueError):
            hatch.decrypt("U2FsdGVkX1+abc", MASTER, CTX)
        with self.assertRaises(ValueError):
            hatch.decrypt("v2$abc$def", MASTER, CTX)

    def test_change_master(self):
        cfg = config_with_secret()
        hatch.reencrypt_all(cfg, MASTER, "another master pw")
        self.assertEqual(hatch.decrypt(cfg["accounts"][0]["password"], "another master pw", CTX),
                         "s3cret")
        self.assertEqual(hatch.decrypt(cfg["check"], "another master pw", hatch.CHECK_CONTEXT),
                         hatch.CHECK_TOKEN)

    def test_new_config_is_current(self):
        cfg = config_with_secret()
        self.assertFalse(hatch.reset_old_secrets(cfg))
        self.assertTrue(cfg["check"])

    def tearDown(self):
        for f in (hatch.CONFIG_FILE, hatch.OLD_CONFIG_COPY):
            if os.path.exists(f):
                os.remove(f)

    def old_config(self):
        """A version 2 config with a master password and a saved secret, written to disk."""
        cfg = config_with_secret()
        cfg["version"] = 2
        hatch.save_config(cfg)
        with open(hatch.CONFIG_FILE, "rb") as f:
            return cfg, f.read()

    def test_old_config_copy_is_kept(self):
        cfg, before = self.old_config()
        self.assertTrue(hatch.has_old_secrets(cfg))
        self.assertTrue(hatch.reset_old_secrets(cfg))
        with open(hatch.OLD_CONFIG_COPY, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assertEqual(os.stat(hatch.OLD_CONFIG_COPY).st_mode & 0o777, 0o600)

    def test_existing_copy_is_never_replaced(self):
        with open(hatch.OLD_CONFIG_COPY, "w") as f:
            f.write("first copy")
        cfg, _ = self.old_config()
        hatch.reset_old_secrets(cfg)
        with open(hatch.OLD_CONFIG_COPY) as f:
            self.assertEqual(f.read(), "first copy")

    def test_nothing_cleared_when_copy_fails(self):
        cfg, before = self.old_config()
        keep = hatch.OLD_CONFIG_COPY
        hatch.OLD_CONFIG_COPY = os.path.join(HOME, "missing-folder", "copy")
        try:
            with self.assertRaises(OSError):
                hatch.reset_old_secrets(cfg)
        finally:
            hatch.OLD_CONFIG_COPY = keep
        self.assertTrue(cfg["check"])
        self.assertIn("password", cfg["accounts"][0])
        with open(hatch.CONFIG_FILE, "rb") as f:
            self.assertEqual(f.read(), before)

    def test_old_config_keeps_accounts_drops_secrets(self):
        cfg = config_with_secret()
        cfg["version"] = 2
        cfg["accounts"][0]["key_pass"] = "v2$old$old"
        cfg["bookmarks"] = ["/data/project"]
        self.assertTrue(hatch.reset_old_secrets(cfg))
        a = cfg["accounts"][0]
        self.assertEqual((a["user"], a["host"]), ("jdoe", "server.example.com"))
        self.assertNotIn("password", a)
        self.assertNotIn("key_pass", a)
        self.assertEqual(cfg["check"], "")
        self.assertEqual(cfg["bookmarks"], ["/data/project"])
        self.assertEqual(hatch.load_config()["version"], hatch.CONFIG_VERSION)   # saved

    def test_empty_old_config_untouched(self):
        cfg = hatch.load_config()
        cfg["version"] = 1
        cfg["check"] = ""
        self.assertFalse(hatch.reset_old_secrets(cfg))

    def test_newer_config_never_cleared(self):
        # going back to an older Hatch after an update: its settings are refused, not cleared
        cfg = hatch.load_config()
        cfg["check"] = "x"
        for v, too_new in ((hatch.CONFIG_VERSION, False), (hatch.CONFIG_VERSION + 1, True),
                           ("4", True)):
            cfg["version"] = v
            self.assertEqual(hatch.config_too_new(cfg), too_new, v)
        cfg["version"] = hatch.CONFIG_VERSION + 1
        self.assertFalse(hatch.has_old_secrets(cfg))


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
