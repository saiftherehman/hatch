#!/usr/bin/env python3
"""Update check and install: version compare, allowed addresses, the release signature
(openssl with a throwaway key), unsafe package contents, and a full install into a
temporary HOME with a signed test package that keeps the settings and ~/.ssh as they are.
No network. Run: python3 tests/test_update.py"""
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

os.environ["HOME"] = tempfile.mkdtemp(prefix="hatch-test-")
HERE = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, HERE)
import updater  # noqa: E402

KEYDIR = tempfile.mkdtemp(prefix="hatch-key-")
TEMP_HOME = os.environ["HOME"]
FILES = ("hatch.py", "updater.py", "hatch.sh", "hatch_manual.sh", "install.sh", "uninstall.sh")


def tearDownModule():
    shutil.rmtree(KEYDIR, ignore_errors=True)
    shutil.rmtree(TEMP_HOME, ignore_errors=True)


def make_key(name):
    """ECDSA P-256 like the release key; returns (private key file, public key PEM)."""
    path = os.path.join(KEYDIR, name + ".pem")
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                    "-out", path], check=True)
    pub = subprocess.run(["openssl", "ec", "-in", path, "-pubout"], check=True,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return path, pub.stdout.decode()


def sign(key, data):
    return subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=data,
                          stdout=subprocess.PIPE, check=True).stdout


def tar_bytes(add):
    """add(tar) fills the archive; returns .tar.gz bytes."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        add(tar)
    return buf.getvalue()


def entry(tar, name, kind=tarfile.REGTYPE, data=b"", link="", mode=0o644):
    ti = tarfile.TarInfo(name)
    ti.type, ti.linkname, ti.mode, ti.size = kind, link, mode, len(data)
    tar.addfile(ti, io.BytesIO(data) if kind == tarfile.REGTYPE else None)


def package(version):
    """A real Hatch folder with VERSION set to version, packed like make_package.sh."""
    build = tempfile.mkdtemp(prefix="hatch-build-")
    pkg = os.path.join(build, "hatch")
    os.makedirs(os.path.join(pkg, "docs"))
    for f in FILES:
        shutil.copy2(os.path.join(HERE, f), pkg)
    for d in ("icons", "gnome-extension"):
        shutil.copytree(os.path.join(HERE, d), os.path.join(pkg, d), symlinks=True)
    with open(os.path.join(pkg, "VERSION"), "w") as f:
        f.write(version + "\n")
    data = tar_bytes(lambda tar: tar.add(pkg, "hatch"))
    shutil.rmtree(build)
    return data


class Versions(unittest.TestCase):
    def test_compare(self):
        self.assertTrue(updater.is_newer("3.1.0", "3.0.3"))
        self.assertTrue(updater.is_newer("3.0.10", "3.0.9"))
        self.assertFalse(updater.is_newer("3.0.3", "3.0.3"))
        self.assertFalse(updater.is_newer("2.9.9", "3.0.0"))
        self.assertFalse(updater.is_newer(None, "3.0.0"))
        self.assertFalse(updater.is_newer("3.1.0", "unknown"))
        for bad in ("3.1", "v3.1.0", "3.1.0-rc1", "3.1.0\n", "../1.2.3", ""):
            self.assertIsNone(updater.parse_version(bad), bad)

    def test_latest_from_redirect(self):
        real = updater.latest_redirect
        tag = "https://github.com/saiftherehman/hatch/releases/tag/v"
        try:
            for where, want in ((tag + "3.1.0", "3.1.0"),
                                (tag + "3.1.0/../x", None),
                                (tag + "3.1.0?x=1", None),
                                ("https://github.com/other/hatch/releases/tag/v3.1.0", None),
                                ("https://github.com/saiftherehman/hatch/releases", None),
                                ("", None)):
                updater.latest_redirect = lambda *a, w=where: w
                self.assertEqual(updater.latest_version("3.0.3"), want, where)
        finally:
            updater.latest_redirect = real

    def test_addresses(self):
        ok = ("https://github.com/saiftherehman/hatch/releases/download/v3.1.0/hatch-3.1.0.tar.gz",
              "https://release-assets.githubusercontent.com/x",
              "https://objects.githubusercontent.com/x")
        bad = ("http://github.com/x", "https://api.github.com/x", "https://github.com.evil.example/x",
               "https://evilgithubusercontent.com/x", "file:///etc/passwd",
               "ftp://github.com/x", "https://example.com/x")
        for u in ok:
            self.assertTrue(updater._host_ok(u), u)
        for u in bad:
            self.assertFalse(updater._host_ok(u), u)
            with self.assertRaises(updater.UpdateError):
                updater.fetch(u, 10, 1)


class Signature(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key, cls.pub = make_key("release")
        cls.other, cls.other_pub = make_key("other")

    def test_good(self):
        updater.verify(b"package", sign(self.key, b"package"), self.pub)

    def test_changed_data(self):
        with self.assertRaises(updater.UpdateError):
            updater.verify(b"package!", sign(self.key, b"package"), self.pub)

    def test_other_key(self):
        with self.assertRaises(updater.UpdateError):
            updater.verify(b"package", sign(self.other, b"package"), self.pub)

    def test_garbage_and_no_key(self):
        with self.assertRaises(updater.UpdateError):
            updater.verify(b"package", b"not a signature", self.pub)
        with self.assertRaises(updater.UpdateError):
            updater.verify(b"package", sign(self.key, b"package"), "")


class Unpack(unittest.TestCase):
    def check(self, add):
        dest = tempfile.mkdtemp(prefix="hatch-unpack-")
        self.addCleanup(shutil.rmtree, dest, True)
        try:
            updater.unpack(tar_bytes(add), dest)
            return dest
        except updater.UpdateError:
            self.assertEqual(os.listdir(dest), [], "nothing unpacked on a refusal")
            raise

    def test_refused(self):
        cases = (lambda t: entry(t, "hatch/../../evil"),
                 lambda t: entry(t, "/tmp/evil"),
                 lambda t: entry(t, "other/file"),
                 lambda t: entry(t, "hatch/l", tarfile.SYMTYPE, link="../../etc/passwd"),
                 lambda t: entry(t, "hatch/l", tarfile.SYMTYPE, link="/etc/passwd"),
                 lambda t: entry(t, "hatch/h", tarfile.LNKTYPE, link="hatch/VERSION"),
                 lambda t: entry(t, "hatch/dev", tarfile.CHRTYPE),
                 lambda t: entry(t, "hatch/fifo", tarfile.FIFOTYPE))
        for add in cases:
            with self.assertRaises(updater.UpdateError):
                self.check(add)

    def test_plain_package(self):
        def add(t):
            entry(t, "hatch", tarfile.DIRTYPE, mode=0o755)
            entry(t, "hatch/run.sh", data=b"#!/bin/sh\n", mode=0o6777)
            entry(t, "hatch/link.svg", tarfile.SYMTYPE, link="run.sh")
            # like the top bar extension's icon (refused by Python 3.10.12's data filter)
            entry(t, "hatch/ext/v1/id", tarfile.DIRTYPE, mode=0o755)
            entry(t, "hatch/ext/v1/id/icon.svg", tarfile.SYMTYPE, link="../../../run.sh")
        dest = self.check(add)
        mode = os.stat(os.path.join(dest, "hatch", "run.sh")).st_mode & 0o7777
        self.assertEqual(mode, 0o755, "no setuid, no group or other write")
        self.assertEqual(os.readlink(os.path.join(dest, "hatch", "link.svg")), "run.sh")
        self.assertTrue(os.path.isfile(os.path.join(dest, "hatch", "ext", "v1", "id", "icon.svg")))


class Starts(unittest.TestCase):
    def folder(self, code):
        d = tempfile.mkdtemp(prefix="hatch-starts-")
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "hatch.py"), "w") as f:
            f.write("import sys\n" + code)
        return d

    def test_warnings_on_stderr_ignored(self):
        # GTK on RHEL 8 without a display, or a broken theme, writes warnings to stderr
        updater.check_starts(self.folder(
            'sys.stderr.write("Unable to init server: Could not connect\\n")\n'
            'print("Hatch 9.9.9")\n'), "9.9.9")

    def test_refused(self):
        for code in ('print("Hatch 9.9.8")\n', 'print("Hatch 9.9.9 extra")\n',
                     'print("Hatch 9.9.9"); sys.exit(1)\n', 'raise SystemExit("broken")\n'):
            with self.assertRaises(updater.UpdateError):
                updater.check_starts(self.folder(code), "9.9.9")


class Install(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key, pub = make_key("install")
        cls.real_key, updater.PUBLIC_KEY = updater.PUBLIC_KEY, pub
        cls.pkg = package("9.9.9")
        cls.sig = sign(cls.key, cls.pkg)

    @classmethod
    def tearDownClass(cls):
        updater.PUBLIC_KEY = cls.real_key

    def setUp(self):
        self.parent = tempfile.mkdtemp(prefix="hatch-apps-")
        self.addCleanup(shutil.rmtree, self.parent, True)
        self.here = os.path.join(self.parent, "hatch")       # installed by hand, no marker
        os.makedirs(self.here)
        for f in ("install.sh", "hatch.sh", "hatch_manual.sh"):
            shutil.copy2(os.path.join(HERE, f), self.here)
        self.urls = []
        self.config = os.path.join(os.environ["HOME"], ".config", "hatch", "config.json")

    def download(self, pkg=None, sig=None):
        def get(url, limit):
            self.urls.append(url)
            return (sig or self.sig) if url.endswith(".sig") else (pkg or self.pkg)
        return get

    def desktop(self):
        with open(os.path.join(os.environ["HOME"], ".local", "share", "applications",
                               "local.Hatch.desktop")) as f:
            return f.read()

    def test_install_and_tidy(self):
        old = os.path.join(self.parent, "hatch-9.9.8")           # an earlier update
        os.makedirs(old)
        open(os.path.join(old, updater.MARKER), "w").close()
        mine = os.path.join(self.parent, "hatch-backup")          # the user's, no marker
        os.makedirs(mine)
        new = updater.install("9.9.9", self.here, "9.9.8", self.config, self.download())
        self.assertEqual(new, os.path.join(self.parent, "hatch-9.9.9"))
        self.assertEqual(self.urls, [
            "https://github.com/saiftherehman/hatch/releases/download/v9.9.9/hatch-9.9.9.tar.gz",
            "https://github.com/saiftherehman/hatch/releases/download/v9.9.9/hatch-9.9.9.tar.gz"
            ".sig"])
        self.assertTrue(os.path.isfile(os.path.join(new, updater.MARKER)))
        self.assertIn('Exec="{}/hatch.sh"'.format(new), self.desktop())
        self.assertFalse(os.path.exists(old), "earlier update folder removed")
        self.assertTrue(os.path.isdir(mine) and os.path.isdir(self.here), "others kept")
        self.assertEqual(sorted(n for n in os.listdir(self.parent) if n.startswith(".")), [],
                         "no temporary folder left")
        # the same version again replaces only our own folder
        updater.install("9.9.9", self.here, "9.9.8", self.config, self.download())

    def test_logins_kept(self):
        home = os.environ["HOME"]
        saved = {self.config: b'{"version": 3, "check": "x", "accounts": [{"password": "enc"}]}',
                 os.path.join(home, ".ssh", "hatch_user01_server"): b"private key",
                 os.path.join(home, ".ssh", "known_hosts"): b"server ssh-ed25519 AAAA"}
        for path, data in saved.items():
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            with open(path, "wb") as f:
                f.write(data)
            os.chmod(path, 0o600)
        updater.install("9.9.9", self.here, "9.9.8", self.config, self.download())
        for path, data in saved.items():
            with open(path, "rb") as f:
                self.assertEqual(f.read(), data, path)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)
        backup = self.config + ".before-update-9.9.8"
        with open(backup, "rb") as f:
            self.assertEqual(f.read(), saved[self.config])
        self.assertEqual(os.stat(backup).st_mode & 0o777, 0o600)

    def assert_refused(self, version="9.9.9", get=None, text=None):
        before = sorted(os.listdir(self.parent))
        with self.assertRaises(updater.UpdateError) as cm:
            updater.install(version, self.here, "9.9.8", self.config, get or self.download())
        self.assertEqual(sorted(os.listdir(self.parent)), before, "nothing changed")
        if text:
            self.assertIn(text, str(cm.exception))

    def test_bad_signature(self):
        intruder, _ = make_key("intruder")
        self.assert_refused(get=self.download(sig=sign(intruder, self.pkg)), text="signature")

    def test_changed_package(self):
        self.assert_refused(get=self.download(pkg=self.pkg + b"x"), text="signature")

    def test_wrong_version_inside(self):
        pkg = package("9.9.7")
        self.assert_refused(get=self.download(pkg=pkg, sig=sign(self.key, pkg)), text="9.9.7")

    def test_refusals_before_download(self):
        self.assert_refused(version="../9.9.9", text="Not a version")
        os.makedirs(os.path.join(self.parent, "hatch-9.9.9"))      # not ours
        self.assert_refused(text="already exists")
        os.makedirs(os.path.join(self.here, ".git"))
        self.assert_refused(text="git")
        self.assertEqual(self.urls, [])


if __name__ == "__main__":
    unittest.main()
