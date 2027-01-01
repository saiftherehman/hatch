"""
Update check and install for Hatch, without GTK (hatch.py calls it from a thread).

 * latest_version(): the newest release on GitHub, or None. Read from where
   github.com/<repo>/releases/latest redirects to (the API allows only 60 requests an hour
   per IP address, too few for an office behind one address).
 * install(): downloads hatch-X.Y.Z.tar.gz and its .sig, checks the signature with openssl
   against the key below, unpacks it safely into a new folder next to this one, checks that it
   starts (--version), copies the settings file, runs its install.sh. The running folder is
   never changed. config.json and ~/.ssh are never changed; the only file added next to
   config.json is its copy, config.json.before-update-<old version>.

Only fixed https URLs of the Hatch repository are used; nothing from a response body is fetched.
"""
import io
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

REPO = "saiftherehman/hatch"
LATEST_URL = "https://github.com/{}/releases/latest".format(REPO)
TAG_PREFIX = "https://github.com/{}/releases/tag/v".format(REPO)
PACKAGE_URL = "https://github.com/{0}/releases/download/v{1}/hatch-{1}.tar.gz"
# Redirects (GitHub sends downloads to its file servers) must stay on https and these hosts
ALLOWED_HOSTS = ("github.com", ".githubusercontent.com")
# Release signing key (public part, ECDSA P-256). make_package.sh signs each release with
# openssl dgst -sha256 -sign. (ssh-keygen -Y cannot be used: OpenSSH 8.0 on RHEL 8 lacks it.)
PUBLIC_KEY = """\
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdmcD+H/hj12QKA3U0a/86ynK19Wj
JnpIhUVGbERRvvWwN/tAmpGT3O6TtYpNclxdDeM5ztr0amLgdQQEJAXVDA==
-----END PUBLIC KEY-----
"""
CHECK_TIMEOUT = 10                  # seconds, the check at start
DOWNLOAD_TIMEOUT = 60
MAX_PACKAGE = 20 * 1024 ** 2
MAX_SIG = 16 * 1024
MARKER = ".hatch-updater"           # in folders the updater made; a later update may remove them
TOP = "hatch"                       # top folder inside the package
VERSION_RE = re.compile(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})")


class UpdateError(Exception):
    """A step failed; the text is shown to the user."""


def parse_version(text):
    """'3.1.0' -> (3, 1, 0); anything else -> None."""
    m = VERSION_RE.fullmatch(text or "")
    return tuple(int(x) for x in m.groups()) if m else None


def is_newer(latest, current):
    a, b = parse_version(latest), parse_version(current)
    return bool(a and b and a > b)


def _host_ok(url):
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").lower()
    return u.scheme == "https" and any(
        host == h or (h.startswith(".") and host.endswith(h)) for h in ALLOWED_HOSTS)


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _host_ok(newurl):
            raise UpdateError("The download was sent to an unexpected address; stopped.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, limit, timeout, version="unknown"):
    """GET url (https, allowed hosts only) and return at most limit bytes, else UpdateError."""
    if not _host_ok(url):
        raise UpdateError("Not an allowed address: {}".format(url))
    opener = urllib.request.build_opener(_SafeRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "Hatch/" + version})
    try:
        with opener.open(req, timeout=timeout) as r:
            data = r.read(limit + 1)
    except urllib.error.HTTPError as ex:
        raise UpdateError("GitHub answered {} for {}".format(ex.code, url))
    except (urllib.error.URLError, OSError) as ex:
        raise UpdateError("No connection to GitHub ({})".format(getattr(ex, "reason", ex)))
    if len(data) > limit:
        raise UpdateError("The download is larger than expected; stopped.")
    return data


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None                     # urllib then raises HTTPError with the Location


def latest_redirect(current, timeout):
    """Where releases/latest points to (only the address is read, never fetched)."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(LATEST_URL, method="HEAD",
                                 headers={"User-Agent": "Hatch/" + current})
    try:
        opener.open(req, timeout=timeout).close()
    except urllib.error.HTTPError as ex:
        return ex.headers.get("Location", "") if ex.code in (301, 302, 303, 307, 308) else ""
    except (urllib.error.URLError, OSError):
        pass
    return ""


def latest_version(current, timeout=CHECK_TIMEOUT):
    """Version number of the newest release, or None (no network, no release, odd answer)."""
    where = latest_redirect(current, timeout)
    ver = where[len(TAG_PREFIX):] if where.startswith(TAG_PREFIX) else ""
    return ver if parse_version(ver) else None


def verify(data, sig, public_key=None):
    """Checks the release signature with openssl; UpdateError if it is not good."""
    key = PUBLIC_KEY if public_key is None else public_key
    if not key:
        raise UpdateError("This version of Hatch has no release key, so updates cannot be "
                          "checked. Install the new version by hand.")
    with tempfile.TemporaryDirectory(prefix="hatch-verify-") as d:
        keyfile, sigfile = os.path.join(d, "release.pub"), os.path.join(d, "package.sig")
        with open(keyfile, "w") as f:
            f.write(key)
        with open(sigfile, "wb") as f:
            f.write(sig)
        try:
            p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", keyfile,
                                "-signature", sigfile], input=data,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as ex:
            raise UpdateError("The signature could not be checked ({}).".format(ex))
    if p.returncode != 0:
        raise UpdateError("The signature of the download is not valid, so it was not "
                          "installed. ({})".format(p.stdout.decode(errors="replace").strip()))


def _inside(path):
    return path == TOP or path.startswith(TOP + "/")


def check_members(tar):
    """Only plain files, folders and links that stay inside hatch/; UpdateError otherwise."""
    members = tar.getmembers()
    for m in members:
        name = posixpath.normpath(m.name)
        if m.name.startswith("/") or ".." in name.split("/") or not _inside(name):
            raise UpdateError("The package contains a bad path: {!r}".format(m.name))
        if m.issym():
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), m.linkname))
            if m.linkname.startswith("/") or not _inside(target):
                raise UpdateError("The package contains a bad link: {!r}".format(m.name))
        elif not (m.isfile() or m.isdir()):
            raise UpdateError("The package contains a special file: {!r}".format(m.name))
        m.mode &= 0o755
    return members


def unpack(data, dest):
    """Unpacks the package into dest (dest/hatch/...) after check_members."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            members = check_members(tar)
            # check_members did the checks. Not filter="data": its early backports (Python
            # 3.10.12 on Ubuntu 22.04) refuse the package's relative links into ../../../icons.
            if hasattr(tarfile, "tar_filter"):
                tar.extractall(dest, members, filter="tar")
            else:
                tar.extractall(dest, members)
    except (tarfile.TarError, OSError, EOFError) as ex:
        raise UpdateError("The package could not be unpacked ({}).".format(ex))


def _run(argv, timeout):
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as ex:
        return -1, str(ex)
    return p.returncode, p.stdout.decode(errors="replace")


def check_starts(folder, version):
    """hatch.py --version in folder must print exactly 'Hatch <version>'. Only stdout counts:
    GTK may add warnings on stderr (theme errors, 'Unable to init server' on RHEL 8)."""
    try:
        p = subprocess.run([sys.executable, os.path.join(folder, "hatch.py"), "--version"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=30)
        out, err = p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")
    except (OSError, subprocess.TimeoutExpired) as ex:
        raise UpdateError("The new version does not start ({}).".format(ex))
    if p.returncode != 0 or out.strip() != "Hatch " + version:
        raise UpdateError("The new version does not start:\n" + (out + err).strip())


def _ours(path):
    return os.path.isdir(path) and not os.path.islink(path) and \
        os.path.isfile(os.path.join(path, MARKER))


def backup_config(config_file, current):
    """Copies the settings to <config>.before-update-<current> (mode 600) before an update."""
    if not os.path.isfile(config_file):
        return
    with open(config_file, "rb") as f:
        data = f.read()
    dst = "{}.before-update-{}".format(config_file, current)
    fd = os.open(dst + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(dst + ".tmp", dst)


def install(version, here, current, config_file, download=None):
    """Installs release version next to the folder here. Returns the new folder.
    download(url, limit) -> bytes, for tests; default: fetch from GitHub."""
    if not parse_version(version):
        raise UpdateError("Not a version number: {!r}".format(version))
    if os.path.exists(os.path.join(here, ".git")):
        raise UpdateError("This Hatch runs from a git checkout ({}). Update it with git "
                          "instead.".format(here))
    parent = os.path.dirname(here)
    if not os.access(parent, os.W_OK):
        raise UpdateError("No permission to write in {}.".format(parent))
    target = os.path.join(parent, "hatch-" + version)
    if os.path.lexists(target):
        if target == here or not _ours(target):
            raise UpdateError("{} already exists. Move it away, then try again.".format(target))
        shutil.rmtree(target)                           # an earlier, unused try of ours
    get = download or (lambda url, limit: fetch(url, limit, DOWNLOAD_TIMEOUT, current))
    url = PACKAGE_URL.format(REPO, version)
    data = get(url, MAX_PACKAGE)
    verify(data, get(url + ".sig", MAX_SIG))
    tmp = tempfile.mkdtemp(prefix=".hatch-update-", dir=parent)
    try:
        unpack(data, tmp)
        new = os.path.join(tmp, TOP)
        try:
            with open(os.path.join(new, "VERSION")) as f:
                got = f.read().strip()
        except OSError:
            got = ""
        if got != version:
            raise UpdateError("The package holds version {!r}, not {}.".format(got, version))
        check_starts(new, version)
        with open(os.path.join(new, MARKER), "w") as f:
            f.write("Installed by the Hatch updater. A later update may remove this folder.\n")
        os.rename(new, target)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    try:
        backup_config(config_file, current)
    except OSError as ex:
        shutil.rmtree(target, ignore_errors=True)
        raise UpdateError("Your settings could not be copied, so nothing was changed ({}).".format(ex))
    rc, out = _run(["bash", os.path.join(target, "install.sh")], 300)
    if rc != 0:
        _run(["bash", os.path.join(here, "install.sh")], 300)   # menu entry back to this one
        shutil.rmtree(target, ignore_errors=True)
        raise UpdateError("install.sh of the new version failed, Hatch {} stays "
                          "installed:\n{}".format(current, out.strip()))
    for name in os.listdir(parent):                     # keep this folder for one rollback
        path = os.path.join(parent, name)
        if path not in (here, target) and name.startswith("hatch-") and _ours(path):
            shutil.rmtree(path, ignore_errors=True)
    return target
