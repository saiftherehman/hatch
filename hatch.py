#!/usr/bin/env python3
"""
Hatch  -  GTK3 GUI for downloading / uploading data to a server
(scp), plus remote file management (ls, chmod, mv, rm, mkdir).

 * Several accounts - add / edit / delete, choose from a list.
 * Passwords are stored encrypted (AES-256-CBC, PBKDF2 600k iterations via
   openssl, HMAC check) with a master password you type once when the tool starts.
 * Fix on my PC: copy an item here, work on it, send it back under a new name.
 * Run a program of the other PC with its window on this screen (ssh X11 forwarding).
 * Remote directories are free text; favourite directories can be bookmarked.

Config file: ~/.config/hatch/config.json   (mode 600)
"""
import fcntl
import hashlib
import hmac
import json
import os
import pty
import re
import secrets
import select
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Gtk, GLib, Gio, Pango, Gdk, GdkPixbuf  # noqa: E402

APP_TITLE = "Hatch"
CONFIG_DIR = os.path.expanduser("~/.config/hatch")
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import updater  # noqa: E402


def read_version():
    """The release number lives only in the VERSION file next to this script."""
    try:
        with open(os.path.join(HERE, "VERSION")) as f:
            return f.read().strip()
    except OSError:
        return "unknown"


VERSION = read_version()
MANUAL_FILE = os.path.join(HERE, "docs", "manual.html")
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")
OLD_CONFIG_COPY = CONFIG_FILE + ".before-3.0.0"   # kept when old saved passwords are cleared
CHECK_TOKEN = "HATCH-MASTER-OK"
CONFIG_VERSION = 3                  # secrets from older config versions cannot be read
APP_ID = "local.Hatch"
# Read by an optional top-bar button (GNOME extension), if one is installed
# (fallback: the private config folder, never the shared /tmp)
STATUS_FILE = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or CONFIG_DIR,
                           "hatch.status")
LAST_UPLOAD_FILE = os.path.join(CONFIG_DIR, "last_uploaded.txt")
DEFAULT_HOST = ""

DEFAULT_CONFIG = {
    "version": CONFIG_VERSION,
    "check": "",
    # a new installation starts empty: every user adds their own account
    "accounts": [],
    "bookmarks": [],
    "fixes": [],                    # copies made with "Fix on my PC"
    "last_account": "",
    "local_dir": os.path.expanduser("~"),
    "update_check": True,           # look for a new release at every start
}

# Servers must be in ~/.ssh/known_hosts; new ones are added only after the user has
# seen and accepted the fingerprint (ensure_host_trusted).
SSH_OPTS = ["-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=20",
            "-o", "ServerAliveInterval=30"]
KNOWN_HOSTS = os.path.expanduser("~/.ssh/known_hosts")
MIN_MASTER = 10                     # minimum master password length
IDLE_LOCK = 15 * 60                 # seconds without use, then the master password is asked again
KDF_ITER = 600000                   # PBKDF2 iterations (format v2)
# user / host: letters, digits, . _ - and never starting with "-" (would be an ssh option)
NAME_RE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]*$")


# --------------------------------------------------------------------------
#  Encryption (openssl, key derived from master password)
# --------------------------------------------------------------------------
# Format v3: "v3$<openssl AES-256-CBC, PBKDF2 600k, base64>$<HMAC-SHA256 hex>". The HMAC covers
# the account (user, host) and field the secret belongs to, together with the ciphertext.
# The HMAC (key derived from the master password + a random per-config salt) detects a
# wrong master password or a changed / damaged config before anything is decrypted.
MAC_SALT = b""
_mac_keys = {}


def set_mac_salt(cfg):
    global MAC_SALT
    if not cfg.get("mac_salt"):
        cfg["mac_salt"] = secrets.token_hex(16)
    MAC_SALT = bytes.fromhex(cfg["mac_salt"])


def _mac_key(master):
    k = (master, MAC_SALT)
    if k not in _mac_keys:
        _mac_keys[k] = hashlib.pbkdf2_hmac("sha256", master.encode(),
                                           b"hatch-mac" + MAC_SALT, KDF_ITER)
    return _mac_keys[k]


def secret_pipe(secret):
    """A pipe holding the secret, so it never sits in a command line or the environment
    (both readable in /proc). Returns the read end; the caller passes it on and closes it."""
    r, w = os.pipe()
    try:
        os.write(w, secret.encode() + b"\n")
    finally:
        os.close(w)
    return r


def _openssl(data, master, decrypt=False, iters=KDF_ITER):
    r = secret_pipe(master)
    args = ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", str(iters),
            "-salt", "-a", "-A", "-pass", "fd:{}".format(r)]
    if decrypt:
        args.insert(2, "-d")
    try:
        p = subprocess.run(args, input=data.encode(), stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, pass_fds=(r,))
    finally:
        os.close(r)
    if p.returncode != 0:
        raise ValueError("openssl failed: " + p.stderr.decode(errors="replace"))
    return p.stdout.decode()


CHECK_CONTEXT = "check"


def secret_context(a, field):
    """What a saved secret belongs to. It is part of the integrity check, so a secret copied
    to another account, host or field no longer opens."""
    return "{}\0{}\0{}".format(a.get("user", ""), a.get("host", ""), field)


def _tag(master, context, c):
    return hmac.new(_mac_key(master), context.encode() + b"\0" + c.encode(),
                    hashlib.sha256).hexdigest()


def encrypt(plain, master, context):
    if not plain:
        return ""
    c = _openssl(plain, master)
    return "v3$" + c + "$" + _tag(master, context, c)


def decrypt(cipher, master, context):
    if not cipher:
        return ""
    try:
        fmt, c, tag = cipher.split("$")
    except ValueError:
        raise ValueError("saved secret is damaged")
    if fmt != "v3":
        raise ValueError("saved secret is damaged")
    good = _tag(master, context, c)
    if not hmac.compare_digest(good, tag):
        raise ValueError("wrong master password, or the config file was changed")
    return _openssl(c + "\n", master, decrypt=True)


def reencrypt_all(cfg, old, new):
    """Re-encrypt every saved secret (old master -> new master).
    All-or-nothing: cfg is only changed when every secret worked."""
    accounts = json.loads(json.dumps(cfg["accounts"]))
    for a in accounts:
        for fld in ("password", "key_pass"):
            if a.get(fld):
                ctx = secret_context(a, fld)
                a[fld] = encrypt(decrypt(a[fld], old, ctx), new, ctx)   # raises: no change
    check = encrypt(CHECK_TOKEN, new, CHECK_CONTEXT)
    cfg["accounts"] = accounts
    cfg["check"] = check
    cfg["version"] = CONFIG_VERSION


def valid_account(a):
    """None if user / host are safe, else a message."""
    for fld, label in (("user", "User"), ("host", "Server host")):
        v = (a.get(fld) or "").strip()
        if not v:
            return ("{} is empty.".format(label), "Enter it in the account.")
        if not NAME_RE.match(v):
            return ("{} '{}' is not allowed.".format(label, v),
                    "Use only letters, digits, '.', '_' and '-', and do not start with '-'.")
    return None


# --------------------------------------------------------------------------
#  Config
# --------------------------------------------------------------------------
def config_too_new(cfg):
    """True if the settings were written by a newer Hatch (after going back to an older one).
    This version must not read or write them, so the saved passwords stay intact."""
    v = cfg.get("version", 1)
    return not isinstance(v, int) or v > CONFIG_VERSION


def has_old_secrets(cfg):
    """True if the config has a master password and secrets from a version before 3.0.0."""
    return cfg.get("version", 1) < CONFIG_VERSION and bool(cfg.get("check"))


def reset_old_secrets(cfg):
    """Secrets saved by an older config version cannot be read. Keep accounts and bookmarks,
    clear the master password and saved secrets so they are set again. A copy of the old file
    is written first (mode 600, an existing copy is never replaced); if that fails, OSError is
    raised and nothing is cleared. True if done."""
    if not has_old_secrets(cfg):
        return False
    if os.path.exists(CONFIG_FILE) and not os.path.exists(OLD_CONFIG_COPY):
        with open(CONFIG_FILE, "rb") as f:
            data = f.read()
        tmp = OLD_CONFIG_COPY + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, OLD_CONFIG_COPY)
    for a in cfg["accounts"]:
        a.pop("password", None)
        a.pop("key_pass", None)
    cfg["check"] = ""
    cfg["version"] = CONFIG_VERSION
    save_config(cfg)
    return True


def load_config():
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE) as f:
            cfg = json.load(f)
        for k, v in DEFAULT_CONFIG.items():
            cfg.setdefault(k, v)
    else:
        cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    set_mac_salt(cfg)
    return cfg


def write_status(data):
    """Transfer state for the top bar button: JSON, or None to remove."""
    try:
        if data is None:
            if os.path.exists(STATUS_FILE):
                os.remove(STATUS_FILE)
            return
        tmp = STATUS_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, STATUS_FILE)
    except OSError:
        pass


def save_last_uploaded(paths):
    os.makedirs(CONFIG_DIR, mode=0o700, exist_ok=True)
    with open(LAST_UPLOAD_FILE, "w") as f:
        f.write("\n".join(paths) + "\n")


def load_last_uploaded():
    try:
        with open(LAST_UPLOAD_FILE) as f:
            return [l for l in f.read().splitlines() if l.strip()]
    except OSError:
        return []


def save_config(cfg):
    os.makedirs(CONFIG_DIR, mode=0o700, exist_ok=True)
    os.chmod(CONFIG_DIR, 0o700)
    tmp = CONFIG_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, CONFIG_FILE)
    os.chmod(CONFIG_FILE, 0o600)


# --------------------------------------------------------------------------
#  Helpers
# --------------------------------------------------------------------------
def rquote(path):
    """Quote a remote path for the remote shell, keeping a leading ~ live."""
    if path in ("~", "~/"):
        return path
    if path.startswith("~/"):
        return "~/" + shlex.quote(path[2:])
    return shlex.quote(path)


def rjoin(a, b):
    return b if b.startswith("/") else a.rstrip("/") + "/" + b


def rparent(p):
    p = p.rstrip("/")
    if not p or p == "~":
        return "/"
    parent = p.rsplit("/", 1)[0]
    return parent or "/"


# Remote listing. sh -c: the same commands whatever the login shell is (bash, tcsh, ...).
# The marker comes first, so text a login script prints is skipped; NUL separators keep every
# file name exact (spaces at the start, newlines, tabs).
LIST_MARK = "HATCH-LIST-1"
LIST_SCRIPT = ('cd "$1" && printf "%s\\0%s\\0%s\\0" ' + LIST_MARK + ' "$PWD" "$HOME" && '
               'find . -mindepth 1 -maxdepth 1 '
               '-printf "%M\\t%u\\t%g\\t%s\\t%TY-%Tm-%Td %TH:%TM\\t%P\\0"')
EXIST_SCRIPT = ('printf "%s\\0" ' + LIST_MARK + '; for p do '
                'if [ -e "$p" ] || [ -L "$p" ]; then printf "%s\\0" "$p"; fi; done')


KIND_SCRIPT = ('printf "%s\\0" ' + LIST_MARK + '; for p do '
               'if [ -d "$p" ] && [ ! -L "$p" ]; then k=d; '
               'elif [ -e "$p" ] || [ -L "$p" ]; then k=f; else k=-; fi; printf "%s\\0" "$k"; done')
# -n never replaces; mv -n can still exit 0 without moving, so the source must be gone
MOVE_SCRIPT = ('mv -n -- "$1" "$2" && if [ -e "$1" ] || [ -L "$1" ]; then '
               'echo "not moved: the target exists" >&2; exit 1; fi')


def list_command(path):
    return "sh -c {} hatch {}".format(shlex.quote(LIST_SCRIPT), rquote(path))


def existing_command(paths):
    return "sh -c {} hatch {}".format(shlex.quote(EXIST_SCRIPT),
                                      " ".join(rquote(p) for p in paths))


def kinds_command(paths):
    """For each path: d = folder, f = something else that exists, - = nothing there."""
    return "sh -c {} hatch {}".format(shlex.quote(KIND_SCRIPT),
                                      " ".join(rquote(p) for p in paths))


def parse_kinds(out, count):
    kinds = after_mark(out)
    if len(kinds) != count or any(k not in ("d", "f", "-") for k in kinds):
        raise ValueError("unexpected answer from the server")
    return kinds


def move_command(src, dst):
    return "sh -c {} hatch {} {}".format(shlex.quote(MOVE_SCRIPT), rquote(src), rquote(dst))


def plan_move(src, dst, kind_dst, kind_inside):
    """What Rename / Move does: ("move", ""), ("ask", question) or ("refuse", reason).
    kind_dst: what is at dst; kind_inside: what is at dst/<name of src> (d, f or -)."""
    name = src.rstrip("/").rsplit("/", 1)[-1]
    if kind_dst == "d":
        if kind_inside != "-":
            return ("refuse", "The folder {} already contains '{}'. Rename / Move never "
                              "replaces anything: choose another name, or delete the other "
                              "item first.".format(dst, name))
        return ("ask", "{} is a folder. Move '{}' into it?".format(dst, name))
    if kind_dst == "f":
        return ("refuse", "{} already exists. Rename / Move never replaces anything: choose "
                          "another name, or delete the other item first.".format(dst))
    return ("move", "")


def odd_name(name):
    """True for names with control characters or bytes that are not valid text: Hatch shows
    them escaped and does not act on them."""
    return "\ufffd" in name or any(not c.isprintable() and c != " " for c in name)


def shown_name(name):
    return "".join(c if c.isprintable() or c == " " else "\\x{:02x}".format(ord(c))
                   for c in name) if odd_name(name) else name


def after_mark(out):
    """The NUL-separated fields after the marker. ValueError if the marker is missing."""
    pos = out.find(LIST_MARK + "\0")
    if pos < 0:
        raise ValueError("unexpected answer from the server")
    return out[pos + len(LIST_MARK) + 1:].split("\0")[:-1]


def parse_listing(out):
    """(folder, home, entries) from list_command output; entries are
    (name, perm, owner, group, size, date) with the exact name. ValueError if the answer is
    not a listing or the folder path itself is odd."""
    fields = after_mark(out)
    if len(fields) < 2:
        raise ValueError("unexpected answer from the server")
    cwd, home = fields[0], fields[1]
    if not cwd.startswith("/") or odd_name(cwd):
        raise ValueError("the folder path contains control characters")
    entries = []
    for f in fields[2:]:
        parts = f.split("\t", 5)
        if len(parts) == 6:
            perm, own, grp, size, date, name = parts
            entries.append((name, perm, own, grp, size, date))
    entries.sort(key=lambda e: e[0].lower())
    return cwd, home, entries


def err_dialog(parent, text, secondary=None):
    d = Gtk.MessageDialog(transient_for=parent, modal=True,
                          message_type=Gtk.MessageType.ERROR,
                          buttons=Gtk.ButtonsType.OK, text=text)
    if secondary:
        d.format_secondary_text(secondary)
    d.run()
    d.destroy()


def confirm(parent, text, secondary=None):
    d = Gtk.MessageDialog(transient_for=parent, modal=True,
                          message_type=Gtk.MessageType.WARNING,
                          buttons=Gtk.ButtonsType.OK_CANCEL, text=text)
    if secondary:
        d.format_secondary_text(secondary)
    r = d.run()
    d.destroy()
    return r == Gtk.ResponseType.OK


def ask_text(parent, title, label, default="", password=False):
    d = Gtk.Dialog(title=title, transient_for=parent, modal=True)
    d.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "OK", Gtk.ResponseType.OK)
    d.set_default_response(Gtk.ResponseType.OK)
    box = d.get_content_area()
    box.set_spacing(8)
    box.set_border_width(10)
    box.add(Gtk.Label(label=label, xalign=0))
    e = Gtk.Entry(text=default, activates_default=True)
    e.set_width_chars(60)
    if password:
        e.set_visibility(False)
    box.add(e)
    d.show_all()
    r = d.run()
    val = e.get_text()
    d.destroy()
    return val if r == Gtk.ResponseType.OK else None


def ask_password(parent, title, label):
    """Password prompt with a 'Remember' tick box. Returns (password, remember) or
    (None, False) when cancelled."""
    d = Gtk.Dialog(title=title, transient_for=parent, modal=True)
    d.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "OK", Gtk.ResponseType.OK)
    d.set_default_response(Gtk.ResponseType.OK)
    box = d.get_content_area()
    box.set_spacing(8)
    box.set_border_width(10)
    box.add(Gtk.Label(label=label, xalign=0))
    e = Gtk.Entry(visibility=False, activates_default=True, width_chars=40)
    box.add(e)
    rem = Gtk.CheckButton(label="Remember this password (saved encrypted, "
                                "only after the login worked)")
    rem.set_active(True)
    box.add(rem)
    d.show_all()
    r = d.run()
    val, keep = e.get_text(), rem.get_active()
    d.destroy()
    return (val, keep) if r == Gtk.ResponseType.OK else (None, False)


# scp progress meter line, e.g. "big.key   45%  120MB   3.2MB/s   00:10 ETA"
PROGRESS_RE = re.compile(r"^(?P<name>.*?)\s+(?P<pct>\d{1,3})%\s+(?P<amt>\d+(?:\.\d+)?)\s?"
                         r"(?P<unit>[KMGTP]?)B\s+(?P<rate>\S+/s)\s*(?P<eta>.*)$")
# Only login prompts are answered, and only before the transfer has started. Servers word
# them differently, so any last line that contains "password" / "passphrase" and ends
# with ":" counts, e.g.
#   "user@host's password: "   "Password: "   "Login password:  "
#   "(user@host) Password: "   "Enter passphrase for key '/path': "
PASSWORD_RE = re.compile(r"(?:^|[\r\n])[^\r\n]*(?:password|passphrase)[^\r\n]*:[ \t]*$", re.I)
# No output at all for this long before the first progress line = the login hangs
# (e.g. a prompt nobody answers). The run is stopped instead of waiting forever.
LOGIN_TIMEOUT = 90
UNIT = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4, "P": 1024 ** 5}


def local_size(paths):
    total = 0
    for p in paths:
        if os.path.isfile(p):
            total += os.path.getsize(p)
        for root, dirs, files in os.walk(p):
            for fn in files:
                try:
                    total += os.path.getsize(os.path.join(root, fn))
                except OSError:
                    pass
    return total


class PtyProc:
    """Minimal Popen-like handle for a child running in a pseudo-terminal."""
    def __init__(self, pid):
        self.pid = pid
        self.rc = None

    def poll(self):
        return self.rc

    def terminate(self):
        try:
            os.kill(self.pid, signal.SIGTERM)
        except OSError:
            pass


def run_in_pty(argv, password, on_progress, set_proc):
    """Run scp in a pseudo-terminal so it prints its progress meter.
    Answers the password prompt itself. Returns (rc, other_output_text)."""
    pid, fd = pty.fork()
    if pid == 0:                                   # child
        try:
            os.execvpe(argv[0], argv, child_env())
        finally:
            os._exit(127)
    # wide terminal so file names are not cut short in the meter
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 250, 0, 0))
    try:                                           # never echo the password back
        attrs = termios.tcgetattr(fd)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
    except termios.error:
        pass
    proc = PtyProc(pid)
    set_proc(proc)
    buf, other, prompts, started = "", [], 0, False
    last_data, timed_out = time.time(), False
    while True:
        try:
            r, _, _ = select.select([fd], [], [], 0.5)
        except InterruptedError:
            continue
        if not r:
            if not started and not timed_out and time.time() - last_data > LOGIN_TIMEOUT:
                timed_out = True
                tail = buf.strip()[-120:]
                other.append(LOGIN_STUCK + (": " + tail if tail and not
                                            (password and password in tail) else ""))
                proc.terminate()
            continue
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        last_data = time.time()
        buf += data.decode(errors="replace")
        if not started and PASSWORD_RE.search(buf):
            prompts += 1
            if prompts > 1 or not password:        # second prompt = wrong password
                other.append(WRONG_PASSPHRASE if "passphrase" in buf.lower()
                             else WRONG_PASSWORD)
                proc.terminate()
            else:
                os.write(fd, (password + "\n").encode())
            buf = ""
            continue
        parts = re.split(r"[\r\n]", buf)
        buf = parts.pop()                          # incomplete tail
        for line in parts:
            line = line.strip()
            if not line:
                continue
            m = PROGRESS_RE.match(line)
            if m:
                started = True                     # login is over: answer no more prompts
                on_progress(m)
            elif not (password and password in line):   # keep the password out of logs
                other.append(line)
        # the meter redraws without a newline: parse the tail too
        m = PROGRESS_RE.match(buf.strip())
        if m:
            started = True
            on_progress(m)
    os.close(fd)
    _, st = os.waitpid(pid, 0)
    proc.rc = os.WEXITSTATUS(st) if os.WIFEXITED(st) else -1
    return proc.rc, "\n".join(other)


WRONG_PASSWORD = "[hatch] wrong password"
WRONG_PASSPHRASE = "[hatch] wrong key passphrase"
LOGIN_STUCK = "[hatch] login did not finish"
KEY_DIR = os.path.expanduser("~/.ssh")
# key files this tool generated
KEY_PREFIXES = ("hatch_",)


def child_env(secret=None):
    """Environment for ssh / scp / ssh-keygen: no DISPLAY / SSH_ASKPASS, so they ask on
    the terminal (answered by the tool) instead of opening a graphical prompt."""
    env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "SSH_ASKPASS")}
    if secret:
        env["SSHPASS"] = secret
    return env


def _secret_spawn(argv, env):
    """sshpass gets the secret through a pipe (-d fd) instead of SSHPASS in the environment,
    which other processes of this user could read in /proc. Returns (argv, env, fds)."""
    env = dict(env if env is not None else child_env())
    secret = env.pop("SSHPASS", None)
    if not secret or not argv or argv[0] != "sshpass":
        return argv, env, ()
    r = secret_pipe(secret)
    i = argv.index("-e")
    return argv[:i] + ["-d", str(r)] + argv[i + 1:], env, (r,)


def run_secret(argv, env, **kw):
    """subprocess.run with the secret from child_env(secret) passed through a pipe."""
    argv, env, fds = _secret_spawn(argv, env)
    try:
        return subprocess.run(argv, env=env, pass_fds=fds, **kw)
    finally:
        for fd in fds:
            os.close(fd)


def popen_secret(argv, env, **kw):
    """subprocess.Popen like run_secret."""
    argv, env, fds = _secret_spawn(argv, env)
    try:
        return subprocess.Popen(argv, env=env, pass_fds=fds, **kw)
    finally:
        for fd in fds:
            os.close(fd)


def is_key(a):
    return bool(a) and a.get("auth") == "key"


def auth_opts(a, secret):
    """ssh/scp options for the account's login method."""
    if is_key(a):
        o = ["-i", a.get("key_path", ""), "-o", "IdentitiesOnly=yes",
             "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no"]
        return SSH_OPTS + o + ([] if secret else ["-o", "BatchMode=yes"])
    if secret:
        return SSH_OPTS + ["-o", "PreferredAuthentications=password,keyboard-interactive"]
    return SSH_OPTS + ["-o", "BatchMode=yes"]      # no password: default ~/.ssh key


def sshpass_cmd(a, secret, args):
    """Prefix sshpass when a password / key passphrase must be typed."""
    if not secret:
        return args
    if is_key(a):
        return ["sshpass", "-P", "passphrase", "-e"] + args
    return ["sshpass", "-e"] + args


def check_key_file(path):
    """Checks a private key before it is used.
    Returns (ok, needs_passphrase, problem_headline, advice)."""
    if not path:
        return (False, False, "No SSH key file is chosen for this account.",
                "Edit the account: choose a key file, or click 'Generate new key'.")
    if not os.path.exists(path):
        return (False, False, "SSH key file not found:\n" + path,
                "The file was moved or deleted. Edit the account and choose the key "
                "again, or generate a new one.")
    if path.endswith(".pub"):
        return (False, False, "This is the PUBLIC key (.pub): " + os.path.basename(path),
                "Choose the private key: the same file name without '.pub'.")
    try:
        if os.stat(path).st_mode & 0o077:          # ssh refuses keys others can read
            os.chmod(path, 0o600)
    except OSError as ex:
        return (False, False, "Cannot read the SSH key file: " + str(ex),
                "Check that the file belongs to you.")
    p = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", path], stdin=subprocess.DEVNULL,
                       env=child_env(),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode == 0:
        return True, False, "", ""
    err = p.stderr.decode(errors="replace").lower()
    if "passphrase" in err:
        return True, True, "", ""
    return (False, False, "This file is not a valid SSH private key:\n" + path,
            "Choose the right key file (e.g. id_rsa, id_ed25519), or generate a new key.\n"
            "Details: " + p.stderr.decode(errors="replace").strip())


def check_passphrase(path, passphrase):
    """True if the passphrase opens the key (not passed on the command line)."""
    p = run_secret(["sshpass", "-P", "passphrase", "-e", "ssh-keygen", "-y", "-f", path],
                   child_env(passphrase), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE)
    return p.returncode == 0


def _path_for(text, pattern):
    """The file name in an error line such as 'scp: /data/x: No such file or directory'."""
    for line in text.splitlines():
        if pattern.lower() in line.lower():
            line = re.sub(r"^(scp|ls|cd|chmod|mv|rm|mkdir|du|bash|tcsh|sh)\s*:\s*", "",
                          line.strip())
            return line.split(": ")[0].strip() if ": " in line else line
    return ""


def explain(rc, text, a=None):
    """Turns a failed ssh/scp run into (headline, advice, action).
    action = None or "remove_host_key"."""
    t = text or ""
    low = t.lower()
    who = "{}@{}".format(a["user"], a["host"]) if a else "the server"
    host = a["host"] if a else "the server"
    key = is_key(a)

    if WRONG_PASSPHRASE in t or "incorrect passphrase" in low or "bad passphrase" in low \
            or (rc == 5 and key):
        return ("Wrong passphrase for the SSH key.",
                "Edit the account and enter the correct key passphrase.", None)
    if "remote host identification has changed" in low or \
            "host key verification failed" in low or rc == 6:
        return ("The server's identity (host key) has changed for {}.".format(host),
                "This happens after the server was reinstalled or replaced - or when someone "
                "pretends to be the server. Click 'Check new server key...' to see the new "
                "fingerprint and compare it with the server admin before you accept it.", "remove_host_key")
    if "could not resolve hostname" in low or "name or service not known" in low:
        return ("Server name '{}' was not found.".format(host),
                "Check the host name in the account (e.g. server.example.com) and that you are "
                "connected to the right network / VPN.", None)
    if "connection timed out" in low or "operation timed out" in low or \
            "no route to host" in low or "network is unreachable" in low:
        return ("Server {} cannot be reached (no answer).".format(host),
                "Check the network / VPN connection. The server may also be down.",
                None)
    if "connection refused" in low:
        return ("Server {} refused the connection.".format(host),
                "SSH is not running on that server, or the host name is wrong.", None)
    if "unprotected private key file" in low or "bad permissions" in low:
        return ("SSH refused the key file because other users can read it.",
                "Run: chmod 600 <key file>   (the tool fixes this itself on the next try).",
                None)
    if ("load key" in low and "invalid format" in low) or "not a key file" in low:
        return ("The SSH key file is not a valid private key.",
                "Edit the account and choose the right key, or generate a new key.", None)
    if "too many authentication failures" in low:
        return ("The server stopped the login after too many attempts.",
                "Wait a moment and try again. If you use a key, check it is the right one.",
                None)
    if LOGIN_STUCK in t:
        return ("The login to {} did not finish.".format(host),
                "The server asked something the tool could not answer, or stopped "
                "responding. Details: {}".format(t[t.index(LOGIN_STUCK):].splitlines()[0]),
                None)
    if WRONG_PASSWORD in t or "permission denied, please try again" in low or \
            re.search(r"permission denied \((publickey|password|gssapi|keyboard)", low) or \
            (rc == 5 and not key):
        if key:
            return ("The server refused your SSH key for {}.".format(who),
                    "The key is wrong or not installed on the server for this user. Edit the "
                    "account and click 'Install key on server' (needs the password once), "
                    "choose another key, or switch the login to Password.", None)
        return ("Wrong password for {}.".format(who),
                "Edit the account and correct the password (it may have been changed on "
                "the server). Unsaved passwords are asked again next time.", None)
    if "no such file or directory" in low:
        p = _path_for(t, "no such file or directory")
        return ("Not found: {}".format(p or "(file or folder)"),
                "Check the path: the file or folder does not exist (spelling, upper/lower "
                "case, or it was moved/deleted).", None)
    if "permission denied" in low:
        p = _path_for(t, "permission denied")
        return ("No permission for: {}".format(p or "(file or folder)"),
                "Your user has no right to read/write there. Ask the owner of the folder to "
                "give your group access (e.g. chmod g+rwX), or use another folder.", None)
    if "disk quota exceeded" in low:
        return ("Disk quota exceeded.", "Your storage limit is full. Delete old data first.",
                None)
    if "no space left on device" in low:
        return ("The disk is full (no space left on device).",
                "Free some space on the target disk and try again.", None)
    if "not a directory" in low:
        p = _path_for(t, "not a directory")
        return ("Not a folder: {}".format(p or ""),
                "The target path is a file, not a folder. Check the path.", None)
    if "lost connection" in low or "connection closed" in low or "broken pipe" in low or \
            "connection reset" in low:
        return ("The connection to the server was lost.",
                "Check the network and try again. A partly copied file may be left over.",
                None)
    if "command not found" in low or rc == 127:
        return ("A required program is missing.", t.strip()[-300:], None)
    if rc in (-15, 143):
        return ("Cancelled.", "", None)
    return ("The operation failed (exit code {}).".format(rc),
            "See the details below." if t.strip() else
            "No message from the server. Check the network and the account settings.", None)


def problem_dialog(parent, title, headline, advice, details="", action=None, host=None):
    """Shows a problem in plain words; raw output in a 'Details' section."""
    d = Gtk.MessageDialog(transient_for=parent, modal=True,
                          message_type=Gtk.MessageType.ERROR,
                          buttons=Gtk.ButtonsType.NONE, text=headline)
    d.set_title(title)
    if advice:
        d.format_secondary_text(advice)
    if action == "remove_host_key":
        d.add_button("Check new server key...", 1)
    d.add_button("OK", Gtk.ResponseType.OK)
    if details.strip():
        exp = Gtk.Expander(label="Details")
        tv = Gtk.TextView(editable=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        tv.get_buffer().set_text(details.strip())
        sw = Gtk.ScrolledWindow()
        sw.set_size_request(560, 140)
        sw.add(tv)
        exp.add(sw)
        d.get_message_area().pack_end(exp, False, False, 0)
        exp.show_all()
    r = d.run()
    d.destroy()
    if r == 1 and host and replace_host_key(parent, host):
        return "host_key_removed"
    return None


def info_dialog(parent, text, secondary=None):
    d = Gtk.MessageDialog(transient_for=parent, modal=True, message_type=Gtk.MessageType.INFO,
                          buttons=Gtk.ButtonsType.OK, text=text)
    if secondary:
        d.format_secondary_text(secondary)
    d.run()
    d.destroy()


def run_wait(parent, argv, env=None, message="Working ..."):
    """Runs a command while a small 'working' window keeps the UI alive.
    Returns (rc, combined_output)."""
    env = env or child_env()

    def fn():
        try:
            p = run_secret(argv, env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            return p.returncode, p.stdout.decode(errors="replace")
        except FileNotFoundError as ex:
            return 127, "command not found: {}".format(ex.filename)
        except subprocess.TimeoutExpired:
            return -1, "Connection timed out (no answer in 120 s)"
    return run_wait_fn(parent, fn, message)


def pty_answer(argv, secret, timeout=60):
    """Runs argv in a pseudo-terminal and answers every passphrase prompt with secret
    (never on the command line). Returns (rc, output without the secret)."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvpe(argv[0], argv, child_env())
        finally:
            os._exit(127)
    try:
        attrs = termios.tcgetattr(fd)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
    except termios.error:
        pass
    buf, out, answered, end = "", "", 0, time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.5)
        if not r:
            continue
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        buf += data.decode(errors="replace")
        if re.search(r"passphrase[^\n]*:\s*$", buf, re.I) and answered < 3:
            os.write(fd, (secret + "\n").encode())
            answered += 1
            out += buf
            buf = ""
    out += buf
    os.close(fd)
    if time.time() >= end:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    _, st = os.waitpid(pid, 0)
    rc = os.WEXITSTATUS(st) if os.WIFEXITED(st) else -1
    return rc, out.replace(secret, "***")


def run_wait_fn(parent, fn, message="Working ..."):
    """Runs fn() in a thread while a small 'working' window keeps the UI alive."""
    res = {}

    def work():
        try:
            res["v"] = fn()
        except Exception as ex:  # noqa
            res["v"] = (-1, str(ex))
    w = Gtk.Window(title=APP_TITLE, transient_for=parent, modal=True, deletable=False)
    w.set_position(Gtk.WindowPosition.CENTER_ON_PARENT)
    box = Gtk.Box(spacing=10, border_width=16)
    sp = Gtk.Spinner()
    sp.start()
    box.add(sp)
    box.add(Gtk.Label(label=message))
    w.add(box)
    w.show_all()
    th = threading.Thread(target=work, daemon=True)
    th.start()
    while th.is_alive():
        Gtk.main_iteration_do(False)
        time.sleep(0.02)
    w.destroy()
    return res["v"]


MODE_RE = re.compile(r"^([0-7]{3,4}|[ugoa]*[-+=][rwxXst]*(,[ugoa]*[-+=][rwxXst]*)*)$")


def mode_gives_others_write(mode):
    if re.match(r"^[0-7]{3,4}$", mode):
        return bool(int(mode[-1]) & 2)
    for part in mode.split(","):
        m = re.match(r"^([ugoa]*)([-+=])([rwxXst]*)$", part)
        if m and m.group(2) in "+=" and "w" in m.group(3) and \
                (m.group(1) == "" or "a" in m.group(1) or "o" in m.group(1)):
            return True
    return False


def keep_both_name(name):
    """'file.key' -> 'file_20261207_113501.key' (folders: name_20261207_113501)."""
    stamp = time.strftime("%Y%m%d_%H%M%S")
    base, ext = os.path.splitext(name)
    if not base or base.startswith("."):
        base, ext = name, ""
    return "{}_{}{}".format(base, stamp, ext)


def ask_overwrite(parent, where, names):
    """Returns 'overwrite' | 'skip' | 'rename' | None (cancel)."""
    d = Gtk.MessageDialog(transient_for=parent, modal=True,
                          message_type=Gtk.MessageType.QUESTION,
                          buttons=Gtk.ButtonsType.NONE,
                          text="Already exists {}:".format(where))
    d.format_secondary_text("\n".join(names[:15]) + ("\n..." if len(names) > 15 else "") +
                            "\n\nKeep both: the new copy gets a date/time added to its name.")
    d.add_buttons("Cancel", 0, "Skip these", 2, "Keep both", 3, "Overwrite", 1)
    r = d.run()
    d.destroy()
    return {1: "overwrite", 2: "skip", 3: "rename"}.get(r)


def remove_key_from_server(parent, a, secret):
    """Deletes the account's public key from ~/.ssh/authorized_keys on the server (a backup
    authorized_keys.bak_hatch is kept). Returns (ok, output)."""
    pub = a.get("key_path", "") + ".pub"
    try:
        with open(pub) as f:
            blob = f.read().split()[1]
    except (OSError, IndexError):
        return False, "public key file missing: " + pub
    cmd = ("cd ~/.ssh && cp authorized_keys authorized_keys.bak_hatch && "
           "( grep -v -F {k} authorized_keys ; true ) > ak.tmp_hatch && "
           "chmod 600 ak.tmp_hatch && mv ak.tmp_hatch authorized_keys && echo KEY-REMOVED"
           ).format(k=shlex.quote(blob))
    argv = sshpass_cmd(a, secret, ["ssh"] + auth_opts(a, secret) +
                       ["{}@{}".format(a["user"], a["host"]), cmd])
    rc, out = run_wait(parent, argv, child_env(secret),
                       "Removing the key from {} ...".format(a["host"]))
    return rc == 0 and "KEY-REMOVED" in out, out


def host_is_known(host):
    p = subprocess.run(["ssh-keygen", "-F", host, "-f", KNOWN_HOSTS], env=child_env(),
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    return p.returncode == 0


def _scan_host(parent, host):
    """Server keys + fingerprints, or None (problem shown)."""
    rc, out = run_wait(parent, ["ssh-keyscan", "-T", "15", host],
                       message="Reading the identity of {} ...".format(host))
    keys = [l for l in out.splitlines() if l and not l.startswith("#") and
            len(l.split()) >= 3 and l.split()[0] == host]
    if not keys:
        head, adv, _ = explain(rc, out or "Connection timed out", {"user": "?", "host": host})
        problem_dialog(parent, "Server identity", "Could not read the identity of {}: {}"
                       .format(host, head), adv, out)
        return None
    p = subprocess.run(["ssh-keygen", "-l", "-f", "-"], input="\n".join(keys).encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=child_env())
    fps = [" ".join((l.split()[1], l.split()[-1])) for l in p.stdout.decode().splitlines()
           if len(l.split()) >= 3]
    return keys, fps


def _trust_dialog(parent, host, fps, replacing):
    d = Gtk.Dialog(title="Server identity - " + host, transient_for=parent, modal=True)
    d.add_button("Cancel", Gtk.ResponseType.CANCEL)
    ok = d.add_button("Replace and trust" if replacing else "Trust this server",
                      Gtk.ResponseType.OK)
    ok.set_sensitive(False)
    box = d.get_content_area()
    box.set_spacing(8)
    box.set_border_width(12)
    if replacing:
        msg = ("<b>The identity of {} has CHANGED.</b>\n\nThis is normal only after the "
               "server was reinstalled or replaced. Otherwise someone may be pretending to "
               "be the server to catch your password.\nCompare the new fingerprint below "
               "with the server admin before you continue.")
    else:
        msg = ("<b>First connection to {}.</b>\n\nTo be sure it is the real server, "
               "compare this fingerprint with the server admin (once). It is then "
               "remembered and checked at every connection.")
    lbl = Gtk.Label(xalign=0)
    lbl.set_markup(msg.format(GLib.markup_escape_text(host)))
    lbl.set_line_wrap(True)
    lbl.set_max_width_chars(70)
    box.add(lbl)
    fp = Gtk.Label(xalign=0, selectable=True)
    fp.set_markup("<tt>" + GLib.markup_escape_text("\n".join(fps)) + "</tt>")
    box.add(fp)
    chk = Gtk.CheckButton(label="I have checked the fingerprint (or I trust this network "
                                "and server)")
    chk.connect("toggled", lambda b: ok.set_sensitive(b.get_active()))
    box.add(chk)
    d.show_all()
    r = d.run()
    d.destroy()
    return r == Gtk.ResponseType.OK


def _add_known(keys):
    os.makedirs(os.path.dirname(KNOWN_HOSTS), mode=0o700, exist_ok=True)
    fd = os.open(KNOWN_HOSTS, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write("\n".join(keys) + "\n")


def ensure_host_trusted(parent, host):
    """True if the server's key is known (or the user just accepted it)."""
    if host_is_known(host):
        return True
    res = _scan_host(parent, host)
    if not res or not _trust_dialog(parent, host, res[1], replacing=False):
        return False
    _add_known(res[0])
    return True


def replace_host_key(parent, host):
    """Changed server key: show the new fingerprint; replace only after confirmation."""
    res = _scan_host(parent, host)
    if not res or not _trust_dialog(parent, host, res[1], replacing=True):
        return False
    subprocess.run(["ssh-keygen", "-R", host, "-f", KNOWN_HOSTS], env=child_env(),
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _add_known(res[0])
    return True


def ask_new_master(parent, title, intro):
    """Asks a new master password twice (min. MIN_MASTER characters). None = cancelled."""
    while True:
        d = Gtk.Dialog(title=title, transient_for=parent, modal=True)
        d.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "OK", Gtk.ResponseType.OK)
        d.set_default_response(Gtk.ResponseType.OK)
        box = d.get_content_area()
        box.set_spacing(8)
        box.set_border_width(12)
        box.add(Gtk.Label(label=intro, xalign=0))
        e1 = Gtk.Entry(visibility=False, activates_default=True)
        e2 = Gtk.Entry(visibility=False, activates_default=True)
        hint = Gtk.Label(xalign=0)
        box.add(e1)
        box.add(Gtk.Label(label="Repeat:", xalign=0))
        box.add(e2)
        box.add(hint)

        def upd(*_):
            n = len(e1.get_text())
            hint.set_markup("<small>{} / {} characters minimum. A short sentence is easy "
                            "to remember and strong.</small>".format(n, MIN_MASTER))
        e1.connect("changed", upd)
        upd()
        d.show_all()
        r = d.run()
        p1, p2 = e1.get_text(), e2.get_text()
        d.destroy()
        if r != Gtk.ResponseType.OK:
            return None
        if len(p1) < MIN_MASTER:
            err_dialog(parent, "The master password needs at least {} characters."
                       .format(MIN_MASTER))
        elif p1 != p2:
            err_dialog(parent, "The two passwords do not match.")
        else:
            return p1


# --------------------------------------------------------------------------
#  Master password dialog
# --------------------------------------------------------------------------
def master_password_flow(cfg, reason=""):
    """Returns master password, or None if the user cancelled. reason: shown above the
    prompt (e.g. why it is asked again)."""
    first = not cfg.get("check")
    while True:
        d = Gtk.Dialog(title=APP_TITLE + " - master password", modal=True)
        d.add_buttons("Quit", Gtk.ResponseType.CANCEL,
                      "OK", Gtk.ResponseType.OK)
        d.set_default_response(Gtk.ResponseType.OK)
        box = d.get_content_area()
        box.set_spacing(8)
        box.set_border_width(12)
        if first:
            p = ask_new_master(None, APP_TITLE + " - create master password",
                               "Create a master password (at least {} characters).\n"
                               "It encrypts the saved server passwords. You type it once "
                               "each time the tool starts.".format(MIN_MASTER))
            if p is None:
                return None
            cfg["check"] = encrypt(CHECK_TOKEN, p, CHECK_CONTEXT)
            cfg["version"] = CONFIG_VERSION
            save_config(cfg)
            return p
        msg = (reason + "\n\n" if reason else "") + "Enter your master password:"
        msg += ("\n\nWithout the master password: right-click the app icon >\n"
                "'Manual mode (terminal)', or run hatch_manual.sh.")
        box.add(Gtk.Label(label=msg, xalign=0))
        e1 = Gtk.Entry(visibility=False, activates_default=True)
        box.add(e1)
        d.show_all()
        r = d.run()
        p1 = e1.get_text()
        d.destroy()
        if r != Gtk.ResponseType.OK:
            return None
        try:
            if decrypt(cfg["check"], p1, CHECK_CONTEXT) == CHECK_TOKEN:
                return p1
        except ValueError:
            pass
        err_dialog(None, "Wrong master password.")


# --------------------------------------------------------------------------
#  Account editor
# --------------------------------------------------------------------------
class AccountDialog(Gtk.Dialog):
    """Account editor: user, host, login by password or SSH key (choose / generate /
    install on server / test)."""
    def __init__(self, parent, acc, master):
        super().__init__(title="Account", transient_for=parent, modal=True)
        self.add_buttons("Cancel", Gtk.ResponseType.CANCEL,
                         "Save", Gtk.ResponseType.OK)
        self.set_default_response(Gtk.ResponseType.OK)
        self.master = master
        g = Gtk.Grid(column_spacing=8, row_spacing=6, border_width=12)
        self.get_content_area().add(g)

        def dec(field):
            try:
                return decrypt(acc[field], master, secret_context(acc, field)) \
                    if acc.get(field) else ""
            except ValueError:
                return ""
        self.e_label = Gtk.Entry(text=acc.get("label", ""))
        self.e_user = Gtk.Entry(text=acc.get("user", ""))
        self.e_host = Gtk.Entry(text=acc.get("host", DEFAULT_HOST))
        self.e_host.set_placeholder_text("e.g. server.example.com or an IP address")
        self.e_dir = Gtk.Entry(text=acc.get("default_dir", ""))
        self.e_dir.set_width_chars(50)
        row = 0
        for t, w in (("Name (display):", self.e_label), ("User:", self.e_user),
                     ("Server host:", self.e_host), ("Start directory:", self.e_dir)):
            g.attach(Gtk.Label(label=t, xalign=1), 0, row, 1, 1)
            w.set_hexpand(True)
            g.attach(w, 1, row, 3, 1)
            row += 1

        # login method
        g.attach(Gtk.Label(label="Login with:", xalign=1), 0, row, 1, 1)
        self.r_pw = Gtk.RadioButton.new_with_label(None, "Password")
        self.r_key = Gtk.RadioButton.new_with_label_from_widget(self.r_pw, "SSH key")
        rb = Gtk.Box(spacing=12)
        rb.add(self.r_pw)
        rb.add(self.r_key)
        g.attach(rb, 1, row, 3, 1)
        row += 1

        # password
        self.e_pw = Gtk.Entry(text=dec("password"), visibility=False, activates_default=True)
        show = Gtk.CheckButton(label="show")
        show.connect("toggled", lambda b: self.e_pw.set_visibility(b.get_active()))
        g.attach(Gtk.Label(label="Password:", xalign=1), 0, row, 1, 1)
        g.attach(self.e_pw, 1, row, 2, 1)
        g.attach(show, 3, row, 1, 1)
        row += 1

        # key
        self.key_widgets = []
        self.e_key = Gtk.Entry(text=acc.get("key_path", ""))
        self.e_key.set_placeholder_text("private key file, e.g. ~/.ssh/id_rsa")
        b_browse = Gtk.Button(label="Browse...")
        b_browse.connect("clicked", self.on_browse)
        b_gen = Gtk.Button(label="Generate new key")
        b_gen.connect("clicked", self.on_generate)
        l_key = Gtk.Label(label="Key file:", xalign=1)
        g.attach(l_key, 0, row, 1, 1)
        g.attach(self.e_key, 1, row, 1, 1)
        g.attach(b_browse, 2, row, 1, 1)
        g.attach(b_gen, 3, row, 1, 1)
        row += 1
        self.e_kpass = Gtk.Entry(text=dec("key_pass"), visibility=False)
        self.e_kpass.set_placeholder_text("only if the key has a passphrase")
        l_kp = Gtk.Label(label="Key passphrase:", xalign=1)
        g.attach(l_kp, 0, row, 1, 1)
        g.attach(self.e_kpass, 1, row, 3, 1)
        row += 1
        b_inst = Gtk.Button(label="Install key on server...")
        b_inst.connect("clicked", self.on_install)
        self.key_widgets = [l_key, self.e_key, b_browse, b_gen, l_kp, self.e_kpass, b_inst]

        bb = Gtk.Box(spacing=6)
        bb.add(b_inst)
        b_test = Gtk.Button(label="Test login")
        b_test.connect("clicked", self.on_test)
        bb.add(b_test)
        g.attach(bb, 1, row, 3, 1)
        row += 1
        hint = Gtk.Label(xalign=0)
        hint.set_markup(
            "<small>Password: leave empty to be asked each time. Saved passwords and "
            "passphrases are encrypted.\nSSH key: 'Generate new key' makes one in ~/.ssh, "
            "'Install key on server' copies it there\n(asks the password once). Then no "
            "password is needed any more.</small>")
        g.attach(hint, 1, row, 3, 1)

        self.r_key.set_active(acc.get("auth") == "key")
        self.r_pw.connect("toggled", lambda b: self.sync())
        self.pw_widgets = [self.e_pw, show]
        self.sync()
        self.show_all()

    def sync(self):
        key = self.r_key.get_active()
        for w in self.key_widgets:
            w.set_sensitive(key)

    def current(self):
        """Account as typed so far (secrets in clear text, not saved)."""
        return {"label": self.e_label.get_text().strip(),
                "user": self.e_user.get_text().strip(),
                "host": self.e_host.get_text().strip() or DEFAULT_HOST,
                "auth": "key" if self.r_key.get_active() else "password",
                "key_path": os.path.expanduser(self.e_key.get_text().strip())}

    def on_browse(self, b):
        d = Gtk.FileChooserDialog(title="Choose the PRIVATE key file (not .pub)",
                                  transient_for=self, action=Gtk.FileChooserAction.OPEN)
        d.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Select", Gtk.ResponseType.OK)
        d.set_show_hidden(True)
        if os.path.isdir(KEY_DIR):
            d.set_current_folder(KEY_DIR)
        if d.run() == Gtk.ResponseType.OK:
            self.e_key.set_text(d.get_filename())
        d.destroy()

    def on_generate(self, b):
        a = self.current()
        bad = valid_account(a)
        if bad:
            return problem_dialog(self, "Generate key", bad[0], bad[1])
        name = "hatch_{}_{}".format(a["user"], a["host"].split(".")[0])
        path = os.path.join(KEY_DIR, name)
        if os.path.exists(path):
            ok, needs, _, _ = check_key_file(path)
            usable = ok and (not needs or (self.e_key.get_text() and self.e_kpass.get_text()))
            if usable:
                if not confirm(self, "A key for this account exists already:\n" + path,
                               "OK = use this existing key.  (Nothing is overwritten.)"):
                    return
                self.e_key.set_text(path)
                self.r_key.set_active(True)
                return
            if not confirm(self, "An older key for this account exists but cannot be used:\n"
                           + path, "Its passphrase is unknown. OK = replace it with a new key."):
                return
            for p in (path, path + ".pub"):
                if os.path.exists(p):
                    os.remove(p)
        os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
        # random passphrase: the key file alone is useless; the passphrase is saved
        # encrypted with the master password, so you never type it
        passphrase = secrets.token_urlsafe(24)
        rc, out = run_wait_fn(self, lambda: pty_answer(
            ["ssh-keygen", "-q", "-t", "ed25519", "-C",
             "hatch {}@{}".format(a["user"], a["host"]), "-f", path], passphrase),
            "Generating key ...")
        if rc != 0 or not os.path.exists(path):
            return problem_dialog(self, "Generate key", "Could not generate the key.",
                                  "ssh-keygen reported a problem.", out)
        self.e_key.set_text(path)
        self.e_kpass.set_text(passphrase)
        self.r_key.set_active(True)
        info_dialog(self, "Key ready:\n" + path,
                    "It is protected by a random passphrase that is saved (encrypted) in "
                    "this account - you never need to type it. Click Save afterwards.\n\n"
                    "Next: 'Install key on server...' (asks the password once).")

    def on_install(self, b):
        a = self.current()
        bad = valid_account(a)
        if bad:
            return problem_dialog(self, "Install key", bad[0], bad[1])
        ok, needs, head, adv = check_key_file(a["key_path"])
        if not ok:
            return problem_dialog(self, "Install key", head, adv)
        kp = self.e_kpass.get_text()
        if needs and not (kp and check_passphrase(a["key_path"], kp)):
            return problem_dialog(self, "Install key", "The key passphrase is missing or wrong.",
                                  "Enter the correct 'Key passphrase' first.")
        if not ensure_host_trusted(self, a["host"]):
            return
        pub = a["key_path"] + ".pub"
        if not os.path.exists(pub):                # recreate the public half if missing
            argv = (["sshpass", "-P", "passphrase", "-e"] if needs else []) + \
                ["ssh-keygen", "-y", "-f", a["key_path"]]
            p = run_secret(argv, child_env(kp if needs else None),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL)
            if p.returncode != 0:
                return problem_dialog(self, "Install key",
                                      "The public key (.pub) is missing and could not be "
                                      "made from the private key.", "",
                                      p.stderr.decode(errors="replace"))
            with open(pub, "wb") as f:
                f.write(p.stdout)
        pw = self.e_pw.get_text() or ask_text(
            self, "Install key", "Server password for {}@{}\n(used once to install the key):"
            .format(a["user"], a["host"]), password=True)
        if not pw:
            return
        # -f: do not test-login with the (passphrase protected) key first
        argv = ["sshpass", "-e", "ssh-copy-id", "-f", "-i", pub] + SSH_OPTS + \
               ["-o", "PubkeyAuthentication=no",
                "-o", "PreferredAuthentications=password,keyboard-interactive",
                "{}@{}".format(a["user"], a["host"])]
        rc, out = run_wait(self, argv, child_env(pw),
                           "Installing key on {} ...".format(a["host"]))
        if rc != 0:
            head, adv, act = explain(rc, out, dict(a, auth="password"))
            return problem_dialog(self, "Install key", "Key NOT installed: " + head, adv,
                                  out, act, a["host"])
        info_dialog(self, "Key installed on {}.".format(a["host"]),
                    "Click 'Test login' to check it, then Save.")

    def on_test(self, b):
        a = self.current()
        bad = valid_account(a)
        if bad:
            return problem_dialog(self, "Test login", bad[0], bad[1])
        if not ensure_host_trusted(self, a["host"]):
            return
        secret = self.e_kpass.get_text() if is_key(a) else self.e_pw.get_text()
        if is_key(a):
            ok, needs, head, adv = check_key_file(a["key_path"])
            if not ok:
                return problem_dialog(self, "Test login", head, adv)
            if needs and not secret:
                return problem_dialog(self, "Test login", "This key has a passphrase.",
                                      "Enter it in 'Key passphrase'.")
            if needs and not check_passphrase(a["key_path"], secret):
                return problem_dialog(self, "Test login", "Wrong passphrase for the SSH key.",
                                      "Enter the correct passphrase.")
            if not needs:
                secret = ""
        argv = sshpass_cmd(a, secret, ["ssh"] + auth_opts(a, secret) +
                           ["{}@{}".format(a["user"], a["host"]), "echo LOGIN-OK"])
        env = child_env(secret)
        rc, out = run_wait(self, argv, env, "Testing login to {} ...".format(a["host"]))
        if rc == 0 and "LOGIN-OK" in out:
            return info_dialog(self, "Login OK: {}@{}".format(a["user"], a["host"]),
                               "with " + ("SSH key " + a["key_path"] if is_key(a)
                                          else "password" if secret else "default SSH key"))
        head, adv, act = explain(rc, out, a)
        problem_dialog(self, "Test login", head, adv, out, act, a["host"])

    def result(self):
        a = self.current()
        a["label"] = a["label"] or a["user"]
        a["default_dir"] = self.e_dir.get_text().strip()
        pw, kp = self.e_pw.get_text(), self.e_kpass.get_text()
        # encrypted for the account as it is now: a changed user or host re-encrypts
        a["password"] = encrypt(pw, self.master, secret_context(a, "password")) if pw else ""
        a["key_pass"] = encrypt(kp, self.master, secret_context(a, "key_pass")) if kp else ""
        return a


# --------------------------------------------------------------------------
#  Programs of the other PC, shown on this screen
# --------------------------------------------------------------------------
# Prints every application launcher of the other PC, each after a line "@@<path>".
LIST_PROGRAMS = ("for d in ~/.local/share/applications /usr/local/share/applications "
                 "/usr/share/applications; do for f in $d/*.desktop; do "
                 "[ -r \"$f\" ] && echo \"@@$f\" && cat \"$f\" && echo; done; done; true")


def parse_programs(text):
    """Output of LIST_PROGRAMS -> sorted [(name, command)]."""
    found, seen = {}, set()
    for block in text.split("@@")[1:]:
        path, _, body = block.partition("\n")
        ident = path.rsplit("/", 1)[-1]
        if ident in seen or "[Desktop Entry]" not in body:
            continue                                   # a user's own launcher wins
        seen.add(ident)
        body = re.split(r"\n\[", body.split("[Desktop Entry]", 1)[1])[0]
        d = dict(ln.split("=", 1) for ln in body.splitlines()
                 if "=" in ln and not ln.startswith("#"))
        d = {k.strip(): v.strip() for k, v in d.items()}
        if d.get("NoDisplay") == "true" or d.get("Hidden") == "true" or \
                d.get("Terminal") == "true" or d.get("Type") != "Application":
            continue
        cmd = re.sub(r"\s*%[a-zA-Z]", "", d.get("Exec", "")).strip()
        if d.get("Name") and cmd:
            found.setdefault(d["Name"], cmd)
    return sorted(found.items(), key=lambda x: x[0].lower())


ISOLATED = "HATCH-PROGRAM-ISOLATED"
# ways a start script cuts its program off from the network (and so from this screen)
ISOLATED_RE = r"ip +netns +exec|unshare +(.* )?(-[a-zA-Z]*n|--net)|--net=none"


def program_word(cmd):
    """The program in a command line, without a leading sudo / env / NAME=value."""
    try:
        words = shlex.split(cmd)
    except ValueError:
        return ""
    for w in words:
        if w in ("sudo", "env", "exec", "nohup") or w.startswith("-") or \
                re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w):
            continue
        return w
    return ""


def remote_program(cmd, check=True):
    """Command line for the other PC. Its own D-Bus session: without it, programs that are
    already open there would open the new window on that PC's screen instead of here.
    check: stop first if the program is a script that cuts itself off from the network."""
    q, word = shlex.quote(cmd), program_word(cmd)
    test = ""
    if check and word:
        test = ("p=$(command -v {} 2>/dev/null); if [ -f \"$p\" ] && [ -r \"$p\" ] && "
                "head -c 65536 \"$p\" | grep -Iv '^ *#' | grep -Eq -e {}; "
                "then echo {}; exit 97; fi; ".format(rquote(word), shlex.quote(ISOLATED_RE),
                                                    ISOLATED))
    # sh -c: the login shell of the other PC may be csh
    return "sh -c " + shlex.quote(
        "cd; " + test + "if command -v dbus-run-session >/dev/null 2>&1; "
        "then exec dbus-run-session -- sh -c {0}; else exec sh -c {0}; fi".format(q))


# X errors of a program that may not use this screen fully (untrusted X11 forwarding)
X_DENIED_RE = re.compile(r"x error of failed request|badaccess|xcb error|"
                         r"extension \"[^\"]+\" missing", re.I)


def x11_opts(trusted):
    """ssh options that show a program of the other PC on this screen. Untrusted (default):
    that PC cannot read this screen or keyboard. ForwardX11Trusted=no is set on purpose because
    some systems (Debian, Ubuntu) make -X trusted. ForwardX11Timeout: untrusted forwarding refuses
    new windows after this time (often 20 minutes), so it is set to a day."""
    if trusted:
        return ["-Y"]
    return ["-X", "-o", "ForwardX11Trusted=no", "-o", "ForwardX11Timeout=24h"]


_x11_problem = {}


def untrusted_x11_problem():
    """None if this screen can show programs with limited access, else the reason. It needs
    xauth and the X SECURITY extension, which many Wayland desktops (XWayland) do not have."""
    display = os.environ.get("DISPLAY", "")
    if display not in _x11_problem:
        problem = "security"
        if not any(os.access(os.path.join(d, "xauth"), os.X_OK)
                   for d in os.environ.get("PATH", "").split(os.pathsep)):
            problem = "xauth"
        else:
            try:
                # a throwaway cookie file; the cookie itself expires on the X server
                with tempfile.NamedTemporaryFile(dir=os.environ.get("XDG_RUNTIME_DIR")) as f:
                    if subprocess.run(["xauth", "-f", f.name, "generate", display, ".",
                                       "untrusted", "timeout", "60"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      timeout=10).returncode == 0:
                        problem = None
            except (OSError, subprocess.TimeoutExpired):
                pass
        _x11_problem[display] = problem
    return _x11_problem[display]


def explain_program(rc, text, a):
    """Like explain(), for a program that did not start or ended with an error."""
    low = text.lower()
    if "sudo:" in low and ("password is required" in low or "terminal is required" in low or
                           "no tty present" in low or "must have a tty" in low):
        return ("This program needs a password on {}.".format(a["host"]),
                "It is started with 'sudo', which asks for a password in a terminal. That is "
                "not possible from here.", None)
    if "untrusted x11 forwarding setup failed" in low:
        return ("This screen cannot give the program limited access.",
                "Either the program 'xauth' is missing on this PC (package 'xauth'; Fedora / "
                "RHEL: xorg-x11-xauth, Arch: xorg-xauth), or the desktop does not support "
                "limited access (common on Wayland). If you trust {}, tick 'Full access' in "
                "Run program and start it again.".format(a["host"]), None)
    if "x11 forwarding request failed" in low or "cannot open display" in low or \
            "can't open display" in low or "could not connect to display" in low or \
            "unable to open display" in low:
        return ("{} does not allow showing its programs here.".format(a["host"]),
                "On that PC, 'X11Forwarding yes' must be set in /etc/ssh/sshd_config and the "
                "program 'xauth' must be installed. Ask its administrator.", None)
    if not a.get("x_trusted") and X_DENIED_RE.search(text):
        return ("This program needs full access to this screen.",
                "Run program keeps the other PC from reading your screen and keyboard, and "
                "this program does not work that way. If you trust {}, tick 'Full access' in "
                "Run program and start it again.".format(a["host"]), None)
    if rc == 127 or "command not found" in low:
        return ("The program was not found on {}.".format(a["host"]),
                "Check the spelling, or choose it with 'Show installed programs'. Shortcuts "
                "(aliases) that work in a terminal do not work here: enter the full command.",
                None)
    if rc in (5, 6, 255):
        return explain(rc, text, a)
    return ("The program ended with an error (exit code {}).".format(rc),
            "The message of the program is below." if text.strip() else "", None)


class ProgramDialog(Gtk.Dialog):
    """Choose or type a program of the other PC."""
    def __init__(self, parent, a):
        super().__init__(title="Run program on " + a["label"], transient_for=parent, modal=True)
        self.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Run", Gtk.ResponseType.OK)
        self.set_default_response(Gtk.ResponseType.OK)
        self.set_default_size(620, 520)
        self.win, self.acc = parent, a
        box = self.get_content_area()
        box.set_spacing(8)
        box.set_border_width(10)
        intro = Gtk.Label(xalign=0, wrap=True)
        intro.set_markup("The program runs on <b>{}@{}</b>, its window opens on this screen.".format(
            GLib.markup_escape_text(a["user"]), GLib.markup_escape_text(a["host"])))
        box.add(intro)
        self.combo = Gtk.ComboBoxText.new_with_entry()
        for cmd in a.get("programs", []):
            self.combo.append_text(cmd)
        self.entry = self.combo.get_child()
        self.entry.set_activates_default(True)
        self.entry.set_placeholder_text("Program, for example: dolphin")
        if a.get("programs"):
            self.entry.set_text(a["programs"][0])
        box.add(self.combo)
        self.compress = Gtk.CheckButton(label="Slow network (compress the picture)",
                                        active=bool(a.get("x_compress")))
        box.add(self.compress)
        self.trusted = Gtk.CheckButton(
            label="Full access to this screen (some programs need it; only for PCs you trust)",
            active=bool(a.get("x_trusted")))
        box.add(self.trusted)
        self.b_list = Gtk.Button(label="Show installed programs", halign=Gtk.Align.START)
        self.b_list.connect("clicked", self.on_list)
        box.add(self.b_list)
        self.search = Gtk.SearchEntry(sensitive=False)
        box.add(self.search)
        self.store = Gtk.ListStore(str, str)
        self.filter = self.store.filter_new()
        self.filter.set_visible_func(
            lambda m, i, d: self.search.get_text().lower() in m[i][0].lower())
        self.search.connect("search-changed", lambda e: self.filter.refilter())
        tree = Gtk.TreeView(model=self.filter, enable_search=False)
        for n, title in enumerate(("Name", "Command")):
            r = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END)
            col = Gtk.TreeViewColumn(title, r, text=n)
            col.set_expand(True)
            tree.append_column(col)
        tree.get_selection().connect("changed", self.on_pick)
        tree.connect("row-activated", lambda *x: self.response(Gtk.ResponseType.OK))
        sw = Gtk.ScrolledWindow(vexpand=True)
        sw.add(tree)
        box.add(sw)
        note = Gtk.Label(xalign=0, wrap=True)
        note.set_markup("<small>Without full access the other PC cannot read your screen or "
                        "keyboard. With it, while the program runs, that PC can see your screen "
                        "and keyboard input. 3D programs are slow this way. Closing the "
                        "program's window ends it.</small>")
        box.add(note)
        self.show_all()

    def on_pick(self, sel):
        m, i = sel.get_selected()
        if i:
            self.entry.set_text(m[i][1])

    def on_list(self, b):
        a, pw = self.win.credentials(self.acc)
        if a is None:
            return
        argv = ["ssh"] + auth_opts(a, pw) + ["{}@{}".format(a["user"], a["host"]),
                                          "sh -c " + shlex.quote(LIST_PROGRAMS)]
        rc, out = run_wait(self, sshpass_cmd(a, pw, argv), child_env(pw), "Reading the programs ...")
        if rc != 0:
            self.win.session_pw.pop(a["label"], None)
            head, adv, act = explain(rc, out, a)
            problem_dialog(self, "Run program", head, adv, out, act, a["host"])
            return
        self.win.save_pending_password(a, pw)
        self.store.clear()
        for row in parse_programs(out):
            self.store.append(row)
        self.search.set_sensitive(True)
        self.search.grab_focus()


# --------------------------------------------------------------------------
#  Fix on my PC: copy here, work on it, send it back under a new name
# --------------------------------------------------------------------------
FIX_DIR = "fix_on_my_pc"            # inside the chosen local folder


def tree_state(path):
    """[number of files, bytes, newest change] of a file or folder: shows if it changed."""
    files = [path]
    if os.path.isdir(path):
        files = [os.path.join(r, n) for r, _, names in os.walk(path) for n in names]
    size, newest = 0, 0
    for f in files:
        try:
            st = os.lstat(f)
        except OSError:
            continue
        size += st.st_size
        newest = max(newest, st.st_mtime_ns)
    return [len(files), size, newest]


def make_writable(path):
    """The copy of a read-only file must be editable here."""
    todo = [path] + [os.path.join(r, n) for r, ds, fs in os.walk(path) for n in ds + fs]
    for p in todo:
        try:
            if not os.path.islink(p):
                os.chmod(p, os.stat(p).st_mode | 0o200)
        except OSError:
            pass


def fixed_name(name, is_dir=False):
    """report.pdf -> report_fixed.pdf, data.tar.gz -> data_fixed.tar.gz"""
    m = None if is_dir else re.match(
        r"^(.+?)(\.[A-Za-z0-9]{1,8}(\.(gz|bz2|xz|zip))?)$", name)
    return m.group(1) + "_fixed" + m.group(2) if m else name + "_fixed"


# --------------------------------------------------------------------------
#  Desktop: top bar button (bundled GNOME extension) and dock / taskbar favourite
# --------------------------------------------------------------------------
EXT_UUID = "hatch@local"
EXT_HOME = os.path.join(GLib.get_user_data_dir(), "gnome-shell", "extensions")
DESKTOP_ID = APP_ID + ".desktop"
RESTART_HINT = ("The button appears after you log out and in again. On an Xorg session you can "
                "also press Alt+F2, type r and press Enter.")


def shell_settings():
    """org.gnome.shell settings, or None outside GNOME."""
    src = Gio.SettingsSchemaSource.get_default()
    if src is None or src.lookup("org.gnome.shell", True) is None:
        return None
    return Gio.Settings.new("org.gnome.shell")


def extension_source():
    """Folder of the extension for the running GNOME Shell, or (None, reason)."""
    try:
        proxy = Gio.DBusProxy.new_for_bus_sync(
            Gio.BusType.SESSION, Gio.DBusProxyFlags.DO_NOT_CONNECT_SIGNALS, None,
            "org.gnome.Shell", "/org/gnome/Shell", "org.gnome.Shell", None)
        ver = proxy.get_cached_property("ShellVersion")
    except GLib.Error:
        ver = None
    if ver is None:
        return None, "This works only in a GNOME desktop."
    major, minor = (int(x) for x in (ver.unpack().split(".") + ["0"])[:2])
    if (major == 3 and minor >= 32) or 40 <= major <= 44:
        variant = "gnome-3.32-44"
    elif major >= 45:
        variant = "gnome-45-50"
    else:
        return None, "GNOME Shell {} is not supported (3.32 or newer).".format(ver.unpack())
    return os.path.join(HERE, "gnome-extension", variant, EXT_UUID), None


def _set_in_list(settings, key, item, on):
    items = [x for x in settings.get_strv(key) if x != item]
    settings.set_strv(key, items + [item] if on else items)


def topbar_button_on(settings):
    return EXT_UUID in settings.get_strv("enabled-extensions") and \
        os.path.islink(os.path.join(EXT_HOME, EXT_UUID))


def set_topbar_button(settings, on):
    """Links the bundled extension into GNOME's folder and enables it, or undoes both.
    Returns a message for the user."""
    link = os.path.join(EXT_HOME, EXT_UUID)
    if on:
        src, why = extension_source()
        if src is None:
            raise OSError(why)
        if os.path.lexists(link) and not os.path.islink(link):
            raise OSError("{} exists and is not made by Hatch; remove it first.".format(link))
        os.makedirs(EXT_HOME, exist_ok=True)
        tmp = link + ".new"
        if os.path.lexists(tmp):
            os.remove(tmp)
        os.symlink(src, tmp)
        os.replace(tmp, link)
    _set_in_list(settings, "enabled-extensions", EXT_UUID, on)
    if settings.props.settings_schema.has_key("disabled-extensions"):
        _set_in_list(settings, "disabled-extensions", EXT_UUID, False)
    if not on:
        if os.path.islink(link):
            os.remove(link)
        return "The top bar button is removed."
    msg = "The top bar button is turned on. " + RESTART_HINT
    if settings.get_boolean("disable-user-extensions"):
        msg += ("\n\nNote: extensions are switched off for your user. Turn them on in the "
                "Extensions app (or GNOME Tweaks) for the button to show.")
    return msg


class SettingsDialog(Gtk.Dialog):
    """Top bar button and dock favourite on / off (reads the real state each time), and the
    update check at start."""
    def __init__(self, parent):
        super().__init__(title="Settings", transient_for=parent, modal=True)
        self.add_buttons("Close", Gtk.ResponseType.CLOSE)
        self.shell = shell_settings()
        box = self.get_content_area()
        box.set_spacing(8)
        box.set_border_width(12)
        self.topbar = Gtk.CheckButton(label="Show a Hatch button in the top bar")
        self.topbar.set_tooltip_text("Opens Hatch, shows the running transfer, copies the last "
                                     "uploaded path. Works also when Hatch is closed.")
        self.dock = Gtk.CheckButton(label="Pin Hatch to the dock / taskbar")
        self.note = Gtk.Label(xalign=0, wrap=True, max_width_chars=60)
        self.cfg = parent.cfg
        self.updates = Gtk.CheckButton(label="Check for a new version when Hatch starts",
                                       active=self.cfg.get("update_check", True))
        self.updates.set_tooltip_text("Asks GitHub for the newest release. GitHub sees your "
                                      "IP address and the Hatch version, nothing else. The "
                                      "Update button works either way.")
        self.updates.connect("toggled", self.on_updates)
        for w in (self.topbar, self.dock, self.updates, self.note):
            box.pack_start(w, False, False, 0)
        if self.shell is None:
            for w in (self.topbar, self.dock):
                w.set_sensitive(False)
            self.note.set_text("These options need a GNOME desktop.")
        else:
            self.topbar.set_active(topbar_button_on(self.shell))
            self.dock.set_active(DESKTOP_ID in self.shell.get_strv("favorite-apps"))
            self.topbar.connect("toggled", self.on_topbar)
            self.dock.connect("toggled", self.on_dock)
        self.show_all()

    def on_topbar(self, b):
        try:
            self.note.set_text(set_topbar_button(self.shell, b.get_active()))
        except OSError as ex:
            b.handler_block_by_func(self.on_topbar)
            b.set_active(not b.get_active())
            b.handler_unblock_by_func(self.on_topbar)
            self.note.set_text("Could not change the top bar button: {}".format(ex))

    def on_updates(self, b):
        self.cfg["update_check"] = b.get_active()
        save_config(self.cfg)

    def on_dock(self, b):
        _set_in_list(self.shell, "favorite-apps", DESKTOP_ID, b.get_active())
        self.note.set_text("Pinned to the dock." if b.get_active() else "Removed from the dock.")


class FixDialog(Gtk.Dialog):
    """The copies made with 'Fix on my PC': open their folder or send one back."""
    OPEN, FORGET = 1, 2

    def __init__(self, parent, fixes):
        super().__init__(title="Send back fixed copy", transient_for=parent, modal=True)
        self.fixes = fixes
        self.add_buttons("Open folder", self.OPEN, "Remove from list", self.FORGET,
                         "Close", Gtk.ResponseType.CANCEL, "Send back", Gtk.ResponseType.OK)
        self.set_default_response(Gtk.ResponseType.OK)
        self.set_default_size(760, 420)
        box = self.get_content_area()
        box.set_spacing(8)
        box.set_border_width(10)
        self.store = Gtk.ListStore(str, str, str, str)
        self.tree = Gtk.TreeView(model=self.store)
        for n, title in enumerate(("Copied", "Account", "Original", "State")):
            r = Gtk.CellRendererText()
            if n == 2:
                r.set_property("ellipsize", Pango.EllipsizeMode.START)
            c = Gtk.TreeViewColumn(title, r, text=n)
            c.set_expand(n == 2)
            c.set_resizable(True)
            self.tree.append_column(c)
        sw = Gtk.ScrolledWindow(vexpand=True)
        sw.add(self.tree)
        box.add(sw)
        g = Gtk.Grid(column_spacing=8, row_spacing=6)
        g.attach(Gtk.Label(label="Send this item:", xalign=1), 0, 0, 1, 1)
        self.item = Gtk.ComboBoxText(hexpand=True)
        self.item.connect("changed", self.on_item)
        g.attach(self.item, 1, 0, 1, 1)
        g.attach(Gtk.Label(label="New name there:", xalign=1), 0, 1, 1, 1)
        self.name = Gtk.Entry(activates_default=True)
        g.attach(self.name, 1, 1, 1, 1)
        box.add(g)
        note = Gtk.Label(xalign=0, wrap=True)
        note.set_markup("<small>The copy goes into the folder of the original. The original is "
                        "never overwritten. 'Remove from list' does not delete any files."
                        "</small>")
        box.add(note)
        self.tree.get_selection().connect("changed", self.on_pick)
        self.fill()
        self.show_all()

    def fill(self):
        self.store.clear()
        for x in self.fixes:
            local = os.path.join(x["folder"], x["name"])
            if not os.path.isdir(x["folder"]):
                state = "folder missing"
            elif x.get("sent"):
                state = "sent: " + os.path.basename(x["sent"])
            elif not os.path.lexists(local) or tree_state(local) != x["state"]:
                state = "changed"
            else:
                state = "not changed"
            self.store.append([x["time"], x["account"], x["remote"], state])
        if self.fixes:
            self.tree.get_selection().select_path(0)
        self.on_pick()

    def current(self):
        m, i = self.tree.get_selection().get_selected()
        return self.fixes[m.get_path(i)[0]] if i else None

    def on_pick(self, *a):
        x = self.current()
        self.item.remove_all()
        self.name.set_text("")
        names = []
        if x and os.path.isdir(x["folder"]):
            names = [n for n in os.listdir(x["folder"]) if not n.startswith(".")]
            # last changed first: also right when it was saved under another name
            names.sort(key=lambda n: tree_state(os.path.join(x["folder"], n))[2], reverse=True)
        for n in names:
            self.item.append_text(n)
        if names:
            self.item.set_active(0)
        self.set_response_sensitive(Gtk.ResponseType.OK, bool(names))
        self.set_response_sensitive(self.OPEN, bool(names))
        self.set_response_sensitive(self.FORGET, bool(x))

    def on_item(self, combo):
        x, n = self.current(), combo.get_active_text()
        if x and n:
            is_dir = os.path.isdir(os.path.join(x["folder"], n))
            self.name.set_text(fixed_name(n, is_dir) if n == x["name"] else n)


# --------------------------------------------------------------------------
#  Main window
# --------------------------------------------------------------------------
class MainWindow(Gtk.Window):
    # file list columns
    C_ICON, C_NAME, C_PERM, C_OWNER, C_SIZE, C_DATE, C_ISDIR, C_SIZEN, C_ODD = range(9)

    def __init__(self, app, cfg, master):
        super().__init__(application=app, title="{} {}".format(APP_TITLE, VERSION))
        # Drop-downs as a normal list below the button. The default is a menu that leaves
        # empty space and scrolls on and on when there are many accounts.
        css = Gtk.CssProvider()
        css.load_from_data(b"* { -GtkComboBox-appears-as-list: true; }")
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        self.cfg = cfg
        self.master = master
        self.busy = False
        self.session_pw = {}           # passwords typed this session (not saved)
        self.pending_save = {}         # typed + "remember": saved after a working login
        self.last_active = time.monotonic()
        self.connect("event", self.on_any_event)
        GLib.timeout_add_seconds(30, self.check_idle)
        self.cwd = ""
        self.last_uploaded = load_last_uploaded()
        self.remote_home = ""
        self.set_default_size(1100, 760)
        self.set_icon_name("folder-remote")
        self.connect("destroy", lambda w: write_status(None))

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6,
                       border_width=8)
        self.add(root)

        # ---------- account bar ----------
        bar = Gtk.Box(spacing=6)
        root.pack_start(bar, False, False, 0)
        bar.pack_start(Gtk.Label(label="Account:"), False, False, 0)
        self.acc_combo = Gtk.ComboBoxText()
        self.acc_combo.connect("changed", self.on_account_changed)
        bar.pack_start(self.acc_combo, False, False, 0)
        for lbl, cb in (("Add", self.on_acc_add), ("Edit", self.on_acc_edit),
                        ("Delete", self.on_acc_delete),
                        ("Test connection", self.on_test),
                        ("Send to several...", self.on_send_many),
                        ("Run program...", self.on_run_program)):
            b = Gtk.Button(label=lbl)
            b.connect("clicked", cb)
            bar.pack_start(b, False, False, 0)
        self.acc_info = Gtk.Label(xalign=0)
        bar.pack_start(self.acc_info, True, True, 6)
        accel = Gtk.AccelGroup()
        self.add_accel_group(accel)
        menu = Gtk.Menu()
        for lbl, cb, key in (("Settings...", self.on_settings, None),
                             ("Change master password...", self.on_change_master, None),
                             ("User manual", self.on_manual, Gdk.KEY_F1),
                             ("About Hatch", self.on_about, None)):
            item = Gtk.MenuItem(label=lbl)
            item.connect("activate", cb)
            if key:
                item.add_accelerator("activate", accel, key, 0, Gtk.AccelFlags.VISIBLE)
            menu.append(item)
        menu.show_all()
        b = Gtk.MenuButton(popup=menu, tooltip_text="Menu")
        b.add(Gtk.Image.new_from_icon_name("open-menu-symbolic", Gtk.IconSize.BUTTON))
        bar.pack_end(b, False, False, 0)
        bar.pack_end(self.build_update_button(), False, False, 0)
        self.new_version = None

        # ---------- notebook ----------
        paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        root.pack_start(paned, True, True, 0)
        nb = Gtk.Notebook()
        paned.pack1(nb, True, False)
        nb.append_page(self.build_browser(), Gtk.Label(label="Remote files"))
        nb.append_page(self.build_quick(), Gtk.Label(label="Quick transfer (by path)"))

        # ---------- log ----------
        logbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        st = Gtk.Box(spacing=6)
        self.spinner = Gtk.Spinner()
        self.status = Gtk.Label(label="Ready", xalign=0)
        self.status.set_ellipsize(Pango.EllipsizeMode.END)
        self.btn_cancel = Gtk.Button(label="Cancel transfer")
        self.btn_cancel.set_sensitive(False)
        self.btn_cancel.connect("clicked", self.on_cancel)
        clr = Gtk.Button(label="Clear log")
        st.pack_start(self.spinner, False, False, 0)
        st.pack_start(self.status, True, True, 0)
        self.progress = Gtk.ProgressBar(show_text=True)
        self.progress.set_size_request(520, -1)
        self.progress.set_no_show_all(True)
        st.pack_start(self.progress, False, False, 0)
        st.pack_end(clr, False, False, 0)
        st.pack_end(self.btn_cancel, False, False, 0)
        logbox.pack_start(st, False, False, 0)
        self.log_buf = Gtk.TextBuffer()
        clr.connect("clicked", lambda b: self.log_buf.set_text(""))
        tv = Gtk.TextView(buffer=self.log_buf, editable=False, monospace=True)
        sw = Gtk.ScrolledWindow()
        sw.set_min_content_height(140)
        sw.add(tv)
        self.log_view = tv
        logbox.pack_start(sw, True, True, 0)
        paned.pack2(logbox, False, False)
        paned.set_position(520)

        self.proc = None
        self.programs = []             # running remote programs (see run_program)
        self.refresh_accounts(select=cfg.get("last_account"))
        self.show_all()
        if cfg.get("update_check", True):
            self.check_update_async()

    # ======================================================================
    #  UI builders
    # ======================================================================
    def make_dir_combo(self):
        c = Gtk.ComboBoxText.new_with_entry()
        for bm in self.cfg["bookmarks"]:
            c.append_text(bm)
        c.get_child().set_width_chars(60)
        return c

    def refresh_bookmark_combos(self):
        for c in (self.path_combo, self.q_remote_dl, self.q_remote_ul):
            txt = c.get_child().get_text()
            c.remove_all()
            for bm in self.cfg["bookmarks"]:
                c.append_text(bm)
            c.get_child().set_text(txt)

    def build_browser(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6,
                      border_width=6)
        # path bar
        pb = Gtk.Box(spacing=4)
        box.pack_start(pb, False, False, 0)
        up = Gtk.Button(label="↑ Up")
        up.connect("clicked", lambda b: self.list_dir(rparent(self.cwd or "/")))
        pb.pack_start(up, False, False, 0)
        pb.pack_start(Gtk.Label(label="Remote dir:"), False, False, 0)
        self.path_combo = self.make_dir_combo()
        self.path_combo.get_child().connect("activate", self.on_go)
        self.path_combo.connect("changed", self.on_path_combo_pick)
        pb.pack_start(self.path_combo, True, True, 0)
        for lbl, cb in (("Go / Refresh", self.on_go),
                        ("★ Bookmark", self.on_bookmark_add),
                        ("Remove bookmark", self.on_bookmark_del)):
            b = Gtk.Button(label=lbl)
            b.connect("clicked", cb)
            pb.pack_start(b, False, False, 0)

        # file list
        self.store = Gtk.ListStore(str, str, str, str, str, str, bool, float, bool)
        self.tree = Gtk.TreeView(model=self.store)
        self.tree.get_selection().set_mode(Gtk.SelectionMode.MULTIPLE)
        self.tree.connect("row-activated", self.on_row_activated)
        self.tree.set_rubber_banding(True)
        # Drag files / folders (any type, mixed) from the file manager -> upload here
        self.tree.drag_dest_set(Gtk.DestDefaults.ALL, [], Gdk.DragAction.COPY)
        self.tree.drag_dest_add_uri_targets()
        self.tree.connect("drag-data-received", self.on_drop_remote)
        r_icon = Gtk.CellRendererPixbuf()
        col = Gtk.TreeViewColumn("Name")
        col.pack_start(r_icon, False)
        col.add_attribute(r_icon, "icon-name", self.C_ICON)
        r = Gtk.CellRendererText()
        col.pack_start(r, True)
        col.add_attribute(r, "text", self.C_NAME)
        col.set_expand(True)
        col.set_resizable(True)
        col.set_sort_column_id(self.C_NAME)
        self.tree.append_column(col)
        for title, cid, sort in (("Permissions", self.C_PERM, self.C_PERM),
                                 ("Owner / Group", self.C_OWNER, self.C_OWNER),
                                 ("Size", self.C_SIZE, self.C_SIZEN),
                                 ("Modified", self.C_DATE, self.C_DATE)):
            r = Gtk.CellRendererText()
            if cid == self.C_PERM:
                r.set_property("family", "monospace")
            c = Gtk.TreeViewColumn(title, r, text=cid)
            c.set_resizable(True)
            c.set_sort_column_id(sort)
            self.tree.append_column(c)
        # default sort like "ls -rtl": oldest first
        self.store.set_sort_column_id(self.C_DATE, Gtk.SortType.ASCENDING)
        sw = Gtk.ScrolledWindow()
        sw.add(self.tree)
        box.pack_start(sw, True, True, 0)

        # local dir row
        lr = Gtk.Box(spacing=6)
        box.pack_start(lr, False, False, 0)
        lr.pack_start(Gtk.Label(label="Local folder (download target):"),
                      False, False, 0)
        self.local_btn = Gtk.FileChooserButton(
            title="Local folder", action=Gtk.FileChooserAction.SELECT_FOLDER)
        self.local_btn.set_filename(self.cfg.get("local_dir") or os.path.expanduser("~"))
        self.local_btn.connect("file-set", self.on_local_changed)
        lr.pack_start(self.local_btn, True, True, 0)
        for lbl, cb, tip in (
                ("Fix on my PC", self.on_fix, "Copy the selected file or folder into its own "
                 "folder on this PC, to work on it here"),
                ("Send back...", self.on_fix_send, "Send a fixed copy back under a new name")):
            b = Gtk.Button(label=lbl, tooltip_text=tip)
            b.connect("clicked", cb)
            lr.pack_start(b, False, False, 0)

        # actions
        ab = Gtk.Box(spacing=4)
        box.pack_start(ab, False, False, 0)
        acts = (("↓ Download selected", self.on_download_selected),
                ("↑ Upload files here", self.on_upload_files),
                ("↑ Upload folder here", self.on_upload_folder),
                ("\U0001F4CB Copy path", self.on_copy_path),
                ("Permissions (chmod)", self.on_chmod),
                ("Rename / Move", self.on_move),
                ("New folder", self.on_mkdir),
                ("Delete", self.on_delete))
        for lbl, cb in acts:
            b = Gtk.Button(label=lbl)
            b.connect("clicked", cb)
            ab.pack_start(b, False, False, 0)
        hint = Gtk.Label(xalign=0)
        hint.set_markup("<small>Double-click a folder to open it. Ctrl/Shift-click "
                        "to select several. Click a column header to sort.\n"
                        "<b>Upload files here</b>: any file type (images, videos, PPT, ...). "
                        "<b>Upload folder here</b>: whole folders only (files are greyed out). "
                        "Or <b>drag</b> files and folders from the file manager into this list.\n"
                        "Copy path: full path of the selected items (or of this "
                        "folder). After an upload the new path is copied "
                        "automatically.</small>")
        box.pack_start(hint, False, False, 0)
        return box

    def build_quick(self):
        g = Gtk.Grid(column_spacing=8, row_spacing=8, border_width=12)
        hdr = Gtk.Label(xalign=0)
        hdr.set_markup("<b>Download</b>  (remote file or folder → local folder)")
        g.attach(hdr, 0, 0, 3, 1)
        g.attach(Gtk.Label(label="Remote path:", xalign=1), 0, 1, 1, 1)
        self.q_remote_dl = self.make_dir_combo()
        self.q_remote_dl.set_hexpand(True)
        g.attach(self.q_remote_dl, 1, 1, 2, 1)
        g.attach(Gtk.Label(label="Local folder:", xalign=1), 0, 2, 1, 1)
        self.q_local_dl = Gtk.FileChooserButton(
            title="Local folder", action=Gtk.FileChooserAction.SELECT_FOLDER)
        self.q_local_dl.set_filename(self.cfg.get("local_dir") or os.path.expanduser("~"))
        g.attach(self.q_local_dl, 1, 2, 1, 1)
        b = Gtk.Button(label="↓ Download")
        b.connect("clicked", self.on_quick_download)
        g.attach(b, 2, 2, 1, 1)

        g.attach(Gtk.Separator(), 0, 3, 3, 1)

        hdr = Gtk.Label(xalign=0)
        hdr.set_markup("<b>Upload</b>  (local files / folders → remote folder)")
        g.attach(hdr, 0, 4, 3, 1)
        g.attach(Gtk.Label(label="Local items:", xalign=1, yalign=0), 0, 5, 1, 1)
        self.q_files = Gtk.ListStore(str)
        tv = Gtk.TreeView(model=self.q_files, headers_visible=False)
        tv.append_column(Gtk.TreeViewColumn("", Gtk.CellRendererText(), text=0))
        tv.get_selection().set_mode(Gtk.SelectionMode.MULTIPLE)
        self.q_files_view = tv
        tv.drag_dest_set(Gtk.DestDefaults.ALL, [], Gdk.DragAction.COPY)
        tv.drag_dest_add_uri_targets()
        tv.connect("drag-data-received", self.on_drop_quick)
        tv.set_tooltip_text("Add files / folders with the buttons, or drag them here "
                            "from the file manager.")
        sw = Gtk.ScrolledWindow()
        sw.set_min_content_height(120)
        sw.set_vexpand(True)
        sw.add(tv)
        g.attach(sw, 1, 5, 1, 1)
        vb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        for lbl, cb in (("Add files...", lambda b: self.q_add(False)),
                        ("Add folder...", lambda b: self.q_add(True)),
                        ("Remove", self.q_remove),
                        ("Clear", lambda b: self.q_files.clear())):
            bb = Gtk.Button(label=lbl)
            bb.connect("clicked", cb)
            vb.pack_start(bb, False, False, 0)
        g.attach(vb, 2, 5, 1, 1)
        g.attach(Gtk.Label(label="Remote folder:", xalign=1), 0, 6, 1, 1)
        self.q_remote_ul = self.make_dir_combo()
        g.attach(self.q_remote_ul, 1, 6, 1, 1)
        b = Gtk.Button(label="↑ Upload")
        b.connect("clicked", self.on_quick_upload)
        g.attach(b, 2, 6, 1, 1)
        b = Gtk.Button(label="Send to several...")
        b.set_tooltip_text("Send these items to several accounts at once")
        b.connect("clicked", self.on_send_many)
        g.attach(b, 2, 7, 1, 1)
        b = Gtk.Button(label="\U0001F4CB Copy uploaded path(s)")
        b.connect("clicked", self.on_copy_last_uploaded)
        g.attach(b, 1, 7, 1, 1)
        return g

    # ======================================================================
    #  Accounts
    # ======================================================================
    def refresh_accounts(self, select=None):
        self.acc_combo.remove_all()
        for a in self.cfg["accounts"]:
            self.acc_combo.append(a["label"], a["label"])
        if select and any(a["label"] == select for a in self.cfg["accounts"]):
            self.acc_combo.set_active_id(select)
        elif self.cfg["accounts"]:
            self.acc_combo.set_active(0)
        else:
            self.acc_info.set_text("No account - click Add")

    def account(self):
        aid = self.acc_combo.get_active_id()
        for a in self.cfg["accounts"]:
            if a["label"] == aid:
                return a
        return None

    def on_account_changed(self, combo):
        a = self.account()
        if not a:
            return
        if is_key(a):
            pw = "login: SSH key " + os.path.basename(a.get("key_path", ""))
        else:
            pw = "password: " + ("saved (encrypted)" if a.get("password") else "not saved")
        self.acc_info.set_markup("<b>{}@{}</b>   {}".format(
            GLib.markup_escape_text(a["user"]), GLib.markup_escape_text(a["host"]),
            GLib.markup_escape_text(pw)))
        self.cfg["last_account"] = a["label"]
        save_config(self.cfg)
        if a.get("default_dir"):
            self.path_combo.get_child().set_text(a["default_dir"])
            self.q_remote_ul.get_child().set_text(a["default_dir"])
        self.store.clear()
        self.cwd = ""

    def _edit_account(self, acc, index=None):
        d = AccountDialog(self, acc, self.master)
        while True:
            if d.run() != Gtk.ResponseType.OK:
                d.destroy()
                return
            new = d.result()
            if not new["user"]:
                err_dialog(d, "User name is required.")
                continue
            bad = valid_account(new)
            if bad:
                problem_dialog(d, "Account", bad[0], bad[1])
                continue
            if is_key(new):
                ok, _, head, adv = check_key_file(new["key_path"])
                if not ok:
                    problem_dialog(d, "SSH key", head, adv)
                    continue
            clash = [i for i, a in enumerate(self.cfg["accounts"])
                     if a["label"] == new["label"] and i != index]
            if clash:
                err_dialog(d, "An account named '{}' exists already.".format(new["label"]))
                continue
            break
        d.destroy()
        old = self.cfg["accounts"][index] if index is not None else None
        if old and is_key(old) and (not is_key(new) or
                                    old.get("key_path") != new.get("key_path")):
            self.cleanup_old_key(old, "This account no longer uses the key")
        if index is None:
            self.cfg["accounts"].append(new)
        else:
            self.cfg["accounts"][index] = new
        self.session_pw.pop(new["label"], None)
        save_config(self.cfg)
        self.refresh_accounts(select=new["label"])
        self.log("Account '{}' saved.".format(new["label"]))

    def on_acc_add(self, b):
        self._edit_account({"host": DEFAULT_HOST})

    def on_acc_edit(self, b):
        a = self.account()
        if a:
            self._edit_account(a, self.cfg["accounts"].index(a))

    def cleanup_old_key(self, a, reason):
        """Offer to remove a key that is no longer used: from the server and (only keys
        this tool generated) the local file."""
        path = a.get("key_path", "")
        if not path or not os.path.exists(path):
            return
        ours = os.path.basename(path).startswith(KEY_PREFIXES)
        d = Gtk.Dialog(title="Old SSH key", transient_for=self, modal=True)
        d.add_buttons("Keep everything", Gtk.ResponseType.CANCEL, "Clean up", Gtk.ResponseType.OK)
        box = d.get_content_area()
        box.set_spacing(8)
        box.set_border_width(12)
        box.add(Gtk.Label(label="{}:\n{}\n\nAn unused key still installed on the server is a "
                                "door left open.".format(reason, path), xalign=0))
        c_srv = Gtk.CheckButton(label="Remove it from the server ({}@{})".format(
            a["user"], a["host"]))
        c_srv.set_active(True)
        box.add(c_srv)
        c_loc = Gtk.CheckButton(label="Delete the local key file" + ("" if ours else
                                " (not offered: this key was not made by this tool)"))
        c_loc.set_active(ours)
        c_loc.set_sensitive(ours)
        box.add(c_loc)
        d.show_all()
        r = d.run()
        srv, loc = c_srv.get_active(), c_loc.get_active() and ours
        d.destroy()
        if r != Gtk.ResponseType.OK:
            return
        if srv:
            kp = ""
            try:
                kp = decrypt(a.get("key_pass", ""), self.master, secret_context(a, "key_pass"))
            except ValueError:
                pass
            ok, out = remove_key_from_server(self, a, kp)
            if ok:
                self.log("Key removed from {}@{} (backup: ~/.ssh/authorized_keys.bak_hatch)."
                         .format(a["user"], a["host"]))
            else:
                head, adv, act = explain(-1, out, a)
                problem_dialog(self, "Remove key from server", "Key NOT removed from the "
                               "server: " + head, adv + "\nYou can remove it later by hand "
                               "in ~/.ssh/authorized_keys on the server.", out)
                loc = False          # keep the local file so it can still be removed
        if loc:
            for p in (path, path + ".pub"):
                if os.path.exists(p):
                    os.remove(p)
            self.log("Local key file deleted: " + path)

    def on_acc_delete(self, b):
        a = self.account()
        if a and confirm(self, "Delete account '{}'?".format(a["label"])):
            if is_key(a):
                self.cleanup_old_key(a, "The deleted account used this key")
            self.cfg["accounts"].remove(a)
            save_config(self.cfg)
            self.refresh_accounts()

    # ======================================================================
    #  Update
    # ======================================================================
    def build_update_button(self):
        """'Update' button; a dot on its corner when a new release is out."""
        css = Gtk.CssProvider()
        css.load_from_data(b".hatch-dot { background-color: #e01b24; border-radius: 5px; "
                           b"min-width: 10px; min-height: 10px; margin: 2px; }")
        self.update_btn = Gtk.Button(label="Update")
        self.update_btn.set_tooltip_text("Check for a new version of Hatch")
        self.update_btn.connect("clicked", self.on_update)
        self.update_dot = Gtk.Box(halign=Gtk.Align.END, valign=Gtk.Align.START)
        self.update_dot.get_style_context().add_class("hatch-dot")
        self.update_dot.get_style_context().add_provider(
            css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        self.update_dot.set_no_show_all(True)
        ov = Gtk.Overlay()
        ov.add(self.update_btn)
        ov.add_overlay(self.update_dot)
        ov.set_overlay_pass_through(self.update_dot, True)
        return ov

    def check_update_async(self):
        """Asks GitHub in the background; no network or no answer = nothing shown."""
        def work():
            latest = updater.latest_version(VERSION)
            if updater.is_newer(latest, VERSION):
                GLib.idle_add(self.show_update, latest)
        threading.Thread(target=work, daemon=True).start()

    def show_update(self, latest):
        if self.new_version == latest:
            return
        self.new_version = latest
        self.update_btn.set_label("Update to " + latest)
        self.update_btn.set_tooltip_text("Hatch {} is available (you have {})".format(
            latest, VERSION))
        self.update_dot.show()
        self.log("Hatch {} is available. Click 'Update to {}' to install it.".format(
            latest, latest))
        n = Gio.Notification.new("Hatch {} is available".format(latest))
        n.set_body("Click 'Update to {}' in the Hatch window to install it.".format(latest))
        self.get_application().send_notification("update", n)

    def on_update(self, b):
        if not self.new_version:
            latest = run_wait_fn(self, lambda: updater.latest_version(VERSION),
                                 "Checking for a new version ...")
            if not updater.is_newer(latest, VERSION):
                info_dialog(self, "Hatch {} is the newest version.".format(VERSION)
                            if latest else "Could not reach GitHub.",
                            None if latest else "Check the network connection and try again.")
                return
            self.show_update(latest)
        if self.busy:
            err_dialog(self, "A transfer is still running.",
                       "Update when it is finished, or click 'Cancel transfer'.")
            return
        ver, parent = self.new_version, os.path.dirname(HERE)
        if not confirm(self, "Update Hatch {} to {}?".format(VERSION, ver),
                       "Hatch downloads the release from GitHub, checks its signature and "
                       "installs it in {}. Your settings, accounts and saved passwords are kept. "
                       "This version stays in {} in case you want to go back.".format(
                           os.path.join(parent, "hatch-" + ver), HERE)):
            return
        self.busy = True                        # no transfer or idle lock meanwhile
        try:
            res = run_wait_fn(self, lambda: updater.install(ver, HERE, VERSION, CONFIG_FILE),
                              "Downloading and installing Hatch {} ...".format(ver))
        finally:
            self.busy = False
        if isinstance(res, tuple):              # run_wait_fn turns errors into (-1, text)
            self.log("Update to {} failed: {}".format(ver, res[1]))
            problem_dialog(self, APP_TITLE, "Hatch was not updated.", res[1])
            return
        self.log("Hatch {} installed in {}.".format(ver, res))
        keep = "" if os.path.isfile(os.path.join(HERE, updater.MARKER)) else \
            "\n\nYou can delete {} once the new version works.".format(HERE)
        d = Gtk.MessageDialog(transient_for=self, modal=True,
                              message_type=Gtk.MessageType.INFO, buttons=Gtk.ButtonsType.NONE,
                              text="Hatch {} is installed.".format(ver))
        d.format_secondary_text("Restart Hatch to use it. You enter your master password "
                                "again." + keep)
        d.add_buttons("Later", Gtk.ResponseType.CANCEL, "Restart now", Gtk.ResponseType.OK)
        r = d.run()
        d.destroy()
        if r == Gtk.ResponseType.OK:
            self.restart_into(res)

    def restart_into(self, folder):
        """Starts the new version once this process has ended (one window per desktop)."""
        wait = ('i=0; while kill -0 "$1" 2>/dev/null && [ $i -lt 100 ]; do sleep 0.1; '
                'i=$((i+1)); done; exec "$2"')
        subprocess.Popen(["sh", "-c", wait, "sh", str(os.getpid()),
                          os.path.join(folder, "hatch.sh")],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        self.destroy()

    def on_manual(self, b):
        """The manual is a local HTML page; it opens in the default browser."""
        try:
            Gtk.show_uri_on_window(self, GLib.filename_to_uri(MANUAL_FILE), Gdk.CURRENT_TIME)
        except GLib.Error as ex:
            err_dialog(self, "Could not open the manual.",
                       "Open {} in a web browser. ({})".format(MANUAL_FILE, ex.message))

    def on_about(self, b):
        d = Gtk.AboutDialog(transient_for=self, modal=True, program_name=APP_TITLE,
                            version=VERSION,
                            comments="File transfers to the server: download, upload and "
                                     "manage files over SSH (scp).",
                            copyright="Copyright \u00a9 2026 saiftherehman",
                            authors=["saiftherehman"],
                            license_type=Gtk.License.GPL_3_0)
        try:
            d.set_logo(GdkPixbuf.Pixbuf.new_from_file_at_size(
                os.path.join(HERE, "icons", "png", "hatch-256.png"), 128, 128))
        except GLib.Error:
            pass
        d.run()
        d.destroy()

    def on_settings(self, b):
        d = SettingsDialog(self)
        d.run()
        d.destroy()

    def on_change_master(self, b):
        self.change_master()

    def change_master(self, intro="New master password (at least {} characters):"):
        new = ask_new_master(self, "Change master password", intro.format(MIN_MASTER))
        if new is None:
            return False
        try:
            reencrypt_all(self.cfg, self.master, new)       # all-or-nothing
        except ValueError as ex:
            problem_dialog(self, "Change master password", "Nothing was changed: a saved "
                           "secret could not be decrypted.", str(ex))
            return False
        self.master = new
        save_config(self.cfg)
        self.log("Master password changed; saved passwords re-encrypted.")
        return True

    def credentials(self, acct=None):
        """Returns (account, secret) - secret = password, or key passphrase in key mode,
        or '' - or (None, None) when it cannot / should not go on (problem shown).
        acct: use this account instead of the one chosen at the top."""
        a = acct or self.account()
        if not a:
            err_dialog(self, "Please add / choose an account first.")
            return None, None
        bad = valid_account(a)
        if bad:
            problem_dialog(self, "Account problem", bad[0], bad[1] + " Edit the account.")
            return None, None
        if not ensure_host_trusted(self, a["host"]):
            self.log("Not connected: the identity of {} was not accepted.".format(a["host"]))
            return None, None
        if is_key(a):
            ok, needs, head, adv = check_key_file(a.get("key_path", ""))
            if not ok:
                self.log("PROBLEM: " + head.replace("\n", " "))
                problem_dialog(self, "SSH key problem", head, adv)
                return None, None
            if not needs:
                return a, ""
            if a.get("key_pass"):
                try:
                    kp = decrypt(a["key_pass"], self.master, secret_context(a, "key_pass"))
                except ValueError:
                    kp = ""
                if kp and check_passphrase(a["key_path"], kp):
                    return a, kp
                if kp:
                    problem_dialog(self, "SSH key problem",
                                   "The saved key passphrase is wrong.",
                                   "Edit the account and enter the correct passphrase.")
                    return None, None
            if a["label"] in self.session_pw:
                return a, self.session_pw[a["label"]]
            kp = ask_text(self, "Key passphrase", "Passphrase for the SSH key\n" +
                          a["key_path"], password=True)
            if not kp:
                return None, None
            if not check_passphrase(a["key_path"], kp):
                problem_dialog(self, "SSH key problem", "Wrong passphrase for the SSH key.",
                               "Try again, or save the passphrase in the account.")
                return None, None
            self.session_pw[a["label"]] = kp
            return a, kp
        if a.get("password"):
            try:
                return a, decrypt(a["password"], self.master, secret_context(a, "password"))
            except ValueError:
                problem_dialog(self, "Password problem",
                               "The saved password could not be decrypted.",
                               "Edit the account and enter the password again.")
                return None, None
        if a["label"] in self.session_pw:
            return a, self.session_pw[a["label"]]
        pw, remember = ask_password(self, "Password", "Password for {}@{}\n(empty = use your "
                                    "default SSH key):".format(a["user"], a["host"]))
        if pw is None:
            return None, None
        if pw:
            self.session_pw[a["label"]] = pw
            if remember:
                self.pending_save[a["label"]] = pw     # saved after a successful login
        return a, pw

    def save_pending_password(self, acct, pw):
        """Store a typed password once a login with it has worked."""
        if not acct or self.pending_save.get(acct["label"]) != pw:
            return
        del self.pending_save[acct["label"]]
        for a in self.cfg["accounts"]:
            if a["label"] == acct["label"] and not is_key(a):
                a["password"] = encrypt(pw, self.master, secret_context(a, "password"))
                save_config(self.cfg)
                self.log("Password for {}@{} saved (encrypted). It will not be asked again."
                         .format(a["user"], a["host"]))
                self.acc_info.set_markup("<b>{}@{}</b>   password: saved (encrypted)".format(
                    GLib.markup_escape_text(a["user"]), GLib.markup_escape_text(a["host"])))
                break

    # ======================================================================
    #  Running commands
    # ======================================================================
    def log(self, text):
        end = self.log_buf.get_end_iter()
        self.log_buf.insert(end, time.strftime("[%H:%M:%S] ") + text.rstrip("\n") + "\n")
        mark = self.log_buf.create_mark(None, self.log_buf.get_end_iter(), False)
        self.log_view.scroll_to_mark(mark, 0, False, 0, 0)

    def set_busy(self, busy, msg=""):
        self.busy = busy
        self.status.set_text(msg or "Ready")
        self.btn_cancel.set_sensitive(busy)
        if busy:
            self.spinner.start()
        else:
            self.spinner.stop()

    def build_cmd(self, pw, args, a=None):
        env = child_env(pw)
        return sshpass_cmd(a or self.account(), pw, args), env

    def run_async(self, title, argv, pw, on_done=None, quiet=False, kind=None,
                  total_fn=None, acct=None):
        """Run argv in a thread; on_done(rc, stdout, stderr) in GUI thread.
        kind 'down'/'up' = an scp copy: runs in a pty and shows progress;
        total_fn() (run in the thread) returns the total bytes or None."""
        if self.busy:
            err_dialog(self, "Another operation is still running.",
                       "Wait until it is finished, or click 'Cancel transfer'.")
            return
        acct = acct or self.account()
        self.cancelled = False
        cmd, env = self.build_cmd(pw, argv, acct)
        self.set_busy(True, title + " ...")
        status = {"pid": os.getpid(), "kind": kind, "title": title,
                  "start": int(time.time()), "state": "busy"}
        if kind:
            write_status(status)
        if not quiet:
            self.log("$ " + " ".join(shlex.quote(x) for x in argv))
        start = time.time()

        prog = {"total": None, "done_files": 0, "cur": None, "cur_amt": 0,
                "rate": "", "eta": "", "pct": 0, "files": 0, "last_ui": 0, "last_st": 0}

        def tick():
            if not self.busy:
                return False
            if not kind:
                self.status.set_text("{} ...  {:.0f}s".format(title, time.time() - start))
            return True
        GLib.timeout_add(1000, tick)

        def fmt_eta(sec):
            sec = int(sec)
            return "{}:{:02d}:{:02d}".format(sec // 3600, sec // 60 % 60, sec % 60) \
                if sec >= 3600 else "{}:{:02d}".format(sec // 60, sec % 60)

        def show_progress():
            el = time.time() - start
            done = prog["done_files"] + prog["cur_amt"]
            tot = prog["total"]
            name = prog["cur"] or ""
            if tot:
                done = min(done, tot)
                frac = done / tot if tot else 0
                speed = done / el if el > 0 else 0
                eta = fmt_eta((tot - done) / speed) if speed > 0 else "--:--"
                self.progress.set_fraction(frac)
                self.progress.set_text("{:.0f}%   {} / {}   {}   ETA {}".format(
                    frac * 100, human(done), human(tot), prog["rate"] or "", eta))
                prog["pct"] = int(frac * 100)
            else:                                   # total unknown: current file only
                self.progress.set_fraction(prog["pct"] / 100.0)
                self.progress.set_text("{}%   {}   {}".format(
                    prog["pct"], human(done), prog["rate"]))
            self.status.set_text("{}  \u00b7  {}  \u00b7  file #{}  \u00b7  {} elapsed".format(
                title, name, prog["files"], fmt_eta(el)))
            now = time.time()
            if now - prog["last_st"] >= 1:          # top bar button
                prog["last_st"] = now
                status["pct"] = prog["pct"]
                write_status(status)
            return False

        def on_progress(m):                         # worker thread
            name = m.group("name")
            amt = float(m.group("amt")) * UNIT[m.group("unit")]
            if name != prog["cur"]:
                if prog["cur"] is not None:
                    prog["done_files"] += prog["cur_amt"]
                prog["cur"] = name
                prog["files"] += 1
            prog["cur_amt"] = amt
            prog["rate"] = m.group("rate")
            if not prog["total"]:
                prog["pct"] = int(m.group("pct"))
            now = time.time()
            if now - prog["last_ui"] >= 0.25:
                prog["last_ui"] = now
                GLib.idle_add(show_progress)

        def set_proc(p):
            self.proc = p

        def transfer_worker():
            try:
                if total_fn:
                    GLib.idle_add(lambda: self.status.set_text(
                        title + "  \u00b7  measuring size ...") and False)
                    try:
                        prog["total"] = total_fn()
                    except Exception:               # noqa - progress only
                        prog["total"] = None
                if prog["total"]:
                    GLib.idle_add(show_progress)
                rc, other = run_in_pty(argv, pw, on_progress, set_proc)
                out, err = "", other
            except Exception as ex:  # noqa
                rc, out, err = -1, "", str(ex)
            self.proc = None
            GLib.idle_add(finish, rc, out, err)

        def worker():
            try:
                self.proc = popen_secret(cmd, env, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                out, err = self.proc.communicate()
                rc = self.proc.returncode
            except FileNotFoundError as ex:
                out, err, rc = b"", "command not found: {}".format(ex.filename).encode(), 127
            except Exception as ex:  # noqa
                out, err, rc = b"", str(ex).encode(), -1
            self.proc = None
            GLib.idle_add(finish, rc, out.decode(errors="replace"),
                          err.decode(errors="replace"))

        def finish(rc, out, err):
            self.set_busy(False)
            self.progress.hide()
            if kind and rc == 0:
                tot = prog["total"] or (prog["done_files"] + prog["cur_amt"])
                el = max(time.time() - start, 0.1)
                self.log("{} {} in {}  ({}/s)".format(
                    "Downloaded" if kind == "down" else "Uploaded", human(tot),
                    fmt_eta(el), human(tot / el)))
            if kind:
                status.update(state="ok" if rc == 0 else "failed", end=int(time.time()))
                write_status(status)
            dt = time.time() - start
            if rc == 0:
                if pw:
                    self.save_pending_password(acct, pw)
                if not quiet:
                    self.log("OK  ({:.1f}s)  {}".format(dt, title))
            elif self.cancelled:
                self.log("Cancelled: " + title)
            else:
                head, adv, act = explain(rc, err + "\n" + out, acct)
                self.log("PROBLEM: {} - {}".format(title, head.replace("\n", " ")))
                if adv:
                    self.log("   what to do: " + adv)
                if err.strip():
                    self.log("   details: " + err.strip().replace("\n", "\n            "))
                if pw and acct and (WRONG_PASSWORD in err or WRONG_PASSPHRASE in err
                                    or rc == 5):
                    self.session_pw.pop(acct["label"], None)   # ask again next time
                    self.pending_save.pop(acct["label"], None)  # never save a wrong one
                if not quiet or rc != 0:
                    if problem_dialog(self, title + " - problem", head, adv, err,
                                      act, acct and acct["host"]) == "host_key_removed":
                        self.log("Old host key of {} removed. Try again.".format(acct["host"]))
            if on_done:
                on_done(rc, out, err)
            return False

        if kind:
            self.progress.set_fraction(0)
            self.progress.set_text("connecting ...")
            self.progress.show()
            threading.Thread(target=transfer_worker, daemon=True).start()
        else:
            threading.Thread(target=worker, daemon=True).start()

    def on_cancel(self, b):
        p = self.proc
        if p and p.poll() is None:
            self.cancelled = True
            p.terminate()
            self.log("Cancelled by user.")

    def ssh(self, title, remote_cmd, on_done=None, quiet=False):
        a, pw = self.credentials()
        if a is None:
            return
        argv = ["ssh"] + auth_opts(a, pw) + ["{}@{}".format(a["user"], a["host"]), remote_cmd]
        self.run_async(title, argv, pw, on_done, quiet)

    def run_chain(self, jobs, on_all_done=None, keep_going=False, on_each=None):
        """Runs transfers one after another; stops at the first failure unless
        keep_going (then a failed job is reported and the next one still runs;
        Cancel stops the whole chain). on_each(job, rc) after every job.
        jobs: list of dicts for run_async (title, argv, pw, kind, total_fn, acct)."""
        jobs = list(jobs)
        state = {"cur": None}

        def next_job(rc=0, out="", err=""):
            if state["cur"] is not None and on_each:
                on_each(state["cur"], rc)
            stop = rc != 0 and (not keep_going or self.cancelled)
            if stop or not jobs:
                if on_all_done:
                    on_all_done(rc, out, err)
                return
            j = jobs.pop(0)
            state["cur"] = j
            self.run_async(j["title"], j["argv"], j["pw"], next_job, kind=j["kind"],
                           total_fn=j.get("total_fn"), acct=j.get("acct"))
        next_job()

    def remote_existing(self, a, pw, paths):
        """Which of these server paths exist already (None = check failed)."""
        argv, env = self.build_cmd(pw, ["ssh"] + auth_opts(a, pw) +
                                   ["{}@{}".format(a["user"], a["host"]),
                                    existing_command(paths)], a)
        rc, out = run_wait(self, argv, env, "Checking the server ...")
        try:
            # compare names only: the shell prints "~/x" as the full path (all in one folder)
            found = set(os.path.basename(p.rstrip("/")) for p in after_mark(out))
        except ValueError:
            rc = rc or 1
        if rc != 0:
            head, adv, act = explain(rc, out, a)
            problem_dialog(self, "Upload", head, adv, out, act, a["host"])
            return None
        return [p for p in paths if os.path.basename(p.rstrip("/")) in found]

    def scp_download(self, remote_paths, local_dir, on_done=None):
        a, pw = self.credentials()
        if a is None:
            return
        if not os.access(local_dir, os.W_OK):
            return problem_dialog(self, "Download", "No permission to write in the local "
                                  "folder:\n" + local_dir, "Choose another local folder.")
        # local name for every item; ask before overwriting
        plan = [(p, os.path.join(local_dir, os.path.basename(p.rstrip("/"))))
                for p in remote_paths]
        exist = [l for _, l in plan if os.path.lexists(l)]
        if exist:
            choice = ask_overwrite(self, "in " + local_dir, [os.path.basename(e) for e in exist])
            if choice is None:
                return
            if choice == "skip":
                plan = [(r, l) for r, l in plan if l not in exist]
            elif choice == "rename":
                plan = [(r, os.path.join(local_dir, keep_both_name(os.path.basename(l)))
                         if l in exist else l) for r, l in plan]
            if not plan:
                return self.log("Nothing to download (all skipped).")
        target = "{}@{}:".format(a["user"], a["host"])

        renamed = any(os.path.basename(l) != os.path.basename(r.rstrip("/")) for r, l in plan)

        def job(items):
            srcs = [target + rquote(r) for r, _ in items]
            # renamed: copy to the new (not yet existing) name; otherwise into the folder
            # (a folder copied onto its own existing path would land inside it: x/x)
            dst = items[0][1] if renamed else local_dir
            # no -p: files get your normal local permissions, not the server's (e.g. 777)
            argv = ["scp", "-rC"] + auth_opts(a, pw) + srcs + [dst]
            ssh_cmd, env = self.build_cmd(pw, ["ssh"] + auth_opts(a, pw) +
                                          ["{}@{}".format(a["user"], a["host"]),
                                           "du -sb " + " ".join(rquote(r) for r, _ in items)])

            def total():                            # size on the server (du)
                p = run_secret(ssh_cmd, env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120)
                sizes = [int(l.split()[0]) for l in p.stdout.decode().splitlines()
                         if l.split() and l.split()[0].isdigit()]
                return sum(sizes) or None
            names = ", ".join(os.path.basename(l) for _, l in items)
            return {"title": "Download " + names, "argv": argv, "pw": pw, "kind": "down",
                    "total_fn": total}
        jobs = [job([it]) for it in plan] if renamed else [job(plan)]
        self.run_chain(jobs, on_done)

    def upload_jobs(self, a, pw, local_paths, remote_dir, where="on the server",
                    title_prefix="Upload "):
        """Plans the upload of local_paths into remote_dir for account a (asks before
        overwriting). Returns (jobs, remote_paths); ([], []) = nothing to do;
        None = stopped (problem shown or cancelled)."""
        plan = [(l, rjoin(remote_dir, os.path.basename(l.rstrip("/")))) for l in local_paths]
        exist = self.remote_existing(a, pw, [r for _, r in plan])
        if exist is None:
            return None
        if exist:
            choice = ask_overwrite(self, where, exist)
            if choice is None:
                return None
            if choice == "skip":
                plan = [(l, r) for l, r in plan if r not in exist]
            elif choice == "rename":
                plan = [(l, rjoin(remote_dir, keep_both_name(os.path.basename(r))))
                        if r in exist else (l, r) for l, r in plan]
            if not plan:
                return [], []
        target = "{}@{}:".format(a["user"], a["host"])

        def job(items, dst):
            argv = ["scp", "-rCp"] + auth_opts(a, pw) + [l for l, _ in items] + [target + dst]
            names = ", ".join(os.path.basename(l.rstrip("/")) for l, _ in items)
            return {"title": title_prefix + names, "argv": argv, "pw": pw, "kind": "up",
                    "acct": a,
                    "total_fn": lambda: local_size([l for l, _ in items]) or None}
        renamed = any(os.path.basename(r) != os.path.basename(l.rstrip("/")) for l, r in plan)
        if renamed:
            jobs = [job([it], rquote(it[1])) for it in plan]
        else:
            jobs = [job(plan, rquote(remote_dir.rstrip("/") + "/"))]
        return jobs, [r for _, r in plan]

    def upload_to_many(self, local_paths, targets):
        """targets: list of (account, remote_dir). Logs in / checks every target first
        (password and overwrite questions come up front), then sends to one after the
        other. A failed target does not stop the others; a summary is shown at the end."""
        if self.busy:
            return err_dialog(self, "Another operation is still running.",
                              "Wait until it is finished, or click 'Cancel transfer'.")
        if self.missing_local(local_paths):
            return
        all_jobs, result, order = [], {}, []
        for a, rdir in targets:
            name = "{} ({}@{})".format(a["label"], a["user"], a["host"])
            order.append(name)
            acc, pw = self.credentials(a)
            if acc is None:
                result[name] = "not sent: login not possible / cancelled"
                continue
            res = self.upload_jobs(acc, pw, local_paths, rdir,
                                   where="on {} in {}".format(name, rdir),
                                   title_prefix="Upload to {}: ".format(a["label"]))
            if res is None:
                result[name] = "not sent: stopped before upload"
                continue
            jobs, rpaths = res
            if not jobs:
                result[name] = "nothing sent (all skipped)"
                continue
            for j in jobs:
                j["target"] = name
            result[name] = None                          # filled in by on_each
            all_jobs += jobs
            self.log("Planned for {}:\n    {}".format(name, "\n    ".join(rpaths)))
        failed = set()

        def on_each(job, rc):
            if rc != 0:
                failed.add(job["target"])

        def done(rc, out, err):
            lines = []
            for name in order:
                r = result[name]
                if r is None:
                    if name in failed:
                        r = "FAILED (see log)"
                    elif self.cancelled and rc != 0:
                        r = "cancelled / not finished"
                    else:
                        r = "sent"
                lines.append("{}:  {}".format(name, r))
            self.log("Send to several - result:\n    " + "\n    ".join(lines))
            info_dialog(self, "Send to several - result", "\n".join(lines))
            if self.cwd:
                self.list_dir(self.cwd)
        if not all_jobs:
            return done(0, "", "")
        self.run_chain(all_jobs, done, keep_going=True, on_each=on_each)

    def on_send_many(self, b):
        if not self.cfg["accounts"]:
            return err_dialog(self, "Please add accounts first.")
        start = [r[0] for r in self.q_files] if hasattr(self, "q_files") else []
        d = SendManyDialog(self, self.cfg["accounts"], start, self._choose_local)
        targets, files = d.run_dialog()
        if not targets:
            return
        changed = False
        for a, rdir in targets:                          # remember folder per account
            if a.get("send_dir") != rdir:
                a["send_dir"] = rdir
                changed = True
        if changed:
            save_config(self.cfg)
        self.upload_to_many(files, targets)

    def missing_local(self, local_paths):
        missing = [p for p in local_paths if not os.path.exists(p)]
        if missing:
            problem_dialog(self, "Upload", "Local file not found:\n" + "\n".join(missing),
                           "It was moved or deleted. Add it again.")
        return bool(missing)

    def scp_upload(self, local_paths, remote_dir, on_done=None):
        a, pw = self.credentials()
        if a is None:
            return
        if self.missing_local(local_paths):
            return
        res = self.upload_jobs(a, pw, local_paths, remote_dir)
        if res is None:
            return
        jobs, remote_paths = res
        if not jobs:
            return self.log("Nothing to upload (all skipped).")

        def done(rc, out, err):
            if rc == 0:
                self.last_uploaded = remote_paths
                save_last_uploaded(remote_paths)
                self.log("Uploaded to:\n    " + "\n    ".join(remote_paths))
                self.copy_to_clipboard("\n".join(remote_paths), "uploaded path(s)")
            if on_done:
                on_done(rc, out, err)
        self.run_chain(jobs, done)

    def copy_to_clipboard(self, text, what="path"):
        for sel in (Gdk.SELECTION_CLIPBOARD, Gdk.SELECTION_PRIMARY):
            Gtk.Clipboard.get(sel).set_text(text, -1)
        self.log("Copied {} to clipboard (Ctrl+V to paste):\n    {}".format(
            what, text.replace("\n", "\n    ")))

    def on_copy_last_uploaded(self, b):
        if not self.last_uploaded:
            return err_dialog(self, "Nothing uploaded yet.")
        self.copy_to_clipboard("\n".join(self.last_uploaded), "uploaded path(s)")

    def on_copy_path(self, b):
        if not self.need_cwd():
            return
        sel = self.selected()
        if sel is None:
            return
        paths = [rjoin(self.cwd, n) for n, _ in sel] or [self.cwd]
        self.copy_to_clipboard("\n".join(paths))

    # ======================================================================
    #  Remote browser
    # ======================================================================
    def on_test(self, b):
        def done(rc, out, err):
            if rc == 0:
                self.log("Connection OK: " + out.strip())
                info_dialog(self, "Connection OK", out.strip())
        self.ssh("Test connection", "echo `whoami`@`hostname`", done)

    # ---------- fix on my PC ----------
    def open_folder(self, path):
        try:
            Gtk.show_uri_on_window(self, GLib.filename_to_uri(path), Gdk.CURRENT_TIME)
        except GLib.Error as ex:
            self.log("Could not open the folder {}: {}".format(path, ex.message))

    def on_fix(self, b):
        if not self.need_cwd():
            return
        sel, a = self.selected(), self.account()
        if sel is None:
            return
        if len(sel) != 1:
            return err_dialog(self, "Select one file or folder in the list.",
                              "If a file needs others next to it, select their folder.")
        if self.busy:
            return err_dialog(self, "Another operation is still running.")
        base = self.local_btn.get_filename()
        if not base or not os.access(base, os.W_OK):
            return err_dialog(self, "Choose a local folder where you can write.")
        name, remote = sel[0][0], rjoin(self.cwd, sel[0][0])
        folder = os.path.join(base, FIX_DIR, "{}_{}".format(
            re.sub(r"[^A-Za-z0-9._-]+", "_", a["label"]), time.strftime("%Y-%m-%d_%H%M%S")))
        try:
            os.makedirs(folder, mode=0o700)
        except OSError as ex:
            return err_dialog(self, "Could not create the folder.", str(ex))

        def drop_empty():
            try:
                os.rmdir(folder)                   # only works when it is empty
            except OSError:
                self.log("An incomplete copy may be left in " + folder)

        def done(rc, out, err):
            local = os.path.join(folder, name)
            if rc != 0 or not os.path.lexists(local):
                return drop_empty()
            make_writable(local)
            self.cfg["fixes"].insert(0, {
                "account": a["label"], "user": a["user"], "host": a["host"], "remote": remote,
                "name": name, "folder": folder, "time": time.strftime("%Y-%m-%d %H:%M"),
                "state": tree_state(local)})
            save_config(self.cfg)
            self.log("Copy to work on: {}\n    When it is fixed, click 'Send back...'."
                     .format(local))
            self.open_folder(folder)
        self.scp_download([remote], folder, done)
        if not self.busy:                          # not started (e.g. login cancelled)
            drop_empty()

    def on_fix_send(self, b):
        if not self.cfg["fixes"]:
            return info_dialog(self, "No copies yet.",
                               "Select a file or folder and click 'Fix on my PC' first.")
        if self.busy:
            return err_dialog(self, "Another operation is still running.")
        d = FixDialog(self, self.cfg["fixes"])
        while True:
            r, x = d.run(), d.current()
            if r == d.OPEN and x:
                self.open_folder(x["folder"])
            elif r == d.FORGET and x:
                self.cfg["fixes"].remove(x)
                save_config(self.cfg)
                d.fill()
            elif r == Gtk.ResponseType.OK and x:
                job = self.fix_send_job(d, x, d.item.get_active_text(),
                                        d.name.get_text().strip())
                if job:
                    break
            else:
                d.destroy()
                return
        d.destroy()
        dst = job.pop("dst")

        def done(rc, out, err):
            if rc != 0:
                return
            x["sent"] = dst
            save_config(self.cfg)
            self.last_uploaded = [dst]
            save_last_uploaded([dst])
            self.log("Sent back as:\n    {}\n    The original was not changed.".format(dst))
            self.copy_to_clipboard(dst, "uploaded path(s)")
            now = self.account()
            if now and now["label"] == x["account"] and self.cwd and \
                    rparent(dst) == self.cwd.rstrip("/"):
                self.list_dir(self.cwd)
        self.run_chain([job], done)

    def fix_send_job(self, d, x, item, new):
        """Checks the choice in FixDialog d. Returns the transfer, or None (reason shown)."""
        local = os.path.join(x["folder"], item or "")
        if not item or not os.path.lexists(local):
            err_dialog(d, "This item does not exist any more.")
            return None
        if new in ("", ".", "..") or "/" in new or any(ord(c) < 32 for c in new):
            err_dialog(d, "Enter a new name, without '/'.")
            return None
        if new == x["name"]:
            err_dialog(d, "That is the name of the original.",
                       "Choose another name, so the original is not overwritten.")
            return None
        if item == x["name"] and tree_state(local) == x["state"] and not confirm(
                d, "'{}' was not changed since it was copied.".format(item), "Send it anyway?"):
            return None
        acct = next((a for a in self.cfg["accounts"] if a["label"] == x["account"] and
                     (a["user"], a["host"]) == (x["user"], x["host"])), None)
        if not acct:
            err_dialog(d, "The account '{}' was changed or deleted.".format(x["account"]),
                       "It must point to {}@{} to send this copy back.".format(
                           x["user"], x["host"]))
            return None
        a, pw = self.credentials(acct)
        if a is None:
            return None
        dst = rjoin(rparent(x["remote"]), new)
        exist = self.remote_existing(a, pw, [dst])
        if exist is None:
            return None
        if exist:
            d.name.set_text(keep_both_name(new))
            err_dialog(d, "'{}' exists there already.".format(new),
                       "Nothing was sent. A free name is suggested now, check it and click "
                       "'Send back' again.")
            return None
        argv = ["scp", "-rCp"] + auth_opts(a, pw) + \
               [local, "{}@{}:{}".format(a["user"], a["host"], rquote(dst))]
        return {"title": "Send back " + new, "argv": argv, "pw": pw, "kind": "up", "acct": a,
                "total_fn": lambda: local_size([local]) or None, "dst": dst}

    # ---------- programs of the other PC on this screen ----------
    def on_run_program(self, b):
        a = self.account()
        if not a:
            err_dialog(self, "Please add / choose an account first.")
            return
        if not os.environ.get("DISPLAY"):
            err_dialog(self, "No X11 display found on this PC.")
            return
        d = ProgramDialog(self, a)
        ok = d.run() == Gtk.ResponseType.OK
        cmd, compress, trusted = (d.entry.get_text().strip(), d.compress.get_active(),
                                  d.trusted.get_active())
        d.destroy()
        if not (ok and cmd):
            return
        problem = None if trusted else untrusted_x11_problem()
        if problem == "xauth":
            err_dialog(self, "This PC is missing the program 'xauth'.",
                       "Run program needs it. Install the package 'xauth' (Fedora / RHEL: "
                       "xorg-x11-xauth, Arch: xorg-xauth) and try again.")
            return
        if problem == "security":
            if not confirm(self, "This screen cannot limit what the program may see.",
                           "Your desktop does not support limited access for programs of "
                           "other PCs (common on Wayland desktops). The program can only run "
                           "with full access: while it runs, {} can see the windows of other "
                           "X11 programs here and their keyboard input.\n\nOK = start it with "
                           "full access (remembered for this account), only if you trust "
                           "{}.".format(a["host"], a["host"])):
                return
            trusted = True
        self.run_program(a, cmd, compress, trusted)

    def run_program(self, acct, cmd, compress=False, trusted=False, check_first=True):
        a, pw = self.credentials(acct)
        if a is None:
            return
        a["programs"] = ([cmd] + [p for p in a.get("programs", []) if p != cmd])[:10]
        a["x_compress"] = compress
        a["x_trusted"] = trusted
        save_config(self.cfg)
        argv = ["ssh"] + x11_opts(trusted) + (["-C"] if compress else []) + auth_opts(a, pw) + \
               ["{}@{}".format(a["user"], a["host"]), remote_program(cmd, check_first)]
        env = child_env(pw)
        env["DISPLAY"] = os.environ["DISPLAY"]
        # Output to a nameless file and an own session: the program stays open when this
        # tool is closed.
        out = tempfile.TemporaryFile(dir=os.environ.get("XDG_RUNTIME_DIR") or CONFIG_DIR)
        try:
            p = popen_secret(sshpass_cmd(a, pw, argv), env, stdin=subprocess.DEVNULL,
                             stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        except OSError as ex:
            err_dialog(self, "Could not start ssh.", str(ex))
            return
        self.programs.append(p)
        start = time.time()
        self.log("Started on {}: {}".format(a["host"], cmd))

        def check():
            rc = p.poll()
            if rc is None:
                if time.time() - start > 25:
                    self.save_pending_password(a, pw)      # logged in: it is still running
                return True
            self.programs.remove(p)
            out.seek(0, os.SEEK_END)
            out.seek(max(0, out.tell() - 4000))
            text = out.read().decode(errors="replace")
            out.close()
            if rc not in (5, 6, 255):
                self.save_pending_password(a, pw)
            if rc == 97 and ISOLATED in text:
                self.log("Not started on {}: {} (its start script blocks the network)".format(
                    a["host"], cmd))
                if confirm(self, "This program probably cannot be shown here.",
                           "Its start script on {} cuts it off from the network, so its window "
                           "cannot reach this screen.\n\nYou can copy the file with 'Fix on my "
                           "PC' and use the program on this PC, or use screen sharing.\n\n"
                           "OK = try to start it anyway.".format(a["host"])):
                    self.run_program(a, cmd, compress, trusted, False)
                return False
            if rc == 0 and "x11 forwarding request failed" not in text.lower():
                self.log("Closed on {}: {}".format(a["host"], cmd))
                return False
            if rc in (5, 255):
                self.session_pw.pop(a["label"], None)
            if rc not in (5, 6, 255) and time.time() - start > 15:
                # It did run; many programs end with some code or warnings. No pop-up.
                self.log("Closed on {}: {} (exit code {})".format(a["host"], cmd, rc))
                return False
            head, adv, act = explain_program(rc, text, a)
            self.log("PROBLEM: " + head)
            problem_dialog(self, "Run program", head, adv, text, act, a["host"])
            return False
        GLib.timeout_add(700, check)

    def on_path_combo_pick(self, combo):
        if combo.get_active() >= 0:      # picked from the bookmark list
            self.list_dir(combo.get_active_text())

    def on_go(self, *a):
        p = self.path_combo.get_child().get_text().strip()
        self.list_dir(p or "~")

    def on_any_event(self, w, ev):
        if ev.type in (Gdk.EventType.KEY_PRESS, Gdk.EventType.BUTTON_PRESS,
                       Gdk.EventType.SCROLL, Gdk.EventType.MOTION_NOTIFY):
            self.last_active = time.monotonic()
        return False

    def check_idle(self):
        """Lock after IDLE_LOCK seconds without use, unless a transfer runs or a dialog is
        open. Called every 30 s."""
        if self.master is None or self.busy or \
                time.monotonic() - self.last_active < IDLE_LOCK or \
                any(isinstance(w, Gtk.Dialog) and w.get_visible()
                    for w in Gtk.Window.list_toplevels()):
            return True
        self.lock()
        return True

    def lock(self):
        """Forget the master password and the passwords typed this session, then ask again.
        Quit closes Hatch (programs started with Run program keep running)."""
        self.master = None
        self.session_pw.clear()
        self.pending_save.clear()
        _mac_keys.clear()                       # keys derived from the master password
        self.set_sensitive(False)
        self.log("Locked after {} minutes without use.".format(IDLE_LOCK // 60))
        master = master_password_flow(self.cfg, "Hatch was locked after {} minutes without "
                                                 "use.".format(IDLE_LOCK // 60))
        if master is None:
            self.destroy()
            return
        self.master = master
        self.set_sensitive(True)
        self.last_active = time.monotonic()

    def list_dir(self, path):
        def done(rc, out, err):
            if rc != 0:
                return
            try:
                cwd, home, entries = parse_listing(out)
            except ValueError as ex:
                err_dialog(self, "Could not open {}.".format(shown_name(path)), str(ex).capitalize()
                           + ". Rename it on the server in a terminal, or open another folder.")
                return
            self.cwd, self.remote_home = cwd, home
            self.path_combo.get_child().set_text(self.cwd)
            self.store.clear()
            for name, perm, own, grp, size, date in entries:
                isdir = perm[0] == "d"
                icon = "folder" if isdir else ("emblem-symbolic-link" if perm[0] == "l"
                                               else "text-x-generic")
                try:
                    sz = float(size)
                except ValueError:
                    sz = 0.0
                self.store.append([icon, shown_name(name), perm, own + " / " + grp,
                                   "" if isdir else human(sz), date, isdir, sz,
                                   odd_name(name)])
            self.status.set_text("{}  -  {} items".format(self.cwd, len(entries)))
        self.ssh("List " + path, list_command(path), done, quiet=True)

    def selected(self):
        """Selected (name, is_dir), or None (after a message) if an odd name is selected."""
        model, paths = self.tree.get_selection().get_selected_rows()
        if any(model[p][self.C_ODD] for p in paths):
            err_dialog(self, "Hatch does not act on this name.",
                       "It contains control characters or is not valid text, so Hatch cannot "
                       "be sure to hit the right item. Rename it on the server in a terminal.")
            return None
        return [(model[p][self.C_NAME], model[p][self.C_ISDIR]) for p in paths]

    def on_row_activated(self, tree, path, col):
        row = self.store[path]
        if row[self.C_ODD]:
            self.selected()                     # explains why nothing happens
            return
        if row[self.C_ISDIR] or row[self.C_PERM].startswith("l"):
            self.list_dir(rjoin(self.cwd, row[self.C_NAME]))

    def need_cwd(self):
        if not self.cwd:
            err_dialog(self, "Open a remote directory first (Go / Refresh).")
            return False
        return True

    def on_local_changed(self, btn):
        self.cfg["local_dir"] = btn.get_filename()
        save_config(self.cfg)

    def on_download_selected(self, b):
        if not self.need_cwd():
            return
        sel = self.selected()
        if sel is None:
            return
        if not sel:
            return err_dialog(self, "Select files / folders in the list first.")
        local = self.local_btn.get_filename()
        if not local:
            return err_dialog(self, "Choose a local folder.")
        self.scp_download([rjoin(self.cwd, n) for n, _ in sel], local)

    def _choose_local(self, folder):
        d = Gtk.FileChooserDialog(
            title="Choose folder(s) to upload" if folder else "Choose file(s) to upload",
            transient_for=self,
            action=Gtk.FileChooserAction.SELECT_FOLDER if folder
            else Gtk.FileChooserAction.OPEN)
        d.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Select", Gtk.ResponseType.OK)
        d.set_select_multiple(True)
        if not folder:
            # "All files" first = default, so every file type can be picked.
            for name, pats in UPLOAD_FILTERS:
                f = Gtk.FileFilter()
                f.set_name(name)
                for pat in pats:
                    f.add_pattern(pat)
                d.add_filter(f)
        if self.cfg.get("local_dir"):
            d.set_current_folder(self.cfg["local_dir"])
        files = d.get_filenames() if d.run() == Gtk.ResponseType.OK else []
        d.destroy()
        return files

    def _upload_here(self, folder):
        if not self.need_cwd():
            return
        files = self._choose_local(folder)
        if files:
            self.scp_upload(files, self.cwd, lambda rc, o, e: rc == 0 and self.list_dir(self.cwd))

    def on_upload_files(self, b):
        self._upload_here(False)

    def on_upload_folder(self, b):
        self._upload_here(True)

    def on_drop_remote(self, widget, ctx, x, y, data, info, time_):
        paths = dropped_paths(data)
        if not paths:
            return
        if not self.need_cwd():
            return
        a = self.account() or {}
        names = "\n".join("  " + os.path.basename(p.rstrip("/")) for p in paths[:15])
        if len(paths) > 15:
            names += "\n  ... and {} more".format(len(paths) - 15)
        if not confirm(self, "Upload {} item(s)?".format(len(paths)),
                       "To {}@{}:{}\n\n{}".format(a.get("user", "?"), a.get("host", "?"),
                                                  self.cwd, names)):
            return
        self.scp_upload(paths, self.cwd,
                        lambda rc, o, e: rc == 0 and self.list_dir(self.cwd))

    def on_drop_quick(self, widget, ctx, x, y, data, info, time_):
        have = {r[0] for r in self.q_files}
        for p in dropped_paths(data):
            if p not in have:
                self.q_files.append([p])

    def after_change(self, rc, out, err):
        if self.cwd:
            GLib.idle_add(lambda: self.list_dir(self.cwd) and False)

    def on_chmod(self, b):
        if not self.need_cwd():
            return
        sel = self.selected()
        if sel is None:
            return
        targets = [rjoin(self.cwd, n) for n, _ in sel] or [self.cwd]
        d = Gtk.Dialog(title="Change permissions (chmod)", transient_for=self, modal=True)
        d.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Apply", Gtk.ResponseType.OK)
        d.set_default_response(Gtk.ResponseType.OK)
        box = d.get_content_area()
        box.set_spacing(8)
        box.set_border_width(12)
        tl = "\n".join(targets[:10]) + ("\n... ({} total)".format(len(targets))
                                        if len(targets) > 10 else "")
        if not sel:
            tl += "\n(nothing selected: the WHOLE current folder)"
        box.add(Gtk.Label(label="Apply to:\n" + tl, xalign=0))
        hb = Gtk.Box(spacing=6)
        hb.pack_start(Gtk.Label(label="Mode:"), False, False, 0)
        mode = Gtk.Entry(text="775", activates_default=True, width_chars=8)
        hb.pack_start(mode, False, False, 0)
        for preset in ("775", "755", "770", "750", "700", "664", "644", "g+rwX", "777"):
            pbtn = Gtk.Button(label=preset)
            pbtn.connect("clicked", lambda w, p=preset: mode.set_text(p))
            hb.pack_start(pbtn, False, False, 0)
        box.add(hb)
        rec = Gtk.CheckButton(label="Recursive (-R): include everything inside folders")
        box.add(rec)
        meaning = Gtk.Label(xalign=0)

        def explain_mode(*_):
            m = mode.get_text().strip()
            if not MODE_RE.match(m):
                meaning.set_markup("<small>Not a valid mode (e.g. 775, 644, g+rwX).</small>")
            elif mode_gives_others_write(m):
                meaning.set_markup("<small><b>Everyone on the server</b> can change and "
                                   "delete these files.</small>")
            else:
                meaning.set_markup("<small>Other users cannot change these files.</small>")
        mode.connect("changed", explain_mode)
        explain_mode()
        box.add(meaning)
        d.show_all()
        ok = d.run() == Gtk.ResponseType.OK
        m, r = mode.get_text().strip(), rec.get_active()
        d.destroy()
        if not ok or not m:
            return
        if not MODE_RE.match(m):
            return problem_dialog(self, "chmod", "'{}' is not a valid mode.".format(m),
                                  "Use e.g. 775, 644, 777 or g+rwX.")
        home = (self.remote_home or "").rstrip("/")
        for t in targets:
            tt = t.rstrip("/")
            ssh_dir = re.search(r"^(.*)/\.ssh(/|$)", tt)
            if ssh_dir and (ssh_dir.group(1) in (home, "~", "") or not home):
                return problem_dialog(self, "chmod", "Refused: " + t,
                                      "This is your ssh folder on the server. Changing its "
                                      "permissions breaks the login (ssh refuses keys) and "
                                      "lets others plant keys.")
            if home and tt == home and (r or mode_gives_others_write(m)):
                return problem_dialog(self, "chmod", "Refused: your home folder " + t,
                                      "Recursive or world-writable permissions on your home "
                                      "folder expose all your files and ~/.ssh. Select only "
                                      "the folders you want to share.")
        warn = []
        if not sel:
            warn.append("Nothing was selected, so this changes the WHOLE folder " + self.cwd +
                        (" and everything inside it." if r else "."))
        short = [t for t in targets if len([p for p in t.split("/") if p]) <= 2]
        if short:
            warn.append("Very high-level folder: " + ", ".join(short))
        if mode_gives_others_write(m):
            warn.append("Mode {} lets EVERYONE on the server change and delete these files."
                        .format(m))
        if warn and not confirm(self, "Please check before changing permissions",
                                "\n\n".join(warn) + "\n\nContinue?"):
            return
        cmd = "chmod {}{} {}".format("-R " if r else "", shlex.quote(m),
                                     " ".join(rquote(t) for t in targets))
        self.ssh("chmod " + m, cmd, self.after_change)

    def on_move(self, b):
        if not self.need_cwd():
            return
        sel = self.selected()
        if sel is None:
            return
        if len(sel) != 1:
            return err_dialog(self, "Select exactly one item to rename / move.")
        src = rjoin(self.cwd, sel[0][0])
        dst = ask_text(self, "Rename / Move",
                       "New name or full path for:\n" + src, default=src)
        # the name exactly as typed: spaces at the start or end are part of it
        if not dst or not dst.strip() or dst == src:
            return
        if not (dst == "~" or dst.startswith("~/")):
            dst = rjoin(self.cwd, dst)
        a, pw = self.credentials()
        if a is None:
            return
        inside = rjoin(dst, src.rstrip("/").rsplit("/", 1)[-1])
        argv, env = self.build_cmd(pw, ["ssh"] + auth_opts(a, pw) +
                                   ["{}@{}".format(a["user"], a["host"]),
                                    kinds_command([dst, inside])], a)
        rc, out = run_wait(self, argv, env, "Checking the server ...")
        try:
            kind_dst, kind_inside = parse_kinds(out, 2) if rc == 0 else (None, None)
        except ValueError:
            kind_dst = None
        if kind_dst is None:
            head, adv, act = explain(rc or 1, out, a)
            return problem_dialog(self, "Rename / Move", head, adv, out, act, a["host"])
        action, text = plan_move(src, dst, kind_dst, kind_inside)
        if action == "refuse":
            return err_dialog(self, "Not moved.", text)
        if action == "ask" and not confirm(self, "Move into the folder?", text):
            return
        self.ssh("Move", move_command(src, dst), self.after_change)

    def on_mkdir(self, b):
        if not self.need_cwd():
            return
        name = ask_text(self, "New folder", "Folder name (in {}):".format(self.cwd))
        if name and name.strip():                   # used exactly as typed
            p = rjoin(self.cwd, name)
            self.ssh("mkdir", "mkdir -p {}".format(rquote(p)), self.after_change)

    def on_delete(self, b):
        if not self.need_cwd():
            return
        sel = self.selected()
        if sel is None:
            return
        if not sel:
            return err_dialog(self, "Select items to delete first.")
        targets = [rjoin(self.cwd, n) for n, _ in sel]
        if not confirm(self, "Permanently delete {} item(s)? (rm -rf)".format(len(targets)),
                       "\n".join(targets[:15]) + ("\n..." if len(targets) > 15 else "")):
            return
        self.ssh("Delete", "rm -rf " + " ".join(rquote(t) for t in targets),
                 self.after_change)

    def on_bookmark_add(self, b):
        p = self.path_combo.get_child().get_text().strip()
        if p and p not in self.cfg["bookmarks"]:
            self.cfg["bookmarks"].append(p)
            save_config(self.cfg)
            self.refresh_bookmark_combos()
            self.log("Bookmarked " + p)

    def on_bookmark_del(self, b):
        p = self.path_combo.get_child().get_text().strip()
        if p in self.cfg["bookmarks"]:
            self.cfg["bookmarks"].remove(p)
            save_config(self.cfg)
            self.refresh_bookmark_combos()
            self.log("Removed bookmark " + p)

    # ======================================================================
    #  Quick transfer
    # ======================================================================
    def on_quick_download(self, b):
        rp = self.q_remote_dl.get_child().get_text().strip()
        local = self.q_local_dl.get_filename()
        if not rp or not local:
            return err_dialog(self, "Enter a remote path and choose a local folder.")
        self.scp_download([rp], local)

    def q_add(self, folder):
        for f in self._choose_local(folder):
            self.q_files.append([f])

    def q_remove(self, b):
        model, paths = self.q_files_view.get_selection().get_selected_rows()
        for p in reversed(paths):
            model.remove(model.get_iter(p))

    def on_quick_upload(self, b):
        files = [r[0] for r in self.q_files]
        rd = self.q_remote_ul.get_child().get_text().strip()
        if not files or not rd:
            return err_dialog(self, "Add local items and enter the remote folder.")
        self.scp_upload(files, rd)


# File-type filters of the upload window ("All files" is the default).
UPLOAD_FILTERS = (
    ("All files", ("*",)),
    ("Images", ("*.[jJ][pP][gG]", "*.[jJ][pP][eE][gG]", "*.[pP][nN][gG]", "*.[gG][iI][fF]",
                "*.[bB][mM][pP]", "*.[tT][iI][fF]", "*.[tT][iI][fF][fF]", "*.[wW][eE][bB][pP]",
                "*.[sS][vV][gG]")),
    ("Videos", ("*.[mM][pP]4", "*.[aA][vV][iI]", "*.[mM][kK][vV]", "*.[mM][oO][vV]",
                "*.[wW][mM][vV]", "*.[wW][eE][bB][mM]", "*.[mM][pP][eE][gG]", "*.[mM][pP][gG]")),
    ("Documents (PDF, Office)", ("*.[pP][dD][fF]", "*.[pP][pP][tT]", "*.[pP][pP][tT][xX]",
                                 "*.[dD][oO][cC]", "*.[dD][oO][cC][xX]", "*.[xX][lL][sS]",
                                 "*.[xX][lL][sS][xX]", "*.[xX][lL][sS][mM]", "*.[oO][dD][tT]",
                                 "*.[oO][dD][sS]", "*.[oO][dD][pP]", "*.[tT][xX][tT]",
                                 "*.[cC][sS][vV]")),
)


def dropped_paths(data):
    """Local paths from a drag-and-drop (file manager); non-local URIs are ignored."""
    out = []
    for uri in data.get_uris() or []:
        if not uri.startswith("file://"):
            continue
        try:
            p = GLib.filename_from_uri(uri)[0]
        except GLib.Error:
            continue
        if p and os.path.exists(p):
            out.append(p)
    return out


def human(n):
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            return ("{:.0f} {}" if unit == "B" else "{:.1f} {}").format(n, unit)
        n /= 1024.0


class SendManyDialog(Gtk.Dialog):
    """Pick several accounts (each with its own target folder) and the local items."""
    C_ON, C_LABEL, C_WHO, C_DIR = range(4)

    def __init__(self, parent, accounts, start_files, chooser):
        super().__init__(title="Send to several", transient_for=parent, modal=True)
        self.set_default_size(820, 560)
        self.accounts = accounts
        self.chooser = chooser
        self.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Send", Gtk.ResponseType.OK)
        box = self.get_content_area()
        box.set_spacing(6)
        box.set_border_width(8)

        lbl = Gtk.Label(xalign=0)
        lbl.set_markup("<b>1. Send to</b>  (tick the accounts; double-click a target "
                       "folder to change it, e.g. <tt>~/Desktop</tt>)")
        box.pack_start(lbl, False, False, 0)
        # one folder for every ticked account (~ = that user's own home)
        sb = Gtk.Box(spacing=6)
        sb.pack_start(Gtk.Label(label="Same folder for all ticked:"), False, False, 0)
        self.same_dir = Gtk.Entry(text="~/Desktop")
        self.same_dir.set_tooltip_text("~ = home folder of each user, so ~/Desktop goes to "
                                       "/home/<their user>/Desktop. Names are case-sensitive.")
        self.same_dir.connect("activate", self.on_apply_same)
        sb.pack_start(self.same_dir, True, True, 0)
        b = Gtk.Button(label="Apply")
        b.connect("clicked", self.on_apply_same)
        sb.pack_start(b, False, False, 0)
        box.pack_start(sb, False, False, 0)
        self.acc_store = Gtk.ListStore(bool, str, str, str)
        for a in accounts:
            rdir = a.get("send_dir") or a.get("default_dir") or "~"
            self.acc_store.append([False, a["label"], "{}@{}".format(a["user"], a["host"]),
                                   rdir])
        tv = Gtk.TreeView(model=self.acc_store)
        tg = Gtk.CellRendererToggle()
        tg.connect("toggled", lambda r, p: self.acc_store[p].__setitem__(
            self.C_ON, not self.acc_store[p][self.C_ON]))
        tv.append_column(Gtk.TreeViewColumn("Send", tg, active=self.C_ON))
        for title, cid in (("Name", self.C_LABEL), ("User @ host", self.C_WHO)):
            c = Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=cid)
            c.set_resizable(True)
            tv.append_column(c)
        ed = Gtk.CellRendererText(editable=True)
        ed.connect("edited", lambda r, p, t: self.acc_store[p].__setitem__(
            self.C_DIR, t.strip()))
        c = Gtk.TreeViewColumn("Target folder on that machine", ed, text=self.C_DIR)
        c.set_expand(True)
        tv.append_column(c)
        sw = Gtk.ScrolledWindow()
        sw.set_min_content_height(170)
        sw.add(tv)
        box.pack_start(sw, True, True, 0)

        lbl = Gtk.Label(xalign=0)
        lbl.set_markup("<b>2. Items to send</b>  (any file type and folders; you can also "
                       "drag them here from the file manager)")
        box.pack_start(lbl, False, False, 4)
        hb = Gtk.Box(spacing=6)
        self.files = Gtk.ListStore(str)
        for f in start_files:
            self.files.append([f])
        ftv = Gtk.TreeView(model=self.files, headers_visible=False)
        ftv.append_column(Gtk.TreeViewColumn("", Gtk.CellRendererText(), text=0))
        ftv.get_selection().set_mode(Gtk.SelectionMode.MULTIPLE)
        ftv.drag_dest_set(Gtk.DestDefaults.ALL, [], Gdk.DragAction.COPY)
        ftv.drag_dest_add_uri_targets()
        ftv.connect("drag-data-received",
                    lambda w, c, x, y, data, i, t: self.add_files(dropped_paths(data)))
        self.ftv = ftv
        sw = Gtk.ScrolledWindow()
        sw.set_min_content_height(150)
        sw.add(ftv)
        hb.pack_start(sw, True, True, 0)
        vb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        for t, cb in (("Add files...", lambda b: self.add_files(self.chooser(False))),
                      ("Add folder...", lambda b: self.add_files(self.chooser(True))),
                      ("Remove", self.on_remove),
                      ("Clear", lambda b: self.files.clear())):
            b = Gtk.Button(label=t)
            b.connect("clicked", cb)
            vb.pack_start(b, False, False, 0)
        hb.pack_start(vb, False, False, 0)
        box.pack_start(hb, True, True, 0)
        note = Gtk.Label(xalign=0)
        note.set_markup("<small>The items go to one account after the other. If one fails "
                        "(e.g. PC switched off), the others are still sent; a summary is "
                        "shown at the end. Folders are remembered per account.</small>")
        note.set_line_wrap(True)
        box.pack_start(note, False, False, 0)
        self.show_all()

    def on_apply_same(self, w):
        d = self.same_dir.get_text().strip()
        if not d:
            return err_dialog(self, "Type a folder first, e.g. ~/Desktop")
        rows = [r for r in self.acc_store if r[self.C_ON]]
        if not rows:
            return err_dialog(self, "Tick the accounts first, then click Apply.")
        for r in rows:
            r[self.C_DIR] = d

    def add_files(self, paths):
        have = {r[0] for r in self.files}
        for p in paths or []:
            if p not in have:
                self.files.append([p])
                have.add(p)

    def on_remove(self, b):
        model, paths = self.ftv.get_selection().get_selected_rows()
        for p in reversed(paths):
            model.remove(model.get_iter(p))

    def run_dialog(self):
        """Returns ([(account, folder), ...], [local paths]) or ([], [])."""
        while True:
            if self.run() != Gtk.ResponseType.OK:
                self.destroy()
                return [], []
            rows = [r for r in self.acc_store if r[self.C_ON]]
            files = [r[0] for r in self.files]
            if not rows:
                err_dialog(self, "Tick at least one account.")
                continue
            if not files:
                err_dialog(self, "Add at least one file or folder.")
                continue
            empty = [r[self.C_LABEL] for r in rows if not r[self.C_DIR].strip()]
            if empty:
                err_dialog(self, "Target folder missing for: " + ", ".join(empty))
                continue
            byname = {a["label"]: a for a in self.accounts}
            targets = [(byname[r[self.C_LABEL]], r[self.C_DIR].strip()) for r in rows]
            names = "\n".join("  {}  ->  {}".format(r[self.C_WHO], r[self.C_DIR])
                              for r in rows)
            if not confirm(self, "Send {} item(s) to {} account(s)?".format(
                    len(files), len(rows)), names):
                continue
            self.destroy()
            return targets, files


class App(Gtk.Application):
    """Single instance: starting the tool again just brings the open window to front."""
    def __init__(self):
        super().__init__(application_id=APP_ID)
        self.win = None

    def do_activate(self):
        if self.win:
            self.win.present_with_time(Gdk.CURRENT_TIME)
            return
        cfg = load_config()
        if config_too_new(cfg):
            problem_dialog(None, APP_TITLE, "Your settings were saved by a newer Hatch.",
                           "Hatch {} cannot read them, so it closes without changing anything. "
                           "Start the newer version (run ./install.sh in its folder), or "
                           "update this one with the Update button there.".format(VERSION))
            return
        if not os.path.exists(CONFIG_FILE):
            save_config(cfg)
        if has_old_secrets(cfg):
            if not confirm(None, "Passwords saved by an older version cannot be read.",
                           "Hatch keeps your accounts and bookmarks. You create a new "
                           "master password, then enter each server password and key "
                           "passphrase again with 'Edit'.\n\nA copy of your current settings "
                           "is kept as {}.\n\nOK = continue. Cancel = quit, nothing is "
                           "changed.".format(OLD_CONFIG_COPY.replace(os.path.expanduser("~"), "~", 1))):
                return
            try:
                reset_old_secrets(cfg)
            except OSError as ex:
                problem_dialog(None, APP_TITLE, "Your settings could not be copied, so nothing "
                               "was changed.", str(ex))
                return
        master = master_password_flow(cfg)
        if master is None:
            return
        self.win = MainWindow(self, cfg, master)
        self.win.present()
        if not cfg["accounts"]:                 # first start: add your own account
            info_dialog(self.win, "Welcome! Add your server account.",
                        "Enter your user, the server and how you log in. "
                        "You can add more accounts later with 'Add'.")
            self.win.on_acc_add(None)
        if len(master) < MIN_MASTER:
            d = Gtk.MessageDialog(transient_for=self.win, modal=True,
                                  message_type=Gtk.MessageType.WARNING,
                                  buttons=Gtk.ButtonsType.NONE,
                                  text="Your master password is too short.")
            d.format_secondary_text(
                "It has fewer than {} characters, so a copy of the config file could be "
                "cracked quickly. Please choose a longer one now.".format(MIN_MASTER))
            d.add_buttons("Later", Gtk.ResponseType.CANCEL, "Change now", Gtk.ResponseType.OK)
            r = d.run()
            d.destroy()
            if r == Gtk.ResponseType.OK:
                self.win.change_master()
            else:
                self.win.log("WARNING: master password shorter than {} characters - "
                             "please change it (button top right).".format(MIN_MASTER))


def install_error_handler():
    """Unexpected Python errors: show what happened instead of silently breaking."""
    import sys
    import traceback

    def hook(etype, value, tb):
        text = "".join(traceback.format_exception(etype, value, tb))
        try:
            os.makedirs(CONFIG_DIR, mode=0o700, exist_ok=True)
            with open(os.path.join(CONFIG_DIR, "error.log"), "a") as f:
                f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + "Hatch " + VERSION + "\n" + text + "\n")
        except OSError:
            pass
        try:
            problem_dialog(None, APP_TITLE + " - unexpected problem",
                           "Unexpected problem: {}: {}".format(etype.__name__, value),
                           "The tool keeps running. The full report was saved in "
                           "~/.config/hatch/error.log", text)
        except Exception:  # noqa
            sys.__excepthook__(etype, value, tb)
    sys.excepthook = hook


def main():
    import sys
    if sys.argv[1:] == ["--version"]:
        print("{} {}".format(APP_TITLE, VERSION))
        return
    # same name as the app-menu launcher (local.Hatch.desktop), so GNOME
    # shows the window under that launcher's icon
    GLib.set_prgname(APP_ID)
    try:
        Gtk.Window.set_default_icon_from_file(os.path.join(HERE, "icons", "png", "hatch-256.png"))
    except GLib.Error:
        pass
    install_error_handler()
    App().run(sys.argv[:1])


if __name__ == "__main__":
    main()
