# Hatch

![Hatch](icons/png/hatch-wordmark-light.png)

File transfers to a server. GUI (GTK3, Python 3.6) to download / upload data to a Linux server
or PC with `scp`, and to manage remote files (list, chmod, rename/move, new folder, delete).

Start: *Activities* / *Applications > Internet* > **Hatch**, `hatch.sh`, or the Hatch button in
the top bar (menu: *Open Hatch*). Only one window opens; starting again brings it to front.

| File | What |
|---|---|
| `hatch.py` | the application |
| `hatch.sh` | launcher (hides harmless GTK theme warnings) |
| `updater.py` | update check and install (no GTK): newest release from GitHub, signature check with openssl against `PUBLIC_KEY`, safe unpack into `hatch-X.Y.Z` next to the running folder, runs its `install.sh` |
| `hatch_manual.sh` | manual mode in a terminal (`--terminal` opens the desktop's own terminal: Ptyxis, GNOME Terminal, Console, Konsole, Xfce, MATE, Tilix, xterm): no master password, plain scp/ssh ask the server password |
| `install.sh` / `uninstall.sh` | check and offer to install missing programs (apt, dnf, yum, zypper, pacman), add / remove the app-menu entry (`~/.local/share/applications/local.Hatch.desktop`; right-click offers manual mode) |
| `tests/test-distros.sh` | runs `install.sh` in fresh Docker containers (Ubuntu 22.04/24.04, Debian 12/13, Fedora 41, Rocky 8, openSUSE Leap 15.6, Arch): finds missing programs, installs them with the distro's own packages, starts Hatch, runs the unit tests, uninstalls. Needs Docker; about 15 minutes the first time |
| `tests/test_secrets.py`, `tests/test_run_program.py`, `tests/test_listing.py`, `tests/test_move.py`, `tests/test_install.py`, `tests/test_update.py` | unit tests: saved passwords (encrypt / decrypt, wrong master password, changed data, secrets tied to their account, nothing in the environment, master change, settings from before 3.0.0), Run program (ssh X11 options, screen check, error explanations) the remote file list (exact names, odd names, folders with control characters) Rename / Move (never replaces, names kept exactly) install.sh on an upgrade (top bar link, kept settings), uninstall.sh (GNOME lists) and updates (version compare, allowed addresses, signature, unsafe package contents, a full install with a signed test package). Run each with `python3 <file>` (about 15 s together) |
| `make_package.sh` | builds `dist/hatch-<version>.tar.gz` for other machines (no personal data), signs it (`.sig`) with the release key and writes `SHA256SUMS` |
| `docs/manual.html` | the user manual: one offline HTML page with the logo and clickable copies of the main windows inside; *Menu > User manual* or F1 opens it in the default browser |
| `icons/` | logo: `hatch.svg` (app icon), `hatch-mark.svg` (mark alone), `hatch-symbolic.svg` (top bar), wordmarks, `png/` sizes 16 to 512 |
| `gnome-extension/gnome-3.32-44/`, `gnome-extension/gnome-45-50/` | the top bar button for GNOME 3.32 to 44 (RHEL 8 and 9, Ubuntu 22.04, Debian 12) and GNOME 45 to 50; same behaviour, two module systems |
| `~/.config/hatch/config.json` | accounts, bookmarks, encrypted passwords (mode 600) |
| `~/.config/hatch/last_uploaded.txt` | server paths of the last upload |
| `$XDG_RUNTIME_DIR/hatch.status` | live transfer state for the top bar button |

- Manual mode: top-bar button > *Manual mode (terminal, no master password)*, or run
  `hatch_manual.sh` in any terminal. Menu: download, upload, ls -rtl, chmod, shell on the server.
  Reads only users/hosts/bookmarks from the settings; the server password is asked once per
  session (ssh connection reused 10 min). Remote paths accept bookmarks: `b1`, `b1/sub/file`.
- SSH key login (per account, *Edit* > *Login with: SSH key*): choose a key, or *Generate new key*
  (`~/.ssh/hatch_<user>_<host>`, ed25519) and *Install key on server* (uses the password
  once, ssh-copy-id), then *Test login*. The key is checked before every use (missing, .pub chosen,
  not a key, wrong passphrase, permissions fixed to 600). Key passphrases are saved encrypted.
- Problems are explained in plain words (wrong password / key refused / host not found / no
  network / path not found / no permission / quota / host key changed with a *Check new server key...*
  button that shows the new fingerprint, ...) with the raw output under *Details*; also written to the log. Unexpected program
  errors show a message and go to `~/.config/hatch/error.log` instead of closing the tool.
- Passwords: AES-256 (openssl, PBKDF2 600 000 iterations) + HMAC integrity check tied to the
  account (format v3), with a master password of at least 10 characters typed at start. After
  15 minutes without use Hatch locks and asks for it again (`IDLE_LOCK` in `hatch.py`).
- Servers: a new server's fingerprint is shown once and must be accepted; it is then checked at
  every connection (`StrictHostKeyChecking=yes`, file `~/.ssh/known_hosts`).
- Generated SSH keys get a random passphrase, saved encrypted in the account (never typed).
  Manual mode cannot use such keys and logs in with the password instead.
- Before overwriting a file (upload or download) the tool asks: Overwrite / Skip / Keep both.
- Uploading: *Upload files here* takes any file type (filter list: All files (default), Images,
  Videos, Documents); *Upload folder here* takes folders only. Files and folders can also be
  **dragged** from the file manager onto the remote list (asks before uploading to the open
  folder) or onto the Quick transfer list. Also works for other Linux PCs that run SSH: add an
  account with the PC's IP as *Server host*.
- **Send to several...** (account bar, and Quick transfer tab): tick several accounts, set the
  target folder per account (double-click to edit, e.g. `~/Desktop`; remembered per account as
  `send_dir`), or type one folder in *Same folder for all ticked* (default `~/Desktop`) and
  click *Apply* / press Enter; `~` is each user's own home. Add files / folders (buttons or
  drag and drop), *Send*. Logins and overwrite
  questions come first, then the items go to one account after the other. A failed account does
  not stop the others; a summary shows sent / failed / skipped per account.
- **Fix on my PC**: copies the selected file or folder into its own folder
  (`<local folder>/fix_on_my_pc/<account>_<time>`) and opens it. Work on it with any program of
  this PC. **Send back...** uploads it next to the original under a new name (`report_fixed.pdf`).
  The original is never overwritten. If a file needs others next to it, select their folder.
- **Run program...** (account bar): runs a program of the other PC with its window on this
  screen. Type it or pick it from *Show installed programs*; the last 10 are remembered
  per account. The program keeps running when this tool is closed. By default it gets limited
  access (`ssh -X -o ForwardX11Trusted=no`): the other PC cannot read this screen or keyboard.
  Some programs need *Full access* (`ssh -Y`, a tick per account, only for PCs you trust). Desktops
  without the X SECURITY extension (many Wayland desktops) cannot limit access; Hatch says so and
  asks before it starts the program with full access. Both PCs need `xauth`; the other PC also
  `X11Forwarding yes`. 3D programs are slow this way. It opens a new window; it does
  not show what is already open there.
  Programs whose start script cuts them off from the network cannot be shown here; the tool says so
  before it starts them. Shortcuts (aliases) and programs that ask for a `sudo` password do not work.
- See `SECURITY_REVIEW.md` for the security review and what was fixed.
  Forgotten master password: delete `config.json` and enter the passwords again.
- After an upload the full server path(s) are copied to the clipboard; also via
  *Copy path* (Remote files tab) and the top-bar menu *Copy last uploaded path*.
- **Menu** (top right): *Settings...*, *Change master password...*, *User manual* (F1),
  *About Hatch* (version and logo).
- **Update** (left of the menu): at every start Hatch asks GitHub in the background for the newest
  release (10 s timeout; no network, no message). If it is newer, the button reads *Update to
  X.Y.Z* with a red dot, the log says so and a desktop notification appears. A click downloads
  the package and its signature, checks it, unpacks it into `hatch-X.Y.Z` next to the running
  folder, checks it starts, runs its `install.sh` (menu entry and top bar button move there) and
  offers *Restart now*. `config.json` (accounts, saved passwords) and `~/.ssh` are never
  changed. The only file the update adds in `~/.config/hatch` is a copy,
  `config.json.before-update-<old version>` (mode 600), made before `install.sh` runs. Settings
  written by a newer Hatch (after going back) are refused, never cleared: `config_too_new` in
  `hatch.py`. The running folder stays for one rollback; the next update removes folders an
  earlier update made (they hold a `.hatch-updater` file), never a folder installed by hand. Refused while a transfer runs and when Hatch runs from a git checkout. Without a dot, a
  click checks now.
- **Settings...**: *Show a Hatch button in the top bar* links the bundled extension
  for the running GNOME version (3.32 to 44, or 45 to 50) into `~/.local/share/gnome-shell/extensions/hatch@local` and
  enables it; it shows after logging out and in (Xorg: Alt+F2, `r`). *Pin Hatch to the dock /
  taskbar* adds it to the GNOME favourites. Unticking undoes either. Both need GNOME.
  *Check for a new version when Hatch starts* (on by default, `update_check` in `config.json`).
- The top bar button: menu *Open Hatch*, *Manual mode (terminal)*, *Copy last uploaded path*.
  While transferring it shows `↓ 0:12` / `↑ 0:12` (blue), then ✓ green / ✗ red for 12 s.
- Settings saved by a version before 3.0.0: their passwords cannot be read. At the first start
  Hatch asks first (Cancel quits and changes nothing), then keeps a copy of the old file as
  `~/.config/hatch/config.json.before-3.0.0` (mode 600), keeps the accounts and bookmarks, asks
  for a new master password, and each server password is entered again with *Edit*.

## Versioning

The release number is in `VERSION` (only there; the window title, `hatch.py --version`, the
manual mode and the package name read it). It follows MAJOR.MINOR.PATCH:

| Part | When | Example |
|---|---|---|
| MAJOR | existing users must do something or something stops working: renamed files, moved settings, new install step, config format change | 2.2.1 to 3.0.0 (new password format) |
| MINOR | a new feature, nothing breaks | 3.0.0 to 3.1.0 |
| PATCH | a fix only | 3.0.0 to 3.0.1 |

A release:

1. Work on a branch.
2. Raise `VERSION`, add a `## X.Y.Z (date)` section at the top of `CHANGELOG.md`.
3. Test: every unit test, `tests/test-distros.sh` passing on all 8 distros (a network failure
   counts as not passed: run it again), and a click-through of every changed window. Then merge
   into `main`, tag it: `git tag -a vX.Y.Z -m "Hatch X.Y.Z"`, push with `--tags`.
4. Update `docs/manual.html` if the change is visible to users. If a window changed, also update its
   copy in the manual (the `.demo` blocks: main window, Account, Send to several; their texts are in
   `HELP` in the script at the end). Then `./make_package.sh`: it asks for the release key's
   passphrase, signs the package and checks the signature against `PUBLIC_KEY` in `updater.py`.
5. Upload `hatch-X.Y.Z.tar.gz`, `hatch-X.Y.Z.tar.gz.sig` and `SHA256SUMS` to the GitHub release
   `vX.Y.Z`. The Update button only installs a release with a valid `.sig`.

Updates can skip versions: the Update button always installs the newest release, whatever the
user has (3.1.0 can go straight to 3.4.2). So every release must:

- be a complete package, never a patch on top of the version before;
- read settings from every older `CONFIG_VERSION` since 3.0.0 and convert them itself (read old,
  write new, with a backup and asking first, as 3.0.0 did), never rely on a version in between;
- keep trusting the release key of older versions, or they cannot check it (a new key goes in
  next to the old one first);
- add new required programs to `install.sh` only with care: the Update button runs it without a
  terminal, so a missing program stops the update (the old version stays, and the message shows
  the install command).

The release key is an ECDSA P-256 key, kept outside the repo (default
`~/.config/hatch-release/key.pem`, or set `HATCH_SIGN_KEY`). Made once with:

```
mkdir -p -m 700 ~/.config/hatch-release
openssl ecparam -name prime256v1 -genkey -noout |
    openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 1000000 -out ~/.config/hatch-release/key.pem
chmod 600 ~/.config/hatch-release/key.pem
openssl ec -in ~/.config/hatch-release/key.pem -pubout    # goes into PUBLIC_KEY in updater.py
```

The `pkcs8 -iter 1000000` step matters: `openssl ec -aes256` writes the old PEM format, where the
passphrase becomes the key in a single MD5 step, so a leaked file can be guessed very fast.
Keep a backup of it (a USB stick or a password manager, never the GitHub account that holds the
releases). Without it no update can be signed, and users have to install the next
release by hand. (ssh-keygen signatures were the first idea, but OpenSSH 8.0 on RHEL 8 has no
`ssh-keygen -Y`; openssl is already needed and checks the signature there.)

## Licence

Copyright (C) 2026 saiftherehman

Hatch is free software: you can use, change and share it under the terms of the GNU General Public
License, version 3 or (at your option) any later version (`GPL-3.0-or-later`, full text in `LICENSE`).
It comes without any warranty. Hatch only moves data; what you transfer, and whether you may, is your
responsibility.

Additional term (GPL-3.0 section 7(b)): copies and changed versions must keep the author credit
"Hatch, created by saiftherehman" visible to their users, in the About window (or what replaces it)
and in the README, next to the copyright notice.

The name "Hatch" and the Hatch logo (`icons/`) are not covered by this licence. Changed versions must
use a different name and logo, and say they are based on Hatch by saiftherehman.
