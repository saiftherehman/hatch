# Changelog

Versions follow MAJOR.MINOR.PATCH, see *Versioning* in README.md.

## 3.1.0 (2027-01-02)
- Update button next to the menu. At every start Hatch checks GitHub for a newer release in the
  background; when there is one, the button reads *Update to X.Y.Z* with a red dot, the log says
  so and a desktop notification appears. A click downloads the release, checks its signature
  (openssl, key built into Hatch), installs it into a new folder next to the current one, runs
  its install.sh and offers to restart. The old folder stays for one rollback. Not during a
  transfer. *Settings* can turn the check at start off. config.json (accounts, saved passwords)
  and ~/.ssh are never changed; only a copy, config.json.before-update-<version>, is added next
  to config.json first.
- Settings saved by a newer Hatch are refused with a message instead of being read, so going
  back to an older version can never clear saved passwords.
- make_package.sh signs the package with the release key and writes SHA256SUMS.
- hatch_manual.sh passes shellcheck (tidy-ups, no change in behavior).

## 3.0.3 (2026-12-29)
- uninstall.sh no longer prints a Python error when gsettings gives no list (for example an
  empty answer); it skips that list. It also leaves the GNOME lists alone when Hatch is not in
  them, instead of writing the same value back.

## 3.0.2 (2026-12-29)
- install.sh on an upgrade points the top bar button to the new Hatch folder, keeping its GNOME
  variant. Before, the button stayed broken until it was turned off and on in Settings. A link
  that does not look like Hatch's is left alone; if it cannot be moved, install.sh says so.
- install.sh says your settings were kept when they exist, and shows the first-start text only
  on a new install.
- The distro test also runs on Debian 13.

## 3.0.1 (2026-12-29)
- Rename / Move never replaces an existing item. Before it moves, Hatch checks the target: a
  name that is taken is refused, and an existing folder asks before the item is moved into it
  (refused if the folder already holds that name). The move runs as `mv -n` and is checked.
- Rename / Move and New folder use the name exactly as typed, so a name ending in a space no
  longer turns into a different, existing name.

## 3.0.0 (2026-12-29)
- Licence GPL-3.0-or-later, with an added term (section 7(b)) that copies and
  changed versions keep the credit "Hatch, created by saiftherehman". The name "Hatch" and the
  logo are not covered by the licence.
- Window tool: download, upload (any file type, whole folders, drag and drop), list, chmod,
  rename / move, new folder, delete. Asks Overwrite / Skip / Keep both before anything is replaced.
- Send to several accounts at once, each into its own folder, with a summary per account.
- Fix on my PC: copy a remote item here, work on it, send it back under a new name.
- Run a program of the other PC with its window on this screen. Limited access by default (the
  other PC cannot read this screen or keyboard); *Full access* (`ssh -Y`) is a tick per account.
- Passwords and key passphrases are saved encrypted (AES-256, PBKDF2 600 000 iterations, HMAC
  check) behind a master password of at least 10 characters. Settings from versions before 3.0.0
  keep their accounts and bookmarks, but the passwords have to be entered again; Hatch asks
  first and keeps a copy of the old file (`config.json.before-3.0.0`).
- Each saved secret is tied to its account (user, host, field); one copied elsewhere does not
  open. The master password and server passwords reach openssl and sshpass through pipes, never
  the environment. Hatch locks after 15 minutes without use and asks for the master password.
- The file list keeps every name exact (spaces at the start, tabs, newlines) and does not act on
  names with control characters, so an action cannot hit the wrong item.
- chmod starts at 775 with Recursive off.
- SSH keys: generate (random passphrase, saved encrypted), install on the server, test, clean up.
- Manual mode in a terminal, without the master password.
- Optional top bar button for GNOME 3.32 to 50 and dock pin (*Settings...*).
- Installer for apt, dnf, yum, zypper and pacman systems, tested in seven distro containers
  (`tests/test-distros.sh`). `make_package.sh` builds a tarball that stores no user names.
- User manual as one offline HTML page with clickable copies of the main windows (F1).
