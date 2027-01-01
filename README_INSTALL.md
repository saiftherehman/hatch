# Hatch

Download and upload data to a Linux server or PC with `scp`, and manage files there
(new folder, rename / move, delete, chmod), with a window,
progress bar, saved (encrypted) passwords or SSH keys, and plain-language problem messages.

- Upload any file type (images, videos, PowerPoint, models, ...) and whole folders, also by
  dragging them from the file manager into the window.
- **Send to several...**: send the same files to several people at once, each into their own
  folder (e.g. `~/Desktop` = `/home/<their user>/Desktop`). If one PC is off, the others still
  get the files; a summary shows the result per person.
- Another Linux PC is added like a server: the user name there, and the PC's IP address as
  *Server host*. That PC must run SSH (`sudo systemctl enable --now sshd`).

**Full manual: `docs/manual.html`** (opens in any browser; in Hatch: *Menu > User manual* or F1).

## Install (each user, no administrator rights)

```
mkdir -p ~/Apps
tar -xzf hatch-<version>.tar.gz -C ~/Apps    # or copy the folder anywhere you like
cd ~/Apps/hatch
./install.sh
```

Then open **Activities** and type `hatch`, or use *Applications > Internet > Hatch*. On the first start you create your master password and add **your own**
account (your user and the server, or a user and IP of another PC). Nothing from other
users is included.

Needed programs (the installer checks them): `ssh`, `scp`, `ssh-keygen`, `ssh-keyscan`,
`ssh-copy-id`, `sshpass`, `openssl`, Python 3 with GTK 3 (`python3-gobject`).
`./install.sh` finds missing programs, shows the install command for your system (apt, dnf, yum,
zypper or pacman) and runs it with sudo if you say yes. The full list per system is in the manual
(`docs/manual.html`, chapter 2).

## Files

| File | What |
|---|---|
| `hatch.py`, `hatch.sh`, `updater.py` | the window tool, its launcher, and the update check |
| `hatch_manual.sh` | manual mode in a terminal (no master password; scp asks the server password) |
| `install.sh` / `uninstall.sh` | add / remove the menu entry (uninstall asks before deleting settings) |
| `icons/`, `gnome-extension/` | app icon, and the optional top bar button (turn it on in Hatch: *Settings...*) |
| `~/.config/hatch/` | your settings and encrypted passwords (created at first start, only you can read it) |

If the folder is moved, run `./install.sh` again.

## Updates

From 3.1.0 on: when a new version is out, the button next to the menu reads *Update to X.Y.Z* with
a red dot. Click it: Hatch downloads the new version, checks its signature and installs it next to
this folder. Your settings and passwords stay.

Versions before 3.1.0 have no Update button, so install 3.1.0 by hand once. The package always
unpacks into a folder called `hatch`, so give the new version its own folder next to the old one
(here for 3.1.0 in `~/Apps`):

```
mkdir -p ~/Apps/hatch-3.1.0
tar -xzf hatch-3.1.0.tar.gz -C ~/Apps/hatch-3.1.0 --strip-components=1
cd ~/Apps/hatch-3.1.0
./install.sh
```

`install.sh` moves the menu entry and the top bar button to the new folder; your settings and
passwords stay. Delete the old folder once the new version works.

Licence: GPL-3.0-or-later (see `LICENSE`). The name and logo are reserved.

Top bar button and dock pin: open Hatch, click *Settings...* and tick them. The top bar button
shows after logging out and in again.
