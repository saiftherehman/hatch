# Security review: Hatch

Scope: `hatch.py`, `hatch.sh`, `hatch_manual.sh`, `install.sh`, `uninstall.sh`, the GNOME top bar
extension in `gnome-extension/`, and the files Hatch writes. Version 3.0.3.

## How Hatch protects you

| Area | What Hatch does | How it was tested |
|---|---|---|
| Server identity | `StrictHostKeyChecking=yes`. A new server shows its fingerprint once and is trusted only after you tick "I have checked the fingerprint". A changed key is never removed in one click: *Check new server key...* shows the new fingerprint and needs the same confirmation. Manual mode uses `ask`. | localhost: fingerprint shown on first connect and not asked again; a declined replacement keeps the old key |
| Master password | At least 10 characters, with a live length hint. A shorter one from an older setup is flagged at every start with *Change now*. After 15 minutes without use (no transfer running, no dialog open) Hatch forgets it, the passwords typed in this session and the keys derived from it, and asks again; Quit closes Hatch. | lock skipped during a transfer and after recent use; right password unlocks; Quit closes the window and clears the master password |
| Saved secrets | AES-256-CBC through openssl (PBKDF2, 600 000 iterations) plus an HMAC-SHA256 tag keyed from the master password and a random salt per config. The tag also covers the account (user, host) and field the secret belongs to, so a secret copied to another account, host or field does not open. A wrong master password or a changed file is detected before anything is decrypted. Editing an account's user or host re-encrypts its secrets. | wrong master, a single changed byte, and a secret moved to another host, user or field all refused |
| Secrets in processes | The master password goes to openssl through a pipe (`-pass fd:N`) and server passwords to sshpass through a pipe (`-d N`), never in a command line or the environment, both of which other processes of the same user can read in `/proc`. | real ssh logins through the pipe; the password found in no `/proc/<pid>/environ` or `cmdline` of sshpass and ssh |
| Changing the master password | Re-encrypts into a copy and switches only when every secret worked. | one broken secret: nothing changed |
| Generated SSH keys | ed25519 with a random 32-character passphrase, typed into ssh-keygen through a terminal (never on the command line) and saved encrypted. | key needs the passphrase; the saved one opens it, a wrong one does not; no plain passphrase in the config |
| Stale keys | When an account stops using a key (edit or delete), *Clean up* removes it from the server's `authorized_keys` (backup `authorized_keys.bak_hatch`) and deletes the local file if Hatch made it. | sample `authorized_keys`: only that key removed, others kept, mode 600, also when it was the only line |
| chmod | Default mode 775 with *Recursive* off (window and manual mode). Refuses the home folder (recursive or world-writable) and `~/.ssh`. Asks again when nothing is selected (whole folder), for very high-level folders and for world-writable modes, and says what the mode means. Modes must look like `775`, `0644` or `g+rwX`, in the window and in manual mode. | home and `.ssh` refused, project folders asked, `777 *` rejected |
| Overwriting | Before an upload (server check) or download (local check): *Overwrite / Skip these / Keep both*. Keep both adds the date and time to the new copy. Same in manual mode. *Rename / Move* never replaces: it checks the target first (an existing name is refused; an existing folder asks before moving into it, and is refused if it already holds that name), then runs `mv -n` and checks the source is gone. Names are used exactly as typed, spaces included. | all three choices build the right commands; rename onto an existing file, into a folder that holds the same name, and a name ending in a space: nothing replaced |
| User and host fields | Must match `^[A-Za-z0-9_.][A-Za-z0-9_.-]*$`, checked on Save, before every connection and in manual mode, so a value like `-oProxyCommand=...` can never reach ssh as an option. | `-oProxyCommand=...` and names with spaces or `;` rejected |
| Password prompts | A line containing "password" or "passphrase" and ending in `:` is answered, but only before the first progress line, and only after the server's identity was checked. | sample prompts; a stand-in transfer still logs in |
| File list | The server lists the folder with `find -printf` and NUL separators, behind a marker line, through `sh -c` (same commands whatever the login shell is). Names come back exactly, including spaces at the start, tabs and newlines, and text a login script prints is skipped. Names with control characters or bytes that are not valid text are shown escaped and Hatch refuses to act on them; a folder whose path has control characters is not opened. The overwrite check before uploads works the same way. | real server, bash and tcsh login shells, login banner, 11 unusual names: all exact, " data.txt" and "data.txt" kept apart, 5 odd names marked, a folder named with a newline refused |
| Downloads | `scp -rC` without `-p`, so files get normal local permissions instead of the server's. | command checked |
| Manual mode | The shared ssh connection is closed when you switch account, quit, press Ctrl+C or close the window; otherwise it ends 10 minutes after the last use. The file list uses `ls -b`, so control characters in names are shown as escapes and never reach the terminal raw. | real server: an escape sequence in a name shown as `\033` |
| Temporary files | The status file and the manual-mode ssh socket go to `$XDG_RUNTIME_DIR`, or to `~/.config/hatch` (mode 700) if that is not set. Never `/tmp`. | |

## Checked, no problem found

- `config.json` is mode 600 in a 700 folder and written atomically.
- Passwords never reach the log or error dialogs. Terminal echo is off during transfers and lines
  with the password are filtered (tested with a stand-in scp).
- Remote paths are quoted for the server's shell everywhere (tested with spaces and quotes).
  Selected remote names are always used with their full path, so names starting with `-` are safe
  for `rm`, `chmod` and `mv`.
- Remote file names are shown as plain text: no markup injection in the list, log, dialogs or the
  top bar.
- Manual mode never reads saved passwords. `error.log` holds tracebacks only, no variable values.
- A password is saved only after a login with it worked.
- ssh sends only locale variables to the server (`SendEnv LANG LC_*`), never `SSHPASS`.
- The top bar button and *Settings...* only link Hatch's own extension folder, never replace a
  folder Hatch did not make, and change only Hatch's own entries in the GNOME lists. The button
  shows an arrow and a clock built from numbers, never text from the status file.
- Drag and drop takes only local `file://` paths. Fix on my PC folders are mode 700 with a cleaned
  name. Per-account target folders and program names are quoted for the server's shell.

## Accepted risks

| Severity | Risk | Why it stays |
|---|---|---|
| Medium | **Run program with Full access (`ssh -Y`).** While such a program runs, the other PC can read keystrokes and window contents of every X program on this screen (on Wayland: the XWayland ones). | Off by default: Hatch uses `ssh -X -o ForwardX11Trusted=no`, which hides the keyboard and recording extensions (tested on Xvfb: XInput, RECORD and XTEST hidden, the program still runs). Full access is a tick per account, for programs that fail otherwise. On desktops without the X SECURITY extension limited access is impossible; Hatch explains this and asks before it starts with full access. |
| Low | **Login prompts are matched loosely** (any line with "password" or "passphrase" ending in `:`), so servers with unusual prompts work. | It only happens before the first progress line and after the server's identity was checked, so the password can only reach the verified server. |
| Info | While Hatch is unlocked, the master password is in its memory. | Python cannot reliably wipe memory. The idle lock limits how long it stays there; reading another process's memory needs the same user and, on most systems, ptrace rights. |

## Not covered

- The servers themselves: their ssh settings and folder permissions.
- GNOME Shell itself.
