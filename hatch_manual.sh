#!/bin/bash
# Hatch - MANUAL MODE (terminal)
#
# Download / upload / chmod / ssh shell on a server WITHOUT the master password.
# Nothing secret is read: only user names, hosts and folders from the GUI settings.
# scp / ssh ask for the SERVER password themselves - once per session, because the
# connection is reused for 10 minutes (ssh ControlMaster).
#
#   hatch_manual.sh              run in this terminal
#   hatch_manual.sh --terminal   open it in a new terminal window (used by the menu entry)
#   hatch_manual.sh --find-terminal   print the terminal --terminal would use

HERE="$(dirname "$(readlink -f "$0")")"
CONF_DIR="$HOME/.config/hatch"
CONFIG="$CONF_DIR/config.json"
LAST_UPLOAD="$CONF_DIR/last_uploaded.txt"
DEFAULT_HOST=""

# Terminal for --terminal: the one of the current desktop first, then any known one
find_terminal() {
    local t prefer=""
    case "${XDG_CURRENT_DESKTOP:-}" in
        *KDE*) prefer=konsole ;;
        *XFCE*) prefer=xfce4-terminal ;;
        *MATE*) prefer=mate-terminal ;;
        *GNOME*) prefer=ptyxis ;;
    esac
    for t in $prefer ptyxis gnome-terminal kgx konsole xfce4-terminal mate-terminal tilix \
             x-terminal-emulator xterm; do
        command -v "$t" >/dev/null && { echo "$t"; return 0; }
    done
    return 1
}

case "${1:-}" in
    --find-terminal)
        find_terminal
        exit ;;
    --terminal)
        self="$HERE/hatch_manual.sh"
        t="$(find_terminal)" || { echo "No terminal program found. Run $self in a terminal." >&2; exit 1; }
        case "$t" in
            ptyxis) exec ptyxis --new-window -x "$(printf '%q' "$self")" ;;
            gnome-terminal|kgx) exec "$t" -- "$self" ;;
            xfce4-terminal|mate-terminal) exec "$t" -x "$self" ;;
            tilix) exec tilix -e "$(printf '%q' "$self")" ;;
            *) exec "$t" -e "$self" ;;            # konsole, x-terminal-emulator, xterm
        esac ;;
esac

# connection socket in a private folder (never the shared /tmp)
SOCK_DIR="${XDG_RUNTIME_DIR:-$CONF_DIR}"
mkdir -p "$SOCK_DIR" && chmod 700 "$SOCK_DIR"
# StrictHostKeyChecking=ask: a new server shows its fingerprint and asks; a CHANGED
# server key is refused by ssh with a warning.
SSH_BASE=(-o StrictHostKeyChecking=ask -o ConnectTimeout=20
          -o ControlMaster=auto -o "ControlPath=$SOCK_DIR/hatch-manual-%r@%h"
          -o ControlPersist=10m)
SSH_OPTS=("${SSH_BASE[@]}")

B=$'\e[1m'; G=$'\e[32m'; R=$'\e[31m'; C=$'\e[36m'; N=$'\e[0m'
NAME_RE='^[A-Za-z0-9_.][A-Za-z0-9_.-]*$'      # user / host: never starting with "-"
MODE_RE='^([0-7]{3,4}|[ugoa]*[-+=][rwxXst]*(,[ugoa]*[-+=][rwxXst]*)*)$'

# Quote a remote path for the remote shell (keeps a leading ~ working).
rq() {
    local p="$1" pre=""
    if [ "$p" = "~" ]; then echo "~"; return; fi
    # shellcheck disable=SC2088  # a literal ~ for the server's shell
    if [ "${p:0:2}" = "~/" ]; then pre="~/"; p="${p:2}"; fi
    printf "%s'%s'" "$pre" "${p//\'/\'\\\'\'}"
}

# Accounts / bookmarks from the GUI settings (no passwords).
read_config() {
    [ -f "$CONFIG" ] || return
    python3 - "$CONFIG" "$1" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
if sys.argv[2] == "accounts":
    for a in c.get("accounts", []):
        key = a.get("key_path", "") if a.get("auth") == "key" else ""
        print("{}\t{}\t{}\t{}".format(a.get("user", ""), a.get("host", ""),
                                    a.get("default_dir", "") or "-", key or "-"))
else:
    for b in c.get("bookmarks", []):
        print(b)
EOF
}

pick_account() {
    mapfile -t ACCS < <(read_config accounts)
    echo
    echo "${B}Account:${N}"
    local i=1
    for a in "${ACCS[@]}"; do
        IFS=$'\t' read -r u h _ k <<<"$a"
        printf "  %d) %s@%s%s\n" "$i" "$u" "$h" "$([ "$k" != "-" ] && echo "   (SSH key)")"
        i=$((i + 1))
    done
    echo "  m) type another user"
    [ "${#ACCS[@]}" -eq 0 ] && echo "  (no saved accounts yet - type yours, or add it in the window tool)"
    while true; do
        if [ "${#ACCS[@]}" -eq 0 ]; then ch=m; else
            read -r -p "Choose [1]: " ch || exit 0
            ch="${ch:-1}"
        fi
        if [ "$ch" = "m" ]; then
            read -r -p "User: " USER_ || exit 0
            read -r -p "Host${DEFAULT_HOST:+ [$DEFAULT_HOST]}: " HOST_
            HOST_="${HOST_:-$DEFAULT_HOST}"; START_DIR=""; KEY_=""
            if [[ "$USER_" =~ $NAME_RE && "$HOST_" =~ $NAME_RE ]]; then break; fi
            echo "${R}User / host may only contain letters, digits, . _ - (not starting with -).${N}"
            continue
        elif [[ "$ch" =~ ^[0-9]+$ ]] && [ "$ch" -ge 1 ] && [ "$ch" -le "${#ACCS[@]}" ]; then
            IFS=$'\t' read -r USER_ HOST_ START_DIR KEY_ <<<"${ACCS[$((ch - 1))]}"
            [ "$START_DIR" = "-" ] && START_DIR=""
            [ "$KEY_" = "-" ] && KEY_=""
            if [[ "$USER_" =~ $NAME_RE && "$HOST_" =~ $NAME_RE ]]; then break; fi
            echo "${R}This account has an invalid user / host - fix it in the window tool.${N}"
            continue
        fi
        echo "${R}Invalid choice.${N}"
    done
    TARGET="$USER_@$HOST_"
    SSH_OPTS=("${SSH_BASE[@]}")
    if [ -n "$KEY_" ]; then
        if [ ! -f "$KEY_" ]; then
            echo "${R}SSH key file not found: $KEY_  - using password login instead.${N}"
        elif ! DISPLAY='' SSH_ASKPASS='' ssh-keygen -y -P "" -f "$KEY_" >/dev/null 2>&1 </dev/null; then
            # protected key (random passphrase kept encrypted by the window tool): manual
            # mode reads no secrets, so it logs in with the password instead
            echo "This account's key is passphrase-protected: using password login here."
        else
            chmod 600 "$KEY_" 2>/dev/null
            SSH_OPTS+=(-i "$KEY_" -o IdentitiesOnly=yes)
            echo "Login with SSH key: $KEY_ (falls back to the password if the key is refused)"
        fi
    fi
}

# Ask for a remote path; offers the bookmarks by number.
ask_remote() {
    local prompt="$1" def="$2"
    mapfile -t BMS < <(read_config bookmarks)
    if [ "${#BMS[@]}" -gt 0 ]; then
        echo "  Bookmarks:"
        local i=1
        for b in "${BMS[@]}"; do printf "    b%d) %s\n" "$i" "$b"; i=$((i + 1)); done
    fi
    read -r -e -p "$prompt${def:+ [$def]}: " RP
    RP="${RP:-$def}"
    if [[ "$RP" =~ ^b([0-9]+)(/.*)?$ ]] && [ "${BASH_REMATCH[1]}" -le "${#BMS[@]}" ]; then
        RP="${BMS[$((BASH_REMATCH[1] - 1))]}${BASH_REMATCH[2]}"
    fi
}

run() {      # show and run a command
    echo "${C}\$ $*${N}"
    "$@"
}

# 'file.key' -> 'file_20261207_113501.key'
keep_both() {
    local n="$1" s; s=$(date +%Y%m%d_%H%M%S)
    if [[ "$n" == *.* && "${n:0:1}" != "." ]]; then echo "${n%.*}_$s.${n##*.}"; else echo "${n}_$s"; fi
}

# Already exists? asks o/s/k. Sets CHOICE=overwrite|skip|keep
ask_exists() {
    echo "${R}Already exists $1:${N} $2"
    while true; do
        read -r -p "  [o]verwrite, [s]kip, [k]eep both (new copy gets date/time)? " a
        case "$a" in o|O) CHOICE=overwrite; return ;; s|S|"") CHOICE=skip; return ;;
                     k|K) CHOICE=keep; return ;; esac
    done
}

do_download() {
    ask_remote "Remote file/folder to download (or bN, bN/sub/file)" ""
    [ -z "$RP" ] && return
    read -r -e -p "Local folder [$PWD]: " LD
    LD="${LD:-$PWD}"; LD="${LD/#\~/$HOME}"
    local name dst; name="$(basename "${RP%/}")"; dst="$LD"
    if [ -e "$LD/$name" ] || [ -L "$LD/$name" ]; then
        ask_exists "in $LD" "$name"
        [ "$CHOICE" = skip ] && { echo "Skipped."; return; }
        [ "$CHOICE" = keep ] && { name="$(keep_both "$name")"; dst="$LD/$name"; }
    fi
    # no -p: files get your normal local permissions, not the server's (e.g. 777)
    if run scp -rC "${SSH_OPTS[@]}" "$TARGET:$(rq "$RP")" "$dst"; then
        echo "${G}Downloaded to $LD/$name${N}"
    else
        echo "${R}Download FAILED${N}"
    fi
}

do_upload() {
    read -r -e -p "Local file/folder to upload (Tab completes): " LP
    LP="${LP/#\~/$HOME}"
    [ -z "$LP" ] && return
    if [ ! -e "$LP" ]; then echo "${R}Not found: $LP${N}"; return; fi
    ask_remote "Remote folder (or bN)" "$START_DIR"
    [ -z "$RP" ] && return
    local dest to="${RP%/}/"
    dest="${RP%/}/$(basename "${LP%/}")"
    # shellcheck disable=SC2029  # rq quotes the path here, for the server's shell
    if ssh "${SSH_OPTS[@]}" "$TARGET" "ls -d $(rq "$dest")" >/dev/null 2>&1; then
        ask_exists "on the server" "$dest"
        [ "$CHOICE" = skip ] && { echo "Skipped."; return; }
        [ "$CHOICE" = keep ] && { dest="${RP%/}/$(keep_both "$(basename "${LP%/}")")"; to="$dest"; }
    fi
    if run scp -rCp "${SSH_OPTS[@]}" "$LP" "$TARGET:$(rq "$to")"; then
        echo "${G}Uploaded. Server path:${N}"
        echo "    ${B}$dest${N}"
        mkdir -p "$(dirname "$LAST_UPLOAD")"
        echo "$dest" > "$LAST_UPLOAD"
        echo "  (Top-bar button > 'Copy last uploaded path' copies it; or select it here"
        echo "   with the mouse and paste with the middle mouse button.)"
    else
        echo "${R}Upload FAILED${N}"
    fi
}

do_list() {
    ask_remote "Remote folder to list (or bN)" "${START_DIR:-~}"
    # -b: control characters in names are shown as escapes, never sent raw to this terminal
    run ssh "${SSH_OPTS[@]}" "$TARGET" "ls -rtlb $(rq "$RP")"
}

do_chmod() {
    ask_remote "Remote file/folder (or bN)" ""
    [ -z "$RP" ] && return
    # shellcheck disable=SC2088  # compares with the ~ the user typed
    if [[ "$RP" =~ (^|/)\.ssh(/|$) || "$RP" = "~" || "$RP" = "~/" ]]; then
        echo "${R}Refused: chmod on your home folder or ~/.ssh breaks the login and exposes"
        echo "your files. Choose the folder you want to share.${N}"; return
    fi
    read -r -p "Mode [775]: " MODE; MODE="${MODE:-775}"
    if ! [[ "$MODE" =~ $MODE_RE ]]; then
        echo "${R}'$MODE' is not a valid mode (e.g. 775, 644, 777, g+rwX).${N}"; return
    fi
    read -r -p "Recursive -R (all inside folders)? [y/N]: " REC
    local r=""; [[ "$REC" =~ ^[yY] ]] && r="-R "
    local depth; depth=$(tr -cd '/' <<<"${RP%/}" | wc -c)
    if [[ "$MODE" =~ ^[0-7]*[2367]$ || "$MODE" =~ (^|,)[ugo]*[ao]?[+=][rwxXst]*w ]] || [ "$depth" -le 2 ]; then
        [[ "$MODE" =~ ^[0-7]*[2367]$ ]] && echo "${R}Mode $MODE lets EVERYONE on the server change and delete these files.${N}"
        [ "$depth" -le 2 ] && echo "${R}Very high-level folder: $RP${N}"
        read -r -p "Continue? [y/N]: " OK; [[ "$OK" =~ ^[yY] ]] || { echo "Not changed."; return; }
    fi
    run ssh "${SSH_OPTS[@]}" "$TARGET" "chmod $r$MODE $(rq "$RP")" &&
        echo "${G}Permissions changed.${N}"
}

do_shell() {
    echo "Opening a shell on the server. Type ${B}exit${N} to come back."
    echo "Useful: ls -rtl   chmod 775 <name>   mv <a> <b>   rm -rf <name>   pwd"
    if [ -n "$START_DIR" ]; then
        run ssh -t "${SSH_OPTS[@]}" "$TARGET" "cd $(rq "$START_DIR"); exec \$SHELL -l"
    else
        run ssh -t "${SSH_OPTS[@]}" "$TARGET"
    fi
}

echo "${B}=== Hatch $(cat "$HERE/VERSION" 2>/dev/null) - manual mode ===${N}"
echo "No master password needed. scp/ssh ask for the server password (once per session)."
# close the shared connection when leaving (q, Ctrl+C, closed window) or switching account
close_conn() { [ -n "${TARGET:-}" ] && ssh "${SSH_OPTS[@]}" -O exit "$TARGET" >/dev/null 2>&1; }
trap close_conn EXIT
trap 'exit 130' INT TERM HUP
pick_account
while true; do
    echo
    echo "${B}[$TARGET]${N}  1) Download   2) Upload   3) List folder (ls -rtl)"
    echo "              4) chmod      5) Shell on server   a) Other account   q) Quit"
    read -r -p "> " ACT || { echo; exit 0; }   # input closed
    case "$ACT" in
        1) do_download ;;
        2) do_upload ;;
        3) do_list ;;
        4) do_chmod ;;
        5) do_shell ;;
        a) close_conn; pick_account ;;
        q|Q|"") [ "$ACT" = "" ] && continue
                exit 0 ;;
        *) echo "${R}?${N}" ;;
    esac
done
