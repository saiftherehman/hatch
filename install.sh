#!/bin/bash
# Install Hatch for the current user (no root needed).
#  - checks the required programs
#  - adds "Hatch" to the application menu (Activities / Applications > Internet)
# Your accounts and passwords are NOT part of the package: every user adds their own
# at the first start (stored in ~/.config/hatch, readable only by that user).
set -u
HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
APPS="$HOME/.local/share/applications"
DESKTOP="$APPS/local.Hatch.desktop"
ICONS="$HOME/.local/share/icons/hicolor"

echo "== Hatch - install (folder: $HERE)"

# What is missing, as items: ssh sshpass openssl python3 gtk
missing_items() {
    local miss=() p
    for p in ssh scp ssh-keygen ssh-keyscan ssh-copy-id; do
        command -v "$p" >/dev/null || { miss+=(ssh); break; }
    done
    for p in sshpass openssl python3; do
        command -v "$p" >/dev/null || miss+=("$p")
    done
    python3 -c 'import gi; gi.require_version("Gtk", "3.0"); from gi.repository import Gtk' \
        2>/dev/null || miss+=(gtk)
    echo "${miss[*]}"
}

package_manager() {
    local pm
    for pm in apt-get dnf yum zypper pacman; do
        command -v "$pm" >/dev/null && { echo "$pm"; return; }
    done
}

# Package names for the missing items on this system's package manager
packages_for() {
    local pm="$1" item out=()
    shift
    for item in "$@"; do
        case "$pm:$item" in
            apt-get:ssh) out+=(openssh-client) ;;
            apt-get:gtk) out+=(python3-gi gir1.2-gtk-3.0) ;;
            dnf:ssh|yum:ssh|zypper:ssh) out+=(openssh-clients) ;;
            dnf:gtk|yum:gtk) out+=(python3-gobject gtk3) ;;
            zypper:gtk) out+=(python3-gobject python3-gobject-Gdk typelib-1_0-Gtk-3_0 libgtk-3-0) ;;
            pacman:ssh) out+=(openssh) ;;
            pacman:python3) out+=(python) ;;
            pacman:gtk) out+=(python-gobject gtk3) ;;
            *) out+=("$item") ;;
        esac
    done
    echo "${out[*]}"
}

install_command() {
    case "$1" in
        apt-get) echo "sudo apt-get install $2" ;;
        dnf|yum|zypper) echo "sudo $1 install $2" ;;
        pacman) echo "sudo pacman -S --needed $2" ;;
    esac
}

missing="$(missing_items)"
if [ -n "$missing" ]; then
    echo "Missing: $missing"
    pm="$(package_manager)"
    if [ -z "$pm" ]; then
        echo "Install them with your system's package manager, then run ./install.sh again."
        exit 1
    fi
    # shellcheck disable=SC2086  # word splitting wanted: one package per word
    cmd="$(install_command "$pm" "$(packages_for "$pm" $missing)")"
    echo "They can be installed with:"
    echo "    $cmd"
    answer=n
    if [ -t 0 ] && command -v sudo >/dev/null; then
        read -r -p "Run this now (asks for your password)? [y/N] " answer
    fi
    if [[ ! "$answer" =~ ^[yY] ]]; then
        echo "Run it yourself (or ask IT), then run ./install.sh again."
        exit 1
    fi
    # shellcheck disable=SC2086
    $cmd || { echo "The installation did not finish. Nothing else was changed."; exit 1; }
    missing="$(missing_items)"
    if [ -n "$missing" ]; then
        echo "Still missing: $missing. Install them, then run ./install.sh again."
        [ "$pm" != apt-get ] && [[ " $missing " == *" sshpass "* ]] &&
            echo "sshpass may need an extra repository on older systems (EPEL on RHEL/CentOS before 8.6)."
        exit 1
    fi
fi
"$HERE/hatch_manual.sh" --find-terminal >/dev/null ||
    echo "Note: no terminal program found; manual mode must be started from a terminal."

chmod +x "$HERE"/hatch.py "$HERE"/hatch.sh "$HERE"/hatch_manual.sh "$HERE"/uninstall.sh
mkdir -p "$APPS"
cat > "$DESKTOP" <<DESK
[Desktop Entry]
Type=Application
Name=Hatch
GenericName=Server file transfer
Comment=Download / upload data to a server (scp), manage remote files
Exec="$HERE/hatch.sh"
Icon=hatch
Terminal=false
Categories=Network;FileTransfer;
Keywords=scp;ssh;upload;download;server;transfer;
StartupNotify=true
StartupWMClass=local.Hatch
Actions=manual;

[Desktop Action manual]
Name=Manual mode (terminal, no master password)
Exec="$HERE/hatch_manual.sh" --terminal
DESK
# app icon for the menu and dock
install -D -m 644 "$HERE/icons/hatch.svg" "$ICONS/scalable/apps/hatch.svg"
install -D -m 644 "$HERE/icons/hatch-symbolic.svg" "$ICONS/symbolic/apps/hatch-symbolic.svg"
for s in 16 32 48 64 128 256 512; do
    install -D -m 644 "$HERE/icons/png/hatch-$s.png" "$ICONS/${s}x${s}/apps/hatch.png"
done
touch "$ICONS"

command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" 2>/dev/null
touch "$APPS"
echo "Done. Open it from Activities (type 'hatch') or Applications > Internet > Hatch."
echo "First start: create a master password, then add your server account."
echo "Top bar button and dock pin: Settings... in the Hatch window."
