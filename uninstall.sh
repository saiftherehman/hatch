#!/bin/bash
# Remove the menu entry, icons, top bar button and dock pin. Your settings (accounts,
# encrypted passwords) are kept unless you agree.
APPS="$HOME/.local/share/applications"
ICONS="$HOME/.local/share/icons/hicolor"
rm -f "$APPS/local.Hatch.desktop"
command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" 2>/dev/null
rm -f "$ICONS/scalable/apps/hatch.svg" "$ICONS/symbolic/apps/hatch-symbolic.svg" \
      "$ICONS"/*x*/apps/hatch.png
# top bar button (only if it is the link Hatch made) and dock pin
link="$HOME/.local/share/gnome-shell/extensions/hatch@local"
[ -L "$link" ] && rm -f "$link"
# an answer that is not a list (empty, no GNOME) is skipped quietly; unchanged lists are not written
for key in enabled-extensions favorite-apps; do
    cur="$(gsettings get org.gnome.shell "$key" 2>/dev/null)" || continue
    new="$(python3 -c 'import ast, sys
items = ast.literal_eval(sys.argv[1].replace("@as ", ""))
new = [x for x in items if x not in ("hatch@local", "local.Hatch.desktop")]
if new == items:
    sys.exit(1)
print(new)' "$cur" 2>/dev/null)" &&
        gsettings set org.gnome.shell "$key" "$new"
done
echo "Menu entry, icons, top bar button and dock pin removed."
if [ -d "$HOME/.config/hatch" ]; then
    read -r -p "Also delete your settings and saved (encrypted) passwords in ~/.config/hatch? [y/N] " a
    [[ "$a" =~ ^[yY] ]] && rm -rf "$HOME/.config/hatch" && echo "Settings deleted."
fi
echo "Keys made by the tool stay in ~/.ssh/hatch_* (delete them yourself if not needed)."
