#!/usr/bin/env bash
# Runs install.sh in a fresh container per distro family and checks that
#  1. it finds the missing programs and prints an install command,
#  2. that command works with the distro's own package names,
#  3. a second run finishes and hatch.py starts (--version),
#  4. the unit tests (tests/test_*.py) pass with the distro's Python and openssl,
#  5. uninstall.sh removes the menu entry.
# Needs Docker running. Usage: tests/test-distros.sh [image ...]
set -u
HERE="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
IMAGES=("$@")
[ ${#IMAGES[@]} -eq 0 ] && IMAGES=(ubuntu:22.04 ubuntu:24.04 debian:12 debian:13 fedora:41 rockylinux:8
                                   opensuse/leap:15.6 archlinux:latest)
TIMEOUT=1800       # seconds per distro (package downloads)

# Runs inside the container as root. The project is mounted read-only at /src.
read -r -d '' INSIDE <<'EOF'
set -u
cp -r /src /tmp/hatch && cd /tmp/hatch
useradd -m tester >/dev/null 2>&1
chown -R tester /tmp/hatch
out="$(su tester -c './install.sh' </dev/null 2>&1)"
cmd="$(printf '%s\n' "$out" | sed -n 's/^    sudo //p' | head -1)"
[ -n "$cmd" ] || { echo "FAIL step 1: no install command"; printf '%s\n' "$out"; exit 1; }
echo "step 1 ok: $cmd"
case "$cmd" in
    apt-get*) apt-get update -qq >/dev/null; cmd="$cmd -y -qq" ;;
    dnf*|yum*) cmd="$cmd -y -q" ;;
    zypper*) cmd="zypper -n -q ${cmd#zypper }" ;;
    pacman*) pacman -Sy >/dev/null; cmd="$cmd --noconfirm -q" ;;
esac
# shellcheck disable=SC2086
DEBIAN_FRONTEND=noninteractive $cmd >/tmp/pkg.log 2>&1 || { echo "FAIL step 2: $cmd"; tail -15 /tmp/pkg.log; exit 1; }
echo "step 2 ok: packages installed"
out="$(su tester -c './install.sh' </dev/null 2>&1)"
printf '%s\n' "$out" | grep -q '^Done' || { echo "FAIL step 3: install.sh"; printf '%s\n' "$out"; exit 1; }
ver="$(su tester -c 'python3 hatch.py --version' 2>/dev/null)"
[ -n "$ver" ] || { echo "FAIL step 3: hatch.py does not start"; su tester -c 'python3 hatch.py --version'; exit 1; }
echo "step 3 ok: $ver with $(python3 --version)"
for t in tests/test_*.py; do
    out="$(su tester -c "python3 $t" 2>&1)" ||
        { echo "FAIL step 4: $t"; printf '%s\n' "$out" | tail -20; exit 1; }
    echo "step 4 ok: $t, $(printf '%s\n' "$out" | grep '^Ran ' | cut -d' ' -f1-3)"
done
echo "        with $(openssl version | cut -d' ' -f1-2)"
su tester -c './uninstall.sh' </dev/null >/dev/null 2>&1
[ ! -e /home/tester/.local/share/applications/local.Hatch.desktop ] ||
    { echo "FAIL step 5: uninstall.sh left the menu entry"; exit 1; }
echo "step 5 ok: uninstalled"
EOF

docker info >/dev/null 2>&1 || { echo "Docker is not running." >&2; exit 1; }
fail=0
for img in "${IMAGES[@]}"; do
    echo "== $img"
    # the base images need su/useradd; most have them, Fedora/Arch need shadow-utils/util-linux
    prep=""
    case "$img" in
        fedora*|rockylinux*) prep="dnf -y -q install shadow-utils util-linux >/dev/null 2>&1;" ;;
        opensuse*) prep="zypper -n -q install shadow util-linux >/dev/null 2>&1;" ;;
    esac
    timeout "$TIMEOUT" docker run --rm -v "$HERE:/src:ro" "$img" bash -c "$prep $INSIDE"
    rc=$?
    if [ $rc -ne 0 ]; then
        echo "-- $img: FAILED (exit code $rc)"
        fail=1
    fi
done
exit $fail
