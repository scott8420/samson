#!/usr/bin/env bash
# install.sh -- s021: build Samson and put ALL of it into GNOME, one command.
# Runs, in order:
#   1. ./build.sh                    (incremental; skip with --no-build)
#   2. tools/install-desktop.sh      menu entry, icon, .smsn type, Nautilus Scripts,
#                                    samsond (hot folder), the Quick Settings tile
#   3. tools/install-brave.sh        only if Brave is installed for you
#   4. tools/install-udev-rule.sh    sudo, once: no automount of open containers
#                                    (skipped when the installed rule is already current)
#
#   ./install.sh               build + install (or refresh after a new zip)
#   ./install.sh --release   build an optimised copy in build-release/, install that
#   ./install.sh --no-build    install what is already in build/
#   Undo: ./uninstall.sh
#
# Everything points at THIS folder's build/ (build-release/ with --release):
# re-run it if the project moves.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --release (see above) may go anywhere on the line: note it, drop it from the
# options the rest of this script reads.
RELEASE=0
BUILD_TREE=build
rel_args=()
for a in "$@"; do
    if [ "$a" = --release ]; then RELEASE=1; BUILD_TREE=build-release; else rel_args+=("$a"); fi
done
set -- ${rel_args[@]+"${rel_args[@]}"}

# A build-release/ made in another folder (the project moved) makes CMake refuse.
# It is only a build folder: start it fresh.
if [ "$RELEASE" = 1 ] && [ -f "$root/build-release/CMakeCache.txt" ]; then
    was="$(sed -n 's/^CMAKE_HOME_DIRECTORY:INTERNAL=//p' "$root/build-release/CMakeCache.txt")"
    if [ "$(realpath -m "$was")" != "$(realpath "$root")" ]; then
        echo "build-release/ was made for $was -- starting it fresh"
        rm -rf "$root/build-release"
    fi
fi
conf="${XDG_CONFIG_HOME:-$HOME/.config}"
rule=/etc/udev/rules.d/61-samson.rules

build=1
for a in "$@"; do
    case $a in
        --no-build) build=0 ;;
        *) echo "usage: ./install.sh [--release] [--no-build]"; exit 2 ;;
    esac
done

step() { echo ""; echo "== $*"; }

if [[ $build == 1 ]]; then
    step "Building"
    if [ "$RELEASE" = 1 ]; then
        [ "${SKIP_DEPS:-0}" = 1 ] || "$root/build.sh" --deps
        cmake -S "$root" -B "$root/build-release" -DCMAKE_BUILD_TYPE=Release
        cmake --build "$root/build-release" --target samson samson-cli samsond samson-host -j"$(nproc)"
    else
        "$root/build.sh"
    fi
fi

export SAMSON_BIN="$root/$BUILD_TREE"   # which build the tools below point GNOME at
step "Desktop: menu, file type, Nautilus Scripts, hot folder, tile"
"$root/tools/install-desktop.sh"

step "Brave"
if [[ -d $conf/BraveSoftware/Brave-Browser ]]; then
    "$root/tools/install-brave.sh"
else
    echo "Brave not found for this user -- skipped. (Later: tools/install-brave.sh)"
fi

step "udev rule (containers open without a password prompt)"
if [[ -f $rule ]] && cmp -s "$root/tools/61-samson.rules" "$rule"; then
    echo "already installed: $rule"
else
    echo "This step needs your password (sudo)."
    "$root/tools/install-udev-rule.sh"
fi

echo ""
echo "Samson is installed. A new GNOME tile shows after you log out and back in."
