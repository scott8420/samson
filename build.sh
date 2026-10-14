#!/usr/bin/env bash
# Samson build.
#   Fedora:        sudo dnf install gtkmm4.0-devel spdlog-devel openssl-devel libarchive-devel zstd cmake gcc-c++ cryptsetup-devel
#                  sudo dnf install sqlite-devel libsecret-devel      (s012: the catalog)
#   YubiKeys:      sudo dnf install yubikey-manager pcsc-lite yubico-piv-tool python3-cryptography
#                  sudo systemctl enable --now pcscd.socket
#   (optional)     sudo dnf install softhsm opensc      -> tests/softhsm_e2e.sh
#   Ubuntu sandbox: libgtkmm-4.0-dev libspdlog-dev libssl-dev libarchive-dev zstd cmake g++ softhsm2 opensc ykcs11
#                   libcryptsetup-dev cryptsetup-bin dbus-daemon python3-dbus python3-gi  (containers + fake udisks)
#                   libsqlite3-dev sqlite3 libsecret-1-dev libsecret-tools gnome-keyring  (catalog + its e2e)
set -e
cd "$(dirname "${BASH_SOURCE[0]}")"
cmake -B build
cmake --build build -- -j"$(nproc)"
echo ""
echo "Built: ./build/samson, ./build/samson-cli, ./build/samsond, and the selftests"
echo "Desktop (once): tools/install-desktop.sh -- menu entry, right-click Scripts, the hot folder service"
echo "Smoke: ./build/samson_selftest && ./build/samson_vault_selftest && ./build/samson_archive_selftest && ./build/samson_container_selftest && ./build/samson_catalog_selftest && ./build/samson_originals_selftest"
