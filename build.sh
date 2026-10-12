#!/usr/bin/env bash
# Samson build.
#   Fedora:        sudo dnf install gtkmm4.0-devel spdlog-devel openssl-devel cmake gcc-c++
#   (YubiKey, M2+) sudo dnf install yubikey-manager pcsc-lite opensc pkcs11-provider ykpers
#   Ubuntu sandbox: libgtkmm-4.0-dev libspdlog-dev libssl-dev cmake g++
set -e
cd "$(dirname "${BASH_SOURCE[0]}")"
cmake -B build
cmake --build build -- -j"$(nproc)"
echo ""
echo "Built: ./build/samson  and  ./build/samson_selftest"
echo "Smoke: ./build/samson_selftest"
