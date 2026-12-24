# Samson

Encryption for your own files, opened with a YubiKey. Samson seals files
and folders, keeps LUKS2 containers (virtual encrypted disks), watches a
hot folder that seals whatever you drop in it, builds a yearly archive
you can send to cloud storage, and keeps your passwords. Every sealed item
opens with any of your YubiKeys or with a paper recovery key.

gtkmm 4, C++23 and OpenSSL 3, made for GNOME. Developed on Fedora, including
Asahi Linux on ARM64.

## Features

- **Seal and open** files and folders as `.smsn` files (AES-GCM, P-256 ECDH
  to each key). The format is specified and checked against committed test
  vectors on every build.
- **YubiKeys and paper:** keys live in the YubiKey's PIV slot. A guided setup
  changes the factory PIN and PUK, and a paper recovery key opens everything
  if all keys are lost.
- **Containers:** LUKS2 disk images that unlock and mount through udisks
  without root.
- **Hot folder:** `samsond` seals new files dropped into a folder.
- **Yearly archive:** tar + zstd, split into parts, sealed, verified and
  restorable.
- **Catalog:** a sealed, searchable index of everything you have sealed.
- **Passwords:** a sealed password store, KeePassXC CSV import, and a Brave
  extension to fill logins.
- **GNOME integration:** a Quick Settings tile, Nautilus right-click Seal and
  Open, and a `.smsn` file type.
- **`samson-cli`** for scripts: keys, seal, open, inspect, archive and passwords.

## Build

Fedora:

```
sudo dnf install gtkmm4.0-devel spdlog-devel openssl-devel libarchive-devel zstd \
    cmake gcc-c++ cryptsetup-devel sqlite-devel libsecret-devel
sudo dnf install yubikey-manager pcsc-lite yubico-piv-tool python3-cryptography
sudo systemctl enable --now pcscd.socket
```

Ubuntu/Debian package names are listed at the top of `build.sh`.

```
git clone https://github.com/scott8420/samson
cd samson
./build.sh
./build/samson
```

## Install

```
./install.sh            # build, then install the menu entry, file type, Nautilus
                        # scripts, samsond, the Quick Settings tile, the Brave
                        # extension (if Brave is installed) and a udev rule (sudo)
./install.sh --no-build # install what is already built
./install.sh --release  # an optimised build; the build folders can go afterwards
./uninstall.sh          # undo
```

Log out and back in for the Quick Settings tile to appear.

To put a Samson key on a YubiKey from the command line:
`tools/yubikey-setup.sh SERIAL LABEL`.

## Tests

```
./build/samson_selftest
./build/samson_vault_selftest
./build/samson_archive_selftest
./build/samson_container_selftest
./build/samson_catalog_selftest
./build/samson_originals_selftest
./build/samson_passwords_selftest
tests/softhsm_e2e.sh    # optional: needs softhsm + opensc
tests/gui_xvfb.sh       # optional: needs xvfb, xdotool and imagemagick
```

The keys in `tests/vectors/` are test keys only. They exist so the test
vectors can prove that files sealed today still open after later changes.

## Layout

| Path | What |
|---|---|
| `src/`, `include/` | the gtkmm app |
| `src/vault/` | the crypto library: GTK-free, OpenSSL only |
| `src/archive/` | the yearly archive |
| `src/container/` | LUKS2 containers through udisks |
| `src/catalog/` | the sealed catalog |
| `src/passwords/` | the password store |
| `src/hot/`, `daemon/` | the hot folder and `samsond` |
| `cli/` | `samson-cli` |
| `browser/`, `host/` | the Brave extension and its native host |
| `nautilus/`, `shell-extension/`, `systemd/`, `resources/` | GNOME integration |
| `tests/` | selftests, end-to-end and GUI tests, test vectors |
| `tools/` | install helpers and YubiKey setup |

## Licence

MIT. See [LICENSE](LICENSE). Third-party code in `third_party/` and the
2fa.directory snapshot in `resources/data/` keep their own licences.
