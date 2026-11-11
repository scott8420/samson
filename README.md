# Samson

Personal encryption for one person's data: seal files and batches,
VeraCrypt-style containers, a hot folder, and the yearly archive to
cloud storage -- opened with a YubiKey. gtkmm 4 / C++23 / OpenSSL 3,
GNOME on Fedora. Not for distribution.

Grown from the Cairn starter; Cairn's paradigms (named widgets,
split Shell, undo journal, the GTK-free core seam) carry over -- see
`../docs/CANON.md` and the paradigm docs.

## Build

```
./build.sh
./build/samson_selftest
./build/samson_vault_selftest
./build/samson_archive_selftest
tests/softhsm_e2e.sh          # optional: needs softhsm + opensc
tests/gui_xvfb.sh             # optional: needs xvfb + xdotool + imagemagick too
./build/samson
./install.sh                  # build + install everything (desktop, Brave, udev rule); undo: ./uninstall.sh
```

Fedora deps are at the top of `build.sh`.

## Map

| Path | What | Milestone |
|---|---|---|
| `src/`, `include/` | the gtkmm app: Files page (seal / open), Keys page, PIN + paper dialogs | M4 |
| `src/core/`, `include/core/` | GTK-free core: the Files list (journaled), the Runner, + Cairn's seed pieces | M4 |
| `src/vault/`, `include/vault/` | the crypto library, GTK-free, OpenSSL only | M1-M2 |
| `src/archive/`, `include/archive/` | the yearly archive: profile, tar+zstd (libarchive), parts, verify, restore | M3 |
| `cli/` | `samson-cli`: keys, seal, open, inspect, archive | M2-M3 |
| `daemon/` | `samsond`, the hot folder (D-Bus for the tile comes with M7) | M6 |
| `nautilus/` | right-click Seal / Open | M6 |
| `systemd/` | user unit for samsond | M6 |
| `src/hot/`, `include/hot/` | `samson_hot`: the hot folder logic (GTK-free) | M6 |
| `resources/desktop/` | .desktop entry + `.smsn` MIME type (`tools/install-desktop.sh`) | M6 |
| `shell-extension/` | Quick Settings tile | M7 |
| `tests/` | vault selftest, vector writer, `reference_open.py` (independent Python opener, `--paper`), `softhsm_e2e.sh` | M1-M2 |
| `tools/` | `yubikey-setup.sh` -- puts the Samson key on a YubiKey | M2 |
| `tests/vectors/` | committed known-answer sealed files -- never regenerated | M1 |

## Docs

In `../docs/` (beside this folder): `RULES.md` (working rules, incl. crypto rules),
`../docs/ARCHITECTURE.md` (what and why), `../docs/FORMAT.md` (the sealed
file spec), `../docs/ARC.md` (now + milestones + backlog),
`../docs/PROGRESS.md`, `../docs/HANDOFF.md`.
