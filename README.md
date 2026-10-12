# Samson

Personal encryption for one person's data: seal files and batches,
VeraCrypt-style containers, a hot folder, and the yearly archive to
cloud storage -- opened with a YubiKey. gtkmm 4 / C++23 / OpenSSL 3,
GNOME on Fedora. Not for distribution.

Grown from the Cairn starter; Cairn's paradigms (named widgets,
split Shell, undo journal, the GTK-free core seam) carry over -- see
`docs/CANON.md` and the paradigm docs.

## Build

```
./build.sh
./build/samson_selftest
./build/samson
```

Fedora deps are at the top of `build.sh`.

## Map

| Path | What | Milestone |
|---|---|---|
| `src/`, `include/` | the gtkmm app (Cairn's Shell, renamed) | M4 |
| `src/core/`, `include/core/` | Cairn's GTK-free core | -- |
| `src/vault/`, `include/vault/` | the crypto library, GTK-free | M1-M3 |
| `cli/` | `samson-cli` | M3 |
| `daemon/` | `samsond`, hot folder + D-Bus | M6 |
| `nautilus/` | right-click Seal / Open | M6 |
| `systemd/` | user unit for samsond | M6 |
| `shell-extension/` | Quick Settings tile | M7 |
| `tests/vectors/` | known-answer sealed files | M1 |

## Docs

`docs/RULES.md` (working rules, incl. crypto rules),
`docs/ARCHITECTURE.md` (what and why), `docs/FORMAT.md` (the sealed
file spec), `docs/ARC.md` (now + milestones + backlog),
`docs/PROGRESS.md`, `docs/HANDOFF.md`.
