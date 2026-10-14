# GNOME Shell Quick Settings tile (M7, s011)

`samson@scott8420.github.io/` -- the tile. GNOME Shell 46-50, JavaScript
modules (ESM). Installed by `tools/install-desktop.sh` into
`~/.local/share/gnome-shell/extensions/` with the symbolic logo as
`icons/samson-logo-symbolic.svg` (copied from `resources/`, not kept twice).

What it shows and does (Scott's calls, s011):

- **The switch**: lit while any container is open; switching it off locks
  them all (samsond `LockAll`). Switching it on opens the DEFAULT container
  -- the star on Samson's Containers page -- through the app, which asks
  for the PIN in its own dialog. No default: it opens Samson's Containers
  page.
- **The menu**: each container in Samson's list with Lock (open) or Open…
  (locked); keys ready or not; the hot folder (waiting / sealing); the last
  seal; **Drop Files to Seal…** (Samson's drop window -- the Shell's menus
  cannot take a drag from Files); Lock All; Open Samson.
- **Top bar**: the logo shows while a container is open.

Talks to:

- samsond on the session bus (`io.github.example.Samson.Daemon`,
  `daemon/Bus.hpp`) -- status properties with PropertiesChanged, `Lock`,
  `LockAll`, `Refresh`. samsond not running -> "Service off".
- the Samson app through GApplication's `org.freedesktop.Application.
  ActivateAction` -- `open-container(s)`, `drop`, `containers`. D-Bus
  activation starts Samson (`~/.local/share/dbus-1/services/
  io.github.example.Samson.service`), with an activation token so the
  window comes to the front.

Tests: `tests/gui_tile_shell.sh` loads it in a real headless GNOME Shell
(Ubuntu's 46 in the sandbox) against stand-ins (`tests/tile_shell_mock.py`)
and drives it over `org.gnome.Shell.Eval`; `tests/gui_tile_app_xvfb.sh`
covers the app side; `tests/tile_bus.sh` (in the SoftHSM e2e) covers
samsond's bus face.

Debug on Scott's GNOME: `journalctl --user -f -o cat /usr/bin/gnome-shell`
shows the extension's warnings; `gnome-extensions info samson@scott8420.github.io`
its state.
